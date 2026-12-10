"""Mesurer une variante de corrélation sur les journaux réels vérifiés du jour 6."""

import argparse
from collections import Counter
from contextlib import ExitStack, closing
from dataclasses import replace
import hashlib
import json
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
from threading import Event, Thread
from time import perf_counter

import psutil

from agents.collector import collect_flows
from agents.correlator import CorrelationState, event_time, flow_key
from agents.detector import detect_anomalies
from config import Settings
from sensors.context import ZeekContext
from sensors.diagnostics import alert_class, reduction
from sensors.readers import Source, batches, records
from storage.incident_index import project


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def evaluate(base, replay, limit, mode, output, export_index):
    baseline = json.loads((base / "replay.json").read_text(encoding="utf-8"))
    if replay is None:
        eve = base / "suricata/eve.json"
        eve_hash = baseline["logs"]["suricata/eve.json"]
    else:
        variant = json.loads((replay / "replay.json").read_text(encoding="utf-8"))
        for key in ("capture_sha256", "rules_sha256", "suricata_rules_loaded"):
            if variant[key] != baseline[key]:
                raise ValueError(f"Différence hors traitement expérimental : {key}")
        eve = replay / "eve.json"
        eve_hash = variant["eve_sha256"]
    zeek = base / "zeek/conn.log"
    zeek_hash = baseline["logs"]["zeek/conn.log"]
    if digest(eve) != eve_hash or digest(zeek) != zeek_hash:
        raise ValueError("Les empreintes des journaux ne concordent pas.")
    hashes = {"zeek": zeek_hash, "suricata": eve_hash}
    capture = baseline["capture_sha256"]
    settings = replace(Settings.from_env(), correlation_window_seconds=60,
                       correlation_lateness_seconds=120, correlation_max_groups=8192,
                       correlation_max_evidence=limit)
    engine = CorrelationState(settings)
    raw, selected, counters, closures, risk = (Counter() for _ in range(5))
    classifications = {}
    max_span = 0
    peak_open = 0
    peak_open_proofs = 0
    process = psutil.Process()
    starting_rss = process.memory_info().rss
    peak = starting_rss
    stop = Event()

    def sample_memory():
        nonlocal peak
        while not stop.wait(0.05):
            peak = max(peak, process.memory_info().rss)

    sampler = Thread(target=sample_memory, daemon=True)
    started = perf_counter()
    sampler.start()
    try:
        with TemporaryDirectory(prefix="ids-jour7-") as work, ExitStack() as resources:
            conn = resources.enter_context(closing(sqlite3.connect(Path(work) / "zeek.sqlite")))
            lookup = ZeekContext(conn)
            if export_index:
                index_output = resources.enter_context(output.with_suffix(".incidents.ndjson").open("x", encoding="utf-8"))
                proofs_path = output.with_suffix(".proofs.ndjson")
                proof_output = resources.enter_context(proofs_path.open("x", encoding="utf-8"))
                proof_line = 1

            for batch in batches(records(Source("zeek", zeek, capture)), 512):
                lookup.add_batch(collect_flows({"records": batch})["flows"])

            def summarize(incidents):
                nonlocal max_span, proof_line
                for incident in incidents:
                    incident = lookup.enrich(incident)
                    closures[incident.closure_reason] += 1
                    risk["context_incidents"] += "zeek" in incident.sensors
                    risk["evidence"] += len(incident.evidence)
                    risk["native_proofs"] += sum(len(e.signals) for e in incident.evidence)
                    alert_items = [e for e in incident.evidence if e.signals]
                    labels = {classifications[e.event.provenance.line] for e in alert_items}
                    risk["non_checksum_incidents"] += bool(labels - {"checksum_diagnostic"})
                    risk["mixed_checksum_incidents"] += (
                        "checksum_diagnostic" in labels and bool(labels - {"checksum_diagnostic"})
                    )
                    keys = {key for item in alert_items if (key := flow_key(item.event)) is not None}
                    risk["multiple_five_tuple_incidents"] += len(keys) > 1
                    risk["multiple_signatures_incidents"] += len(incident.suricata_signatures) > 1
                    times = [t for item in alert_items if (t := event_time(item.event))]
                    if len(times) > 1:
                        span = max(t.last for t in times) - min(t.first for t in times)
                        max_span = max(max_span, span)
                        risk["span_above_window"] += span > engine.window
                    if export_index:
                        doc, proof_items = project(incident, hashes, classifications,
                                                   {"file": proofs_path.name, "first_line": proof_line})
                        index_output.write(json.dumps(doc, ensure_ascii=False) + "\n")
                        for proof in proof_items:
                            proof_output.write(json.dumps(proof, ensure_ascii=False) + "\n")
                        proof_line += len(proof_items)

            for batch in batches(records(Source("suricata", eve, capture)), 512):
                label_by_line = {}
                for row in batch:
                    if row.value is not None and row.value.get("event_type") == "alert":
                        label = alert_class(row.value.get("alert") or {})
                        raw[label] += 1
                        label_by_line[row.line] = label
                collected = collect_flows({"records": batch})
                counters["valid_eve"] += len(collected["flows"])
                counters["rejected_eve"] += sum(collected["collection_rejections"].values())
                detected = detect_anomalies({**collected, "model_family": 4})
                counters["predictions"] += len(detected["predictions"])
                counters["abstentions"] += len(detected["abstentions"])
                for event in collected["flows"]:
                    label = label_by_line.get(event.provenance.line)
                    if label is not None:
                        classifications[event.provenance.line] = label
                events = {event.event_id: event for event in collected["flows"]}
                alerts = []
                for ref in detected["alerts"]:
                    label = classifications[events[ref.event_id].provenance.line]
                    if mode == "non_checksum" and label == "checksum_diagnostic":
                        continue
                    selected[label] += 1
                    alerts.append(ref)
                incidents, stats = engine.process(collected["flows"], alerts, detected["predictions"],
                                                  detected["abstentions"], finalize=False)
                counters.update(stats)
                peak_open = max(peak_open, len(engine.groups))
                peak_open_proofs = max(peak_open_proofs, len(engine.open_events))
                summarize(incidents)

            incidents, stats = engine.process((), (), (), (), finalize=True)
            summarize(incidents)
            counters.update(stats)
            context = dict(lookup.stats)
    finally:
        stop.set()
        sampler.join()
    incident_count = closures.total()
    before = selected.total()
    before_non_checksum = before - selected["checksum_diagnostic"]
    if risk["native_proofs"] != counters["unique_alerts"]:
        raise RuntimeError("Le flux d'incidents n'a pas conservé toutes les preuves uniques.")
    if risk["span_above_window"]:
        raise RuntimeError("Dépassement de la fenêtre d'un incident.")
    result = {
        "capture_id": capture, "mode": mode, "max_evidence": limit,
        "raw_alert_classes": dict(raw), "eligible_alert_classes": dict(selected),
        "alerts": before, "incidents": incident_count, "closures": dict(closures),
        "reduction_percent": reduction(before, incident_count),
        "non_checksum_alerts": before_non_checksum,
        "non_checksum_incidents": risk["non_checksum_incidents"],
        "non_checksum_reduction_percent": reduction(before_non_checksum, risk["non_checksum_incidents"]),
        "risk_and_retention": dict(risk), "max_span_seconds": max_span / 1e6,
        "peak_groups_after_batch": peak_open, "peak_open_proofs_after_batch": peak_open_proofs,
        "start_rss_mib": round(starting_rss / 2**20, 3), "peak_rss_mib": round(peak / 2**20, 3),
        "elapsed_seconds": round(perf_counter() - started, 3), "pipeline": dict(counters),
        "context": context,
    }
    with output.open("x", encoding="utf-8") as stream:
        json.dump(result, stream, indent=2, ensure_ascii=False, allow_nan=False)
        stream.write("\n")
    print(json.dumps(result, ensure_ascii=False))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("baseline", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--replay", type=Path)
    parser.add_argument("--max-evidence", type=int, default=64)
    parser.add_argument("--non-checksum", action="store_true")
    parser.add_argument("--export-index", action="store_true")
    args = parser.parse_args()
    if args.output.exists():
        parser.error("Utiliser un nouveau fichier de sortie.")
    args.output.parent.mkdir(parents=True, exist_ok=True)
    evaluate(args.baseline, args.replay, args.max_evidence,
             "non_checksum" if args.non_checksum else "all", args.output, args.export_index)


if __name__ == "__main__":
    main()
