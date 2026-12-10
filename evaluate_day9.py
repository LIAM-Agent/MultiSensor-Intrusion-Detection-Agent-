"""Évaluation chronologique du corrélateur sur les journaux figés du jour 9."""

import argparse
from collections import Counter
from contextlib import closing
import csv
from dataclasses import replace
import hashlib
from importlib.metadata import version
import json
from pathlib import Path
import platform
import sqlite3
from tempfile import TemporaryDirectory
from threading import Event, Thread
from time import perf_counter

import psutil

from agents.detector import detect_anomalies
from config import Settings
from main import run_source
from orchestration.graph import build_graph
from sensor_day6 import input_logs
from sensors.context import ZeekContext
from sensors.diagnostics import alert_class, reduction
from sensors.readers import Source, records
from storage.elastic_index import connect, index_dataset, ndjson, project_dataset
from storage.incident_index import project

PROTOCOL = Path("reports/protocole_jour9.json")
MODELS = Path("models/jour3")
PREFIX = "ids-soc-jour9"


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def load(path):
    return json.loads(path.read_text(encoding="utf-8"))


def save(path, payload):
    with path.open("x", encoding="utf-8") as stream:
        json.dump(payload, stream, ensure_ascii=False, indent=2)
        stream.write("\n")


def frozen_inputs():
    manifest = load(MODELS / "manifest.json")
    files = sorted([*MODELS.glob("*.joblib"), MODELS / "manifest.json", MODELS / "evaluation.csv",
                    MODELS / "category_recall.csv", MODELS / "thresholds.csv"])
    return {
        "protocol_sha256": digest(PROTOCOL),
        "files_sha256": {path.name: digest(path) for path in files},
        "seed": manifest["seed"], "versions_training": manifest["versions"],
        "data_manifest_sha256": manifest["data_manifest_sha256"],
        "validation_fpr_budget": manifest["validation_fpr_budget"],
        "models": manifest["models"],
    }


def measure(work):
    process = psutil.Process()
    initial = peak = process.memory_info().rss
    stop = Event()

    def sample():
        nonlocal peak
        while not stop.wait(0.02):
            peak = max(peak, process.memory_info().rss)

    sampler = Thread(target=sample, daemon=True)
    sampler.start()
    started = perf_counter()
    try:
        result = work()
    finally:
        peak = max(peak, process.memory_info().rss)
        elapsed = perf_counter() - started
        stop.set()
        sampler.join()
    return result, {"seconds": round(elapsed, 4), "rss_start_mib": round(initial / 2**20, 3),
                    "rss_peak_mib": round(peak / 2**20, 3), "sample_interval_seconds": 0.02}


def inventory(source):
    classes = {}
    for row in records(source):
        if row.value is None:
            raise ValueError(f"Ligne EVE invalide: {row.line}")
        if row.value.get("event_type") == "alert":
            classes[row.line] = alert_class(row.value["alert"])
    return classes


def graph_for(classes, without_checksum, node_seconds=None):
    if not without_checksum:
        return build_graph(node_seconds=node_seconds)

    def detect(state):
        result = detect_anomalies(state)
        excluded = {event.event_id for event in state["flows"]
                    if event.sensor == "suricata" and event.event_type == "alert"
                    and classes[event.provenance.line] == "checksum_diagnostic"}
        return {**result, "alerts": [alert for alert in result["alerts"] if alert.event_id not in excluded]}

    return build_graph(detector=detect, node_seconds=node_seconds)


def experiment(directory, name, settings, source, hashes, classes, protocol, lookup=None):
    without_checksum = name.endswith("hors-checksum")
    expected = {line for line, label in classes.items()
                if not without_checksum or label != "checksum_diagnostic"}
    actual = Counter()
    identifiers = set()
    proof_sources = Counter()
    proof_line = 1
    proof_path = directory / f"{name}.proofs.ndjson"
    with proof_path.open("x", encoding="utf-8") as proofs, (
        directory / f"{name}.incidents.ndjson"
    ).open("x", encoding="utf-8") as reports:

        def export(incidents):
            nonlocal proof_line
            for incident in incidents:
                document, references = project(incident, hashes, classes,
                                               {"file": proof_path.name, "first_line": proof_line})
                identifier = document["incident_id"]
                if identifier in identifiers:
                    raise ValueError(f"Incident dupliqué: {identifier}")
                identifiers.add(identifier)
                proof_line += len(references)
                reports.write(json.dumps(document, ensure_ascii=False) + "\n")
                for proof in references:
                    proof_sources[proof["sensor"]] += 1
                    if proof["signal_count"]:
                        if proof["sensor"] != "suricata" or proof["signal_count"] != 1:
                            raise ValueError("Signal autre qu'une alerte native Suricata.")
                        actual[proof["line"]] += 1
                    proofs.write(json.dumps(proof, ensure_ascii=False) + "\n")

        node_seconds = {}
        graph = graph_for(classes, without_checksum, node_seconds)
        result, performance = measure(lambda: run_source(
            graph, settings, source, family=protocol["model_family"], batch_size=protocol["batch_size"],
            output_dir=directory / name,
            observation_lookup=lookup, observe_incidents=export,
        ))
    if actual != Counter(expected) or result["predictions"] or result["compatible"]:
        raise ValueError(f"{name}: écart d'inventaire des alertes ou inférence inattendue.")
    return {**result, "eligible_native_alerts": len(expected), "native_alerts_preserved": len(actual),
            "archive_proof_sources": dict(proof_sources), "performance": performance,
            "node_seconds": {key: round(value, 4) for key, value in node_seconds.items()},
            "volume_reduction_percent": reduction(len(expected), result["incidents"])}, identifiers


def check_replay(replay, protocol):
    manifest = load(replay / "replay.json")
    selection = manifest["temporal_selection"]
    checks = {
        "original_sha256": protocol["source_sha256"],
        "rules_sha256": protocol["suricata_rules_sha256"],
        "suricata_rules_loaded": protocol["suricata_rules_loaded"],
    }
    if any(manifest[key] != value for key, value in checks.items()):
        raise ValueError("La capture ou le jeu de règles diffère du protocole.")
    from datetime import datetime
    first, start, end = (datetime.fromisoformat(selection[key]) for key in
                         ("source_first_record_utc", "window_start_inclusive_utc", "window_end_exclusive_utc"))
    if (start - first).total_seconds() != protocol["offset_seconds"] or (
        end - start
    ).total_seconds() != protocol["duration_seconds"]:
        raise ValueError("La fenêtre temporelle diffère du protocole.")
    return manifest


def run(replay, directory, frozen):
    protocol = load(PROTOCOL)
    if frozen_inputs() != load(frozen):
        raise ValueError("Les modèles ou le protocole ont changé depuis le gel.")
    manifest = check_replay(replay, protocol)
    capture = input_logs(replay)
    sources = {sensor: Source(sensor, replay / name, capture) for sensor, name in
               (("zeek", "zeek/conn.log"), ("suricata", "suricata/eve.json"))}
    hashes = {sensor: manifest["logs"][sources[sensor].path.relative_to(replay).as_posix()]
              for sensor in sources}
    settings = replace(Settings.from_env(), correlation_window_seconds=protocol["window_seconds"],
                       correlation_lateness_seconds=protocol["lateness_seconds"],
                       correlation_max_groups=protocol["max_groups"],
                       correlation_max_evidence=protocol["max_evidence"])
    classes, baseline_perf = measure(lambda: inventory(sources["suricata"]))
    if len(classes) != manifest["eve_counts"]["alert"]:
        raise ValueError("Inventaire A différent du nombre EVE du rejeu.")
    diagnostics = Counter(classes.values())
    result = {"capture": capture, "protocol": protocol, "replay": manifest,
              "environment": {"python": platform.python_version(), "langgraph": version("langgraph"),
                              "psutil": version("psutil"), "system": platform.platform()},
              "sensor_peak_rss_kib": {sensor: int((replay / f"{sensor}-peak-rss-kib.txt").read_text())
                                      for sensor in sources},
              "diagnostics": dict(diagnostics), "baseline_inventory_performance": baseline_perf,
              "D": {"status": "non évalué", "reason": "Équivalence à CICFlowMeter non démontrée."}, "variants": {}}
    directory.mkdir(parents=True, exist_ok=False)
    save(directory / "native-alert-lines.json", classes)
    with TemporaryDirectory(prefix="ids-jour9-") as tmp, closing(sqlite3.connect(Path(tmp) / "zeek.sqlite")) as database:
        lookup = ZeekContext(database)
        zeek_node_seconds = {}
        zeek_graph = build_graph(node_seconds=zeek_node_seconds)
        zeek, perf = measure(lambda: run_source(zeek_graph, settings, sources["zeek"],
                                               family=protocol["model_family"], batch_size=protocol["batch_size"],
                                               observe_batch=lookup.add_batch))
        if zeek["predictions"] or zeek["native_alerts"]:
            raise ValueError("Le passage Zeek doit fournir uniquement du contexte.")
        result["zeek_preparation"] = {**zeek, "performance": perf,
                                      "node_seconds": {key: round(value, 4)
                                                       for key, value in zeek_node_seconds.items()}}
        for scope in ("global", "hors-checksum"):
            count = len(classes) - (diagnostics["checksum_diagnostic"] if scope != "global" else 0)
            variants = {"A": {"review_units": count, "eligible_native_alerts": count,
                              "native_alerts_preserved": count, "volume_reduction_percent": reduction(count, count)}}
            reference = None
            for variant in ("B", "C"):
                lookup.stats.clear()
                values, ids = experiment(directory, f"{variant}-{scope}", settings, sources["suricata"],
                                         hashes, classes, protocol, lookup if variant == "C" else None)
                variants[variant] = {**values, "review_units": values["incidents"],
                                     "context": dict(lookup.stats)}
                if reference is None:
                    reference = ids
                elif reference != ids:
                    raise ValueError("L'enrichissement Zeek modifie le partitionnement des alertes.")
            result["variants"][scope] = variants
    save(directory / "metrics.json", result)
    with (directory / "comparaison.csv").open("x", encoding="utf-8", newline="") as stream:
        writer = csv.writer(stream)
        writer.writerow(["vue", "variante", "alertes", "unites_revue", "reduction_pct",
                         "incidents_deux_capteurs", "abstentions_suricata", "secondes_pipeline", "rss_pic_mio"])
        for scope, variants in result["variants"].items():
            for name, row in variants.items():
                writer.writerow([scope, name, row["eligible_native_alerts"], row["review_units"],
                                 row["volume_reduction_percent"], row.get("multi_sensor_incidents"),
                                 row.get("abstentions"), row.get("performance", {}).get("seconds"),
                                 row.get("performance", {}).get("rss_peak_mib")])
    return result


def publish(directory):
    incident = directory / "C-global.incidents.ndjson"
    proof = directory / "C-global.proofs.ndjson"
    documents, projection = measure(lambda: project_dataset(ndjson(incident), list(ndjson(proof)), proof.name))
    client = connect()

    def jvm_heap():
        nodes = client.request("GET", "/_nodes/stats/jvm")["nodes"]
        return {node["name"]: node["jvm"]["mem"]["heap_used_in_bytes"] for node in nodes.values()}

    heap_before = jvm_heap()
    first, first_perf = measure(lambda: index_dataset(client, documents, PREFIX))
    heap_between = jvm_heap()
    second, second_perf = measure(lambda: index_dataset(client, documents, PREFIX))
    heap_after = jvm_heap()
    if first != second:
        raise ValueError("Le deuxième import ne conserve pas les comptages.")
    for kind, field, index in (("incidents", "incident_id", f"{PREFIX}-incidents-v1"),
                               ("preuves", "reference_id", f"{PREFIX}-preuves-v1"),
                               ("alertes", "proof_id", f"{PREFIX}-alertes-v1")):
        if documents[kind]:
            uid = documents[kind][0][field]
            stored = client.request("GET", f"/{index}/_doc/{uid}")["_source"]
            if stored != documents[kind][0]:
                raise ValueError(f"Projection indexée différente: {index}/{uid}")
    return {"version": client.request("GET", "/")["version"]["number"],
            "counts": first, "second_import_counts": second, "projection": projection,
            "first_import": first_perf, "second_import": second_perf,
            "elasticsearch_jvm_heap_bytes": {"before": heap_before, "between": heap_between, "after": heap_after},
            "archive_sha256": {path.name: digest(path) for path in (incident, proof)}}


def verify(first, second):
    original = load(first / "metrics.json")
    repeated = load(second / "metrics.json")
    if any(original["replay"][key] != repeated["replay"][key] for key in ("capture_sha256", "logs")):
        raise ValueError("La reproduction doit utiliser les mêmes journaux.")
    if original["protocol"] != repeated["protocol"]:
        raise ValueError("La reproduction doit utiliser le même protocole.")
    paths = sorted(path.name for path in first.glob("*.ndjson"))
    paths += ["native-alert-lines.json"]
    if len(paths) != 9:
        raise ValueError("Les huit archives de variantes et l'inventaire sont requis.")
    hashes = {name: digest(first / name) for name in paths}
    for name, fingerprint in hashes.items():
        if fingerprint != digest(second / name):
            raise ValueError(f"Reproduction divergente: {name}")
    save(second / "reproductibilite.json", {"same_input_logs": True, "byte_identical_sha256": hashes})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    actions = parser.add_subparsers(dest="action", required=True)
    freeze = actions.add_parser("freeze")
    freeze.add_argument("manifest", type=Path)
    evaluate = actions.add_parser("evaluate")
    for arg in ("replay", "output", "manifest"):
        evaluate.add_argument(arg, type=Path)
    elastic = actions.add_parser("publish")
    elastic.add_argument("output", type=Path)
    compare = actions.add_parser("verify")
    compare.add_argument("first", type=Path)
    compare.add_argument("second", type=Path)
    args = parser.parse_args()
    if args.action == "freeze":
        args.manifest.parent.mkdir(parents=True, exist_ok=True)
        save(args.manifest, frozen_inputs())
    elif args.action == "evaluate":
        run(args.replay, args.output, args.manifest)
    elif args.action == "verify":
        verify(args.first, args.second)
    else:
        destination = args.output / "indexation.json"
        if destination.exists():
            parser.error("Un rapport d'indexation existe déjà dans ce dossier.")
        result = publish(args.output)
        save(destination, result)
        print(json.dumps(result))


if __name__ == "__main__":
    main()
