"""Audit des associations CSV et figures du rapport académique."""

import argparse
from collections import Counter, defaultdict
import csv
from functools import lru_cache
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

from agents.correlator import flow_key
from config import Settings
from evaluate_day9 import MODELS, PROTOCOL, digest, load, save
from ml_day7 import bounds, cic_metadata, hypotheses
from sensors.normalize import normalize
from sensors.readers import Source, records
from storage.elastic_index import ndjson


def annotation_audit(replay, evaluation):
    capture = load(replay / "replay.json")["capture_sha256"]
    source = Source("suricata", replay / "suricata/eve.json", capture)
    flows = []
    by_flow_id = defaultdict(list)
    counts = Counter()
    for row in records(source):
        if row.value is None or row.value.get("event_type") != "flow":
            continue
        counts["flow_records"] += 1
        event, _ = normalize(row)
        key = flow_key(event) if event else None
        if key is None or key[0] not in {"tcp", "udp"} or event.timestamp_start is None:
            counts["excluded_missing_tcp_udp_tuple_or_start"] += 1
            continue
        flows.append(event)
        if event.provenance.native_id is not None:
            by_flow_id[event.provenance.native_id].append(event)
    counts["eligible_tcp_udp_flows"] = len(flows)
    data_dir = Settings.from_env().data_dir
    parquet = data_dir / "processed/cicids2017/correlation/Wednesday-workingHours.pcap_ISCX.parquet"
    metadata = cic_metadata({flow_key(event) for event in flows}, data_dir)
    candidates = hypotheses(flows, metadata)
    refs = defaultdict(list)
    for proof in ndjson(evaluation / "C-global.proofs.ndjson"):
        if proof["sensor"] == "suricata" and proof["event_type"] == "alert":
            refs[proof["incident_id"]].append(proof["native_id"])
    incidence = {}
    for offset in load(PROTOCOL)["annotation_offsets_hours"]:
        stats, alert_status = Counter(), Counter()

        @lru_cache(maxsize=None)
        def status_for(uid):
            events = by_flow_id.get(uid, ())
            if not events:
                return "missing_eve_flow"
            if len(events) > 1:
                return "ambiguous_eve_flow"
            event, = events
            stamp = event.timestamp_start.timestamp()
            matches = sum(1 for row in metadata.get(flow_key(event), ())
                          if (interval := bounds(row, offset * 3600)) and interval[0] <= stamp < interval[1])
            if matches == 1:
                return "unique_csv_candidate"
            return "ambiguous_csv_candidates" if matches else "no_csv_candidate"

        for native_ids in refs.values():
            labels = [status_for(uid) for uid in native_ids]
            alert_status.update(labels)
            unique = labels.count("unique_csv_candidate")
            stats["all_alerts_with_single_candidate" if unique == len(labels) else (
                "some_alerts_with_single_candidate" if unique else "no_alert_with_single_candidate")] += 1
        incidence[str(offset)] = {"incidents": dict(stats), "alerts": dict(alert_status)}
    return {"metadata_sha256": digest(parquet), "flow_denominators": dict(counts), "flow_hypotheses": candidates,
            "incident_coverage_exploratory": incidence,
            "labels_read": False, "incident_truth": "unavailable"}


def save_figure(figure, target):
    figure.tight_layout()
    figure.savefig(target, dpi=160, bbox_inches="tight")
    plt.close(figure)


def figures(evaluation, output):
    metrics = load(evaluation / "metrics.json")
    fig, axes = plt.subplots(1, 2, figsize=(10.5, 4.25))
    for ax, (scope, variants) in zip(axes, metrics["variants"].items(), strict=True):
        units = [variants[name]["review_units"] for name in ("A", "B", "C")]
        bars = ax.bar(["A · alertes", "B · incidents", "C · incidents + Zeek"], units,
                      color=["#5a6d85", "#096b73", "#cf7844"])
        ax.bar_label(bars, padding=3, fmt="%d")
        ax.set_title("Toutes les alertes" if scope == "global" else "Hors diagnostics checksum")
        ax.set_ylabel("Unités à examiner")
        ax.set_ylim(0, max(units, default=1) * 1.16 or 1)
        ax.grid(axis="y", alpha=.2)
    save_figure(fig, output / "volume-revue.png")

    fig, axes = plt.subplots(1, 2, figsize=(10.5, 4.25))
    by_minute, enriched = Counter(), Counter()
    for incident in ndjson(evaluation / "C-global.incidents.ndjson"):
        if incident["timestamp"]:
            minute = incident["timestamp"][11:16]
            by_minute[minute] += 1
            enriched[minute] += {"zeek", "suricata"} <= set(incident["sensors"])
    if by_minute:
        timeline = sorted(by_minute)
        axes[0].plot(timeline, [by_minute[key] for key in timeline], label="Incidents", color="#096b73")
        axes[0].plot(timeline, [enriched[key] for key in timeline], label="Avec Zeek", color="#cf7844")
        axes[0].set_xticks(timeline[::max(1, len(timeline)//6)])
        axes[0].legend()
    axes[0].set(xlabel="Heure UTC", ylabel="Incidents", title="Chronologie de la variante C")
    names = {"checksum_diagnostic": "Checksum", "suricata_other": "Autres moteur", "ids_other": "Autres IDS"}
    layers = [metrics["diagnostics"].get(key, 0) for key in names]
    bars = axes[1].barh(list(names.values()), layers, color=["#cf7844", "#5a6d85", "#096b73"])
    axes[1].bar_label(bars, padding=3, fmt="%d")
    axes[1].set(xlabel="Alertes natives", title="Nature des signaux Suricata",
                xlim=(0, 1.18 * max(layers, default=1) or 1))
    save_figure(fig, output / "chronologie-diagnostics.png")

    with (MODELS / "evaluation.csv").open(encoding="utf-8", newline="") as stream:
        rows = [row for row in csv.DictReader(stream) if row["subset"] == "all"]
    fig, axes = plt.subplots(1, len(rows), figsize=(14, 3.2), sharey=True)
    for ax, row in zip(axes, rows, strict=True):
        matrix = np.array([[int(row["tn"]), int(row["fp"])], [int(row["fn"]), int(row["tp"])]])
        norm = matrix / matrix.sum(axis=1, keepdims=True)
        ax.imshow(norm, cmap="Blues", vmin=0, vmax=1)
        for y in range(2):
            for x in range(2):
                ax.text(x, y, f"{matrix[y,x]:,}".replace(",", " "), ha="center", va="center",
                        color="white" if norm[y, x] > .6 else "#142940", fontsize=9)
        ax.set(xticks=[0, 1], xticklabels=["Bénin", "Intrusion"], yticks=[0, 1],
               yticklabels=["Bénin", "Intrusion"], title=row["model"], xlabel="Prédit")
    axes[0].set_ylabel("Classe réelle")
    fig.suptitle("Matrices de confusion du jour 3 · test CICIDS2017 vendredi")
    save_figure(fig, output / "matrices-jour3.png")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("replay", type=Path)
    parser.add_argument("evaluation", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=False)
    save(args.output / "annotations.json", annotation_audit(args.replay, args.evaluation))
    figures(args.evaluation, args.output)


if __name__ == "__main__":
    main()
