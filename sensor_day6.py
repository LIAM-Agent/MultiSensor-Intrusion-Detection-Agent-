"""Évaluer les deux journaux d'un rejeu hors ligne, via le graphe du projet."""

import argparse
import hashlib
import json
import sqlite3
from collections import Counter
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory
from time import perf_counter

from agents.correlator import event_time
from config import Settings
from main import run_source
from orchestration.graph import build_graph
from sensors.context import ZeekContext
from sensors.readers import Source


class JournalAudit:
    def __init__(self):
        self.stats = Counter()
        self.previous = {}

    def observe(self, events):
        for event in events:
            self.stats["events_" + event.event_type] += 1
            for name in ("source_ip", "destination_ip", "source_port", "destination_port", "protocol"):
                if getattr(event, name) is not None:
                    self.stats[name + "_present"] += 1
            if event.provenance.native_id:
                self.stats["native_id_present"] += 1
            if event.signature:
                self.stats["signature_present"] += 1
            stamp = event_time(event)
            if stamp:
                self.stats["usable_timestamp"] += 1
                previous = self.previous.get(event.event_type)
                if previous is not None and stamp.first < previous:
                    self.stats["adjacent_time_inversions_" + event.event_type] += 1
                self.previous[event.event_type] = stamp.first


def input_logs(directory):
    manifest = json.loads((directory / "replay.json").read_text(encoding="utf-8"))
    capture = manifest["capture_sha256"]
    if len(capture) != 64 or any(c not in "0123456789abcdef" for c in capture):
        raise ValueError("Empreinte de capture invalide.")
    for name in ("zeek/conn.log", "suricata/eve.json"):
        with (directory / name).open("rb") as stream:
            if hashlib.file_digest(stream, "sha256").hexdigest() != manifest["logs"][name]:
                raise ValueError(f"Empreinte du journal incompatible avec le manifeste : {name}")
    return capture


def run(directory, output, settings):
    started = perf_counter()
    capture = input_logs(directory)
    graph = build_graph()
    zeek_audit, eve_audit = JournalAudit(), JournalAudit()
    with TemporaryDirectory(prefix="ids-jour6-") as working, closing(
        sqlite3.connect(Path(working) / "connections.sqlite")
    ) as database:
        context = ZeekContext(database)

        def zeek_batch(events):
            zeek_audit.observe(events)
            context.add_batch(events)

        def eve_batch(events):
            eve_audit.observe(events)
            context.compare_batch(events)

        zeek = run_source(graph, settings, Source("zeek", directory / "zeek/conn.log", capture),
                          family=4, observe_batch=zeek_batch)
        eve = run_source(graph, settings, Source("suricata", directory / "suricata/eve.json", capture),
                         family=4, output_dir=output, observe_batch=eve_batch, observation_lookup=context)
        return {
            "capture_id": capture,
            "zeek": zeek,
            "suricata": eve,
            "zeek_audit": dict(zeek_audit.stats),
            "suricata_audit": dict(eve_audit.stats),
            "context_and_feature_comparison": dict(context.stats),
            "elapsed_seconds": round(perf_counter() - started, 3),
        }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("replay_dir", type=Path)
    parser.add_argument("output_dir", type=Path)
    args = parser.parse_args()
    if args.output_dir.exists():
        parser.error("Le dossier de sortie doit être nouveau.")
    result = run(args.replay_dir, args.output_dir, Settings.from_env())
    data = json.dumps(result, ensure_ascii=False, indent=2)
    (args.output_dir / "metrics.json").write_text(data + "\n", encoding="utf-8")
    print(data)


if __name__ == "__main__":
    main()
