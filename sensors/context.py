"""Index disque des connexions Zeek pour contextualiser des alertes EVE."""

import json
import sqlite3
from collections import Counter
from dataclasses import asdict, replace
from datetime import datetime

from agents.correlator import event_time, flow_key
from orchestration.incidents import Evidence
from sensors.events import NetworkEvent, Provenance
from sensors.normalize import packet_rate


def key_and_time(event):
    clock = event_time(event)
    key = flow_key(event)
    if clock is None or clock.clock[1] != "utc" or key is None or key[0] not in {"tcp", "udp"}:
        return None
    return json.dumps((event.capture_id, key), separators=(",", ":")), clock


def decode(payload):
    data = json.loads(payload)
    for field in ("timestamp_start", "timestamp_end", "observed_at"):
        if data[field] is not None:
            data[field] = datetime.fromisoformat(data[field])
    data["provenance"] = Provenance(**data["provenance"])
    data["data_quality"] = tuple(data["data_quality"])
    return NetworkEvent(**data)


class ZeekContext:
    def __init__(self, database: sqlite3.Connection):
        self.database = database
        database.executescript("""
            CREATE TABLE connections (
                key TEXT, start_us INTEGER, end_us INTEGER, event TEXT
            );
            CREATE INDEX by_flow ON connections (key, start_us);
        """)
        self.stats = Counter()

    def add_batch(self, events):
        rows = []
        for event in events:
            identity = key_and_time(event)
            if event.sensor != "zeek" or event.event_type != "flow" or identity is None:
                continue
            duration = event.flow_duration_us
            if duration is None or not 0 <= duration <= 2**62:
                continue
            key, clock = identity
            if clock.first != clock.last:
                continue
            rows.append((key, clock.first, clock.first + int(duration),
                         json.dumps(asdict(event), default=datetime.isoformat, allow_nan=False)))
        with self.database:
            self.database.executemany("INSERT INTO connections VALUES (?, ?, ?, ?)", rows)
        self.stats["indexed_connections"] += len(rows)

    def candidates(self, sql, parameters):
        return [decode(row[0]) for row in self.database.execute(sql, parameters)]

    def enrich(self, incident):
        contexts = {}
        for item in incident.evidence:
            event = item.event
            if event.sensor != "suricata" or event.event_type != "alert":
                continue
            identity = key_and_time(event)
            if identity is None or event.observed_at is None:
                self.stats["alerts_missing_match_fields"] += 1
                continue
            key, clock = identity
            matches = self.candidates(
                "SELECT event FROM connections WHERE key = ? AND start_us <= ? AND end_us >= ? LIMIT 2",
                (key, clock.first, clock.last),
            )
            if len(matches) != 1:
                self.stats["alerts_ambiguous_context" if matches else "alerts_without_context"] += 1
                continue
            observation = matches[0]
            contexts[observation.event_id] = Evidence(observation, (), (), None)
            self.stats["alerts_with_zeek_context"] += 1
        if not contexts:
            return incident
        evidence = tuple(contexts.values())
        return replace(
            incident,
            event_ids=incident.event_ids + tuple(contexts),
            sensors=tuple(sorted(set(incident.sensors) | {"zeek"})),
            evidence=incident.evidence + evidence,
            grouping_reasons=incident.grouping_reasons + ("unique_zeek_flow_context_at_suricata_alert_time",),
            limitations=incident.limitations + ("zeek_flow_is_context_without_an_independent_alert",),
            data_quality=tuple(sorted(set(incident.data_quality) |
                                      {flag for item in evidence for flag in item.event.data_quality})),
        )

    def compare_batch(self, events):
        """Comparer les candidats uniques TCP/UDP à heure de début proche (1 ms)."""
        for event in events:
            if event.event_type != "flow":
                continue
            identity = key_and_time(event)
            if identity is None:
                self.stats["flow_comparison_missing_key_or_time"] += 1
                continue
            key, clock = identity
            if clock.first != clock.last:
                self.stats["flow_comparison_imprecise_start"] += 1
                continue
            matches = self.candidates(
                "SELECT event FROM connections WHERE key = ? AND start_us BETWEEN ? AND ? LIMIT 2",
                (key, clock.first - 1000, clock.first + 1000),
            )
            if len(matches) != 1:
                self.stats["flow_comparison_ambiguous" if matches else "flow_comparison_unmatched"] += 1
                continue
            zeek = matches[0]
            if (event.source_ip, event.source_port) != (zeek.source_ip, zeek.source_port):
                self.stats["flow_comparison_direction_disagreement"] += 1
                continue
            self.stats["flow_comparison_direction_aligned"] += 1
            for name in ("flow_duration_us", "forward_packets", "backward_packets", "packet_rate"):
                if name == "packet_rate":
                    left, right = (packet_rate(item.flow_duration_us, item.forward_packets, item.backward_packets)
                                   for item in (zeek, event))
                else:
                    left, right = getattr(zeek, name), getattr(event, name)
                status = "missing" if left is None or right is None else "equal" if left == right else "different"
                self.stats[f"{name}_{status}"] += 1
