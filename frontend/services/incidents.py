"""Adapter les rapports SOC et les archives versionnées à la consultation locale."""

from collections import Counter, defaultdict
from datetime import datetime
import gzip
import ipaddress
import json

from frontend.services.catalog import read_json
from sensors.diagnostics import CHECKSUM_SIGNATURE
from storage.elastic_index import ndjson, project_dataset


def original_report(path, alert_classes=None):
    rows = []
    for incident in read_json(path)["incidents"]:
        evidence = []
        for proof in incident["evidence"]:
            event = proof["event"]
            provenance = event["provenance"]
            if event["sensor"] == "suricata" and event["event_type"] == "alert":
                signature = event.get("signature") or ""
                checksum = (alert_classes.get(str(provenance["line"])) == "checksum_diagnostic"
                            if alert_classes is not None else bool(CHECKSUM_SIGNATURE.fullmatch(signature)))
            else:
                checksum = False
            evidence.append({
                "sensor": event["sensor"], "event_type": event["event_type"],
                "signature": event.get("signature"), "severity": event.get("severity"),
                "source_ip": event.get("source_ip"), "destination_ip": event.get("destination_ip"),
                "protocol": event.get("protocol"), "timestamp": event["observed_at"] or event["timestamp_start"],
                "native_id": provenance["native_id"], "path": provenance["path"], "line": provenance["line"],
                "checksum": checksum, "abstention": (proof.get("abstention") or {}).get("reason"),
                "duration_us": event.get("flow_duration_us"), "forward_packets": event.get("forward_packets"),
                "backward_packets": event.get("backward_packets"), "signal_count": len(proof["signals"]),
            })
        status = ("scored" if any(proof["predictions"] for proof in incident["evidence"])
                  else "abstained" if any(proof["abstention"] for proof in incident["evidence"])
                  else "not_applicable")
        rows.append({**{k: incident[k] for k in ("incident_id", "capture_id", "timestamp_start",
                     "timestamp_end", "clock_domain", "sensors", "priority", "protocols", "alert_count",
                     "summary", "validation_status", "verification_checks", "closure_reason")},
                     "signatures": incident["suricata_signatures"], "ml_status": status,
                     "evidence": evidence})
    return rows


def indexed_report(archive):
    incident_file = archive.with_suffix(".incidents.ndjson")
    proof_file = archive.with_suffix(".proofs.ndjson")
    result = project_dataset(ndjson(incident_file), list(ndjson(proof_file)), proof_file.name)
    grouped = defaultdict(list)
    for proof in result["preuves"]:
        grouped[proof["incident_id"]].append({
            **proof, "signature": proof.get("signatures") if isinstance(proof.get("signatures"), str) else None,
            "protocol": proof.get("protocols"), "checksum": proof.get("classification") == "checksum_diagnostic",
        })
    return [{**doc, "timestamp_start": doc["timestamp"], "timestamp_end": None,
             "summary": None, "verification_checks": [], "evidence": grouped[doc["incident_id"]]}
            for doc in result["incidents"]]


def load_incidents(analysis):
    if analysis.snapshot:
        with gzip.open(analysis.report, "rt", encoding="utf-8") as stream:
            return json.load(stream)
    if analysis.archive:
        return indexed_report(analysis.archive)
    inventory = analysis.metrics.with_name("native-alert-lines.json")
    classes = read_json(inventory) if analysis.id == "day9" and inventory.is_file() else None
    return original_report(analysis.report, classes)


def values(row, key):
    return {proof[key] for proof in row["evidence"] if proof.get(key) is not None}


def native(proof):
    return proof["sensor"] == "suricata" and proof["event_type"] == "alert"


def charts(rows):
    summary = {key: Counter() for key in ("signature", "severity", "protocol", "timeline")}
    for row in rows:
        stamp = row.get("timestamp_start")
        if stamp:
            summary["timeline"][stamp[:16].replace("T", " ")] += 1
        for proof in row["evidence"]:
            if not native(proof):
                continue
            for key in ("signature", "severity", "protocol"):
                if proof.get(key) is not None:
                    summary[key][str(proof[key])] += 1
    if not summary["protocol"]:
        summary["protocol"].update(proto for row in rows for proto in row["protocols"])
    return summary


def parse_address(text):
    return str(ipaddress.ip_address(text.strip())) if text.strip() else None


def filter_incidents(rows, *, capture=None, start=None, end=None, severity=None, signature=None,
                     source=None, destination=None, protocol=None, sensor=None, checksum=None, ml=None):
    selected = []
    source, destination = parse_address(source or ""), parse_address(destination or "")
    for row in rows:
        day = (datetime.fromisoformat(row["timestamp_start"]).replace(tzinfo=None)
               if row.get("timestamp_start") else None)
        if capture and row["capture_id"] != capture:
            continue
        if (start and (day is None or day < start)) or (end and (day is None or day > end)):
            continue
        if severity is not None and severity not in values(row, "severity"):
            continue
        if signature and signature not in row["signatures"]:
            continue
        if source and source not in values(row, "source_ip"):
            continue
        if destination and destination not in values(row, "destination_ip"):
            continue
        if protocol and protocol not in row["protocols"]:
            continue
        if sensor and sensor not in row["sensors"]:
            continue
        if checksum is not None and any(p["checksum"] for p in row["evidence"]) != checksum:
            continue
        if ml and row["ml_status"] != ml:
            continue
        selected.append(row)
    return selected
