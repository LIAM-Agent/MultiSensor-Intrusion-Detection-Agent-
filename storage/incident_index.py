"""Projection portable pour une future indexation et références vers les journaux."""

import hashlib
import json


SCHEMA_VERSION = "1.0"


def stable_id(*parts):
    return hashlib.sha256(json.dumps(parts, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def project(incident, log_hashes, classes, pointer):
    proofs = []
    counts = {}
    for evidence in incident.evidence:
        event = evidence.event
        origin = event.provenance
        fingerprint = log_hashes[event.sensor]
        alert_type = classes.get(origin.line) if event.sensor == "suricata" else None
        if alert_type:
            counts[alert_type] = counts.get(alert_type, 0) + len(evidence.signals)
        proofs.append({
            "proof_id": stable_id(incident.capture_id, event.sensor, fingerprint, origin.line),
            "sensor": event.sensor, "path": origin.path, "line": origin.line, "log_sha256": fingerprint,
            "native_id": origin.native_id, "event_type": event.event_type, "classification": alert_type,
            "signal_count": len(evidence.signals), "abstention": evidence.abstention.reason
            if evidence.abstention else None,
        })
    identifier = stable_id("incident-v1", incident.capture_id,
                           sorted(row["proof_id"] for row in proofs if row["signal_count"]))
    timestamp = incident.timestamp_start
    document = {
        "schema_version": SCHEMA_VERSION, "incident_id": identifier, "capture_id": incident.capture_id,
        "timestamp": timestamp.isoformat() if timestamp and timestamp.utcoffset() is not None else None,
        "timestamp_source": timestamp.isoformat() if timestamp else None,
        "timestamp_precision": incident.timestamp_precision, "clock_domain": incident.clock_domain,
        "sensors": list(incident.sensors), "signatures": list(incident.suricata_signatures),
        "priority": incident.priority, "alert_count": incident.alert_count,
        "data_quality": list(incident.data_quality), "diagnostics": counts,
        "ml_status": ("scored" if any(e.predictions for e in incident.evidence)
                      else "abstained" if any(e.abstention for e in incident.evidence)
                      else "not_applicable"),
        "validation_status": incident.validation_status, "closure_reason": incident.closure_reason,
        "proofs_ref": {**pointer, "count": len(proofs)},
    }
    return document, [{"incident_id": identifier, **row} for row in proofs]
