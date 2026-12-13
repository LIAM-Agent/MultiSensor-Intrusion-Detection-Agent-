"""Exercise the real offline sensor-to-SOC entry point with fixed synthetic logs."""
import hashlib
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory

sys.path.insert(0, str(Path(__file__).resolve().parent))
from dependencies import publish
from unit_tests import strict_json

CAPTURE_ID = "a" * 64
LOGS = ("zeek/conn.log", "suricata/eve.json")
EXPECTED = {
    "suricata_read": 3, "suricata_valid": 2, "invalid_json": 1, "zeek_valid": 1,
    "suricata_abstentions": 2, "ml_predictions": 0, "native_alerts": 1,
    "incidents": 1, "alert_count": 1, "priority": "medium", "sensors": ["suricata", "zeek"],
    "evidence": [["suricata", "suricata/eve.json", 1, "42", ["suricata"]],
                 ["zeek", "zeek/conn.log", 1, "fixture-uid", []]],
}


def sha(value):
    return hashlib.sha256(value).hexdigest()


def identifier(parts):
    return sha(repr(parts).encode("utf-8"))


def encoded(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")


def fixture(root):
    zeek = {"ts": 1764493200.000001, "uid": "fixture-uid", "duration": 2,
            "id.orig_h": "192.0.2.1", "id.orig_p": 12345,
            "id.resp_h": "192.0.2.2", "id.resp_p": 443, "proto": "tcp",
            "orig_pkts": 4, "resp_pkts": 2}
    alert = {"event_type": "alert", "timestamp": "2025-11-30T09:00:01.000001Z",
             "flow_id": 42, "src_ip": "192.0.2.1", "src_port": 12345,
             "dest_ip": "192.0.2.2", "dest_port": 443, "proto": "TCP",
             "alert": {"signature": "Synthetic acceptance fixture", "severity": 2}}
    flow = dict(alert, event_type="flow", flow={
        "start": "2025-11-30T09:00:00.000001Z", "end": "2025-11-30T09:00:02.000001Z",
        "pkts_toserver": 4, "pkts_toclient": 3,
    })
    data = (encoded(zeek) + b"\n", b"\n".join((encoded(alert), b'{"invalid"', encoded(flow))) + b"\n")
    for name, content in zip(LOGS, data, strict=True):
        path = root / name
        path.parent.mkdir()
        path.write_bytes(content)
    (root / "replay.json").write_bytes(encoded({
        "capture_sha256": CAPTURE_ID, "logs": {name: sha(value) for name, value in zip(LOGS, data, strict=True)},
    }))


def inspect(root, output, metrics):
    [incident] = strict_json((output / "incidents.json").read_bytes())["incidents"]
    eve = metrics["suricata"]
    evidence = []
    for row in incident["evidence"]:
        event = row["event"]
        source = event["provenance"]
        path = Path(source["path"]).relative_to(root).as_posix()
        evidence.append([event["sensor"], path, source["line"], source["native_id"],
                         [signal["origin"] for signal in row["signals"]]])
    result = {
        "suricata_read": eve["read"], "suricata_valid": eve["valid"],
        "invalid_json": eve["rejection_reasons"]["invalid_json"],
        "zeek_valid": metrics["zeek"]["valid"], "suricata_abstentions": eve["abstentions"],
        "ml_predictions": eve["predictions"] + metrics["zeek"]["predictions"],
        "native_alerts": eve["native_alerts"], "incidents": eve["incidents"],
        "alert_count": incident["alert_count"], "priority": incident["priority"],
        "sensors": incident["sensors"], "evidence": evidence,
    }
    event_id = identifier(("suricata", CAPTURE_ID, str((root / LOGS[1]).resolve()), 1))
    signal_id = identifier((event_id, "suricata", None, None))
    expected_id = identifier((CAPTURE_ID, (signal_id,)))
    markdown = (output / "incidents.md").read_text(encoding="utf-8")
    if (result != EXPECTED or eve["rejected"] != 1 or incident["incident_id"] != expected_id
            or incident["signal_ids"] != [signal_id] or f"## Incident {expected_id}" not in markdown
            or "### Preuves" not in markdown):
        raise ValueError("Offline fixture contract differs")
    return result


def passed_report():
    return {"status": "passed", "code": "OFFLINE_FIXTURE_VERIFIED", "repetitions": 2,
            "semantic_sha256": sha(encoded(EXPECTED)), "result": EXPECTED}


def run(private):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    from config import Settings
    from sensor_day6 import run as run_pipeline

    with TemporaryDirectory(dir=private, prefix="sensor-fixture-") as work:
        root = Path(work)
        fixture(root)
        results = []
        for index in (1, 2):
            output = root / f"result-{index}"
            result = run_pipeline(root, output, Settings(root, output, 60))
            results.append(inspect(root, output, result))
        if results[0] != results[1]:
            raise ValueError("Offline fixture diverged")
    return passed_report()


if __name__ == "__main__":
    try:
        private, report = map(Path, sys.argv[1:])
        try:
            result = run(private)
        except (Exception, KeyboardInterrupt) as error:
            publish(report, {"status": "failed", "code": (
                "OFFLINE_FIXTURE_INTERRUPTED" if isinstance(error, KeyboardInterrupt) else "OFFLINE_FIXTURE_FAILED"
            )})
            raise
        publish(report, result)
    except (Exception, KeyboardInterrupt):
        print("OFFLINE_FIXTURE_FAILED_OR_UNAVAILABLE", file=sys.stderr)
        sys.exit(1)
