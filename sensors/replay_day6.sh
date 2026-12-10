#!/usr/bin/env bash
# Offline only. Input captures and rules are never written by the script.
set -euo pipefail
export LC_ALL=C TZ=UTC

if (( $# < 3 || $# > 6 )); then
    echo 'Usage: bash sensors/replay_day6.sh CAPTURE OUT_DIR RULES [FIRST-LAST|-] [SURICATA_CONFIG] [EXISTING_ZEEK_DIR]' >&2
    exit 2
fi
[[ -s "$1" && -f "$1" && -s "$3" && -f "$3" ]] || {
    echo 'Missing or empty PCAP/rules file.' >&2; exit 2;
}
capture=$(realpath -- "$1")
out=$(realpath -m -- "$2")
rules=$(realpath -- "$3")
range=${4:-}
if [[ "$range" == "-" ]]; then
    range=""
fi
config=${5:-/etc/suricata/suricata.yaml}
existing_zeek=${6:-}
[[ ! -e "$out" && -r "$config" ]] || {
    echo 'Use a new output directory and a readable Suricata configuration.' >&2; exit 2;
}
export PATH="/opt/zeek/bin:$PATH"
command -v zeek suricata python3 >/dev/null
python3 -c 'import yaml'
if [[ -n "$range" ]]; then
    [[ "$range" =~ ^[1-9][0-9]{0,8}-[1-9][0-9]{0,8}$ ]] &&
        (( ${range%-*} <= ${range#*-} )) || { echo 'Invalid packet range.' >&2; exit 2; }
    command -v editcap >/dev/null
fi

mkdir -p -- "$(dirname -- "$out")"
mkdir -- "$out"
mkdir -- "$out/zeek" "$out/suricata"
input="$capture"
if [[ -n "$range" ]]; then
    input="$out/excerpt.pcapng"
    editcap -r "$capture" "$input" "$range"
fi
read -r capture_hash _ < <(sha256sum < "$input")
original_hash=$capture_hash
if [[ "$input" != "$capture" ]]; then
    read -r original_hash _ < <(sha256sum < "$capture")
fi
read -r rules_hash _ < <(sha256sum < "$rules")
if [[ -n "$existing_zeek" ]]; then
    python3 - "$existing_zeek" "$out/zeek" "$capture_hash" <<'PY'
import json
from pathlib import Path
import shutil
import sys

source, destination = map(Path, sys.argv[1:3])
audit = json.loads((source / "audit.json").read_text())
if audit["capture_id"] != sys.argv[3] or not (source / "conn.log").is_file():
    raise SystemExit("Existing Zeek logs do not identify the replay capture.")
for path in source.glob("*.log"):
    shutil.copyfile(path, destination / path.name)
PY
fi
zeek --version > "$out/zeek-version.txt" 2>&1
suricata -V > "$out/suricata-version.txt" 2>&1

# Keep the distribution's stream/flow/detection settings and select the two EVE outputs.
python3 - "$config" "$out/suricata-effective.yaml" "$rules" <<'PY'
from pathlib import Path
import os
import sys
import yaml

base = yaml.safe_load(Path(sys.argv[1]).read_text())
if "include" in base:
    raise SystemExit("Use a standalone base configuration so relative includes are not relocated.")
profile = Path(sys.argv[1]).resolve().parent
destination = Path(sys.argv[2])
base["default-rule-path"] = str(Path(sys.argv[3]).resolve().parent)
base["default-log-dir"] = str(destination.parent / "suricata")
detect = base.get("detect", {})
if detect.get("sgh-mpm-caching"):
    cache = destination.parent / "sgh-cache"
    cache.mkdir()
    detect["sgh-mpm-caching-path"] = str(cache)
for name, filename in (("classification-file", "classification.config"),
                       ("reference-config-file", "reference.config"),
                       ("threshold-file", "threshold.config")):
    configured = Path(base.get(name) or f"/etc/suricata/{filename}")
    local = profile / configured.name
    if not os.access(configured, os.R_OK) and local.is_file():
        base[name] = str(local)
outputs = [item for item in base.get("outputs", []) if set(item) & {"fast", "stats"}]
base["outputs"] = [{"eve-log": {"enabled": True, "filetype": "regular",
                                "filename": "eve.json", "types": ["alert", "flow"]}}, *outputs]
destination.write_text("%YAML 1.1\n---\n" + yaml.safe_dump(base, sort_keys=False))
PY

suricata -T -v --init-errors-fatal -c "$out/suricata-effective.yaml" -S "$rules" \
    -l "$out/suricata" 2>&1 | tee "$out/rules-check.txt"
grep -Eq '[1-9][0-9]* rules? successfully loaded' "$out/rules-check.txt" || {
    echo 'Could not verify a positive rule count; inspect rules-check.txt.' >&2; exit 1;
}
zeek_started=$(date +%s%N)
zeek_timer=()
suricata_timer=()
if [[ "${IDS_REPLAY_RSS:-0}" == 1 ]]; then
    zeek_timer=(/usr/bin/time -f '%M' -o "$out/zeek-peak-rss-kib.txt")
    suricata_timer=(/usr/bin/time -f '%M' -o "$out/suricata-peak-rss-kib.txt")
fi
if [[ -z "$existing_zeek" ]]; then
    (
        cd -- "$out/zeek"
        "${zeek_timer[@]}" zeek -r "$input" LogAscii::use_json=T
    )
fi
zeek_ended=$(date +%s%N)
suricata_started=$(date +%s%N)
"${suricata_timer[@]}" suricata -v --init-errors-fatal --runmode single -c "$out/suricata-effective.yaml" \
    -S "$rules" -r "$input" -l "$out/suricata" 2>&1 | tee "$out/replay-suricata.txt"
suricata_ended=$(date +%s%N)
grep -Eq '[1-9][0-9]* rules? successfully loaded' "$out/replay-suricata.txt" || {
    echo 'Could not verify the rules loaded during replay.' >&2; exit 1;
}

python3 - "$out" "$capture" "$input" "$original_hash" "$capture_hash" "$range" "$rules" "$rules_hash" \
    "$zeek_started" "$zeek_ended" "$suricata_started" "$suricata_ended" "$existing_zeek" <<'PY'
from collections import Counter
import hashlib
import json
from pathlib import Path
import re
import sys
import yaml

out = Path(sys.argv[1])
capture, input_path, original_hash, capture_hash, packet_range, rules, rules_hash = sys.argv[2:9]
zeek_started, zeek_ended, suricata_started, suricata_ended = map(int, sys.argv[9:13])
existing_zeek = sys.argv[13] or None
def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()

logs = {name: digest(out / name) for name in ("zeek/conn.log", "suricata/eve.json")}
for path in [*(out / "zeek").glob("*.log"), *(out / "suricata").glob("*.log")]:
    logs[path.relative_to(out).as_posix()] = digest(path)
with (out / "suricata/eve.json").open() as stream:
    counts = Counter(json.loads(line)["event_type"] for line in stream if line.strip())
if not counts["flow"]:
    raise SystemExit("EVE contains no flow events; verify the PCAP and replay logs.")
if digest(Path(input_path)) != capture_hash or digest(Path(rules)) != rules_hash:
    raise SystemExit("The input capture or rules changed during replay.")
loaded = re.search(r"(\d+) rules? successfully loaded", (out / "replay-suricata.txt").read_text())
data = {
    "original_capture": capture, "original_sha256": original_hash,
    "capture_used": input_path, "capture_sha256": capture_hash,
    "packet_range": packet_range or None, "rules": rules, "rules_sha256": rules_hash,
    "suricata_rules_loaded": int(loaded[1]),
    "suricata_config_sha256": digest(out / "suricata-effective.yaml"),
    "zeek_version": (out / "zeek-version.txt").read_text().strip(),
    "suricata_version": (out / "suricata-version.txt").read_text().strip(),
    "logs": logs, "eve_counts": {"flow": counts["flow"], "alert": counts["alert"]},
    "home_net": yaml.safe_load((out / "suricata-effective.yaml").read_text())["vars"]["address-groups"]["HOME_NET"],
    "zeek_logs_reused_from": existing_zeek,
    "replay_seconds": {"zeek": None if existing_zeek else (zeek_ended - zeek_started) / 1e9,
                       "suricata": (suricata_ended - suricata_started) / 1e9},
}
selection_manifest = Path(capture).with_suffix(".json")
if not packet_range and selection_manifest.is_file():
    selection = json.loads(selection_manifest.read_text(encoding="utf-8"))
    if selection.get("excerpt_sha256") != capture_hash:
        raise SystemExit("The temporal extraction manifest does not identify this capture.")
    data["temporal_selection"] = selection
    data["original_capture"] = selection["source"]
    data["original_sha256"] = selection["source_sha256"]
(out / "replay.json").write_text(json.dumps(data, indent=2) + "\n")
PY
printf 'Replay complete: %s\n' "$out/replay.json"
