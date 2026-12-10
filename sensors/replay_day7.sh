#!/usr/bin/env bash
# Rejeu strictement hors ligne. Variante de sensibilité des checksums.
set -euo pipefail
export TZ=UTC LC_ALL=C
if (( $# != 2 )); then
    echo 'Usage: bash sensors/replay_day7.sh BASELINE_REPLAY NEW_OUTPUT_DIRECTORY' >&2
    exit 2
fi
base=$(realpath -- "$1")
out=$(realpath -m -- "$2")
mkdir -p -- "$(dirname -- "$out")"
mkdir -- "$out"
python3 - "$base" "$out" <<'PY'
import json
from pathlib import Path
import sys
import yaml

base, out = map(Path, sys.argv[1:])
config = yaml.safe_load((base / "suricata-effective.yaml").read_text())
config["default-log-dir"] = str(out)
detect = config.get("detect", {})
if detect.get("sgh-mpm-caching"):
    cache = out / "sgh-cache"
    cache.mkdir()
    detect["sgh-mpm-caching-path"] = str(cache)
(out / "suricata-effective.yaml").write_text("%YAML 1.1\n---\n" + yaml.safe_dump(config, sort_keys=False))
manifest = json.loads((base / "replay.json").read_text())
print(manifest["capture_used"], manifest["capture_sha256"], manifest["rules"],
      manifest["rules_sha256"], manifest["suricata_rules_loaded"], sep="\n")
(out / "input.json").write_text(json.dumps({key: manifest[key] for key in
    ("capture_used", "capture_sha256", "rules", "rules_sha256", "suricata_rules_loaded")}))
PY
readarray -t inputs < <(python3 -c 'import json,sys; print(*json.load(open(sys.argv[1])).values(),sep="\n")' "$out/input.json")
capture=${inputs[0]}
rules=${inputs[2]}
read -r capture_sha _ < <(sha256sum < "$capture")
read -r rules_sha _ < <(sha256sum < "$rules")
[[ "$capture_sha" == "${inputs[1]}" && "$rules_sha" == "${inputs[3]}" ]]
suricata -V | tee "$out/suricata-version.txt"
suricata -T -v --init-errors-fatal -k none -c "$out/suricata-effective.yaml" -S "$rules" -l "$out" 2>&1 | tee "$out/rules-check.txt"
grep -F "${inputs[4]} rules successfully loaded, 0 rules failed, 0 rules skipped" "$out/rules-check.txt"
start=$(date +%s%N)
suricata -v --init-errors-fatal --runmode single -k none -c "$out/suricata-effective.yaml" -S "$rules" -r "$capture" -l "$out" 2>&1 | tee "$out/replay.txt"
end=$(date +%s%N)
grep -F "${inputs[4]} rules successfully loaded, 0 rules failed, 0 rules skipped" "$out/replay.txt"
python3 - "$base" "$out" "$start" "$end" <<'PY'
from collections import Counter
import hashlib
import json
from pathlib import Path
import re
import sys
base, out = map(Path, sys.argv[1:3])
metadata = json.loads((out / "input.json").read_text())
def digest(path):
    with Path(path).open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()
assert digest(metadata["capture_used"]) == metadata["capture_sha256"]
assert digest(metadata["rules"]) == metadata["rules_sha256"]
with (out / "eve.json").open() as f:
    counts = Counter(json.loads(line)["event_type"] for line in f)
packets = int(re.search(r"read 1 file, (\d+) packets", (out / "replay.txt").read_text())[1])
assert packets == json.loads((base / "replay.json").read_text())["temporal_selection"]["excerpt_packets"]
metadata.update(mode="offline_-k_none", eve_counts=dict(counts), packets=packets,
                baseline=str(base), elapsed_seconds=(int(sys.argv[4])-int(sys.argv[3]))/1e9,
                eve_sha256=digest(out / "eve.json"))
(out / "replay.json").write_text(json.dumps(metadata, indent=2) + "\n")
print(json.dumps(metadata, indent=2))
PY
