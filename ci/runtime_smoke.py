"""Run library and native-extension probes in isolated subprocesses."""

import argparse
import json
import math
from pathlib import Path
import re
import subprocess
import sys
from tempfile import NamedTemporaryFile
from time import monotonic


PROBES = {
    "numpy": (("numpy._core._multiarray_umath",), "numeric"),
    "pandas": (("pandas._libs.algos",), "grouped"),
    "sklearn": (("sklearn.utils._openmp_helpers",), ""),
    "joblib": ((), ""),
    "langgraph.graph": ((), ""),
    "elasticsearch": ((), ""),
    "streamlit": ((), ""),
    "dotenv": ((), ""),
    "jupyterlab": ((), ""),
    "matplotlib": ((), ""),
    "seaborn": ((), ""),
    "pyarrow.parquet": (("pyarrow.lib", "pyarrow._parquet"), "parquet"),
    "psutil": ((), ""),
}

POLICY_MESSAGE = re.compile(
    r"application control|applocker|disabled by policy|"
    r"code integrity[^\r\n]*(?:block|policy)|contr[oô]le des applications|"
    r"0x(?:c0e90002|c0000428|c000036[1-4]|800704ec|800711c7)\b",
    re.IGNORECASE,
)
POLICY_CODES = {1260, 4551, 0xC0E90002, 0xC0000428, 0x800704EC, 0x800711C7}
POLICY_CODES.update(range(0xC0000361, 0xC0000365))

PROBE_CODE = r"""
import importlib
from importlib.machinery import ExtensionFileLoader
import io
from pathlib import Path
import sys

name, operation, *native = sys.argv[1:]
prefix = Path(sys.prefix).resolve()
module = importlib.import_module(name)
assert Path(module.__file__).resolve().is_relative_to(prefix), name
for name in native:
    extension = importlib.import_module(name)
    assert isinstance(extension.__spec__.loader, ExtensionFileLoader), name
    assert Path(extension.__file__).resolve().is_relative_to(prefix), name
if operation == "numeric":
    assert int((module.arange(4, dtype="int64") ** 2).sum()) == 14
elif operation == "grouped":
    frame = module.DataFrame({"key": ["a", "a", "b"], "value": [2, 3, 7]})
    assert frame.groupby("key")["value"].sum().to_dict() == {"a": 5, "b": 7}
elif operation == "parquet":
    import pyarrow as pa
    stream = io.BytesIO()
    module.write_table(pa.table({"n": [2, 5, 8]}), stream)
    stream.seek(0)
    assert module.ParquetFile(stream).read().to_pydict() == {"n": [2, 5, 8]}
print("SENTINEL_PROBE_OK")
"""


def policy_block(output, returncode=None):
    return bool(POLICY_MESSAGE.search(output)) or (
        returncode is not None and (returncode & 0xFFFFFFFF) in POLICY_CODES
    )


def output_text(value):
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    return value or ""


def run_probe(module, native, operation, work_dir):
    started = monotonic()
    result = {"module": module, "native_extensions": list(native), "check": operation or None}
    try:
        probe = subprocess.run(
            [sys.executable, "-I", "-B", "-c", PROBE_CODE, module, operation, *native],
            cwd=work_dir, capture_output=True, encoding="utf-8", errors="replace", timeout=90,
        )
        output = probe.stdout + probe.stderr
        if policy_block(output, probe.returncode):
            result.update(status="blocked", code="APPLICATION_CONTROL")
        elif probe.returncode:
            result.update(status="failed", code="IMPORT_OR_DATA_CHECK_FAILED")
        elif probe.stdout.splitlines()[-1:] == ["SENTINEL_PROBE_OK"]:
            result.update(status="passed", code="PROBE_VERIFIED")
        else:
            result.update(status="failed", code="PROBE_CONFIRMATION_MISSING")
    except subprocess.TimeoutExpired as error:
        output = output_text(error.stdout) + output_text(error.stderr)
        result.update(status="blocked", code="APPLICATION_CONTROL" if policy_block(output) else "PROBE_TIMEOUT")
    except OSError as error:
        output = str(error)
        result.update(
            status="blocked",
            code="APPLICATION_CONTROL" if policy_block(output, getattr(error, "winerror", None)) else "PROCESS_LAUNCH_FAILED",
        )
    result["duration_seconds"] = round(monotonic() - started, 3)
    return result


def publish(report, status, results):
    stream = NamedTemporaryFile(dir=report.parent, suffix=".tmp", delete=False)
    temporary = Path(stream.name)
    try:
        with stream:
            content = json.dumps({"status": status, "probes": list(results.values())}, indent=2)
            stream.write((content + "\n").encode("utf-8"))
        temporary.replace(report)
    finally:
        temporary.unlink(missing_ok=True)


def validate_report(report):
    probe_codes = {
        "unexecuted": {"PROBE_NOT_STARTED"},
        "running": {"PROBE_IN_PROGRESS"},
        "passed": {"PROBE_VERIFIED"},
        "failed": {"IMPORT_OR_DATA_CHECK_FAILED", "PROBE_CONFIRMATION_MISSING"},
        "blocked": {"APPLICATION_CONTROL", "PROBE_TIMEOUT", "PROCESS_LAUNCH_FAILED", "PROBE_INTERRUPTED_OR_INTERNAL_ERROR"},
    }
    probes = report["probes"]
    if not isinstance(probes, list) or len(probes) != len(PROBES):
        raise ValueError("Invalid runtime inventory")
    rebuilt = []
    for (module, (native, operation)), probe in zip(PROBES.items(), probes):
        status, code = probe["status"], probe["code"]
        if code not in probe_codes[status]:
            raise ValueError("Invalid runtime outcome")
        result = {"module": module, "status": status, "code": code}
        if status not in ("unexecuted", "running") and code != "PROBE_INTERRUPTED_OR_INTERNAL_ERROR":
            seconds = probe["duration_seconds"]
            if type(seconds) not in (int, float) or not math.isfinite(seconds) or seconds < 0:
                raise ValueError("Invalid probe duration")
            result.update(native_extensions=list(native), check=operation or None, duration_seconds=seconds)
        rebuilt.append(result)
    states = [probe["status"] for probe in rebuilt]
    unfinished = next((index for index, state in enumerate(states) if state != "passed"), len(states))
    gate = "passed"
    if unfinished < len(states):
        active = states[unfinished]
        if active == "unexecuted" or any(state != "unexecuted" for state in states[unfinished + 1:]):
            raise ValueError("Inconsistent runtime outcomes")
        gate = "running" if active == "running" else "failed"
    expected = {"status": gate, "probes": rebuilt}
    if report != expected:
        raise ValueError("Invalid runtime report")
    return expected


def run_gate(report, work_dir):
    results = {
        module: {"module": module, "status": "unexecuted", "code": "PROBE_NOT_STARTED"}
        for module in PROBES
    }
    for module, (native, operation) in PROBES.items():
        results[module].update(status="running", code="PROBE_IN_PROGRESS")
        publish(report, "running", results)
        try:
            result = run_probe(module, native, operation, work_dir)
        except (Exception, KeyboardInterrupt):
            result = {"module": module, "status": "blocked", "code": "PROBE_INTERRUPTED_OR_INTERNAL_ERROR"}
        results[module] = result
        print(f"{module}: {result['code']}", flush=True)
        if result["status"] != "passed":
            publish(report, "failed", results)
            return False
    publish(report, "passed", results)
    return True


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("report", type=Path)
    cli.add_argument("work_dir", type=Path)
    try:
        sys.exit(not run_gate(**vars(cli.parse_args())))
    except (Exception, KeyboardInterrupt):
        print("RUNTIME_EVIDENCE_WRITE_FAILED", file=sys.stderr)
        sys.exit(1)
