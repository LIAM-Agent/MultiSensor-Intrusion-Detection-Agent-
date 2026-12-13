"""Resolve and verify Linux wheels. Publish only validated dependency evidence."""

import argparse
import hashlib
import importlib.metadata
import json
import os
from pathlib import Path
import platform
import re
import site
import stat
import struct
import subprocess
import sys
from tempfile import NamedTemporaryFile, mkdtemp
from urllib.parse import urlsplit


PYTHON = "3.11.18"
NAME = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*")
VERSION = re.compile(r"[0-9]+(?:\.[0-9]+)*(?:(?:a|b|rc)[0-9]+)?(?:\.post[0-9]+)?(?:\.dev[0-9]+)?")
WHEEL = re.compile(r"[A-Za-z0-9_.]+-[A-Za-z0-9_.]+(?:-[0-9][A-Za-z0-9_]*)?(?:-[A-Za-z0-9_.]+){3}\.whl")
SHA256 = re.compile(r"[0-9a-f]{64}")
RUNNER = {
    "implementation": "cpython", "python": PYTHON, "platform": "linux",
    "architecture": "x86_64", "isolated_venv": True,
}
# Each value is the furthest durable dependency proof reachable at that stage.
DEPENDENCY_STAGES = {
    "ENVIRONMENT": 1, "PIP_CONFIGURATION": 1, "DIRECT_REQUIREMENTS": 1,
    "RESOLVER_PROCESS": 1, "RESOLVER_REPORT": 1,
    "LOCK_EVIDENCE": 2, "LOCK_PREFLIGHT": 1, "WHEEL_STAGING": 2, "INSTALL_PROCESS": 2, "INSTALL_REPORT": 2,
    "INSTALLED_METADATA": 2, "PIP_CHECK": 2, "INSTALL_EVIDENCE": 3,
}


class ReportFailure(ValueError):
    """A confirmed report or lock failure with a fixed diagnostic code."""

    def __init__(self, code):
        super().__init__(code)
        self.code = code


REPORT_SCHEMA_INVALID = "INSTALL_REPORT_SCHEMA_INVALID"
INSTALL_REPORT_CODES = {
    "INSTALL_REPORT_READ_FAILED", "INSTALL_REPORT_JSON_INVALID", REPORT_SCHEMA_INVALID,
    "INSTALL_REPORT_EXTRAS_REJECTED", "INSTALL_REPORT_GRAPH_MISMATCH", "INSTALL_LOCK_INTEGRITY_FAILED",
}

LOCK = "linux-x86_64-py311.lock"
ARTIFACT_FILES = (
    "runner.json", "dependency-plan.json", LOCK, "dependency-install.json",
    "dependency-status.json", "runtime-smoke.json", "unit-results.json",
)


def publish_bytes(path, content):
    stream = NamedTemporaryFile(dir=path.parent, suffix=".tmp", delete=False)
    temporary = Path(stream.name)
    try:
        with stream:
            stream.write(content)
        temporary.replace(path)
    finally:
        temporary.unlink(missing_ok=True)


def json_bytes(payload):
    return (json.dumps(payload, indent=2, allow_nan=False) + "\n").encode("utf-8")


def publish(path, payload):
    publish_bytes(path, json_bytes(payload))


def evidence_directories(raw, out):
    if raw.resolve() != raw or out.resolve() != out:
        raise ValueError("Evidence directories must have canonical paths")
    if raw.is_relative_to(out) or out.is_relative_to(raw) or (raw.exists() and out.exists() and raw.samefile(out)):
        raise ValueError("Private and publication directories must be disjoint")
    if any(not directory.is_dir() or any(directory.iterdir()) for directory in (raw, out)):
        raise ValueError("Expected two fresh evidence directories")
    return raw, out


def read_pins(path, canonicalize_name):
    pins = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        match = re.fullmatch(r"([\w.-]+)==([0-9]+(?:\.[0-9]+)+)", line)
        if match is None:
            raise ValueError("Expected exact numeric version pins")
        name, version = match.groups()
        name = canonicalize_name(name)
        if len(name) > 200 or not NAME.fullmatch(name) or name in pins:
            raise ValueError("Invalid or duplicate requirement name")
        pins[name] = version
    if len(pins) != 13:
        raise ValueError("Expected 13 direct pins")
    return pins


def report_field(document, key):
    if not isinstance(document, dict) or key not in document:
        raise ReportFailure(REPORT_SCHEMA_INVALID)
    return document[key]


def verify_report(report, supported_tags, canonicalize_name, parse_wheel, specifier_set, *, locked_reinstall=False):
    from pip._vendor.packaging.specifiers import InvalidSpecifier
    from pip._vendor.packaging.utils import InvalidWheelFilename
    from pip._vendor.packaging.version import InvalidVersion

    environment = report_field(report, "environment")
    if (
        report_field(environment, "sys_platform"), report_field(environment, "platform_machine"),
        report_field(environment, "implementation_name"), report_field(environment, "python_full_version"),
    ) != ("linux", "x86_64", "cpython", PYTHON):
        raise ReportFailure(REPORT_SCHEMA_INVALID)
    selected, requested = {}, {}
    install = report_field(report, "install")
    try:
        items = iter(install)
    except TypeError as error:
        raise ReportFailure(REPORT_SCHEMA_INVALID) from error

    for item in items:
        metadata, download = report_field(item, "metadata"), report_field(item, "download_info")
        original_name, version = report_field(metadata, "name"), report_field(metadata, "version")
        if (
            not isinstance(original_name, str) or not re.fullmatch(r"[A-Za-z0-9]+(?:[-_.]+[A-Za-z0-9]+)*", original_name)
            or len(original_name) > 200 or not isinstance(version, str)
            or len(version) > 64 or not VERSION.fullmatch(version)
        ):
            raise ReportFailure(REPORT_SCHEMA_INVALID)
        name = canonicalize_name(original_name)
        if name in selected or report_field(item, "is_yanked") is not False or report_field(item, "is_direct") is not False:
            raise ReportFailure(REPORT_SCHEMA_INVALID)
        if not locked_reinstall and item.get("requested_extras"):
            raise ReportFailure("INSTALL_REPORT_EXTRAS_REJECTED")
        if locked_reinstall and "requested_extras" in item:
            # Pip can merge a dependency's extras into the explicit, plain lock entry.
            extras = item["requested_extras"]
            if item.get("requested") is not True or not isinstance(extras, list) or any(
                not isinstance(extra, str) or not re.fullmatch(r"[A-Za-z0-9]+(?:[-_.]+[A-Za-z0-9]+)*", extra)
                for extra in extras
            ):
                raise ReportFailure("INSTALL_REPORT_EXTRAS_REJECTED")
        explicitly_requested = report_field(item, "requested")
        if type(explicitly_requested) is not bool:
            raise ReportFailure(REPORT_SCHEMA_INVALID)
        address = report_field(download, "url")
        if not isinstance(address, str):
            raise ReportFailure(REPORT_SCHEMA_INVALID)
        # urlsplit does not expose a dedicated malformed-input exception.
        url = urlsplit(address)
        if (url.scheme, url.netloc) != ("https", "files.pythonhosted.org") or "?" in address or "#" in address:
            raise ReportFailure(REPORT_SCHEMA_INVALID)
        wheel = url.path.rsplit("/", 1)[-1]
        if len(wheel) > 255 or not WHEEL.fullmatch(wheel):
            raise ReportFailure(REPORT_SCHEMA_INVALID)
        try:
            wheel_name, wheel_version, _, tags = parse_wheel(wheel)
        except (InvalidWheelFilename, InvalidVersion) as error:
            raise ReportFailure(REPORT_SCHEMA_INVALID) from error
        if wheel_name != name or str(wheel_version) != version or not tags & supported_tags:
            raise ReportFailure(REPORT_SCHEMA_INVALID)
        requires_python = metadata.get("requires_python") or ""
        if not isinstance(requires_python, str):
            raise ReportFailure(REPORT_SCHEMA_INVALID)
        try:
            supported_python = specifier_set(requires_python)
        except InvalidSpecifier as error:
            raise ReportFailure(REPORT_SCHEMA_INVALID) from error
        if PYTHON not in supported_python:
            raise ReportFailure(REPORT_SCHEMA_INVALID)
        archive = report_field(download, "archive_info")
        digest = report_field(report_field(archive, "hashes"), "sha256")
        if not isinstance(digest, str) or not SHA256.fullmatch(digest):
            raise ReportFailure(REPORT_SCHEMA_INVALID)
        selected[name] = (version, wheel, digest)
        if explicitly_requested:
            requested[name] = version
    return selected, requested


def verify_environment(venv):
    import pip

    if (
        sys.implementation.name != "cpython" or ".".join(map(str, sys.version_info[:3])) != PYTHON
        or sys.platform != "linux" or platform.machine() != "x86_64" or struct.calcsize("P") != 8
        or Path(sys.prefix).resolve() != venv.resolve() or sys.prefix == sys.base_prefix
        or site.ENABLE_USER_SITE is not False
        or not Path(pip.__file__).resolve().is_relative_to(venv.resolve())
    ):
        raise RuntimeError("Unexpected interpreter")
    config = (venv / "pyvenv.cfg").read_text(encoding="utf-8").splitlines()
    if "include-system-site-packages = false" not in config:
        raise RuntimeError("System site packages are enabled")


def pip_run(*args):
    return subprocess.run(
        [sys.executable, "-I", "-B", "-m", "pip", "--isolated",
         "--disable-pip-version-check", "--no-cache-dir", *args],
        env={**os.environ, "PIP_CONFIG_FILE": os.devnull},
        capture_output=True, text=True, encoding="utf-8", errors="replace", check=True, timeout=300,
    )


def graph_evidence(graph, pins, lock_digest):
    return {
        "status": "verified",
        "direct_count": len(pins),
        "transitive_count": len(graph) - len(pins),
        "lock_sha256": lock_digest,
        "packages": [
            {"name": name, "version": version, "wheel": wheel, "sha256": digest, "direct": name in pins}
            for name, (version, wheel, digest) in sorted(graph.items())
        ],
    }


def lock_bytes(graph):
    return "".join(
        f"{name}=={version} --hash=sha256:{digest}\n"
        for name, (version, _, digest) in sorted(graph.items())
    ).encode("ascii")


def rebuild_graph(report, pins):
    graph = {}
    for item in report["packages"]:
        name, version, wheel, digest = (item[key] for key in ("name", "version", "wheel", "sha256"))
        if (
            len(name) > 200 or not NAME.fullmatch(name) or name in graph
            or len(version) > 64 or not VERSION.fullmatch(version)
            or len(wheel) > 255 or not WHEEL.fullmatch(wheel)
            or not SHA256.fullmatch(digest)
        ):
            raise ValueError("Invalid artifact graph")
        wheel_name = wheel.split("-", 1)[0]
        if re.sub(r"[-_.]+", "-", wheel_name).lower() != name:
            raise ValueError("Artifact wheel does not match its package")
        graph[name] = (version, wheel, digest)
    if any(name not in graph or graph[name][0] != version for name, version in pins.items()):
        raise ValueError("Artifact graph does not contain the direct pins")
    lock = lock_bytes(graph)
    return graph_evidence(graph, pins, hashlib.sha256(lock).hexdigest()), lock


def read_evidence(path, limit=1024 * 1024):
    try:
        before = path.lstat()
    except FileNotFoundError:
        return None
    if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1 or before.st_size > limit:
        raise ValueError("Unsafe evidence file")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
    with os.fdopen(os.open(path, flags), "rb") as stream:
        opened = os.fstat(stream.fileno())
        if not os.path.samestat(before, opened) or opened.st_nlink != 1:
            raise ValueError("Evidence file changed before reading")
        content = stream.read(limit + 1)
        after = os.fstat(stream.fileno())
    if (
        (after.st_size, after.st_mtime_ns, after.st_ctime_ns)
        != (opened.st_size, opened.st_mtime_ns, opened.st_ctime_ns)
        or len(content) != opened.st_size or len(content) > limit
    ):
        raise ValueError("Evidence changed during reading")
    return content


def check_artifact_consistency(documents, lock_present, dependency_outcome, smoke_outcome, unit_outcome, finalized):
    dependency = documents.get("dependency-status.json")
    smoke = documents.get("runtime-smoke.json")
    units = documents.get("unit-results.json")
    state = units["state"] if units else None

    dependency_evidence = lock_present or any(name in documents for name in ARTIFACT_FILES[:5])
    if dependency_outcome == "skipped" and dependency_evidence:
        raise ValueError("Evidence from skipped dependency step")
    dependency_passed = dependency is not None and dependency["status"] == "passed"
    if (dependency_outcome == "success") != dependency_passed:
        raise ValueError("Dependency status conflicts with the workflow outcome")
    if dependency and dependency["status"] == "failed":
        code = dependency["code"]
        stage = "INSTALL_REPORT" if code in INSTALL_REPORT_CODES else code.rsplit("_", 1)[0]
        limit = DEPENDENCY_STAGES[stage]
        if (
            (limit < 2 and (lock_present or "dependency-plan.json" in documents))
            or (limit < 3 and "dependency-install.json" in documents)
        ):
            raise ValueError("Evidence conflicts with dependency failure stage or outcome")

    if smoke_outcome in ("success", "failure") or smoke:
        if dependency_outcome != "success":
            raise ValueError("Smoke execution lacks a successful dependency outcome")
    smoke_passed = smoke is not None and smoke["status"] == "passed"
    if (smoke_outcome == "success") != smoke_passed or (smoke is not None and smoke_outcome == "skipped"):
        raise ValueError("Smoke evidence conflicts with the workflow outcome")

    if units:
        from unit_tests import GROUPS

        terminal_outcomes = {"PASS": "success", "FAIL": "failure"}
        if state in terminal_outcomes and unit_outcome != terminal_outcomes[state]:
            raise ValueError("Unit evidence conflicts with the workflow outcome")
        code = units["code"]
        group_errors = units["group_errors"]
        all_discovery_failed = all(group_errors.get(group) == "DISCOVERY_FAILED" for group in GROUPS)
        checkpoint_details = units["completed_verified"] or group_errors
        progress = checkpoint_details or code in {
            "UNIT_EXECUTION_NEVER_STARTED", "UNIT_OUTCOME_MISMATCH", "UNIT_RUNNER_INTERRUPTED",
        }
        if (
            finalized == "skipped"
            or (unit_outcome == "skipped" and progress)
            or (state == "BLOCKED" and unit_outcome == "success")
            or (code == "UNIT_PREREQUISITES_FAILED" and unit_outcome not in ("skipped", ""))
            or (code == "UNIT_RUNNER_INTERRUPTED" and unit_outcome != "failure")
        ):
            raise ValueError("Unit evidence conflicts with the workflow outcomes")
        if code == "UNIT_PROGRESS_UNKNOWN" and checkpoint_details:
            # Only recovery of a RUNNING checkpoint in failed mode can carry
            # progress under this diagnostic. An unavailable outcome leaves that mode possible.
            if (
                unit_outcome not in ("failure", "")
                or "TEST_RUNNER_FAILED" in group_errors.values()
                or all_discovery_failed
            ):
                raise ValueError("Unit recovery diagnostic conflicts with checkpoint evidence")
        if code == "UNIT_OUTCOME_MISMATCH":
            if unit_outcome == "failure" and (group_errors or units["counts"]["passed"] != units["selected"]):
                # Failed-mode recovery can report a mismatch only for a durable PASS checkpoint.
                raise ValueError("Unit recovery diagnostic conflicts with checkpoint evidence")
            if unit_outcome == "cancelled" and all_discovery_failed:
                # Uncertain-mode recovery of a NOT_STARTED checkpoint reports BLOCKED.
                raise ValueError("Unit recovery diagnostic conflicts with checkpoint evidence")
    else:
        progress = False
    if (unit_outcome in ("success", "failure") or progress) and (
        dependency_outcome != "success" or smoke_outcome != "success"
    ):
        raise ValueError("Unit execution lacks successful prerequisite outcomes")
    if finalized == "success" and state != "PASS":
        raise ValueError("Successful finalization lacks passing unit evidence")


def checked_artifact(source, requirements, tests, dependency_outcome, smoke_outcome, unit_outcome, finalized):
    if any(outcome not in ("success", "failure", "skipped", "cancelled", "")
           for outcome in (dependency_outcome, smoke_outcome, unit_outcome, finalized)):
        raise ValueError("Invalid workflow outcome")
    from runtime_smoke import validate_report as validate_smoke
    from unit_tests import inventory, strict_json, validate_report as validate_units

    payloads = {name: read_evidence(source / name) for name in ARTIFACT_FILES}
    documents = {name: strict_json(value) for name, value in payloads.items() if value is not None and name != LOCK}
    approved = {}

    def accept(name, expected):
        if json.dumps(documents[name], sort_keys=True) != json.dumps(expected, sort_keys=True):
            raise ValueError("Invalid artifact content")
        approved[name] = json_bytes(expected)

    if "runner.json" in documents:
        accept("runner.json", RUNNER)
    if "dependency-plan.json" in documents:
        pins = read_pins(requirements, lambda name: re.sub(r"[-_.]+", "-", name).lower())
        graph, lock = rebuild_graph(documents["dependency-plan.json"], pins)
        accept("dependency-plan.json", graph)
        if payloads[LOCK] != lock:
            raise ValueError("Artifact lock differs from the plan")
        approved[LOCK] = lock
    if "dependency-install.json" in documents:
        if LOCK not in approved:
            raise ValueError("Install evidence has no verified plan")
        accept("dependency-install.json", {**graph, "pip_check": "passed"})
    if "dependency-status.json" in documents:
        status = documents["dependency-status.json"]
        code = status["code"]
        if code == "DEPENDENCIES_VERIFIED" and "dependency-install.json" in approved:
            expected = {"status": "passed", "code": code}
        elif isinstance(code, str) and (
            code in INSTALL_REPORT_CODES
            or any(code in (stage + "_FAILED", stage + "_INTERRUPTED") for stage in DEPENDENCY_STAGES)
        ):
            expected = {"status": "failed", "code": code}
        else:
            raise ValueError("Invalid dependency status")
        accept("dependency-status.json", expected)
    if "runtime-smoke.json" in documents:
        accept("runtime-smoke.json", validate_smoke(documents["runtime-smoke.json"]))
    if "unit-results.json" in documents:
        report = validate_units(documents["unit-results.json"], inventory(tests))
        accept("unit-results.json", report)
    check_artifact_consistency(
        documents, payloads[LOCK] is not None, dependency_outcome, smoke_outcome, unit_outcome, finalized,
    )
    if finalized == "success":
        if (
            set(approved) != set(ARTIFACT_FILES)
            or documents["unit-results.json"]["state"] != "PASS"
            or documents["runtime-smoke.json"]["status"] != "passed"
            or documents["dependency-status.json"]["status"] != "passed"
        ):
            raise ValueError("Successful workflow is missing complete evidence")
    return approved


def prepare_artifact(root, requirements, tests, dependency_outcome, smoke_outcome, unit_outcome, finalized):
    if root.resolve(strict=True) != root or not root.is_dir():
        raise ValueError("Invalid runner directory")
    raw, source = (root / name for name in ("sentinel-private", "sentinel-evidence"))
    for directory in (raw, source):
        if directory.resolve() != directory or (directory.exists() and not directory.is_dir()):
            raise ValueError("Unsafe evidence directory")
    if raw.exists() and source.exists() and raw.samefile(source):
        raise ValueError("Overlapping evidence directories")
    approved = checked_artifact(
        source, requirements, tests, dependency_outcome, smoke_outcome, unit_outcome, finalized,
    )
    if not approved:
        return None
    destination = Path(mkdtemp(prefix="sentinel-upload-", dir=root))
    for name, value in approved.items():
        with (destination / name).open("xb") as stream:
            stream.write(value)
    return destination


def provision(requirements, venv, raw, out):
    try:
        raw, out = evidence_directories(raw, out)
    except (OSError, ValueError):
        print("EVIDENCE_PATHS_INVALID", file=sys.stderr)
        return False

    stage = "ENVIRONMENT"
    try:
        verify_environment(venv)
        publish(out / "runner.json", RUNNER)
        stage = "PIP_CONFIGURATION"
        config = pip_run("config", "list")
        if set(config.stdout.splitlines()) - {f":env:.config-file={os.devnull!r}"}:
            raise RuntimeError("Unexpected pip configuration")

        from pip._vendor.packaging.specifiers import SpecifierSet
        from pip._vendor.packaging.tags import sys_tags
        from pip._vendor.packaging.utils import canonicalize_name, parse_wheel_filename

        stage = "DIRECT_REQUIREMENTS"
        pins = read_pins(requirements, canonicalize_name)
        requirements_hash = hashlib.sha256(requirements.read_bytes()).hexdigest()
        plan = raw / "pip-plan.json"
        install = raw / "pip-install.json"
        lock = raw / LOCK
        options = ("--only-binary=:all:", "--index-url", "https://pypi.org/simple", "--progress-bar", "off")
        stage = "RESOLVER_PROCESS"
        pip_run("install", "--dry-run", "--ignore-installed", *options, "--report", str(plan), "-r", str(requirements))
        stage = "RESOLVER_REPORT"
        parser = (set(sys_tags()), canonicalize_name, parse_wheel_filename, SpecifierSet)
        selected, requested = verify_report(json.loads(plan.read_text(encoding="utf-8")), *parser)
        if requested != pins or requirements_hash != hashlib.sha256(requirements.read_bytes()).hexdigest():
            raise ValueError("Direct pins do not match")
        stage = "LOCK_EVIDENCE"
        lock_data = lock_bytes(selected)
        lock_digest = hashlib.sha256(lock_data).hexdigest()
        lock.write_bytes(lock_data)
        # The exact bytes hashed above are used for both the install and artifact.
        publish_bytes(out / lock.name, lock_data)
        publish(out / "dependency-plan.json", graph_evidence(selected, pins, lock_digest))

        stage = "INSTALL_PROCESS"
        pip_run("install", "--force-reinstall", "--require-hashes", *options, "--report", str(install), "-r", str(lock))
        stage = "INSTALL_REPORT"
        try:
            report_text = install.read_text(encoding="utf-8")
        except OSError as error:
            raise ReportFailure("INSTALL_REPORT_READ_FAILED") from error
        except UnicodeDecodeError as error:
            raise ReportFailure("INSTALL_REPORT_JSON_INVALID") from error
        try:
            report = json.loads(report_text)
        except json.JSONDecodeError as error:
            raise ReportFailure("INSTALL_REPORT_JSON_INVALID") from error
        installed, _ = verify_report(report, *parser, locked_reinstall=True)
        if installed != selected:
            raise ReportFailure("INSTALL_REPORT_GRAPH_MISMATCH")
        try:
            installed_lock = lock.read_bytes()
        except OSError as error:
            raise ReportFailure("INSTALL_LOCK_INTEGRITY_FAILED") from error
        if installed_lock != lock_data:
            raise ReportFailure("INSTALL_LOCK_INTEGRITY_FAILED")
        stage = "INSTALLED_METADATA"
        for name, (version, _, _) in selected.items():
            if importlib.metadata.version(name) != version:
                raise ValueError("Installed metadata does not match the lock")
        stage = "PIP_CHECK"
        pip_run("check")
        stage = "INSTALL_EVIDENCE"
        publish(out / "dependency-install.json", {**graph_evidence(installed, pins, lock_digest), "pip_check": "passed"})
        publish(out / "dependency-status.json", {"status": "passed", "code": "DEPENDENCIES_VERIFIED"})
        return True
    except (Exception, KeyboardInterrupt) as error:
        suffix = "_INTERRUPTED" if isinstance(error, KeyboardInterrupt) else "_FAILED"
        code = stage + suffix
        if stage == "INSTALL_REPORT" and isinstance(error, ReportFailure) and error.code in INSTALL_REPORT_CODES:
            code = error.code
        try:
            publish(out / "dependency-status.json", {"status": "failed", "code": code})
        except OSError:
            print("DEPENDENCY_STATUS_WRITE_FAILED", file=sys.stderr)
        print(code, file=sys.stderr)
        return False


if __name__ == "__main__":
    if sys.argv[1:2] == ["--prepare-artifact"]:
        try:
            root, dependency_outcome, smoke_outcome, unit_outcome, finalized = sys.argv[2:]
            sys.path.insert(0, str(Path(__file__).resolve().parent))
            destination = prepare_artifact(
                Path(root), Path("requirements.txt"), Path("tests"),
                dependency_outcome, smoke_outcome, unit_outcome, finalized,
            )
            if destination is not None:
                print(destination)
        except (Exception, KeyboardInterrupt):
            print("ARTIFACT_EVIDENCE_REJECTED", file=sys.stderr)
            sys.exit(1)
        sys.exit(0)

    cli = argparse.ArgumentParser(description=__doc__)
    for name in ("requirements", "venv", "raw", "out"):
        cli.add_argument(name, type=Path)
    if sys.argv[1:2] != ['--resolve-maintenance']:
        cli.error('Explicit --resolve-maintenance is required')
    sys.exit(not provision(**vars(cli.parse_args(sys.argv[2:]))))
