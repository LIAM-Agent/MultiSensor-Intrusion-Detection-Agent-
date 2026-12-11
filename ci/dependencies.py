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
DEPENDENCY_STAGES = {
    "ENVIRONMENT", "PIP_CONFIGURATION", "DIRECT_REQUIREMENTS", "RESOLVER_PROCESS",
    "RESOLVER_REPORT", "LOCK_EVIDENCE", "INSTALL_PROCESS", "INSTALL_REPORT",
    "INSTALLED_METADATA", "PIP_CHECK", "INSTALL_EVIDENCE",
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


def verify_report(report, supported_tags, canonicalize_name, parse_wheel, specifier_set):
    environment = report["environment"]
    if (
        environment["sys_platform"], environment["platform_machine"],
        environment["implementation_name"], environment["python_full_version"],
    ) != ("linux", "x86_64", "cpython", PYTHON):
        raise ValueError("Unexpected report environment")
    selected, requested = {}, {}
    for item in report["install"]:
        metadata, download = item["metadata"], item["download_info"]
        original_name, version = metadata["name"], metadata["version"]
        if (
            not isinstance(original_name, str) or not re.fullmatch(r"[A-Za-z0-9]+(?:[-_.]+[A-Za-z0-9]+)*", original_name)
            or len(original_name) > 200 or not isinstance(version, str)
            or len(version) > 64 or not VERSION.fullmatch(version)
        ):
            raise ValueError("Invalid package name or version")
        name = canonicalize_name(original_name)
        if name in selected or item["is_yanked"] is not False or item["is_direct"] is not False:
            raise ValueError("Duplicate, yanked, or direct requirement")
        if item.get("requested_extras") or type(item["requested"]) is not bool:
            raise ValueError("Unexpected requirement attributes")
        address = download["url"]
        url = urlsplit(address)
        if (url.scheme, url.netloc) != ("https", "files.pythonhosted.org") or "?" in address or "#" in address:
            raise ValueError("Unexpected wheel origin")
        wheel = url.path.rsplit("/", 1)[-1]
        if len(wheel) > 255 or not WHEEL.fullmatch(wheel):
            raise ValueError("Invalid wheel filename")
        wheel_name, wheel_version, _, tags = parse_wheel(wheel)
        if (
            wheel_name != name or str(wheel_version) != version or not tags & supported_tags
            or PYTHON not in specifier_set(metadata.get("requires_python") or "")
        ):
            raise ValueError("Incompatible wheel")
        digest = download["archive_info"]["hashes"]["sha256"]
        if not isinstance(digest, str) or not SHA256.fullmatch(digest):
            raise ValueError("Invalid wheel SHA-256")
        selected[name] = (version, wheel, digest)
        if item["requested"]:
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


def read_evidence(path):
    try:
        before = path.lstat()
    except FileNotFoundError:
        return None
    limit = 1024 * 1024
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


def checked_artifact(source, requirements, tests, unit_outcome, finalized):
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
        elif any(code in (stage + "_FAILED", stage + "_INTERRUPTED") for stage in DEPENDENCY_STAGES):
            expected = {"status": "failed", "code": code}
        else:
            raise ValueError("Invalid dependency status")
        accept("dependency-status.json", expected)
    if "runtime-smoke.json" in documents:
        accept("runtime-smoke.json", validate_smoke(documents["runtime-smoke.json"]))
    if "unit-results.json" in documents:
        report = validate_units(documents["unit-results.json"], inventory(tests))
        terminal_outcomes = {"PASS": "success", "FAIL": "failure"}
        if report["state"] in terminal_outcomes and terminal_outcomes[report["state"]] != unit_outcome:
            raise ValueError("Unit evidence conflicts with the workflow outcome")
        if finalized == "success" or report["state"] != "PASS":
            accept("unit-results.json", report)
    if unit_outcome == "success" and finalized == "success":
        if (
            set(approved) != set(ARTIFACT_FILES)
            or documents["unit-results.json"]["state"] != "PASS"
            or documents["runtime-smoke.json"]["status"] != "passed"
            or documents["dependency-status.json"]["status"] != "passed"
        ):
            raise ValueError("Successful workflow is missing complete evidence")
    return approved


def prepare_artifact(root, requirements, tests, unit_outcome, finalized):
    if root.resolve(strict=True) != root or not root.is_dir():
        raise ValueError("Invalid runner directory")
    raw, source = (root / name for name in ("sentinel-private", "sentinel-evidence"))
    for directory in (raw, source):
        if directory.resolve() != directory or (directory.exists() and not directory.is_dir()):
            raise ValueError("Unsafe evidence directory")
    if raw.exists() and source.exists() and raw.samefile(source):
        raise ValueError("Overlapping evidence directories")
    approved = checked_artifact(source, requirements, tests, unit_outcome, finalized)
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
        installed, _ = verify_report(json.loads(install.read_text(encoding="utf-8")), *parser)
        if installed != selected or lock.read_bytes() != lock_data:
            raise ValueError("Install report or lock does not match the resolver")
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
        try:
            publish(out / "dependency-status.json", {"status": "failed", "code": code})
        except OSError:
            print("DEPENDENCY_STATUS_WRITE_FAILED", file=sys.stderr)
        print(code, file=sys.stderr)
        return False


if __name__ == "__main__":
    if sys.argv[1:2] == ["--prepare-artifact"]:
        try:
            root, unit_outcome, finalized = sys.argv[2:]
            sys.path.insert(0, str(Path(__file__).resolve().parent))
            destination = prepare_artifact(Path(root), Path("requirements.txt"), Path("tests"), unit_outcome, finalized)
            if destination is not None:
                print(destination)
        except (Exception, KeyboardInterrupt):
            print("ARTIFACT_EVIDENCE_REJECTED", file=sys.stderr)
            sys.exit(1)
        sys.exit(0)

    cli = argparse.ArgumentParser(description=__doc__)
    for name in ("requirements", "venv", "raw", "out"):
        cli.add_argument(name, type=Path)
    sys.exit(not provision(**vars(cli.parse_args())))
