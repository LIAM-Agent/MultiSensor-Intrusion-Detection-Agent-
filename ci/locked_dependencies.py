"""Install the reviewed Linux wheel inventory without resolving dependencies."""
import hashlib
import importlib.metadata as metadata
import os
from pathlib import Path
import platform
import re
import site
import subprocess
import sys
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, build_opener

sys.path.insert(0, str(Path(__file__).resolve().parent))
import dependencies as dep
from unit_tests import strict_json

LOCK = Path("ci/locks") / dep.LOCK
INVENTORY = LOCK.with_suffix(".inventory.json")
POLICY = Path("ci/bootstrap-policy.json")
SHA = dep.SHA256
LIMIT = 128 * 1024 * 1024
PACKAGE_ORIGINS = {"pypi.org", "files.pythonhosted.org"}


def require(condition, description):
    if not condition:
        raise ValueError(description)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def file_digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def canonical(name):
    return re.sub(r"[-_.]+", "-", name).lower()


def limited_file(path, limit=1024 * 1024):
    data = dep.read_evidence(path, limit=limit)
    require(data is not None, "Required file is absent")
    return data


def inputs():
    raw = limited_file(LOCK)
    pins = dep.read_pins(Path("requirements.txt"), canonical)
    manifest = strict_json(limited_file(INVENTORY))
    require(set(manifest) == {"schema", "source", "plan"} and manifest["schema"] == 1, "Inventory schema")
    source = manifest["source"]
    require(
        set(source) == {"run_id", "artifact_id", "archive_sha256"}
        and all(type(source[key]) is int and source[key] > 0 for key in ("run_id", "artifact_id"))
        and SHA.fullmatch(source["archive_sha256"]),
        "Inventory provenance",
    )
    plan, reference = dep.rebuild_graph(manifest["plan"], pins)
    require(plan == manifest["plan"] and raw == reference, "Inventory differs from committed lock")
    require(len(plan["packages"]) == 144, "Application inventory size")
    require(len({row["wheel"] for row in plan["packages"]}) == 144, "Duplicate wheel")
    require(not ({"pip", "setuptools"} & {row["name"] for row in plan["packages"]}), "Bootstrap overlap")
    return raw, pins, manifest


def policy():
    data = strict_json(limited_file(POLICY))
    require(
        set(data) == {"schema", "id", "python_archive_sha256", "python_executable_sha256",
                      "libpython_sha256", "packages"}
        and data["schema"] == 1 and re.fullmatch(r"[a-z0-9-]{1,80}", data["id"])
        and all(SHA.fullmatch(data[key]) for key in (
            "python_archive_sha256", "python_executable_sha256", "libpython_sha256")),
        "Invalid bootstrap policy",
    )
    require([row["name"] for row in data["packages"]] == ["pip", "setuptools"], "Bootstrap inventory")
    for row in data["packages"]:
        require(
            set(row) == {"name", "version", "wheel", "sha256"}
            and dep.VERSION.fullmatch(row["version"]) and SHA.fullmatch(row["sha256"])
            and row["wheel"] == f'{row["name"]}-{row["version"]}-py3-none-any.whl',
            "Invalid bootstrap wheel",
        )
    return data


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


OPENER = build_opener(ProxyHandler({}), NoRedirect())


def permitted_url(url, host, filename=None):
    parsed = urlsplit(url)
    require(parsed.scheme == "https" and parsed.netloc == host and host in PACKAGE_ORIGINS
            and not parsed.query and not parsed.fragment, "Invalid package origin")
    if filename is not None:
        require(parsed.path.rsplit("/", 1)[-1] == filename, "Unexpected wheel URL")


def stage_wheel(row, directory):
    filename = row["wheel"]
    require(dep.WHEEL.fullmatch(filename), "Unsafe wheel name")
    url = f'https://pypi.org/pypi/{row["name"]}/{row["version"]}/json'
    permitted_url(url, "pypi.org")
    with OPENER.open(url, timeout=20) as response:
        payload = response.read(2 * 1024 * 1024 + 1)
    require(len(payload) <= 2 * 1024 * 1024, "Release metadata exceeds limit")
    candidates = [item for item in strict_json(payload)["urls"] if item["filename"] == filename]
    require(len(candidates) == 1, "Wheel not available in exact release")
    item = candidates[0]
    require(
        item["packagetype"] == "bdist_wheel" and item["yanked"] is False
        and item["digests"]["sha256"] == row["sha256"] and type(item["size"]) is int
        and 0 < item["size"] <= LIMIT,
        "Wheel release metadata rejected",
    )
    permitted_url(item["url"], "files.pythonhosted.org", filename)
    target = directory / filename
    checksum = hashlib.sha256()
    size = 0
    with OPENER.open(item["url"], timeout=20) as response, target.open("xb") as stream:
        while chunk := response.read(1024 * 1024):
            size += len(chunk)
            require(size <= item["size"], "Wheel exceeded expected length")
            checksum.update(chunk)
            stream.write(chunk)
    require(size == item["size"] and checksum.hexdigest() == row["sha256"], "Wheel bytes differ")
    return target


def wheel_graph(rows):
    return {row["name"]: (row["version"], row["wheel"], row["sha256"]) for row in rows}


def versions(rows):
    return {row["name"]: row["version"] for row in rows}


def installed_inventory(venv):
    result = {}
    for distribution in metadata.distributions():
        name = canonical(distribution.metadata["Name"])
        require(dep.NAME.fullmatch(name) and name not in result, "Duplicate or invalid installed name")
        require(Path(distribution.locate_file("")).resolve().is_relative_to(venv), "Distribution outside venv")
        result[name] = distribution.version
    return result


def validate_platform(venv, approved):
    release = platform.freedesktop_os_release()
    require((sys.implementation.name, platform.python_version(), sys.platform, platform.machine(),
             release["ID"], release["VERSION_ID"]) ==
            ("cpython", dep.PYTHON, "linux", "x86_64", "ubuntu", "24.04"), "Runner drift")
    require(Path(sys.prefix).resolve() == venv and sys.prefix != sys.base_prefix
            and site.ENABLE_USER_SITE is False
            and "include-system-site-packages = false" in (venv / "pyvenv.cfg").read_text().splitlines(),
            "Venv isolation unavailable")
    exe = Path(sys._base_executable).resolve()
    lib = Path(sys.base_prefix) / "lib" / "libpython3.11.so.1.0"
    require(file_digest(exe) == approved["python_executable_sha256"]
            and file_digest(lib) == approved["libpython_sha256"], "Python build files differ")


def offline_flags(wheelhouse, lock, report):
    return ("install", "--no-index", "--no-deps", "--find-links", str(wheelhouse),
            "--only-binary=:all:", "--require-hashes", "--report", str(report), "-r", str(lock))


def validate_install_report(report, graph, wheelhouse, pip_version):
    require(report["version"] == "1" and report["pip_version"] == pip_version
            and type(report["install"]) is list, "Invalid install report")
    env = report["environment"]
    require((env["sys_platform"], env["platform_machine"], env["implementation_name"],
             env["python_full_version"]) == ("linux", "x86_64", "cpython", dep.PYTHON), "Report target drift")
    actual = {}
    for item in report["install"]:
        name = canonical(item["metadata"]["name"])
        require(name in graph and name not in actual, "Unapproved or duplicate installed wheel")
        version, wheel, expected_hash = graph[name]
        info = item["download_info"]
        require(
            item["metadata"]["version"] == version and item["requested"] is True
            and item["is_direct"] is False and item["is_yanked"] is False
            and item.get("requested_extras", []) == []
            and info["url"] == (wheelhouse / wheel).as_uri()
            and info["archive_info"]["hashes"]["sha256"] == expected_hash
            and file_digest(wheelhouse / wheel) == expected_hash,
            "Install report does not match verified wheel",
        )
        actual[name] = (version, wheel, expected_hash)
    require(actual == graph, "Incomplete install graph")
    return actual


def bootstrap(venv, private, evidence, archive):
    approved = policy()
    validate_platform(venv, approved)
    require(file_digest(archive) == approved["python_archive_sha256"], "Python archive differs")
    before = installed_inventory(venv)
    require(before == {}, "Bootstrap starts with unexpected packages")
    directory = private / "bootstrap-wheels"
    directory.mkdir(mode=0o700)
    rows = approved["packages"]
    paths = [stage_wheel(row, directory) for row in rows]
    graph = wheel_graph(rows)
    lock = private / "bootstrap.lock"
    lock.write_bytes(dep.lock_bytes(graph))
    report = private / "bootstrap-install.json"
    entry = ("import runpy,sys; sys.path.insert(0,sys.argv.pop(1)); "
             "runpy.run_module('pip',run_name='__main__',alter_sys=True)")
    subprocess.run(
        [sys.executable, "-I", "-B", "-c", entry, str(paths[0]), "--isolated",
         "--disable-pip-version-check", "--no-cache-dir", *offline_flags(directory, lock, report)],
        env={**os.environ, "PIP_CONFIG_FILE": os.devnull}, check=True, timeout=120,
    )
    validate_install_report(strict_json(limited_file(report, limit=16 * 1024 * 1024)),
                            graph, directory, versions(rows)["pip"])
    after = installed_inventory(venv)
    verify_tooling(venv, approved, after)
    dep.publish(evidence / "bootstrap.json", {
        "policy": approved["id"], "python": dep.PYTHON, "os": "ubuntu-24.04",
        "architecture": "x86_64", "python_archive_sha256": approved["python_archive_sha256"],
        "python_executable_sha256": approved["python_executable_sha256"],
        "libpython_sha256": approved["libpython_sha256"], "before": before, "after": after,
        "pip_venv_local": True,
    })


def verify_tooling(venv, approved, inventory):
    import pip
    expected = versions(approved["packages"])
    require(inventory == expected and pip.__version__ == expected["pip"]
            and Path(pip.__file__).resolve().is_relative_to(venv), "Bootstrap inventory or pip provenance drift")


def verify_wheels(rows):
    from pip._vendor.packaging.tags import sys_tags
    from pip._vendor.packaging.utils import parse_wheel_filename
    from pip._vendor.packaging.version import Version

    supported = set(sys_tags())
    for row in rows:
        name, version, _, tags = parse_wheel_filename(row["wheel"])
        require(name == row["name"] and version == Version(row["version"]) and tags & supported,
                "Wheel incompatible with validation platform")


def verify_closure(pins, expected):
    from pip._vendor.packaging.markers import default_environment
    from pip._vendor.packaging.requirements import Requirement

    pending = [(name, "") for name in pins]
    checked = set()
    environment = default_environment()
    while pending:
        name, extra = pending.pop()
        if (name, extra) in checked:
            continue
        checked.add((name, extra))
        for spec in metadata.requires(name) or ():
            requirement = Requirement(spec)
            if requirement.marker and not requirement.marker.evaluate({**environment, "extra": extra}):
                continue
            target = canonical(requirement.name)
            require(requirement.url is None and target in expected
                    and requirement.specifier.contains(expected[target], prereleases=True),
                    "Locked dependency closure mismatch")
            pending.append((target, ""))
            pending.extend((target, value) for value in requirement.extras)
    require({name for name, _ in checked} == set(expected), "Unexpected transitive package")


def provision(venv, private, evidence):
    stage = "ENVIRONMENT"
    try:
        dep.verify_environment(venv)
        approved = policy()
        verify_tooling(venv, approved, installed_inventory(venv))
        dep.publish(evidence / "runner.json", dep.RUNNER)
        stage = "LOCK_PREFLIGHT"
        raw, pins, manifest = inputs()
        rows = manifest["plan"]["packages"]
        verify_wheels(rows)
        graph = wheel_graph(rows)
        dep.publish_bytes(evidence / dep.LOCK, raw)
        dep.publish(evidence / "dependency-plan.json", manifest["plan"])
        stage = "WHEEL_STAGING"
        wheelhouse = private / "application-wheels"
        wheelhouse.mkdir(mode=0o700)
        for row in rows:
            stage_wheel(row, wheelhouse)
        install_lock = private / dep.LOCK
        install_lock.write_bytes(raw)
        report = private / "pip-install.json"
        stage = "INSTALL_PROCESS"
        dep.pip_run(*offline_flags(wheelhouse, install_lock, report))
        stage = "INSTALL_REPORT"
        actual = validate_install_report(strict_json(limited_file(report, limit=16 * 1024 * 1024)),
                                         graph, wheelhouse, versions(approved["packages"])["pip"])
        if limited_file(LOCK) != raw or install_lock.read_bytes() != raw:
            raise dep.ReportFailure("INSTALL_LOCK_INTEGRITY_FAILED")
        stage = "INSTALLED_METADATA"
        inventory = installed_inventory(venv)
        require(inventory == {**versions(approved["packages"]), **versions(rows)}, "Installed inventory drift")
        verify_closure(pins, versions(rows))
        stage = "PIP_CHECK"
        dep.pip_run("check")
        stage = "INSTALL_EVIDENCE"
        dep.publish(evidence / "installed-inventory.json", {"distributions": inventory})
        dep.publish(evidence / "dependency-install.json", {
            **dep.graph_evidence(actual, pins, digest(raw)), "pip_check": "passed",
        })
        dep.publish(evidence / "dependency-status.json", {"status": "passed", "code": "DEPENDENCIES_VERIFIED"})
        return True
    except (Exception, KeyboardInterrupt) as error:
        code = stage + ("_INTERRUPTED" if isinstance(error, KeyboardInterrupt) else "_FAILED")
        if isinstance(error, dep.ReportFailure) and error.code in dep.INSTALL_REPORT_CODES:
            code = error.code
        dep.publish(evidence / "dependency-status.json", {"status": "failed", "code": code})
        print(code, file=sys.stderr)
        return False


if __name__ == "__main__":
    try:
        mode, venv, private, evidence, *archive = sys.argv[1:]
        venv, private, evidence = map(Path, (venv, private, evidence))
        require(all(path.is_absolute() and path.resolve() == path and path.is_dir()
                    for path in (venv, private, evidence)), "Unsafe runner paths")
        require(venv != private and venv.is_relative_to(private)
                and not private.is_relative_to(evidence) and not evidence.is_relative_to(private),
                "Overlapping runner paths")
        if mode == "bootstrap" and len(archive) == 1:
            bootstrap(venv, private, evidence, Path(archive[0]))
        elif mode == "install" and not archive:
            sys.exit(not provision(venv, private, evidence))
        else:
            raise ValueError("Unsupported mode")
    except (Exception, KeyboardInterrupt):
        print("LOCKED_VALIDATION_STAGE_FAILED", file=sys.stderr)
        sys.exit(1)
