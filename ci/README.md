# Initial Linux validation

The workflow runs on the exact commit pushed to `feature/s1-stabilization`. Review and authorize that commit before pushing. This branch-only trigger allows the first run without first adding the workflow to `main`. GitHub requires a workflow to exist on the default branch for a manual `workflow_dispatch` event.

The job checks CPython 3.11.18 in a temporary Ubuntu 24.04 x86-64 venv. It resolves the unchanged `requirements.txt` using official PyPI wheels, installs from a per-run SHA-256 lock, and checks the installed wheel report and versions. The per-run lock records one resolution. A fresh run may select different transitive versions. The workflow continues to resolve and verify its own per-run graph.

The import gate includes native extensions and small in-memory data checks. A failed import, timeout, or application-control diagnostic stops the gate. The unit campaign then selects 53 tests across bootstrap, core, and frontend. It defers 11 primary tests that need prepared data, can load serialized models, or fit synthetic estimators. It excludes two live Elastic integration tests. The exact IDs are in [unit_tests.py](unit_tests.py). The Joblib guard catches accidental loads in the reviewed suite. Review the candidate code and tests before execution.

No test group requires credentials, live services, or dataset downloads. The runner creates separate private and evidence directories. Raw pip reports and the unit checkpoint stay in the private directory. Before upload, the workflow checks the evidence directory paths, rejects linked and non-regular evidence files, and reconstructs the allowed contents in a fresh upload directory. Only a successful preparation step can hand that directory to the uploader. The one-day artifact can contain seven files with runner facts, dependency graphs, the generated hash lock, dependency status, smoke results, and unit results. Matching graph entries and lock digests tie the resolver evidence to the verified installation. The installation evidence is written after the installed versions match and `pip check` passes.

Failure evidence uses fixed diagnostic codes. Dependency codes identify the failed stage. Smoke codes distinguish policy blocks, launch failures, timeouts, failed imports or data checks, and missing probe confirmation. Unit codes distinguish prerequisites, discovery, fixture and runner failures, interruption, and completion. The execution steps use an explicit environment and discard raw command output. The separate finalizer writes the workflow summary using validated inventory, statuses, and counts.

The unit step writes a private checkpoint. It starts at `NOT_STARTED` and advances to `RUNNING` before dispatching a suite. Atomic updates record completed test outcomes. The finalizer checks the checkpoint against the workflow step outcome. It reports `BLOCKED` with zero executed when evidence establishes that execution never began. Interrupted or uncertain progress is `INCOMPLETE` with `executed: null`. A valid checkpoint can still supply verified completed outcomes. `PASS` and `FAIL` require a completed campaign and a matching step outcome. Repeated finalization preserves valid terminal results and regenerates the summary. A successful run requires all seven files. Failures can retain verified partial evidence. Cancellation or runner loss can prevent finalization or upload.

This boundary assumes a trusted runner, pinned actions, and reviewed candidate code and dependencies. Code executing as the runner user can access runner files with that user's permissions. Pip can contact a direct dependency URL during resolution before report validation rejects it. A Linux pass covers the selected Python tests. Windows launchers, Smart App Control restrictions, serialized model portability, and live integrations require separate validation.

## Reproduce the accepted Linux dependencies

Use [the retained lock](locks/linux-x86_64-py311.lock) on Ubuntu 24.04 x86-64 with CPython 3.11.18. It is the exact 144-wheel lock from [run 49001221595, attempt 1](https://github.com/LIAM-Agent/MultiSensor-Intrusion-Detection-Agent-/actions/runs/49001221595/attempts/1), artifact 16628146809. The local S1-06 replay matched all wheel names, versions, filenames, and SHA-256 hashes and passed `pip check`. Windows and other platform or interpreter combinations require their own validation and lock.

Use a trusted CPython 3.11.18 build approved for this replay on Ubuntu 24.04 x86-64. Its default venv bootstrap via `ensurepip` must supply pip 24.0 and setuptools 79.0.1 without a separate install or upgrade. The base interpreter and the venv interpreter must both run in the controlled environment below. The accepted replay used the checksum-verified Ubuntu 24.04 x64 build from [GitHub Actions Python 3.11.18](https://github.com/actions/python-versions/releases/tag/3.11.18-40260280589) with its own library directory explicitly set in `LD_LIBRARY_PATH`. The snippet clears that variable. If the approved build needs a loader setting, obtain separate approval for that exact configuration before running. Select the approved `python3.11` and run this in Bash from the repository root. Stop for separate review if the bootstrap inventory differs.

```bash
(
  set -euo pipefail
  lock=ci/locks/linux-x86_64-py311.lock
  printf '%s  %s\n' '66ab491d03ed65dd3d7009c75f59f675a503b81863a48ff65bf15e6bfd710ed9' "$lock" | sha256sum --check
  base="$(type -P python3.11)"
  [[ "$base" = /* && -x "$base" ]]
  scratch="$(mktemp -d)"
  printf 'Replay directory: %s\n' "$scratch"
  mkdir "$scratch/home" "$scratch/tmp"
  venv="$scratch/venv"

  controlled() {
    /usr/bin/env -i PATH=/usr/bin:/bin HOME="$scratch/home" TMPDIR="$scratch/tmp" \
      LC_ALL=C.UTF-8 PIP_CONFIG_FILE=/dev/null "$@"
  }
  controlled "$base" -I -B -m venv "$venv"

  verify() {
    controlled "$venv/bin/python" -I -B - "$1" "$venv" "$lock" <<'PY'
import json
import os
import platform
import re
import site
import sys
from importlib import metadata
from pathlib import Path


def require(condition, message):
    if not condition:
        raise SystemExit(message)


def provenance(venv):
    import pip

    allowed = {"PATH", "HOME", "TMPDIR", "LC_ALL", "PIP_CONFIG_FILE"}
    require(set(os.environ) <= allowed and os.environ.get("PIP_CONFIG_FILE") == os.devnull,
            "Unexpected process environment")
    release = platform.freedesktop_os_release()
    require((release.get("ID"), release.get("VERSION_ID"), platform.machine(), sys.platform)
            == ("ubuntu", "24.04", "x86_64", "linux"), "Unexpected Linux platform")
    require(sys.implementation.name == "cpython" and sys.version_info[:3] == (3, 11, 18),
            "Expected CPython 3.11.18")
    require(Path(sys.prefix).resolve() == venv and Path(sys.base_prefix).resolve() != venv
            and Path(sys.executable).parent.resolve() == venv / "bin", "Unexpected interpreter or venv")
    settings = (venv / "pyvenv.cfg").read_text(encoding="utf-8").splitlines()
    require("include-system-site-packages = false" in settings and site.ENABLE_USER_SITE is False,
            "System or user site-packages are enabled")
    require(Path(pip.__file__).resolve().is_relative_to(venv), "pip is outside the expected venv")
    return {"os": release["PRETTY_NAME"], "architecture": platform.machine(),
            "implementation": sys.implementation.name, "python": platform.python_version(),
            "isolated_venv": True, "pip": pip.__version__, "pip_venv_local": True}


def inventory(venv):
    installed = {}
    for dist in metadata.distributions():
        name = re.sub(r"[-_.]+", "-", dist.metadata["Name"]).lower()
        require(name not in installed, f"Duplicate normalized distribution: {name}")
        require(Path(dist.locate_file("")).resolve().is_relative_to(venv),
                f"Distribution outside the expected venv: {name}")
        installed[name] = dist.version
    return installed


def check_inventory(phase, installed, locked):
    bootstrap = {"pip": "24.0", "setuptools": "79.0.1"}
    require(not (bootstrap.keys() & locked.keys()), "Bootstrap and lock overlap")
    if phase == "before":
        require(installed == bootstrap, "Unexpected bootstrap inventory; stop for review")
    else:
        require(installed == (bootstrap | locked), "Installed inventory differs from bootstrap plus lock")


if __name__ == "__main__":
    phase, directory, lock_path = sys.argv[1:]
    venv = Path(directory).resolve()
    environment = provenance(venv)
    installed = inventory(venv)
    print(json.dumps({"environment": environment, "distributions": installed}, sort_keys=True))
    require(environment["pip"] == "24.0", "Unexpected pip version; stop for review")
    locked = dict(row.split()[0].split("==", 1) for row in Path(lock_path).read_text().splitlines())
    check_inventory(phase, installed, locked)
PY
  }

  verify before > "$scratch/before.json"
  controlled "$venv/bin/python" -I -B -m pip --isolated \
    --disable-pip-version-check --no-cache-dir install --index-url https://pypi.org/simple \
    --only-binary=:all: --require-hashes --report "$scratch/install-report.json" -r "$lock"
  verify after > "$scratch/after.json"
  controlled "$venv/bin/python" -I -B -m pip --isolated \
    --disable-pip-version-check check | tee "$scratch/pip-check.txt"
)
```

The command verifies provenance and records the actual normalized bootstrap inventory before installing any project dependencies. The exact replay expects pip 24.0 and setuptools 79.0.1 in the fresh venv. Treat a discrepancy as a review item and keep pip and setuptools unchanged. The command rejects a bootstrap name that overlaps the lock. After installation, it requires exact equality with the reference bootstrap inventory plus all 144 locked distributions. The comparison catches missing or unexpected packages and version discrepancies, including bootstrap changes. Duplicate normalized names fail inventory collection.

The controlled environment clears inherited pip, proxy, CA, Python import, user-site, and installation-target settings. Pip also uses isolated mode, disables configuration files with `PIP_CONFIG_FILE=/dev/null`, and selects the official PyPI index explicitly. If organizational policy requires a proxy or custom CA, stop and obtain approval for that configuration and document its provenance before running. Keep TLS verification enabled and use the approved trust configuration.

Before accepting the replay, verify a one-to-one match between the install report and all 144 records in the accepted graph. Match by normalized package name and require the exact version, wheel filename, and SHA-256, with HTTPS wheel origins at `files.pythonhosted.org`. Reject missing, duplicate, unexpected, or mismatched records and unexpected origins. `pip check` verifies dependency consistency. The report comparison verifies wheel identity and source. Keep the raw report private. Retain sanitized graph comparisons, provenance, the before and after inventories, and the `pip check` result outside the repository. Remove the temporary replay directory after preserving the evidence.

### Update the Linux lock

1. Obtain authorization for the dependency update. Resolve the unchanged direct pins from official PyPI on the supported Linux target, using compatible wheels only. Changes to `requirements.txt` require separate authorization.
2. Implement and validate the update. Record exact names, versions, wheel filenames, and SHA-256 hashes. Reject unapproved sources, direct URLs, yanked distributions, and source builds. Review the exact graph diff, known vulnerabilities, and compatibility. Replay the changed lock in a fresh isolated venv, verify the installed versions, pass `pip check`, and run the 13 smoke probes and 53 selected unit tests. Retain the sanitized graph diff, lock digest, environment provenance, and validation results. In the same reviewed change, align the replacement lock, embedded digest, documented package count, accepted graph and evidence references, and approved runtime and bootstrap requirements. Restore the matching references and requirements with the lock on rollback.
3. Obtain independent review of the exact lock bytes, graph, and validation evidence.
4. Obtain separate authorization to publish the reviewed change.
5. Obtain separate authorization to integrate the published change.
6. Verify the integrated lock digest and resulting diff against the reviewed change. If a regression appears, restore the previous reviewed lock through a separate reviewed change and retain both evidence records. Keep shared history intact and obtain authorization for any corrective integration. A pinned hash identifies a wheel. Its availability and security still need review.
