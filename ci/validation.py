"""Validate GitHub event identity and reconcile sanitized CI evidence."""
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
from tempfile import mkdtemp

sys.path.insert(0, str(Path(__file__).resolve().parent))
import dependencies as dep
import locked_dependencies as locked
import offline_acceptance as offline
from unit_tests import strict_json

REPOSITORY = "LIAM-Agent/MultiSensor-Intrusion-Detection-Agent-"
SHA = re.compile(r"[0-9a-f]{40}")
NUMBER = re.compile(r"[1-9][0-9]{0,19}")
STEPS = ("paths", "checkout", "identity", "python", "bootstrap", "regressions",
         "dependencies", "smoke", "unit", "finalize", "offline")
OUTCOMES = {"", "success", "failure", "skipped", "cancelled"}
INPUTS = (Path("requirements.txt"), locked.LOCK, locked.INVENTORY, locked.POLICY)


def require(condition, description):
    if not condition:
        raise ValueError(description)


def git(*args):
    return subprocess.run(["git", *args], check=True, capture_output=True, timeout=30).stdout


def event_identity(event, payload, env):
    repo = payload["repository"]["full_name"]
    ref, target = env["GITHUB_REF"], env["GITHUB_SHA"]
    require(repo == env["GITHUB_REPOSITORY"] == REPOSITORY and SHA.fullmatch(target),
            "Unexpected repository or commit")
    record = {"repository": repo, "event": event, "ref": ref, "tested_sha": target}
    if event == "push":
        require(ref == payload["ref"] == "refs/heads/main" and payload["deleted"] is False
                and payload["after"] == target, "Unexpected main push identity")
    elif event == "pull_request":
        pr = payload["pull_request"]
        number = payload["number"]
        require(type(number) is int and number > 0 and ref == f"refs/pull/{number}/merge"
                and pr["base"]["ref"] == "main" and pr["base"]["repo"]["full_name"] == repo,
                "Unexpected PR merge identity")
        base, head = pr["base"]["sha"], pr["head"]["sha"]
        require(SHA.fullmatch(base) and SHA.fullmatch(head), "Invalid PR head or base")
        record.update(pr_number=number, pr_head_sha=head, pr_base_sha=base)
    else:
        raise ValueError("Unsupported validation event")
    for key in ("GITHUB_RUN_ID", "GITHUB_RUN_ATTEMPT"):
        require(NUMBER.fullmatch(env[key]), "Invalid workflow run identity")
    return {**record, "run_id": env["GITHUB_RUN_ID"], "attempt": env["GITHUB_RUN_ATTEMPT"]}


def verified_checkout():
    env = os.environ
    event = env["GITHUB_EVENT_NAME"]
    payload = strict_json(Path(env["GITHUB_EVENT_PATH"]).read_bytes())
    record = event_identity(event, payload, env)
    require(git("rev-parse", "HEAD").decode("ascii").strip() == record["tested_sha"],
            "Checked-out commit differs")
    if event == "pull_request":
        parent_lines = git("cat-file", "commit", "HEAD").split(b"\n\n", 1)[0].splitlines()
        parents = [line.split()[1].decode("ascii") for line in parent_lines if line.startswith(b"parent ")]
        require(parents == [record["pr_base_sha"], record["pr_head_sha"]], "PR merge parents differ")
    tree = git("rev-parse", "HEAD^{tree}").decode("ascii").strip()
    require(SHA.fullmatch(tree), "Invalid Git tree")
    digests = {}
    for path in INPUTS:
        name = path.as_posix()
        data = locked.limited_file(path)
        require(data == git("cat-file", "blob", f"HEAD:{name}"), "Dependency input differs from checkout")
        digests[name] = hashlib.sha256(data).hexdigest()
    return {**record, "tree": tree, "input_sha256": digests}


def read_report(source, name):
    payload = dep.read_evidence(source / name)
    return strict_json(payload) if payload is not None else None


def prepare(root, outcomes):
    require(root.is_absolute() and root.resolve() == root and root.is_dir(), "Invalid runner directory")
    require(set(outcomes) == set(STEPS) and set(outcomes.values()) <= OUTCOMES, "Invalid step outcomes")
    private, source = (root / name for name in ("sentinel-private", "sentinel-evidence"))
    require(all(path.resolve() == path and path.is_dir() for path in (private, source))
            and not private.samefile(source), "Unsafe evidence directory")
    approved = dep.checked_artifact(
        source, Path("requirements.txt"), Path("tests"),
        *(outcomes[step] for step in ("dependencies", "smoke", "unit", "finalize")),
    )

    def add(name, step, expected, negative=()):
        report = read_report(source, name)
        outcome = outcomes[step]
        if report is None:
            require(outcome != "success", "Successful evidence is missing")
            return
        if outcome == "success":
            require(json.dumps(report, sort_keys=True) == json.dumps(expected, sort_keys=True),
                    "Successful evidence differs")
        elif outcome == "failure":
            require(report in negative, "Failed evidence differs")
        else:
            raise ValueError("Evidence conflicts with step outcome")
        approved[name] = dep.json_bytes(report)

    identity = verified_checkout() if outcomes["identity"] == "success" else None
    add("checkout.json", "identity", identity)
    expected_bootstrap = locked.policy() if outcomes["bootstrap"] == "success" else None
    bootstrap_versions = None
    if expected_bootstrap is not None:
        bootstrap_versions = locked.versions(expected_bootstrap["packages"])
        add("bootstrap.json", "bootstrap", {
            "policy": expected_bootstrap["id"], "python": dep.PYTHON, "os": "ubuntu-24.04",
            "architecture": "x86_64", "python_archive_sha256": expected_bootstrap["python_archive_sha256"],
            "python_executable_sha256": expected_bootstrap["python_executable_sha256"],
            "libpython_sha256": expected_bootstrap["libpython_sha256"],
            "before": {}, "after": bootstrap_versions, "pip_venv_local": True,
        })
    else:
        add("bootstrap.json", "bootstrap", None)
    if "dependency-plan.json" in approved:
        raw, _, inventory = locked.inputs()
        require(approved[dep.LOCK] == raw and
                strict_json(approved["dependency-plan.json"]) == inventory["plan"],
                "Artifact evidence differs from committed lock or wheel inventory")
    if outcomes["dependencies"] == "success":
        require(bootstrap_versions is not None and "dependency-install.json" in approved,
                "Dependency success lacks installation or bootstrap evidence")
        application = strict_json(approved["dependency-install.json"])["packages"]
        add("installed-inventory.json", "dependencies",
            {"distributions": {**bootstrap_versions, **locked.versions(application)}})
    add("offline-acceptance.json", "offline", offline.passed_report(), (
        {"status": "failed", "code": "OFFLINE_FIXTURE_FAILED"},
        {"status": "failed", "code": "OFFLINE_FIXTURE_INTERRUPTED"},
    ))
    has_pass = all(outcomes[step] == "success" for step in STEPS)
    if has_pass:
        require(set(approved) == set(dep.ARTIFACT_FILES) | {
            "checkout.json", "bootstrap.json", "installed-inventory.json", "offline-acceptance.json",
        }, "Complete campaign evidence required")
    if not approved:
        return None, False
    approved["validation-manifest.json"] = dep.json_bytes({
        "schema": 1, "identity": identity, "outcomes": outcomes,
        "status": "ready_for_publication" if has_pass else "nonpassing",
        "members": {name: hashlib.sha256(data).hexdigest() for name, data in sorted(approved.items())},
    })
    destination = Path(mkdtemp(prefix="sentinel-upload-", dir=root))
    for name, data in approved.items():
        with (destination / name).open("xb") as stream:
            stream.write(data)
    return destination, has_pass


def terminal_status(outcomes, upload, readiness, artifact, digest):
    return (
        set(outcomes) == set(STEPS) | {"evidence"}
        and all(value == "success" for value in outcomes.values())
        and upload == "success" and readiness == "true"
        and NUMBER.fullmatch(artifact) is not None
        and dep.SHA256.fullmatch(digest) is not None
    )


def state_from_env(steps):
    return {step: os.environ.get(f"RESULT_{step.upper()}", "") for step in steps}


if __name__ == "__main__":
    try:
        mode = sys.argv[1]
        if mode == "identity":
            dep.publish(Path(sys.argv[2]), verified_checkout())
        elif mode == "prepare":
            destination, ready = prepare(Path(sys.argv[2]), state_from_env(STEPS))
            if destination is not None:
                with Path(os.environ["GITHUB_OUTPUT"]).open("a", encoding="utf-8") as stream:
                    print(f"directory={destination}", file=stream)
                    print(f"ready={str(ready).lower()}", file=stream)
        elif mode == "terminal":
            artifact, digest = os.environ["ARTIFACT_ID"], os.environ["ARTIFACT_SHA256"]
            passed = terminal_status(state_from_env((*STEPS, "evidence")), os.environ["RESULT_UPLOAD"],
                                     os.environ["READY"], artifact, digest)
            with Path(os.environ["GITHUB_STEP_SUMMARY"]).open("a", encoding="utf-8") as stream:
                if passed:
                    print(f"Locked validation completed. Artifact {artifact}, SHA-256 `{digest}`.", file=stream)
                else:
                    print("Locked validation has no passing terminal result.", file=stream)
            sys.exit(not passed)
        else:
            raise ValueError("Unsupported validation command")
    except (Exception, KeyboardInterrupt):
        print("CI_VALIDATION_EVIDENCE_OR_IDENTITY_REJECTED", file=sys.stderr)
        sys.exit(1)
