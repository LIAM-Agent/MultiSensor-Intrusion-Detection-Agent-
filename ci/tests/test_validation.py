"""Installation-free CI control regressions, separate from application tests."""
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import dependencies as dep
import locked_dependencies as locked
import offline_acceptance as offline
import runtime_smoke as smoke
import unit_tests as units
import validation as gate


class LockedInputsTests(unittest.TestCase):
    def test_approved_inventory(self):
        raw, pins, evidence = locked.inputs()
        self.assertEqual(locked.digest(raw), "66ab491d03ed65dd3d7009c75f59f675a503b81863a48ff65bf15e6bfd710ed9")
        self.assertEqual(len(evidence["plan"]["packages"]), 144)
        self.assertEqual(len(pins), 13)
        self.assertNotIn("pip", locked.versions(evidence["plan"]["packages"]))

    def test_missing_malformed_and_tampered_lock(self):
        raw = locked.LOCK.read_bytes()
        with TemporaryDirectory() as temp, patch.object(locked, "LOCK", Path(temp) / dep.LOCK):
            with self.assertRaises(ValueError):
                locked.inputs()
            for bad in (b"not a lock\n", raw[:-2] + b"0\n", raw + raw.splitlines()[0] + b"\n",
                        raw.replace(b"\n", b"\r\n")):
                with self.subTest(length=len(bad)):
                    locked.LOCK.write_bytes(bad)
                    with self.assertRaises(ValueError):
                        locked.inputs()

    def test_inventory_drift(self):
        official = json.loads(locked.INVENTORY.read_bytes())
        mutated = json.loads(locked.INVENTORY.read_bytes())
        mutated["plan"]["packages"].pop()
        with TemporaryDirectory() as temp, patch.object(locked, "INVENTORY", Path(temp) / "inventory.json"):
            for bad in (mutated, {**official, "plan": {**official["plan"], "direct_count": 14}}):
                locked.INVENTORY.write_text(json.dumps(bad), encoding="utf-8")
                with self.assertRaises(ValueError):
                    locked.inputs()

    def test_origin_and_wheel_preflight(self):
        valid = "https://files.pythonhosted.org/example.whl"
        locked.permitted_url(valid, "files.pythonhosted.org", "example.whl")
        for invalid in ("http://files.pythonhosted.org/example.whl", valid + "?x=1",
                        "https://other.example/example.whl", valid + ".tar.gz"):
            with self.subTest(origin=invalid), self.assertRaises(ValueError):
                locked.permitted_url(invalid, "files.pythonhosted.org", "example.whl")
        with TemporaryDirectory() as temp, patch.object(locked.OPENER, "open") as fetch:
            with self.assertRaises(ValueError):
                locked.stage_wheel({"wheel": "../source.tar.gz"}, Path(temp))
            fetch.assert_not_called()

    def test_bootstrap_mismatch_blocks(self):
        with self.assertRaisesRegex(ValueError, "Bootstrap inventory"):
            locked.verify_tooling(Path.cwd(), locked.policy(), {"pip": "24.0"})

    def test_install_report_requires_exact_package_bytes_and_inventory(self):
        with TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            wheel = root / "example-1.0-py3-none-any.whl"
            wheel.write_bytes(b"synthetic wheel")
            digest = locked.file_digest(wheel)
            graph = {"example": ("1.0", wheel.name, digest)}
            row = {
                "metadata": {"name": "Example", "version": "1.0"},
                "requested": True, "is_yanked": False, "is_direct": False,
                "download_info": {"url": wheel.as_uri(), "archive_info": {"hashes": {"sha256": digest}}},
            }
            report = {"version": "1", "pip_version": "26.2", "environment": {
                "sys_platform": "linux", "platform_machine": "x86_64",
                "implementation_name": "cpython", "python_full_version": dep.PYTHON,
            }, "install": [row]}
            self.assertEqual(locked.validate_install_report(report, graph, root, "26.2"), graph)
            for changed in ([], [row, row], [{**row, "metadata": {"name": "extra", "version": "1.0"}}],
                            [{**row, "metadata": {"name": "example", "version": "2.0"}}],
                            [{**row, "requested_extras": ["unknown"]}]):
                with self.assertRaises(ValueError):
                    locked.validate_install_report({**report, "install": changed}, graph, root, "26.2")
            wheel.write_bytes(b"tampered wheel")
            with self.assertRaises(ValueError):
                locked.validate_install_report(report, graph, root, "26.2")

    def test_install_failure_and_interruption_have_distinct_evidence(self):
        approved = locked.versions(locked.policy()["packages"])
        for error, expected in ((subprocess.CalledProcessError(1, ["pip"]), "INSTALL_PROCESS_FAILED"),
                                (KeyboardInterrupt(), "INSTALL_PROCESS_INTERRUPTED")):
            with TemporaryDirectory() as temp:
                root = Path(temp)
                private, evidence = root / "private", root / "out"
                private.mkdir()
                evidence.mkdir()
                with (patch.object(dep, "verify_environment"),
                      patch.object(locked, "verify_tooling"),
                      patch.object(locked, "installed_inventory", return_value=approved),
                      patch.object(locked, "verify_wheels"),
                      patch.object(locked, "stage_wheel"),
                      patch.object(dep, "pip_run", side_effect=error) as pip):
                    self.assertFalse(locked.provision(root, private, evidence))
                    args = pip.call_args.args
                    self.assertIn("--no-deps", args)
                    self.assertIn("--no-index", args)
                    self.assertIn("--require-hashes", args)
                self.assertEqual(gate.read_report(evidence, "dependency-status.json")["code"], expected)
                self.assertFalse((evidence / "dependency-install.json").exists())


class IdentityTests(unittest.TestCase):
    def setUp(self):
        self.env = {"GITHUB_REPOSITORY": gate.REPOSITORY, "GITHUB_REF": "refs/heads/main",
                    "GITHUB_SHA": "a" * 40, "GITHUB_RUN_ID": "123", "GITHUB_RUN_ATTEMPT": "1"}
        self.payload = {"repository": {"full_name": gate.REPOSITORY}, "ref": "refs/heads/main",
                        "deleted": False, "after": "a" * 40}

    def test_main_identity(self):
        self.assertEqual(gate.event_identity("push", self.payload, self.env)["tested_sha"], "a" * 40)
        for bad in ({"after": "b" * 40}, {"deleted": True}, {"ref": "refs/heads/other"}):
            with self.assertRaises(ValueError):
                gate.event_identity("push", {**self.payload, **bad}, self.env)

    def test_pr_records_distinct_head_base_and_merge(self):
        pr = {"number": 5, "repository": self.payload["repository"], "pull_request": {
            "base": {"sha": "b" * 40, "ref": "main", "repo": self.payload["repository"]},
            "head": {"sha": "c" * 40},
        }}
        result = gate.event_identity("pull_request", pr, {**self.env, "GITHUB_REF": "refs/pull/5/merge"})
        self.assertEqual((result["pr_base_sha"], result["pr_head_sha"], result["tested_sha"]),
                         ("b" * 40, "c" * 40, "a" * 40))
        with self.assertRaises(ValueError):
            gate.event_identity("pull_request", pr, {**self.env, "GITHUB_REF": "refs/pull/5/head"})

    def test_wrong_checkout_head_rejected(self):
        with TemporaryDirectory() as temp:
            payload = Path(temp) / "event.json"
            payload.write_text(json.dumps(self.payload), encoding="utf-8")
            with patch.dict(os.environ, {**self.env, "GITHUB_EVENT_NAME": "push", "GITHUB_EVENT_PATH": str(payload)}):
                with patch.object(gate, "git", return_value=b"b" * 40), self.assertRaisesRegex(ValueError, "commit differs"):
                    gate.verified_checkout()


class EvidenceTests(unittest.TestCase):
    def test_terminal_fails_closed(self):
        outcomes = dict.fromkeys((*gate.STEPS, "evidence"), "success")
        self.assertTrue(gate.terminal_status(outcomes, "success", "true", "123", "a" * 64))
        for step in outcomes:
            for status in ("", "failure", "skipped", "cancelled"):
                self.assertFalse(gate.terminal_status({**outcomes, step: status}, "success", "true", "123", "a" * 64))
        self.assertFalse(gate.terminal_status(outcomes, "failure", "true", "123", "a" * 64))
        self.assertFalse(gate.terminal_status(outcomes, "success", "false", "123", "a" * 64))
        self.assertFalse(gate.terminal_status(outcomes, "success", "true", "", "a" * 64))
        self.assertFalse(gate.terminal_status(outcomes, "success", "true", "123", "invalid"))

    def test_missing_successful_evidence(self):
        with TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            (root / "sentinel-private").mkdir()
            (root / "sentinel-evidence").mkdir()
            with self.assertRaises(ValueError):
                gate.prepare(root, dict.fromkeys(gate.STEPS, "success"))

    def test_unsafe_evidence_file(self):
        with TemporaryDirectory() as temp:
            target = Path(temp) / "report.json"
            target.mkdir()
            with self.assertRaises(ValueError):
                dep.read_evidence(target)
            target.rmdir()
            target.write_bytes(b"{}")
            os.link(target, target.with_suffix(".duplicate"))
            with self.assertRaises(ValueError):
                dep.read_evidence(target)

    def test_inconsistent_and_duplicate_evidence(self):
        with self.assertRaises(ValueError):
            units.strict_json(b'{"status":"passed","status":"failed"}')
        with self.assertRaises(ValueError):
            dep.check_artifact_consistency({"runtime-smoke.json": {"status": "failed"}},
                                           False, "success", "success", "skipped", "failure")

    def test_probe_failure_and_progress_not_passed(self):
        state = {"status": "failed", "probes": [
            {"module": module, "status": "unexecuted", "code": "PROBE_NOT_STARTED"}
            for module in smoke.PROBES
        ]}
        state["probes"][0].update(status="blocked", code="PROBE_INTERRUPTED_OR_INTERNAL_ERROR")
        self.assertEqual(smoke.validate_report(state)["status"], "failed")
        with self.assertRaises(ValueError):
            smoke.validate_report({**state, "status": "passed"})

    def test_interrupted_and_failed_unit_checkpoints(self):
        tests = units.inventory(Path("tests"))
        with TemporaryDirectory() as temp:
            checkpoint = Path(temp) / "checkpoint.json"
            units.write_json(checkpoint, units.checkpoint("RUNNING"))
            recovery = units.recovery_report(checkpoint, tests, "failed")
            self.assertEqual(recovery["state"], "INCOMPLETE")
            self.assertIsNone(recovery["executed"])
            self.assertEqual(recovery["completed_verified"], 0)
            outcomes = dict.fromkeys(units.selected_ids(tests), "passed")
            outcomes[next(iter(outcomes))] = "failed"
            units.write_json(checkpoint, units.checkpoint("FAIL", outcomes))
            self.assertEqual(units.recovery_report(checkpoint, tests, "failed")["state"], "FAIL")
            self.assertEqual(units.recovery_report(checkpoint, tests, "passed")["state"], "INCOMPLETE")

    def test_complete_synthetic_evidence_is_minted_only_as_ready(self):
        raw, _, inventory = locked.inputs()
        policy = locked.policy()
        with TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            (root / "sentinel-private").mkdir()
            out = root / "sentinel-evidence"
            out.mkdir()
            identity = {"tested_sha": "a" * 40}
            bootstrap = {
                "policy": policy["id"], "python": dep.PYTHON, "os": "ubuntu-24.04", "architecture": "x86_64",
                "python_archive_sha256": policy["python_archive_sha256"],
                "python_executable_sha256": policy["python_executable_sha256"], "libpython_sha256": policy["libpython_sha256"],
                "before": {}, "after": locked.versions(policy["packages"]), "pip_venv_local": True,
            }
            tests = units.inventory(Path("tests"))
            counts = dict.fromkeys(units.selected_ids(tests), "passed")
            reports = {
                "runner.json": dep.RUNNER, "checkout.json": identity, "bootstrap.json": bootstrap,
                "dependency-plan.json": inventory["plan"],
                "dependency-install.json": {**inventory["plan"], "pip_check": "passed"},
                "dependency-status.json": {"status": "passed", "code": "DEPENDENCIES_VERIFIED"},
                "installed-inventory.json": {"distributions": {
                    **bootstrap["after"], **locked.versions(inventory["plan"]["packages"]),
                }},
                "runtime-smoke.json": {"status": "passed", "probes": [
                    {"module": module, "status": "passed", "code": "PROBE_VERIFIED",
                     "native_extensions": list(native), "check": operation or None, "duration_seconds": 0}
                    for module, (native, operation) in smoke.PROBES.items()
                ]},
                "unit-results.json": units.campaign_report(
                    tests, "PASS", "UNIT_CAMPAIGN_COMPLETED", units.checkpoint("PASS", counts),
                ),
                "offline-acceptance.json": offline.passed_report(),
            }
            (out / dep.LOCK).write_bytes(raw)
            for name, data in reports.items():
                dep.publish(out / name, data)
            private = root / "sentinel-private"
            (private / "pip-install.json").write_text("private", encoding="utf-8")
            outcomes = dict.fromkeys(gate.STEPS, "success")
            with patch.object(gate, "verified_checkout", return_value=identity):
                destination, ready = gate.prepare(root, outcomes)
                self.assertTrue(ready)
                manifest = gate.read_report(destination, "validation-manifest.json")
                self.assertEqual(manifest["status"], "ready_for_publication")
                self.assertFalse((destination / "pip-install.json").exists())
                for name, digest in manifest["members"].items():
                    self.assertEqual(locked.file_digest(destination / name), digest)
                dep.publish(out / "offline-acceptance.json", {"status": "failed", "code": "OFFLINE_FIXTURE_FAILED"})
                with self.assertRaises(ValueError):
                    gate.prepare(root, outcomes)
                _, ready = gate.prepare(root, {**outcomes, "offline": "failure"})
                self.assertFalse(ready)

    def test_offline_failure_or_missing_report_never_passes(self):
        self.assertEqual(offline.passed_report()["result"], offline.EXPECTED)
        for result in ("failure", "skipped", "cancelled"):
            stages = dict.fromkeys((*gate.STEPS, "evidence"), "success")
            stages["offline"] = result
            self.assertFalse(gate.terminal_status(stages, "success", "true", "123", "a" * 64))


class PartialEvidenceConsistencyTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory())).resolve()
        (self.root / "sentinel-private").mkdir()
        self.evidence = self.root / "sentinel-evidence"
        self.evidence.mkdir()
        raw, _, inventory = locked.inputs()
        self.plan = inventory["plan"]
        self.policy = locked.policy()
        self.bootstrap = locked.versions(self.policy["packages"])
        identity = {"tested_sha": "a" * 40}
        self.enterContext(patch.object(gate, "verified_checkout", return_value=identity))
        dep.publish(self.evidence / "checkout.json", identity)
        dep.publish(self.evidence / "bootstrap.json", {
            "policy": self.policy["id"], "python": dep.PYTHON, "os": "ubuntu-24.04",
            "architecture": "x86_64", "python_archive_sha256": self.policy["python_archive_sha256"],
            "python_executable_sha256": self.policy["python_executable_sha256"],
            "libpython_sha256": self.policy["libpython_sha256"],
            "before": {}, "after": self.bootstrap, "pip_venv_local": True,
        })
        (self.evidence / dep.LOCK).write_bytes(raw)
        dep.publish(self.evidence / "runner.json", dep.RUNNER)
        dep.publish(self.evidence / "dependency-plan.json", self.plan)
        self.outcomes = dict.fromkeys(gate.STEPS, "skipped")
        for step in ("paths", "checkout", "identity", "python", "regressions", "bootstrap"):
            self.outcomes[step] = "success"
        self.outcomes.update(dependencies="failure", finalize="failure")

    def passing_dependency(self):
        dep.publish(self.evidence / "dependency-status.json", {
            "status": "passed", "code": "DEPENDENCIES_VERIFIED",
        })
        dep.publish(self.evidence / "dependency-install.json", {**self.plan, "pip_check": "passed"})
        dep.publish(self.evidence / "installed-inventory.json", {"distributions": {
            **self.bootstrap, **locked.versions(self.plan["packages"]),
        }})

    def smoke_report(self, status):
        probes = [{"module": module, "status": "unexecuted", "code": "PROBE_NOT_STARTED"}
                  for module in smoke.PROBES]
        if status == "passed":
            probes = [
                {"module": module, "status": "passed", "code": "PROBE_VERIFIED",
                 "native_extensions": list(native), "check": operation or None, "duration_seconds": 0}
                for module, (native, operation) in smoke.PROBES.items()
            ]
        elif status == "failed":
            probes[0].update(status="blocked", code="PROBE_INTERRUPTED_OR_INTERNAL_ERROR")
        else:
            probes[0].update(status="running", code="PROBE_IN_PROGRESS")
        report = {"status": status, "probes": probes}
        dep.publish(self.evidence / "runtime-smoke.json", report)
        return report

    def assert_rejected(self, **changes):
        before = set(self.root.glob("sentinel-upload-*"))
        with self.assertRaises(ValueError):
            gate.prepare(self.root, {**self.outcomes, **changes})
        self.assertEqual(set(self.root.glob("sentinel-upload-*")), before)

    def prepare_partial(self, **changes):
        directory, ready = gate.prepare(self.root, {**self.outcomes, **changes})
        self.assertIsNotNone(directory)
        self.assertFalse(ready)
        self.assertEqual(gate.read_report(directory, "validation-manifest.json")["status"], "nonpassing")
        return directory

    def test_c01a_passing_dependency_needs_successful_step(self):
        self.passing_dependency()
        for outcome in ("failure", "skipped", "cancelled", ""):
            with self.subTest(outcome=outcome):
                self.assert_rejected(dependencies=outcome)

    def test_c01b_passing_smoke_needs_successful_step_and_cannot_reuse_archive(self):
        self.passing_dependency()
        self.smoke_report("passed")
        earlier = self.prepare_partial(dependencies="success", smoke="success")
        prior_manifest = (earlier / "validation-manifest.json").read_bytes()
        for outcome in ("failure", "skipped", "cancelled", ""):
            with self.subTest(outcome=outcome):
                self.assert_rejected(dependencies="success", smoke=outcome)
                self.assertEqual((earlier / "validation-manifest.json").read_bytes(), prior_manifest)

    def test_successful_dependency_needs_status_even_with_install_proof(self):
        self.passing_dependency()
        (self.evidence / "dependency-status.json").unlink()
        self.assert_rejected(dependencies="success")

    def test_successful_smoke_needs_report_even_with_verified_dependencies(self):
        self.passing_dependency()
        self.assert_rejected(dependencies="success", smoke="success")

    def test_valid_dependency_failures_and_interruptions_are_retained(self):
        for outcome, code in (("failure", "INSTALL_PROCESS_FAILED"),
                              ("failure", "INSTALL_PROCESS_INTERRUPTED"),
                              ("cancelled", "INSTALL_PROCESS_INTERRUPTED"),
                              ("", "INSTALL_PROCESS_INTERRUPTED")):
            with self.subTest(outcome=outcome, code=code):
                report = {"status": "failed", "code": code}
                dep.publish(self.evidence / "dependency-status.json", report)
                destination = self.prepare_partial(dependencies=outcome)
                self.assertEqual(gate.read_report(destination, "dependency-status.json"), report)
                self.assertTrue((destination / "dependency-plan.json").exists())
        self.assert_rejected(dependencies="success")
        self.assert_rejected(dependencies="skipped")

    def test_valid_smoke_failure_and_incomplete_progress_keep_passing_upstream(self):
        self.passing_dependency()
        for outcome, status in (("failure", "failed"), ("failure", "running"),
                                ("cancelled", "running"), ("", "running")):
            with self.subTest(outcome=outcome, status=status):
                report = self.smoke_report(status)
                destination = self.prepare_partial(dependencies="success", smoke=outcome)
                self.assertEqual(gate.read_report(destination, "runtime-smoke.json"), report)
                self.assertEqual(gate.read_report(destination, "dependency-status.json")["status"], "passed")
        for status in ("failed", "running"):
            self.smoke_report(status)
            self.assert_rejected(dependencies="success", smoke="success")
            self.assert_rejected(dependencies="success", smoke="skipped")

    def test_skipped_stages_without_reports_preserve_upstream_evidence(self):
        for name in (dep.LOCK, "runner.json", "dependency-plan.json"):
            (self.evidence / name).unlink()
        destination = self.prepare_partial(dependencies="skipped", smoke="skipped")
        self.assertTrue((destination / "bootstrap.json").exists())
        self.assertIsNone(gate.read_report(destination, "dependency-status.json"))
        self.assertIsNone(gate.read_report(destination, "runtime-smoke.json"))

    def test_failure_stage_cannot_claim_later_install_proof(self):
        self.passing_dependency()
        dep.publish(self.evidence / "dependency-status.json", {
            "status": "failed", "code": "INSTALL_PROCESS_FAILED",
        })
        self.assert_rejected(dependencies="failure")

    def test_dependency_install_must_match_plan(self):
        self.passing_dependency()
        dep.publish(self.evidence / "dependency-install.json", {
            **self.plan, "lock_sha256": "0" * 64, "pip_check": "passed",
        })
        self.assert_rejected(dependencies="success")

    def test_stage_preparation_or_publication_failure_prevents_terminal_pass(self):
        successful = dict.fromkeys((*gate.STEPS, "evidence"), "success")
        for failed in ("dependencies", "smoke", "evidence"):
            with self.subTest(stage=failed):
                self.assertFalse(gate.terminal_status(
                    {**successful, failed: "failure"}, "success", "true", "123", "a" * 64,
                ))
        self.assertFalse(gate.terminal_status(successful, "failure", "true", "123", "a" * 64))
        self.assertTrue(gate.terminal_status(successful, "success", "true", "123", "a" * 64))


if __name__ == "__main__":
    unittest.main()
