"""Inventory and run the first Linux unit campaign with explicit test boundaries."""

import argparse
import ast
from collections import Counter
from contextlib import redirect_stderr, redirect_stdout
import json
import os
from pathlib import Path
import stat
import sys
from tempfile import NamedTemporaryFile
import unittest
from unittest.mock import patch


GROUPS = {
    "bootstrap": ("test_phase1.py", 4),
    "core": ("test_day*.py", 55),
    "frontend": ("test_frontend.py", 5),
}
MODULE_GROUPS = {
    "test_phase1": "bootstrap",
    **{f"test_day{day}": "core" for day in range(2, 10)},
    "test_frontend": "frontend",
}
DEFERRED = {
    "test_day2.PreparationTests.test_feature_order_and_finiteness": "prepared data and transformer",
    "test_day2.PreparationTests.test_capture_separation_and_original_distribution": "prepared data",
    "test_day2.PreparationTests.test_correlation_preserves_source_values_and_temporal_order": "prepared data",
    "test_day2.PreparationTests.test_sampling_reproducible_and_keeps_every_intrusion": "prepared data",
    "test_day3.DayThreeTests.test_artifact_roundtrip_and_thresholds": "prepared data and model",
    "test_day3.DayThreeTests.test_input_order_numeric_validation_and_imputation": "prepared data and model",
    "test_day3.DayThreeTests.test_binary_label_and_anomaly_direction": "prepared data and model",
    "test_day3.DayThreeTests.test_selection_respects_budget_and_is_reproducible": "synthetic estimator fit",
    "test_day4.DayFourTests.test_out_of_range_feature_abstains_without_blocking_other_predictions": "bundled model",
    "test_day4.DayFourTests.test_model_pair_predictions_and_labels_ignored": "bundled model",
    "test_day4.DayFourTests.test_batches_and_read_errors": "bundled model",
}
LIVE = {
    "test_elastic_stack.ElasticStackTests.test_services_and_index_counts",
    "test_elastic_stack.ElasticStackTests.test_saved_dashboard_queries",
}
OUTCOME_PRIORITY = {"pending": 0, "passed": 1, "unexpected_skip": 2, "failed": 3, "error": 4}


def inventory(tests):
    expected_files = {tests / f"{module}.py": group for module, group in MODULE_GROUPS.items()}
    expected_files[tests / "integration/test_elastic_stack.py"] = "integration"
    actual_files = set(tests.rglob("test_*.py"))
    if actual_files != set(expected_files):
        raise ValueError(f"Unexpected test file inventory: {sorted(str(p) for p in actual_files ^ set(expected_files))}")

    found = {}
    for path, group in expected_files.items():
        tree = ast.parse(path.read_bytes(), filename=str(path))
        for cls in (node for node in tree.body if isinstance(node, ast.ClassDef)):
            for method in cls.body:
                if not isinstance(method, (ast.FunctionDef, ast.AsyncFunctionDef)) or not method.name.startswith("test_"):
                    continue
                test_id = f"{path.stem}.{cls.name}.{method.name}"
                if test_id in found:
                    raise ValueError(f"Duplicate static test ID: {test_id}")
                found[test_id] = {"group": group, "status": "pending"}
    counts = Counter(item["group"] for item in found.values())
    if counts != {**{name: value[1] for name, value in GROUPS.items()}, "integration": len(LIVE)}:
        raise ValueError(f"Unexpected test counts: {dict(counts)}")
    if {name for name, item in found.items() if item["group"] == "integration"} != LIVE:
        raise ValueError("Unexpected live integration test IDs")
    for name, reason in DEFERRED.items():
        if name not in found or found[name]["group"] != "core":
            raise ValueError(f"Deferred test ID not found in core: {name}")
        found[name].update(status="expected_skip", reason=reason)
    for name in LIVE:
        found[name].update(status="excluded_integration", reason="requires the historical live Elastic stack")
    return found

def flatten(suite):
    for item in suite:
        if isinstance(item, unittest.TestSuite):
            yield from flatten(item)
        else:
            yield item


class CampaignResult(unittest.TestResult):
    """Checkpoint only outcomes for recognized tests that have finished."""

    def __init__(self, selected, outcomes, save):
        super().__init__()
        self.selected = selected
        self.outcomes = outcomes
        self.save = save
        self.current = {}
        self.fixture_failed = False

    def startTest(self, test):
        super().startTest(test)
        if test.id() in self.selected:
            self.current[test.id()] = "pending"
        else:
            self.fixture_failed = True

    def stopTest(self, test):
        status = self.current.pop(test.id(), "pending")
        # unittest calls stopTest from finally, including while unwinding an interruption.
        if status != "pending" and sys.exc_info()[0] is None:
            self.outcomes[test.id()] = status
            self.save()
        super().stopTest(test)

    def mark(self, test, status):
        test_id = test.id()
        if test_id not in self.current:
            self.fixture_failed = True
        elif OUTCOME_PRIORITY[status] > OUTCOME_PRIORITY[self.current[test_id]]:
            self.current[test_id] = status

    def addSuccess(self, test):
        self.mark(test, "passed")

    def addFailure(self, test, error):
        self.mark(test, "failed")

    def addError(self, test, error):
        self.mark(test, "error")

    def addSkip(self, test, reason):
        self.mark(getattr(test, "test_case", test), "unexpected_skip")

    def addExpectedFailure(self, test, error):
        self.mark(test, "unexpected_skip")

    def addUnexpectedSuccess(self, test):
        self.mark(test, "failed")

    def addSubTest(self, test, subtest, error):
        if error is not None:
            self.mark(test, "failed" if issubclass(error[0], test.failureException) else "error")


def select_group(tests, pattern, records):
    loader = unittest.TestLoader()
    suite = loader.discover(str(tests), pattern=pattern)
    if loader.errors:
        raise RuntimeError("Unit discovery failed")
    methods = list(flatten(suite))
    if Counter(test.id() for test in methods) != Counter(records.keys()):
        raise ValueError("Unexpected discovered test IDs")
    return unittest.TestSuite(test for test in methods if test.id() not in DEFERRED)


def selected_ids(records):
    return {test_id for test_id, record in records.items() if record["status"] == "pending"}


def write_json(path, value):
    stream = NamedTemporaryFile(dir=path.parent, suffix=".tmp", delete=False)
    temporary = Path(stream.name)
    try:
        with stream:
            stream.write((json.dumps(value, indent=2) + "\n").encode("utf-8"))
        temporary.replace(path)
    finally:
        temporary.unlink(missing_ok=True)


def checkpoint(state, outcomes=None, group_errors=None):
    return {"state": state, "outcomes": outcomes if outcomes is not None else {},
            "group_errors": group_errors if group_errors is not None else {}}


GROUP_ERRORS = {"DISCOVERY_FAILED", "TEST_RUNNER_FAILED", "TEST_FIXTURE_FAILED"}
COMPLETED = set(OUTCOME_PRIORITY) - {"pending"}


def strict_json(content):
    def unique_object(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("Duplicate evidence field")
            result[key] = value
        return result

    def invalid_constant(_):
        raise ValueError("Invalid JSON constant")

    return json.loads(content, object_pairs_hook=unique_object, parse_constant=invalid_constant)


def validate_checkpoint(data, records):
    if not isinstance(data, dict) or set(data) != {"state", "outcomes", "group_errors"}:
        raise ValueError("Invalid checkpoint fields")
    state, outcomes, errors = data["state"], data["outcomes"], data["group_errors"]
    if state not in ("NOT_STARTED", "RUNNING", "PASS", "FAIL") or not isinstance(outcomes, dict) or not isinstance(errors, dict):
        raise ValueError("Invalid checkpoint structure")
    selected = selected_ids(records)
    if not set(outcomes) <= selected or any(value not in COMPLETED for value in outcomes.values()):
        raise ValueError("Invalid checkpoint outcomes")
    if not set(errors) <= GROUPS.keys() or any(value not in GROUP_ERRORS for value in errors.values()):
        raise ValueError("Invalid checkpoint group diagnostics")
    passed = set(outcomes) == selected and all(value == "passed" for value in outcomes.values()) and not errors
    if any(errors.get(records[test_id]["group"]) == "DISCOVERY_FAILED" for test_id in outcomes):
        raise ValueError("Undiscovered group has outcomes")
    if state == "NOT_STARTED" and (outcomes or set(errors.values()) - {"DISCOVERY_FAILED"}):
        raise ValueError("Inconsistent pre-execution checkpoint")
    if state != "NOT_STARTED" and all(errors.get(group) == "DISCOVERY_FAILED" for group in GROUPS):
        raise ValueError("No suite could have started")
    unaccounted = {records[test_id]["group"] for test_id in selected - outcomes.keys()} - errors.keys()
    if (state == "PASS" and not passed) or (
        state == "FAIL" and (
            passed or unaccounted or "TEST_RUNNER_FAILED" in errors.values()
        )
    ):
        raise ValueError("Inconsistent checkpoint state")
    return data


def read_checkpoint(path, records):
    try:
        info = path.lstat()
    except FileNotFoundError:
        return None
    except OSError as error:
        raise ValueError("Checkpoint unavailable") from error
    try:
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size > 1024 * 1024:
            raise ValueError("Unsafe checkpoint file")
        return validate_checkpoint(strict_json(path.read_bytes()), records)
    except (OSError, ValueError, TypeError, RecursionError) as error:
        raise ValueError("Checkpoint unavailable or invalid") from error


def campaign_report(records, state, code, data):
    selected = selected_ids(records)
    outcomes = data["outcomes"]
    if state in ("NOT_STARTED", "BLOCKED"):
        unresolved = "blocked"
    elif state == "FAIL":
        unresolved = "unexecuted"
    else:
        unresolved = "unknown"
    tests = {
        test_id: {**record, "status": outcomes.get(test_id, unresolved)} if test_id in selected else record
        for test_id, record in records.items()
    }
    counts = dict.fromkeys(
        ("passed", "failed", "error", "expected_skip", "unexpected_skip", "excluded_integration",
         "blocked", "unexecuted", "unknown"), 0,
    )
    for record in tests.values():
        counts[record["status"]] += 1
    return {
        "state": state, "code": code, "static_inventory": len(records), "selected": len(selected),
        "executed": None if state == "INCOMPLETE" else len(outcomes),
        "completed_verified": len(outcomes), "counts": counts, "group_errors": data["group_errors"], "tests": tests,
    }


REPORT_CODES = {
    "PASS": {"UNIT_CAMPAIGN_COMPLETED"},
    "FAIL": {"UNIT_CAMPAIGN_COMPLETED"},
    "BLOCKED": {"UNIT_PREREQUISITES_FAILED", "UNIT_EXECUTION_NEVER_STARTED"},
    "INCOMPLETE": {"UNIT_RUNNER_INTERRUPTED", "UNIT_PROGRESS_UNKNOWN", "UNIT_OUTCOME_MISMATCH"},
}


def validate_report(report, records):
    state, code = report["state"], report["code"]
    if code not in REPORT_CODES[state]:
        raise ValueError("Invalid unit report code")
    saved_state = {"BLOCKED": "NOT_STARTED", "INCOMPLETE": "RUNNING"}.get(state, state)
    errors = report["group_errors"]
    if state == "INCOMPLETE" and all(errors.get(group) == "DISCOVERY_FAILED" for group in GROUPS):
        saved_state = "NOT_STARTED"
    data = validate_checkpoint(checkpoint(
        saved_state,
        {test_id: case["status"] for test_id, case in report["tests"].items() if case["status"] in COMPLETED},
        errors,
    ), records)
    expected = campaign_report(records, state, code, data)
    if code == "UNIT_PREREQUISITES_FAILED" and data["group_errors"]:
        raise ValueError("Unexpected progress for skipped campaign")
    if code == "UNIT_RUNNER_INTERRUPTED" and "TEST_RUNNER_FAILED" not in data["group_errors"].values():
        raise ValueError("Missing runner failure evidence")
    if json.dumps(report, sort_keys=True) != json.dumps(expected, sort_keys=True):
        raise ValueError("Invalid unit report")
    return expected


def write_summary(summary, report):
    executed = report["executed"] if report["executed"] is not None else "unknown"
    summary.write_text(
        f"### Sentinel AI unit campaign — {report['state']}\n\n"
        f"{report['code']}. Inventory: {report['static_inventory']}. Selected: {report['selected']}. "
        f"Executed: {executed}. Verified completed: {report['completed_verified']}.\n\n"
        "| Outcome | Count |\n| --- | ---: |\n"
        + "".join(f"| {outcome} | {count} |\n" for outcome, count in report["counts"].items()),
        encoding="utf-8",
    )


def run_groups(tests, records, data, save):
    sys.path.insert(0, str(tests.parent))
    try:
        with open(os.devnull, "w", encoding="utf-8") as discard, redirect_stdout(discard), redirect_stderr(discard):
            import joblib

            # The guard catches accidental loads in reviewed tests. The runner still trusts the candidate code.
            with patch.object(joblib, "load", side_effect=AssertionError("Joblib artifacts are outside this campaign")):
                for group, (pattern, _) in GROUPS.items():
                    cases = {name: item for name, item in records.items() if item["group"] == group}
                    try:
                        suite = select_group(tests, pattern, cases)
                    except Exception:
                        data["group_errors"][group] = "DISCOVERY_FAILED"
                        save()
                        continue
                    result = CampaignResult(selected_ids(cases), data["outcomes"], save)
                    data["state"] = "RUNNING"
                    save()
                    try:
                        suite.run(result)
                        if result.fixture_failed:
                            data["group_errors"][group] = "TEST_FIXTURE_FAILED"
                    except Exception:
                        data["group_errors"][group] = "TEST_RUNNER_FAILED"
                    save()
    finally:
        sys.path.remove(str(tests.parent))


def run_campaign(tests, records, state_path):
    data = checkpoint("NOT_STARTED")

    def save():
        write_json(state_path, data)

    save()
    run_groups(tests, records, data, save)
    if data["state"] == "NOT_STARTED" or "TEST_RUNNER_FAILED" in data["group_errors"].values():
        return False
    outcomes = data["outcomes"]
    passed = set(outcomes) == selected_ids(records) and set(outcomes.values()) == {"passed"} and not data["group_errors"]
    data["state"] = "PASS" if passed else "FAIL"
    validate_checkpoint(data, records)
    save()
    return passed


TERMINAL_MODE = {"PASS": "passed", "FAIL": "failed"}


def recovery_report(state_path, records, mode):
    try:
        data = read_checkpoint(state_path, records)
    except ValueError:
        return campaign_report(records, "INCOMPLETE", "UNIT_PROGRESS_UNKNOWN", checkpoint("RUNNING"))
    if data is None:
        if mode == "skipped":
            return campaign_report(records, "BLOCKED", "UNIT_PREREQUISITES_FAILED", checkpoint("NOT_STARTED"))
        return campaign_report(records, "INCOMPLETE", "UNIT_PROGRESS_UNKNOWN", checkpoint("RUNNING"))
    state = data["state"]
    if TERMINAL_MODE.get(state) == mode:
        return campaign_report(records, state, "UNIT_CAMPAIGN_COMPLETED", data)
    if state == "NOT_STARTED" and mode != "passed":
        return campaign_report(records, "BLOCKED", "UNIT_EXECUTION_NEVER_STARTED", data)
    if mode == "failed" and state == "RUNNING":
        code = "UNIT_RUNNER_INTERRUPTED" if "TEST_RUNNER_FAILED" in data["group_errors"].values() else "UNIT_PROGRESS_UNKNOWN"
    else:
        code = "UNIT_OUTCOME_MISMATCH"
    return campaign_report(records, "INCOMPLETE", code, data)


def campaign(tests, raw, out, summary, mode):
    records = inventory(tests)
    state_path = raw / "unit-checkpoint.json"
    if mode == "run":
        return run_campaign(tests, records, state_path)

    for directory in (raw, out):
        if directory.resolve() != directory or (directory.exists() and not directory.is_dir()):
            raise ValueError("Unsafe evidence directory")
    if raw.is_relative_to(out) or out.is_relative_to(raw) or (raw.exists() and out.exists() and raw.samefile(out)):
        raise ValueError("Overlapping evidence directories")
    out.mkdir(exist_ok=True)

    result_path = out / "unit-results.json"
    previous = None
    try:
        if result_path.is_symlink():
            raise ValueError("Unsafe unit report")
        if result_path.exists():
            info = result_path.lstat()
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size > 1024 * 1024:
                raise ValueError("Unsafe unit report")
            previous = validate_report(strict_json(result_path.read_bytes()), records)
    except (ValueError, TypeError, KeyError, AttributeError, RecursionError):
        previous = None
    if previous and previous["state"] in TERMINAL_MODE:
        if TERMINAL_MODE[previous["state"]] != mode:
            raise ValueError("Terminal unit report conflicts with step outcome")
        write_summary(summary, previous)
        return previous["state"] == "PASS"

    report = recovery_report(state_path, records, mode)
    write_json(result_path, report)
    write_summary(summary, report)
    return report["state"] == "PASS"


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("mode", choices=("run", "passed", "skipped", "failed", "uncertain"))
    cli.add_argument("raw", type=Path)
    cli.add_argument("out", type=Path, nargs="?")
    cli.add_argument("summary", type=Path, nargs="?")
    args = cli.parse_args()
    if args.mode != "run" and (args.out is None or args.summary is None):
        cli.error("Finalization requires an evidence directory and summary file")
    try:
        sys.exit(not campaign(Path.cwd() / "tests", **vars(args)))
    except (Exception, KeyboardInterrupt):
        print("UNIT_CAMPAIGN_INTERRUPTED_OR_UNAVAILABLE", file=sys.stderr)
        sys.exit(2)
