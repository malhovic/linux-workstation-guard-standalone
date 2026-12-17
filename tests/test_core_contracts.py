# SPDX-License-Identifier: MPL-2.0
import dataclasses
import json
import pathlib
import sys
import unittest

# Keep the existing uninstalled-source test workflow.
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "src"))
from lwg.core.result import CheckResult, Status
from lwg.core.policy import Decision, PolicyMode, evaluate


def result(status=Status.PASS, **kwargs):
    return CheckResult("security.secure_boot", "security", status, "Fixture", **kwargs)


class ResultTests(unittest.TestCase):
    def test_status_values(self):
        self.assertEqual({s.value for s in Status}, {"PASS", "WARN", "FAIL", "SKIP", "UNKNOWN"})

    def test_immutable(self):
        with self.assertRaises(dataclasses.FrozenInstanceError):
            result().status = Status.FAIL

    def test_json_compatible(self):
        data = json.loads(json.dumps(dataclasses.asdict(result(Status.UNKNOWN, evidence=("unreadable",)))))
        self.assertEqual(data["status"], "UNKNOWN")
        self.assertEqual(data["evidence"], ["unreadable"])

    def test_invalid_status(self):
        with self.assertRaises(TypeError):
            result("PASS")

    def test_invalid_identifiers(self):
        for value in ("", "bad id", "../bad", "Upper", None):
            for check_id, category in ((value, "security"), ("security.boot", value)):
                with self.subTest(check_id=check_id, category=category), self.assertRaises(ValueError):
                    CheckResult(check_id, category, Status.PASS, "Fixture")

    def test_invalid_message(self):
        for value in ("", " ", None):
            with self.subTest(value=value), self.assertRaises(ValueError):
                CheckResult("test", "test", Status.PASS, value)

    def test_invalid_evidence(self):
        for value in (["mutable"], (1,), "text"):
            with self.subTest(value=value), self.assertRaises(TypeError):
                result(evidence=value)

    def test_invalid_optional_text(self):
        for field in ("expected", "observed", "remediation"):
            with self.subTest(field=field), self.assertRaises(TypeError):
                result(**{field: {"mutable": True}})

    def test_duration(self):
        for value in (0, 1.5, None):
            self.assertEqual(result(duration_ms=value).duration_ms, value)
        for value in (-1, float("nan"), float("inf"), True, "1"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                result(duration_ms=value)


class PolicyTests(unittest.TestCase):
    def test_full_policy_matrix(self):
        expected = {
            Status.PASS: (Decision.IGNORE, Decision.ALLOW, Decision.ALLOW),
            Status.WARN: (Decision.IGNORE, Decision.ADVISORY, Decision.ADVISORY),
            Status.FAIL: (Decision.IGNORE, Decision.ADVISORY, Decision.BLOCK),
            Status.SKIP: (Decision.IGNORE, Decision.NOT_APPLICABLE, Decision.NOT_APPLICABLE),
            Status.UNKNOWN: (Decision.IGNORE, Decision.ADVISORY, Decision.BLOCK),
        }
        self.assertEqual(set(expected), set(Status))
        for status, decisions in expected.items():
            for mode, decision in zip((PolicyMode.OFF, PolicyMode.WARN, PolicyMode.ENFORCE), decisions):
                with self.subTest(status=status, mode=mode):
                    observation = result(status)
                    evaluated = evaluate(observation, mode)
                    self.assertIs(evaluated.result, observation)
                    self.assertIs(evaluated.result.status, status)
                    self.assertIs(evaluated.mode, mode)
                    self.assertIs(evaluated.decision, decision)
                    self.assertEqual(evaluated.blocking, decision is Decision.BLOCK)

    def test_invalid_policy(self):
        for mode in ("enforce", "typo", None):
            with self.subTest(mode=mode), self.assertRaises(TypeError):
                evaluate(result(), mode)

    def test_invalid_result(self):
        with self.assertRaises(TypeError):
            evaluate(None, PolicyMode.ENFORCE)

    def test_immutable_evaluation(self):
        with self.assertRaises(dataclasses.FrozenInstanceError):
            evaluate(result(), PolicyMode.WARN).decision = Decision.BLOCK
