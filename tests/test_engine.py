# SPDX-License-Identifier: MPL-2.0
from dataclasses import FrozenInstanceError
from pathlib import Path
import sys
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'src'))
from lwg.core.config import Config, ConfigError
from lwg.core.discovery import SystemInventory
from lwg.core.engine import Assessment, Check, CheckContext, Engine
from lwg.core.policy import Decision, PolicyMode
from lwg.core.result import CheckResult, Status


class EngineTests(unittest.TestCase):
    def setUp(self):
        self.inventory = SystemInventory(None, None, None, None, None, (), False, None, ())

    def check(self, status=Status.PASS, key='health.test', **kwargs):
        return Check(key, 'health', lambda ctx: CheckResult(key, 'health', status, 'Test'), **kwargs)

    def assess(self, checks, config=Config()):
        return Engine(tuple(checks)).assess(config, inventory=self.inventory)

    def test_order_and_counts(self):
        checks = [self.check(s, 'health.' + s.value.lower()) for s in Status]
        report = self.assess(checks)
        self.assertEqual([e.result.status for e in report.evaluations], list(Status))
        self.assertEqual(report.counts, dict.fromkeys([s.value for s in Status], 1))
        self.assertFalse(report.blocking)
        self.assertTrue(report.has_evaluated_checks)
        self.assertTrue(all(e.result.duration_ms >= 0 for e in report.evaluations))
        report.counts['PASS'] = 42
        self.assertEqual(report.counts['PASS'], 1)
        with self.assertRaises(FrozenInstanceError):
            report.inventory = None

    def test_duplicate_and_invalid_registration(self):
        with self.assertRaises(ValueError):
            Engine((self.check(), self.check()))
        with self.assertRaises(TypeError):
            Engine([self.check()])
        with self.assertRaises(TypeError):
            Check('health.test', 'health', None)
        with self.assertRaises(ValueError):
            Check('INVALID', 'health', Mock())

    def test_unknown_override_before_discovery(self):
        config = Config(check_policies=(('health.typo', PolicyMode.ENFORCE),))
        with patch('lwg.core.engine.discover_system') as discover:
            with self.assertRaises(ConfigError):
                Engine((self.check(),)).assess(config)
            discover.assert_not_called()

    def test_disabled_never_calls_callbacks(self):
        probe, applicable = Mock(), Mock()
        config = Config(default_policy=PolicyMode.OFF)
        report = self.assess([Check('health.test', 'health', probe, applicable)], config)
        probe.assert_not_called()
        applicable.assert_not_called()
        self.assertEqual(report.evaluations[0].decision, Decision.IGNORE)
        self.assertFalse(report.has_evaluated_checks)

    def test_applicability(self):
        for value, status in [(False, Status.SKIP), (None, Status.UNKNOWN), (1, Status.UNKNOWN)]:
            with self.subTest(value=value):
                probe = Mock()
                report = self.assess([Check('health.test', 'health', probe, lambda c: value)],
                                     Config(default_policy=PolicyMode.ENFORCE))
                probe.assert_not_called()
                self.assertIs(report.evaluations[0].result.status, status)
                self.assertEqual(report.blocking, status is Status.UNKNOWN)

    def test_exception_continues_without_leaking_message(self):
        bad = Mock(side_effect=PermissionError('secret token'))
        for check in [Check('health.bad', 'health', bad),
                      Check('health.bad', 'health', Mock(), bad)]:
            report = self.assess([check, self.check()])
            self.assertEqual(report.counts['UNKNOWN'], 1)
            self.assertEqual(report.counts['PASS'], 1)
            self.assertNotIn('secret token', repr(report))

    def test_invalid_return_contract(self):
        for candidate in [None, True, CheckResult('health.other', 'health', Status.PASS, 'Wrong'),
                          CheckResult('health.test', 'other', Status.PASS, 'Wrong')]:
            report = self.assess([Check('health.test', 'health', lambda c: candidate)])
            self.assertEqual(report.counts['UNKNOWN'], 1)

    def test_policy_overrides(self):
        config = Config(check_policies=(('health.test', PolicyMode.ENFORCE),))
        for status in (Status.FAIL, Status.UNKNOWN):
            report = self.assess([self.check(status)], config)
            self.assertTrue(report.blocking)
            self.assertIs(report.evaluations[0].result.status, status)

    def test_empty_registry_not_success(self):
        report = self.assess([])
        self.assertFalse(report.has_evaluated_checks)
        self.assertFalse(report.blocking)
        self.assertEqual(sum(report.counts.values()), 0)

    def test_interrupt_propagates(self):
        with self.assertRaises(KeyboardInterrupt):
            self.assess([Check('health.test', 'health', Mock(side_effect=KeyboardInterrupt))])

    def test_runner_config_forwarded(self):
        context = CheckContext(Config(timeout_seconds=2, max_output_bytes=123), self.inventory)
        with patch('lwg.core.engine.run_command') as run:
            self.assertIs(context.run(['/usr/bin/true']), run.return_value)
            run.assert_called_once_with(['/usr/bin/true'], timeout=2, max_output_bytes=123)

    def test_discovery_once(self):
        with patch('lwg.core.engine.discover_system', return_value=self.inventory) as discover:
            report = Engine((self.check(),)).assess(Config())
            discover.assert_called_once_with()
            self.assertIs(report.inventory, self.inventory)

    def test_invalid_inputs(self):
        engine = Engine((self.check(),))
        with self.assertRaises(TypeError):
            engine.assess(None)
        with self.assertRaises(TypeError):
            engine.assess(Config(), inventory=True)
