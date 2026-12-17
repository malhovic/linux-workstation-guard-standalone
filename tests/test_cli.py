# SPDX-License-Identifier: MPL-2.0
import contextlib
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'src'))
from lwg.cli import main
from lwg.core.discovery import OSInfo, PowerInventory, SystemInventory
from lwg.core.maintenance import PackageObservation, ServiceObservation
from lwg.core.runner import CommandOutcome
from lwg.core.storage import Capacity, FilesystemObservation, StorageObservation, StorageView
from types import SimpleNamespace


class CLITests(unittest.TestCase):
    def setUp(self):
        self.inventory = SystemInventory(OSInfo('ubuntu', 'Ubuntu', '26.04', ('debian',)),
                                         'test-kernel', 'x86_64', 24, 'uefi', (), True, True, (),
                                         PowerInventory(complete=True, battery_present=False))
        filesystem = FilesystemObservation((StorageView('/', 'mounted', False),), Capacity(100, 50, 10, 5, True))
        self.storage = StorageObservation((filesystem,), (), ())

    def invoke(self, args, inventory=None, outcome=CommandOutcome.SUCCESS, stdout='test-kernel\n', uid=1000,
               packages=PackageObservation('observed', 1), services=ServiceObservation('observed')):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err), \
             patch('lwg.cli.os.geteuid', return_value=uid), \
             patch('lwg.cli.discover_system', return_value=inventory or self.inventory), \
             patch('lwg.core.engine.discover_system', return_value=inventory or self.inventory), \
             patch('lwg.checks.readiness.observe_packages', return_value=packages), \
             patch('lwg.checks.readiness.observe_services', return_value=services), \
             patch('lwg.checks.readiness.observe_storage', return_value=self.storage), \
             patch('lwg.core.engine.run_command', return_value=SimpleNamespace(outcome=outcome, stdout=stdout)):
            try:
                code = main(args)
            except SystemExit as exc:
                code = exc.code
        return code, out.getvalue(), err.getvalue()

    def test_help_version(self):
        for option, expected in [('--help', 'discover'), ('--version', '0.1.0b1')]:
            code, out, err = self.invoke([option])
            self.assertEqual(code, 0)
            self.assertIn(expected, out)
            self.assertFalse(err)

    def test_discovery_json(self):
        code, out, err = self.invoke(['--format', 'json', 'discover'])
        self.assertEqual(code, 0)
        self.assertFalse(err)
        self.assertFalse(json.loads(out)['inventory']['nvidia_present'])

    def test_health_json(self):
        code, out, err = self.invoke(['--format', 'json', 'health'])
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)['counts']['PASS'], 7)
        self.assertFalse(err)

    def test_advisory_mismatch(self):
        code, out, _ = self.invoke(['--format', 'json', 'health'], stdout='other')
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)['counts']['FAIL'], 1)

    def test_unknown_command(self):
        code, out, _ = self.invoke(['--format', 'json', 'health'], outcome=CommandOutcome.NOT_FOUND)
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)['counts']['UNKNOWN'], 1)

    def test_enforced_and_off(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / 'config.toml'
            for mode, expected in [('enforce', 1), ('off', 0)]:
                p.write_text(f'schema_version=1\n[policy]\ndefault="{mode}"\n')
                code, out, _ = self.invoke(['--config', str(p), '--format', 'json', 'health'], stdout='other')
                self.assertEqual(code, expected)
                report = json.loads(out)
                self.assertEqual(report['blocking'], mode == 'enforce')
                self.assertEqual(report['has_evaluated_checks'], mode != 'off')

    def test_bad_config_and_args(self):
        for args in [['--config', '/nonexistent/lwg.toml', 'health'], ['invalid'], ['--config', 'x', 'discover']]:
            code, out, err = self.invoke(args)
            self.assertEqual(code, 2)
            self.assertFalse(out)
            self.assertTrue(err)

    def test_text_escapes_controls(self):
        code, out, _ = self.invoke(['health'], stdout='\x1b[31m')
        self.assertEqual(code, 0)
        self.assertNotIn('\x1b', out)
        self.assertIn('not establish workstation health', out)

    def test_root_refusal(self):
        code, out, err = self.invoke(['health'], uid=0)
        self.assertEqual(code, 3)
        self.assertFalse(out)
        self.assertIn('privileged', err)

    def test_incomplete_inventory(self):
        inv = SystemInventory(None, None, None, None, None, (), False, None, ('missing',))
        code, out, _ = self.invoke(['--format', 'json', 'health'], inventory=inv)
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)['counts']['UNKNOWN'], 4)

    def test_interrupt_and_error(self):
        for failure, expected in [(KeyboardInterrupt(), 130), (RuntimeError('secret'), 3)]:
            with patch('lwg.cli.os.geteuid', return_value=1000), patch('lwg.cli.discover_system', side_effect=failure), contextlib.redirect_stderr(io.StringIO()) as err:
                self.assertEqual(main(['discover']), expected)
                self.assertNotIn('secret', err.getvalue())
