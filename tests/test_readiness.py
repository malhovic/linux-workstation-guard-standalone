# SPDX-License-Identifier: MPL-2.0
import json
import os
from pathlib import Path
import stat
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import test_cli
from lwg.checks.readiness import CHECKS
from lwg.core.config import Config, ConfigError, parse_config
from lwg.core.engine import Engine
from lwg.core.maintenance import PackageObservation, ServiceObservation, observe_packages, observe_services
from lwg.core.runner import CommandOutcome, CommandResult
from lwg.core.storage import Capacity, FilesystemObservation, StorageObservation, StorageView, observe_storage


def reply(stdout='', outcome=CommandOutcome.SUCCESS, stderr=''):
    return CommandResult(outcome, 0 if outcome is CommandOutcome.SUCCESS else 1, stdout, stderr, 0)


def units(*names):
    rows = [[name, 'untrusted description', 'loaded', 'failed', 'failed', '',
             '/org/freedesktop/systemd1/unit/x', 0, '', '/'] for name in names]
    return json.dumps({'type': 'a(ssssssouso)', 'data': [rows]})


class ReadinessTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.cli = test_cli.CLITests()
        self.cli.setUp()

    def file(self, name, data):
        target = self.root / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(data)

    def test_package_states(self):
        run = Mock(return_value=reply('pkg:amd64\tinstalled\tok\n'
                                      'leftover\tconfig-files\tok\n'
                                      'interrupted\tunpacked\tok\n'
                                      'repair\tinstalled\treinstreq\n'
                                      'trigger\ttriggers-pending\tok\n'))
        data = observe_packages('debian', run)
        self.assertEqual((data.state, data.installed), ('observed', 1))
        self.assertEqual(data.incomplete, ('interrupted (unpacked, ok)', 'repair (installed, reinstreq)'))
        self.assertEqual(data.pending, ('trigger (triggers-pending)',))
        self.assertEqual(run.call_args.args[0][:2], ['/usr/bin/dpkg-query', '-W'])

    def test_package_unavailability_and_untrusted_output(self):
        run = Mock()
        self.assertEqual(observe_packages('fedora', run).state, 'unsupported_distribution')
        self.assertEqual(observe_packages(None, run).state, 'distribution_unknown')
        run.assert_not_called()
        for result in (
            reply('pkg\tinstalled\tok\n', CommandOutcome.OUTPUT_LIMIT),
            reply(outcome=CommandOutcome.NOT_FOUND),
            reply(outcome=CommandOutcome.PERMISSION_DENIED),
            reply('pkg\tinstalled\tok\n', stderr='warning'),
            reply('pkg\tinvented\tok\n'),
            reply('pkg\tinstalled\tok\npkg\tunpacked\tok\n'),
            reply('leftover\tconfig-files\tok\n'),
        ):
            with self.subTest(result=result):
                self.assertNotEqual(observe_packages('ubuntu', Mock(return_value=result)).state, 'observed')

    def test_service_success_failed_and_duplicates(self):
        run = Mock(return_value=reply(units()))
        self.assertEqual(observe_services(run, self.root).failed, ())
        self.assertEqual(observe_services(run, self.root).state, 'observed')
        run.return_value = reply(units('z.service', r'demo@x\x2dy.service', 'z.service'))
        self.assertEqual(observe_services(run, self.root).failed, (r'demo@x\x2dy.service', 'z.service'))
        self.assertIn('--auto-start=no', run.call_args.args[0])
        self.assertIn('ListUnitsByPatterns', run.call_args.args[0])

    def test_service_unsupported_unavailable_and_malformed(self):
        self.file('proc/1/comm', 'runit\n')
        run = Mock()
        self.assertEqual(observe_services(run, self.root).state, 'unsupported_manager')
        run.assert_not_called()
        self.file('proc/1/comm', 'systemd\n')
        for result in (reply('', CommandOutcome.NONZERO_EXIT), reply('', CommandOutcome.NOT_FOUND),
                       reply(units(), CommandOutcome.PERMISSION_DENIED), reply('', CommandOutcome.TIMEOUT),
                       reply(units().replace('[[]]', '[]')), reply(units('bad.timer')),
                       reply(units('bad.service').replace('"failed"', '"inactive"')),
                       reply(units(), stderr='warning')):
            with self.subTest(result=result):
                self.assertNotEqual(observe_services(Mock(return_value=result), self.root).state, 'observed')

    def test_storage_groups_shared_filesystems_and_preserves_mount_flags(self):
        self.file('proc/self/mountinfo', '1 0 8:1 / / rw - ext4 /dev/test rw\n'
                                        '2 1 8:1 /tmp /tmp ro - ext4 /dev/test rw\n'
                                        '3 1 8:2 / /boot/efi rw - vfat /dev/test2 rw\n')
        for name in ('boot/efi', 'tmp', 'var/lib/dpkg'):
            (self.root / name).mkdir(parents=True)

        def snapshot(path):
            esp = path == self.root / 'boot/efi'
            tmp = path == self.root / 'tmp'
            info = SimpleNamespace(st_mode=stat.S_IFDIR, st_dev=os.makedev(8, 2 if esp else 1))
            stats = SimpleNamespace(f_flag=os.ST_RDONLY if tmp else 0, f_fsid=2 if esp else 1,
                                    f_frsize=1024, f_blocks=100, f_bavail=40 if tmp else 50,
                                    f_files=0 if esp else 100, f_favail=0 if esp else 20)
            return info, stats

        with patch('lwg.core.storage._snapshot', side_effect=snapshot):
            observed = observe_storage(dpkg=True, uefi=True, root=self.root)
        self.assertEqual(len(observed.filesystems), 2)
        root, efi = observed.filesystems
        self.assertEqual(root.capacity.bytes_available, 40 * 1024)
        self.assertEqual([(v.path, v.mount_state, v.read_only) for v in root.paths],
                         [('/', 'mounted', False), ('/boot', 'shared_path', False),
                          ('/tmp', 'mounted', True), ('/var/lib/dpkg', 'shared_path', False)])
        self.assertFalse(efi.capacity.inodes_applicable)
        self.assertFalse(observed.issues)
        self.assertIn('/var/cache/apt/archives: directory missing', observed.notes)

    def test_storage_missing_mount_and_inaccessible_capacity(self):
        self.file('proc/self/mountinfo', '1 0 8:1 / / rw - ext4 /dev/test rw\n')
        with patch('lwg.core.storage._snapshot', side_effect=PermissionError):
            data = observe_storage(dpkg=False, uefi=True, root=self.root)
        self.assertIn('/: capacity unavailable', data.issues)
        self.assertIn('/tmp: directory missing', data.issues)
        self.assertIn('No visible ESP mount at /boot/efi or /efi', data.issues)
        self.file('proc/self/mountinfo', 'bad\n')
        with patch('lwg.core.storage._snapshot', side_effect=PermissionError):
            data = observe_storage(dpkg=False, uefi=False, root=self.root)
        self.assertIn('Mount namespace inventory unavailable or malformed', data.issues)

    def test_storage_capacity_threshold_boundaries_and_inodes(self):
        check = next(check for check in CHECKS if check.check_id == 'storage.capacity')
        config = Config(min_free_space_percent=10, min_free_inode_percent=5)
        for capacity, readonly, expected in (
            (Capacity(100, 10, 100, 5, True), False, 'PASS'),
            (Capacity(100, 9, 100, 5, True), False, 'WARN'),
            (Capacity(100, 10, 100, 4, True), False, 'WARN'),
            (Capacity(100, 10, 100, 0, True), False, 'FAIL'),
            (Capacity(100, 0, None, None, False), False, 'FAIL'),
            (Capacity(100, 10, None, None, False), True, 'WARN'),
            (Capacity(100, 10, None, None, True), False, 'UNKNOWN'),
        ):
            group = FilesystemObservation((StorageView('/', 'mounted', readonly),), capacity)
            with patch('lwg.checks.readiness.observe_storage',
                       return_value=StorageObservation((group,), (), ())):
                assessment = Engine((check,)).assess(config, inventory=self.cli.inventory)
            self.assertEqual(assessment.evaluations[0].result.status, expected)

    def test_config_and_enforcement_remain_explicit(self):
        config = parse_config(b'schema_version=1\n[storage]\nmin_free_space_percent=0\nmin_free_inode_percent=100\n')
        self.assertEqual((config.min_free_space_percent, config.min_free_inode_percent), (0, 100))
        for setting in ('min_free_space_percent=-1', 'min_free_inode_percent=101',
                        'min_free_space_percent=true', 'min_free_inode_percent=1.0', 'typo=1'):
            with self.assertRaises(ConfigError):
                parse_config(('schema_version=1\n[storage]\n' + setting).encode())
        package = PackageObservation('observed', 100, ('bad (unpacked, ok)',))
        self.file('policy.toml', 'schema_version=1\n[policy]\ndefault="enforce"\n')
        args = ['--config', str(self.root / 'policy.toml'), '--format', 'json', 'health']
        code, out, err = self.cli.invoke(args, packages=package)
        self.assertEqual((code, err), (0, ''))
        report = json.loads(out)
        self.assertEqual(report['schema_version'], 1)
        entry = next(e for e in report['evaluations'] if e['result']['check_id'] == 'package.integrity')
        self.assertEqual((entry['result']['status'], entry['mode'], entry['decision']), ('FAIL', 'warn', 'advisory'))
        self.file('policy.toml', 'schema_version=1\n[policy.checks]\n"package.integrity"="enforce"\n')
        self.assertEqual(self.cli.invoke(args, packages=package)[0], 1)

    def test_pending_triggers_and_failed_services_are_advisory(self):
        package = PackageObservation('observed', 100, pending=('sample (triggers-awaited)',))
        service = ServiceObservation('observed', ('sample.service',))
        code, out, err = self.cli.invoke(['--format', 'json', 'health'], packages=package, services=service)
        self.assertEqual((code, err), (0, ''))
        checks = {row['result']['check_id']: row for row in json.loads(out)['evaluations']}
        for key in ('package.integrity', 'services.failed'):
            self.assertEqual((checks[key]['result']['status'], checks[key]['decision']), ('WARN', 'advisory'))
        self.assertEqual(checks['services.failed']['result']['evidence'], ['sample.service'])

    def test_disabled_readiness_checks_do_not_probe(self):
        with patch('lwg.checks.readiness.observe_packages') as pkg, \
                patch('lwg.checks.readiness.observe_services') as services, \
                patch('lwg.checks.readiness.observe_storage') as storage:
            assessment = Engine(CHECKS).assess(
                parse_config(b'schema_version=1\n[policy]\ndefault="off"\n'),
                inventory=self.cli.inventory)
        self.assertEqual(assessment.counts['SKIP'], 3)
        for probe in (pkg, services, storage):
            probe.assert_not_called()
