# SPDX-License-Identifier: MPL-2.0
from copy import deepcopy
import io
import json
import os
from pathlib import Path
import stat
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest.mock import Mock, patch

import test_cli
from lwg.cli import main
from lwg.core.config import Config
from lwg.core.engine import CheckContext
from lwg.core.runner import CommandOutcome, CommandResult
from lwg.core.snapshot import (MAX_BYTES, SNAPSHOT_VERSION, SnapshotError, _domain, _graphics, _record, capture_snapshot,
                               compare_snapshots, load_snapshot, save_snapshot, validate_snapshot)
from lwg.core.transaction import classify_package, compare_versions, inspect_transaction, parse_simulation


EMPTY = '0 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.\n'


def response(output='', outcome=CommandOutcome.SUCCESS, error=''):
    return CommandResult(outcome, 0 if outcome is CommandOutcome.SUCCESS else 1, output, error, 0)


def snapshot():
    return {'kind': 'maintenance_snapshot', 'schema_version': SNAPSHOT_VERSION,
            'observed_at': '2026-12-11T12:00:00+00:00',
            'scope': {'distribution': 'ubuntu', 'version': '26.04', 'architecture': 'x86_64'},
            'configuration': {'min_free_space_percent': 5, 'min_free_inode_percent': 5,
                              'timeout_seconds': 5, 'max_output_bytes': 262144},
            'domains': {'packages': _domain({'sample': _record('installed', 'ok', '1.0')}),
                        'kernels': _domain({'6.8': _record(True, 'installed', 'present', 'present', 'present')}),
                        'graphics': _domain({}), 'services': _domain({}),
                        'storage': _domain({
                            path: _record('mounted' if path == '/' else 'shared_path',
                                          False, 100, 50, True, 10, 5)
                            for path in ('/', '/boot', '/tmp', '/var/lib/dpkg')})}}


def graphics_sample(*, count=1, kind='loadable', vermagic='6.8', omitted=False,
                    firmware_metadata=True, declarations_complete=True, declared=2, visible=1, unresolved=1):
    return [[count, _record(kind, 'in_tree' if kind == 'loadable' else 'unknown', None, vermagic, None,
                            True, True, omitted, True if kind == 'loadable' else None,
                            firmware_metadata, declarations_complete, declared, visible, unresolved)]]


class TransactionTests(unittest.TestCase):
    def test_empty_and_unsupported(self):
        run = Mock(side_effect=[response(EMPTY), response()])
        self.assertEqual(inspect_transaction('debian', run).state, 'observed')
        self.assertEqual(run.call_count, 2)
        run.reset_mock()
        self.assertEqual(inspect_transaction('fedora', run).state, 'unsupported')
        self.assertEqual(inspect_transaction(None, run).state, 'unavailable')
        run.assert_not_called()

    def test_classifies_actions_and_transient_breaks(self):
        text = ('The following packages have been kept back:\n  phased\n'
                '1 upgraded, 1 newly installed, 1 downgraded, 1 to remove and 1 not upgraded.\n'
                'Inst linux-image-6.1 (2.0 Example [amd64]) [package:amd64 on package:i386] [transient ]\n'
                'Inst mesa-vulkan-drivers:amd64 [1.2] (1.10 Example [amd64])\n'
                'Inst dkms [6:2.0] (5:9.9 Example [all])\n'
                'Remv old-firmware [1.0]\n'
                'Conf linux-image-6.1 (2.0 Example [amd64])\n'
                'Conf mesa-vulkan-drivers:amd64 (1.10 Example [amd64])\n'
                'Conf dkms (5:9.9 Example [all])\n')
        proposal = inspect_transaction('ubuntu', Mock(side_effect=[response(text), response('held-app\n')]))
        self.assertEqual(proposal.state, 'observed')
        self.assertEqual({item.package: item.action for item in proposal.changes},
                         {'linux-image-6.1': 'install', 'mesa-vulkan-drivers:amd64': 'upgrade',
                          'dkms': 'downgrade', 'old-firmware': 'remove', 'held-app': 'held',
                          'phased': 'deferred'})
        for name, expected in {
            'linux-image-6.1': ('kernel_image',), 'linux-headers-foo': ('kernel_headers',),
            'linux-modules-nvidia-595-open': ('kernel_module', 'graphics_driver'),
            'firmware-amd-graphics': ('firmware',), 'grub-efi-amd64': ('boot',),
            'xserver-xorg-video-intel': ('graphics_driver',), 'virtualbox-dkms': ('external_module',),
            'systemd-boot': ('boot', 'system_core'), 'mesa-vulkan-drivers:amd64': ('graphics_userspace',),
            'misc': ('unclassified',),
        }.items():
            self.assertEqual(classify_package(name), expected)

    def test_debian_version_order(self):
        for before, after in [('1.0~rc1', '1.0'), ('1.09', '1.10'), ('2.5-1', '2.5-1+b1'),
                              ('2.0-9', '2.0-12'), ('999', '1:1')]:
            self.assertGreater(compare_versions(before, after), 0)
            self.assertLess(compare_versions(after, before), 0)
        self.assertEqual(compare_versions('1.00', '1.0-0'), 0)
        with self.assertRaises(ValueError):
            compare_versions('invalid', '1.0')

    def test_malformed_conflicts_and_truncation_never_empty_success(self):
        for text in ('', EMPTY.rstrip(), EMPTY + 'Inst malformed\n',
                     EMPTY + 'Inst sample (1 Example [all])\n',
                     '1 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.\n'
                     'Inst test [1] (2 Example [all])\nConf test (3 Example [all]) [broken ]\n',
                     '0 upgraded, 0 newly installed, 0 to remove and 2 not upgraded.\n',
                     'The following packages have been kept back:\n' + EMPTY,
                     'The following packages will be upgraded:\n  unexpected\n' + EMPTY,
                     'The following packages will be reinstalled:\n  unexpected\n' + EMPTY,
                     'The following held packages will be changed:\n  unexpected\n' + EMPTY,
                     EMPTY + 'Conf orphan (1 Example [all])\n'):
            with self.subTest(text=text):
                self.assertEqual(parse_simulation(text).state, 'incomplete')
        for outcome in (CommandOutcome.PERMISSION_DENIED, CommandOutcome.NOT_FOUND, CommandOutcome.TIMEOUT,
                        CommandOutcome.OUTPUT_LIMIT, CommandOutcome.NONZERO_EXIT):
            proposal = inspect_transaction('ubuntu', Mock(return_value=response(EMPTY, outcome)))
            self.assertEqual((proposal.state, proposal.changes), ('unavailable', ()))

    def test_reinstall_deferred_hold_and_unresolved_are_distinct(self):
        text = ('The following packages have been kept back:\n  delayed\n'
                'The following packages will be reinstalled:\n  restored\n'
                '0 upgraded, 0 newly installed, 1 reinstalled, 0 to remove and 1 not upgraded.\n'
                'Inst restored [1.2] (1.2 Example [amd64])\nConf restored (1.2 Example [amd64])\n')
        declared = inspect_transaction('debian', Mock(side_effect=[response(text), response('delayed\n')]))
        self.assertEqual(declared.state, 'observed')
        self.assertEqual({(row.package, row.action) for row in declared.changes},
                         {('restored', 'reinstall'), ('delayed', 'deferred'), ('delayed', 'held')})
        broken = parse_simulation(text.replace('Conf restored (1.2 Example [amd64])\n', ''))
        self.assertEqual(broken.state, 'incomplete')
        self.assertIn(('restored', 'unresolved'), {(row.package, row.action) for row in broken.changes})
        missing = parse_simulation('Upgrading:\n  missing\n' + EMPTY)
        self.assertEqual(missing.state, 'incomplete')
        self.assertEqual([(row.package, row.action) for row in missing.changes], [('missing', 'unresolved')])

    def test_fixed_simulation_and_private_configuration(self):
        paths = []

        def run(argv):
            self.assertEqual(argv[0], '/usr/bin/env')
            config = Path(argv[1].removeprefix('APT_CONFIG='))
            paths.append(config)
            self.assertEqual(stat.S_IMODE(config.parent.stat().st_mode), 0o700)
            private_config = config.read_text()
            self.assertIn('Dir::Etc::Parts', private_config)
            self.assertIn('Dir::Cache::pkgcache "";', private_config)
            self.assertIn('Dir::Cache::srcpkgcache "";', private_config)
            self.assertIn('Debug::NoLocking "true";', private_config)
            self.assertEqual(list((config.parent / 'parts').iterdir()), [])
            self.assertEqual((config.parent / 'main').read_bytes(), b'')
            if argv[2] == '/usr/bin/apt-get':
                self.assertIn('--simulate', argv)
                self.assertIn('Debug::NoLocking=true', argv)
                self.assertIn('Dir::Cache::pkgcache=', argv)
                self.assertIn('APT::Update=false', argv)
                self.assertEqual(argv[-1], 'upgrade')
                return response(EMPTY)
            self.assertEqual(argv[2:], ['/usr/bin/apt-mark', 'showhold'])
            return response(outcome=CommandOutcome.TIMEOUT)

        proposal = inspect_transaction('debian', run)
        self.assertEqual(proposal.state, 'incomplete')
        self.assertEqual(len(set(paths)), 1)
        self.assertFalse(paths[0].exists())


class SnapshotTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        cli = test_cli.CLITests()
        cli.setUp()
        self.inventory = cli.inventory

    def test_round_trip_private_and_atomic_no_overwrite(self):
        document = snapshot()
        path = self.root / 'snapshot.json'
        save_snapshot(path, document)
        self.assertEqual(load_snapshot(path), document)
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        with self.assertRaises(SnapshotError):
            save_snapshot(path, document)
        link = self.root / 'link'
        link.symlink_to(path)
        for operation in (lambda: load_snapshot(link), lambda: save_snapshot(link, document)):
            with self.assertRaises(SnapshotError):
                operation()
        self.assertEqual(set(self.root.iterdir()), {path, link})

    def test_rejects_oversized_malformed_duplicate_and_special_files(self):
        path = self.root / 'input'
        for data in (b'a' * (MAX_BYTES + 1), b'\xff', b'{', b'{"scope": 1,"scope": 2}'):
            path.write_bytes(data)
            with self.assertRaises(SnapshotError):
                load_snapshot(path)
        fifo = self.root / 'fifo'
        os.mkfifo(fifo)
        with self.assertRaises(SnapshotError):
            load_snapshot(fifo)
        for version in (True, 1, 3, '2'):
            doc = snapshot()
            doc['schema_version'] = version
            with self.assertRaises(SnapshotError):
                validate_snapshot(doc)
        doc = snapshot()
        doc['domains']['storage']['records']['/private'] = _record()
        with self.assertRaises(SnapshotError):
            validate_snapshot(doc)

    def test_changes_findings_and_unknown_comparisons(self):
        before, after = snapshot(), snapshot()
        before['domains']['services']['records'] = {name + '.service': _record()
                                                    for name in ('fixed', 'still')}
        after['domains']['services']['records'] = {name + '.service': _record()
                                                   for name in ('new', 'still')}
        before['domains']['packages']['records'] = {'sample': _record('half-configured', 'ok', '1.0')}
        after['domains']['packages']['records'] = {'sample': _record('installed', 'ok', '2.0')}
        key = 'xe@xe@6.8@primary@xe'
        before['domains']['graphics']['records'] = {key: graphics_sample(vermagic='6.7')}
        after['domains']['graphics']['records'] = {key: graphics_sample(
            kind='unknown', vermagic=None, firmware_metadata=False,
            declarations_complete=None, declared=0, visible=0, unresolved=0)}
        result = compare_snapshots(before, after)['domains']
        self.assertEqual({row['record']: row['finding'] for row in result['services']['findings']},
                         {'fixed.service': 'disappeared', 'new.service': 'new', 'still.service': 'unchanged'})
        self.assertEqual(result['packages']['changes'][0]['change'], 'changed')
        self.assertEqual(result['packages']['findings'], [{'record': 'sample', 'finding': 'resolved'}])
        self.assertEqual(result['graphics']['uncomparable_records'], [key])
        self.assertEqual(result['graphics']['findings'], [])
        incomplete = deepcopy(after)
        incomplete['domains']['services'] = _domain({}, 'incomplete')
        self.assertEqual(compare_snapshots(before, incomplete)['domains']['services']['state'], 'uncomparable')
        incomplete['scope']['distribution'] = 'debian'
        self.assertTrue(all(d['state'] == 'uncomparable' for d in
                            compare_snapshots(before, incomplete)['domains'].values()))
        after['configuration']['min_free_space_percent'] = 10
        self.assertEqual(compare_snapshots(before, after)['domains']['storage']['reason'], 'threshold_mismatch')

    def test_rejects_contradictory_coverage_flags_and_records(self):
        for change in (
            lambda d: d['domains']['packages'].update(complete=True),
            lambda d: d['domains']['packages'].update(records={}),
            lambda d: d['domains']['packages']['records'].update(sample={'finding': False, 'known': True}),
            lambda d: d['domains']['kernels']['records'].update(other=_record(True, 'installed', 'present', 'present', 'present')),
            lambda d: d['domains']['kernels']['records'].update(other=_record(False, 'installed', 'present', 'unknown', 'present')),
            lambda d: (d['domains']['kernels'].update(coverage='incomplete'),
                       d['domains']['graphics']['records'].update({'xe@xe@6.8@primary@xe': graphics_sample()})),
            lambda d: d['domains']['storage']['records'].update({'/': _record('mounted', False, 10, 20, False, None, None)}),
            lambda d: d['domains']['services'].update(coverage='disabled', records={'x.service': []}),
            lambda d: d['domains']['graphics']['records'].update(
                {'xe@xe@6.8@primary@xe': graphics_sample(declared=1, visible=1, unresolved=1)}),
            lambda d: d['domains']['graphics']['records'].update(
                {'xe@xe@6.8@declared_dependency@drm': graphics_sample()}),
            lambda d: d['domains']['graphics']['records'].update(
                {'xe@xe@6.8@primary@xe': graphics_sample(), 'i915@i915@6.9@primary@i915': graphics_sample()}),
            lambda d: d['domains']['graphics']['records'].update(
                {'xe@xe@6.8@primary@xe': graphics_sample(
                    omitted=True, kind='unknown', vermagic=None, firmware_metadata=False,
                    declarations_complete=None, declared=0, visible=0, unresolved=0)}),
        ):
            document = snapshot()
            change(document)
            with self.assertRaises(SnapshotError):
                validate_snapshot(document)

    def test_disappearance_and_graphics_multiplicity(self):
        before, after = snapshot(), snapshot()
        before['domains']['packages']['records']['broken'] = _record('unpacked', 'ok', '1.0')
        before['domains']['kernels']['records']['6.7'] = _record(False, 'incomplete', 'missing', 'missing', 'present')
        before['domains']['storage']['records']['/var/tmp'] = _record(
            'shared_path', True, 100, 50, True, 10, 5)
        key = 'xe@xe@6.8@primary@xe'
        before['domains']['graphics']['records'][key] = graphics_sample(count=2, vermagic='6.7')
        after['domains']['graphics']['records'][key] = graphics_sample(count=1)
        result = compare_snapshots(before, after)['domains']
        for name in ('packages', 'kernels', 'storage', 'graphics'):
            self.assertEqual(result[name]['findings'][0]['finding'], 'disappeared')
        grp = result['graphics']['changes'][0]
        self.assertEqual((grp['before'][0][0], grp['after'][0][0]), (2, 1))

    def test_scope_changes_with_reused_package_and_storage_keys(self):
        before, after = snapshot(), snapshot()
        before['domains']['packages']['records']['removed'] = _record('half-configured', 'ok', '1')
        after['domains']['packages']['records']['removed'] = _record('config-files', 'ok', '1')
        before['domains']['storage']['records']['/boot'] = _record('mounted', True, 100, 50, True, 10, 5)
        after['domains']['storage']['records']['/boot'] = _record('shared_path', False, 100, 50, True, 10, 5)
        results = compare_snapshots(before, after)['domains']
        for domain in ('packages', 'storage'):
            self.assertEqual(results[domain]['findings'][0]['finding'], 'disappeared')

    def test_graphics_roles_and_partial_firmware_survive_round_trip(self):
        document = snapshot()
        records = document['domains']['graphics']['records']
        records['xe@xe@6.8@primary@xe'] = graphics_sample(declarations_complete=False)
        records['xe@xe@6.8@declared_dependency@drm'] = graphics_sample(
            firmware_metadata=False, declarations_complete=None, declared=0, visible=0, unresolved=0)
        records['xe@xe@6.8@observed_optional_companion@helper'] = graphics_sample(
            omitted=True, kind='unknown', vermagic=None, firmware_metadata=False,
            declarations_complete=None, declared=0, visible=0, unresolved=0)
        target = self.root / 'graphics.json'
        save_snapshot(target, document)
        self.assertEqual(load_snapshot(target), document)
        self.assertEqual(compare_snapshots(document, document)['domains']['graphics']['uncomparable_records'],
                         ['xe@xe@6.8@observed_optional_companion@helper'])

    def test_graphics_capture_groups_duplicates_without_device_identifiers(self):
        from lwg.core.graphics import GraphicsInventory, GraphicsObservation, LinkObservation, ObservationState
        from lwg.core.graphics_evidence import DriverEvidence, GraphicsEvidence, KernelGraphicsEvidence, ModuleEvidence
        link = LinkObservation(ObservationState.KNOWN, 'xe')
        paths = ('/sys/device/first', '/sys/device/second', '/sys/device/third')
        devices = tuple(GraphicsObservation(path, link, None, link, link, (), ()) for path in paths)
        rows = tuple(KernelGraphicsEvidence(
            DriverEvidence(path, 'xe', 'xe', True, None), '6.8', True,
            ModuleEvidence(kind='loadable', origin='in_tree', version=version, vermagic_release='6.8'), 0, 0)
            for path, version in zip(paths, ('1', '1', '2')))
        with patch('lwg.core.engine.discover_graphics', return_value=GraphicsInventory(devices, True, True, (), ())), \
                patch('lwg.core.engine.CheckContext.graphics_evidence', GraphicsEvidence(rows, None, ())):
            graphics = _graphics(CheckContext(Config(), self.inventory))
        variants = graphics['records']['xe@xe@6.8@primary@xe']
        self.assertEqual([(count, sample[2]) for count, sample in variants], [(2, '1'), (1, '2')])
        self.assertFalse(any(path in json.dumps(graphics) for path in paths))
        doc = snapshot()
        doc['domains']['graphics'] = graphics
        validate_snapshot(doc)

    def test_unsupported_observations_cannot_clear_findings(self):
        doc = snapshot()
        doc['scope']['distribution'] = 'fedora'
        doc['domains']['packages'] = _domain({}, 'unsupported')
        before = deepcopy(doc)
        before['domains']['services']['records']['failed.service'] = _record()
        doc['domains']['services'] = _domain({}, 'unsupported')
        results = compare_snapshots(before, doc)['domains']
        self.assertEqual(results['packages']['state'], 'uncomparable')
        self.assertEqual(results['services']['after_coverage'], 'unsupported')
        self.assertNotIn('findings', results['services'])

    def test_no_subprocess_after_snapshot_deadline(self):
        ctx = CheckContext(Config(timeout_seconds=5), self.inventory, probe_deadline=10.0)
        with patch('lwg.core.engine.monotonic', side_effect=[8.0, 10.0]), \
                patch('lwg.core.engine.run_command', return_value=response()) as run:
            ctx.run(['/usr/bin/true'])
            self.assertEqual(ctx.run(['/usr/bin/true']).outcome, CommandOutcome.TIMEOUT)
        run.assert_called_once_with(['/usr/bin/true'], timeout=2.0, max_output_bytes=262144)

    def test_snapshot_off_and_cli_compare_are_offline(self):
        from lwg.core.policy import PolicyMode
        ctx = CheckContext(Config(default_policy=PolicyMode.OFF), self.inventory)
        with patch('lwg.core.engine.run_command') as run:
            captured = capture_snapshot(ctx)
        run.assert_not_called()
        self.assertTrue(all(d['coverage'] == 'disabled' for d in captured['domains'].values()))
        path = self.root / 'before.json'
        save_snapshot(path, snapshot())
        output, error = io.StringIO(), io.StringIO()
        with patch('lwg.cli.os.geteuid', return_value=1000), \
                patch('lwg.maintenance_commands.discover_system') as discover, \
                redirect_stdout(output), redirect_stderr(error):
            code = main(['--format', 'json', 'compare', str(path), str(path)])
        discover.assert_not_called()
        self.assertEqual((code, error.getvalue()), (0, ''))
        self.assertEqual(json.loads(output.getvalue())['kind'], 'maintenance_comparison')

    def test_snapshot_specific_off_controls_stop_indirect_graphics_probes(self):
        from lwg.core.policy import PolicyMode
        for control in ('boot.kernel_inventory', 'graphics.inventory', 'graphics.kernel_modules',
                        'graphics.firmware', 'graphics.coherence'):
            with self.subTest(control=control):
                policies = tuple((key, PolicyMode.OFF) for key in (
                    control, 'package.integrity', 'storage.capacity', 'services.failed'))
                ctx = CheckContext(Config(check_policies=policies), self.inventory)
                with patch('lwg.core.engine.discover_graphics') as graphics, \
                        patch('lwg.core.snapshot._kernels', return_value=snapshot()['domains']['kernels']) as kernels:
                    captured = capture_snapshot(ctx)
                self.assertEqual(captured['domains']['graphics'], _domain({}, 'disabled'))
                graphics.assert_not_called()
                self.assertEqual(kernels.call_count, int(control != 'boot.kernel_inventory'))
                validate_snapshot(captured)

    def test_capture_package_versions_and_compare_capacity_and_kernel_changes(self):
        from lwg.core.graphics import GraphicsInventory
        from lwg.core.kernel import KernelCandidate, KernelInventory
        from lwg.core.storage import Capacity, FilesystemObservation, StorageObservation, StorageView
        ctx = CheckContext(Config(), self.inventory)
        kernel = KernelCandidate('6.10.0-1-generic', True, 'running', 'installed',
                                 'present', 'present', 'present')
        installed = KernelInventory(kernel.release, (kernel,), True, True, ())
        storage = StorageObservation((FilesystemObservation(
            tuple(StorageView(path, 'mounted' if path == '/' else 'shared_path', False)
                  for path in ('/', '/boot', '/tmp', '/var/lib/dpkg')),
            Capacity(100, 50, 100, 50, True)),), (), ())
        with patch('lwg.core.engine.discover_kernels', return_value=installed), \
                patch('lwg.core.engine.discover_graphics', return_value=GraphicsInventory((), True, True, (), ())), \
                patch('lwg.core.snapshot.observe_storage', return_value=storage), \
                patch('lwg.core.engine.run_command', side_effect=[
                    response('sample\tinstalled\tok\t1.0\n'),
                    response('{"type":"a(ssssssouso)","data":[[]]}'),
                ]):
            before = validate_snapshot(capture_snapshot(ctx))
        self.assertEqual(before['domains']['packages']['records']['sample'][-1], '1.0')
        after = deepcopy(before)
        after['domains']['storage']['records']['/'][3] = 25
        after['domains']['kernels']['records'][kernel.release][3] = 'missing'
        result = compare_snapshots(before, after)['domains']
        self.assertEqual(result['storage']['changes'][0]['record'], '/')
        self.assertEqual(result['kernels']['findings'][0], {'record': kernel.release, 'finding': 'new'})
