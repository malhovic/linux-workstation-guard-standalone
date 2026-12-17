# SPDX-License-Identifier: MPL-2.0
"""Exercise maintenance reports across successive observations of one fixture."""
from contextlib import ExitStack, redirect_stderr, redirect_stdout
from io import StringIO
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from test_bootloader import outcome
from test_kernel_transition import RUNNING, NEWER, OLDER, device, metadata, row
from lwg import cli
from lwg.core.bootloader import observe_grub
from lwg.core.config import Config
from lwg.core.discovery import OSInfo, SystemInventory
from lwg.core.graphics import GraphicsInventory
from lwg.core.graphics_evidence import GraphicsEvidence
from lwg.core.kernel import discover_kernels
from lwg.core.policy import PolicyMode


SELECTION = 'boot.bootloader_selection'
FALLBACK = 'boot.fallback_menu_evidence'
TRANSITION = 'boot.kernel_transition_readiness'
LIFECYCLE_CHECKS = {SELECTION, FALLBACK, TRANSITION,
                    *(check.check_id for check in cli.MAINTENANCE_GRAPHICS)}


class MaintenanceLifecycleTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        (self.root / 'lib/modules').mkdir(parents=True)
        self.grub = self.root / 'boot/grub/grub.cfg'
        self.grub.parent.mkdir(parents=True)
        initramfs_config = self.root / 'etc/initramfs-tools/initramfs.conf'
        initramfs_config.parent.mkdir(parents=True)
        initramfs_config.touch()
        self.packages = {}
        self.running = RUNNING
        self.drivers = ('nvidia',)
        self.overrides = {}
        self.userspace = '600.1'
        self.environment = ''
        self.commands = []
        self.install(RUNNING)
        self.menu('previous', ('previous', RUNNING, 'normal'))

    def install(self, release, *, omit=None, package='installed'):
        self.packages[release] = package
        if omit != 'image':
            (self.root / f'boot/vmlinuz-{release}').write_text('fixture')
        if omit != 'initramfs':
            (self.root / f'boot/initrd.img-{release}').write_text('fixture')
        if omit != 'modules':
            (self.root / 'lib/modules' / release).mkdir(exist_ok=True)

    def menu(self, target, *entries):
        header = f'set default="{target}"\n'
        blocks = []
        for entry_id, release, kind in entries:
            title = entry_id + (' (recovery mode)' if kind == 'recovery' else '')
            extra = ' chainloader /EFI/example.efi\n' if kind == 'unsupported' else ''
            blocks.append(f"menuentry '{title}' --id {entry_id} {{\n"
                          f' linux /boot/vmlinuz-{release}\n'
                          f' initrd /boot/initrd.img-{release}\n{extra}}}\n')
        self.grub.write_text(header + ''.join(blocks))

    def run_probe(self, argv, **kwargs):
        self.commands.append(argv[0])
        if argv[0] == '/usr/bin/dpkg-query':
            return outcome(stdout='\n'.join(
                f'linux-image-{release}\t{state}\tok'
                for release, state in self.packages.items()))
        if list(argv) == ['/usr/bin/grub-editenv', '/boot/grub/grubenv', 'list']:
            return outcome(stdout=self.environment)
        self.fail(f'Unexpected native probe: {argv}')

    def graphics_rows(self, graphics, running, kernels, run, *, ubuntu):
        releases = {running} | {item.release for item in kernels.candidates
                                if item.has_installation_evidence}
        rows = []
        for gpu in graphics.devices:
            name = gpu.driver.name
            for release in sorted(releases):
                options = {'module': metadata(vermagic=release)}
                options.update(self.overrides.get((release, gpu.devpath), {}))
                rows.append(row(release, name=name, key=gpu.devpath,
                                running=release == running, **options))
        return GraphicsEvidence(tuple(rows), self.userspace, ())

    def assess(self, stage='pre-reboot', *, default=PolicyMode.WARN, overrides=(),
               denied=False, expect_probes=True):
        config = Config(default_policy=default, check_policies=tuple(
            (check.check_id, PolicyMode.OFF)
            for check in cli.CHECKS + cli.READINESS_CHECKS + cli.BOOT_CHECKS
            if check.check_id not in LIFECYCLE_CHECKS) + overrides)
        system = SystemInventory(OSInfo('ubuntu', None, None, ()), self.running,
                                 'x86_64', 4, None, (), True, None, ())
        graphics = GraphicsInventory(tuple(device(name, key=f'/devices/gpu{i}')
                                           for i, name in enumerate(self.drivers)),
                                     True, True, (), ())
        output, error = StringIO(), StringIO()
        self.commands.clear()
        with ExitStack() as stack:
            stack.enter_context(redirect_stdout(output))
            stack.enter_context(redirect_stderr(error))
            stack.enter_context(patch('lwg.cli.os.geteuid', return_value=1000))
            stack.enter_context(patch('lwg.cli.load_config', return_value=config))
            stack.enter_context(patch('lwg.core.engine.discover_system', return_value=system))
            stack.enter_context(patch('lwg.core.engine.graphics_pci_directory'))
            stack.enter_context(patch('lwg.core.engine.run_command', side_effect=self.run_probe))
            kernel = stack.enter_context(patch('lwg.core.engine.discover_kernels',
                side_effect=lambda running, run: discover_kernels(running, run, self.root)))
            boot = stack.enter_context(patch('lwg.core.engine.observe_grub',
                side_effect=lambda run: observe_grub(run, root=self.root)))
            gpu = stack.enter_context(patch('lwg.core.engine.discover_graphics', return_value=graphics))
            evidence = stack.enter_context(patch('lwg.core.engine.collect_graphics_evidence',
                                                 side_effect=self.graphics_rows))
            if denied:
                original = os.open

                def open_fixture(path, *args, **kwargs):
                    if path == self.grub:
                        raise PermissionError()
                    return original(path, *args, **kwargs)

                stack.enter_context(patch('lwg.core.bootloader.os.open', side_effect=open_fixture))
            code = cli.main(['--format', 'json', stage])
        self.assertEqual(error.getvalue(), '')
        report = json.loads(output.getvalue())
        self.assertEqual((report['schema_version'], report['stage']), (1, stage))
        self.assertEqual(code, int(report['blocking']))
        self.assertEqual([probe.call_count for probe in (kernel, boot, gpu, evidence)],
                         [int(expect_probes)] * 4)
        if expect_probes:
            self.assertIsNone(report['kernel_inventory']['bootloader_selected_release'])
            expected_commands = ['/usr/bin/dpkg-query']
            if self.grub.exists() and not denied and self.grub.read_text().startswith('load_env'):
                expected_commands.append('/usr/bin/grub-editenv')
            self.assertCountEqual(self.commands, expected_commands)
        else:
            self.assertEqual(self.commands, [])
        return report

    def result(self, report, check):
        return next(item['result'] for item in report['evaluations']
                    if item['result']['check_id'] == check)

    def records(self, report, check):
        return [json.loads(value) for value in self.result(report, check)['evidence']]

    def kernels(self, report):
        return {item['kernel']: item for item in self.records(report, TRANSITION)
                if 'readiness' in item}

    def two_kernels(self):
        self.install(NEWER)
        self.menu('candidate', ('previous', RUNNING, 'normal'), ('candidate', NEWER, 'normal'))

    def test_successful_transition_and_fallback_are_independent_observations(self):
        before = self.assess('pre-upgrade')
        self.assertEqual(set(self.kernels(before)), {RUNNING})
        self.assertEqual(self.result(before, TRANSITION)['status'], 'PASS')
        self.two_kernels()
        after = self.assess('post-upgrade')
        self.assertEqual({k: v['relative_version'] for k, v in self.kernels(after).items()},
                         {RUNNING: 'running', NEWER: 'newer'})
        ready = self.assess()
        self.assertEqual(self.result(ready, SELECTION)['observed'], NEWER)
        self.assertEqual(self.result(ready, SELECTION)['status'], 'UNKNOWN')
        fallback = self.records(ready, FALLBACK)
        previous = next(r for r in fallback if r.get('kernel') == RUNNING
                        and 'normal_menu_entries' in r)
        self.assertTrue(previous['alternative_to_configured_target'])
        self.assertEqual(previous['normal_menu_entries'], 1)
        self.assertEqual(self.result(ready, FALLBACK)['status'], 'UNKNOWN')
        self.assertIn('bootability unverified', ready['scope'])
        for running in (NEWER, RUNNING):
            self.running = running
            observed = self.assess('post-upgrade')
            rows = [r for r in self.records(observed, TRANSITION) if 'device' in r]
            self.assertEqual({(r['kernel'], r['vermagic_release'], r['evidence_running'])
                              for r in rows}, {(k, k, k == running) for k in (RUNNING, NEWER)})
            self.assertEqual(self.result(observed, TRANSITION)['status'], 'PASS')
            self.assertEqual(self.result(observed, SELECTION)['observed'], NEWER)
            other = RUNNING if running == NEWER else NEWER
            self.assertEqual(self.kernels(observed)[other]['relative_version'],
                             'older' if running == NEWER else 'newer')
        self.assertEqual(self.kernels(after)[RUNNING]['relative_version'], 'running')

    def test_installation_defects_and_orphans_flow_into_transition(self):
        for omit, package, reason in (
            ('image', 'installed', 'image_missing'),
            ('initramfs', 'installed', 'initramfs_missing'),
            ('modules', 'installed', 'module_directory_missing'),
            (None, 'unpacked', 'incomplete_image_package'),
        ):
            with self.subTest(reason=reason):
                self.install(NEWER, omit=omit, package=package)
                self.menu('candidate', ('candidate', NEWER, 'normal'))
                result = self.assess('post-upgrade')
                self.assertIn(reason, self.kernels(result)[NEWER]['reasons'])
                self.assertEqual(self.kernels(result)[RUNNING]['readiness'], 'PASS')
                self.assertEqual(self.result(result, TRANSITION)['status'], 'FAIL')
                self.assertTrue(self.kernels(result)[NEWER]['configured_target'])
                self.assertEqual(self.result(result, FALLBACK)['status'], 'UNKNOWN')
                for artifact in (f'boot/vmlinuz-{NEWER}', f'boot/initrd.img-{NEWER}'):
                    (self.root / artifact).unlink(missing_ok=True)
                if (self.root / 'lib/modules' / NEWER).exists():
                    (self.root / 'lib/modules' / NEWER).rmdir()
        self.install(NEWER)
        self.install(OLDER, omit='image')
        del self.packages[OLDER]
        modules_only = '6.18.0-8-generic'
        (self.root / 'lib/modules' / modules_only).mkdir()
        initramfs_only = '6.18.0-7-generic'
        (self.root / f'boot/initrd.img-{initramfs_only}').touch()
        self.running = '6.18.0-12-generic'
        rows = self.kernels(self.assess())
        self.assertEqual(set(rows), {RUNNING, NEWER, self.running})
        self.assertEqual(rows[self.running]['readiness'], 'UNKNOWN')
        self.assertFalse(rows[self.running]['inventory_candidate_present'])

    def test_graphics_topologies_and_per_device_probe_quality(self):
        self.two_kernels()
        for drivers in (('nvidia',), ('amdgpu',), ('i915',), ('xe',),
                        ('fixture_driver',), ('nvidia', 'amdgpu')):
            with self.subTest(drivers=drivers):
                self.drivers = drivers
                result = self.assess('post-upgrade')
                expected = 'PASS' if drivers == ('nvidia',) else 'UNKNOWN'
                self.assertEqual(self.kernels(result)[NEWER]['readiness'], expected)
                rows = [r for r in self.records(result, TRANSITION) if 'device' in r]
                self.assertEqual({(r['kernel'], r['device'], r['driver']) for r in rows},
                                 {(k, f'/devices/gpu{i}', name) for k in (RUNNING, NEWER)
                                  for i, name in enumerate(drivers)})
        self.drivers = ('nvidia', 'nvidia')
        for options, userspace, reason in (
            ({'module': metadata(probe='permission_denied')}, '600.1', 'metadata_unavailable'),
            ({'module': metadata(vermagic=NEWER, firmware=('fixture.bin',)), 'unknown': 1},
             '600.1', 'declarations_unresolved'),
            ({'module': metadata(vermagic=NEWER, firmware_complete=False)},
             '600.1', 'declarations_unresolved'),
            ({'module': metadata(probe='invalid_metadata')}, '600.1', 'metadata_unavailable'),
            ({}, None, 'nvidia_version_evidence_incomplete'),
        ):
            with self.subTest(reason=reason, options=options):
                self.overrides[(NEWER, '/devices/gpu1')] = options
                self.userspace = userspace
                result = self.assess()
                candidate = self.kernels(result)[NEWER]
                self.assertEqual(candidate['readiness'], 'UNKNOWN')
                self.assertTrue(candidate['configured_target'])
                self.assertIn(reason, ' '.join(candidate['reasons']))
                self.assertEqual(self.result(result, FALLBACK)['status'], 'UNKNOWN')
                if userspace:
                    self.assertEqual(self.kernels(result)[RUNNING]['readiness'], 'PASS')
                    self.assertTrue(all(r.startswith('/devices/gpu1:')
                                        for r in candidate['reasons']))

    def test_grub_observation_matrix(self):
        self.install(NEWER)
        candidate = ('candidate', NEWER, 'normal')
        previous = ('previous', RUNNING, 'normal')
        for kind, counts in (('normal', (2, 0, 0)), ('recovery', (0, 1, 0)),
                             ('unsupported', (0, 0, 1))):
            with self.subTest(kind=kind):
                alternatives = [('previous', RUNNING, kind)]
                if kind == 'normal':
                    alternatives.append(('duplicate-release', RUNNING, kind))
                self.menu('candidate', candidate, *alternatives)
                result = self.assess()
                rows = [r for r in self.records(result, FALLBACK)
                        if r.get('kernel') == RUNNING and 'normal_menu_entries' in r]
                self.assertEqual(len(rows), 1)
                self.assertEqual(tuple(rows[0][f'{name}_menu_entries'] for name in
                                       ('normal', 'recovery', 'unsupported')), counts)
                self.assertEqual(self.result(result, FALLBACK)['status'], 'UNKNOWN')
        self.menu('previous', previous, candidate)
        self.assertEqual(self.records(self.assess(denied=True), SELECTION)[0]['config_state'],
                         'inaccessible')
        self.grub.unlink()
        self.assertEqual(self.records(self.assess(), SELECTION)[0]['config_state'], 'missing')
        self.menu('candidate', candidate, ('candidate', RUNNING, 'normal'))
        self.assertEqual(self.records(self.assess(), SELECTION)[0]['selection_state'],
                         'ambiguous')
        self.grub.write_text('source external.cfg\n' + self.grub.read_text())
        self.assertEqual(self.records(self.assess(), SELECTION)[0]['selection_state'],
                         'unsupported')

    def test_policy_exit_codes_and_disabled_discovery(self):
        self.two_kernels()
        (self.root / f'boot/initrd.img-{NEWER}').unlink()
        inherited = self.assess(default=PolicyMode.ENFORCE)
        self.assertFalse(inherited['blocking'])
        self.assertEqual(self.result(inherited, TRANSITION)['status'], 'FAIL')
        explicit = self.assess(default=PolicyMode.ENFORCE,
                               overrides=((TRANSITION, PolicyMode.ENFORCE),))
        self.assertTrue(explicit['blocking'])
        for check in (SELECTION, FALLBACK):
            with self.subTest(check=check):
                explicit = self.assess(overrides=((check, PolicyMode.ENFORCE),))
                self.assertTrue(explicit['blocking'])
                self.assertEqual(self.result(explicit, check)['status'], 'UNKNOWN')
        off = self.assess(default=PolicyMode.OFF, expect_probes=False)
        self.assertFalse(off['has_evaluated_checks'])
        self.assertTrue(all(e['result']['status'] == 'SKIP' for e in off['evaluations']))

    def test_inaccessible_grub_leaves_alternative_menu_unresolved(self):
        self.two_kernels()
        report = self.assess(denied=True, default=PolicyMode.ENFORCE)
        result = self.result(report, FALLBACK)
        self.assertEqual(result['status'], 'UNKNOWN')
        self.assertFalse(report['blocking'])
        rows = self.records(report, FALLBACK)
        self.assertEqual(rows[0]['config_state'], 'inaccessible')
        candidate = next(row for row in rows if row.get('kernel') == NEWER
                         and 'normal_menu_entries' in row)
        self.assertEqual(candidate['normal_menu_entries'], 0)
        self.assertEqual(candidate['normal_menu_entry_state'], 'unresolved')
        self.assertIn({'fallback_observation': f'{NEWER}:normal_menu_entry_unresolved'}, rows)
        self.assertNotIn('normal_menu_entry_missing', ' '.join(result['evidence']))
