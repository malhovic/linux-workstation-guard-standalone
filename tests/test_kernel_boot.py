# SPDX-License-Identifier: MPL-2.0
from pathlib import Path
import json
import sys
import tempfile
from unittest.mock import Mock, patch
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'src'))
from lwg.checks.boot import CHECKS, reboot_required
from lwg.core.config import Config
from lwg.core.discovery import OSInfo, SystemInventory
from lwg.core.engine import Engine
from lwg.core.graphics import GraphicsInventory
from lwg.core.kernel import discover_kernels, relative_version
from lwg.core.policy import PolicyMode
from lwg.core.runner import CommandOutcome, CommandResult
import test_cli


RUNNING = '6.8.0-9-generic'
NEWER = '6.8.0-10-generic'


class KernelBootTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        for name in ('boot', 'lib/modules', 'run'):
            (self.root / name).mkdir(parents=True)
        self.file('etc/initramfs-tools/initramfs.conf', '')
        self.rows = []
        self.run_query = Mock(side_effect=lambda args: CommandResult(
            CommandOutcome.SUCCESS, 0, '\n'.join(self.rows) or 'linux-image-generic\tinstalled\tok', '', 0))

    def file(self, path, text='fixture'):
        path = self.root / path
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
        return path

    def kernel(self, release, *, image=True, initramfs=True, modules=True, state='installed'):
        self.rows.append(f'linux-image-{release}\t{state}\tok')
        if image:
            self.file(f'boot/vmlinuz-{release}')
        if initramfs:
            self.file(f'boot/initrd.img-{release}')
        if modules:
            (self.root / 'lib/modules' / release).mkdir()

    def discover(self, running=RUNNING):
        return discover_kernels(running, self.run_query, self.root)

    def assess(self, *, distro='ubuntu', running=RUNNING, config=Config()):
        info = OSInfo(distro, distro, None, ()) if distro else None
        system = SystemInventory(info, running, 'x86_64', 4, None, (), True, None, ())
        with patch('lwg.core.engine.discover_kernels', side_effect=lambda release, run: self.discover(release)) as discovery:
            with patch('lwg.checks.boot.reboot_required', side_effect=lambda: reboot_required(self.root)) as marker:
                result = Engine(CHECKS).assess(config, inventory=system)
        return result, {e.result.check_id: e.result for e in result.evaluations}, discovery, marker

    def test_multiple_candidates_usrmerge_and_numeric_order(self):
        (self.root / 'usr/lib').mkdir(parents=True)
        (self.root / 'usr/lib/modules').symlink_to('../../lib/modules')
        self.kernel(RUNNING)
        self.kernel(NEWER)
        self.rows.append(f'linux-image-unsigned-{NEWER}:amd64\tnot-installed\tok')
        result, checks, discovery, _ = self.assess()
        discovery.assert_called_once()
        self.run_query.assert_called_once()
        kernels = result.kernel_inventory
        self.assertTrue(kernels.complete)
        self.assertIsNone(kernels.bootloader_selected_release)
        candidates = {c.release: c for c in kernels.candidates}
        self.assertEqual(set(candidates), {RUNNING, NEWER})
        self.assertTrue(candidates[RUNNING].running)
        self.assertEqual(candidates[NEWER].relative_version, 'newer')
        self.assertEqual(relative_version(RUNNING, NEWER), 'older')
        self.assertEqual(relative_version('6.10.0-1-generic', RUNNING), 'newer')
        self.assertIsNone(relative_version('6.10.0-1-lowlatency', RUNNING))
        self.assertIsNone(relative_version('6.10.0-1-generic+custom', RUNNING))
        self.assertEqual(checks['boot.fallback_kernel'].status, 'PASS')
        self.assertEqual(checks['boot.fallback_kernel'].evidence, (NEWER,))
        self.assertEqual(result.counts['PASS'], 7)

    def test_missing_artifacts_and_incomplete_installation(self):
        self.kernel(RUNNING)
        self.kernel(NEWER, image=False, initramfs=False, modules=False, state='unpacked')
        result, checks, _, _ = self.assess()
        self.assertFalse(result.blocking)
        for check in ('kernel_images', 'initramfs', 'kernel_modules', 'kernel_inventory'):
            with self.subTest(check=check):
                observation = checks[f'boot.{check}']
                self.assertEqual(observation.status, 'FAIL')
                self.assertIn(NEWER, ' '.join(observation.evidence))
        self.assertEqual(checks['boot.fallback_kernel'].status, 'WARN')

    def test_single_kernel_and_modules_only_leftover(self):
        self.kernel(RUNNING)
        (self.root / 'lib/modules' / NEWER).mkdir()
        (self.root / 'lib/modules/kernel').mkdir()
        result, checks, _, _ = self.assess()
        self.assertEqual({c.release for c in result.kernel_inventory.candidates}, {RUNNING, NEWER})
        self.assertEqual(checks['boot.kernel_images'].status, 'PASS')
        self.assertEqual(checks['boot.fallback_kernel'].status, 'WARN')
        self.assertEqual(checks['boot.fallback_kernel'].evidence, ())

    def test_empty_image_and_dangling_initramfs_are_invalid(self):
        self.kernel(RUNNING, image=False, initramfs=False)
        self.file(f'boot/vmlinuz-{RUNNING}', '')
        (self.root / 'boot' / f'initrd.img-{RUNNING}').symlink_to('missing')
        _, checks, _, _ = self.assess()
        self.assertEqual(checks['boot.kernel_images'].evidence, (f'{RUNNING} (invalid)',))
        self.assertEqual(checks['boot.initramfs'].evidence, (f'{RUNNING} (invalid)',))

    def test_running_identity_without_installed_artifacts(self):
        _, checks, _, _ = self.assess()
        self.assertEqual(checks['boot.running_kernel'].status, 'PASS')
        self.assertEqual(checks['boot.kernel_inventory'].status, 'FAIL')
        _, checks, _, _ = self.assess(running=None)
        self.assertEqual(checks['boot.running_kernel'].status, 'UNKNOWN')
        self.assertEqual(checks['boot.fallback_kernel'].status, 'UNKNOWN')

    def test_missing_boot_and_module_roots(self):
        self.rows.append(f'linux-image-{RUNNING}\tinstalled\tok')
        (self.root / 'boot').rmdir()
        (self.root / 'lib/modules').rmdir()
        result, checks, _, _ = self.assess()
        self.assertFalse(result.kernel_inventory.complete)
        for check in ('kernel_inventory', 'kernel_images', 'kernel_modules', 'initramfs'):
            self.assertEqual(checks[f'boot.{check}'].status, 'UNKNOWN')

    def test_permission_denied_on_scan_and_artifact(self):
        self.kernel(RUNNING)
        self.kernel(NEWER)
        original_list = Path.iterdir
        original_stat = Path.lstat

        def iterdir(path):
            if path == self.root / 'lib/modules':
                raise PermissionError()
            return original_list(path)

        def lstat(path):
            if path == self.root / f'boot/vmlinuz-{RUNNING}':
                raise PermissionError()
            return original_stat(path)

        with patch.object(Path, 'iterdir', iterdir), patch.object(Path, 'lstat', lstat):
            result, checks, _, _ = self.assess(config=Config(default_policy=PolicyMode.ENFORCE))
        self.assertTrue(result.blocking)
        self.assertFalse(result.kernel_inventory.complete)
        self.assertEqual(checks['boot.kernel_modules'].status, 'UNKNOWN')
        self.assertIn(RUNNING, ' '.join(checks['boot.kernel_images'].evidence))
        self.assertEqual(checks['boot.kernel_images'].status, 'UNKNOWN')
        self.assertEqual(checks['boot.fallback_kernel'].status, 'UNKNOWN')

    def test_inaccessible_boot_directory(self):
        self.kernel(RUNNING)
        original = Path.iterdir

        def iterdir(path):
            if path == self.root / 'boot':
                raise PermissionError()
            return original(path)

        with patch.object(Path, 'iterdir', iterdir):
            result, checks, _, _ = self.assess()
        self.assertIn('/boot enumeration unknown', result.kernel_inventory.issues)
        self.assertEqual(checks['boot.kernel_images'].status, 'UNKNOWN')

    def test_malformed_and_unavailable_package_discovery(self):
        self.kernel(RUNNING)
        self.kernel(NEWER)
        self.rows.extend(['invalid output', f'linux-image-{NEWER}\tbogus\tok'])
        self.file('boot/vmlinuz-unsafe name')
        result, checks, _, _ = self.assess()
        self.assertFalse(result.kernel_inventory.complete)
        self.assertIn('Malformed kernel release in filesystem inventory', result.kernel_inventory.issues)
        self.assertEqual(checks['boot.kernel_inventory'].status, 'UNKNOWN')
        self.assertEqual(checks['boot.fallback_kernel'].status, 'UNKNOWN')
        self.run_query.side_effect = None
        self.run_query.return_value = CommandResult(CommandOutcome.OUTPUT_LIMIT, None, 'partial', '', 0)
        self.assertEqual(self.discover().candidates[0].package_state, 'unknown')
        _, checks, _, _ = self.assess()
        for check in ('kernel_inventory', 'kernel_images', 'initramfs', 'kernel_modules', 'fallback_kernel'):
            self.assertEqual(checks[f'boot.{check}'].status, 'UNKNOWN')

    def test_package_query_warning_does_not_establish_complete_inventory(self):
        self.kernel(RUNNING)
        self.kernel(NEWER)
        self.run_query.side_effect = None
        self.run_query.return_value = CommandResult(
            CommandOutcome.SUCCESS, 0, '\n'.join(self.rows), 'fixture warning', 0)
        result, checks, _, _ = self.assess()
        self.assertFalse(result.kernel_inventory.complete)
        self.assertEqual(checks['boot.fallback_kernel'].status, 'UNKNOWN')
        self.assertEqual(checks['boot.kernel_inventory'].status, 'UNKNOWN')

    def test_unsupported_boot_arrangement_and_distribution(self):
        self.kernel(RUNNING, image=False, initramfs=False)
        self.file('boot/efi/EFI/Linux/fixture.efi')
        result, checks, _, _ = self.assess()
        self.assertFalse(result.kernel_inventory.conventional_layout)
        self.assertEqual(checks['boot.initramfs'].status, 'UNKNOWN')
        self.assertEqual(checks['boot.kernel_images'].status, 'UNKNOWN')
        result, checks, discovery, marker = self.assess(distro='debian')
        self.assertIsNone(result.kernel_inventory)
        self.assertEqual(checks['boot.kernel_inventory'].status, 'SKIP')
        self.assertEqual(checks['system.reboot_required'].status, 'SKIP')
        discovery.assert_not_called()
        marker.assert_not_called()
        _, checks, _, _ = self.assess(distro=None)
        self.assertEqual(checks['boot.kernel_inventory'].status, 'UNKNOWN')

    def test_reboot_marker_and_package_evidence(self):
        self.assertEqual(reboot_required(self.root).status, 'PASS')
        self.file('run/reboot-required', '')
        self.assertEqual(reboot_required(self.root).status, 'WARN')
        self.file('run/reboot-required.pkgs', 'linux-image-generic\nlibc6:amd64\nlinux-image-generic\n')
        self.assertEqual(reboot_required(self.root).evidence, ('libc6:amd64', 'linux-image-generic'))
        with patch('lwg.checks.boot.artifact', return_value='unknown'):
            self.assertEqual(reboot_required(self.root).status, 'UNKNOWN')

    def test_absent_reboot_marker_is_independent_of_newer_installed_kernel(self):
        self.kernel(RUNNING)
        self.kernel(NEWER)
        report, checks, _, _ = self.assess()
        candidates = {item.release: item for item in report.kernel_inventory.candidates}
        self.assertEqual(checks['boot.running_kernel'].observed, RUNNING)
        self.assertEqual(candidates[RUNNING].relative_version, 'running')
        self.assertEqual(candidates[NEWER].relative_version, 'newer')
        self.assertEqual(candidates[NEWER].package_state, 'installed')
        self.assertEqual(checks['system.reboot_required'].status, 'PASS')
        self.assertEqual(checks['system.reboot_required'].message,
                         'Ubuntu reboot-required marker absent from visible /run')

    def test_disabled_maintenance_probes_are_not_run(self):
        result, _, discovery, marker = self.assess(config=Config(default_policy=PolicyMode.OFF))
        self.assertFalse(result.has_evaluated_checks)
        self.assertIsNone(result.kernel_inventory)
        discovery.assert_not_called()
        marker.assert_not_called()

    def test_stages_reporting_quiet_and_exit_codes(self):
        self.kernel(RUNNING)
        self.kernel(NEWER, image=False)
        inventory = self.discover()
        cli = test_cli.CLITests()
        cli.setUp()
        self.file('run/reboot-required', '')
        config = self.file('enforce.toml', 'schema_version=1\n[policy.checks]\n"boot.kernel_images"="enforce"\n')
        with patch('lwg.core.engine.discover_graphics', return_value=GraphicsInventory((), True, True, (), ())), patch(
            'lwg.core.engine.discover_kernels', return_value=inventory), patch(
            'lwg.checks.boot.reboot_required', return_value=reboot_required(self.root)
        ):
            for stage in ('pre-upgrade', 'post-upgrade', 'pre-reboot'):
                with self.subTest(stage=stage):
                    code, out, err = cli.invoke(['--format', 'json', stage])
                    self.assertEqual((code, err), (0, ''))
                    report = json.loads(out)
                    self.assertEqual((report['schema_version'], report['kind'], report['stage']), (1, 'health', stage))
                    self.assertEqual(len(report['evaluations']), 21)
                    self.assertIn('boot.kernel_transition_readiness',
                                  {row['result']['check_id'] for row in report['evaluations']})
                    self.assertIsNone(report['kernel_inventory']['bootloader_selected_release'])
                    self.assertEqual(cli.invoke(['--quiet', '--format', 'json', stage]), (0, '', ''))
                    self.assertEqual(cli.invoke(['--quiet', '--config', str(config), stage]), (1, '', ''))
            self.assertIn('relative_version=newer', cli.invoke(['--verbose', 'pre-reboot'])[1])
            code, out, err = cli.invoke(['--quiet', '--config', str(config / 'missing'), 'pre-reboot'])
            self.assertEqual((code, out), (2, ''))
            self.assertTrue(err)
            self.assertEqual(cli.invoke(['--quiet', 'pre-reboot'], uid=0)[0], 3)
        with patch('lwg.cli.Engine.assess', side_effect=RuntimeError('private fixture detail')):
            self.assertEqual(cli.invoke(['--quiet', 'pre-reboot']),
                             (3, '', 'LWG: internal assessment error\n'))
