# SPDX-License-Identifier: MPL-2.0
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'src'))
from lwg.checks.graphics import CHECKS
from lwg.core.config import Config, ConfigError
from lwg.core.discovery import OSInfo, PciDirectory, SystemInventory
from lwg.core.engine import Engine
from lwg.core.graphics import (GraphicsInventory, GraphicsObservation, LinkObservation,
                               ObservationState as State)
from lwg.core.graphics_evidence import collect_graphics_evidence, probe_module
from lwg.core.kernel import KernelCandidate, KernelInventory, discover_kernels
from lwg.core.policy import PolicyMode
from lwg.core.runner import CommandOutcome, CommandResult
import test_cli


RUNNING = '6.18.0-10-generic'
CANDIDATE = '6.18.0-11-generic'


def response(output='', outcome=CommandOutcome.SUCCESS):
    return CommandResult(outcome, 0 if outcome is CommandOutcome.SUCCESS else 1, output, '', 0)


def device(driver, module=None, binding=State.KNOWN, key=None):
    module_link = LinkObservation(State.KNOWN, module) if module else LinkObservation(State.ABSENT)
    return GraphicsObservation(key or '/devices/' + str(driver), LinkObservation(State.KNOWN, 'pci'),
                               None, LinkObservation(binding, driver), module_link, (), ())


class GraphicsAssessmentTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.system = SystemInventory(OSInfo('ubuntu', None, None, ()),
                                      RUNNING, None, None, None, (), True, None, ())
        candidate = KernelCandidate(CANDIDATE, False, 'newer', 'installed',
                                    'present', 'present', 'present')
        self.kernels = KernelInventory(RUNNING, (candidate,), True, True, ())

    def file(self, name, data='fixture'):
        path = self.root / name.lstrip('/')
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(data)

    def driver_metadata(self, release, name, *, version='', vermagic=None, firmware='',
                        origin='kernel', license_name='GPL'):
        path = f'/lib/modules/{release}/{origin}/{name}.ko.zst'
        self.file(path)
        metadata = f'filename={path}\0vermagic={vermagic or release} SMP\0license={license_name}\0'
        if origin == 'kernel':
            metadata += 'intree=Y\0'
        if firmware:
            metadata += f'firmware={firmware}\0'
        if version:
            metadata += f'version={version}\0'
        return path, metadata

    def assess(self, graphics, observations, config=Config()):
        with patch('lwg.core.engine.discover_graphics', return_value=graphics) as discovery, \
                patch('lwg.core.engine.collect_graphics_evidence', return_value=observations) as collect, \
                patch('lwg.core.engine.discover_kernels', return_value=self.kernels) as kernels:
            evaluation = Engine(CHECKS).assess(config, inventory=self.system)
        return {e.result.check_id: e.result for e in evaluation.evaluations}, discovery, collect, kernels

    def test_devices_share_probes_with_distinct_rows_and_active_bindings(self):
        inventory = GraphicsInventory((
            device('nvidia', 'nvidia'), device('amdgpu', 'amdgpu'),
            device('i915', 'i915'), device('xe', 'xe'), device('nouveau', 'nouveau'),
            device('radeon', 'radeon'), device('virtio_gpu', 'virtio_gpu'),
            device('amdgpu', 'amdgpu', key='/devices/second-amd'), device('vfio-pci', 'vfio_pci'),
            device('future_driver'), device(None, binding=State.ABSENT),
        ), True, True, (), ())
        # A single release fits within the probe budget.
        kernels = KernelInventory(RUNNING, (), True, True, ())
        run = Mock(return_value=response('filename=(builtin)\0'))
        observations = collect_graphics_evidence(inventory, RUNNING, kernels, run, root=self.root)
        self.assertEqual(len(observations.rows), 9)
        self.assertEqual(run.call_count, 8)
        self.assertTrue(all(row.module.kind == 'built_in' for row in observations.rows))
        self.assertFalse(observations.rows[-1].driver.module_link_known)
        self.assertIn('Device /devices/None has no usable active-driver identity', observations.issues)
        checks, discovery, collect, kernels = self.assess(inventory, observations)
        self.assertEqual(checks['graphics.kernel_modules'].status, 'UNKNOWN')
        discovery.assert_called_once()
        collect.assert_called_once()
        kernels.assert_called_once()

    def test_candidate_mismatch_firmware_package_and_loaded_versions(self):
        inventory = GraphicsInventory((device('nvidia', 'nvidia'),), True, True, (), ())
        path, metadata = self.driver_metadata(RUNNING, 'nvidia', version='580.2',
                                              license_name='NVIDIA', firmware='nvidia/gsp.bin')
        _, candidate = self.driver_metadata(CANDIDATE, 'nvidia', version='580.3',
                                           license_name='Dual MIT/GPL', vermagic=RUNNING,
                                           origin='updates/dkms', firmware='nvidia/next.bin')
        self.file('sys/module/nvidia/version', '580.1\n')
        self.file('lib/firmware/nvidia/gsp.bin.zst')

        def run(argv):
            if argv[1] == '-S':
                return response(f'linux-modules-nvidia-fixture: {path}\n', CommandOutcome.NONZERO_EXIT)
            if argv[1] == '-W':
                return response('libnvidia-compute-580:amd64\tinstalled\tok\t580.3-0ubuntu1\n')
            return response(metadata if argv[3] == RUNNING else candidate)

        observed = collect_graphics_evidence(inventory, RUNNING, self.kernels, run,
                                             root=self.root, ubuntu=True)
        running, next_kernel = observed.rows
        self.assertTrue(running.running)
        self.assertEqual(running.package_owner, 'linux-modules-nvidia-fixture')
        self.assertEqual((running.module.origin, running.firmware_visible), ('in_tree', 1))
        self.assertEqual((next_kernel.module.origin, next_kernel.firmware_unknown), ('dkms_layout', 1))
        self.assertEqual((running.driver.loaded_version, observed.userspace_version), ('580.1', '580.3'))
        checks, *_ = self.assess(inventory, observed)
        self.assertEqual(checks['graphics.firmware'].status, 'UNKNOWN')
        self.assertEqual(checks['graphics.coherence'].status, 'WARN')
        result = checks['graphics.kernel_modules']
        self.assertEqual(result.status, 'WARN')
        self.assertEqual([json.loads(row)['variant'] for row in result.evidence],
                         ['proprietary metadata', 'open metadata'])

    def test_complete_builtin_availability_and_unknown_userspace(self):
        inventory = GraphicsInventory((device('i915', 'i915'),), True, True, (), ())
        observations = collect_graphics_evidence(
            inventory, RUNNING, self.kernels,
            Mock(return_value=response('filename:(builtin)\0license:GPL\0')), root=self.root)
        checks, *_ = self.assess(inventory, observations)
        self.assertEqual(checks['graphics.kernel_modules'].status, 'PASS')
        self.assertEqual(checks['graphics.coherence'].status, 'UNKNOWN')
        self.assertEqual(checks['graphics.firmware'].status, 'SKIP')

    def test_required_dependencies_and_optional_nvidia_holders(self):
        inventory = GraphicsInventory((device('nvidia', 'nvidia'), device('amdgpu', 'amdgpu')),
                                      True, True, (), ())
        for parent, child in (('nvidia', 'nvidia_modeset'), ('nvidia_modeset', 'nvidia_drm')):
            link = self.root / 'sys/module' / parent / 'holders' / child
            link.parent.mkdir(parents=True, exist_ok=True)
            link.symlink_to('../../' + child)
            (self.root / 'sys/module' / child).mkdir(parents=True, exist_ok=True)
        amd = 'filename=(builtin)\0depends=drm-helper\0'

        def run(argv):
            name = argv[-1]
            if name == 'amdgpu':
                return response(amd)
            if name == 'drm_helper':
                return (response('filename=(builtin)\0license=GPL\0') if argv[3] == RUNNING else
                        response(outcome=CommandOutcome.NONZERO_EXIT))
            if name in ('nvidia_modeset', 'nvidia_drm'):
                return response(outcome=CommandOutcome.NONZERO_EXIT)
            return response('filename=(builtin)\0license=GPL\0')

        observed = collect_graphics_evidence(inventory, RUNNING, self.kernels, run, root=self.root)
        running, running_amd, _, candidate_amd = observed.rows
        self.assertEqual([item.name for item in running.support], ['nvidia_drm', 'nvidia_modeset'])
        self.assertTrue(all(item.relationship == 'observed_optional_companion' for item in running.support))
        self.assertEqual(running_amd.support[0].metadata.kind, 'built_in')
        self.assertEqual(candidate_amd.support[0].metadata.kind, 'unknown')
        checks, *_ = self.assess(inventory, observed)
        self.assertEqual(checks['graphics.kernel_modules'].status, 'UNKNOWN')
        running_only = collect_graphics_evidence(
            inventory, RUNNING, KernelInventory(RUNNING, (), True, True, ()), run, root=self.root)
        checks, *_ = self.assess(inventory, running_only)
        self.assertEqual(checks['graphics.kernel_modules'].status, 'PASS')
        self.assertEqual(checks['graphics.firmware'].status, 'SKIP')

    def test_primary_budget_prioritizes_all_running_devices_and_reports_omissions(self):
        inventory = GraphicsInventory(tuple(device(f'gpu{i}', f'gpu{i}') for i in range(7)),
                                      True, True, (), ())
        run = Mock(return_value=response('filename=(builtin)\0'))
        observed = collect_graphics_evidence(inventory, RUNNING, self.kernels, run, root=self.root)
        self.assertEqual(run.call_count, 12)
        self.assertEqual(len(observed.rows), 14)
        self.assertTrue(all(row.running and not row.probe_omitted for row in observed.rows[:7]))
        self.assertEqual(sum(row.probe_omitted for row in observed.rows), 2)
        self.assertEqual({row.module.probe_state for row in observed.rows if row.probe_omitted},
                         {'omitted'})
        self.assertTrue(any('budget exhausted' in issue for issue in observed.issues))

    def test_support_budget_is_separate_and_reports_omissions(self):
        inventory = GraphicsInventory((device('amdgpu', 'amdgpu'),), True, True, (), ())
        dependencies = ','.join(f'helper{i}' for i in range(17))
        run = Mock(side_effect=lambda argv: response(
            'filename=(builtin)\0' + (f'depends={dependencies}\0' if argv[-1] == 'amdgpu' else '')))
        observed = collect_graphics_evidence(inventory, RUNNING, self.kernels, run, root=self.root)
        self.assertEqual(run.call_count, 34)
        self.assertTrue(all(not row.probe_omitted for row in observed.rows))
        self.assertEqual(sum(item.probe_omitted for row in observed.rows for item in row.support), 2)

    def test_unavailable_and_unresolved_firmware_are_distinct(self):
        inventory = GraphicsInventory((device('xe', 'xe'),), True, True, (), ())
        run = Mock(side_effect=[response('filename=(builtin)\0firmware=xe/test.bin\0'),
                                response(outcome=CommandOutcome.NONZERO_EXIT)])
        observed = collect_graphics_evidence(inventory, RUNNING, self.kernels, run, root=self.root)
        checks, *_ = self.assess(inventory, observed)
        report = checks['graphics.firmware']
        self.assertEqual(report.status, 'UNKNOWN')
        self.assertEqual([json.loads(line)['firmware_state'] for line in report.evidence],
                         ['declarations_unresolved', 'metadata_unavailable'])

    def test_usrmerge_owner_alias_and_independently_versioned_packages(self):
        (self.root / 'usr/lib').mkdir(parents=True)
        (self.root / 'lib').symlink_to('usr/lib')
        path, metadata = self.driver_metadata(RUNNING, 'amdgpu', version='7.0')
        inventory = GraphicsInventory((device('amdgpu', 'amdgpu'),), True, True, (), ())
        kernels = KernelInventory(RUNNING, (), True, True, ())

        def run(argv):
            if argv[1] == '-S':
                self.assertIn('/usr' + path, argv)
                return response(f'linux-modules-fixture: /usr{path}\n', CommandOutcome.NONZERO_EXIT)
            if argv[1] == '-W':
                return response('libgl1-mesa-dri:amd64\tinstalled\tok\t26.2.4-1ubuntu1\n'
                                'linux-firmware-amd-graphics\tinstalled\tok\t20261201\n')
            return response(metadata)

        observed = collect_graphics_evidence(inventory, RUNNING, kernels, run,
                                             root=self.root, ubuntu=True)
        self.assertEqual(observed.rows[0].package_owner, 'linux-modules-fixture')
        self.assertEqual(len(observed.graphics_packages), 2)
        checks, *_ = self.assess(inventory, observed)
        self.assertEqual(checks['graphics.coherence'].status, 'UNKNOWN')

    def test_unsupported_distribution_keeps_file_candidates_without_package_query(self):
        self.file(f'boot/vmlinuz-{CANDIDATE}')
        run = Mock(return_value=response(outcome=CommandOutcome.NOT_FOUND))
        kernels = discover_kernels(RUNNING, run, self.root, query_packages=False)
        run.assert_not_called()
        self.assertFalse(kernels.complete)
        self.assertTrue(kernels.candidates[0].has_installation_evidence)
        self.assertEqual(kernels.candidates[0].release, CANDIDATE)
        inventory = GraphicsInventory((device('xe', 'xe'),), True, True, (), ())
        observed = collect_graphics_evidence(inventory, RUNNING, kernels, run, root=self.root)
        self.assertTrue(all('modinfo' in call.args[0][0] for call in run.call_args_list))
        self.assertEqual({row.module.kind for row in observed.rows}, {'unknown'})

    def test_stage_graphics_advisory_under_global_enforce_with_explicit_override(self):
        partial = GraphicsInventory((), False, False, (), ())
        config = self.root / 'stage.toml'
        cli = test_cli.CLITests()
        cli.setUp()
        config.write_text('schema_version=1\n[policy]\ndefault="enforce"\n')
        with patch('lwg.core.engine.discover_graphics', return_value=partial), \
                patch('lwg.core.engine.discover_kernels', return_value=self.kernels):
            for stage, scope in (('pre-upgrade', 'proposed transaction'),
                                 ('post-upgrade', 'transaction history'),
                                 ('pre-reboot', 'next boot selection')):
                _, out, err = cli.invoke(['--config', str(config), '--format', 'json', stage])
                self.assertFalse(err)
                data = json.loads(out)
                self.assertIn(scope, data['scope'])
                entry = next(row for row in data['evaluations']
                             if row['result']['check_id'] == 'graphics.inventory')
                self.assertEqual((entry['mode'], entry['decision']), ('warn', 'advisory'))
            config.write_text('schema_version=1\n[policy.checks]\n"graphics.inventory"="enforce"\n')
            self.assertEqual(cli.invoke(['--config', str(config), '--quiet', 'pre-reboot']), (1, '', ''))
            self.assertEqual(cli.invoke(['--config', str(config), 'health'])[0], 2)

    def test_matching_ubuntu_versions_and_literal_firmware(self):
        inventory = GraphicsInventory((device('nvidia', 'nvidia'),), True, True, (), ())
        kernels = KernelInventory(RUNNING, (), True, True, ())
        path, metadata = self.driver_metadata(RUNNING, 'nvidia', version='580.2',
                                              firmware='nvidia/gsp.bin', license_name='Dual MIT/GPL')
        self.file('lib/firmware/updates/' + RUNNING + '/nvidia/gsp.bin.xz')
        self.file('sys/module/nvidia/version', '580.2\n')

        def run(argv):
            if argv[1] == '-S':
                return response(f'linux-modules-nvidia-fixture: {path}\n')
            if argv[1] == '-W':
                return response('libnvidia-compute-580:amd64\tinstalled\tok\t580.2-0ubuntu1\n')
            return response(metadata)

        observed = collect_graphics_evidence(inventory, RUNNING, kernels, run,
                                             root=self.root, ubuntu=True)
        checks, *_ = self.assess(inventory, observed)
        self.assertEqual(checks['graphics.firmware'].status, 'PASS')
        self.assertEqual(checks['graphics.coherence'].status, 'PASS')

        observed = collect_graphics_evidence(
            inventory, RUNNING, kernels, Mock(side_effect=[
                response(metadata), response(outcome=CommandOutcome.NOT_FOUND),
                response(outcome=CommandOutcome.PERMISSION_DENIED),
                response(outcome=CommandOutcome.NOT_FOUND),
            ]), root=self.root, ubuntu=True)
        checks, *_ = self.assess(inventory, observed)
        self.assertEqual(checks['graphics.coherence'].status, 'UNKNOWN')
        self.assertIsNone(observed.rows[0].package_owner)

    def test_invalid_arguments_and_probe_failures(self):
        run = Mock()
        for release, name in [('---', 'i915'), ('../../boot', 'amdgpu'), (RUNNING, '-F'),
                              (RUNNING, '/tmp/xe.ko'), (RUNNING, 'space driver')]:
            evidence = probe_module(run, release, name, self.root)
            self.assertEqual((evidence.kind, evidence.probe_state), ('unknown', 'invalid_request'))
        run.assert_not_called()
        for output in ('filename=(builtin)', 'filename=(builtin)\0filename=(builtin)\0',
                       'filename=/lib/modules/elsewhere/i915.ko\0'):
            evidence = probe_module(Mock(return_value=response(output)), RUNNING, 'i915', self.root)
            self.assertEqual((evidence.kind, evidence.probe_state), ('unknown', 'metadata_invalid'))
        for outcome in (CommandOutcome.NOT_FOUND, CommandOutcome.TIMEOUT, CommandOutcome.NONZERO_EXIT,
                        CommandOutcome.OUTPUT_LIMIT, CommandOutcome.PERMISSION_DENIED,
                        CommandOutcome.EXECUTION_ERROR):
            evidence = probe_module(Mock(return_value=response('filename=(builtin)\0', outcome)),
                                    RUNNING, 'i915', self.root)
            self.assertEqual((evidence.kind, evidence.probe_state),
                             ('unknown', outcome.value.lower()))

        path = f'/lib/modules/{RUNNING}/kernel/i915.ko.zst'
        evidence = probe_module(Mock(return_value=response(
            f'filename={path}\0vermagic={RUNNING} SMP\0intree=Y\0')), RUNNING, 'i915', self.root)
        self.assertEqual((evidence.kind, evidence.probe_state), ('unknown', 'artifact_unavailable'))

    def test_vendor_topologies_keep_device_specific_rows(self):
        kernels = KernelInventory(RUNNING, (), True, True, ())
        topologies = {
            'nvidia-only': ('nvidia',),
            'amd-only': ('amdgpu',),
            'intel-i915': ('i915',),
            'intel-xe': ('xe',),
            'nvidia-amd': ('nvidia', 'amdgpu'),
            'intel-nvidia': ('i915', 'nvidia'),
            'intel-amd': ('xe', 'amdgpu'),
            'unfamiliar': ('future_driver',),
        }
        for label, modules in topologies.items():
            with self.subTest(topology=label):
                inventory = GraphicsInventory(tuple(
                    device(name, name, key=f'/devices/{index}-{name}')
                    for index, name in enumerate(modules)), True, True, (), ())
                observed = collect_graphics_evidence(
                    inventory, RUNNING, kernels,
                    Mock(return_value=response('filename=(builtin)\0license=GPL\0')),
                    root=self.root)
                self.assertEqual([row.driver.devpath for row in observed.rows],
                                 [f'/devices/{index}-{name}'
                                  for index, name in enumerate(modules)])
                self.assertEqual([row.driver.module for row in observed.rows], list(modules))
                self.assertTrue(all(row.module.probe_state == 'observed'
                                    for row in observed.rows))
                checks, *_ = self.assess(inventory, observed)
                self.assertEqual(checks['graphics.kernel_modules'].status, 'PASS')

    def test_one_gpu_probe_failure_is_not_hidden_by_another_gpu(self):
        inventory = GraphicsInventory((
            device('amdgpu', 'amdgpu', key='/devices/amd'),
            device('nvidia', 'nvidia', key='/devices/nvidia'),
        ), True, True, (), ())
        kernels = KernelInventory(RUNNING, (), True, True, ())

        def run(argv):
            return (response('filename=(builtin)\0license=GPL\0') if argv[-1] == 'amdgpu'
                    else response(outcome=CommandOutcome.PERMISSION_DENIED))

        observed = collect_graphics_evidence(inventory, RUNNING, kernels, run, root=self.root)
        self.assertEqual([(row.driver.devpath, row.module.probe_state) for row in observed.rows], [
            ('/devices/amd', 'observed'), ('/devices/nvidia', 'permission_denied')])
        checks, *_ = self.assess(inventory, observed)
        self.assertEqual(checks['graphics.kernel_modules'].status, 'UNKNOWN')
        self.assertEqual(checks['graphics.firmware'].status, 'UNKNOWN')
        module_rows = [json.loads(line) for line in checks['graphics.kernel_modules'].evidence]
        self.assertEqual([(row['device'], row['probe_state']) for row in module_rows], [
            ('/devices/amd', 'observed'), ('/devices/nvidia', 'permission_denied')])

    def test_partial_headless_and_passthrough_do_not_invoke_probes(self):
        for devices, complete, expected in (((), True, 'SKIP'), ((), False, 'UNKNOWN'),
                                            ((device('vfio-pci', 'vfio_pci'),), True, 'SKIP'),
                                            ((device(None, binding=State.ABSENT),), True, 'UNKNOWN')):
            checks, _, collect, kernels = self.assess(
                GraphicsInventory(devices, complete, True, (), ()), None)
            self.assertEqual(checks['graphics.kernel_modules'].status, expected)
            collect.assert_not_called()
            kernels.assert_not_called()

    def test_disabled_checks_skip_graphics_discovery(self):
        inventory = GraphicsInventory((), True, True, (), ())
        checks, discovery, collect, kernels = self.assess(
            inventory, None, Config(default_policy=PolicyMode.OFF))
        self.assertEqual({r.status for r in checks.values()}, {'SKIP'})
        for mocked in (discovery, collect, kernels):
            mocked.assert_not_called()

    def test_cli_shares_pci_listing_and_preserves_schema_v1(self):
        inventory = GraphicsInventory((), True, True, (), ())
        listing = PciDirectory(())
        with patch('lwg.core.engine.discover_graphics', return_value=inventory) as discover, \
                patch('lwg.core.engine.graphics_pci_directory', return_value=listing) as pci:
            cli = test_cli.CLITests()
            cli.setUp()
            code, output, err = cli.invoke(['--format', 'json', 'graphics'])
        self.assertEqual((code, err), (0, ''))
        discover.assert_called_once_with(pci_directory=listing)
        pci.assert_called_once()
        report = json.loads(output)
        self.assertEqual(set(report), {'schema_version', 'kind', 'profile', 'scope', 'inventory',
                                       'counts', 'blocking', 'has_evaluated_checks', 'evaluations'})
        self.assertEqual(report['schema_version'], 1)
        self.assertEqual({e['result']['check_id'] for e in report['evaluations']},
                         {check.check_id for check in CHECKS})
        self.assertIsInstance(report['evaluations'][0]['result']['evidence'][0], str)

    def test_policy_enforces_unknown_only_when_requested(self):
        partial = GraphicsInventory((), False, False, (), ())
        with patch('lwg.core.engine.discover_graphics', return_value=partial):
            advisory = Engine(CHECKS).assess(Config(), inventory=self.system)
            explicit = Engine(CHECKS).assess(
                Config(check_policies=(('graphics.inventory', PolicyMode.ENFORCE),)),
                inventory=self.system)
            with self.assertRaises(ConfigError):
                Engine(CHECKS).assess(Config(check_policies=(('graphics.typo', PolicyMode.WARN),)),
                                      inventory=self.system)
        self.assertFalse(advisory.blocking)
        self.assertTrue(explicit.blocking)
