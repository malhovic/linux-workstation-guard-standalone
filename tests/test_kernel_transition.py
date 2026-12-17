# SPDX-License-Identifier: MPL-2.0
import json
from pathlib import Path
import sys
from types import SimpleNamespace
from unittest.mock import Mock, patch
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'src'))
from lwg.checks.kernel_transition import CHECKS, _assessment
from lwg.checks.graphics import CHECKS as GRAPHICS_CHECKS
from lwg.core.config import Config
from lwg.core.discovery import OSInfo, SystemInventory
from lwg.core.engine import Engine
from lwg.core.graphics import (GraphicsInventory, GraphicsObservation, LinkObservation,
                               ObservationState as State)
from lwg.core.graphics_evidence import (DriverEvidence, GraphicsEvidence, KernelGraphicsEvidence,
                                        ModuleEvidence, SupportingModule)
from lwg.core.kernel import KernelCandidate, KernelInventory
from lwg.core.kernel_transition import correlate_kernel_transition
from lwg.core.policy import PolicyMode


RUNNING = '6.18.0-10-generic'
NEWER = '6.18.0-11-generic'
OLDER = '6.17.0-9-generic'


def candidate(release, running=False, relative=None, package='installed', image='present',
              initramfs='present', modules='present'):
    return KernelCandidate(release, running, relative, package, image, initramfs, modules)


def device(name='nvidia', *, key='/devices/gpu0', binding=State.KNOWN, module=None):
    module = name if module is None else module
    module_link = (LinkObservation(State.KNOWN, module) if module
                   else LinkObservation(State.ABSENT))
    return GraphicsObservation(key, LinkObservation(State.KNOWN, 'pci'), None,
                               LinkObservation(binding, name), module_link, (), ())


def metadata(*, version='600.1', vermagic=None, probe='observed', firmware=(),
             firmware_complete=True, kind='built_in', dependencies=()):
    return ModuleEvidence(kind=kind, origin='kernel_image' if kind == 'built_in' else 'in_tree',
                          version=version, vermagic_release=vermagic,
                          firmware=firmware, firmware_complete=firmware_complete,
                          dependencies=dependencies, dependencies_complete=True,
                          firmware_metadata_available=probe == 'observed', probe_state=probe)


def row(release, *, name='nvidia', key='/devices/gpu0', running=False, module=None,
        linked=True, loaded='600.1', probe_omitted=False, visible=0, unknown=0, support=()):
    module = module or metadata(vermagic=release if release != RUNNING else None)
    driver = DriverEvidence(key, name, name, linked, loaded if running else None)
    return KernelGraphicsEvidence(driver, release, running, module, visible, unknown,
                                  probe_omitted=probe_omitted, support=support)


def transition(kernels, graphics=None, rows=(), *, userspace='600.1', issues=()):
    graphics = graphics or GraphicsInventory((device(),), True, True, (), ())
    observations = (GraphicsEvidence(tuple(rows), userspace, tuple(issues))
                    if any(d.driver.name not in ('vfio-pci', 'vfio_pci')
                           and d.driver.state is State.KNOWN for d in graphics.devices)
                    else None)
    return correlate_kernel_transition(kernels, graphics, observations)


def assess(value):
    return _assessment(SimpleNamespace(kernel_transition=value))


class KernelTransitionTests(unittest.TestCase):
    def setUp(self):
        self.kernels = KernelInventory(
            RUNNING,
            (candidate(RUNNING, True, 'running'),
             candidate(NEWER, False, 'newer'),
             candidate(OLDER, False, 'older')),
            True, True, ())

    def test_complete_running_newer_and_older_nvidia_evidence_passes(self):
        rows = tuple(row(release, running=release == RUNNING)
                     for release in (RUNNING, NEWER, OLDER))
        value = transition(self.kernels, rows=rows)
        result = assess(value)
        self.assertEqual(result.status, 'PASS')
        records = [json.loads(item) for item in result.evidence]
        kernels = [item for item in records if 'readiness' in item]
        self.assertEqual([(item['kernel'], item['relative_version'], item['readiness'])
                          for item in kernels],
                         [(RUNNING, 'running', 'PASS'), (OLDER, 'older', 'PASS'),
                          (NEWER, 'newer', 'PASS')])
        self.assertEqual(records[0]['bootloader_selection_state'], 'unknown')
        self.assertIn('not bootability', records[0]['scope'])

    def test_exact_release_matching_never_borrows_running_evidence(self):
        value = transition(self.kernels, rows=(row(RUNNING, running=True),))
        self.assertIsNotNone(value.kernels[0].graphics[0].evidence)
        self.assertTrue(all(kernel.graphics[0].evidence is None for kernel in value.kernels[1:]))
        result = assess(value)
        self.assertEqual(result.status, 'UNKNOWN')
        self.assertIn('kernel_evidence_missing', ' '.join(result.evidence))

    def test_mismatched_device_identity_or_running_role_is_unknown(self):
        kernels = KernelInventory(RUNNING, (candidate(RUNNING, True, 'running'),), True, True, ())
        inconsistent = row(RUNNING, name='amdgpu', running=False)
        result = assess(transition(kernels, rows=(inconsistent,)))
        self.assertEqual(result.status, 'UNKNOWN')
        text = ' '.join(result.evidence)
        self.assertIn('driver_evidence_identity_mismatch', text)
        self.assertIn('running_role_mismatch', text)

    def test_running_inventory_discrepancy_and_orphan_artifacts(self):
        orphan = candidate(NEWER, modules='present', package='untracked',
                           image='missing', initramfs='present')
        kernels = KernelInventory(RUNNING, (orphan,), True, True, ())
        value = transition(kernels, rows=(row(RUNNING, running=True),))
        self.assertEqual([item.release for item in value.kernels], [RUNNING])
        self.assertFalse(value.kernels[0].inventory_candidate_present)
        result = assess(value)
        self.assertEqual(result.status, 'UNKNOWN')
        self.assertIn('running_kernel_absent_from_candidate_inventory', ' '.join(result.evidence))

    def test_established_artifact_and_package_violations_take_fail_precedence(self):
        broken = KernelInventory(RUNNING, (
            candidate(RUNNING, True, 'running', package='incomplete', image='invalid',
                      initramfs='missing', modules='invalid'),), False, True, ('fixture',))
        result = assess(transition(broken, rows=()))
        self.assertEqual(result.status, 'FAIL')
        text = ' '.join(result.evidence)
        for reason in ('incomplete_image_package', 'image_invalid', 'initramfs_missing',
                       'module_directory_invalid'):
            self.assertIn(reason, text)

    def test_unknown_precedes_advisory_mismatch_and_layout_is_not_inferred(self):
        mismatched = row(RUNNING, running=True,
                         module=metadata(vermagic=NEWER, firmware=('gpu.bin',)), unknown=1)
        kernels = KernelInventory(RUNNING, (candidate(
            RUNNING, True, 'running'),), True, False, ('nonconventional',))
        result = assess(transition(kernels, rows=(mismatched,)))
        self.assertEqual(result.status, 'UNKNOWN')
        text = ' '.join(result.evidence)
        self.assertIn('primary_module_release_mismatch', text)
        self.assertIn('boot_layout_unsupported', text)
        self.assertIn('declarations_unresolved', text)

    def test_incomplete_inventory_and_cross_flavor_ordering_remain_unknown(self):
        lowlatency = '6.18.0-11-lowlatency'
        kernels = KernelInventory(RUNNING, (
            candidate(RUNNING, True, 'running'),
            candidate(lowlatency, False, None)), False, True, ('package view incomplete',))
        result = assess(transition(kernels, rows=(row(RUNNING, running=True),
                                                  row(lowlatency))))
        self.assertEqual(result.status, 'UNKNOWN')
        records = [json.loads(item) for item in result.evidence]
        alternate = next(item for item in records if item.get('kernel') == lowlatency
                         and 'readiness' in item)
        self.assertIsNone(alternate['relative_version'])
        self.assertIn('kernel_inventory_incomplete', alternate['reasons'])

    def test_required_support_is_required_but_optional_unavailability_is_not(self):
        unavailable = metadata(version=None, probe='permission_denied', kind='unknown')
        required = SupportingModule('drm_helper', 'declared_dependency', unavailable)
        optional = SupportingModule('nvidia_uvm', 'observed_optional_companion', unavailable)
        kernels = KernelInventory(RUNNING, (candidate(RUNNING, True, 'running'),), True, True, ())
        required_result = assess(transition(kernels, rows=(
            row(RUNNING, running=True, support=(required, optional)),)))
        self.assertEqual(required_result.status, 'UNKNOWN')
        self.assertIn('drm_helper_metadata_unavailable', ' '.join(required_result.evidence))
        optional_result = assess(transition(kernels, rows=(
            row(RUNNING, running=True, support=(optional,)),)))
        self.assertEqual(optional_result.status, 'PASS')

    def test_probe_omission_and_mixed_gpu_quality_are_not_hidden(self):
        graphics = GraphicsInventory((device(key='/devices/nvidia'),
                                      device('amdgpu', key='/devices/amd')), True, True, (), ())
        rows = (row(RUNNING, key='/devices/nvidia', running=True),
                row(RUNNING, name='amdgpu', key='/devices/amd', running=True,
                    module=metadata(probe='omitted', kind='unknown'), probe_omitted=True))
        kernels = KernelInventory(RUNNING, (candidate(RUNNING, True, 'running'),), True, True, ())
        result = assess(transition(kernels, graphics, rows))
        self.assertEqual(result.status, 'UNKNOWN')
        self.assertIn('/devices/amd:primary_module_metadata_unavailable', ' '.join(result.evidence))

    def test_amd_intel_and_unfamiliar_coherence_stays_unknown(self):
        kernels = KernelInventory(RUNNING, (candidate(RUNNING, True, 'running'),), True, True, ())
        for name in ('amdgpu', 'i915', 'xe', 'future_driver'):
            with self.subTest(driver=name):
                graphics = GraphicsInventory((device(name),), True, True, (), ())
                result = assess(transition(kernels, graphics, (
                    row(RUNNING, name=name, running=True),), userspace=None))
                self.assertEqual(result.status, 'UNKNOWN')
                self.assertIn('userspace_coherence_unsupported', ' '.join(result.evidence))

    def test_headless_and_passthrough_pass_while_unbound_is_unknown(self):
        kernels = KernelInventory(RUNNING, (candidate(RUNNING, True, 'running'),), True, True, ())
        for graphics in (GraphicsInventory((), True, True, (), ()),
                         GraphicsInventory((device('vfio-pci'),), True, True, (), ())):
            with self.subTest(devices=len(graphics.devices)):
                value = transition(kernels, graphics)
                self.assertEqual(value.graphics_applicability, 'not_applicable')
                self.assertEqual(assess(value).status, 'PASS')
        unbound = GraphicsInventory((device(None, binding=State.ABSENT, module=None),),
                                    True, True, (), ())
        self.assertEqual(assess(transition(kernels, unbound)).status, 'UNKNOWN')

    def test_engine_reuses_cached_inputs_and_policy_is_advisory_unless_explicit(self):
        kernels = KernelInventory(RUNNING, (candidate(RUNNING, True, 'running'),), True, True, ())
        graphics = GraphicsInventory((device('amdgpu'),), True, True, (), ())
        observations = GraphicsEvidence((row(RUNNING, name='amdgpu', running=True),), None, ())
        system = SystemInventory(OSInfo('ubuntu', None, None, ()), RUNNING, None, None,
                                 None, (), True, None, ())
        with patch('lwg.core.engine.discover_kernels', return_value=kernels) as discover, \
                patch('lwg.core.engine.discover_graphics', return_value=graphics) as gpu, \
                patch('lwg.core.engine.collect_graphics_evidence', return_value=observations) as collect:
            advisory = Engine(CHECKS).assess(
                Config(default_policy=PolicyMode.ENFORCE), inventory=system)
            explicit = Engine(CHECKS).assess(Config(
                default_policy=PolicyMode.ENFORCE,
                check_policies=(('boot.kernel_transition_readiness', PolicyMode.ENFORCE),)),
                inventory=system)
        self.assertEqual(advisory.evaluations[0].mode, PolicyMode.WARN)
        self.assertFalse(advisory.blocking)
        self.assertTrue(explicit.blocking)
        self.assertEqual((discover.call_count, gpu.call_count, collect.call_count), (2, 2, 2))

    def test_transition_and_graphics_checks_share_discovery_and_probes(self):
        kernels = KernelInventory(RUNNING, (candidate(RUNNING, True, 'running'),), True, True, ())
        graphics = GraphicsInventory((device(),), True, True, (), ())
        observations = GraphicsEvidence((row(RUNNING, running=True),), '600.1', ())
        system = SystemInventory(OSInfo('ubuntu', None, None, ()), RUNNING, None, None,
                                 None, (), True, None, ())
        with patch('lwg.core.engine.discover_kernels', return_value=kernels) as discover, \
                patch('lwg.core.engine.discover_graphics', return_value=graphics) as gpu, \
                patch('lwg.core.engine.collect_graphics_evidence', return_value=observations) as collect:
            Engine(CHECKS + GRAPHICS_CHECKS).assess(Config(), inventory=system)
        discover.assert_called_once()
        gpu.assert_called_once()
        collect.assert_called_once()

    def test_disabled_check_runs_no_discovery(self):
        system = SystemInventory(OSInfo('ubuntu', None, None, ()), RUNNING, None, None,
                                 None, (), True, None, ())
        with patch('lwg.core.engine.discover_kernels') as discover, \
                patch('lwg.core.engine.discover_graphics') as gpu, \
                patch('lwg.core.engine.collect_graphics_evidence') as collect:
            result = Engine(CHECKS).assess(Config(default_policy=PolicyMode.OFF), inventory=system)
        self.assertEqual(result.evaluations[0].result.status, 'SKIP')
        discover.assert_not_called()
        gpu.assert_not_called()
        collect.assert_not_called()
