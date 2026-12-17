# SPDX-License-Identifier: MPL-2.0
from dataclasses import FrozenInstanceError
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'src'))
from lwg.core.discovery import discover_system
from lwg.core.graphics import ObservationState as State, discover_graphics
from lwg.reporting import discovery_report


class GraphicsTests(unittest.TestCase):
    def setUp(self):
        fixture = tempfile.TemporaryDirectory()
        self.addCleanup(fixture.cleanup)
        self.root = Path(fixture.name)
        self.sysfs = self.root / 'sys'
        self.pci = self.directory('bus/pci/devices')
        self.drm = self.directory('class/drm')

    def directory(self, relative):
        path = self.sysfs / relative
        path.mkdir(parents=True, exist_ok=True)
        return path

    @staticmethod
    def link(path, target):
        path.symlink_to(os.path.relpath(target, path.parent))

    def gpu(self, slot, vendor='10de', pci_class='030000'):
        path = self.directory(f'devices/pci0000:00/0000:{slot}:00.0')
        self.link(self.pci / path.name, path)
        for name, value in (('class', pci_class), ('vendor', vendor), ('device', '1234')):
            (path / name).write_text('0x' + value + '\n')
        return path

    def bind(self, path, bus, driver, module=None):
        self.link(path / 'subsystem', self.directory(f'bus/{bus}'))
        target = self.directory(f'bus/{bus}/drivers/{driver}')
        self.link(path / 'driver', target)
        if module is not None:
            self.link(target / 'module', self.directory(f'module/{module}'))
        return target

    def interface(self, device, name):
        node = device / 'drm' / name
        node.mkdir(parents=True)
        self.link(self.drm / name, node)
        self.link(node / 'device', device)
        return node

    def scan(self):
        return discover_graphics(self.root)

    def test_empty_and_immutable(self):
        result = self.scan()
        self.assertEqual(result.devices, ())
        self.assertTrue(result.pci_complete and result.drm_complete)
        with self.assertRaises(FrozenInstanceError):
            result.pci_complete = False

    def test_missing_and_inaccessible_sources_are_independent(self):
        for missing, denied in ((self.pci, self.drm), (self.drm, self.pci)):
            with self.subTest(missing=missing.name):
                missing.rmdir()
                partial = self.scan()
                self.assertEqual((partial.pci_complete, partial.drm_complete),
                                 (missing != self.pci, missing != self.drm))
                original = Path.iterdir

                def iterdir(path):
                    if path == denied:
                        raise PermissionError()
                    return original(path)

                with patch.object(Path, 'iterdir', iterdir):
                    result = self.scan()
                self.assertFalse(result.pci_complete or result.drm_complete)
                missing.mkdir()

    def test_mixed_vendors_multiple_same_vendor_and_stable_order(self):
        self.gpu('05', '1002', '030200')
        self.bind(self.gpu('04', '8086'), 'pci', 'i915', 'i915')
        self.bind(self.gpu('03', 'abcd'), 'pci', 'future-driver', 'future_driver')
        self.bind(self.gpu('02'), 'pci', 'vfio-pci', 'vfio_pci')
        self.bind(self.gpu('01'), 'pci', 'nvidia', 'nvidia')
        self.gpu('06', '10de', '040300')
        result = self.scan()
        self.assertEqual(result, self.scan())
        self.assertEqual([d.pci.vendor for d in result.devices],
                         ['10de', '10de', 'abcd', '8086', '1002'])
        self.assertEqual([d.driver.name for d in result.devices],
                         ['nvidia', 'vfio-pci', 'future-driver', 'i915', None])
        self.assertEqual(result.devices[1].module.name, 'vfio_pci')
        self.assertEqual(result.devices[-1].driver.state, State.ABSENT)
        self.assertEqual(result.devices[-1].module.state, State.NOT_APPLICABLE)

    def test_drm_reconciliation_platform_virtual_and_connector_exclusion(self):
        gpu = self.gpu('01')
        self.interface(gpu, 'renderD128')
        node = self.interface(gpu, 'card3')
        self.link(self.drm / 'card3-HDMI-A-1', node / 'connector')
        platform = self.directory('devices/platform/simple-framebuffer.0')
        self.bind(platform, 'platform', 'simple-framebuffer')
        self.interface(platform, 'card0')
        virtual = self.directory('devices/pci0000:00/virtio0')
        self.bind(virtual, 'virtio', 'virtio_gpu', 'virtio_gpu')
        self.interface(virtual, 'card1')
        result = self.scan()
        self.assertTrue(result.pci_complete and result.drm_complete)
        gpu, virtual, platform = result.devices
        self.assertEqual(gpu.drm_interfaces, ('card3', 'renderD128'))
        self.assertEqual((virtual.subsystem.name, virtual.driver.name), ('virtio', 'virtio_gpu'))
        self.assertIsNone(virtual.pci)
        self.assertEqual(platform.module.state, State.ABSENT)
        self.assertEqual(platform.drm_interfaces, ('card0',))

    def test_partial_pci_identity_preserves_other_attributes(self):
        path = self.gpu('01', 'malformed')
        (path / 'device').unlink()
        os.mkfifo(path / 'device')
        result = self.scan()
        self.assertTrue(result.pci_complete and result.drm_complete)
        device, = result.devices
        self.assertEqual(device.pci.pci_class, '030000')
        self.assertIsNone(device.pci.vendor)
        self.assertIsNone(device.pci.device)
        self.assertEqual(len(device.issues), 2)
        self.assertFalse(discover_system(self.root).graphics_complete)

    def test_bad_class_does_not_hide_drm_observation(self):
        path = self.gpu('01', pci_class='bad')
        self.bind(path, 'pci', 'nouveau')
        self.interface(path, 'card0')
        result = self.scan()
        self.assertFalse(result.pci_complete)
        self.assertTrue(result.drm_complete)
        device, = result.devices
        self.assertEqual(device.pci.vendor, '10de')
        self.assertIsNone(device.pci.pci_class)

    def test_drm_child_preserves_pci_parent_without_merging_drivers(self):
        pci = self.gpu('01')
        self.bind(pci, 'pci', 'virtio-pci')
        child = self.directory(str(pci.relative_to(self.sysfs) / 'virtio0'))
        self.bind(child, 'virtio', 'virtio_gpu', 'virtio_gpu')
        self.interface(child, 'card0')
        parent, drm = self.scan().devices
        self.assertEqual(drm.pci_parent, parent.devpath)
        self.assertEqual((parent.driver.name, drm.driver.name), ('virtio-pci', 'virtio_gpu'))
        self.assertEqual((parent.drm_interfaces, drm.drm_interfaces), ((), ('card0',)))

    def test_dangling_circular_and_unexpected_relationships(self):
        gpu = self.gpu('01')
        (gpu / 'driver').symlink_to('missing')
        self.assertEqual(self.scan().devices[0].driver.state, State.UNKNOWN)
        (gpu / 'driver').unlink()
        (gpu / 'driver').symlink_to('driver')
        (self.drm / 'card0').symlink_to('card0')
        other = self.gpu('02')
        node = self.interface(other, 'card1')
        (node / 'device').unlink()
        self.link(node / 'device', gpu)
        result = self.scan()
        self.assertTrue(result.pci_complete)
        self.assertFalse(result.drm_complete)
        self.assertEqual(result.devices[0].driver.state, State.UNKNOWN)
        self.assertEqual(result.unassociated_drm_interfaces, ('card0', 'card1'))

    def test_standalone_drm_node_preserved_without_guessing_a_parent(self):
        node = self.directory('devices/virtual/drm/card0')
        self.link(self.drm / 'card0', node)
        result = self.scan()
        self.assertEqual(result.devices, ())
        self.assertEqual(result.unassociated_drm_interfaces, ('card0',))
        self.assertFalse(result.drm_complete)

    def test_fixture_escapes_and_redirected_sources(self):
        outside = self.root / 'outside'
        outside.mkdir()
        (outside / 'class').write_text('0x030000')
        self.link(self.pci / '0000:01:00.0', outside)
        (self.drm / 'card0').symlink_to('/sys/devices')
        result = self.scan()
        self.assertFalse(result.pci_complete or result.drm_complete)
        self.assertEqual(result.devices, ())
        empty = self.root / 'redirected'
        empty.mkdir()
        (empty / 'sys').symlink_to(self.sysfs)
        self.assertEqual(discover_graphics(empty).devices, ())
        self.assertFalse(discover_graphics(empty).pci_complete)

    def test_inaccessible_binding_is_unknown(self):
        path = self.gpu('01')
        original = Path.readlink

        def inaccessible(entry):
            if entry == path / 'driver':
                raise PermissionError()
            return original(entry)

        with patch.object(Path, 'readlink', inaccessible):
            device, = self.scan().devices
        self.assertEqual(device.driver.state, State.UNKNOWN)

    def test_disappearance_is_not_unbound(self):
        path = self.gpu('01')
        original = Path.readlink

        def disappearing(entry):
            if entry == path / 'driver':
                path.rename(path.with_name('removed'))
            return original(entry)

        with patch.object(Path, 'readlink', disappearing):
            device, = self.scan().devices
        self.assertEqual(device.driver.state, State.UNKNOWN)

    def test_rebinding_during_module_observation_is_unknown(self):
        path = self.gpu('01')
        original = Path.readlink
        driver = self.bind(path, 'pci', 'nvidia', 'nvidia')

        def rebinding(entry):
            target = original(entry)
            if entry == driver / 'module':
                (path / 'driver').unlink(missing_ok=True)
            return target

        with patch.object(Path, 'readlink', rebinding):
            device, = self.scan().devices
        self.assertEqual((device.driver.state, device.module.state), (State.UNKNOWN, State.UNKNOWN))

    def test_legacy_v1_projection(self):
        self.gpu('01')
        self.interface(self.directory('devices/platform/virtual-display'), 'card0')
        report = discovery_report(discover_system(self.root))
        self.assertEqual(report['schema_version'], 1)
        inventory = report['inventory']
        self.assertEqual(set(inventory), {'os_info', 'kernel', 'architecture', 'logical_cpus',
                                         'firmware', 'graphics', 'graphics_complete', 'tpm_visible',
                                         'issues', 'nvidia_present', 'power'})
        self.assertEqual(inventory['graphics'], ({'address': '0000:01:00.0', 'vendor': '10de',
                                                  'device': '1234', 'pci_class': '030000'},))
        self.assertTrue(inventory['nvidia_present'])
