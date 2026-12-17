# SPDX-License-Identifier: MPL-2.0
from dataclasses import FrozenInstanceError
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'src'))
from lwg.core.discovery import discover_system, parse_os_release


class DiscoveryTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)

    def write(self, name, text):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)

    def directory(self, name):
        (self.root / name).mkdir(parents=True, exist_ok=True)

    def gpu(self, address, vendor, pci_class='0x030000'):
        base = 'sys/bus/pci/devices/' + address
        for field, value in (('class', pci_class), ('vendor', vendor), ('device', '0x1234')):
            self.write(base + '/' + field, value)

    def test_parse(self):
        info = parse_os_release('ID=ubuntu\nNAME="Ubuntu Linux"\nVERSION_ID="26.04"\nID_LIKE="debian linux"\n')
        self.assertEqual((info.identifier, info.name, info.version, info.family),
                         ('ubuntu', 'Ubuntu Linux', '26.04', ('debian', 'linux')))

    def test_no_expansion_and_duplicate(self):
        info = parse_os_release('ID=old\nID=ubuntu\nNAME="$(touch /tmp/never)"')
        self.assertEqual(info.identifier, 'ubuntu')
        self.assertEqual(info.name, '$(touch /tmp/never)')

    def test_invalid_release(self):
        for text in ('NAME=x', 'ID="bad id"', 'ID=x\nnot assignment', 'ID=x\nNAME="bad', 'ID=x\nNAME="a\x00b"'):
            with self.subTest(text=text), self.assertRaises(ValueError):
                parse_os_release(text)

    def test_precedence_and_fallback(self):
        self.write('usr/lib/os-release', 'ID=debian')
        self.assertEqual(discover_system(self.root).os_info.identifier, 'debian')
        self.write('etc/os-release', 'ID=ubuntu')
        self.assertEqual(discover_system(self.root).os_info.identifier, 'ubuntu')
        self.write('etc/os-release', 'invalid')
        self.assertIsNone(discover_system(self.root).os_info)

    def test_missing(self):
        result = discover_system(self.root)
        self.assertIsNone(result.os_info)
        self.assertIsNone(result.firmware)
        self.assertIsNone(result.nvidia_present)
        self.assertIsNone(result.tpm_visible)
        self.assertFalse(result.graphics_complete)

    def test_empty_visible_inventory(self):
        self.directory('sys/bus/pci/devices')
        self.directory('sys/class/tpm')
        result = discover_system(self.root)
        self.assertFalse(result.nvidia_present)
        self.assertFalse(result.tpm_visible)
        self.assertTrue(result.graphics_complete)

    def test_hybrid(self):
        self.gpu('0000:01:00.0', '0x10de')
        self.gpu('0000:02:00.0', '0x1002', '0x030200')
        self.gpu('0000:01:00.1', '0x10de', '0x040300')
        self.directory('sys/firmware/efi')
        self.directory('sys/class/tpm/tpm0')
        result = discover_system(self.root)
        self.assertTrue(result.nvidia_present)
        self.assertTrue(result.graphics_complete)
        self.assertEqual(len(result.graphics), 2)
        self.assertEqual(result.firmware, 'uefi')
        self.assertTrue(result.tpm_visible)
        with self.assertRaises(FrozenInstanceError):
            result.firmware = None

    def test_partial(self):
        self.gpu('0000:01:00.0', 'bad')
        result = discover_system(self.root)
        self.assertFalse(result.graphics_complete)
        self.assertIsNone(result.nvidia_present)
        self.gpu('0000:02:00.0', '0x10de')
        self.assertTrue(discover_system(self.root).nvidia_present)

    def test_permission(self):
        self.write('etc/os-release', 'ID=ubuntu')
        with patch('lwg.core.discovery._read', side_effect=PermissionError):
            self.assertIsNone(discover_system(self.root).os_info)

    def test_size_and_fifo(self):
        import os
        self.write('etc/os-release', 'ID=x\n' + '#' * 65536)
        self.assertIsNone(discover_system(self.root).os_info)
        path = self.root / 'etc/os-release'
        path.unlink()
        os.mkfifo(path)
        self.assertIsNone(discover_system(self.root).os_info)

    def test_runtime_unknown(self):
        with patch('lwg.core.discovery.os.uname', side_effect=OSError), patch('lwg.core.discovery.os.cpu_count', return_value=None):
            result = discover_system(self.root)
        self.assertIsNone(result.kernel)
        self.assertIsNone(result.architecture)
        self.assertIsNone(result.logical_cpus)
