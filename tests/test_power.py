# SPDX-License-Identifier: MPL-2.0
import json
from dataclasses import replace
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import test_cli
from lwg.checks.power import power_readiness
from lwg.core.config import Config, ConfigError, parse_config
from lwg.core.discovery import _read, discover_system
from lwg.core.engine import CheckContext


class PowerTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.power = self.root / 'sys/class/power_supply'
        self.power.mkdir(parents=True)
        os_release = self.root / 'etc/os-release'
        os_release.parent.mkdir()
        os_release.write_text('ID=fedora\n')

    def supply(self, name, **attributes):
        entry = self.power / name
        entry.mkdir(exist_ok=True)
        for field, value in attributes.items():
            (entry / field).write_text(f'{value}\n')

    def status(self, config=Config()):
        inventory = discover_system(self.root)
        return power_readiness(CheckContext(config, inventory)).status.value

    def test_absence_includes_peripheral_and_empty_bay(self):
        self.assertEqual(self.status(), 'PASS')
        self.supply('mouse', type='Battery', scope='Device', capacity=2, status='Discharging')
        self.supply('empty-bay', type='Battery', present=0)
        inventory = discover_system(self.root)
        self.assertEqual(inventory.os_info.identifier, 'fedora')
        self.assertIs(inventory.power.battery_present, False)
        self.assertEqual(len(inventory.power.supplies), 2)
        self.assertEqual(self.status(), 'PASS')

    def test_thresholds_and_multiple_batteries(self):
        self.supply('charger', type='USB_PD', online=2)
        self.supply('pack-z', type='Battery', capacity=100, status='Full')
        for online, capacity, status in ((2, 20, 'PASS'), (2, 19, 'WARN'),
                                         (0, 50, 'WARN'), (0, 49, 'FAIL')):
            with self.subTest(online=online, capacity=capacity):
                self.supply('charger', online=online)
                self.supply('pack-a', type='Battery', capacity=capacity,
                            status='Charging' if online else 'Discharging')
                self.assertEqual(self.status(), status)
        config = parse_config(b'schema_version=1\n[power]\nmin_battery_power_charge_percent=49\n'
                              b'min_external_power_charge_percent=18\n')
        self.assertEqual(self.status(config), 'WARN')
        self.supply('charger', online=1)
        self.supply('pack-a', capacity=19)
        self.assertEqual(self.status(config), 'PASS')
        for name, value in (('min_battery_power_charge_percent', 'true'),
                            ('min_external_power_charge_percent', '101'),
                            ('unrecognized', '20')):
            with self.subTest(key=name), self.assertRaises(ConfigError):
                parse_config(f'schema_version=1\n[power]\n{name}={value}\n'.encode())

    def test_unavailable_or_malformed_evidence(self):
        self.power.rmdir()
        self.assertEqual(self.status(), 'UNKNOWN')
        self.power.mkdir()
        self.supply('adapter', type='Mains', online=1)
        self.supply('pack', type='Battery', capacity=75, status='Charging')
        for attribute, bad_value, valid_value in (
            ('capacity', '101', '75'), ('status', 'Unknown', 'Charging'),
            ('present', 'maybe', '1'), ('scope', 'Unknown', 'System'),
        ):
            with self.subTest(attribute=attribute):
                self.supply('pack', **{attribute: bad_value})
                self.assertEqual(self.status(), 'UNKNOWN')
                self.supply('pack', **{attribute: valid_value})
        self.supply('adapter', online='invalid')
        self.assertEqual(self.status(), 'UNKNOWN')
        (self.power / 'adapter' / 'online').unlink()
        self.assertEqual(self.status(), 'UNKNOWN')
        self.supply('adapter', online=1)
        def deny_capacity(path, *args):
            if path.name == 'capacity':
                raise PermissionError
            return _read(path, *args)

        with patch('lwg.core.discovery._read', side_effect=deny_capacity):
            self.assertEqual(self.status(), 'UNKNOWN')

    def test_unclassified_supply_and_device_scope(self):
        self.supply('adapter', type='Mains', online=0)
        self.supply('peripheral-port', type='USB', scope='Device', online=1)
        self.supply('pack', type='Battery', capacity=10, status='Discharging')
        self.assertEqual(self.status(), 'FAIL')
        (self.power / 'broken').symlink_to(self.power / 'missing')
        self.assertEqual(self.status(), 'UNKNOWN')

    def test_cli_policy_and_override(self):
        cli = test_cli.CLITests()
        cli.setUp()
        self.supply('adapter', type='Mains', online=0)
        self.supply('pack', type='Battery', capacity=10, status='Discharging')

        def invoke(stage, *args, **kwargs):
            inv = replace(cli.inventory, power=discover_system(self.root).power)
            code, output, err = cli.invoke(['--format', 'json', *args, stage], inventory=inv, **kwargs)
            self.assertFalse(err)
            report = json.loads(output)
            result = next(row for row in report['evaluations']
                          if row['result']['check_id'] == 'power.readiness')
            return code, report, (result['result']['status'], result['decision'])

        for stage in ('health', 'post-upgrade', 'pre-reboot'):
            self.assertEqual(invoke(stage)[::2], (0, ('FAIL', 'advisory')))
        self.assertEqual(invoke('pre-upgrade')[::2], (1, ('FAIL', 'block')))
        code, report, finding = invoke('pre-upgrade', '--ignore-power-check')
        self.assertEqual((code, finding), (0, ('FAIL', 'allow')))
        self.assertTrue(report['administrative_overrides']['ignore_power_check']['blocking_suppressed'])
        self.assertEqual(report['inventory']['power']['supplies'][1]['capacity_percent'], 10)
        inv = replace(cli.inventory, power=discover_system(self.root).power)
        self.assertIn('Administrative override --ignore-power-check',
                      cli.invoke(['--ignore-power-check', 'pre-upgrade'], inventory=inv)[1])
        self.assertEqual(cli.invoke(['--ignore-power-check', 'health'])[0], 2)

        config = self.root / 'enforce.toml'
        content = 'schema_version=1\n[policy.checks]\n"system.kernel_consistency"="enforce"\n'
        config.write_text(content)
        code, report, finding = invoke('pre-upgrade', '--ignore-power-check', '--config', str(config),
                                       stdout='other')
        self.assertEqual((code, finding), (1, ('FAIL', 'allow')))
        self.assertTrue(report['blocking'])
        self.assertEqual(config.read_text(), content)

        config.write_text('schema_version=1\n[policy.checks]\n"power.readiness"="enforce"\n')
        self.assertEqual(invoke('post-upgrade', '--config', str(config))[::2], (0, ('FAIL', 'advisory')))
        config.write_text('schema_version=1\n[power]\nmin_battery_power_charge_percent=10\n')
        self.assertEqual(invoke('pre-upgrade', '--config', str(config))[::2], (0, ('WARN', 'allow')))
        self.supply('adapter', online=1)
        self.assertEqual(invoke('pre-upgrade')[::2], (0, ('WARN', 'allow')))
        self.assertFalse(invoke('pre-upgrade', '--ignore-power-check')[1]
                         ['administrative_overrides']['ignore_power_check']['blocking_suppressed'])
        self.supply('pack', capacity='invalid')
        self.assertEqual(invoke('pre-upgrade')[::2], (1, ('UNKNOWN', 'block')))
        self.assertEqual(invoke('pre-upgrade', '--ignore-power-check')[::2], (0, ('UNKNOWN', 'allow')))
