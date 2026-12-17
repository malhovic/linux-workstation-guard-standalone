# SPDX-License-Identifier: MPL-2.0
from dataclasses import replace
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'src'))
from lwg.checks.boot import CHECKS
from lwg.checks.kernel_transition import CHECKS as TRANSITION_CHECKS
from lwg.core.bootloader import (BootloaderObservation, GrubMenuEntry, observe_grub,
                                 parse_grub_config, resolve_selector)
from lwg.core.config import Config
from lwg.core.discovery import OSInfo, SystemInventory
from lwg.core.engine import Engine
from lwg.core.graphics import GraphicsInventory
from lwg.core.kernel import KernelCandidate, KernelInventory
from lwg.core.policy import PolicyMode
from lwg.core.runner import CommandOutcome, CommandResult


RUNNING = '6.8.0-2-generic'
OLDER = '6.8.0-1-generic'
NEWER = '6.8.0-3-generic'


def outcome(state=CommandOutcome.SUCCESS, stdout='', stderr=''):
    return CommandResult(state, 0 if state is CommandOutcome.SUCCESS else None,
                         stdout, stderr, 1)


def candidate(release, running):
    return KernelCandidate(release, running, 'running' if running else 'older',
                           'installed', 'present', 'present', 'present')


def entry(position, release=None, *, entry_id=None, recovery=False, supported=True,
          node_type='unknown'):
    title = 'Advanced' if node_type == 'submenu' else f'Linux {release}'
    return GrubMenuEntry(position, (title,), entry_id, node_type, release,
                         f'/boot/vmlinuz-{release}' if release else None,
                         f'/boot/initrd.img-{release}' if release else None,
                         recovery, supported)


def observation(*, state='known', release=RUNNING, applicability='unproven',
                entries=None, config='observed', source_disagrees=False):
    values = tuple(entries or ())
    selected = next((item for item in values if item.kernel_release == release), None)
    if not values and release:
        selected = entry((0,), release, entry_id='ubuntu')
        values = (selected,)
    return BootloaderObservation(
        'grub', applicability, config, 'not_required', 'observed', source_disagrees,
        values, 'numeric', False, 'literal', state,
        selected.position if selected else None, selected.entry_id if selected else None,
        release, ())


FLAT = f'''set default="0"
menuentry 'Ubuntu' --class ubuntu $menuentry_id_option 'ubuntu' {{
 linux /boot/vmlinuz-{RUNNING} root=private recovery_flag=no
 initrd /boot/initrd.img-{RUNNING}
}}
submenu 'Advanced options for Ubuntu' $menuentry_id_option 'advanced' {{
 menuentry 'Ubuntu, with Linux {OLDER}' $menuentry_id_option 'older' {{
  linux /boot/vmlinuz-{OLDER} root=private
  initrd /boot/initrd.img-{OLDER}
 }}
 menuentry 'Ubuntu, with Linux {OLDER} (recovery mode)' $menuentry_id_option 'older-recovery' {{
  linux /boot/vmlinuz-{OLDER} recovery root=private
  initrd /boot/initrd.img-{OLDER}
 }}
}}
'''


class GrubParserTests(unittest.TestCase):
    def test_flat_nested_ids_positions_recovery_and_exact_releases(self):
        config = parse_grub_config(FLAT)
        self.assertEqual((config.state, config.default_mode, config.default_selector),
                         ('observed', 'literal', '0'))
        self.assertEqual([item.position for item in config.entries],
                         [(0,), (1,), (1, 0), (1, 1)])
        self.assertEqual(resolve_selector(config.entries, '0')[1].kernel_release, RUNNING)
        self.assertEqual(resolve_selector(config.entries, '1>0')[1].kernel_release, OLDER)
        self.assertEqual(resolve_selector(config.entries, 'advanced>older')[1].kernel_release, OLDER)
        title = f'Advanced options for Ubuntu>Ubuntu, with Linux {OLDER}'
        self.assertEqual(resolve_selector(config.entries, title)[1].kernel_release, OLDER)
        self.assertFalse(config.entries[2].recovery)
        self.assertTrue(config.entries[3].recovery)
        self.assertEqual(config.entries[2].image, f'/boot/vmlinuz-{OLDER}')
        self.assertEqual(config.entries[2].initramfs, f'/boot/initrd.img-{OLDER}')

    def test_duplicate_identity_invalid_selector_and_non_linux_entry(self):
        data = '''set default="duplicate"
menuentry 'One' --id duplicate {
 chainloader /EFI/other.efi
}
menuentry 'Two' --id duplicate {
 linux /boot/vmlinuz-6.8.0-1-generic
 initrd /boot/initrd.img-6.8.0-1-generic
}
'''
        config = parse_grub_config(data)
        self.assertEqual(resolve_selector(config.entries, 'duplicate')[0], 'ambiguous')
        self.assertEqual(resolve_selector(config.entries, '9')[0], 'invalid')
        self.assertEqual(resolve_selector(config.entries, '0')[0], 'unsupported')

    def test_dynamic_malformed_oversized_and_unexpected_paths_are_conservative(self):
        dynamic = parse_grub_config("set default=\"${chosen}\"\nmenuentry \"${title}\" {\n}\n")
        self.assertEqual((dynamic.state, dynamic.default_mode), ('unsupported', 'unsupported'))
        malformed = parse_grub_config("set default=0\nmenuentry 'broken' {\n")
        self.assertEqual(malformed.state, 'malformed')
        oversized = parse_grub_config('x' * (1024 * 1024 + 1))
        self.assertEqual(oversized.state, 'oversized')
        redirected = parse_grub_config('''set default=0
menuentry 'Unexpected' --id unexpected {
 linux /srv/other/vmlinuz-6.8.0-1-generic
 initrd /srv/other/initrd.img-6.8.0-1-generic
}
''')
        self.assertEqual(resolve_selector(redirected.entries, '0')[0], 'unsupported')

        conditional = parse_grub_config('''set default=0
if [ x = x ]; then
 menuentry 'Conditional' --id conditional {
  linux /boot/vmlinuz-6.8.0-1-generic
  initrd /boot/initrd.img-6.8.0-1-generic
 }
fi
''')
        self.assertEqual(conditional.state, 'unsupported')
        self.assertFalse(conditional.entries[0].supported)

        for_loop = parse_grub_config('''set default=0
for item in one; do
 menuentry 'Loop entry' --id loop {
  linux /boot/vmlinuz-6.8.0-1-generic
  initrd /boot/initrd.img-6.8.0-1-generic
 }
done
''')
        self.assertEqual(for_loop.state, 'unsupported')
        self.assertFalse(for_loop.entries[0].supported)

        function_entry = parse_grub_config('''set default=0
function add_entry {
 menuentry 'Function entry' --id function-entry {
  linux /boot/vmlinuz-6.8.0-1-generic
  initrd /boot/initrd.img-6.8.0-1-generic
 }
}
''')
        self.assertEqual(function_entry.state, 'unsupported')
        self.assertFalse(function_entry.entries[0].supported)

        dynamic_default = parse_grub_config('''for value in 0; do
 set default=0
done
menuentry 'Static' --id static {
 linux /boot/vmlinuz-6.8.0-1-generic
 initrd /boot/initrd.img-6.8.0-1-generic
}
''')
        self.assertEqual((dynamic_default.state, dynamic_default.default_mode),
                         ('unsupported', 'unsupported'))

    def test_literal_selection_does_not_require_environment_location_correlation(self):
        data = FLAT.replace('set default="0"',
                            'set prefix=/custom/grub\nset default="0"', 1)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'boot/grub').mkdir(parents=True)
            (root / 'boot/grub/grub.cfg').write_text(data)
            run = Mock()
            result = observe_grub(run, root=root)
        run.assert_not_called()
        self.assertEqual((result.config_state, result.selection_state,
                          result.selected_release), ('observed', 'known', RUNNING))

    def test_simple_saved_selection_remains_supported_without_location_changes(self):
        data = FLAT.replace('set default="0"',
                            'load_env\nset default="${saved_entry}"', 1)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'boot/grub').mkdir(parents=True)
            (root / 'boot/grub/grub.cfg').write_text(data)
            result = observe_grub(
                Mock(return_value=outcome(stdout='saved_entry=ubuntu\n')), root=root)
        self.assertEqual((result.config_state, result.environment_state,
                          result.selection_state, result.selected_release),
                         ('observed', 'observed', 'known', RUNNING))

    def test_artifact_release_matching_is_final_and_order_independent(self):
        def config(commands):
            return parse_grub_config("set default=0\nmenuentry 'Test' --id test {\n"
                                     + commands + "}\n").entries[0]

        reversed_entry = config(
            f' initrd /boot/initrd.img-{RUNNING}\n linux /boot/vmlinuz-{RUNNING}\n')
        self.assertTrue(reversed_entry.supported)
        self.assertEqual(reversed_entry.kernel_release, RUNNING)

        mismatched = config(
            f' initrd /boot/initrd.img-{OLDER}\n linux /boot/vmlinuz-{RUNNING}\n')
        self.assertFalse(mismatched.supported)

        conflicting_image = config(
            f' linux /boot/vmlinuz-{RUNNING}\n linux /boot/vmlinuz-{OLDER}\n'
            f' initrd /boot/initrd.img-{RUNNING}\n')
        self.assertFalse(conflicting_image.supported)

        conflicting_initramfs = config(
            f' linux /boot/vmlinuz-{RUNNING}\n initrd /boot/initrd.img-{RUNNING}\n'
            f' initrd /boot/initrd.img-{OLDER}\n')
        self.assertFalse(conflicting_initramfs.supported)

    def test_conditional_artifact_commands_make_entry_unsupported(self):
        config = parse_grub_config(f'''set default=0
menuentry 'Conditional artifacts' --id conditional {{
 if [ x = x ]; then
  linux /boot/vmlinuz-{RUNNING}
  initrd /boot/initrd.img-{RUNNING}
 fi
}}
''')
        self.assertEqual(config.state, 'observed')
        self.assertFalse(config.entries[0].supported)
        self.assertEqual(resolve_selector(config.entries, '0')[0], 'unsupported')

    def test_literal_default_does_not_probe_environment_and_reports_source_drift(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'boot/grub').mkdir(parents=True)
            (root / 'etc/default').mkdir(parents=True)
            (root / 'boot/grub/grub.cfg').write_text(FLAT)
            (root / 'etc/default/grub').write_text('GRUB_DEFAULT=advanced>older\n')
            run = Mock()
            result = observe_grub(run, root=root)
        run.assert_not_called()
        self.assertEqual((result.selection_state, result.selected_release), ('known', RUNNING))
        self.assertTrue(result.source_disagrees)

class BootCheckIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.system = SystemInventory(OSInfo('ubuntu', None, None, ()), RUNNING,
                                      None, None, None, (), True, None, ())
        self.kernels = KernelInventory(
            RUNNING, (candidate(RUNNING, True), candidate(OLDER, False)), True, True, ())
        self.selection = next(check for check in CHECKS
                              if check.check_id == 'boot.bootloader_selection')
        self.fallback = next(check for check in CHECKS
                             if check.check_id == 'boot.fallback_menu_evidence')

    def test_selection_is_advisory_unless_exact_check_is_enforced(self):
        unknown = observation()
        with patch('lwg.core.engine.observe_grub', return_value=unknown) as grub, \
                patch('lwg.core.engine.discover_kernels', return_value=self.kernels):
            advisory = Engine((self.selection,)).assess(
                Config(default_policy=PolicyMode.ENFORCE), inventory=self.system)
            explicit = Engine((self.selection,)).assess(Config(
                default_policy=PolicyMode.ENFORCE,
                check_policies=(('boot.bootloader_selection', PolicyMode.ENFORCE),)),
                inventory=self.system)
        self.assertEqual(advisory.evaluations[0].mode, PolicyMode.WARN)
        self.assertFalse(advisory.blocking)
        self.assertTrue(explicit.blocking)
        self.assertEqual(grub.call_count, 2)

    def test_report_evidence_omits_entry_ids_titles_and_environment_content(self):
        private_id = 'gnulinux-simple-private-filesystem-identifier'
        private_entry = GrubMenuEntry(
            (0,), ('Private workstation title',), private_id, 'unknown', RUNNING,
            f'/boot/vmlinuz-{RUNNING}', f'/boot/initrd.img-{RUNNING}', False, True)
        observed = observation(applicability='confirmed', entries=(private_entry,))
        with patch('lwg.core.engine.observe_grub', return_value=observed), \
                patch('lwg.core.engine.discover_kernels', return_value=self.kernels):
            report = Engine((self.selection,)).assess(Config(), inventory=self.system)
        rendered = ' '.join(report.evaluations[0].result.evidence)
        self.assertNotIn(private_id, rendered)
        self.assertNotIn('Private workstation title', rendered)
        self.assertIn('entry_id_present', rendered)

    def test_confirmed_selection_and_normal_distinct_fallback_pass_narrow_contract(self):
        entries = (entry((0,), RUNNING, entry_id='ubuntu'),
                   entry((1,), OLDER, entry_id='older'))
        observed = observation(applicability='confirmed', entries=entries)
        with patch('lwg.core.engine.observe_grub', return_value=observed), \
                patch('lwg.core.engine.discover_kernels', return_value=self.kernels), \
                patch('lwg.core.engine.discover_graphics',
                      return_value=GraphicsInventory((), True, True, (), ())):
            report = Engine((self.selection, self.fallback)).assess(Config(), inventory=self.system)
        self.assertEqual([item.result.status.value for item in report.evaluations], ['PASS', 'PASS'])
        self.assertIsNone(report.kernel_inventory.bootloader_selected_release)

    def test_configured_older_target_is_not_replaced_by_running_or_newest_kernel(self):
        entries = (entry((0,), RUNNING, entry_id='ubuntu'),
                   entry((1,), OLDER, entry_id='older'))
        observed = observation(release=OLDER, applicability='confirmed', entries=entries)
        with patch('lwg.core.engine.observe_grub', return_value=observed), \
                patch('lwg.core.engine.discover_kernels', return_value=self.kernels), \
                patch('lwg.core.engine.discover_graphics',
                      return_value=GraphicsInventory((), True, True, (), ())):
            report = Engine((self.selection, self.fallback)).assess(Config(), inventory=self.system)
        self.assertEqual([item.result.status.value for item in report.evaluations], ['PASS', 'PASS'])
        summary = ' '.join(report.evaluations[1].result.evidence)
        self.assertIn('"alternative_to_configured_target": true', summary)
        self.assertIn(f'"selected_release": "{OLDER}"', summary)

    def test_configured_newer_target_uses_exact_release_correlation(self):
        kernels = KernelInventory(
            RUNNING, (candidate(RUNNING, True), candidate(NEWER, False)), True, True, ())
        entries = (entry((0,), RUNNING, entry_id='ubuntu'),
                   entry((1,), NEWER, entry_id='newer'))
        observed = observation(release=NEWER, applicability='confirmed', entries=entries)
        with patch('lwg.core.engine.observe_grub', return_value=observed), \
                patch('lwg.core.engine.discover_kernels', return_value=kernels):
            report = Engine((self.selection,)).assess(Config(), inventory=self.system)
        result = report.evaluations[0].result
        self.assertEqual((result.status.value, result.observed), ('PASS', NEWER))
        self.assertIn(f'"kernel": "{NEWER}"', ' '.join(result.evidence))

    def test_missing_selected_installation_and_source_drift_are_advisory_when_applicable(self):
        missing = '6.8.0-9-generic'
        selected_missing = observation(release=missing, applicability='confirmed')
        drift = observation(applicability='confirmed', source_disagrees=True)
        for observed, phrase in ((selected_missing, 'lacks visible installation'),
                                 (drift, 'differs from visible source')):
            with self.subTest(phrase=phrase), \
                    patch('lwg.core.engine.observe_grub', return_value=observed), \
                    patch('lwg.core.engine.discover_kernels', return_value=self.kernels):
                report = Engine((self.selection,)).assess(Config(), inventory=self.system)
            self.assertEqual(report.evaluations[0].result.status.value, 'WARN')
            self.assertIn(phrase, report.evaluations[0].result.message)

    def test_alternative_without_normal_entry_and_incomplete_graphics_are_distinct(self):
        only_running = observation(applicability='confirmed')
        with patch('lwg.core.engine.observe_grub', return_value=only_running), \
                patch('lwg.core.engine.discover_kernels', return_value=self.kernels), \
                patch('lwg.core.engine.discover_graphics',
                      return_value=GraphicsInventory((), True, True, (), ())):
            absent = Engine((self.fallback,)).assess(Config(), inventory=self.system)
        self.assertEqual(absent.evaluations[0].result.status.value, 'WARN')
        self.assertIn('normal_menu_entry_missing', ' '.join(absent.evaluations[0].result.evidence))
        rows = [json.loads(item) for item in absent.evaluations[0].result.evidence]
        self.assertTrue(any(row.get('kernel') == OLDER and
                            row.get('normal_menu_entry_state') == 'missing' for row in rows))

        entries = (entry((0,), RUNNING, entry_id='ubuntu'),
                   entry((1,), OLDER, entry_id='older'))
        observed = observation(applicability='confirmed', entries=entries)
        with patch('lwg.core.engine.observe_grub', return_value=observed), \
                patch('lwg.core.engine.discover_kernels', return_value=self.kernels), \
                patch('lwg.core.engine.discover_graphics',
                      return_value=GraphicsInventory((), False, False, ('incomplete',), ())):
            incomplete = Engine((self.fallback,)).assess(Config(), inventory=self.system)
        self.assertEqual(incomplete.evaluations[0].result.status.value, 'UNKNOWN')

    def test_incomplete_menu_observation_does_not_confirm_absence(self):
        visible = entry((0,), RUNNING, entry_id='ubuntu')
        cases = (
            observation(config='malformed', state='malformed', release=None, entries=(visible,)),
            observation(config='unsupported', state='unsupported', release=None, entries=(visible,)),
            observation(state='ambiguous', release=None, entries=(visible,)),
            observation(applicability='confirmed', entries=(
                visible, entry((1,), entry_id='unidentified', supported=False))),
        )
        for observed in cases:
            with self.subTest(config=observed.config_state, selection=observed.selection_state), \
                    patch('lwg.core.engine.observe_grub', return_value=observed), \
                    patch('lwg.core.engine.discover_kernels', return_value=self.kernels), \
                    patch('lwg.core.engine.discover_graphics',
                          return_value=GraphicsInventory((), True, True, (), ())):
                report = Engine((self.fallback,)).assess(Config(), inventory=self.system)
                result = report.evaluations[0].result
                self.assertEqual(result.status.value, 'UNKNOWN')
                self.assertIn(f'{OLDER}:normal_menu_entry_unresolved', ' '.join(result.evidence))
                self.assertNotIn('normal_menu_entry_missing', ' '.join(result.evidence))

    def test_duplicate_normal_entries_remain_one_kernel_alternative(self):
        entries = (entry((0,), RUNNING, entry_id='ubuntu'),
                   entry((1,), OLDER, entry_id='older-a'),
                   entry((2,), OLDER, entry_id='older-b'))
        observed = observation(applicability='confirmed', entries=entries)
        with patch('lwg.core.engine.observe_grub', return_value=observed), \
                patch('lwg.core.engine.discover_kernels', return_value=self.kernels), \
                patch('lwg.core.engine.discover_graphics',
                      return_value=GraphicsInventory((), True, True, (), ())):
            report = Engine((self.fallback,)).assess(Config(), inventory=self.system)
        self.assertEqual(report.evaluations[0].result.status.value, 'PASS')
        kernel_rows = [item for item in report.evaluations[0].result.evidence
                       if f'"kernel": "{OLDER}"' in item and 'normal_menu_entries' in item]
        self.assertEqual(len(kernel_rows), 1)
        self.assertIn('"normal_menu_entries": 2', kernel_rows[0])

    def test_recovery_only_is_not_a_normal_fallback(self):
        entries = (entry((0,), RUNNING, entry_id='ubuntu'),
                   entry((1,), OLDER, entry_id='older-recovery', recovery=True))
        observed = observation(applicability='confirmed', entries=entries)
        with patch('lwg.core.engine.observe_grub', return_value=observed), \
                patch('lwg.core.engine.discover_kernels', return_value=self.kernels), \
                patch('lwg.core.engine.discover_graphics',
                      return_value=GraphicsInventory((), True, True, (), ())):
            report = Engine((self.fallback,)).assess(Config(), inventory=self.system)
        self.assertEqual(report.evaluations[0].result.status.value, 'WARN')
        self.assertIn('recovery_menu_entries', ' '.join(report.evaluations[0].result.evidence))

    def test_unsupported_normal_entry_cannot_satisfy_fallback(self):
        entries = (entry((0,), RUNNING, entry_id='ubuntu'),
                   entry((1,), OLDER, entry_id='unsupported', supported=False))
        observed = observation(applicability='confirmed', entries=entries)
        with patch('lwg.core.engine.observe_grub', return_value=observed), \
                patch('lwg.core.engine.discover_kernels', return_value=self.kernels), \
                patch('lwg.core.engine.discover_graphics',
                      return_value=GraphicsInventory((), True, True, (), ())):
            report = Engine((self.fallback,)).assess(Config(), inventory=self.system)
        result = report.evaluations[0].result
        self.assertEqual(result.status.value, 'UNKNOWN')
        evidence = ' '.join(result.evidence)
        self.assertIn('"normal_menu_entries": 0', evidence)
        self.assertIn('"unsupported_menu_entries": 1', evidence)

    def test_unsupported_selection_behavior_keeps_fallback_evidence_unknown(self):
        data = FLAT.replace('set default="0"',
                            'set default=0\nsource $prefix/custom.cfg', 1)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'boot/grub').mkdir(parents=True)
            (root / 'boot/grub/grub.cfg').write_text(data)
            observed = replace(observe_grub(Mock(), root=root), applicability='confirmed')
        with patch('lwg.core.engine.observe_grub', return_value=observed), \
                patch('lwg.core.engine.discover_kernels', return_value=self.kernels), \
                patch('lwg.core.engine.discover_graphics',
                      return_value=GraphicsInventory((), True, True, (), ())):
            report = Engine((self.fallback,)).assess(Config(), inventory=self.system)
        result = report.evaluations[0].result
        self.assertEqual(result.status.value, 'UNKNOWN')
        self.assertIn('"normal_menu_entries": 1', ' '.join(result.evidence))

    def test_disabled_new_checks_do_not_initiate_bootloader_or_graphics_probes(self):
        with patch('lwg.core.engine.observe_grub') as grub, \
                patch('lwg.core.engine.discover_kernels') as kernels, \
                patch('lwg.core.engine.discover_graphics') as graphics:
            report = Engine((self.selection, self.fallback)).assess(
                Config(default_policy=PolicyMode.OFF), inventory=self.system)
        self.assertTrue(all(item.result.status.value == 'SKIP' for item in report.evaluations))
        grub.assert_not_called()
        kernels.assert_not_called()
        graphics.assert_not_called()

    def test_fallback_and_transition_share_bootloader_kernel_and_graphics_discovery(self):
        entries = (entry((0,), RUNNING, entry_id='ubuntu'),
                   entry((1,), OLDER, entry_id='older'))
        observed = observation(applicability='confirmed', entries=entries)
        with patch('lwg.core.engine.observe_grub', return_value=observed) as grub, \
                patch('lwg.core.engine.discover_kernels', return_value=self.kernels) as kernels, \
                patch('lwg.core.engine.discover_graphics',
                      return_value=GraphicsInventory((), True, True, (), ())) as graphics, \
                patch('lwg.core.engine.collect_graphics_evidence') as collect:
            Engine((self.fallback, *TRANSITION_CHECKS)).assess(Config(), inventory=self.system)
        grub.assert_called_once()
        kernels.assert_called_once()
        graphics.assert_called_once()
        collect.assert_not_called()


if __name__ == '__main__':
    unittest.main()
