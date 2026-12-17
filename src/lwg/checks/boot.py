# SPDX-License-Identifier: MPL-2.0
"""Read-only maintenance observations for conventional Ubuntu installations."""
import json
from pathlib import Path
import re

from ..core.discovery import _read
from ..core.engine import Check
from ..core.kernel import artifact
from ..core.result import CheckResult, Status
from .kernel_transition import classify_kernel_transition


def _ubuntu(context):
    info = context.inventory.os_info
    return info.identifier == 'ubuntu' if info else None


def _boot_result(name, status, message, *, evidence=(), observed=None):
    return CheckResult(f'boot.{name}', 'boot', status, message,
                       evidence=tuple(evidence), observed=observed)


def _running(context):
    release = context.inventory.kernel
    return _boot_result('running_kernel', Status.PASS if release else Status.UNKNOWN,
                        'Running kernel identified' if release else 'Running kernel unavailable',
                        observed=release)


def _inventory(context):
    inventory = context.kernels
    incomplete = tuple(c.release for c in inventory.candidates if c.package_state == 'incomplete')
    if incomplete:
        return _boot_result('kernel_inventory', Status.FAIL, 'Incomplete kernel image package installation',
                            evidence=(*incomplete, *inventory.issues))
    if not inventory.complete:
        return _boot_result('kernel_inventory', Status.UNKNOWN, 'Kernel inventory incomplete',
                            evidence=inventory.issues)
    candidates = tuple(c.release for c in inventory.candidates if c.has_installation_evidence)
    if not candidates:
        return _boot_result('kernel_inventory', Status.FAIL, 'No kernel candidates with installation evidence')
    return _boot_result('kernel_inventory', Status.PASS, 'Visible kernel candidates enumerated',
                        evidence=candidates)


def _artifacts(context, name, field, label):
    inventory = context.kernels
    if not inventory.conventional_layout and field != 'modules':
        return _boot_result(name, Status.UNKNOWN, f'Expected {label} layout could not be established',
                            evidence=inventory.issues)
    candidates = [c for c in inventory.candidates if c.has_installation_evidence]
    missing = [f'{c.release} ({getattr(c, field)})' for c in candidates
               if getattr(c, field) in ('missing', 'invalid')]
    unknown = [f'{c.release} (unknown)' for c in candidates if getattr(c, field) == 'unknown']
    if missing:
        return _boot_result(name, Status.FAIL, f'Expected {label} missing or invalid',
                            evidence=(*missing, *unknown, *inventory.issues))
    if unknown or not candidates or not inventory.complete:
        return _boot_result(name, Status.UNKNOWN, f'{label.capitalize()} availability could not be established',
                            evidence=(*unknown, *inventory.issues))
    return _boot_result(name, Status.PASS, f'Expected {label} present',
                        evidence=(c.release for c in candidates))


def _fallback(context):
    inventory = context.kernels
    if inventory.running_release is None or not inventory.complete:
        return _boot_result('fallback_kernel', Status.UNKNOWN,
                            'Alternatives to the running kernel could not be determined',
                            evidence=inventory.issues)
    alternatives = [c for c in inventory.candidates if c.running is False and c.has_installation_evidence]
    available = [c.release for c in alternatives
                 if c.package_state in ('installed', 'untracked')
                 and (c.image, c.initramfs, c.modules) == ('present', 'present', 'present')]
    if available:
        return _boot_result('fallback_kernel', Status.PASS,
                            'Kernel other than the running release has expected visible artifacts',
                            evidence=available)
    return _boot_result('fallback_kernel', Status.WARN,
                        'No kernel other than the running release has all expected visible artifacts',
                        evidence=(c.release for c in alternatives))


def _detail(**fields):
    return json.dumps(fields, ensure_ascii=True, sort_keys=True)


def _menu_evidence(observation):
    records = [_detail(
        bootloader=observation.bootloader,
        applicability=observation.applicability,
        config_state=observation.config_state,
        environment_state=observation.environment_state,
        source_state=observation.source_state,
        source_disagrees=observation.source_disagrees,
        persistent_selector_kind=observation.persistent_selector_kind,
        one_time_selector_present=observation.one_time_selector_present,
        effective_mechanism=observation.effective_mechanism,
        selection_state=observation.selection_state,
        selected_position=observation.selected_position,
        selected_entry_id_present=observation.selected_entry_id is not None,
        selected_release=observation.selected_release,
        scope='visible static GRUB evidence; active firmware path and bootability unverified')]
    for entry in observation.entries:
        records.append(_detail(
            menu_position=entry.position,
            submenu_depth=max(0, len(entry.position) - 1),
            entry_id_present=entry.entry_id is not None,
            entry_type=entry.node_type,
            kernel=entry.kernel_release,
            image_reference=entry.image,
            initramfs_reference=entry.initramfs,
            classification='recovery' if entry.recovery else 'normal',
            supported=entry.supported))
    records.extend(_detail(observation_issue=issue) for issue in observation.issues)
    return records


def _bootloader_selection(context):
    observation = context.bootloader
    inventory = context.kernels
    evidence = _menu_evidence(observation)
    installed = {candidate.release for candidate in inventory.candidates
                 if candidate.has_installation_evidence}
    if observation.selected_release and observation.selected_release not in installed:
        evidence.append(_detail(selected_kernel_inventory='missing',
                                kernel=observation.selected_release))
    elif observation.selected_release:
        evidence.append(_detail(selected_kernel_inventory='present',
                                kernel=observation.selected_release))

    if observation.config_state in ('missing', 'inaccessible', 'oversized', 'malformed'):
        status, message = Status.UNKNOWN, 'Generated GRUB selection evidence unavailable or unreliable'
    elif observation.selection_state not in ('known', 'invalid'):
        status, message = Status.UNKNOWN, 'Configured GRUB selection could not be resolved'
    elif observation.applicability != 'confirmed':
        status, message = Status.UNKNOWN, 'Configured GRUB target observed but active boot path is unproven'
    elif observation.selection_state == 'invalid':
        status, message = Status.WARN, 'Configured GRUB selector does not identify a visible entry'
    elif observation.selection_state == 'known' and observation.selected_release not in installed:
        status, message = Status.WARN, 'Configured GRUB kernel lacks visible installation evidence'
    elif observation.source_disagrees:
        status, message = Status.WARN, 'Generated GRUB selection differs from visible source intent'
    else:
        status, message = Status.PASS, 'Configured GRUB kernel target resolved'
    return _boot_result('bootloader_selection', status, message, evidence=evidence,
                        observed=observation.selected_release)


def _fallback_menu(context):
    observation = context.bootloader
    transition = context.kernel_transition
    evidence = _menu_evidence(observation)
    # Unsupported entries can conceal a relationship to a kernel release.
    menu_complete = (observation.config_state == 'observed'
                     and observation.selection_state == 'known'
                     and all(entry.supported for entry in observation.entries))
    normal = {}
    recovery = {}
    unsupported = {}
    for entry in observation.entries:
        if not entry.kernel_release or entry.node_type == 'submenu':
            continue
        target = unsupported if not entry.supported else (recovery if entry.recovery else normal)
        target.setdefault(entry.kernel_release, []).append(entry)

    selected = observation.selected_release
    problems = []
    incomplete = []
    usable = []
    installed_releases = set()
    for kernel in transition.kernels:
        if kernel.inventory_candidate_present:
            installed_releases.add(kernel.release)
        readiness, reasons = classify_kernel_transition(kernel, transition)
        menu_count = len(normal.get(kernel.release, ()))
        recovery_count = len(recovery.get(kernel.release, ()))
        unsupported_count = len(unsupported.get(kernel.release, ()))
        normal_state = 'observed' if menu_count else ('missing' if menu_complete else 'unresolved')
        artifacts = (kernel.image, kernel.initramfs, kernel.modules)
        complete_artifacts = artifacts == ('present', 'present', 'present')
        alternative_to_running = kernel.running is False
        alternative_to_target = selected is not None and kernel.release != selected
        evidence.append(_detail(
            kernel=kernel.release,
            installation_evidence=kernel.inventory_candidate_present,
            alternative_to_running=alternative_to_running,
            alternative_to_configured_target=alternative_to_target,
            normal_menu_entries=menu_count,
            normal_menu_entry_state=normal_state,
            recovery_menu_entries=recovery_count,
            unsupported_menu_entries=unsupported_count,
            image=kernel.image,
            initramfs=kernel.initramfs,
            modules=kernel.modules,
            transition_readiness=readiness.value,
            transition_reason_count=len(reasons)))
        if alternative_to_target or (selected is None and alternative_to_running):
            if unsupported_count:
                incomplete.append(f'{kernel.release}:unsupported_menu_entries')
            elif normal_state == 'unresolved':
                incomplete.append(f'{kernel.release}:normal_menu_entry_unresolved')
            elif normal_state == 'missing':
                problems.append(f'{kernel.release}:normal_menu_entry_missing')
            elif not complete_artifacts:
                problems.append(f'{kernel.release}:visible_artifacts_incomplete')
            elif readiness in (Status.FAIL, Status.WARN):
                problems.append(f'{kernel.release}:transition_{readiness.value.lower()}')
            elif readiness is Status.UNKNOWN:
                incomplete.append(f'{kernel.release}:transition_unknown')
            else:
                usable.append(kernel.release)

    for release in sorted(set(normal) - installed_releases):
        problems.append(f'{release}:menu_entry_without_installation_evidence')
        evidence.append(_detail(kernel=release, installation_evidence=False,
                                normal_menu_entries=len(normal[release]),
                                menu_inventory_discrepancy=True))
    for release in sorted(set(unsupported) - installed_releases):
        incomplete.append(f'{release}:unsupported_menu_entry_without_installation_evidence')
        evidence.append(_detail(kernel=release, installation_evidence=False,
                                unsupported_menu_entries=len(unsupported[release]),
                                menu_inventory_incomplete=True))
    evidence.extend(_detail(fallback_observation=reason) for reason in (*problems, *incomplete))

    if (observation.config_state != 'observed' or observation.selection_state != 'known'
            or observation.applicability != 'confirmed' or not transition.inventory_complete
            or incomplete):
        status, message = Status.UNKNOWN, 'Fallback menu evidence is incomplete or bootloader applicability is unproven'
    elif problems:
        status, message = Status.WARN, 'Visible alternative kernel or menu evidence has advisory discrepancies'
    elif usable:
        status, message = Status.PASS, 'Alternative kernel has a normal menu entry and complete evaluated evidence'
    else:
        status, message = Status.WARN, 'No distinct normal alternative kernel menu entry was established'
    return _boot_result('fallback_menu_evidence', status, message, evidence=evidence)


def reboot_required(root: Path = Path('/')) -> CheckResult:
    runtime = root / 'run'
    marker = runtime / 'reboot-required'
    state = artifact(marker, nonempty=False)
    evidence = ()
    if state == 'present':
        status, message = Status.WARN, 'Ubuntu reboot-required marker present'
        try:
            packages = _read(runtime / 'reboot-required.pkgs', 8192).splitlines()
            if any(not re.fullmatch(r'[a-z0-9][a-z0-9+.-]*(?::[a-z0-9-]+)?', p) for p in packages):
                evidence = ('Reboot package list contains invalid entries',)
            else:
                evidence = tuple(sorted(set(packages)))
        except FileNotFoundError:
            pass
        except (OSError, ValueError):
            evidence = ('Reboot package list unavailable',)
    elif state == 'missing' and artifact(runtime, directory=True) == 'present':
        status, message = Status.PASS, 'Ubuntu reboot-required marker absent from visible /run'
    else:
        status, message = Status.UNKNOWN, 'Ubuntu reboot-required marker could not be evaluated'
    return CheckResult('system.reboot_required', 'system', status, message, evidence=evidence)


CHECKS = (
    Check('boot.running_kernel', 'boot', _running),
    Check('boot.kernel_inventory', 'boot', _inventory, _ubuntu),
    Check('boot.kernel_images', 'boot',
          lambda context: _artifacts(context, 'kernel_images', 'image', 'kernel images'), _ubuntu),
    Check('boot.initramfs', 'boot',
          lambda context: _artifacts(context, 'initramfs', 'initramfs', 'initramfs artifacts'), _ubuntu),
    Check('boot.kernel_modules', 'boot',
          lambda context: _artifacts(context, 'kernel_modules', 'modules', 'module directories'), _ubuntu),
    Check('boot.fallback_kernel', 'boot', _fallback, _ubuntu),
    Check('boot.bootloader_selection', 'boot', _bootloader_selection, _ubuntu,
          advisory_when_unset=True),
    Check('boot.fallback_menu_evidence', 'boot', _fallback_menu, _ubuntu,
          advisory_when_unset=True),
    Check('system.reboot_required', 'system', lambda context: reboot_required(), _ubuntu),
)
