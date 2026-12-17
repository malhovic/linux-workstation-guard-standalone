# SPDX-License-Identifier: MPL-2.0
"""Advisory per-kernel correlation for maintenance stages."""
import json

from ..core.engine import Check
from ..core.result import CheckResult, Status


def _ubuntu(context):
    info = context.inventory.os_info
    return info.identifier == 'ubuntu' if info else None


def _detail(**fields):
    return json.dumps(fields, ensure_ascii=True, sort_keys=True)


def _firmware_state(module, visible, unknown, trusted=True):
    if not trusted or not module.firmware_metadata_available:
        return 'metadata_unavailable'
    if unknown or not module.firmware_complete:
        return 'declarations_unresolved'
    return 'declarations_visible' if module.firmware else 'no_declared_firmware'


def classify_kernel_transition(correlation, transition):
    fail = []
    unknown = []
    warn = []

    if correlation.running is None:
        unknown.append('running_state_unknown')
    if not correlation.inventory_candidate_present:
        unknown.append('running_kernel_absent_from_candidate_inventory')
    if correlation.package_state == 'incomplete':
        fail.append('incomplete_image_package')
    elif correlation.package_state == 'unknown':
        unknown.append('package_state_unknown')
    if not transition.inventory_complete:
        unknown.append('kernel_inventory_incomplete')

    if transition.conventional_layout:
        for name in ('image', 'initramfs'):
            state = getattr(correlation, name)
            if state in ('missing', 'invalid'):
                fail.append(f'{name}_{state}')
            elif state == 'unknown':
                unknown.append(f'{name}_unknown')
    else:
        unknown.append('boot_layout_unsupported')
    if correlation.modules in ('missing', 'invalid'):
        fail.append(f'module_directory_{correlation.modules}')
    elif correlation.modules == 'unknown':
        unknown.append('module_directory_unknown')

    if transition.graphics_applicability == 'unknown':
        unknown.append('graphics_applicability_unknown')
    elif transition.graphics_applicability == 'applicable':
        if not transition.graphics_complete or transition.graphics_issues:
            unknown.append('graphics_inventory_or_collection_incomplete')
        for device in correlation.graphics:
            row = device.evidence
            if device.binding_state != 'known' or not device.driver:
                unknown.append(f'{device.devpath}:driver_binding_unknown')
                continue
            if device.ambiguous:
                unknown.append(f'{device.devpath}:ambiguous_kernel_evidence')
                continue
            if row is None:
                unknown.append(f'{device.devpath}:kernel_evidence_missing')
                continue
            module = row.module
            trusted = row.driver.module_link_known
            linked_module = device.module.replace('-', '_') if device.module else None
            if (row.driver.driver != device.driver or row.driver.module != linked_module):
                unknown.append(f'{device.devpath}:driver_evidence_identity_mismatch')
            if correlation.running is not None and row.running is not correlation.running:
                unknown.append(f'{device.devpath}:running_role_mismatch')
            if not trusted:
                unknown.append(f'{device.devpath}:module_relationship_unknown')
            if (row.probe_omitted or module.probe_state != 'observed'
                    or module.kind == 'unknown'):
                unknown.append(f'{device.devpath}:primary_module_metadata_unavailable')
            if module.kind == 'loadable' and module.vermagic_release is None:
                unknown.append(f'{device.devpath}:primary_module_release_unknown')
            elif module.vermagic_release and module.vermagic_release != correlation.release:
                warn.append(f'{device.devpath}:primary_module_release_mismatch')
            if not module.dependencies_complete:
                unknown.append(f'{device.devpath}:dependency_metadata_incomplete')
            firmware = _firmware_state(module, row.firmware_visible,
                                       row.firmware_unknown, trusted)
            if firmware in ('metadata_unavailable', 'declarations_unresolved'):
                unknown.append(f'{device.devpath}:primary_firmware_{firmware}')

            for support in row.support:
                metadata = support.metadata
                if support.relationship != 'declared_dependency':
                    continue
                if (support.probe_omitted or metadata.probe_state != 'observed'
                        or metadata.kind == 'unknown'):
                    unknown.append(f'{device.devpath}:{support.name}_metadata_unavailable')
                if metadata.kind == 'loadable' and metadata.vermagic_release is None:
                    unknown.append(f'{device.devpath}:{support.name}_release_unknown')
                elif metadata.vermagic_release and metadata.vermagic_release != correlation.release:
                    warn.append(f'{device.devpath}:{support.name}_release_mismatch')
                state = _firmware_state(metadata, support.firmware_visible,
                                        support.firmware_unknown, trusted)
                if state in ('metadata_unavailable', 'declarations_unresolved'):
                    unknown.append(f'{device.devpath}:{support.name}_firmware_{state}')

            if trusted and row.driver.module == 'nvidia':
                installed = transition.userspace_version
                if not module.version or not installed or (row.running and not row.driver.loaded_version):
                    unknown.append(f'{device.devpath}:nvidia_version_evidence_incomplete')
                if (module.version and installed and module.version != installed
                        or row.running and module.version and row.driver.loaded_version
                        and module.version != row.driver.loaded_version
                        or row.running and installed and row.driver.loaded_version
                        and installed != row.driver.loaded_version):
                    warn.append(f'{device.devpath}:nvidia_version_mismatch')
                for support in row.support:
                    if support.relationship != 'observed_optional_companion':
                        continue
                    disk = support.metadata.version
                    if (disk and module.version and disk != module.version
                            or support.loaded_version and disk
                            and support.loaded_version != disk):
                        warn.append(f'{device.devpath}:{support.name}_optional_version_mismatch')
            else:
                unknown.append(f'{device.devpath}:userspace_coherence_unsupported')

    reasons = tuple(dict.fromkeys((*fail, *unknown, *warn)))
    if fail:
        return Status.FAIL, reasons
    if unknown:
        return Status.UNKNOWN, reasons
    if warn:
        return Status.WARN, reasons
    return Status.PASS, reasons


def _assessment(context):
    transition = context.kernel_transition
    evidence = [_detail(
        aggregation='FAIL > UNKNOWN > WARN > PASS',
        bootloader_selected_release=transition.bootloader_selected_release,
        bootloader_selection_state=transition.bootloader_selection_state,
        configured_selected_release=transition.configured_selected_release,
        configured_selection_state=transition.configured_selection_state,
        configured_selection_mechanism=transition.configured_selection_mechanism,
        conventional_layout=transition.conventional_layout,
        graphics_applicability=transition.graphics_applicability,
        graphics_complete=transition.graphics_complete,
        inventory_complete=transition.inventory_complete,
        inventory_issues=transition.inventory_issues,
        graphics_issues=transition.graphics_issues,
        scope='visible observable evidence; not bootability or compatibility')]
    classified = []
    for kernel in transition.kernels:
        status, reasons = classify_kernel_transition(kernel, transition)
        classified.append(status)
        evidence.append(_detail(
            kernel=kernel.release, running=kernel.running,
            configured_target=kernel.release == transition.configured_selected_release,
            relative_version=kernel.relative_version,
            package_state=kernel.package_state, image=kernel.image,
            initramfs=kernel.initramfs, modules=kernel.modules,
            inventory_candidate_present=kernel.inventory_candidate_present,
            readiness=status.value, reasons=reasons))
        for device in kernel.graphics:
            row = device.evidence
            evidence.append(_detail(
                kernel=kernel.release, device=device.devpath,
                binding_state=device.binding_state, driver=device.driver,
                module_state=device.module_state, linked_module=device.module,
                evidence_driver=row.driver.driver if row else None,
                evidence_module=row.driver.module if row else None,
                evidence_running=row.running if row else None,
                evidence_match='ambiguous' if device.ambiguous else
                ('exact' if row is not None else 'missing'),
                probe_state=row.module.probe_state if row else None,
                probe_omitted=row.probe_omitted if row else None,
                module_kind=row.module.kind if row else None,
                module_origin=row.module.origin if row else None,
                module_version=row.module.version if row else None,
                vermagic_release=row.module.vermagic_release if row else None,
                dependencies_complete=row.module.dependencies_complete if row else None,
                package_owner=row.package_owner if row else None,
                loaded_version=(row.driver.loaded_version if row and row.running else None),
                installed_userspace_version=(transition.userspace_version
                                             if row and row.driver.module == 'nvidia' else None),
                declared_firmware=len(row.module.firmware) if row else None,
                visible_firmware=row.firmware_visible if row else None,
                unresolved_firmware=row.firmware_unknown if row else None,
                firmware_state=_firmware_state(
                    row.module, row.firmware_visible, row.firmware_unknown,
                    row.driver.module_link_known) if row else 'evidence_missing'))
            if row is not None:
                for support in row.support:
                    evidence.append(_detail(
                        kernel=kernel.release, device=device.devpath,
                        supporting_module=support.name,
                        relationship=support.relationship,
                        probe_state=support.metadata.probe_state,
                        probe_omitted=support.probe_omitted,
                        module_kind=support.metadata.kind,
                        module_origin=support.metadata.origin,
                        module_version=support.metadata.version,
                        vermagic_release=support.metadata.vermagic_release,
                        package_owner=support.package_owner,
                        loaded_version=support.loaded_version,
                        declared_firmware=len(support.metadata.firmware),
                        visible_firmware=support.firmware_visible,
                        unresolved_firmware=support.firmware_unknown,
                        firmware_state=_firmware_state(
                            support.metadata, support.firmware_visible,
                            support.firmware_unknown, row.driver.module_link_known)))
    if not classified:
        overall = Status.UNKNOWN
        message = 'No kernel with installation evidence could be correlated'
    elif Status.FAIL in classified:
        overall = Status.FAIL
        message = 'An observable kernel transition requirement is violated'
    elif Status.UNKNOWN in classified:
        overall = Status.UNKNOWN
        message = 'Kernel transition evidence is incomplete or unsupported'
    elif Status.WARN in classified:
        overall = Status.WARN
        message = 'Kernel transition evidence contains an advisory discrepancy'
    else:
        overall = Status.PASS
        message = 'Evaluated visible kernel transition evidence is complete'
    return CheckResult('boot.kernel_transition_readiness', 'boot', overall, message,
                       evidence=tuple(evidence),
                       remediation='Review the per-kernel evidence before selecting or booting a kernel; visibility does not establish bootability.')


CHECKS = (Check('boot.kernel_transition_readiness', 'boot', _assessment, _ubuntu,
                advisory_when_unset=True),)
