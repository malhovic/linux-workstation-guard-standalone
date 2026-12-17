# SPDX-License-Identifier: MPL-2.0
"""Read-only graphics checks using the shared status and policy contracts."""
import json

from ..core.engine import Check
from ..core.graphics import ObservationState
from ..core.result import CheckResult, Status


def _result(name, status, message, evidence=(), remediation=None):
    return CheckResult(f'graphics.{name}', 'graphics', status, message,
                       evidence=tuple(evidence), remediation=remediation)


def _detail(**fields):
    # Schema v1 evidence remains an array of strings. Encode each record
    # independently for consistent escaping and unambiguous field boundaries.
    return json.dumps(fields, ensure_ascii=True, sort_keys=True)


def _inventory(context):
    inventory = context.graphics
    evidence = [_detail(device=d.devpath, pci_parent=d.pci_parent, subsystem=d.subsystem.name,
                        pci_vendor=d.pci.vendor if d.pci else None,
                        pci_device=d.pci.device if d.pci else None,
                        driver=d.driver.name, binding=d.driver.state.value,
                        module=d.module.name, module_state=d.module.state.value,
                        interfaces=d.drm_interfaces, issues=d.issues)
                for d in inventory.devices]
    evidence.append(_detail(pci_complete=inventory.pci_complete, drm_complete=inventory.drm_complete,
                            unassociated=inventory.unassociated_drm_interfaces, issues=inventory.issues))
    complete = (inventory.pci_complete and inventory.drm_complete
                and all(not d.issues for d in inventory.devices))
    return _result('inventory', Status.PASS if complete else Status.UNKNOWN,
                   'Visible graphics observations complete' if complete else
                   'Visible graphics observations incomplete', evidence)


def _applicable(context):
    graphics = context.graphics
    if any(d.driver.state is ObservationState.KNOWN and d.driver.name not in ('vfio-pci', 'vfio_pci')
           for d in graphics.devices):
        return True
    if (graphics.pci_complete and graphics.drm_complete
            and all(d.driver.state is ObservationState.KNOWN for d in graphics.devices)):
        return False
    return None


def _modules(context):
    observations = context.graphics_evidence
    incomplete = (bool(observations.issues) or not observations.rows
                  or not context.graphics.pci_complete or not context.graphics.drm_complete)
    mismatch = False
    evidence = list(observations.issues)
    for row in observations.rows:
        module = row.module
        linked = row.driver.module_link_known
        if not linked or not module.dependencies_complete or module.kind == 'unknown' or (
                module.kind == 'loadable' and module.vermagic_release is None):
            incomplete = True
        different_release = bool(linked and module.vermagic_release and
                                 module.vermagic_release != row.release)
        mismatch |= different_release
        variant = {'NVIDIA': 'proprietary metadata', 'Dual MIT/GPL': 'open metadata'}.get(
            module.license) if linked and row.driver.module == 'nvidia' else None
        evidence.append(_detail(device=row.driver.devpath, driver=row.driver.driver,
                                module=row.driver.module, linked_module=linked,
                                kernel=row.release, running=row.running, kind=module.kind,
                                origin=module.origin, version=module.version, variant=variant,
                                package_owner=row.package_owner,
                                probe_state=module.probe_state,
                                probe_omitted=row.probe_omitted,
                                vermagic_release=module.vermagic_release, release_mismatch=different_release))
        for support in row.support:
            metadata = support.metadata
            required = support.relationship == 'declared_dependency'
            support_mismatch = bool(metadata.vermagic_release and metadata.vermagic_release != row.release)
            if required:
                incomplete |= metadata.kind == 'unknown' or (
                    metadata.kind == 'loadable' and metadata.vermagic_release is None)
                mismatch |= support_mismatch
            evidence.append(_detail(device=row.driver.devpath, kernel=row.release, running=row.running,
                                    supporting_module=support.name, relationship=support.relationship,
                                    kind=metadata.kind, version=metadata.version, origin=metadata.origin,
                                    package_owner=support.package_owner,
                                    probe_state=metadata.probe_state,
                                    probe_omitted=support.probe_omitted,
                                    vermagic_release=metadata.vermagic_release,
                                    release_mismatch=support_mismatch))
    if mismatch:
        return _result('kernel_modules', Status.WARN, 'Graphics module release metadata differs from kernel',
                       evidence, 'Review module packages and version metadata for the affected kernel before selecting it.')
    if incomplete:
        return _result('kernel_modules', Status.UNKNOWN, 'Graphics module evidence incomplete', evidence,
                       'Use read-only modinfo to review the listed module and kernel pairs, then confirm the intended boot kernel.')
    return _result('kernel_modules', Status.PASS, 'Module metadata found for observed graphics drivers', evidence)


def _coherence(context):
    observations = context.graphics_evidence
    evidence = list(observations.issues)
    if observations.graphics_packages:
        evidence.append(_detail(installed_graphics_packages=observations.graphics_packages,
                                scope='system package inventory'))
    different = False
    complete = bool(observations.rows) and not observations.issues
    complete &= context.graphics.pci_complete and context.graphics.drm_complete
    # Runtime versions commonly change across package upgrades. A difference
    # warrants review but alone says nothing about the selected boot stack.
    for row in observations.rows:
        driver, module = row.driver, row.module
        installed = observations.userspace_version if driver.module_link_known and driver.module == 'nvidia' else None
        loaded_differs = bool(row.running and driver.loaded_version and module.version
                              and driver.loaded_version != module.version)
        package_differs = bool(installed and module.version and installed != module.version)
        runtime_differs = bool(row.running and installed and driver.loaded_version
                               and installed != driver.loaded_version)
        different |= loaded_differs or package_differs or runtime_differs
        complete &= bool(installed and module.version and (not row.running or driver.loaded_version))
        evidence.append(_detail(device=driver.devpath, kernel=row.release, module=driver.module,
                                loaded_version=driver.loaded_version if row.running else None,
                                module_version=module.version, installed_userspace_version=installed,
                                probe_state=module.probe_state,
                                loaded_differs=loaded_differs, package_differs=package_differs,
                                runtime_package_differs=runtime_differs))
        if driver.module_link_known and driver.module == 'nvidia':
            for support in row.support:
                if support.relationship != 'observed_optional_companion':
                    continue
                disk = support.metadata.version
                loaded = support.loaded_version
                stack_differs = bool(disk and module.version and disk != module.version)
                loaded_support_differs = bool(loaded and disk and loaded != disk)
                different |= stack_differs or loaded_support_differs
                evidence.append(_detail(device=driver.devpath, kernel=row.release,
                                        optional_companion=support.name, version=disk,
                                        loaded_version=loaded, stack_differs=stack_differs,
                                        probe_state=support.metadata.probe_state,
                                        loaded_differs=loaded_support_differs))
    if different:
        return _result('coherence', Status.WARN, 'Observed graphics component versions differ', evidence,
                       'Check the installed driver branch and loaded modules; review pending upgrades before assuming a mismatch persists.')
    return _result('coherence', Status.PASS if complete else Status.UNKNOWN,
                   'Observed package and module versions agree' if complete else
                   'Driver and userspace version evidence incomplete', evidence)


def _firmware(context):
    observations = context.graphics_evidence
    evidence = list(observations.issues)
    unresolved = (not observations.rows or bool(observations.issues)
                  or not context.graphics.pci_complete or not context.graphics.drm_complete)
    has_declarations = False

    def record(row, name, relationship, module, visible, unknown, trusted):
        nonlocal unresolved, has_declarations
        if not trusted or not module.firmware_metadata_available:
            state = 'metadata_unavailable'
        elif unknown or not module.firmware_complete:
            state = 'declarations_unresolved'
        elif module.firmware:
            state = 'declarations_visible'
        else:
            state = 'no_declared_firmware'
        if relationship != 'observed_optional_companion':
            unresolved |= state in ('metadata_unavailable', 'declarations_unresolved')
            has_declarations |= state == 'declarations_visible'
        evidence.append(_detail(device=row.driver.devpath, kernel=row.release, module=name,
                                relationship=relationship, firmware_state=state,
                                probe_state=module.probe_state,
                                declared_count=len(module.firmware), visible=visible, unverified=unknown))

    for row in observations.rows:
        record(row, row.driver.module, 'primary', row.module,
               row.firmware_visible, row.firmware_unknown, row.driver.module_link_known)
        unresolved |= not row.module.dependencies_complete
        for support in row.support:
            record(row, support.name, support.relationship, support.metadata,
                   support.firmware_visible, support.firmware_unknown, row.driver.module_link_known)
    if unresolved:
        return _result('firmware', Status.UNKNOWN, 'Some firmware declarations or files could not be verified',
                       evidence, 'Check firmware packages for the actual device and kernel. Module declarations can cover hardware variants absent from this system.')
    if not has_declarations:
        return _result('firmware', Status.SKIP, 'No firmware declared in observed required module metadata', evidence)
    return _result('firmware', Status.PASS, 'Declared firmware files visible', evidence)


CHECKS = (
    Check('graphics.inventory', 'graphics', _inventory),
    Check('graphics.kernel_modules', 'graphics', _modules, _applicable),
    Check('graphics.firmware', 'graphics', _firmware, _applicable),
    Check('graphics.coherence', 'graphics', _coherence, _applicable),
)
