# SPDX-License-Identifier: MPL-2.0
"""Pure correlation of kernel, boot-artifact, and graphics observations."""
from dataclasses import dataclass

from .bootloader import BootloaderObservation
from .graphics import GraphicsInventory, ObservationState
from .graphics_evidence import GraphicsEvidence, KernelGraphicsEvidence
from .kernel import KernelCandidate, KernelInventory


@dataclass(frozen=True, slots=True)
class DeviceKernelCorrelation:
    """One visible graphics device correlated with one exact kernel release."""

    devpath: str
    binding_state: str
    driver: str | None
    module_state: str
    module: str | None
    evidence: KernelGraphicsEvidence | None
    ambiguous: bool = False


@dataclass(frozen=True, slots=True)
class KernelTransitionCorrelation:
    """Existing observations for one installed candidate or the running kernel."""

    release: str
    running: bool | None
    relative_version: str | None
    package_state: str
    image: str
    initramfs: str
    modules: str
    inventory_candidate_present: bool
    graphics: tuple[DeviceKernelCorrelation, ...]


@dataclass(frozen=True, slots=True)
class KernelTransitionEvidence:
    """Correlation result; classification and policy remain separate."""

    kernels: tuple[KernelTransitionCorrelation, ...]
    inventory_complete: bool
    conventional_layout: bool
    inventory_issues: tuple[str, ...]
    graphics_applicability: str
    graphics_complete: bool
    graphics_issues: tuple[str, ...]
    userspace_version: str | None
    bootloader_selected_release: str | None
    bootloader_selection_state: str
    configured_selected_release: str | None
    configured_selection_state: str
    configured_selection_mechanism: str | None


def graphics_applicability(inventory: GraphicsInventory) -> str:
    """Match the established graphics applicability boundary without probing."""
    if any(device.driver.state is ObservationState.KNOWN
           and device.driver.name not in ('vfio-pci', 'vfio_pci')
           for device in inventory.devices):
        return 'applicable'
    if (inventory.pci_complete and inventory.drm_complete
            and all(device.driver.state is ObservationState.KNOWN
                    for device in inventory.devices)):
        return 'not_applicable'
    return 'unknown'


def _running_candidate(release: str) -> KernelCandidate:
    return KernelCandidate(release, True, 'running', 'unknown',
                           'unknown', 'unknown', 'unknown')


def correlate_kernel_transition(kernels: KernelInventory, graphics: GraphicsInventory,
                                observations: GraphicsEvidence | None,
                                bootloader: BootloaderObservation | None = None) -> KernelTransitionEvidence:
    """Join only exact-release and exact-device evidence; never borrow a peer row."""
    applicability = graphics_applicability(graphics)
    candidates = [candidate for candidate in kernels.candidates
                  if candidate.has_installation_evidence]
    releases = {candidate.release for candidate in candidates}
    if kernels.running_release is not None and kernels.running_release not in releases:
        candidates.append(_running_candidate(kernels.running_release))
    candidates.sort(key=lambda candidate: (candidate.release != kernels.running_release,
                                            candidate.release))

    relevant = tuple(device for device in graphics.devices
                     if device.driver.name not in ('vfio-pci', 'vfio_pci'))
    rows = observations.rows if observations is not None else ()
    correlated = []
    for candidate in candidates:
        device_rows = []
        if applicability != 'not_applicable':
            for device in relevant:
                matches = tuple(row for row in rows
                                if row.release == candidate.release
                                and row.driver.devpath == device.devpath)
                device_rows.append(DeviceKernelCorrelation(
                    device.devpath, device.driver.state.value, device.driver.name,
                    device.module.state.value, device.module.name,
                    matches[0] if len(matches) == 1 else None, len(matches) > 1))
        correlated.append(KernelTransitionCorrelation(
            candidate.release, candidate.running, candidate.relative_version,
            candidate.package_state, candidate.image, candidate.initramfs,
            candidate.modules, candidate.release in releases, tuple(device_rows)))

    graphics_complete = (graphics.pci_complete and graphics.drm_complete
                         and all(not device.issues for device in graphics.devices))
    issues = observations.issues if observations is not None else ()
    selected = kernels.bootloader_selected_release
    configured = bootloader.selected_release if bootloader is not None else None
    return KernelTransitionEvidence(
        tuple(correlated), kernels.complete, kernels.conventional_layout,
        kernels.issues, applicability, graphics_complete, issues,
        observations.userspace_version if observations is not None else None, selected,
        'known' if selected is not None else 'unknown', configured,
        bootloader.selection_state if bootloader is not None else 'unknown',
        bootloader.effective_mechanism if bootloader is not None else None)
