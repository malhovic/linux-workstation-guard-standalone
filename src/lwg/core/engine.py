# SPDX-License-Identifier: MPL-2.0
"""Sequential orchestration of trusted checks; never authorizes maintenance."""
from collections.abc import Callable
from dataclasses import dataclass, replace
from functools import cached_property
from time import monotonic

from .bootloader import BootloaderObservation, observe_grub
from .config import Config
from .discovery import PciDirectory, SystemInventory, discover_system
from .graphics import GraphicsInventory, discover_graphics, graphics_pci_directory
from .graphics_evidence import GraphicsEvidence, collect_graphics_evidence
from .kernel import KernelInventory, discover_kernels
from .kernel_transition import (KernelTransitionEvidence, correlate_kernel_transition,
                                graphics_applicability)
from .policy import PolicyEvaluation, PolicyMode, evaluate
from .result import CheckResult, Status
from .runner import CommandOutcome, CommandResult, run_command


@dataclass(frozen=True)
class CheckContext:
    config: Config
    inventory: SystemInventory
    pci_directory: PciDirectory | None = None
    probe_deadline: float | None = None

    def run(self, argv: list[str] | tuple[str, ...]) -> CommandResult:
        """Trusted read-only probes only; not a sandbox."""
        timeout = self.config.timeout_seconds
        if self.probe_deadline is not None:
            timeout = min(timeout, self.probe_deadline - monotonic())
            if timeout <= 0:
                return CommandResult(CommandOutcome.TIMEOUT, None, '', '', 0)
        return run_command(argv, timeout=timeout,
                           max_output_bytes=self.config.max_output_bytes)

    @cached_property
    def kernels(self) -> KernelInventory:
        return discover_kernels(self.inventory.kernel, self.run)

    @cached_property
    def bootloader(self) -> BootloaderObservation:
        return observe_grub(self.run)

    @cached_property
    def graphics(self) -> GraphicsInventory:
        return discover_graphics(pci_directory=self.pci_directory)

    @cached_property
    def graphics_kernels(self) -> KernelInventory:
        ubuntu = self.inventory.os_info is not None and self.inventory.os_info.identifier == 'ubuntu'
        return self.kernels if ubuntu else discover_kernels(self.inventory.kernel, self.run, query_packages=False)

    @cached_property
    def graphics_evidence(self) -> GraphicsEvidence:
        ubuntu = self.inventory.os_info is not None and self.inventory.os_info.identifier == 'ubuntu'
        return collect_graphics_evidence(self.graphics, self.inventory.kernel, self.graphics_kernels,
                                         self.run, ubuntu=ubuntu)

    @cached_property
    def kernel_transition(self) -> KernelTransitionEvidence:
        graphics = self.graphics
        observations = (self.graphics_evidence
                        if graphics_applicability(graphics) == 'applicable' else None)
        return correlate_kernel_transition(self.kernels, graphics, observations, self.bootloader)


def _always(context: CheckContext) -> bool:
    return True


@dataclass(frozen=True, slots=True)
class Check:
    check_id: str
    category: str
    execute: Callable[[CheckContext], CheckResult]
    applicable: Callable[[CheckContext], bool | None] = _always
    advisory_when_unset: bool = False
    default_policy: PolicyMode | None = None
    advisory_only: bool = False
    allow_warnings: bool = False

    def __post_init__(self):
        CheckResult(self.check_id, self.category, Status.SKIP, 'Registration')
        if not callable(self.execute) or not callable(self.applicable):
            raise TypeError('check callbacks must be callable')


@dataclass(frozen=True, slots=True)
class Assessment:
    inventory: SystemInventory
    evaluations: tuple[PolicyEvaluation, ...]
    kernel_inventory: KernelInventory | None = None

    @property
    def counts(self) -> dict[str, int]:
        return {status.value: sum(e.result.status is status for e in self.evaluations)
                for status in Status}

    @property
    def blocking(self) -> bool:
        return any(e.blocking for e in self.evaluations)

    @property
    def has_evaluated_checks(self) -> bool:
        return any(e.result.status is not Status.SKIP for e in self.evaluations)


class Engine:
    """Registry is fixed at construction; callbacks execute in registry order."""

    def __init__(self, checks: tuple[Check, ...]):
        if not isinstance(checks, tuple) or not all(isinstance(c, Check) for c in checks):
            raise TypeError('checks must be a tuple of Check objects')
        if len({c.check_id for c in checks}) != len(checks):
            raise ValueError('duplicate check ID')
        self._checks = checks

    def assess(self, config: Config, *, inventory: SystemInventory | None = None,
               share_graphics_pci: bool = False) -> Assessment:
        if not isinstance(config, Config):
            raise TypeError('config must be Config')
        config.validate_check_ids({c.check_id for c in self._checks})
        pci_directory = None
        if inventory is None:
            if share_graphics_pci:
                pci_directory = graphics_pci_directory()
                inventory = discover_system(pci_directory=pci_directory)
            else:
                inventory = discover_system()
        if not isinstance(inventory, SystemInventory):
            raise TypeError('inventory must be SystemInventory')
        context = CheckContext(config, inventory, pci_directory)
        evaluations = []
        explicit = dict(config.check_policies)
        for check in self._checks:
            mode = config.policy_for(check.check_id)
            if check.check_id not in explicit and mode is not PolicyMode.OFF:
                mode = check.default_policy or mode
            if mode is PolicyMode.ENFORCE and (
                    check.advisory_only or (check.advisory_when_unset and check.check_id not in explicit)):
                mode = PolicyMode.WARN
            result = self._execute(check, context, mode)
            evaluations.append(evaluate(result, mode, allow_warning=check.allow_warnings))
        return Assessment(inventory, tuple(evaluations), vars(context).get('kernels'))

    @staticmethod
    def _execute(check: Check, context: CheckContext, mode: PolicyMode) -> CheckResult:
        start = monotonic()

        def result(status, message):
            return CheckResult(check.check_id, check.category, status, message)

        if mode is PolicyMode.OFF:
            observation = result(Status.SKIP, 'Disabled by policy')
        else:
            try:
                applicable = check.applicable(context)
                if applicable is False:
                    observation = result(Status.SKIP, 'Not applicable')
                elif applicable is None:
                    observation = result(Status.UNKNOWN, 'Applicability could not be determined')
                elif applicable is not True:
                    observation = result(Status.UNKNOWN, 'Invalid applicability response')
                else:
                    candidate = check.execute(context)
                    if (not isinstance(candidate, CheckResult) or
                            candidate.check_id != check.check_id or
                            candidate.category != check.category):
                        observation = result(Status.UNKNOWN, 'Invalid check result contract')
                    else:
                        observation = candidate
            except Exception:
                # Exception messages can contain secrets. Do not emit them.
                # KeyboardInterrupt and SystemExit intentionally propagate.
                observation = result(Status.UNKNOWN, 'Check raised an exception')
        return replace(observation, duration_ms=(monotonic() - start) * 1000)
