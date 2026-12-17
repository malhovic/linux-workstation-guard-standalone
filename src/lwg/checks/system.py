# SPDX-License-Identifier: MPL-2.0
"""Initial observation checks, not a boot-readiness assessment."""
from ..core.engine import Check
from ..core.result import CheckResult, Status
from ..core.runner import CommandOutcome


def _os(context):
    info = context.inventory.os_info
    return CheckResult('system.os_identity', 'system',
                       Status.PASS if info else Status.UNKNOWN,
                       'Distribution identity available' if info else 'Distribution identity unavailable',
                       observed=info.identifier if info else None)


def _kernel(context):
    expected = context.inventory.kernel
    command = context.run(['/usr/bin/uname', '-r'])
    observed = command.stdout.strip() if command.outcome is CommandOutcome.SUCCESS else None
    if not expected or not observed:
        status = Status.UNKNOWN
    else:
        status = Status.PASS if expected == observed else Status.FAIL
    return CheckResult('system.kernel_consistency', 'system', status,
                       'Running kernel observation cross-check', expected, observed)


def _graphics(context):
    complete = context.inventory.graphics_complete
    return CheckResult('system.pci_inventory', 'system',
                       Status.PASS if complete else Status.UNKNOWN,
                       'Visible PCI graphics enumeration complete' if complete else 'PCI graphics enumeration incomplete',
                       observed=str(len(context.inventory.graphics)))


CHECKS = (Check('system.os_identity', 'system', _os),
          Check('system.kernel_consistency', 'system', _kernel),
          Check('system.pci_inventory', 'system', _graphics))
