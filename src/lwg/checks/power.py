# SPDX-License-Identifier: MPL-2.0
"""Assess the current power observations independently of stage policy."""
from ..core.engine import Check, CheckContext
from ..core.result import CheckResult, Status

POWER_CHECK_ID = 'power.readiness'


def power_readiness(context: CheckContext) -> CheckResult:
    power = context.inventory.power
    batteries = tuple(s for s in power.supplies if s.kind == 'Battery'
                      and s.scope in ('System', 'Unspecified') and s.present is not False)

    def result(status, message, **details):
        return CheckResult(POWER_CHECK_ID, 'power', status, message, **details)

    if power.battery_present is False:
        return result(Status.PASS, 'No workstation battery is present in the visible power inventory')
    if (not power.complete or power.battery_present is None or power.external_power is None
            or any(s.present is None or s.capacity_percent is None or s.status is None for s in batteries)):
        return result(Status.UNKNOWN, 'Required workstation power telemetry is unavailable or incomplete')

    external = power.external_power
    threshold = (context.config.min_external_power_charge_percent if external
                 else context.config.min_battery_power_charge_percent)
    lowest = min(s.capacity_percent for s in batteries)
    observed = f'Lowest workstation battery charge is {lowest}%'
    expected = f'Each workstation battery has at least {threshold}% charge'
    if external:
        status = Status.PASS if lowest >= threshold else Status.WARN
        message = 'External power connected'
    else:
        status = Status.WARN if lowest >= threshold else Status.FAIL
        message = 'Workstation running on battery power'
    return result(status, message, observed=observed, expected=expected)


POWER_CHECK = Check(POWER_CHECK_ID, 'power', power_readiness, allow_warnings=True, advisory_only=True)
