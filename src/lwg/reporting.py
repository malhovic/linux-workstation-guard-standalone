# SPDX-License-Identifier: MPL-2.0
"""Versioned, plain-text and JSON reports for the initial CLI."""
from dataclasses import asdict
import json


_STAGE_SCOPE = {
    'pre-upgrade': 'current runtime and installed candidates; proposed transaction effects unverified',
    'post-upgrade': 'current runtime and currently installed candidates; transaction history unverified',
    'pre-reboot': 'current runtime and installed candidates; next boot selection unverified',
}


def inventory_report(inventory):
    return {**asdict(inventory), 'nvidia_present': inventory.nvidia_present}


def discovery_report(inventory):
    return {'schema_version': 1, 'kind': 'discovery', 'inventory': inventory_report(inventory)}


def assessment_report(assessment, profile, *, stage=None, power_block_suppressed=None):
    report = {'schema_version': 1, 'kind': 'health', 'profile': profile,
            'scope': (_STAGE_SCOPE.get(stage, 'visible maintenance observations only')
                      + '; bootability unverified' if stage
                      else 'visible system observations only; maintenance readiness unverified'),
            'inventory': inventory_report(assessment.inventory),
            'counts': assessment.counts, 'blocking': assessment.blocking,
            'has_evaluated_checks': assessment.has_evaluated_checks,
            'evaluations': [asdict(e) for e in assessment.evaluations]}
    if stage is not None:
        report['stage'] = stage
        report['kernel_inventory'] = (asdict(assessment.kernel_inventory)
                                      if assessment.kernel_inventory is not None else None)
    if power_block_suppressed is not None:
        report['administrative_overrides'] = {
            'ignore_power_check': {'blocking_suppressed': power_block_suppressed},
        }
    return report


def render(report, format, *, verbose=False):
    if format == 'json':
        return json.dumps(report, indent=2, ensure_ascii=True, allow_nan=False)
    # Escape control characters, including terminal escape sequences, in all data.
    def safe(value):
        if value is None:
            return 'unknown'
        return str(value).encode('unicode_escape').decode('ascii')
    inv = report['inventory']
    info = inv['os_info'] or {}
    lines = ['Linux Workstation Guard — development build',
             f"OS: {safe(info.get('name'))} {safe(info.get('version'))}",
             f"Kernel: {safe(inv['kernel'])}", f"Architecture: {safe(inv['architecture'])}",
             f"Logical CPUs: {safe(inv['logical_cpus'])}", f"Firmware: {safe(inv['firmware'])}",
             f"Visible PCI graphics: {len(inv['graphics'])} (complete: {safe(inv['graphics_complete'])})",
             f"NVIDIA visible: {safe(inv['nvidia_present'])}", f"TPM visible: {safe(inv['tpm_visible'])}"]
    for device in inv['graphics']:
        lines.append('  ' + ' '.join(safe(device[k]) for k in ('address', 'vendor', 'device', 'pci_class')))
    power = inv.get('power')
    if power is not None:
        lines.append(f"Workstation battery present: {safe(power['battery_present'])}")
        lines.append(f"External power connected: {safe(power['external_power'])}")
        fields = ('name', 'kind', 'scope', 'present', 'capacity_percent', 'status', 'online')
        for supply in power['supplies']:
            lines.append('  ' + ' '.join(f'{key}={safe(supply[key])}' for key in fields))
    for issue in inv['issues']:
        lines.append('Discovery issue: ' + safe(issue))
    if report['kind'] == 'health':
        lines.append('Scope: ' + report['scope'])
        if 'stage' in report:
            lines.append('Stage: ' + safe(report['stage']))
        override = report.get('administrative_overrides', {}).get('ignore_power_check')
        if override is not None:
            lines.append('Administrative override --ignore-power-check '
                         f"(power blocking recommendation suppressed: {override['blocking_suppressed']})")
        kernels = report.get('kernel_inventory')
        if kernels is not None:
            for issue in kernels['issues']:
                lines.append('Kernel inventory issue: ' + safe(issue))
            if verbose:
                lines.append('Bootloader-selected kernel: ' + safe(kernels['bootloader_selected_release']))
                for candidate in kernels['candidates']:
                    fields = ('release', 'relative_version', 'package_state', 'image', 'initramfs', 'modules')
                    lines.append('  ' + ' '.join(f'{key}={safe(candidate[key])}' for key in fields))
        for evaluation in report['evaluations']:
            r = evaluation['result']
            lines.append(f"{safe(r['status'].value)} {safe(r['check_id'])}: {safe(r['message'])} [{safe(evaluation['decision'].value)}]")
            for key in ('expected', 'observed', 'remediation'):
                if r[key] is not None:
                    lines.append(f'  {key}: {safe(r[key])}')
            if verbose or 'stage' in report:
                for evidence in r['evidence']:
                    lines.append('  Evidence: ' + safe(evidence))
        lines.append('Counts: ' + ', '.join(f'{k}={v}' for k,v in report['counts'].items()))
        lines.append(f"Blocking recommendation: {report['blocking']}")
        if not report['has_evaluated_checks']:
            lines.append('No non-skipped checks; health not established.')
    lines.append('Inventory and initial checks do not establish workstation health or reboot readiness.')
    return '\n'.join(lines)
