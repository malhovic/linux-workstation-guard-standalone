# SPDX-License-Identifier: MPL-2.0
"""Advisory package, storage, and service checks for system maintenance."""
import json

from ..core.engine import Check
from ..core.maintenance import DPKG_DISTRIBUTIONS, observe_packages, observe_services
from ..core.result import CheckResult, Status
from ..core.storage import observe_storage


def _packages(context):
    distro = context.inventory.os_info
    data = observe_packages(distro.identifier if distro else None, context.run)
    check_id = 'package.integrity'
    if data.state == 'unsupported_distribution':
        return CheckResult(check_id, 'package', Status.SKIP, 'Package adapter unavailable for this distribution')
    if data.state != 'observed':
        return CheckResult(check_id, 'package', Status.UNKNOWN, 'Package states could not be established',
                           observed=data.state, remediation='Review read access to the package database and availability of dpkg-query.')
    evidence = (*data.incomplete, *data.pending)
    observed = (f'{data.installed} installed, {len(data.incomplete)} incomplete, '
                f'{len(data.pending)} awaiting triggers')
    if data.incomplete:
        return CheckResult(check_id, 'package', Status.FAIL, 'Incomplete or inconsistent package states reported',
                           observed=observed, evidence=evidence,
                           remediation='Review the listed packages with the native package manager before further maintenance.')
    if data.pending:
        return CheckResult(check_id, 'package', Status.WARN, 'Package triggers are awaiting processing',
                           observed=observed, evidence=evidence,
                           remediation='Confirm any ongoing package work has finished, then repeat the assessment.')
    return CheckResult(check_id, 'package', Status.PASS,
                       'Visible package records show no incomplete states or pending triggers', observed=observed)


def _services(context):
    data = observe_services(context.run)
    check_id = 'services.failed'
    if data.state == 'unsupported_manager':
        return CheckResult(check_id, 'services', Status.SKIP, 'Visible service manager is unsupported')
    if data.state != 'observed':
        return CheckResult(check_id, 'services', Status.UNKNOWN, 'Failed system service inventory is unavailable',
                           observed=data.state, remediation='Check access to the local systemd system bus and availability of busctl.')
    if not data.failed:
        return CheckResult(check_id, 'services', Status.PASS, 'Systemd reports no failed system services')
    listed = ', '.join(data.failed[:5])
    if len(data.failed) > 5:
        listed += f' (+{len(data.failed) - 5} more)'
    return CheckResult(check_id, 'services', Status.WARN, 'Systemd reports failed system services',
                       observed=listed, evidence=data.failed,
                       remediation='Review the listed units and their operational importance before taking action.')


def _storage(context):
    config = context.config
    distro = context.inventory.os_info
    data = observe_storage(dpkg=distro is not None and distro.identifier in DPKG_DISTRIBUTIONS,
                           uefi=context.inventory.firmware == 'uefi')
    evidence = [*data.issues, *data.notes]
    unavailable = bool(data.issues) or not data.filesystems
    exhausted = False
    advisory = False
    for group in data.filesystems:
        capacity = group.capacity
        reasons = []
        resources = [('space', capacity.bytes_available, capacity.bytes_total, config.min_free_space_percent)]
        if capacity.inodes_applicable:
            resources.append(('inodes', capacity.inodes_available, capacity.inodes_total,
                              config.min_free_inode_percent))
        for name, free, total, threshold in resources:
            if free is None or total is None:
                unavailable = True
                reasons.append(f'{name} capacity unavailable')
            elif free == 0:
                exhausted = True
                reasons.append(f'no {name} available')
            elif free * 100 < total * threshold:
                advisory = True
                reasons.append(f'{name} below threshold')
        if any(path.read_only for path in group.paths):
            advisory = True
            reasons.append('read-only mount view')
        evidence.append(json.dumps({
            'paths': [{'path': view.path, 'mount': view.mount_state, 'read_only': view.read_only}
                      for view in group.paths],
            'bytes_available': capacity.bytes_available, 'bytes_total': capacity.bytes_total,
            'inodes_available': capacity.inodes_available, 'inodes_total': capacity.inodes_total,
            'inodes_applicable': capacity.inodes_applicable, 'findings': reasons,
        }, sort_keys=True))
    if exhausted:
        status, message = Status.FAIL, 'A maintenance filesystem has no available space or inodes'
    elif unavailable:
        status, message = Status.UNKNOWN, 'Maintenance filesystem evidence is incomplete'
    elif advisory:
        status, message = Status.WARN, 'A maintenance filesystem is read-only or below a capacity threshold'
    else:
        status, message = Status.PASS, 'Visible maintenance filesystems meet capacity thresholds'
    return CheckResult('storage.capacity', 'storage', status, message, evidence=tuple(evidence),
                       expected=(f'at least {config.min_free_space_percent}% space and '
                                 f'{config.min_free_inode_percent}% inodes available where reported'),
                       remediation=None if status is Status.PASS else
                       'Review the listed mount views and capacity before maintenance. Confirm the storage needs of the operation separately.')


CHECKS = (
    Check('package.integrity', 'package', _packages, advisory_when_unset=True),
    Check('storage.capacity', 'storage', _storage, advisory_when_unset=True),
    Check('services.failed', 'services', _services, advisory_when_unset=True),
)
