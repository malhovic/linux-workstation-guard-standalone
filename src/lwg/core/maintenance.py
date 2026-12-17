# SPDX-License-Identifier: MPL-2.0
"""Read-only package and system service observations."""
from collections.abc import Callable
from dataclasses import dataclass
import json
from pathlib import Path
import re

from .discovery import _read
from .runner import CommandOutcome, CommandResult


_Run = Callable[[list[str]], CommandResult]
DPKG_DISTRIBUTIONS = frozenset({'ubuntu', 'debian'})
_PACKAGE = re.compile(r'[a-z0-9][a-z0-9+.-]*(?::[a-z0-9-]+)?')
_PACKAGE_STATES = frozenset({'not-installed', 'config-files', 'half-installed', 'unpacked',
                             'half-configured', 'triggers-awaited', 'triggers-pending', 'installed'})
_UNIT = re.compile(r'(?:[A-Za-z0-9:_.@-]|\\x[0-9a-fA-F]{2})+\.service')


@dataclass(frozen=True, slots=True)
class PackageObservation:
    state: str
    installed: int = 0
    incomplete: tuple[str, ...] = ()
    pending: tuple[str, ...] = ()
    records: tuple[tuple[str, str, str, str | None], ...] = ()


def observe_packages(distribution: str | None, run: _Run, *,
                     include_versions: bool = False) -> PackageObservation:
    if distribution is None:
        return PackageObservation('distribution_unknown')
    if distribution not in DPKG_DISTRIBUTIONS:
        return PackageObservation('unsupported_distribution')
    fields_format = '${binary:Package}\t${db:Status-Status}\t${db:Status-Eflag}'
    if include_versions:
        fields_format += '\t${Version}'
    result = run(['/usr/bin/dpkg-query', '-W', '-f=' + fields_format + '\n'])
    if result.outcome is not CommandOutcome.SUCCESS:
        return PackageObservation(result.outcome.value.lower())
    if result.stderr.strip() or not result.stdout.endswith('\n'):
        return PackageObservation('unreliable_package_output')

    seen = set()
    installed = 0
    incomplete = []
    pending = []
    records = []
    for line in result.stdout.splitlines():
        fields = line.split('\t')
        if len(fields) != (4 if include_versions else 3):
            return PackageObservation('malformed_package_output')
        name, state, error = fields[:3]
        if (not _PACKAGE.fullmatch(name) or len(name) > 256 or name in seen
                or state not in _PACKAGE_STATES or error not in ('ok', 'reinstreq')):
            return PackageObservation('malformed_package_output')
        seen.add(name)
        if include_versions and (state != 'not-installed' or error != 'ok'):
            version = fields[3] or None
            if version is not None and not re.fullmatch(r'[0-9][A-Za-z0-9.+:~-]{0,255}', version):
                return PackageObservation('malformed_package_output')
            records.append((name, state, error, version))
        if error == 'reinstreq' or state in ('half-installed', 'unpacked', 'half-configured'):
            incomplete.append(f'{name} ({state}, {error})')
        elif state in ('triggers-awaited', 'triggers-pending'):
            pending.append(f'{name} ({state})')
        elif state == 'installed':
            installed += 1
    state = 'observed' if installed or incomplete or pending else 'no_installation_evidence'
    return PackageObservation(state, installed, tuple(sorted(incomplete)), tuple(sorted(pending)),
                              tuple(sorted(records)))


@dataclass(frozen=True, slots=True)
class ServiceObservation:
    state: str
    failed: tuple[str, ...] = ()


def observe_services(run: _Run, root: Path = Path('/')) -> ServiceObservation:
    try:
        manager = _read(root / 'proc/1/comm', 64).strip()
    except (OSError, ValueError):
        manager = None
    if manager in ('runit', 's6-svscan', 'openrc-init', 'dinit'):
        return ServiceObservation('unsupported_manager')
    result = run(['/usr/bin/busctl', '--system', '--no-pager', '--json=short',
                  '--auto-start=no', '--allow-interactive-authorization=no', 'call',
                  'org.freedesktop.systemd1', '/org/freedesktop/systemd1',
                  'org.freedesktop.systemd1.Manager', 'ListUnitsByPatterns', 'asas',
                  '1', 'failed', '1', '*.service'])
    if result.outcome is not CommandOutcome.SUCCESS:
        return ServiceObservation(result.outcome.value.lower())
    if result.stderr.strip():
        return ServiceObservation('unreliable_service_output')
    try:
        reply = json.loads(result.stdout)
        if not isinstance(reply, dict) or reply.get('type') != 'a(ssssssouso)':
            raise ValueError('unexpected D-Bus signature')
        data = reply.get('data')
        if not isinstance(data, list) or len(data) != 1 or not isinstance(data[0], list):
            raise ValueError('unexpected D-Bus response')
        failed = set()
        for row in data[0]:
            if (not isinstance(row, list) or len(row) != 10
                    or not all(isinstance(value, str) for value in (*row[:7], *row[8:]))
                    or type(row[7]) is not int or not 0 <= row[7] <= 0xFFFFFFFF
                    or len(row[0]) > 255 or not _UNIT.fullmatch(row[0]) or row[3] != 'failed'):
                raise ValueError('unexpected service state')
            failed.add(row[0])
    except (ValueError, RecursionError):
        return ServiceObservation('malformed_service_output')
    return ServiceObservation('observed', tuple(sorted(failed)))
