# SPDX-License-Identifier: MPL-2.0
"""Common transaction evidence and a bounded, isolated APT adapter."""
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
import re
from tempfile import TemporaryDirectory

from .maintenance import DPKG_DISTRIBUTIONS, _PACKAGE
from .runner import CommandOutcome, CommandResult


_Run = Callable[[list[str]], CommandResult]
OPERATION = 'apt-get --simulate upgrade (isolated APT configuration; local indexes)'
_APT_OPTIONS = (
    '--simulate', '-o', 'Debug::NoLocking=true', '-o', 'APT::Update=false',
    '-o', 'Dir::Cache::pkgcache=', '-o', 'Dir::Cache::srcpkgcache=',
    '-o', 'APT::Get::Upgrade-Allow-New=false', '-o', 'APT::Get::AutomaticRemove=false',
    '-o', 'APT::Get::Show-User-Simulation-Note=false', '-o', 'APT::Solver=internal',
    '-o', 'APT::Planner=internal', 'upgrade',
)
_SUMMARY = re.compile(r'(?P<upgrade>\d{1,8}) upgraded, (?P<install>\d{1,8}) newly installed, '
                      r'(?:(?P<reinstall>\d{1,8}) reinstalled, )?(?:(?P<downgrade>\d{1,8}) downgraded, )?'
                      r'(?P<remove>\d{1,8}) to remove and (?P<deferred>\d{1,8}) not upgraded\.')
_NEW_SUMMARY = re.compile(r'Upgrading: (?P<upgrade>\d{1,8}), Installing: (?P<install>\d{1,8}), '
                          r'(?:Reinstalling: (?P<reinstall>\d{1,8}), )?(?:Downgrading: (?P<downgrade>\d{1,8}), )?'
                          r'Removing: (?P<remove>\d{1,8}), Not Upgrading: (?P<deferred>\d{1,8})')
_ANNOTATIONS = r'((?: \[[^\[\]]*\])*)'
_INSTALL = re.compile(r'(Inst|Conf) (\S+)(?: \[([^\]\s]+)\])? \(([^\s()]+)(?: [^\r\n]*)?\)' + _ANNOTATIONS)
_REMOVE = re.compile(r'(?:Remv|Purg) (\S+)(?: \[([^\]\s]+)\])?' + _ANNOTATIONS)
_DEFERRED = {'The following packages have been kept back:', 'The following packages were kept back:',
             'The following upgrades have been deferred due to phasing:', 'Not upgrading:',
             'Not upgrading yet due to phasing:'}
_ACTION_HEADINGS = {
    'The following packages will be upgraded:': 'upgrade', 'Upgrading:': 'upgrade',
    'The following NEW packages will be installed:': 'install', 'Installing:': 'install',
    'The following packages will be REMOVED:': 'remove', 'Removing:': 'remove',
    'The following packages will be DOWNGRADED:': 'downgrade', 'Downgrading:': 'downgrade',
    'DOWNGRADING:': 'downgrade', 'Reinstalling:': 'reinstall',
    'The following packages will be reinstalled:': 'reinstall',
}
_HELD_CHANGES = {'The following held packages will be changed:', 'Changing held packages:'}
_HEADINGS = {'Summary:', 'The following packages were automatically installed and are no longer required:',
             'The following package was automatically installed and is no longer required:'}
_PROGRESS = {'Reading package lists', 'Building dependency tree', 'Reading state information',
             'Calculating upgrade'}


@dataclass(frozen=True, slots=True)
class PackageChange:
    package: str
    action: str
    before: str | None = None
    after: str | None = None


@dataclass(frozen=True, slots=True)
class TransactionObservation:
    state: str
    changes: tuple[PackageChange, ...] = ()
    not_upgraded: int | None = None
    issues: tuple[str, ...] = ()


def version_parts(value: str) -> tuple[int, str, str]:
    if len(value) > 256:
        raise ValueError('oversized version')
    match = re.fullmatch(r'(?:(\d{1,10}):)?([0-9][A-Za-z0-9.+:~-]*)', value)
    if match is None:
        raise ValueError('invalid Debian version')
    epoch, text = match.groups()
    upstream, sep, revision = text.rpartition('-')
    if not sep:
        upstream, revision = text, '0'
    if (not upstream or (epoch is None and ':' in upstream)
            or not re.fullmatch(r'[A-Za-z0-9.+~]+', revision)):
        raise ValueError('invalid Debian version parts')
    return int(epoch or 0), upstream, revision


def _compare_part(left: str, right: str) -> int:
    def order(ch):
        if ch == '~':
            return -1
        if not ch or ch.isdigit():
            return 0
        return ord(ch) if ch.isalpha() else ord(ch) + 256

    while left or right:
        while (left and not left[0].isdigit()) or (right and not right[0].isdigit()):
            a, b = order(left[:1]), order(right[:1])
            if a != b:
                return a - b
            left, right = left[1:], right[1:]
        a = re.match(r'\d*', left)[0]
        b = re.match(r'\d*', right)[0]
        if int(a or 0) != int(b or 0):
            return int(a or 0) - int(b or 0)
        left, right = left[len(a):], right[len(b):]
    return 0


def compare_versions(before: str, after: str) -> int:
    a, b = version_parts(before), version_parts(after)
    return b[0] - a[0] or _compare_part(b[1], a[1]) or _compare_part(b[2], a[2])


def _name(value: str) -> bool:
    return len(value) <= 256 and bool(_PACKAGE.fullmatch(value))


def parse_simulation(output: str) -> TransactionObservation:
    """Reconcile APT summaries with action records. Retain valid partial rows."""
    planned = {}
    configured = {}
    deferred = set()
    declared = {}
    summary = None
    invalid = not output.endswith('\n') or '\ufffd' in output
    section = None
    deferred_pending = False
    pending_breaks = False
    for raw in output.splitlines():
        line = raw.strip()
        if not line:
            invalid |= deferred_pending
            deferred_pending = False
            section = None
            continue
        match = _SUMMARY.fullmatch(line) or _NEW_SUMMARY.fullmatch(line)
        if match:
            if summary is not None or deferred_pending:
                invalid = True
            deferred_pending = False
            summary = {key: int(value or 0) for key, value in match.groupdict().items()}
            section = None
            continue
        action = _INSTALL.fullmatch(line)
        removal = _REMOVE.fullmatch(line)
        if action or removal:
            if summary is None:
                invalid = True
            try:
                if action:
                    token, name, before, after, breaks = action.groups()
                    version_parts(after)
                    if before is None:
                        kind = 'install'
                    else:
                        delta = compare_versions(before, after)
                        kind = 'upgrade' if delta > 0 else 'downgrade' if delta < 0 else 'reinstall'
                    target = configured if token == 'Conf' else planned
                else:
                    name, before, breaks = removal.groups()
                    after, kind, target = None, 'remove', planned
                    if before is not None:
                        version_parts(before)
                if not _name(name) or name in target:
                    raise ValueError('invalid or duplicate package action')
                target[name] = PackageChange(name, kind, before, after)
                pending_breaks = bool(re.search(r'\[\s*[^\s\]]', breaks))
            except ValueError:
                invalid = True
            section = None
            continue
        if deferred_pending and (not raw[0].isspace() or not all(_name(name) for name in line.split())):
            invalid = True
            deferred_pending = False
        if summary is not None:
            invalid = True
        elif line in _DEFERRED:
            section = 'deferred'
            deferred_pending = True
        elif line in _ACTION_HEADINGS or line in _HELD_CHANGES:
            section = _ACTION_HEADINGS.get(line, 'held_change')
            if section in declared:
                invalid = True
            declared[section] = set()
        elif line in _HEADINGS:
            section = 'list'
        elif line.rstrip('.') in _PROGRESS or line == "Use 'apt autoremove' to remove them.":
            section = None
        elif raw[0].isspace() and section and all(_name(name) for name in line.split()):
            deferred_pending = False
            names = line.split()
            seen = deferred if section == 'deferred' else declared.get(section)
            if seen is not None:
                if len(set(names)) != len(names) or seen.intersection(names):
                    invalid = True
                seen.update(names)
        else:
            invalid = True
    issues = []
    if summary is None:
        issues.append('APT action summary unavailable')
    else:
        not_upgraded = summary['deferred']
        counts = Counter(row.action for row in planned.values())
        if any(summary[kind] != counts[kind] for kind in ('upgrade', 'install', 'remove', 'downgrade', 'reinstall')):
            issues.append('APT action counts do not match the summary')
        if not_upgraded != len(deferred):
            issues.append('Some not-upgraded package identities could not be reconciled')
    unresolved = (set(configured) - planned.keys()) | deferred.intersection(planned)
    for action, names in declared.items():
        matching = {name for name, row in planned.items() if action == 'held_change' or row.action == action}
        if not names or not names <= matching or (action != 'held_change' and names != matching):
            issues.append('APT package list does not match the action records')
        unresolved.update(names - matching)
    for name, row in planned.items():
        configured_row = configured.get(name)
        if ((row.after is not None and (configured_row is None or configured_row.after != row.after))
                or (row.after is None and configured_row is not None)):
            unresolved.add(name)
    if unresolved:
        issues.append('Some package actions could not be classified')
    if pending_breaks:
        issues.append('Final simulated action reported unresolved dependency breaks')
    if invalid or deferred_pending or deferred.intersection(planned):
        issues.append('Unrecognized or inconsistent APT output')
    rows = [row for name, row in planned.items() if name not in unresolved]
    for name in sorted(unresolved):
        row = planned.get(name) or configured.get(name)
        rows.append(PackageChange(name, 'unresolved', row.before if row else None, row.after if row else None))
    return TransactionObservation(
        'incomplete' if issues else 'observed',
        (*rows, *(PackageChange(name, 'deferred') for name in sorted(deferred - set(planned) - unresolved))),
        summary['deferred'] if summary is not None else None, tuple(issues))


def inspect_transaction(distribution: str | None, run: _Run) -> TransactionObservation:
    if distribution is None:
        return TransactionObservation('unavailable', issues=('Distribution identity unavailable',))
    if distribution not in DPKG_DISTRIBUTIONS:
        return TransactionObservation('unsupported', issues=('No APT adapter for this distribution',))
    # APT can invoke configured install hooks even in simulation. Redirect
    # both configuration locations before APT reads the system configuration.
    with TemporaryDirectory(prefix='lwg-apt-', dir='/tmp') as work:
        private = Path(work)
        (private / 'parts').mkdir()
        (private / 'main').touch()
        config = private / 'apt.conf'
        config.write_text(
            f'Dir::Etc::Parts "{private}/parts";\nDir::Etc::main "{private}/main";\n'
            'Debug::NoLocking "true";\nDir::Cache::pkgcache "";\nDir::Cache::srcpkgcache "";\n',
            encoding='ascii')
        env = ['/usr/bin/env', f'APT_CONFIG={config}']
        result = run([*env, '/usr/bin/apt-get', *_APT_OPTIONS])
        if result.outcome is not CommandOutcome.SUCCESS:
            return TransactionObservation('unavailable', issues=(f'APT simulation: {result.outcome.value}',))
        parsed = parse_simulation(result.stdout)
        holds = run([*env, '/usr/bin/apt-mark', 'showhold'])
    issues = list(parsed.issues)
    if result.stderr.strip():
        issues.append('APT simulation emitted diagnostics')
    names = holds.stdout.splitlines()
    if (holds.outcome is not CommandOutcome.SUCCESS or holds.stderr.strip()
            or (holds.stdout and not holds.stdout.endswith('\n')) or not all(_name(n) for n in names)):
        issues.append('Explicit package holds could not be observed')
        names = []
    return TransactionObservation('incomplete' if issues else 'observed',
                                  (*parsed.changes, *(PackageChange(n, 'held') for n in sorted(set(names)))),
                                  parsed.not_upgraded, tuple(issues))


_COMPONENTS = (
    ('kernel_image', r'linux-image(?:-.*)?'),
    ('kernel_module', r'linux-(?:modules|restricted-modules)(?:-.*)?'),
    ('kernel_headers', r'linux-headers(?:-.*)?'),
    ('graphics_driver', r'(?:nvidia-(?:driver|kernel|open|utils|dkms).*|linux-modules-nvidia(?:-.*)?|'
                        r'xserver-xorg-video-(?:amdgpu|ati|radeon|intel|nouveau|vmware|qxl|nvidia)(?:-.*)?|'
                        r'amdgpu(?:-.*)?|intel-gpu-tools)'),
    ('external_module', r'(?:dkms|[a-z0-9+.-]+-dkms(?:-.*)?)'),
    ('firmware', r'(?:linux-firmware|firmware)(?:-.*)?'),
    ('graphics_userspace', r'(?:mesa(?:-.*)?|lib[^-]*mesa(?:-.*)?|libnvidia(?:-.*)?|libdrm(?:-.*)?|'
                           r'intel-media-va-driver(?:-.*)?|vulkan-tools|xserver-xorg-core|libvulkan1|'
                           r'(?:lib)?mutter(?:-.*)?|kwin(?:-.*)?|weston|xwayland)'),
    ('boot', r'(?:grub(?:2)?|shim|systemd-boot|initramfs-tools|dracut|mkinitcpio)(?:-.*)?'),
    ('system_core', r'(?:systemd(?:-.*)?|libsystemd0|udev|libudev1|libc6|libc-bin|dpkg|apt|base-files)'),
)


def classify_package(package: str) -> tuple[str, ...]:
    base = package.partition(':')[0]
    return tuple(name for name, pattern in _COMPONENTS if re.fullmatch(pattern, base)) or ('unclassified',)
