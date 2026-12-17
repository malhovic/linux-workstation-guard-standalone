# SPDX-License-Identifier: MPL-2.0
"""Visible Ubuntu kernel candidates and boot artifacts, without transactions."""
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
import re
import stat

from .runner import CommandOutcome, CommandResult


_RELEASE = re.compile(r'[A-Za-z0-9][A-Za-z0-9._+~-]{0,127}')
_UBUNTU = re.compile(r'(\d{1,8})\.(\d{1,8})\.(\d{1,8})-(\d{1,8})-([a-z][a-z0-9-]*)', re.ASCII)
_IMAGE_PACKAGE = re.compile(r'linux-image-(?:unsigned-)?([0-9][a-z0-9.+~-]*)(?::[a-z0-9-]+)?')
_PACKAGE = re.compile(r'[a-z0-9][a-z0-9+.-]*(?::[a-z0-9-]+)?')
_STATES = {'not-installed', 'config-files', 'half-installed', 'unpacked',
           'half-configured', 'triggers-awaited', 'triggers-pending', 'installed'}


@dataclass(frozen=True)
class KernelCandidate:
    release: str
    running: bool | None
    relative_version: str | None
    package_state: str
    image: str
    initramfs: str
    modules: str

    @property
    def has_installation_evidence(self) -> bool:
        # Modules and initramfs leftovers alone cannot establish installation.
        return self.package_state in ('installed', 'incomplete') or self.image in ('present', 'invalid')


@dataclass(frozen=True)
class KernelInventory:
    running_release: str | None
    candidates: tuple[KernelCandidate, ...]
    complete: bool
    conventional_layout: bool
    issues: tuple[str, ...]
    bootloader_selected_release: str | None = None


def relative_version(release: str, running: str | None) -> str | None:
    """Compare the upstream version and ABI within one recognized Ubuntu flavor."""
    if release == running:
        return 'running'
    candidate = _UBUNTU.fullmatch(release)
    current = _UBUNTU.fullmatch(running or '')
    if not candidate or not current or candidate[5] != current[5]:
        return None
    candidate_key = tuple(int(candidate[i]) for i in range(1, 5))
    current_key = tuple(int(current[i]) for i in range(1, 5))
    if candidate_key > current_key:
        return 'newer'
    if candidate_key < current_key:
        return 'older'
    return None


def _directory(path: Path) -> tuple[set[str] | None, str]:
    try:
        return {entry.name for entry in path.iterdir()}, 'present'
    except FileNotFoundError:
        return None, 'missing'
    except OSError:
        return None, 'unknown'


def artifact(path: Path, *, directory: bool = False, nonempty: bool = True) -> str:
    try:
        entry = path.lstat()
        if stat.S_ISLNK(entry.st_mode):
            try:
                entry = path.stat()
            except FileNotFoundError:
                return 'invalid'
    except FileNotFoundError:
        return 'missing'
    except OSError:
        return 'unknown'
    if directory:
        return 'present' if stat.S_ISDIR(entry.st_mode) else 'invalid'
    return 'present' if stat.S_ISREG(entry.st_mode) and (not nonempty or entry.st_size) else 'invalid'


def _packages(run: Callable[[list[str]], CommandResult]) -> tuple[dict[str, str], bool]:
    result = run(['/usr/bin/dpkg-query', '-W',
                  '-f=${binary:Package}\t${db:Status-Status}\t${db:Status-Eflag}\n',
                  'linux-image-*'])
    if result.outcome is not CommandOutcome.SUCCESS or not result.stdout.strip():
        return {}, False
    packages = {}
    valid = not result.stderr.strip()
    for line in result.stdout.splitlines():
        fields = line.split('\t')
        if len(fields) != 3 or not _PACKAGE.fullmatch(fields[0]):
            valid = False
            continue
        name, state, error = fields
        match = _IMAGE_PACKAGE.fullmatch(name)
        if match is None:  # Metapackages have no versioned release in their name.
            continue
        release = match[1]
        if not _UBUNTU.fullmatch(release) or state not in _STATES or error not in ('ok', 'reinstreq'):
            valid = False
            continue
        if state in ('not-installed', 'config-files') and error == 'ok':
            continue
        if state != 'installed' or error != 'ok':
            packages[release] = 'incomplete'
        else:
            packages.setdefault(release, 'installed')
    return packages, valid


def discover_kernels(running: str | None, run: Callable[[list[str]], CommandResult],
                     root: Path = Path('/'), *, query_packages: bool = True) -> KernelInventory:
    """Inspect a conventional Ubuntu boot layout using filesystem metadata and dpkg-query."""
    running = running if running and _RELEASE.fullmatch(running) else None
    issues = []
    packages, packages_complete = _packages(run) if query_packages else ({}, False)
    if not packages_complete:
        issues.append('Versioned kernel image package inventory unavailable or incomplete')
    releases = set(packages)
    boot = root / 'boot'
    boot_entries, boot_state = _directory(boot)
    if boot_entries is None:
        issues.append(f'/boot enumeration {boot_state}')
    module_roots = (root / 'lib/modules', root / 'usr/lib/modules')
    module_dirs = [(path, *_directory(path)) for path in module_roots]
    modules_complete = (any(entries is not None for _, entries, _ in module_dirs)
                        and all(state != 'unknown' for _, _, state in module_dirs))
    if not modules_complete:
        issues.append('Kernel module directory enumeration unavailable or incomplete')

    def add_release(release: str) -> None:
        if _RELEASE.fullmatch(release):
            releases.add(release)
        elif 'Malformed kernel release in filesystem inventory' not in issues:
            issues.append('Malformed kernel release in filesystem inventory')

    for name in boot_entries or ():
        for prefix in ('vmlinuz-', 'initrd.img-'):
            if name.startswith(prefix):
                add_release(name.removeprefix(prefix))
    for _, entries, _ in module_dirs:
        for name in entries or ():
            # The module root can also contain shared assets such as "kernel".
            if name and name[0] in '0123456789':
                add_release(name)

    def module_state(release: str) -> str:
        states = [artifact(path / release, directory=True) for path, entries, _ in module_dirs
                  if entries is not None]
        if 'present' in states:
            return 'present'
        if not modules_complete or 'unknown' in states:
            return 'unknown'
        return 'invalid' if 'invalid' in states else 'missing'

    def boot_artifact(name: str) -> str:
        return artifact(boot / name) if boot_entries is not None else 'unknown'

    # Recognize the expected initramfs-tools convention. Other layouts may use
    # a different filename, filesystem, or an initramfs embedded in a UKI.
    conventional = artifact(root / 'etc/initramfs-tools/initramfs.conf', nonempty=False) == 'present'
    for path in ('boot/EFI/Linux', 'boot/efi/EFI/Linux', 'efi/EFI/Linux'):
        entries, state = _directory(root / path)
        if state == 'unknown' or any(name.lower().endswith('.efi') for name in entries or ()):
            conventional = False
    candidates = tuple(
        KernelCandidate(
            release, release == running if running is not None else None,
            relative_version(release, running),
            packages.get(release, 'untracked' if packages_complete else 'unknown'),
            boot_artifact(f'vmlinuz-{release}'), boot_artifact(f'initrd.img-{release}'),
            module_state(release),
        )
        for release in sorted(releases)  # Stable presentation order, not version ordering.
    )
    if any('unknown' in (c.image, c.initramfs, c.modules) for c in candidates):
        issues.append('Some candidate artifact metadata is unavailable')
    if not conventional:
        issues.append('Conventional Ubuntu initramfs-tools boot layout could not be established')
    return KernelInventory(running, candidates, not issues, conventional, tuple(issues))
