# SPDX-License-Identifier: MPL-2.0
"""Fixed-path storage observations for the current Linux mount namespace."""
from dataclasses import dataclass
import os
from pathlib import Path
import re
import stat

from .discovery import _read


_EFI_PATHS = ('/boot/efi', '/efi')


@dataclass(frozen=True, slots=True)
class StorageView:
    path: str
    mount_state: str
    read_only: bool


@dataclass(frozen=True, slots=True)
class Capacity:
    bytes_total: int | None
    bytes_available: int | None
    inodes_total: int | None
    inodes_available: int | None
    inodes_applicable: bool


@dataclass(frozen=True, slots=True)
class FilesystemObservation:
    paths: tuple[StorageView, ...]
    capacity: Capacity


@dataclass(frozen=True, slots=True)
class StorageObservation:
    filesystems: tuple[FilesystemObservation, ...]
    issues: tuple[str, ...]
    notes: tuple[str, ...]


def _inside(root: Path, name: str) -> Path:
    path = (root / name.lstrip('/')).resolve(strict=True)
    if not path.is_relative_to(root):
        raise ValueError('storage path escapes observation root')
    return path


def _mounts(root: Path) -> dict[str, set[str]]:
    mounts = {}
    for line in _read(_inside(root, '/proc/self/mountinfo'), 512 * 1024).splitlines():
        mount, sep, filesystem = line.partition(' - ')
        fields = mount.split()
        if (not sep or len(fields) < 6 or len(filesystem.split()) != 3
                or not re.fullmatch(r'[0-9]+:[0-9]+', fields[2]) or not fields[4].startswith('/')):
            raise ValueError('invalid mountinfo row')
        # All supported target paths are fixed and contain no escaped characters.
        mounts.setdefault(fields[4], set()).add(fields[2])
    if '/' not in mounts:
        raise ValueError('mount namespace root unavailable')
    return mounts


def _snapshot(path: Path):
    fd = os.open(path, os.O_PATH | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        return os.fstat(fd), os.fstatvfs(fd)
    finally:
        os.close(fd)


def _capacity(value: os.statvfs_result) -> Capacity:
    blocks_ok = value.f_frsize > 0 and 0 <= value.f_bavail <= value.f_blocks and value.f_blocks > 0
    inodes_ok = 0 <= value.f_favail <= value.f_files and value.f_files > 0
    return Capacity(value.f_blocks * value.f_frsize if blocks_ok else None,
                    value.f_bavail * value.f_frsize if blocks_ok else None,
                    value.f_files if inodes_ok else None,
                    value.f_favail if inodes_ok else None,
                    (value.f_files, value.f_favail) != (0, 0))


def _min_known(a: int | None, b: int | None) -> int | None:
    return min(a, b) if a is not None and b is not None else None


def observe_storage(*, dpkg: bool, uefi: bool, root: Path = Path('/')) -> StorageObservation:
    root = root.resolve(strict=True)
    issues = []
    notes = []
    try:
        mounts = _mounts(root)
    except (OSError, ValueError, RuntimeError):
        mounts = None
        issues.append('Mount namespace inventory unavailable or malformed')
    targets = [('/', True), ('/boot', True), ('/tmp', True), ('/var/tmp', False)]
    if dpkg:
        targets.extend((('/var/lib/dpkg', True), ('/var/cache/apt/archives', False)))
    efi_mounts = [name for name in _EFI_PATHS if mounts is not None and name in mounts]
    targets.extend((name, True) for name in efi_mounts)
    if not efi_mounts:
        message = 'No visible ESP mount at /boot/efi or /efi'
        (issues if uefi else notes).append(message)

    groups = {}
    for name, required in targets:
        try:
            path = _inside(root, name)
            info, stats = _snapshot(path)
            if not stat.S_ISDIR(info.st_mode):
                raise ValueError('storage target is not a directory')
        except FileNotFoundError:
            (issues if required else notes).append(f'{name}: directory missing')
            continue
        except (OSError, ValueError, RuntimeError):
            issues.append(f'{name}: capacity unavailable')
            continue
        mounted_devices = (mounts or {}).get(name)
        device = f'{os.major(info.st_dev)}:{os.minor(info.st_dev)}'
        if mounted_devices and device not in mounted_devices:
            issues.append(f'{name}: mount changed or could not be matched')
            continue
        mount_state = 'unknown' if mounts is None else 'mounted' if mounted_devices else 'shared_path'
        view = StorageView(name, mount_state, bool(stats.f_flag & os.ST_RDONLY))
        capacity = _capacity(stats)
        # Keep distinct views when filesystem totals differ, for example when quotas apply.
        key = (info.st_dev, stats.f_fsid, capacity.bytes_total, capacity.inodes_total, capacity.inodes_applicable)
        if key in groups:
            previous = groups[key]
            old = previous.capacity
            capacity = Capacity(capacity.bytes_total, _min_known(old.bytes_available, capacity.bytes_available),
                                capacity.inodes_total, _min_known(old.inodes_available, capacity.inodes_available),
                                capacity.inodes_applicable)
            groups[key] = FilesystemObservation((*previous.paths, view), capacity)
        else:
            groups[key] = FilesystemObservation((view,), capacity)
    return StorageObservation(tuple(groups.values()), tuple(issues), tuple(notes))
