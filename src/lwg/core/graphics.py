# SPDX-License-Identifier: MPL-2.0
"""Read-only graphics observations from the visible Linux sysfs tree."""
from collections import deque
from dataclasses import dataclass, replace
from enum import Enum
from pathlib import Path
import re
import stat

from .discovery import PciDirectory, _hex


class ObservationState(str, Enum):
    KNOWN = 'known'
    ABSENT = 'absent'
    UNKNOWN = 'unknown'
    NOT_APPLICABLE = 'not_applicable'


@dataclass(frozen=True, slots=True)
class LinkObservation:
    state: ObservationState
    name: str | None = None


@dataclass(frozen=True, slots=True)
class PciIdentity:
    address: str
    vendor: str | None
    device: str | None
    pci_class: str | None


@dataclass(frozen=True, slots=True)
class GraphicsObservation:
    devpath: str
    subsystem: LinkObservation
    pci: PciIdentity | None
    driver: LinkObservation
    module: LinkObservation
    drm_interfaces: tuple[str, ...]
    issues: tuple[str, ...]
    pci_parent: str | None = None


@dataclass(frozen=True, slots=True)
class GraphicsInventory:
    devices: tuple[GraphicsObservation, ...]
    pci_complete: bool
    drm_complete: bool
    unassociated_drm_interfaces: tuple[str, ...]
    issues: tuple[str, ...]


_BDF = re.compile(r'[0-9a-fA-F]{4,8}:[0-9a-fA-F]{2}:[0-9a-fA-F]{2}\.[0-7]')
_DRM_NODE = re.compile(r'(?:card|renderD)[0-9]+')
_UNKNOWN = LinkObservation(ObservationState.UNKNOWN)
_ABSENT = LinkObservation(ObservationState.ABSENT)
_NA = LinkObservation(ObservationState.NOT_APPLICABLE)


def _resolve(sysfs: Path, path: Path) -> Path:
    """Resolve links component by component, rejecting escapes before lookup."""
    pending = deque(path.relative_to(sysfs).parts)
    current = sysfs
    links = 0
    while pending:
        name = pending.popleft()
        if name == '..':
            if current == sysfs:
                raise ValueError('sysfs link escapes root')
            current = current.parent
            continue
        entry = current / name
        mode = entry.lstat().st_mode
        if stat.S_ISLNK(mode):
            links += 1
            if links > 40:
                raise ValueError('too many sysfs links')
            target = entry.readlink()
            if target.is_absolute():
                target = target.relative_to(sysfs)
                current = sysfs
            pending.extendleft(reversed(target.parts))
        else:
            if pending and not stat.S_ISDIR(mode):
                raise ValueError('not a sysfs directory')
            current = entry
    return current


def _directory(sysfs: Path, path: Path) -> Path:
    path = _resolve(sysfs, path)
    if not stat.S_ISDIR(path.lstat().st_mode):
        raise ValueError('not a sysfs directory')
    return path


def _device(sysfs: Path, entry: Path) -> Path:
    path = _directory(sysfs, entry)
    if not path.is_relative_to(sysfs / 'devices') or path == sysfs / 'devices':
        raise ValueError('expected a canonical sysfs device')
    return path


def _entries(sysfs: Path, relative: str) -> tuple[Path, ...]:
    source = sysfs / relative
    if _directory(sysfs, source) != source:
        raise ValueError('unexpected sysfs source redirect')
    return tuple(sorted(source.iterdir()))


def _directory_key(path: Path) -> tuple[int, int]:
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode):
        raise ValueError('not a sysfs directory')
    return info.st_dev, info.st_ino


def _relationship(sysfs: Path, parent: Path, name: str) -> Path | None:
    """None means a link was missing on a still-visible directory."""
    if _directory(sysfs, parent) != parent:
        raise ValueError('sysfs directory was redirected')
    before = _directory_key(parent)
    link = parent / name

    def read_link():
        try:
            return link.readlink()
        except FileNotFoundError:
            return None

    raw = read_link()
    target = _directory(sysfs, link) if raw is not None else None
    if read_link() != raw or _directory_key(parent) != before:
        raise ValueError('sysfs relationship changed during discovery')
    return target


def _attribute(path: Path, digits: int) -> str:
    # PCI identity attributes are direct files, not sysfs relationships.
    if not stat.S_ISREG(path.lstat().st_mode):
        raise ValueError('not a regular PCI attribute')
    return _hex(path, digits)


def _observe(sysfs: Path, path: Path, pci_class: str | None, from_pci: bool,
             interfaces: tuple[str, ...]) -> GraphicsObservation:
    issues = []
    subsystem = LinkObservation(ObservationState.KNOWN, 'pci') if from_pci else _UNKNOWN
    driver, module = _UNKNOWN, _UNKNOWN
    driver_path = None
    try:
        target = _relationship(sysfs, path, 'subsystem')
        if target is not None:
            parts = target.relative_to(sysfs).parts
            if (len(parts) != 2 or parts[0] not in ('bus', 'class', 'subsystem')
                    or (from_pci and target != sysfs / 'bus/pci')):
                raise ValueError('unexpected subsystem target')
            subsystem = LinkObservation(ObservationState.KNOWN, target.name)
        elif not from_pci:
            subsystem = _ABSENT
    except (OSError, ValueError):
        subsystem = _UNKNOWN
        issues.append('Subsystem relationship unavailable or invalid')

    try:
        target = _relationship(sysfs, path, 'driver')
        if target is None:
            driver, module = _ABSENT, _NA
        else:
            parts = target.relative_to(sysfs).parts
            if (len(parts) != 4 or parts[0] not in ('bus', 'subsystem')
                    or parts[2] != 'drivers'
                    or (subsystem.name is not None and parts[1] != subsystem.name)):
                raise ValueError('unexpected driver target')
            driver_path = target
            driver = LinkObservation(ObservationState.KNOWN, target.name)
    except (OSError, ValueError):
        issues.append('Driver binding unavailable or invalid')

    if driver_path is not None:
        try:
            target = _relationship(sysfs, driver_path, 'module')
            if target is None:
                module = _ABSENT
            elif target.parent == sysfs / 'module':
                module = LinkObservation(ObservationState.KNOWN, target.name)
            else:
                raise ValueError('unexpected module target')
        except (OSError, ValueError):
            issues.append('Driver module relationship unavailable or invalid')
        try:
            if _relationship(sysfs, path, 'driver') != driver_path:
                raise ValueError('driver changed during discovery')
        except (OSError, ValueError):
            driver, module = _UNKNOWN, _UNKNOWN
            issues.append('Driver binding changed or became unavailable')

    pci = None
    if from_pci or subsystem.name == 'pci':
        def read_pci(name: str, digits: int) -> str | None:
            try:
                if _directory(sysfs, path) != path:
                    raise ValueError('PCI device was redirected')
                return _attribute(path / name, digits)
            except (OSError, ValueError):
                issues.append(f'PCI {name} unavailable or invalid')
                return None

        if _BDF.fullmatch(path.name):
            if pci_class is None:
                pci_class = read_pci('class', 6)
            pci = PciIdentity(path.name.lower(), read_pci('vendor', 4),
                              read_pci('device', 4), pci_class)
        else:
            issues.append('PCI address unavailable or invalid')

    return GraphicsObservation('/' + path.relative_to(sysfs).as_posix(), subsystem,
                               pci, driver, module, interfaces, tuple(issues))


def graphics_pci_directory() -> PciDirectory:
    """Share a validated live PCI directory listing with system discovery."""
    try:
        return PciDirectory(_entries(Path('/sys'), 'bus/pci/devices'))
    except (OSError, ValueError):
        return PciDirectory(None)


def discover_graphics(root: Path = Path('/'), *,
                      pci_directory: PciDirectory | None = None) -> GraphicsInventory:
    """Observe graphics through root/sys. Completeness covers each source's visible scope."""
    issues = []
    try:
        root = Path(root)
        resolved_root = root.resolve(strict=True)
        if resolved_root == Path('/') and root != resolved_root:
            raise ValueError('fixture root aliases the live root')
        sysfs = resolved_root / 'sys'
        _directory_key(sysfs)  # A fixture's sys entry must be a real directory.
    except (OSError, RuntimeError, ValueError):
        return GraphicsInventory((), False, False, (), ('Sysfs root unavailable or invalid',))

    pci = {}
    pci_paths = set()
    pci_complete = True
    try:
        entries = (pci_directory.entries if pci_directory is not None else
                   _entries(sysfs, 'bus/pci/devices'))
        if entries is None:
            raise OSError('PCI directory unavailable')
        for entry in entries:
            try:
                if entry.parent != sysfs / 'bus/pci/devices':
                    raise ValueError('unexpected PCI directory')
                path = _device(sysfs, entry)
                if not _BDF.fullmatch(entry.name) or path.name != entry.name:
                    raise ValueError('unexpected PCI device target')
                pci_paths.add(path)
                pci_class = _attribute(path / 'class', 6)
                if pci_class.startswith('03'):
                    pci[path] = pci_class
            except (OSError, ValueError):
                pci_complete = False
    except (OSError, ValueError):
        pci_complete = False
    if not pci_complete:
        issues.append('PCI graphics enumeration incomplete')

    drm = {}
    unassociated = []
    drm_complete = True
    try:
        for entry in _entries(sysfs, 'class/drm'):
            if not _DRM_NODE.fullmatch(entry.name):
                continue
            try:
                node = _device(sysfs, entry)
                if node.name != entry.name:
                    raise ValueError('unexpected DRM interface target')
                parent = _relationship(sysfs, node, 'device')
                if (parent is None or parent not in node.parents
                        or parent == sysfs / 'devices'):
                    raise ValueError('unverified DRM backing device')
                drm.setdefault(parent, []).append(entry.name)
            except (OSError, ValueError):
                drm_complete = False
                unassociated.append(entry.name)
    except (OSError, ValueError):
        drm_complete = False
    if not drm_complete:
        issues.append('DRM graphics enumeration or association incomplete')

    paths = set(pci) | set(drm)
    observations = []
    for path in sorted(paths):
        device = _observe(sysfs, path, pci.get(path), path in pci, tuple(drm.get(path, ())))
        parent = next((p for p in path.parents if p in pci_paths), None)
        if parent is not None:
            device = replace(device, pci_parent='/' + parent.relative_to(sysfs).as_posix())
        observations.append(device)
    return GraphicsInventory(tuple(observations), pci_complete, drm_complete,
                             tuple(unassociated), tuple(issues))
