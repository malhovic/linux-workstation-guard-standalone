# SPDX-License-Identifier: MPL-2.0
"""Read-only inventory of the visible Linux environment."""
from dataclasses import dataclass
import os
from pathlib import Path
import re
import stat


@dataclass(frozen=True)
class OSInfo:
    identifier: str
    name: str | None
    version: str | None
    family: tuple[str, ...]


@dataclass(frozen=True)
class GraphicsDevice:
    address: str
    vendor: str
    device: str
    pci_class: str


@dataclass(frozen=True, slots=True)
class PowerSupply:
    name: str
    kind: str | None
    scope: str | None
    present: bool | None = None
    capacity_percent: int | None = None
    status: str | None = None
    online: bool | None = None


@dataclass(frozen=True, slots=True)
class PowerInventory:
    supplies: tuple[PowerSupply, ...] = ()
    complete: bool = False
    battery_present: bool | None = None
    external_power: bool | None = None


@dataclass(frozen=True)
class SystemInventory:
    os_info: OSInfo | None
    kernel: str | None
    architecture: str | None
    logical_cpus: int | None
    firmware: str | None
    graphics: tuple[GraphicsDevice, ...]
    graphics_complete: bool
    tpm_visible: bool | None
    issues: tuple[str, ...]
    power: PowerInventory = PowerInventory()

    @property
    def nvidia_present(self) -> bool | None:
        if any(d.vendor == '10de' for d in self.graphics):
            return True
        return False if self.graphics_complete else None


def _read(path: Path, limit: int = 65536) -> str:
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, 'rb') as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise ValueError('not a regular file')
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise ValueError('input too large')
    return data.decode('utf-8')


def parse_os_release(text: str) -> OSInfo:
    """Parse assignments without shell execution or expansion."""
    values = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith('#'):
            continue
        key, sep, value = line.partition('=')
        if not sep or not re.fullmatch(r'[A-Z_][A-Z0-9_]*', key):
            raise ValueError('invalid os-release assignment')
        if value.startswith("'"):
            if len(value) < 2 or not value.endswith("'") or "'" in value[1:-1]:
                raise ValueError('invalid single-quoted value')
            value = value[1:-1]
        elif value.startswith('"'):
            if len(value) < 2 or not value.endswith('"'):
                raise ValueError('invalid double-quoted value')
            inner = value[1:-1]
            if not re.fullmatch(r'([^"\\]|\\.)*', inner):
                raise ValueError('invalid quoted value')
            value = re.sub(r'\\(["\\$`])', r'\1', inner)
        elif not re.fullmatch(r'[A-Za-z0-9._-]*', value):
            raise ValueError('unsupported unquoted value')
        if any(ord(c) < 32 or ord(c) == 127 for c in value):
            raise ValueError('control character in value')
        values[key] = value
    identifier = values.get('ID', '')
    family = tuple(values.get('ID_LIKE', '').split())
    if not re.fullmatch(r'[a-z0-9._-]+', identifier) or any(
        not re.fullmatch(r'[a-z0-9._-]+', item) for item in family
    ):
        raise ValueError('invalid or missing distribution ID')
    return OSInfo(identifier, values.get('NAME'), values.get('VERSION_ID'), family)


def _hex(path: Path, digits: int) -> str:
    value = _read(path, 64).strip().lower()
    if not re.fullmatch(r'0x[0-9a-f]{%d}' % digits, value):
        raise ValueError('invalid PCI attribute')
    return value[2:]


_EXTERNAL_POWER_TYPES = frozenset({
    'Mains', 'USB', 'USB_DCP', 'USB_CDP', 'USB_ACA', 'USB_C', 'USB_PD',
    'USB_PD_DRP', 'Wireless', 'Apple_Brick_ID',
})
_POWER_TYPES = _EXTERNAL_POWER_TYPES | {'Battery', 'UPS'}
_BATTERY_STATUSES = frozenset({'Charging', 'Discharging', 'Not charging', 'Full'})


def _power_attribute(entry: Path, attribute: str, *, missing: str | None = None) -> str | None:
    try:
        return _read(entry / attribute, 64).strip()
    except FileNotFoundError:
        return missing
    except (OSError, ValueError):
        return None


def _power_supply(entry: Path) -> PowerSupply:
    kind = _power_attribute(entry, 'type')
    if kind not in _POWER_TYPES:
        kind = None
    scope = _power_attribute(entry, 'scope', missing='Unspecified')
    if scope not in ('Device', 'System', 'Unspecified'):
        scope = None
    if kind == 'Battery':
        present = {'0': False, '1': True}.get(_power_attribute(entry, 'present', missing='1'))
        if present is False:
            return PowerSupply(entry.name, kind, scope, present)
        capacity = _power_attribute(entry, 'capacity')
        percent = int(capacity) if capacity and re.fullmatch(r'[0-9]{1,3}', capacity) else None
        if percent is not None and percent > 100:
            percent = None
        status = _power_attribute(entry, 'status')
        return PowerSupply(entry.name, kind, scope, present, percent,
                           status if status in _BATTERY_STATUSES else None)
    online = None
    if kind in _EXTERNAL_POWER_TYPES:
        online = {'0': False, '1': True, '2': True}.get(_power_attribute(entry, 'online'))
    return PowerSupply(entry.name, kind, scope, online=online)


def discover_power(root: Path) -> PowerInventory:
    """Observe the Linux sysfs provider shared by all discovered distributions."""
    directory = root / 'sys/class/power_supply'
    try:
        entries = sorted(directory.iterdir())
    except OSError:
        return PowerInventory()
    supplies = tuple(_power_supply(entry) for entry in entries)
    # Recheck membership to detect some hotplug races during observation.
    try:
        stable = entries == sorted(directory.iterdir())
    except OSError:
        stable = False
    system = tuple(s for s in supplies if s.scope != 'Device')
    complete = stable and all(s.kind is not None and s.scope is not None for s in system)
    batteries = tuple(s.present for s in system if s.kind == 'Battery' and s.scope is not None)
    battery_present = None
    if stable and True in batteries:
        battery_present = True
    elif complete and all(present is False for present in batteries):
        battery_present = False
    sources = tuple(s.online for s in system if s.kind in _EXTERNAL_POWER_TYPES and s.scope is not None)
    external_power = None
    if stable and True in sources:
        external_power = True
    elif complete and sources and all(online is False for online in sources):
        external_power = False
    return PowerInventory(supplies, complete, battery_present, external_power)


@dataclass(frozen=True)
class PciDirectory:
    entries: tuple[Path, ...] | None


def discover_system(root: Path = Path('/'), *, pci_directory: PciDirectory | None = None) -> SystemInventory:
    """Root is for file fixtures only; uname and CPU count are runtime facts."""
    root = Path(root)
    issues = []
    info = None
    try:
        try:
            text = _read(root / 'etc/os-release')
        except FileNotFoundError:
            text = _read(root / 'usr/lib/os-release')
        info = parse_os_release(text)
    except (OSError, ValueError):
        issues.append('os-release unavailable or invalid')
    try:
        runtime = os.uname()
        kernel, architecture = runtime.release or None, runtime.machine or None
    except OSError:
        kernel = architecture = None
        issues.append('uname unavailable')
    cpus = os.cpu_count()
    if cpus is None:
        issues.append('logical CPU count unavailable')
    firmware = None
    try:
        if stat.S_ISDIR((root / 'sys/firmware/efi').stat().st_mode):
            firmware = 'uefi'
        else:
            issues.append('EFI path is not a directory')
    except OSError:
        issues.append('EFI not visible; firmware mode unknown')
    graphics = []
    complete = True
    try:
        entries = (pci_directory.entries if pci_directory is not None else
                   sorted((root / 'sys/bus/pci/devices').iterdir()))
        if entries is None:
            raise OSError('PCI directory unavailable')
        for entry in entries:
            try:
                pci_class = _hex(entry / 'class', 6)
                if pci_class.startswith('03'):
                    if not re.fullmatch(r'[0-9a-fA-F]{4,8}:[0-9a-fA-F]{2}:[0-9a-fA-F]{2}\.[0-7]', entry.name):
                        raise ValueError('invalid PCI address')
                    graphics.append(GraphicsDevice(entry.name, _hex(entry / 'vendor', 4),
                                                   _hex(entry / 'device', 4), pci_class))
            except (OSError, ValueError):
                complete = False
    except OSError:
        complete = False
    if not complete:
        issues.append('PCI graphics inventory incomplete')
    tpm = None
    try:
        entries = tuple((root / 'sys/class/tpm').iterdir())
        tpm = any(re.fullmatch(r'tpm[0-9]+', entry.name) for entry in entries)
    except OSError:
        issues.append('TPM class unavailable')
    return SystemInventory(info, kernel, architecture, cpus, firmware,
                           tuple(graphics), complete, tpm, tuple(issues), discover_power(root))
