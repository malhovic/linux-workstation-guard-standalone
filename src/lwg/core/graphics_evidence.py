# SPDX-License-Identifier: MPL-2.0
"""Bounded observations for the active graphics stack and visible kernel trees."""
from collections.abc import Callable
from dataclasses import dataclass, replace
from pathlib import Path
import re

from .discovery import _read
from .graphics import GraphicsInventory, ObservationState, _resolve
from .kernel import KernelInventory, _RELEASE, artifact
from .runner import CommandOutcome, CommandResult


_NAME = re.compile(r'[A-Za-z0-9_][A-Za-z0-9_-]{0,127}')
_VERSION = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.+~-]{0,127}')
_FIRMWARE = re.compile(r'[A-Za-z0-9_][A-Za-z0-9_.+-]*(?:/[A-Za-z0-9_][A-Za-z0-9_.+-]*)*')
_LIB = '/usr/lib/modules'
_MODULE_ROOTS = ('/lib/modules', _LIB)
_NVIDIA_PACKAGE = re.compile(r'libnvidia-compute-[0-9]+(?:-server)?(?::[a-z0-9-]+)?')
_NVIDIA_VERSION = re.compile(r'(?:[0-9]+:)?([0-9]+(?:\.[0-9]+){1,3})(?:-[A-Za-z0-9.+~]+)?')
_Run = Callable[[list[str]], CommandResult]
_PRIMARY_LIMIT = 12
_SUPPORT_LIMIT = 32
_NVIDIA_COMPANIONS = frozenset(('nvidia_modeset', 'nvidia_drm', 'nvidia_uvm', 'nvidia_peermem'))
_UBUNTU_GRAPHICS_PACKAGES = (
    'libgl1-mesa-dri', 'mesa-vulkan-drivers', 'intel-media-va-driver',
    'linux-firmware', 'linux-firmware-amd-graphics', 'linux-firmware-intel-graphics',
    'linux-firmware-nvidia-graphics',
)


@dataclass(frozen=True, slots=True)
class ModuleEvidence:
    kind: str = 'unknown'
    origin: str = 'unknown'
    version: str | None = None
    vermagic_release: str | None = None
    license: str | None = None
    firmware: tuple[str, ...] = ()
    firmware_complete: bool = True
    filename: str | None = None
    dependencies: tuple[str, ...] = ()
    dependencies_complete: bool = True
    firmware_metadata_available: bool = False
    probe_state: str = 'unavailable'


@dataclass(frozen=True, slots=True)
class DriverEvidence:
    devpath: str
    driver: str
    module: str | None
    module_link_known: bool
    loaded_version: str | None


@dataclass(frozen=True, slots=True)
class KernelGraphicsEvidence:
    driver: DriverEvidence
    release: str
    running: bool
    module: ModuleEvidence
    firmware_visible: int
    firmware_unknown: int
    package_owner: str | None = None
    probe_omitted: bool = False
    support: tuple['SupportingModule', ...] = ()


@dataclass(frozen=True, slots=True)
class SupportingModule:
    name: str
    relationship: str
    metadata: ModuleEvidence
    probe_omitted: bool = False
    loaded_version: str | None = None
    firmware_visible: int = 0
    firmware_unknown: int = 0
    package_owner: str | None = None


@dataclass(frozen=True, slots=True)
class GraphicsEvidence:
    rows: tuple[KernelGraphicsEvidence, ...]
    userspace_version: str | None
    issues: tuple[str, ...]
    graphics_packages: tuple[tuple[str, str], ...] = ()


def _version(value: str) -> str | None:
    return value if _VERSION.fullmatch(value) else None


def _loaded_version(root: Path, name: str) -> str | None:
    try:
        sysfs = root.resolve(strict=True) / 'sys'
        if sysfs.is_symlink():
            return None
        path = _resolve(sysfs, sysfs / 'module' / name / 'version')
        return _version(_read(path, 256).strip())
    except (OSError, ValueError, RuntimeError):
        return None


def _module_filename(filename: str, release: str, name: str) -> bool:
    path = Path(filename)
    if '..' in path.parts or '\n' in filename:
        return False
    if not any(path.is_relative_to(Path(base) / release) for base in _MODULE_ROOTS):
        return False
    match = re.fullmatch(r'([A-Za-z0-9_-]+)\.ko(?:\.(?:gz|xz|zst))?', path.name)
    return bool(match and match[1].replace('-', '_') == name.replace('-', '_'))


def _visible(root: Path, path: Path) -> bool:
    try:
        return artifact(_resolve(root, path)) == 'present'
    except (OSError, ValueError):
        return False


def probe_module(run: _Run, release: str, module: str, root: Path = Path('/')) -> ModuleEvidence:
    """Look up kmod metadata. Nonzero exit cannot establish absence."""
    if not _RELEASE.fullmatch(release) or not _NAME.fullmatch(module):
        return ModuleEvidence(probe_state='invalid_request')
    result = run(['/usr/sbin/modinfo', '-0', '-k', release, '--', module])
    if result.outcome is CommandOutcome.NOT_FOUND:
        result = run(['/usr/bin/modinfo', '-0', '-k', release, '--', module])
    if result.outcome is not CommandOutcome.SUCCESS:
        return ModuleEvidence(probe_state=result.outcome.value.lower())
    if result.stderr.strip() or not result.stdout.endswith('\0') or '\ufffd' in result.stdout:
        return ModuleEvidence(probe_state='metadata_invalid')
    fields = {}
    firmware = set()
    firmware_complete = True
    has_module_fields = False
    for record in result.stdout[:-1].split('\0'):
        prefix = re.match(r'([a-zA-Z0-9_-]+)[:=]', record)
        if prefix is None:
            return ModuleEvidence(probe_state='metadata_invalid')
        key, value = prefix[1], record[prefix.end():]
        value = value.strip()
        has_module_fields |= key not in ('filename', 'name')
        if key == 'firmware':
            if len(value) <= 256 and _FIRMWARE.fullmatch(value) and len(firmware) < 1024:
                firmware.add(value)
            else:
                firmware_complete = False
        elif key in ('filename', 'name', 'version', 'vermagic', 'intree', 'license', 'depends'):
            if key in fields:
                return ModuleEvidence(probe_state='metadata_invalid')
            fields[key] = value
    filename = fields.get('filename', '')
    if 'name' in fields and fields['name'].replace('-', '_') != module.replace('-', '_'):
        return ModuleEvidence(probe_state='metadata_invalid')
    origin = 'unknown'
    if filename == '(builtin)':
        kind = 'built_in'
        origin = 'kernel_image'
    elif _module_filename(filename, release, module):
        if not _visible(root, root / filename[1:]):
            return ModuleEvidence(probe_state='artifact_unavailable')
        kind = 'loadable'
        if fields.get('intree') == 'Y':
            origin = 'in_tree'
        elif any(Path(filename).is_relative_to(Path(base) / release / 'updates/dkms')
                 for base in _MODULE_ROOTS):
            origin = 'dkms_layout'
        elif fields.get('intree') == 'N':
            origin = 'external'
    else:
        return ModuleEvidence(probe_state='metadata_invalid')
    tokens = fields.get('vermagic', '').split()
    vermagic = tokens[0] if tokens and _RELEASE.fullmatch(tokens[0]) else None
    license_name = fields.get('license')
    if license_name not in ('NVIDIA', 'Dual MIT/GPL', 'GPL', 'GPL v2', 'Dual BSD/GPL'):
        license_name = None
    raw_dependencies = fields.get('depends', '')
    dependencies = raw_dependencies.split(',') if raw_dependencies else []
    valid_dependencies = sorted({name.replace('-', '_') for name in dependencies
                                 if _NAME.fullmatch(name)})
    complete = len(dependencies) <= 32 and all(_NAME.fullmatch(name) for name in dependencies)
    return ModuleEvidence(kind, origin, _version(fields.get('version', '')), vermagic,
                          license_name, tuple(sorted(firmware)), firmware_complete,
                          filename if kind == 'loadable' else None,
                          tuple(valid_dependencies[:32]), complete, has_module_fields, 'observed')


def _firmware_visibility(root: Path, release: str, module: ModuleEvidence) -> tuple[int, int]:
    """Count literal declarations visible in ordinary root filesystem locations."""
    base = root / 'lib/firmware'
    paths = (base / 'updates' / release, base / 'updates', base / release, base)
    visible = sum(any(_visible(root, path / (name + ext))
                      for path in paths for ext in ('', '.xz', '.zst')) for name in module.firmware)
    return visible, len(module.firmware) - visible


def _ubuntu_nvidia_userspace(run: _Run) -> str | None:
    result = run(['/usr/bin/dpkg-query', '-W',
                  '-f=${binary:Package}\t${db:Status-Status}\t${db:Status-Eflag}\t${Version}\n',
                  'libnvidia-compute-*'])
    if result.outcome is not CommandOutcome.SUCCESS or result.stderr.strip():
        return None
    versions = set()
    for row in result.stdout.splitlines():
        fields = row.split('\t')
        if len(fields) != 4 or not _NVIDIA_PACKAGE.fullmatch(fields[0]):
            return None
        _, state, error, version = fields
        if error != 'ok' or state not in ('not-installed', 'config-files', 'installed'):
            return None
        if state == 'installed':
            match = _NVIDIA_VERSION.fullmatch(version)
            if match is None:
                return None
            versions.add(match[1])
    return next(iter(versions)) if len(versions) == 1 else None


def _ubuntu_module_owners(run: _Run, paths: tuple[str, ...], root: Path) -> dict[str, str]:
    aliases = {}
    for path in set(paths):
        options = (path,)
        peer = path[4:] if path.startswith('/usr/lib/modules/') else '/usr' + path
        try:
            if _resolve(root, root / path[1:]) == _resolve(root, root / peer[1:]):
                options = (path, peer)
        except (OSError, ValueError):
            pass
        aliases[path] = options
    # dpkg-query -S accepts patterns. Only submit exact literal paths.
    literal = tuple(sorted({path for options in aliases.values() for path in options
                           if re.fullmatch(r'/[A-Za-z0-9_./+~-]{1,512}', path)}))
    if not literal:
        return {}
    result = run(['/usr/bin/dpkg-query', '-S', '--', *literal])
    if result.outcome not in (CommandOutcome.SUCCESS, CommandOutcome.NONZERO_EXIT):
        return {}
    owners = {}
    ambiguous = set()
    for row in result.stdout.splitlines():
        owner, sep, path = row.partition(': ')
        if sep and path in literal and re.fullmatch(r'[a-z0-9][a-z0-9+.-]*(?::[a-z0-9-]+)?', owner):
            if path in owners and owners[path] != owner:
                ambiguous.add(path)
            owners[path] = owner
        elif path in literal:
            ambiguous.add(path)
    resolved = {}
    for path, options in aliases.items():
        claims = {owners[option] for option in options if option in owners}
        if len(claims) == 1 and not ambiguous.intersection(options):
            resolved[path] = next(iter(claims))
    return resolved


def _ubuntu_graphics_packages(run: _Run) -> tuple[tuple[str, str], ...]:
    result = run(['/usr/bin/dpkg-query', '-W',
                  '-f=${binary:Package}\t${db:Status-Status}\t${db:Status-Eflag}\t${Version}\n',
                  *(package + ':*' for package in _UBUNTU_GRAPHICS_PACKAGES)])
    if result.outcome not in (CommandOutcome.SUCCESS, CommandOutcome.NONZERO_EXIT):
        return ()
    observed = set()
    for line in result.stdout.splitlines():
        fields = line.split('\t')
        if len(fields) != 4:
            continue
        package, state, error, version = fields
        if (package.partition(':')[0] in _UBUNTU_GRAPHICS_PACKAGES
                and re.fullmatch(r'[a-z0-9-]+(?::[a-z0-9-]+)?', package)
                and state == 'installed' and error == 'ok'
                and re.fullmatch(r'[0-9A-Za-z.+~:-]{1,128}', version)):
            observed.add((package, version))
    return tuple(sorted(observed))


def _nvidia_companions(root: Path) -> tuple[str, ...]:
    """Find known NVIDIA holders with live sysfs relationships, including DRM."""
    sysfs = root / 'sys'
    if sysfs.is_symlink():
        return ()
    seen = set()
    pending = ['nvidia']
    while pending:
        name = pending.pop()
        for companion in sorted(_NVIDIA_COMPANIONS - seen):
            link = sysfs / 'module' / name / 'holders' / companion
            try:
                if link.is_symlink() and _resolve(sysfs, link) == sysfs / 'module' / companion:
                    seen.add(companion)
                    pending.append(companion)
            except (OSError, ValueError):
                continue
    return tuple(sorted(seen))


def collect_graphics_evidence(inventory: GraphicsInventory, running: str | None,
                              kernels: KernelInventory, run: _Run, *, ubuntu: bool = False,
                              root: Path = Path('/')) -> GraphicsEvidence:
    root = Path(root).absolute()
    issues = []
    releases = {c.release for c in kernels.candidates if c.has_installation_evidence}
    if running is not None:
        releases.add(running)
    else:
        issues.append('Running kernel release unavailable')
    if not kernels.complete:
        issues.append('Installed kernel inventory incomplete')
    selected_releases = ([running] if running is not None else []) + sorted(releases - {running})
    probes: dict[tuple[str, str], ModuleEvidence] = {}
    loaded: dict[str, str | None] = {}
    drivers = []
    rows = []
    for device in inventory.devices:
        driver = device.driver.name
        if (device.driver.state is not ObservationState.KNOWN or not driver
                or not _NAME.fullmatch(driver)):
            issues.append(f'Device {device.devpath} has no usable active-driver identity')
            continue
        if driver in ('vfio-pci', 'vfio_pci'):
            continue
        known = device.module.state is ObservationState.KNOWN
        module = device.module.name if known else driver
        if module is not None and not _NAME.fullmatch(module):
            module = None
        if module is not None:
            module = module.replace('-', '_')
        if known and module is not None and module not in loaded:
            loaded[module] = _loaded_version(root, module)
        drivers.append(DriverEvidence(device.devpath, driver, module, known, loaded.get(module)))

    def lookup(release: str, name: str | None, limit: int):
        if name is None:
            return ModuleEvidence(probe_state='module_identity_unavailable'), False
        key = (release, name)
        if key not in probes:
            if len(probes) >= limit:
                return ModuleEvidence(probe_state='omitted'), True
            probes[key] = probe_module(run, release, name, root)
        return probes[key], False

    visibility = {}
    for release in selected_releases:
        if not _RELEASE.fullmatch(release):
            issues.append('Invalid kernel release in graphics comparison')
            continue
        for observation in drivers:
            metadata, omitted = lookup(release, observation.module, _PRIMARY_LIMIT)
            key = (release, observation.module)
            if key not in visibility:
                visibility[key] = _firmware_visibility(root, release, metadata)
            visible, unknown = visibility[key]
            rows.append(KernelGraphicsEvidence(observation, release, release == running,
                                               metadata, visible, unknown, probe_omitted=omitted))

    has_nvidia = any(driver.module_link_known and driver.module == 'nvidia' for driver in drivers)
    companions = _nvidia_companions(root) if has_nvidia else ()
    supporting_limit = len(probes) + _SUPPORT_LIMIT
    for relationship in ('declared_dependency', 'observed_optional_companion'):
        for index, row in enumerate(rows):
            if relationship == 'declared_dependency':
                names = row.module.dependencies
            elif row.driver.module_link_known and row.driver.module == 'nvidia':
                names = sorted(set(companions) - set(row.module.dependencies))
            else:
                continue
            support = []
            for name in names:
                metadata, omitted = lookup(row.release, name, supporting_limit)
                if row.running and name in companions and name not in loaded:
                    loaded[name] = _loaded_version(root, name)
                key = (row.release, name)
                if key not in visibility:
                    visibility[key] = _firmware_visibility(root, row.release, metadata)
                visible, unknown = visibility[key]
                support.append(SupportingModule(name, relationship, metadata, omitted,
                                                loaded.get(name) if row.running else None,
                                                visible, unknown))
            rows[index] = replace(row, support=(*row.support, *support))
    if any(row.probe_omitted or any(item.probe_omitted and item.relationship == 'declared_dependency'
                                    for item in row.support) for row in rows):
        issues.append('Graphics module probe budget exhausted; omitted comparisons are marked')
    version = (_ubuntu_nvidia_userspace(run) if ubuntu and
               any(row.driver.module_link_known and row.driver.module == 'nvidia' for row in rows)
               else None)
    if ubuntu:
        paths = tuple(metadata.filename for metadata in probes.values() if metadata.filename)
        owners = _ubuntu_module_owners(run, paths, root)
        rows = [replace(row, package_owner=owners.get(row.module.filename), support=tuple(
            replace(item, package_owner=owners.get(item.metadata.filename)) for item in row.support))
                for row in rows]
    packages = _ubuntu_graphics_packages(run) if ubuntu and drivers else ()
    return GraphicsEvidence(tuple(rows), version, tuple(dict.fromkeys(issues)), packages)
