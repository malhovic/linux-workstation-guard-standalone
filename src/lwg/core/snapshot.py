# SPDX-License-Identifier: MPL-2.0
"""Versioned maintenance snapshots and offline, conservative comparison."""
from collections import Counter
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import stat
from tempfile import NamedTemporaryFile
from typing import NamedTuple

from .maintenance import (DPKG_DISTRIBUTIONS, _PACKAGE, _PACKAGE_STATES, _UNIT,
                          observe_packages, observe_services)
from .storage import observe_storage
from .transaction import version_parts


MAX_BYTES = 2 * 1024 * 1024
SNAPSHOT_VERSION = 2
_CONTROLS = {
    'packages': ('package.integrity',),
    'kernels': ('boot.kernel_inventory',),
    'graphics': ('boot.kernel_inventory', 'graphics.inventory', 'graphics.kernel_modules',
                 'graphics.firmware', 'graphics.coherence'),
    'storage': ('storage.capacity',),
    'services': ('services.failed',),
}
_TOKEN = re.compile(r'[A-Za-z0-9][A-Za-z0-9._+~:-]{0,127}')
_GRAPHICS_KEY = re.compile(r'(?:[A-Za-z0-9_][A-Za-z0-9_.+~-]{0,127}@){3}'
                           r'(?:primary|declared_dependency|observed_optional_companion)@'
                           r'[A-Za-z0-9_][A-Za-z0-9_.+~-]{0,127}')
_STORAGE_PATHS = {'/', '/boot', '/boot/efi', '/efi', '/tmp', '/var/tmp',
                  '/var/lib/dpkg', '/var/cache/apt/archives'}


class SnapshotError(ValueError):
    """The selected snapshot could not be read, validated or written."""


class _GraphicsSample(NamedTuple):
    kind: str
    origin: str
    version: str | None
    vermagic: str | None
    loaded_version: str | None
    running: bool
    linked: bool
    omitted: bool
    dependencies_complete: bool | None
    firmware_metadata: bool
    declarations_complete: bool | None
    declared: int
    visible: int
    unresolved: int


def _record(*values):
    return list(values)


def _domain(records, coverage='observed'):
    return {'coverage': coverage, 'records': records}


def _packages(context, distro):
    observation = observe_packages(distro, context.run, include_versions=True)
    records = {}
    for name, state, error, version in observation.records:
        try:
            if version is not None:
                version_parts(version)
        except ValueError:
            version = None
        records[name] = _record(state, error, version)
    coverage = {'observed': 'observed', 'unsupported_distribution': 'unsupported'}
    return _domain(records, coverage.get(observation.state, 'incomplete'))


def _kernels(context):
    inventory = context.graphics_kernels
    records = {}
    for candidate in inventory.candidates:
        if not candidate.has_installation_evidence:
            continue
        artifacts = (candidate.image, candidate.initramfs, candidate.modules)
        records[candidate.release] = _record(candidate.running, candidate.package_state, *artifacts)
    if inventory.running_release and inventory.running_release not in records:
        records[inventory.running_release] = _record(True, 'unknown', 'unknown', 'unknown', 'unknown')
    return _domain(records, 'observed' if inventory.complete and inventory.running_release else 'incomplete')


def _graphics(context):
    inventory = context.graphics
    complete = inventory.pci_complete and inventory.drm_complete
    if not inventory.devices or all(d.driver.name in ('vfio-pci', 'vfio_pci') for d in inventory.devices):
        return _domain({}, 'observed' if complete else 'incomplete')
    evidence = context.graphics_evidence
    samples = {}
    has_unidentified = False

    def add(row, name, role, metadata, version, visible, missing, omitted):
        nonlocal has_unidentified
        driver = row.driver
        key = f'{driver.driver}@{driver.module}@{row.release}@{role}@{name}'
        if not driver.module or not name or not _GRAPHICS_KEY.fullmatch(key):
            has_unidentified = True
            return
        fw_metadata = metadata.firmware_metadata_available
        sample = _GraphicsSample(
            metadata.kind, metadata.origin, metadata.version, metadata.vermagic_release, version,
            row.running, driver.module_link_known, omitted,
            metadata.dependencies_complete if metadata.kind != 'unknown' else None,
            fw_metadata, metadata.firmware_complete if fw_metadata else None,
            len(metadata.firmware), visible, missing)
        samples.setdefault(key, Counter())[sample] += 1

    for row in evidence.rows:
        driver = row.driver
        add(row, driver.module, 'primary', row.module,
            driver.loaded_version if row.running else None, row.firmware_visible,
            row.firmware_unknown, row.probe_omitted)
        for item in row.support:
            add(row, item.name, item.relationship, item.metadata, item.loaded_version,
                item.firmware_visible, item.firmware_unknown, item.probe_omitted)
    records = {key: [[counts[sample], list(sample)] for sample in sorted(counts, key=json.dumps)]
               for key, counts in samples.items()}
    return _domain(records, 'observed' if complete and not evidence.issues and records
                   and not has_unidentified else 'incomplete')


def _storage(context, distro):
    inventory = observe_storage(dpkg=distro in DPKG_DISTRIBUTIONS,
                                uefi=context.inventory.firmware == 'uefi')
    records = {}
    for group in inventory.filesystems:
        cap = group.capacity
        for view in group.paths:
            records[view.path] = _record(
                view.mount_state, view.read_only, cap.bytes_total, cap.bytes_available,
                cap.inodes_applicable, cap.inodes_total, cap.inodes_available)
    return _domain(records, 'observed' if not inventory.issues and records else 'incomplete')


def _services(context):
    data = observe_services(context.run)
    coverage = {'observed': 'observed', 'unsupported_manager': 'unsupported'}
    return _domain({name: _record() for name in data.failed}, coverage.get(data.state, 'incomplete'))


def capture_snapshot(context):
    """Capture independently of reports using the shared evidence collectors."""
    observed_at = datetime.now(timezone.utc).isoformat(timespec='seconds')
    info = context.inventory.os_info
    name = info.identifier if info else None
    collectors = {'packages': lambda: _packages(context, name), 'kernels': lambda: _kernels(context),
                  'graphics': lambda: _graphics(context), 'storage': lambda: _storage(context, name),
                  'services': lambda: _services(context)}
    domains = {}
    for domain, controls in _CONTROLS.items():
        if any(context.config.policy_for(key).value == 'off' for key in controls):
            domains[domain] = _domain({}, 'disabled')
        else:
            domains[domain] = collectors[domain]()
    return {'kind': 'maintenance_snapshot', 'schema_version': SNAPSHOT_VERSION, 'observed_at': observed_at,
            'scope': {'distribution': name if _text(name) else None,
                      'version': info.version if info and _text(info.version) else None,
                      'architecture': (context.inventory.architecture
                                       if _text(context.inventory.architecture) else None)},
            'configuration': {'min_free_space_percent': context.config.min_free_space_percent,
                              'min_free_inode_percent': context.config.min_free_inode_percent,
                              'timeout_seconds': context.config.timeout_seconds,
                              'max_output_bytes': context.config.max_output_bytes},
            'domains': domains}


def _fields(obj, keys):
    return isinstance(obj, dict) and obj.keys() == set(keys)


def _enum(*options):
    return lambda value: type(value) is str and value in options


def _text(value):
    return isinstance(value, str) and bool(_TOKEN.fullmatch(value))


def _nullable(predicate):
    return lambda value: value is None or predicate(value)


def _version(value):
    if not isinstance(value, str):
        return False
    try:
        version_parts(value)
    except ValueError:
        return False
    return True


def _nonnegative(value):
    return type(value) is int and 0 <= value < 2**80


def _boolean(value):
    return type(value) is bool


_artifact = _enum('missing', 'present', 'invalid', 'unknown')
_schemas = {
    'packages': (lambda key: len(key) <= 256 and bool(_PACKAGE.fullmatch(key)),
                 (_enum(*_PACKAGE_STATES), _enum('ok', 'reinstreq'), _nullable(_version))),
    'kernels': (_text, (_nullable(_boolean), _enum('installed', 'incomplete', 'untracked', 'unknown'),
                        _artifact, _artifact, _artifact)),
    'graphics': (lambda key: bool(_GRAPHICS_KEY.fullmatch(key)), None),
    'storage': (_STORAGE_PATHS.__contains__, (_enum('unknown', 'mounted', 'shared_path'),
                _boolean, _nullable(_nonnegative), _nullable(_nonnegative), _boolean,
                _nullable(_nonnegative), _nullable(_nonnegative))),
    'services': (lambda key: len(key) <= 255 and bool(_UNIT.fullmatch(key)), ()),
}


def _validate_graphics(key, values):
    _, primary, _, role, module = key.split('@')
    if ((role == 'primary' and primary != module) or not isinstance(values, list) or not values
            or len(values) > 20000):
        return False
    checks = (
        _enum('unknown', 'loadable', 'built_in'),
        _enum('unknown', 'in_tree', 'dkms_layout', 'external', 'kernel_image'),
        _nullable(_text), _nullable(_text), _nullable(_text), _boolean, _boolean, _boolean,
        _nullable(_boolean), _boolean, _nullable(_boolean), _nonnegative, _nonnegative, _nonnegative,
    )
    previous = None
    observed_count = 0
    for entry in values:
        if not isinstance(entry, list) or len(entry) != 2:
            return False
        count, fields = entry
        if (type(count) is not int or count < 1 or not isinstance(fields, list)
                or len(fields) != len(checks) or not all(check(value) for check, value in zip(checks, fields))):
            return False
        item = _GraphicsSample(*fields)
        if (item.visible + item.unresolved != item.declared or item.declared > 1024
                or item.firmware_metadata != (item.declarations_complete is not None)
                or (not item.firmware_metadata and item.declared != 0)
                or (item.omitted and item.kind != 'unknown')
                or (not item.running and item.loaded_version is not None)
                or (item.kind == 'unknown' and (
                    item.origin != 'unknown' or item.version is not None or item.vermagic is not None
                    or item.firmware_metadata or item.dependencies_complete is not None))
                or (item.kind != 'unknown' and item.dependencies_complete is None)
                or (item.kind == 'built_in') != (item.origin == 'kernel_image')):
            return False
        order = json.dumps(item)
        observed_count += count
        if (previous is not None and order <= previous) or observed_count > 20000:
            return False
        previous = order
    return True


def _valid_storage_record(values):
    _, _, total, free, accounts, itotal, ifree = values

    def consistent_pair(total, free):
        return ((total is None and free is None)
                or (total is not None and free is not None and 0 <= free <= total and total > 0))

    return (consistent_pair(total, free) and consistent_pair(itotal, ifree)
            and (accounts or itotal is None))


def _validate_coverage(name, records, scope):
    """Reject observed coverage that contradicts visible inventory invariants."""
    if name == 'packages':
        return (scope['distribution'] in DPKG_DISTRIBUTIONS
                and any(row[0] not in ('not-installed', 'config-files') or row[1] != 'ok'
                        for row in records.values()))
    if name == 'kernels':
        running = [row[0] for row in records.values()]
        return (running.count(True) == 1 and None not in running
                and all('unknown' not in row[1:] or row == [True, 'unknown', 'unknown', 'unknown', 'unknown']
                        for row in records.values()))
    if name == 'storage':
        required = {'/', '/boot', '/tmp'}
        if scope['distribution'] in DPKG_DISTRIBUTIONS:
            required.add('/var/lib/dpkg')
        return (required <= records.keys() and records['/'][0] == 'mounted'
                and all(row[0] != 'unknown' for row in records.values()))
    if name == 'graphics':
        return all(not sample[7] for key, rows in records.items()
                   if key.split('@')[3] != 'observed_optional_companion' for _, sample in rows)
    return True


def _validate_graphics_groups(graphics, kernels):
    running = {release: row[0] for release, row in kernels.items() if row[0] is not None}
    for key, rows in graphics.items():
        driver, primary, release, role, _ = key.split('@')
        states = {sample[5] for _, sample in rows}
        if len(states) != 1 or (release in running and states != {running[release]}):
            return False
        running[release] = next(iter(states))
        if role != 'primary':
            parent = graphics.get(f'{driver}@{primary}@{release}@primary@{primary}', ())
            eligible = (count for count, sample in parent
                        if (sample[0] != 'unknown' if role == 'declared_dependency' else sample[6]))
            if (sum(count for count, _ in rows) > sum(eligible)
                    or states != {sample[5] for _, sample in parent}):
                return False
    return sum(running.values()) <= 1


def validate_snapshot(document):
    if (not _fields(document, ('kind', 'schema_version', 'observed_at', 'scope', 'configuration', 'domains'))
            or document['kind'] != 'maintenance_snapshot' or type(document['schema_version']) is not int
            or document['schema_version'] != SNAPSHOT_VERSION):
        raise SnapshotError('Unsupported or malformed maintenance snapshot')
    time = document['observed_at']
    if not isinstance(time, str) or not re.fullmatch(r'\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\+00:00', time):
        raise SnapshotError('Invalid snapshot observation time')
    try:
        datetime.fromisoformat(time)
    except ValueError:
        raise SnapshotError('Invalid snapshot observation time') from None
    scope = document['scope']
    if (not _fields(scope, ('distribution', 'version', 'architecture'))
            or not all(_nullable(_text)(value) for value in scope.values())):
        raise SnapshotError('Invalid snapshot scope')
    config = document['configuration']
    if (not _fields(config, ('min_free_space_percent', 'min_free_inode_percent', 'timeout_seconds', 'max_output_bytes'))
            or not all(type(config[k]) is int and 0 <= config[k] <= 100 for k in
                       ('min_free_space_percent', 'min_free_inode_percent'))
            or type(config['timeout_seconds']) not in (int, float) or not 0 < config['timeout_seconds'] <= 300
            or type(config['max_output_bytes']) is not int or not 1 <= config['max_output_bytes'] <= 16 * 1024 * 1024):
        raise SnapshotError('Invalid snapshot configuration')
    domains = document['domains']
    if not _fields(domains, _schemas):
        raise SnapshotError('Invalid snapshot observation domains')
    for name, (key_ok, value_checks) in _schemas.items():
        domain = domains[name]
        if (not _fields(domain, ('coverage', 'records'))
                or not _enum('observed', 'incomplete', 'disabled', 'unsupported')(domain['coverage'])
                or not isinstance(domain['records'], dict) or len(domain['records']) > 20000
                or (domain['coverage'] in ('disabled', 'unsupported') and domain['records'])
                or (domain['coverage'] == 'unsupported' and (
                    name not in ('packages', 'services') or
                    (name == 'packages' and scope['distribution'] in DPKG_DISTRIBUTIONS)))):
            raise SnapshotError('Invalid snapshot completeness or record count')
        records = domain['records']
        for key, row in records.items():
            if not isinstance(key, str) or not key_ok(key) or not isinstance(row, list):
                raise SnapshotError('Malformed snapshot record')
            if name == 'graphics':
                valid = _validate_graphics(key, row)
            else:
                valid = (len(row) == len(value_checks)
                         and all(check(value) for check, value in zip(value_checks, row))
                         and (name != 'storage' or _valid_storage_record(row)))
            if not valid:
                raise SnapshotError('Inconsistent or malformed snapshot record')
        if domain['coverage'] == 'observed' and not _validate_coverage(name, records, scope):
            raise SnapshotError('Observed coverage contradicts snapshot records')
    kernels, graphics = domains['kernels'], domains['graphics']
    if (kernels['coverage'] == 'disabled' and graphics['coverage'] != 'disabled'
            or graphics['coverage'] == 'observed' and graphics['records'] and kernels['coverage'] != 'observed'
            or not _validate_graphics_groups(graphics['records'], kernels['records'])):
        raise SnapshotError('Inconsistent graphics and kernel coverage or grouping')
    return document


def _unique(pairs):
    output = dict(pairs)
    if len(output) != len(pairs):
        raise SnapshotError('Duplicate field in snapshot')
    return output


def load_snapshot(path: Path):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC)
        with os.fdopen(fd, 'rb') as stream:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_BYTES:
                raise SnapshotError('Expected a regular snapshot file within the 2 MiB limit')
            data = stream.read(MAX_BYTES + 1)
    except OSError:
        raise SnapshotError('Cannot open or read snapshot') from None
    if len(data) > MAX_BYTES:
        raise SnapshotError('Snapshot exceeds the 2 MiB limit')
    try:
        snapshot = json.loads(data.decode('utf-8'), object_pairs_hook=_unique)
    except SnapshotError:
        raise
    except (ValueError, RecursionError):
        raise SnapshotError('Invalid UTF-8 or JSON snapshot') from None
    return validate_snapshot(snapshot)


def save_snapshot(path: Path, document):
    validate_snapshot(document)
    data = json.dumps(document, ensure_ascii=True, allow_nan=False, sort_keys=True, separators=(',', ':')).encode() + b'\n'
    if len(data) > MAX_BYTES:
        raise SnapshotError('Snapshot exceeds the 2 MiB limit')
    path = Path(path).absolute()
    try:
        with NamedTemporaryFile(dir=path.parent, prefix='.lwg-snapshot-') as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
            os.link(stream.name, path, follow_symlinks=False)
    except FileExistsError:
        raise SnapshotError('Snapshot destination already exists') from None
    except OSError:
        raise SnapshotError('Cannot publish snapshot in the selected directory') from None


def _finding_state(domain, name, row, config):
    """Return True/False for established states and None for uncertain evidence."""
    if domain == 'packages':
        state, error, version = row
        if error != 'ok' or state not in ('installed', 'config-files', 'not-installed'):
            return True
        return None if state == 'installed' and version is None else False
    if domain == 'kernels':
        _, package, *artifacts = row
        if package == 'incomplete' or any(value in ('invalid', 'missing') for value in artifacts):
            return True
        return None if 'unknown' in (package, *artifacts) else False
    if domain == 'graphics':
        _, _, release, role, _ = name.split('@')
        samples = [_GraphicsSample(*sample) for _, sample in row]
        if any(not sample.linked or sample.omitted or sample.kind == 'unknown'
               or (sample.kind == 'loadable' and sample.vermagic is None)
               or (role == 'primary' and not sample.dependencies_complete) for sample in samples):
            return None
        return role != 'observed_optional_companion' and any(
            sample.vermagic is not None and sample.vermagic != release for sample in samples)
    if domain == 'storage':
        _, readonly, total, free, accounts, itotal, ifree = row
        if (readonly or free == 0 or ifree == 0
                or (free is not None and free * 100 < total * config['min_free_space_percent'])
                or (ifree is not None and ifree * 100 < itotal * config['min_free_inode_percent'])):
            return True
        return None if free is None or (accounts and ifree is None) else False
    return True  # Service records enumerate only visible failed units.


def _cleared_finding(domain, before, after):
    if after is None or domain == 'graphics':
        return 'disappeared'
    if domain == 'packages' and after[0] in ('config-files', 'not-installed'):
        return 'disappeared'
    if domain == 'storage' and before[0] != after[0]:
        return 'disappeared'
    return 'resolved'


def compare_snapshots(before, after):
    validate_snapshot(before)
    validate_snapshot(after)
    comparable = (all(before['scope'].values()) and before['scope'] == after['scope']
                  and before['observed_at'] <= after['observed_at'])
    outputs = {}
    for domain in _schemas:
        old, new = before['domains'][domain], after['domains'][domain]
        settings_match = domain != 'storage' or all(
            before['configuration'][name] == after['configuration'][name]
            for name in ('min_free_space_percent', 'min_free_inode_percent'))
        if not comparable or not settings_match or old['coverage'] != 'observed' or new['coverage'] != 'observed':
            reason = ('scope_or_time_mismatch' if not comparable else
                      'threshold_mismatch' if not settings_match else 'incomplete_evidence')
            outputs[domain] = {'state': 'uncomparable', 'reason': reason,
                               'before_coverage': old['coverage'], 'after_coverage': new['coverage']}
            continue
        changes = []
        findings = []
        unknown = []
        unchanged = 0
        for name in sorted(old['records'].keys() | new['records'].keys()):
            a, b = old['records'].get(name), new['records'].get(name)
            had_issue = _finding_state(domain, name, a, before['configuration']) if a is not None else False
            has_issue = _finding_state(domain, name, b, after['configuration']) if b is not None else False
            if had_issue is None or has_issue is None:
                unknown.append(name)
            if a != b:
                changes.append({'record': name, 'change': 'added' if a is None else 'disappeared' if b is None else 'changed',
                                'before': a, 'after': b})
            elif had_issue is not None and has_issue is not None:
                unchanged += 1
            if (had_issue or has_issue) and had_issue is not None and has_issue is not None:
                findings.append({
                    'record': name,
                    'finding': ('unchanged' if had_issue and has_issue else 'new' if has_issue else
                                _cleared_finding(domain, a, b)),
                })
        outputs[domain] = {'state': 'partial' if unknown else 'compared', 'changes': changes,
                           'findings': findings, 'uncomparable_records': unknown, 'unchanged_records': unchanged}
    return {'kind': 'maintenance_comparison', 'schema_version': 1,
            'before': before['observed_at'], 'after': after['observed_at'], 'domains': outputs,
            'scope': 'Observed differences only; transaction causality unverified'}
