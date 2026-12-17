# SPDX-License-Identifier: MPL-2.0
"""Explicit transaction and snapshot commands, separate from live assessments."""
from dataclasses import asdict
import json
from pathlib import Path
from time import monotonic

from .core.discovery import PciDirectory, discover_system
from .core.engine import CheckContext
from .core.result import Status
from .core.snapshot import capture_snapshot, compare_snapshots, load_snapshot, save_snapshot
from .core.transaction import OPERATION, classify_package, inspect_transaction


COMMANDS = {'transaction': 0, 'snapshot': 1, 'compare': 2}


def run_maintenance_command(command, paths, config):
    if command == 'compare':
        return compare_snapshots(*(load_snapshot(Path(path)) for path in paths))
    deadline = monotonic() + (45 if command == 'snapshot' else 20)
    # Explicit maintenance commands do not use the legacy PCI inventory.
    # Snapshot graphics discovery runs lazily under its collection controls.
    context = CheckContext(config, discover_system(pci_directory=PciDirectory(None)), probe_deadline=deadline)
    if command == 'snapshot':
        document = capture_snapshot(context)
        save_snapshot(Path(paths[0]), document)
        return {'kind': 'snapshot_saved', 'schema_version': 1, 'observed_at': document['observed_at'],
                'snapshot_version': document['schema_version'],
                'domains': {name: {'coverage': value['coverage'], 'records': len(value['records'])}
                            for name, value in document['domains'].items()}}
    info = context.inventory.os_info
    proposal = inspect_transaction(info.identifier if info else None, context.run)
    if proposal.state == 'unsupported':
        status = Status.SKIP
    elif proposal.state != 'observed':
        status = Status.UNKNOWN
    else:
        status = Status.WARN if proposal.changes else Status.PASS
    return {'kind': 'transaction_observation', 'schema_version': 1, 'operation': OPERATION,
            'state': proposal.state, 'status': status.value, 'issues': proposal.issues,
            'not_upgraded': proposal.not_upgraded, 'transaction_space_estimate': None,
            'changes': [{**asdict(item), 'components': classify_package(item.package)}
                        for item in proposal.changes]}


def render_maintenance(report, format, *, verbose=False):
    if format == 'json':
        return json.dumps(report, indent=2, ensure_ascii=True, allow_nan=False)
    limit = None if verbose else 10
    if report['kind'] == 'transaction_observation':
        rows = report['changes']
        lines = [report['operation'], f"{report['status']} {report['state']}: {len(rows)} observed records"]
        lines += [f"  {row['action']} {row['package']} ({', '.join(row['components'])})"
                  + (f" {row['before'] or '-'} -> {row['after'] or '-'}" if row['before'] or row['after'] else '')
                  for row in rows[:limit]]
        if limit is not None and len(rows) > limit:
            lines.append(f'  {len(rows) - limit} more records. Use --verbose or --format json.')
        lines.extend(report['issues'])
        lines.append('Review the proposal and package-manager settings before maintenance.')
    elif report['kind'] == 'snapshot_saved':
        lines = [f"Maintenance snapshot saved ({report['observed_at']})"]
        for name, domain in report['domains'].items():
            lines.append(f"  {name}: {domain['records']} records, {domain['coverage']}")
    else:
        lines = [report['scope'], f"{report['before']} -> {report['after']}"]
        for name, result in report['domains'].items():
            if result['state'] == 'uncomparable':
                lines.append(f"  {name}: uncomparable ({result['reason']}, "
                             f"{result['before_coverage']} -> {result['after_coverage']})")
                continue
            lines.append(f"  {name}: {len(result['changes'])} changes, {len(result['uncomparable_records'])} "
                         f"uncomparable, {result['unchanged_records']} unchanged")
            for item in result['findings'][:limit]:
                lines.append(f"    {item['finding']} finding: {item['record']}")
            for item in result['changes'][:limit]:
                lines.append(f"    {item['change']}: {item['record']}")
    return '\n'.join(lines)
