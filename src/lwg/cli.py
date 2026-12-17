# SPDX-License-Identifier: MPL-2.0
"""Read-only development CLI. No privileged integration."""
import argparse
from dataclasses import replace
import os
import sys

from . import __version__
from .checks.boot import CHECKS as BOOT_CHECKS
from .checks.graphics import CHECKS as GRAPHICS_CHECKS
from .checks.kernel_transition import CHECKS as KERNEL_TRANSITION_CHECKS
from .checks.power import POWER_CHECK, POWER_CHECK_ID
from .checks.readiness import CHECKS as READINESS_CHECKS
from .checks.system import CHECKS
from .core.config import ConfigError, load_config
from .core.discovery import discover_system
from .core.engine import Engine
from .core.policy import Decision, PolicyMode
from .core.snapshot import SnapshotError
from .maintenance_commands import COMMANDS, render_maintenance, run_maintenance_command
from .reporting import assessment_report, discovery_report, render

MAINTENANCE_STAGES = ('pre-upgrade', 'post-upgrade', 'pre-reboot')
MAINTENANCE_GRAPHICS = tuple(replace(check, advisory_when_unset=True) for check in GRAPHICS_CHECKS)
PRE_UPGRADE_POWER = replace(POWER_CHECK, default_policy=PolicyMode.ENFORCE, advisory_only=False)


def main(argv=None):
    parser = argparse.ArgumentParser(prog='lwg', description='Read-only Linux observations and maintenance assessments.')
    parser.add_argument('--version', action='version', version=f'LWG {__version__}')
    parser.add_argument('--format', choices=('text', 'json'), default='text')
    parser.add_argument('--config', metavar='PATH', help='Explicit TOML configuration for assessments')
    parser.add_argument('--ignore-power-check', action='store_true',
                        help='Override a power blocking recommendation for this pre-upgrade assessment')
    output = parser.add_mutually_exclusive_group()
    output.add_argument('-q', '--quiet', action='store_true', help='Suppress report output')
    output.add_argument('-v', '--verbose', action='store_true', help='Include structured details in text reports')
    parser.add_argument('command', choices=('discover', 'health', 'graphics', *MAINTENANCE_STAGES, *COMMANDS))
    parser.add_argument('paths', nargs='*', metavar='PATH')
    args = parser.parse_args(argv)
    if len(args.paths) != COMMANDS.get(args.command, 0):
        parser.error(f'{args.command} requires {COMMANDS.get(args.command, 0)} path arguments')
    if args.ignore_power_check and args.command != 'pre-upgrade':
        parser.error('--ignore-power-check requires pre-upgrade')
    try:
        if os.geteuid() == 0:
            print('LWG: privileged assessment is not supported; run as a normal user.', file=sys.stderr)
            return 3
        if args.command in COMMANDS:
            if args.command == 'compare' and args.config is not None:
                raise ConfigError('--config is unavailable for offline comparisons')
            config = load_config(args.config) if args.command != 'compare' else None
            if config is not None:
                config.validate_check_ids({check.check_id for check in
                                           CHECKS + BOOT_CHECKS + GRAPHICS_CHECKS + READINESS_CHECKS
                                           + KERNEL_TRANSITION_CHECKS + (POWER_CHECK,)})
            report = run_maintenance_command(args.command, args.paths, config)
            if not args.quiet:
                print(render_maintenance(report, args.format, verbose=args.verbose))
            return 0
        if args.command == 'discover':
            if args.config is not None:
                raise ConfigError('--config is supported only for assessments')
            report = discovery_report(discover_system())
        else:
            config = load_config(args.config)
            stage = args.command if args.command in MAINTENANCE_STAGES else None
            graphics = args.command == 'graphics'
            if graphics:
                checks = GRAPHICS_CHECKS
            elif stage:
                checks = (CHECKS + READINESS_CHECKS + BOOT_CHECKS + KERNEL_TRANSITION_CHECKS
                          + MAINTENANCE_GRAPHICS
                          + (PRE_UPGRADE_POWER if stage == 'pre-upgrade' else POWER_CHECK,))
            else:
                checks = CHECKS + READINESS_CHECKS + (POWER_CHECK,)
            engine = Engine(checks)
            assessment = (engine.assess(config, share_graphics_pci=True) if graphics or stage
                          else engine.assess(config))
            power_block_suppressed = None
            if args.ignore_power_check:
                power = next(row for row in assessment.evaluations if row.result.check_id == POWER_CHECK_ID)
                power_block_suppressed = power.blocking
                if power_block_suppressed:
                    assessment = replace(assessment, evaluations=tuple(
                        replace(row, decision=Decision.ALLOW) if row is power else row
                        for row in assessment.evaluations))
            report = assessment_report(assessment, config.profile, stage=stage,
                                       power_block_suppressed=power_block_suppressed)
            if graphics:
                report['scope'] = 'visible graphics observations only; compatibility and bootability unverified'
        if not args.quiet:
            print(render(report, args.format, verbose=args.verbose))
        return 1 if report.get('blocking') else 0
    except ConfigError as exc:
        print(f'LWG configuration error: {exc}', file=sys.stderr)
        return 2
    except SnapshotError as exc:
        print(f'LWG snapshot error: {exc}', file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print('LWG: interrupted', file=sys.stderr)
        return 130
    except Exception:
        print('LWG: internal assessment error', file=sys.stderr)
        return 3
