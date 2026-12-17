# Linux Workstation Guard

Linux Workstation Guard (LWG) is a free, open-source workstation health and
maintenance assessment tool for Debian and Ubuntu Linux. LWG is standalone
and free forever. It runs locally without an account or subscription.

## Install and run

Use Python 3.11 or newer on Debian or Ubuntu. Download the wheel, source distribution,
checksum manifest and build provenance from [GitHub Releases](https://github.com/malhovic/linux-workstation-guard-standalone/releases)
into one directory. Verify the manifest before installing the wheel in a
user-owned virtual environment. Run LWG as a normal user.

```bash
sha256sum -c SHA256SUMS
python3 -m venv .lwg-venv
.lwg-venv/bin/python -m pip install --no-index --no-deps ./linux_workstation_guard-0.1.0b1-py3-none-any.whl
.lwg-venv/bin/lwg --version
.lwg-venv/bin/lwg discover
.lwg-venv/bin/lwg health
.lwg-venv/bin/lwg --format json pre-upgrade
```

For artifact verification, configuration, and evidence handling, see the
[installation and use guide](https://github.com/malhovic/linux-workstation-guard-standalone/blob/main/docs/installation.md).

## Supported environments

| Observation | Scope |
| --- | --- |
| OS, power, storage and graphics discovery | Linux using visible operating system, filesystem, sysfs, PCI and DRM evidence |
| Package state and APT simulation | Debian and Ubuntu, using native tools and current local indexes |
| Failed services | systemd systems with a readable local system bus |
| Kernel and boot assessments | Conventional Ubuntu kernel packaging and supported static GRUB selections |
| Graphics maintenance evidence | Visible Linux bindings, module and firmware observations, with limited Ubuntu NVIDIA version correlation |

Debian and Ubuntu are the only supported distribution families for Beta.1.
Ubuntu 26.04 LTS with systemd and conventional GRUB is the primary physically
validated environment. That validation covers the tested configuration.
Some discovery and assessment interfaces are distribution-independent. Other
Linux distributions are outside Beta.1 support. Python 3.11–3.14 are the
automated test matrix. Missing utilities, drivers,
permissions, unsupported layouts, and restricted sysfs views can produce
incomplete or `UNKNOWN` results. Bootability, hardware health, package transaction
outcomes, power continuity and workload compatibility remain outside the evidence
established by these checks.

## Maintenance commands

| Command | Purpose |
| --- | --- |
| `discover` | Inventory the visible system, including individual power supplies |
| `health`, `graphics` | Assess current health or graphics evidence |
| `pre-upgrade`, `post-upgrade`, `pre-reboot` | Review current conditions at an operator-selected maintenance stage |
| `transaction` | Run an isolated, read-only APT upgrade simulation using local indexes |
| `snapshot PATH` | Write a new owner-only maintenance evidence file |
| `compare BEFORE AFTER` | Compare two snapshots offline |

`--format json` emits assessment schema v1. Snapshots use schema v2.
`--verbose` adds evidence to text reports. `--quiet` suppresses normal reports.
Pass a TOML file explicitly with `--config PATH`. See the
[example configuration](https://github.com/malhovic/linux-workstation-guard-standalone/blob/main/config/lwg.example.toml).

### Power readiness

| Observed condition | Status | Default pre-upgrade decision |
| --- | --- | --- |
| No workstation battery in complete visible inventory | PASS | Allow |
| External power connected, every workstation battery at least 20% | PASS | Allow |
| External power connected, any workstation battery below 20% | WARN | Allow |
| Battery operation, every workstation battery at least 50% | WARN | Allow |
| Battery operation, any workstation battery below 50% | FAIL | Block |
| Required telemetry incomplete | UNKNOWN | Block |

The `[power]` thresholds are configurable. Peripheral supplies stay visible in
inventory. The lowest workstation battery charge determines the threshold
comparison. Health, post-upgrade and pre-reboot reports collect power findings
without power-related blocking.

```bash
.lwg-venv/bin/lwg --format json --ignore-power-check pre-upgrade
```

The invocation reports the actual power status and whether the override
suppressed a power block. Unrelated blocks still apply. A block is a CLI
recommendation for the operator or caller. System maintenance remains under
operator control.

| Exit | Meaning |
| --- | --- |
| 0 | Completed without a blocking recommendation |
| 1 | Completed with a blocking recommendation |
| 2 | Invalid arguments, configuration or snapshot input |
| 3 | Internal error or privileged invocation refused |
| 130 | Interrupted |

Report ordinary problems through the [issue tracker](https://github.com/malhovic/linux-workstation-guard-standalone/issues) after
redacting diagnostics. For suspected vulnerabilities, see the [security policy](https://github.com/malhovic/linux-workstation-guard-standalone/blob/main/SECURITY.md).

## License and contributions

Original Standalone material is licensed under the
[Mozilla Public License, version 2.0](https://github.com/malhovic/linux-workstation-guard-standalone/blob/main/LICENSE). See [NOTICE](https://github.com/malhovic/linux-workstation-guard-standalone/blob/main/NOTICE) for
attribution and [third-party software](https://github.com/malhovic/linux-workstation-guard-standalone/blob/main/docs/third-party.md) for external
components. See [CONTRIBUTING.md](https://github.com/malhovic/linux-workstation-guard-standalone/blob/main/CONTRIBUTING.md) for contribution guidance.
