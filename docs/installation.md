# Installation and use

Beta.1 supports Debian and Ubuntu Linux with Python 3.11 or newer. Ubuntu
26.04 LTS is the primary physically validated environment. Other Linux
distributions are outside the supported scope. LWG runs locally as a
standalone application without an account or subscription.

1. Download the wheel, source distribution, `SHA256SUMS` and
   `build-provenance.json` from [GitHub Releases](https://github.com/malhovic/linux-workstation-guard-standalone/releases) into
   one directory. Run `sha256sum -c SHA256SUMS` there and check that all
   three listed files verify before installing.
2. Create a virtual environment with `python3 -m venv .lwg-venv`.
3. Run `.lwg-venv/bin/python -m pip install --no-index --no-deps ./linux_workstation_guard-0.1.0b1-py3-none-any.whl`.
4. Verify `.lwg-venv/bin/lwg --version` reports `LWG 0.1.0b1`.
   To remove the isolated installation, delete that virtual environment.

Native programs are used when applicable. Package and transaction evidence uses
`dpkg-query` or `apt-get`; service and graphics evidence may use `busctl` or
`modinfo`; supported GRUB environment queries use `grub-editenv`. Missing
observations are reflected in check results. Python package installation adds no
native utilities.

Copy the example TOML from the source release or start with this configuration.

```toml
schema_version = 1

[power]
min_external_power_charge_percent = 20
min_battery_power_charge_percent = 50

[policy]
default = "warn"
```

Use the configuration with each assessment that needs it.

```bash
.lwg-venv/bin/lwg --format json discover
.lwg-venv/bin/lwg --config ./lwg.toml health
.lwg-venv/bin/lwg --config ./lwg.toml pre-upgrade
.lwg-venv/bin/lwg --format json --ignore-power-check pre-upgrade
.lwg-venv/bin/lwg --config ./lwg.toml post-upgrade
.lwg-venv/bin/lwg --config ./lwg.toml pre-reboot
```

Thresholds accept integers from 0 through 100. Power blocks by default on FAIL
or UNKNOWN at pre-upgrade. Global `off` and explicit check modes follow the
configuration policy. Other power assessments remain advisory. The override
suppresses a power block only for the current pre-upgrade invocation.

Power readings come from `/sys/class/power_supply/` and can change between
invocations. Package simulations use current local indexes and reflect solver
proposals. Snapshot comparisons track observations in sequential captures.
Keep original reports local. Review and redact any copies before sharing.
Package names, failed services, paths, hardware identifiers, versions, and
timestamps can disclose system details. The
[synthetic discovery](../examples/discovery-power.json) and
[override](../examples/power-override.json) examples show redacted report excerpts.
