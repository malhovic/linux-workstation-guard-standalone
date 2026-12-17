# Changelog

## 0.1.0-beta.1

- Provide a native APT-installable package for Debian and Ubuntu, with an isolated Python wheel as an alternative.
- Report native power inventory and assess the lowest workstation battery
  charge using separate configurable thresholds for external and battery power.
- Recommend blocking pre-upgrade on power FAIL or UNKNOWN by default. Report a
  per-invocation override while preserving the observation and unrelated blocks.
- Include package, storage, service, graphics, kernel and boot assessments,
  local APT simulation, and offline maintenance snapshot comparison.
- Correlate visible kernel and graphics transition evidence and resolve
  supported static GRUB selectors.
