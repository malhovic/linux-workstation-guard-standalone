# Linux Workstation Guard Beta.1

The release designation is `v0.1.0-beta.1`. The Python package version is
`0.1.0b1`. This release covers standalone advisory workstation assessments.
See the [installation guide](https://github.com/malhovic/linux-workstation-guard-standalone/blob/main/docs/installation.md)
and [supported environments](https://github.com/malhovic/linux-workstation-guard-standalone/blob/main/README.md#supported-environments).

Battery operation was independently reviewed and accepted on a physical
workstation. Automated external-power cases passed. Physical external-power
validation is deferred and does not block this beta. Unsupported boot layouts,
bootability guarantees, application workload validation and privileged
maintenance automation are outside this beta's validated scope.

Download the wheel, source distribution, checksum manifest and build
provenance attached to this release. Run `sha256sum -c SHA256SUMS` in the
download directory, then install the verified wheel in a user-owned virtual
environment. Review the result status and policy recommendation separately
before performing maintenance.
