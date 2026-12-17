# SPDX-License-Identifier: MPL-2.0
"""Strict, read-only TOML configuration for unprivileged assessment."""
from dataclasses import dataclass
import math
import os
import re
import stat
import tomllib

from .policy import PolicyMode

MAX_CONFIG_BYTES = 64 * 1024
PROFILES = ("desktop", "gaming", "hardened", "server", "custom")


class ConfigError(ValueError):
    """Configuration could not be loaded or validated."""


def _check_id(value):
    if not isinstance(value, str) or not re.fullmatch(
        r"[a-z][a-z0-9_-]*(?:\.[a-z][a-z0-9_-]*)*", value
    ):
        raise ConfigError("policy.checks requires lowercase dotted check IDs")


@dataclass(frozen=True, slots=True)
class Config:
    schema_version: int = 1
    profile: str = "desktop"
    timeout_seconds: float = 5.0
    max_output_bytes: int = 256 * 1024
    default_policy: PolicyMode = PolicyMode.WARN
    check_policies: tuple[tuple[str, PolicyMode], ...] = ()
    min_free_space_percent: int = 5
    min_free_inode_percent: int = 5
    min_external_power_charge_percent: int = 20
    min_battery_power_charge_percent: int = 50

    def __post_init__(self):
        if type(self.schema_version) is not int or self.schema_version != 1:
            raise ConfigError("schema_version must be integer 1")
        if not isinstance(self.profile, str) or self.profile not in PROFILES:
            raise ConfigError("general.profile is unsupported")
        t = self.timeout_seconds
        if type(t) not in (int, float) or not 0 < t <= 300 or not math.isfinite(t):
            raise ConfigError("runner.timeout_seconds must be finite and in (0, 300]")
        n = self.max_output_bytes
        if type(n) is not int or not 1 <= n <= 16 * 1024 * 1024:
            raise ConfigError("runner.max_output_bytes must be an integer in [1, 16777216]")
        if not isinstance(self.default_policy, PolicyMode):
            raise ConfigError("policy.default must be off, warn or enforce")
        if not isinstance(self.check_policies, tuple):
            raise ConfigError("check_policies must be an immutable tuple")
        for name in ("min_free_space_percent", "min_free_inode_percent"):
            threshold = getattr(self, name)
            if type(threshold) is not int or not 0 <= threshold <= 100:
                raise ConfigError(f"storage.{name} must be an integer from 0 to 100")
        for name in ("min_external_power_charge_percent", "min_battery_power_charge_percent"):
            threshold = getattr(self, name)
            if type(threshold) is not int or not 0 <= threshold <= 100:
                raise ConfigError(f"power.{name} must be an integer from 0 to 100")
        seen = set()
        for pair in self.check_policies:
            if not isinstance(pair, tuple) or len(pair) != 2:
                raise ConfigError("invalid check policy pair")
            key, mode = pair
            _check_id(key)
            if key in seen or not isinstance(mode, PolicyMode):
                raise ConfigError("duplicate check ID or invalid check policy")
            seen.add(key)

    def policy_for(self, check_id: str) -> PolicyMode:
        _check_id(check_id)
        return next((mode for key, mode in self.check_policies if key == check_id),
                    self.default_policy)

    def validate_check_ids(self, known_ids: set[str]) -> None:
        """The future engine must call this before evaluating any checks."""
        if any(key not in known_ids for key, _ in self.check_policies):
            raise ConfigError("policy.checks contains an unregistered check ID")


def _table(value, allowed, name):
    if not isinstance(value, dict):
        raise ConfigError(f"{name} must be a table")
    if value.keys() - allowed:
        raise ConfigError(f"{name} contains unknown keys")
    return value


def _mode(value):
    if not isinstance(value, str):
        raise ConfigError("policy mode must be off, warn or enforce")
    try:
        return PolicyMode(value)
    except ValueError:
        raise ConfigError("policy mode must be off, warn or enforce") from None


def parse_config(data: bytes) -> Config:
    if not isinstance(data, bytes) or len(data) > MAX_CONFIG_BYTES:
        raise ConfigError("configuration must be bytes, at most 64 KiB")
    try:
        root = tomllib.loads(data.decode("utf-8"))
    except (ValueError, RecursionError, OverflowError):
        raise ConfigError("invalid UTF-8 or malformed TOML configuration") from None
    _table(root, {"schema_version", "general", "runner", "policy", "storage", "power"}, "root")
    general = _table(root.get("general", {}), {"profile"}, "general")
    runner = _table(root.get("runner", {}), {"timeout_seconds", "max_output_bytes"}, "runner")
    policy = _table(root.get("policy", {}), {"default", "checks"}, "policy")
    storage = _table(root.get("storage", {}), {"min_free_space_percent", "min_free_inode_percent"}, "storage")
    power = _table(root.get("power", {}),
                   {"min_external_power_charge_percent", "min_battery_power_charge_percent"}, "power")
    checks = policy.get("checks", {})
    if not isinstance(checks, dict):
        raise ConfigError("policy.checks must be a table")
    return Config(root.get("schema_version"), general.get("profile", "desktop"),
                  runner.get("timeout_seconds", 5.0), runner.get("max_output_bytes", 262144),
                  _mode(policy.get("default", "warn")),
                  tuple((key, _mode(value)) for key, value in sorted(checks.items())),
                  storage.get("min_free_space_percent", 5), storage.get("min_free_inode_percent", 5),
                  power.get("min_external_power_charge_percent", 20),
                  power.get("min_battery_power_charge_percent", 50))


def load_config(path: str | os.PathLike | None = None) -> Config:
    """Only None selects defaults. Explicit files must be regular and readable.

    Not a privileged filesystem trust check; do not use with root authority.
    """
    if path is None:
        return Config()
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC | os.O_NOFOLLOW)
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise ConfigError("configuration must be a regular file")
            with os.fdopen(fd, "rb", closefd=False) as stream:
                data = stream.read(MAX_CONFIG_BYTES + 1)
        finally:
            os.close(fd)
    except OSError:
        raise ConfigError("cannot open or read configuration file") from None
    return parse_config(data)
