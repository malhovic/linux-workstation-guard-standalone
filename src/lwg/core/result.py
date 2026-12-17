# SPDX-License-Identifier: MPL-2.0
"""Immutable, read-only check observations; no enforcement decisions."""
from dataclasses import dataclass
from enum import Enum
import math
import re


class Status(str, Enum):
    PASS = "PASS"
    WARN = "WARN"
    FAIL = "FAIL"
    SKIP = "SKIP"
    UNKNOWN = "UNKNOWN"


@dataclass(frozen=True, slots=True)
class CheckResult:
    check_id: str
    category: str
    status: Status
    message: str
    expected: str | None = None
    observed: str | None = None
    evidence: tuple[str, ...] = ()
    remediation: str | None = None
    duration_ms: float | None = None

    def __post_init__(self) -> None:
        for name in ("check_id", "category"):
            value = getattr(self, name)
            if not isinstance(value, str) or not re.fullmatch(r"[a-z][a-z0-9_-]*(?:\.[a-z][a-z0-9_-]*)*", value):
                raise ValueError(f"Invalid {name}")
        if not isinstance(self.status, Status):
            raise TypeError("status must be a Status")
        if not isinstance(self.message, str) or not self.message.strip():
            raise ValueError("message must be nonempty text")
        for name in ("expected", "observed", "remediation"):
            value = getattr(self, name)
            if value is not None and not isinstance(value, str):
                raise TypeError(f"{name} must be text or None")
        if not isinstance(self.evidence, tuple) or not all(isinstance(item, str) for item in self.evidence):
            raise TypeError("evidence must be a tuple of strings")
        if self.duration_ms is not None:
            value = self.duration_ms
            if type(value) not in (int, float) or value < 0 or not math.isfinite(value):
                raise ValueError("duration_ms must be finite and nonnegative")
