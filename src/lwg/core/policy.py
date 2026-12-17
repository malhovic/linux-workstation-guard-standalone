# SPDX-License-Identifier: MPL-2.0
"""Pure policy evaluation. Decisions do not authorize system operations."""
from dataclasses import dataclass
from enum import Enum
from .result import CheckResult, Status


class PolicyMode(str, Enum):
    OFF = "off"
    WARN = "warn"
    ENFORCE = "enforce"


class Decision(str, Enum):
    IGNORE = "ignore"
    ALLOW = "allow"
    ADVISORY = "advisory"
    NOT_APPLICABLE = "not_applicable"
    BLOCK = "block"


@dataclass(frozen=True, slots=True)
class PolicyEvaluation:
    result: CheckResult
    mode: PolicyMode
    decision: Decision

    @property
    def blocking(self) -> bool:
        return self.decision is Decision.BLOCK


def evaluate(result: CheckResult, mode: PolicyMode, *, allow_warning: bool = False) -> PolicyEvaluation:
    if not isinstance(result, CheckResult):
        raise TypeError("result must be a CheckResult")
    if not isinstance(mode, PolicyMode):
        raise TypeError("mode must be a PolicyMode")
    if mode is PolicyMode.OFF:
        decision = Decision.IGNORE
    elif result.status is Status.SKIP:
        decision = Decision.NOT_APPLICABLE
    elif result.status is Status.PASS or (result.status is Status.WARN and allow_warning):
        decision = Decision.ALLOW
    elif mode is PolicyMode.ENFORCE and result.status in (Status.FAIL, Status.UNKNOWN):
        decision = Decision.BLOCK
    else:
        decision = Decision.ADVISORY
    return PolicyEvaluation(result, mode, decision)
