"""Shared verdict type imported by every generated detector.

Kept deliberately tiny and stdlib-only so detectors have a near-zero
import surface. Mirrors autobouncer.verdict from the autobouncer
project — same shape so detectors can be ported without churn.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Optional


class Risk(str, Enum):
    BENIGN = "BENIGN"
    MALICIOUS = "MALICIOUS"
    UNKNOWN = "UNKNOWN"


@dataclass(frozen=True)
class Verdict:
    risk: Risk
    rule: str
    evidence: dict[str, Any] = field(default_factory=dict)
    message: str = ""
    incident: Optional[str] = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "risk": self.risk.value,
            "rule": self.rule,
            "evidence": dict(self.evidence),
            "message": self.message,
            "incident": self.incident,
        }
