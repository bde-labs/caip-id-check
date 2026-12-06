from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Optional


@dataclass
class Finding:
    severity: str
    code: str
    message: str
    field: Optional[str] = None


@dataclass
class Entry:
    index: int
    raw: str
    kind: str = 'invalid'
    valid: bool = True
    components: dict[str, Any] = field(default_factory=dict)
    migrated: Optional[str] = None
    expected_checksum: Optional[str] = None
    first_index: Optional[int] = None
    findings: list[Finding] = field(default_factory=list)

    def add(self, severity: str, code: str, message: str, field_name: Optional[str] = None) -> None:
        self.findings.append(Finding(severity, code, message, field_name))
        if severity == 'error':
            self.valid = False

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
