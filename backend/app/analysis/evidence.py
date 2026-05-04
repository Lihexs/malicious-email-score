from dataclasses import dataclass
from typing import Any

from app.analysis.enums import EvidenceCategory, Severity
from app.api.schemas import Evidence


@dataclass(frozen=True)
class EvidenceBuilder:
    category: EvidenceCategory

    def create(
        self,
        *,
        signal_type: str,
        severity: Severity,
        points: int,
        message: str,
        details: dict[str, Any] | None = None,
    ) -> Evidence:
        return Evidence(
            category=self.category,
            type=signal_type,
            severity=severity,
            points=points,
            message=message,
            details=details or {},
        )
