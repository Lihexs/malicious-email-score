from dataclasses import dataclass, field

from app.api.schemas import Evidence, LinkJourney


@dataclass(frozen=True)
class AnalyzerResult:
    score: int
    evidence: list[Evidence]
    failed_auth: bool = False
    dangerous_attachment: bool = False
    primary_external_domain: bool = False
    from_domain: str | None = None
    reply_to_domain: str | None = None
    auth_results: dict[str, str] = field(default_factory=dict)
    domains: set[str] = field(default_factory=set)
    journeys: list[LinkJourney] = field(default_factory=list)
