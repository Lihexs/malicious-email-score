from typing import Any

from pydantic import BaseModel, Field, field_validator

from app.analysis.enums import Confidence, Severity, Verdict


class AttachmentMeta(BaseModel):
    filename: str
    mime_type: str | None = None
    size: int = 0

    @field_validator("size")
    @classmethod
    def size_must_be_non_negative(cls, value: int) -> int:
        if value < 0:
            raise ValueError("attachment size cannot be negative")
        return value


class AnalyzeRequest(BaseModel):
    message_id: str
    subject: str | None = None
    from_address: str
    reply_to_address: str | None = None
    date: str | None = None
    headers: dict[str, str] = Field(default_factory=dict)
    text_body: str | None = None
    html_body: str | None = None
    attachments: list[AttachmentMeta] = Field(default_factory=list)


class Evidence(BaseModel):
    category: str
    type: str
    severity: Severity
    message: str
    points: int = 0
    details: dict[str, Any] = Field(default_factory=dict)


class LinkJourneyHop(BaseModel):
    url: str
    domain: str | None = None
    status_code: int | None = None


class LinkJourney(BaseModel):
    original_url: str
    original_domain: str | None = None
    sender_domain: str | None = None
    hops: list[LinkJourneyHop] = Field(default_factory=list)
    final_url: str
    final_domain: str | None = None
    final_domain_differs_from_original: bool = False
    final_domain_differs_from_sender: bool = False
    https_to_http: bool = False
    password_form_detected: bool = False
    mentioned_brands: list[str] = Field(default_factory=list)
    brand_domain_mismatches: list[str] = Field(default_factory=list)
    anti_bot_signals: list[str] = Field(default_factory=list)
    finding: str | None = None


class AnalyzeResponse(BaseModel):
    analysis_id: str
    score: int = Field(ge=0, le=100)
    verdict: Verdict
    confidence: Confidence
    summary: str
    top_reasons: list[str]
    breakdown: dict[str, int]
    evidence: list[Evidence]
    link_journeys: list[LinkJourney] = Field(default_factory=list)
