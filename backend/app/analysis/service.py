from uuid import uuid4

from app.analysis.analyzers import (
    AttachmentAnalyzer,
    LinkAnalyzer,
    LinkJourneyAnalyzer,
    SenderAuthAnalyzer,
    TextAnalyzer,
)
from app.analysis.enums import EvidenceCategory
from app.analysis.link_analysis import LinkExtractor
from app.analysis.scoring import (
    URL_REPUTATION_CAP,
    apply_score_rules,
    confidence_for_evidence,
    summary_for_verdict,
    top_reasons,
    verdict_for_score,
)
from app.api.schemas import AnalyzeRequest, AnalyzeResponse, Evidence
from app.core.config import Settings


class EmailAnalysisService:
    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.sender_analyzer = SenderAuthAnalyzer()
        self.link_extractor = LinkExtractor(max_links=settings.max_links)
        self.link_analyzer = LinkAnalyzer(known_bad_domains=settings.known_bad_domains)
        self.text_analyzer = TextAnalyzer(max_chars=settings.max_email_body_chars)
        self.attachment_analyzer = AttachmentAnalyzer()

    async def analyze(self, request: AnalyzeRequest) -> AnalyzeResponse:
        link_candidates = self.link_extractor.extract(request)

        sender = self.sender_analyzer.analyze(request)
        links = self.link_analyzer.analyze(
            link_candidates,
            sender.from_domain,
        )
        link_journeys = await LinkJourneyAnalyzer(
            enabled=self.settings.link_journey_enabled,
            max_primary_links=self.settings.max_link_journeys,
            max_redirects=self.settings.max_link_redirects,
            max_html_bytes=self.settings.max_link_html_bytes,
            timeout_seconds=self.settings.link_request_timeout_seconds,
        ).analyze(link_candidates, sender.from_domain)
        text = self.text_analyzer.analyze(request)
        attachments = self.attachment_analyzer.analyze(request.attachments)

        breakdown = {
            EvidenceCategory.SENDER_AUTHENTICATION.value: sender.score,
            EvidenceCategory.URL_REPUTATION.value: min(
                URL_REPUTATION_CAP,
                links.score + link_journeys.score,
            ),
            EvidenceCategory.TEXT_SIGNALS.value: text.score,
            EvidenceCategory.ATTACHMENTS.value: attachments.score,
        }
        evidence: list[Evidence] = [
            *sender.evidence,
            *links.evidence,
            *link_journeys.evidence,
            *text.evidence,
            *attachments.evidence,
        ]

        score = apply_score_rules(
            breakdown=breakdown,
            sender_failed=sender.failed_auth,
            primary_external_domain=(
                links.primary_external_domain or link_journeys.primary_external_domain
            ),
            dangerous_attachment=attachments.dangerous_attachment,
        )
        verdict = verdict_for_score(score)
        reasons = top_reasons(evidence)

        return AnalyzeResponse(
            analysis_id=str(uuid4()),
            score=score,
            verdict=verdict,
            confidence=confidence_for_evidence(score, evidence),
            summary=summary_for_verdict(verdict, reasons),
            top_reasons=reasons,
            breakdown=breakdown,
            evidence=evidence,
            link_journeys=link_journeys.journeys,
        )
