import pytest

from app.analysis.service import EmailAnalysisService
from app.api.schemas import AnalyzeRequest
from app.core.config import Settings


@pytest.mark.asyncio
async def test_sender_failure_and_external_primary_link_sets_minimum_score() -> None:
    service = EmailAnalysisService(Settings(link_journey_enabled=False))
    request = AnalyzeRequest(
        message_id="demo",
        subject="Verify your account",
        from_address="PayPal <security@paypal.com>",
        headers={"Authentication-Results": "spf=fail dkim=fail dmarc=fail"},
        html_body='<a href="https://paypal-login.example.ru/login">Verify account</a>',
    )

    result = await service.analyze(request)

    assert result.score >= 75
    assert result.verdict in {"likely_malicious", "malicious"}


@pytest.mark.asyncio
async def test_text_only_suspicion_is_capped() -> None:
    service = EmailAnalysisService(Settings(link_journey_enabled=False))
    request = AnalyzeRequest(
        message_id="demo",
        subject="Urgent verify your account immediately",
        from_address="Security <security@example.com>",
        text_body="Your account will be closed. Login now and verify your account immediately.",
    )

    result = await service.analyze(request)

    assert result.score <= 55
    assert result.breakdown["text_signals"] > 0


@pytest.mark.asyncio
async def test_dangerous_attachment_sets_high_score() -> None:
    service = EmailAnalysisService(Settings(link_journey_enabled=False))
    request = AnalyzeRequest(
        message_id="demo",
        from_address="Billing <billing@example.com>",
        attachments=[
            {
                "filename": "invoice.pdf.exe",
                "mime_type": "application/octet-stream",
                "size": 1000,
            }
        ],
    )

    result = await service.analyze(request)

    assert result.score >= 85
    assert result.verdict == "malicious"
