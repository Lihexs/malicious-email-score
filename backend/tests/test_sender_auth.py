from app.analysis.analyzers.sender_auth import SenderAuthAnalyzer, parse_authentication_results
from app.api.schemas import AnalyzeRequest


def test_parse_authentication_results() -> None:
    result = parse_authentication_results(
        {
            "Authentication-Results": (
                "mx.google.com; spf=fail smtp.mailfrom=x; dkim=pass header.d=x; dmarc=fail"
            )
        }
    )

    assert result == {"spf": "fail", "dkim": "pass", "dmarc": "fail"}


def test_sender_auth_scores_failures_and_reply_to_mismatch() -> None:
    request = AnalyzeRequest(
        message_id="1",
        from_address="Example <security@example.com>",
        reply_to_address="support@example.ru",
        headers={"Authentication-Results": "spf=fail dkim=fail dmarc=fail"},
    )

    result = SenderAuthAnalyzer().analyze(request)

    assert result.failed_auth is True
    assert result.from_domain == "example.com"
    assert result.reply_to_domain == "example.ru"
    assert result.score == 25
