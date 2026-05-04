from fastapi.testclient import TestClient

from app.analysis.service import EmailAnalysisService
from app.api.routes import get_analysis_service
from app.core.config import Settings
from app.main import app


def test_analyze_endpoint_accepts_clean_request_schema() -> None:
    app.dependency_overrides[get_analysis_service] = lambda: EmailAnalysisService(
        Settings(link_journey_enabled=False)
    )
    client = TestClient(app)

    try:
        response = client.post(
            "/v1/analyze",
            json={
                "message_id": "api-demo",
                "subject": "Action required: verify your account",
                "from_address": "PayPal Security <security@paypal.com>",
                "reply_to_address": "support@example.ru",
                "headers": {
                    "Authentication-Results": "mx.google.com; spf=fail dkim=fail dmarc=fail"
                },
                "text_body": "Your account will be suspended. Verify your account immediately.",
                "html_body": '<a href="https://paypal-login-secure.example.ru/login">Verify</a>',
                "attachments": [],
            },
        )
    finally:
        app.dependency_overrides.clear()

    assert response.status_code == 200
    body = response.json()
    assert body["score"] >= 75
    assert body["verdict"] in {"likely_malicious", "malicious"}
    assert set(body["breakdown"]) == {
        "sender_authentication",
        "url_reputation",
        "text_signals",
        "attachments",
    }
