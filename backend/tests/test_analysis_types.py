from app.analysis.enums import EvidenceCategory, Severity, Verdict
from app.analysis.evidence import EvidenceBuilder
from app.api.schemas import AnalyzeResponse


def test_evidence_builder_creates_serializable_string_values() -> None:
    evidence = EvidenceBuilder(EvidenceCategory.URL_REPUTATION).create(
        signal_type="demo_signal",
        severity=Severity.HIGH,
        points=7,
        message="Demo evidence.",
        details={"domain": "example.com"},
    )

    payload = evidence.model_dump(mode="json")

    assert payload["category"] == "url_reputation"
    assert payload["severity"] == "high"
    assert payload["type"] == "demo_signal"


def test_response_enums_serialize_for_api_clients() -> None:
    response = AnalyzeResponse(
        analysis_id="demo",
        score=10,
        verdict=Verdict.LIKELY_SAFE,
        confidence="low",
        summary="No strong malicious indicators were found.",
        top_reasons=[],
        breakdown={"sender_authentication": 0},
        evidence=[],
    )

    assert response.model_dump(mode="json")["verdict"] == "likely_safe"
