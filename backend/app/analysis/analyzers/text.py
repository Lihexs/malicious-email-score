from app.analysis.enums import EvidenceCategory, Severity
from app.analysis.evidence import EvidenceBuilder
from app.analysis.models import AnalyzerResult
from app.analysis.scoring import TEXT_SIGNALS_CAP
from app.api.schemas import AnalyzeRequest, Evidence

KEYWORD_WEIGHTS = {
    "urgent": 3,
    "immediately": 3,
    "suspended": 4,
    "verify your account": 5,
    "reset your password": 4,
    "password": 3,
    "login": 2,
    "payment failed": 4,
    "invoice": 2,
    "wire transfer": 4,
    "gift card": 5,
    "account will be closed": 5,
}
EVIDENCE = EvidenceBuilder(EvidenceCategory.TEXT_SIGNALS)


TextAnalysis = AnalyzerResult


class TextAnalyzer:
    def __init__(self, max_chars: int) -> None:
        self.max_chars = max_chars

    def analyze(self, request: AnalyzeRequest) -> AnalyzerResult:
        text = f"{request.subject or ''}\n{request.text_body or ''}"[: self.max_chars].lower()
        score = 0
        evidence: list[Evidence] = []

        for keyword, points in KEYWORD_WEIGHTS.items():
            if keyword in text:
                score += points
                severity = Severity.LOW if points <= 3 else Severity.MEDIUM
                evidence.append(
                    EVIDENCE.create(
                        signal_type="phishing_language",
                        severity=severity,
                        points=points,
                        message=f"Email text contains phishing-pressure language: '{keyword}'.",
                        details={"keyword": keyword},
                    )
                )

        return AnalyzerResult(score=min(score, TEXT_SIGNALS_CAP), evidence=evidence[:5])


def analyze_text(request: AnalyzeRequest, max_chars: int) -> AnalyzerResult:
    return TextAnalyzer(max_chars=max_chars).analyze(request)
