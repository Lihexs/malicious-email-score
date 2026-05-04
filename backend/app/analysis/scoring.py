from app.analysis.enums import Confidence, EvidenceCategory, Severity, Verdict
from app.api.schemas import Evidence

SENDER_AUTHENTICATION_CAP = 25
URL_REPUTATION_CAP = 65
URL_LINK_ANALYSIS_CAP = 40
URL_JOURNEY_ANALYSIS_CAP = 45
TEXT_SIGNALS_CAP = 15
ATTACHMENTS_CAP = 40


def apply_score_rules(
    breakdown: dict[str, int],
    sender_failed: bool,
    primary_external_domain: bool,
    dangerous_attachment: bool,
) -> int:
    score = min(100, sum(max(value, 0) for value in breakdown.values()))

    if dangerous_attachment:
        score = max(score, 85)
    if sender_failed and primary_external_domain:
        score = max(score, 75)

    text_key = EvidenceCategory.TEXT_SIGNALS.value
    non_text_score = sum(
        value for key, value in breakdown.items() if key != text_key
    )
    if non_text_score == 0 and breakdown.get(text_key, 0) > 0:
        score = min(score, 55)

    return min(100, score)


def verdict_for_score(score: int) -> Verdict:
    if score >= 85:
        return Verdict.MALICIOUS
    if score >= 60:
        return Verdict.LIKELY_MALICIOUS
    if score >= 30:
        return Verdict.SUSPICIOUS
    return Verdict.LIKELY_SAFE


def confidence_for_evidence(score: int, evidence: list[Evidence]) -> Confidence:
    high_signal_count = sum(
        1 for item in evidence if item.severity in {Severity.HIGH, Severity.CRITICAL}
    )
    if score >= 75 and high_signal_count >= 2:
        return Confidence.HIGH
    if score >= 30 or high_signal_count:
        return Confidence.MEDIUM
    return Confidence.LOW


def top_reasons(evidence: list[Evidence]) -> list[str]:
    severity_rank = {
        Severity.CRITICAL: 4,
        Severity.HIGH: 3,
        Severity.MEDIUM: 2,
        Severity.LOW: 1,
        Severity.INFO: 0,
    }
    positive_evidence = [item for item in evidence if item.points > 0]
    ranked = sorted(
        positive_evidence,
        key=lambda item: (severity_rank[item.severity], item.points),
        reverse=True,
    )
    return [item.message for item in ranked[:4]]


def summary_for_verdict(verdict: Verdict, reasons: list[str]) -> str:
    if verdict == Verdict.MALICIOUS:
        return "The email has strong indicators of malicious intent."
    if verdict == Verdict.LIKELY_MALICIOUS:
        return "The email has multiple phishing or malware indicators."
    if verdict == Verdict.SUSPICIOUS:
        return "The email has suspicious signals and should be reviewed carefully."
    if reasons:
        return "The email appears mostly safe, with minor signals worth checking."
    return "No strong malicious indicators were found."
