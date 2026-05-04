import re

from app.analysis.enums import EvidenceCategory, Severity
from app.analysis.evidence import EvidenceBuilder
from app.analysis.models import AnalyzerResult
from app.analysis.scoring import SENDER_AUTHENTICATION_CAP
from app.analysis.utils.domains import email_domain, registered_domain
from app.api.schemas import AnalyzeRequest

AUTH_RESULT_PATTERN = re.compile(r"\b(spf|dkim|dmarc)=([a-zA-Z0-9_.-]+)", re.IGNORECASE)
AUTH_FAILURE_RESULTS = {"fail", "softfail", "permerror", "temperror"}
AUTH_WEAK_RESULTS = {"neutral", "none"}
AUTH_MECHANISMS = ("spf", "dkim", "dmarc")
EVIDENCE = EvidenceBuilder(EvidenceCategory.SENDER_AUTHENTICATION)


SenderAnalysis = AnalyzerResult


class SenderAuthAnalyzer:
    def analyze(self, request: AnalyzeRequest) -> AnalyzerResult:
        evidence = []
        from_domain = registered_domain(email_domain(request.from_address))
        reply_to_domain = registered_domain(email_domain(request.reply_to_address))
        auth_results = parse_authentication_results(request.headers)
        score = 0

        for mechanism in AUTH_MECHANISMS:
            result = auth_results.get(mechanism)
            if result in AUTH_FAILURE_RESULTS:
                points = 7 if mechanism == "spf" else 8
                score += points
                evidence.append(
                    EVIDENCE.create(
                        signal_type=f"{mechanism}_failed",
                        severity=Severity.HIGH,
                        points=points,
                        message=f"{mechanism.upper()} reported {result}.",
                        details={"mechanism": mechanism, "result": result},
                    )
                )
            elif result in AUTH_WEAK_RESULTS:
                score += 3
                evidence.append(
                    EVIDENCE.create(
                        signal_type=f"{mechanism}_weak",
                        severity=Severity.MEDIUM,
                        points=3,
                        message=f"{mechanism.upper()} result is {result}.",
                        details={"mechanism": mechanism, "result": result},
                    )
                )

        if reply_to_domain and from_domain and reply_to_domain != from_domain:
            score += 6
            evidence.append(
                EVIDENCE.create(
                    signal_type="reply_to_mismatch",
                    severity=Severity.MEDIUM,
                    points=6,
                    message="Reply-To domain differs from the From domain.",
                    details={"from_domain": from_domain, "reply_to_domain": reply_to_domain},
                )
            )

        failed_auth = any(
            auth_results.get(item) in AUTH_FAILURE_RESULTS for item in AUTH_MECHANISMS
        )
        return AnalyzerResult(
            score=min(score, SENDER_AUTHENTICATION_CAP),
            evidence=evidence,
            from_domain=from_domain,
            reply_to_domain=reply_to_domain,
            auth_results=auth_results,
            failed_auth=failed_auth,
        )


def analyze_sender(request: AnalyzeRequest) -> AnalyzerResult:
    return SenderAuthAnalyzer().analyze(request)


def parse_authentication_results(headers: dict[str, str]) -> dict[str, str]:
    value = ""
    for key, header_value in headers.items():
        if key.lower() == "authentication-results":
            value = header_value
            break

    results: dict[str, str] = {}
    for mechanism, result in AUTH_RESULT_PATTERN.findall(value):
        results[mechanism.lower()] = result.lower()

    return results
