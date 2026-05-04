import ipaddress
from typing import Any
from urllib.parse import parse_qs, unquote, urlparse

from app.analysis.enums import EvidenceCategory, Severity
from app.analysis.evidence import EvidenceBuilder
from app.analysis.link_analysis.extraction import (
    LinkExtractor,
    classify_link,
    dedupe_links,
    extract_links,
    normalize_text,
    normalize_url,
)
from app.analysis.link_analysis.models import LinkCandidate, LinkRole, LinkSource
from app.analysis.models import AnalyzerResult
from app.analysis.scoring import URL_LINK_ANALYSIS_CAP
from app.analysis.utils.domains import registered_domain
from app.api.schemas import Evidence

SUSPICIOUS_PATH_KEYWORDS = {
    "login",
    "verify",
    "update",
    "secure",
    "password",
    "wallet",
    "invoice",
    "confirm",
}
URL_SHORTENERS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "ow.ly",
    "is.gd",
    "buff.ly",
    "cutt.ly",
}
TRACKING_PARAMS = (
    "url",
    "u",
    "target",
    "redirect",
    "redirect_url",
    "destination",
    "dest",
    "continue",
)
EVIDENCE = EvidenceBuilder(EvidenceCategory.URL_REPUTATION)

LinkAnalysis = AnalyzerResult


class LinkAnalyzer:
    def __init__(self, known_bad_domains: set[str]) -> None:
        self.known_bad_domains = known_bad_domains

    def analyze(
        self,
        links: list[LinkCandidate],
        sender_domain: str | None,
    ) -> AnalyzerResult:
        evidence: list[Evidence] = []
        scored_signals: set[tuple[str, str]] = set()
        domains: set[str] = set()
        score = 0
        primary_external_domain = False

        if len(links) > 12:
            score += add_evidence_once(
                evidence=evidence,
                scored_signals=scored_signals,
                signal_type="many_links",
                unique_key="message",
                severity=Severity.LOW,
                points=4,
                message="The email contains an unusually large number of links.",
                details={"link_count": len(links)},
            )

        for link in links:
            parsed = urlparse(link.url)
            host = (parsed.hostname or "").lower()
            domain = registered_domain(host)
            if domain:
                domains.add(domain)

            if domain in self.known_bad_domains:
                score += add_evidence_once(
                    evidence=evidence,
                    scored_signals=scored_signals,
                    signal_type="known_bad_domain",
                    unique_key=domain,
                    severity=Severity.CRITICAL,
                    points=40,
                    message=(
                        "A linked domain appears in the configured threat-intelligence denylist."
                    ),
                    details={"domain": domain, "url": link.url},
                )

            if domain in URL_SHORTENERS:
                score += add_evidence_once(
                    evidence=evidence,
                    scored_signals=scored_signals,
                    signal_type="url_shortener",
                    unique_key=domain,
                    severity=Severity.MEDIUM,
                    points=8,
                    message="The email uses a URL shortener, hiding the final destination.",
                    details={"domain": domain, "url": link.url},
                )

            if is_ip_literal(host):
                score += add_evidence_once(
                    evidence=evidence,
                    scored_signals=scored_signals,
                    signal_type="ip_literal_url",
                    unique_key=host,
                    severity=Severity.HIGH,
                    points=10,
                    message="A link uses an IP address instead of a domain name.",
                    details={"host": host, "url": link.url},
                )

            if "@" in parsed.netloc:
                score += add_evidence_once(
                    evidence=evidence,
                    scored_signals=scored_signals,
                    signal_type="credential_confusion",
                    unique_key=host or parsed.netloc,
                    severity=Severity.HIGH,
                    points=10,
                    message=(
                        "A link contains '@' in the authority section, "
                        "which can hide the real host."
                    ),
                    details={"url": link.url},
                )

            if host.startswith("xn--") or ".xn--" in host:
                score += add_evidence_once(
                    evidence=evidence,
                    scored_signals=scored_signals,
                    signal_type="punycode_domain",
                    unique_key=host,
                    severity=Severity.MEDIUM,
                    points=8,
                    message="A link uses punycode, which may indicate a lookalike domain.",
                    details={"host": host, "url": link.url},
                )

            if any(keyword in parsed.path.lower() for keyword in SUSPICIOUS_PATH_KEYWORDS):
                score += add_evidence_once(
                    evidence=evidence,
                    scored_signals=scored_signals,
                    signal_type="suspicious_path_keyword",
                    unique_key=domain or host or link.url,
                    severity=Severity.LOW,
                    points=3,
                    message="A link path contains account-security language.",
                    details={"url": link.url},
                )

            unwrapped = unwrap_tracking_url(link.url)
            if unwrapped and unwrapped != link.url:
                unwrapped_domain = registered_domain(urlparse(unwrapped).hostname or "")
                wrapper_key = f"{domain}->{unwrapped_domain}"
                score += add_evidence_once(
                    evidence=evidence,
                    scored_signals=scored_signals,
                    signal_type="tracking_wrapper",
                    unique_key=wrapper_key,
                    severity=Severity.LOW,
                    points=3,
                    message="A link appears to wrap another destination URL.",
                    details={
                        "url": link.url,
                        "unwrapped_url": unwrapped,
                        "unwrapped_domain": unwrapped_domain,
                    },
                )

            if is_primary_link(link) and sender_domain and domain and domain != sender_domain:
                primary_external_domain = True
                score += add_evidence_once(
                    evidence=evidence,
                    scored_signals=scored_signals,
                    signal_type="primary_link_domain_mismatch",
                    unique_key=domain,
                    severity=Severity.HIGH,
                    points=12,
                    message=(
                        "The primary call-to-action link points to a domain "
                        "different from the sender."
                    ),
                    details={
                        "sender_domain": sender_domain,
                        "link_domain": domain,
                        "url": link.url,
                    },
                )

        return AnalyzerResult(
            score=min(score, URL_LINK_ANALYSIS_CAP),
            evidence=evidence,
            primary_external_domain=primary_external_domain,
            domains=domains,
        )


def add_evidence_once(
    *,
    evidence: list[Evidence],
    scored_signals: set[tuple[str, str]],
    signal_type: str,
    unique_key: str,
    severity: Severity,
    points: int,
    message: str,
    details: dict[str, Any],
) -> int:
    score_key = (signal_type, unique_key)
    if score_key in scored_signals:
        return 0

    scored_signals.add(score_key)
    evidence.append(
        EVIDENCE.create(
            signal_type=signal_type,
            severity=severity,
            points=points,
            message=message,
            details=details,
        )
    )
    return points


def analyze_links(
    links: list[LinkCandidate],
    sender_domain: str | None,
    known_bad_domains: set[str],
) -> AnalyzerResult:
    return LinkAnalyzer(known_bad_domains=known_bad_domains).analyze(
        links=links,
        sender_domain=sender_domain,
    )


def is_primary_link(link: LinkCandidate) -> bool:
    return link.role == LinkRole.PRIMARY or link.role == LinkRole.PRIMARY.value


def is_ip_literal(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return True


def unwrap_tracking_url(url: str) -> str | None:
    parsed = urlparse(url)
    params = parse_qs(parsed.query)
    for key in TRACKING_PARAMS:
        values = params.get(key)
        if not values:
            continue

        candidate = unquote(values[0])
        if candidate.startswith(("http://", "https://")):
            return candidate

    return None


__all__ = [
    "LinkAnalysis",
    "LinkAnalyzer",
    "LinkCandidate",
    "LinkExtractor",
    "LinkRole",
    "LinkSource",
    "analyze_links",
    "classify_link",
    "dedupe_links",
    "extract_links",
    "is_ip_literal",
    "is_primary_link",
    "normalize_text",
    "normalize_url",
    "unwrap_tracking_url",
]
