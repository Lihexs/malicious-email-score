import httpx

from app.analysis.link_analysis.crawler import (
    CrawlResult,
    LinkCrawler,
    clear_client_cookies,
    crawl_link,
    domain_for_url,
    is_https_to_http,
    is_redirect_response,
    normalize_redirect_url,
    read_limited_html,
)
from app.analysis.link_analysis.html_signals import (
    HtmlSignalExtractor,
    extract_html_signals,
    has_password_input,
)
from app.analysis.link_analysis.journey_rules import (
    evidence_for_journey,
    finding_for_journey,
    journey_details,
)
from app.analysis.link_analysis.models import LinkCandidate, LinkRole
from app.analysis.link_analysis.safety import (
    FetchBlocked,
    assert_fetchable_url,
    assert_public_dns_resolution,
    is_blocked_host,
    is_blocked_ip,
)
from app.analysis.models import AnalyzerResult
from app.analysis.scoring import URL_JOURNEY_ANALYSIS_CAP
from app.api.schemas import LinkJourney

LinkJourneyAnalysis = AnalyzerResult


class LinkJourneyAnalyzer:
    def __init__(
        self,
        *,
        enabled: bool = True,
        max_primary_links: int = 3,
        max_redirects: int = 5,
        max_html_bytes: int = 200_000,
        timeout_seconds: float = 3.0,
        client: httpx.AsyncClient | None = None,
        resolve_hosts: bool = True,
    ) -> None:
        self.enabled = enabled
        self.max_primary_links = max_primary_links
        self.max_redirects = max_redirects
        self.max_html_bytes = max_html_bytes
        self.timeout_seconds = timeout_seconds
        self.client = client
        self.resolve_hosts = resolve_hosts
        self.html_signal_extractor = HtmlSignalExtractor()

    async def analyze(
        self,
        links: list[LinkCandidate],
        sender_domain: str | None,
    ) -> AnalyzerResult:
        if not self.enabled:
            return empty_result()

        selected_links = [link for link in links if is_primary_link(link)][: self.max_primary_links]
        if not selected_links:
            return empty_result()

        owns_client = self.client is None
        client = self.client or httpx.AsyncClient(
            follow_redirects=False,
            timeout=httpx.Timeout(self.timeout_seconds),
        )
        crawler = LinkCrawler(
            client=client,
            max_redirects=self.max_redirects,
            max_html_bytes=self.max_html_bytes,
            timeout_seconds=self.timeout_seconds,
            resolve_hosts=self.resolve_hosts,
        )

        try:
            journeys = []
            evidence = []
            score = 0
            primary_external_domain = False

            for link in selected_links:
                journey = await self.analyze_one(
                    link=link,
                    sender_domain=sender_domain,
                    crawler=crawler,
                )
                journeys.append(journey)

                journey_evidence = evidence_for_journey(journey)
                evidence.extend(journey_evidence)
                score += sum(item.points for item in journey_evidence)

                if journey.final_domain_differs_from_sender:
                    primary_external_domain = True

            return AnalyzerResult(
                score=min(score, URL_JOURNEY_ANALYSIS_CAP),
                evidence=evidence,
                journeys=journeys,
                primary_external_domain=primary_external_domain,
            )
        finally:
            if owns_client:
                await client.aclose()

    async def analyze_one(
        self,
        *,
        link: LinkCandidate,
        sender_domain: str | None,
        crawler: LinkCrawler,
    ) -> LinkJourney:
        original_domain = domain_for_url(link.url)

        try:
            crawl = await crawler.crawl(link.url)
        except (FetchBlocked, httpx.HTTPError):
            crawl = CrawlResult(
                hops=[],
                final_url=link.url,
                final_domain=original_domain,
                https_to_http=False,
                html="",
            )

        html_signals = self.html_signal_extractor.extract(crawl.html, crawl.final_domain)
        journey = LinkJourney(
            original_url=link.url,
            original_domain=original_domain,
            sender_domain=sender_domain,
            hops=crawl.hops,
            final_url=crawl.final_url,
            final_domain=crawl.final_domain,
            final_domain_differs_from_original=domains_differ(crawl.final_domain, original_domain),
            final_domain_differs_from_sender=domains_differ(crawl.final_domain, sender_domain),
            https_to_http=crawl.https_to_http,
            password_form_detected=html_signals.password_form_detected,
            mentioned_brands=html_signals.mentioned_brands,
            brand_domain_mismatches=html_signals.brand_domain_mismatches,
            anti_bot_signals=html_signals.anti_bot_signals,
        )
        journey.finding = finding_for_journey(journey)
        return journey


def empty_result() -> AnalyzerResult:
    return AnalyzerResult(
        score=0,
        evidence=[],
        journeys=[],
        primary_external_domain=False,
    )


def is_primary_link(link: LinkCandidate) -> bool:
    return link.role == LinkRole.PRIMARY or link.role == LinkRole.PRIMARY.value


async def analyze_link_journeys(
    links: list[LinkCandidate],
    sender_domain: str | None,
    *,
    enabled: bool = True,
    max_primary_links: int = 3,
    max_redirects: int = 5,
    max_html_bytes: int = 200_000,
    timeout_seconds: float = 3.0,
    client: httpx.AsyncClient | None = None,
    resolve_hosts: bool = True,
) -> AnalyzerResult:
    analyzer = LinkJourneyAnalyzer(
        enabled=enabled,
        max_primary_links=max_primary_links,
        max_redirects=max_redirects,
        max_html_bytes=max_html_bytes,
        timeout_seconds=timeout_seconds,
        client=client,
        resolve_hosts=resolve_hosts,
    )
    return await analyzer.analyze(links=links, sender_domain=sender_domain)


async def analyze_single_link_journey(
    link: LinkCandidate,
    sender_domain: str | None,
    max_redirects: int,
    max_html_bytes: int,
    timeout_seconds: float,
    client: httpx.AsyncClient,
    resolve_hosts: bool,
) -> LinkJourney:
    crawler = LinkCrawler(
        client=client,
        max_redirects=max_redirects,
        max_html_bytes=max_html_bytes,
        timeout_seconds=timeout_seconds,
        resolve_hosts=resolve_hosts,
    )
    return await LinkJourneyAnalyzer(
        max_redirects=max_redirects,
        max_html_bytes=max_html_bytes,
        timeout_seconds=timeout_seconds,
        client=client,
        resolve_hosts=resolve_hosts,
    ).analyze_one(link=link, sender_domain=sender_domain, crawler=crawler)


def domains_differ(left: str | None, right: str | None) -> bool:
    return bool(left and right and left != right)


__all__ = [
    "FetchBlocked",
    "LinkJourneyAnalysis",
    "LinkJourneyAnalyzer",
    "analyze_link_journeys",
    "analyze_single_link_journey",
    "assert_fetchable_url",
    "assert_public_dns_resolution",
    "clear_client_cookies",
    "crawl_link",
    "domain_for_url",
    "domains_differ",
    "evidence_for_journey",
    "extract_html_signals",
    "finding_for_journey",
    "has_password_input",
    "is_blocked_host",
    "is_blocked_ip",
    "is_https_to_http",
    "is_redirect_response",
    "journey_details",
    "normalize_redirect_url",
    "read_limited_html",
]
