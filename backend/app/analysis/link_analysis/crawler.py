from dataclasses import dataclass
from urllib.parse import urljoin, urlparse

import httpx

from app.analysis.link_analysis.safety import assert_fetchable_url
from app.analysis.utils.domains import registered_domain
from app.api.schemas import LinkJourneyHop

REDIRECT_STATUS_CODES = {301, 302, 303, 307, 308}
FETCH_HEADERS = {
    "User-Agent": "MaliciousEmailScorer/1.0 link-journey-check",
    "Accept": "text/html,application/xhtml+xml;q=0.9,*/*;q=0.1",
}


@dataclass(frozen=True)
class CrawlResult:
    hops: list[LinkJourneyHop]
    final_url: str
    final_domain: str | None
    https_to_http: bool
    html: str


class LinkCrawler:
    def __init__(
        self,
        *,
        client: httpx.AsyncClient,
        max_redirects: int,
        max_html_bytes: int,
        timeout_seconds: float,
        resolve_hosts: bool,
    ) -> None:
        self.client = client
        self.max_redirects = max_redirects
        self.max_html_bytes = max_html_bytes
        self.timeout_seconds = timeout_seconds
        self.resolve_hosts = resolve_hosts

    async def crawl(self, url: str) -> CrawlResult:
        current_url = url
        redirects_followed = 0
        https_to_http = False
        hops: list[LinkJourneyHop] = []
        html = ""

        while True:
            await assert_fetchable_url(current_url, self.resolve_hosts)
            clear_client_cookies(self.client)

            async with self.client.stream(
                "GET",
                current_url,
                headers=FETCH_HEADERS,
                follow_redirects=False,
                timeout=self.timeout_seconds,
            ) as response:
                response_url = str(response.url)
                hops.append(
                    LinkJourneyHop(
                        url=response_url,
                        domain=domain_for_url(response_url),
                        status_code=response.status_code,
                    )
                )

                if is_redirect_response(response) and response.headers.get("location"):
                    if redirects_followed >= self.max_redirects:
                        break

                    next_url = normalize_redirect_url(response_url, response.headers["location"])
                    if not next_url:
                        break

                    if is_https_to_http(response_url, next_url):
                        https_to_http = True

                    redirects_followed += 1
                    current_url = next_url
                    continue

                html = await read_limited_html(response, self.max_html_bytes)
                break

        clear_client_cookies(self.client)
        final_url = hops[-1].url if hops else current_url
        return CrawlResult(
            hops=hops,
            final_url=final_url,
            final_domain=domain_for_url(final_url),
            https_to_http=https_to_http,
            html=html,
        )


async def crawl_link(
    url: str,
    max_redirects: int,
    max_html_bytes: int,
    timeout_seconds: float,
    client: httpx.AsyncClient,
    resolve_hosts: bool,
) -> CrawlResult:
    crawler = LinkCrawler(
        client=client,
        max_redirects=max_redirects,
        max_html_bytes=max_html_bytes,
        timeout_seconds=timeout_seconds,
        resolve_hosts=resolve_hosts,
    )
    return await crawler.crawl(url)


def clear_client_cookies(client: httpx.AsyncClient) -> None:
    client.cookies.clear()


def is_redirect_response(response: httpx.Response) -> bool:
    return response.status_code in REDIRECT_STATUS_CODES


def normalize_redirect_url(base_url: str, location: str) -> str | None:
    next_url = urljoin(base_url, location)
    parsed = urlparse(next_url)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        return None
    return next_url


def is_https_to_http(previous_url: str, next_url: str) -> bool:
    return urlparse(previous_url).scheme == "https" and urlparse(next_url).scheme == "http"


async def read_limited_html(response: httpx.Response, max_html_bytes: int) -> str:
    content_type = response.headers.get("content-type", "").lower()
    if content_type and "html" not in content_type:
        return ""

    chunks: list[bytes] = []
    size = 0
    async for chunk in response.aiter_bytes():
        if not chunk:
            continue

        remaining = max_html_bytes - size
        if remaining <= 0:
            break

        chunks.append(chunk[:remaining])
        size += min(len(chunk), remaining)
        if size >= max_html_bytes:
            break

    return b"".join(chunks).decode(response.encoding or "utf-8", errors="replace")


def domain_for_url(url: str) -> str | None:
    return registered_domain(urlparse(url).hostname or "")
