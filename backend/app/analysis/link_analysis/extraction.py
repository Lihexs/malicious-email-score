import re
from html import unescape
from urllib.parse import urlparse

from bs4 import BeautifulSoup

from app.analysis.link_analysis.models import LinkCandidate, LinkRole, LinkSource
from app.api.schemas import AnalyzeRequest

URL_PATTERN = re.compile(r"https?://[^\s<>'\")]+", re.IGNORECASE)
PRIMARY_KEYWORDS = {
    "verify",
    "login",
    "sign in",
    "password",
    "reset",
    "pay",
    "payment",
    "invoice",
    "update",
    "secure",
    "account",
    "confirm",
}
SECONDARY_KEYWORDS = {
    "unsubscribe",
    "privacy",
    "terms",
    "help",
    "contact",
    "support",
    "facebook",
    "linkedin",
    "twitter",
    "x.com",
    "instagram",
}


class LinkExtractor:
    def __init__(self, max_links: int) -> None:
        self.max_links = max_links

    def extract(self, request: AnalyzeRequest) -> list[LinkCandidate]:
        links: list[LinkCandidate] = []

        if request.html_body:
            links.extend(extract_html_links(request.html_body))

        if request.text_body:
            links.extend(extract_text_links(request.text_body))

        return dedupe_links(links)[: self.max_links]


def extract_html_links(html_body: str) -> list[LinkCandidate]:
    soup = BeautifulSoup(html_body, "lxml")
    links: list[LinkCandidate] = []

    for anchor in soup.find_all("a", href=True):
        url = normalize_url(str(anchor["href"]))
        if not url:
            continue

        text = normalize_text(anchor.get_text(" ", strip=True))
        links.append(
            LinkCandidate(
                url=url,
                text=text,
                role=classify_link(url, text),
                source=LinkSource.HTML,
            )
        )

    return links


def extract_text_links(text_body: str) -> list[LinkCandidate]:
    links: list[LinkCandidate] = []

    for match in URL_PATTERN.findall(text_body):
        url = normalize_url(match)
        if not url:
            continue

        links.append(
            LinkCandidate(
                url=url,
                text="",
                role=classify_link(url, ""),
                source=LinkSource.TEXT,
            )
        )

    return links


def extract_links(request: AnalyzeRequest, max_links: int) -> list[LinkCandidate]:
    return LinkExtractor(max_links=max_links).extract(request)


def normalize_text(value: str) -> str:
    return unescape(value or "").strip().lower()


def normalize_url(value: str) -> str | None:
    value = unescape(value or "").strip()
    if not value:
        return None

    parsed = urlparse(value)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        return None

    return value


def classify_link(url: str, text: str) -> LinkRole:
    haystack = f"{url} {text}".lower()
    if any(keyword in haystack for keyword in SECONDARY_KEYWORDS):
        return LinkRole.SECONDARY
    if any(keyword in haystack for keyword in PRIMARY_KEYWORDS):
        return LinkRole.PRIMARY
    return LinkRole.SECONDARY


def dedupe_links(links: list[LinkCandidate]) -> list[LinkCandidate]:
    seen: set[str] = set()
    unique: list[LinkCandidate] = []
    for link in links:
        if link.url in seen:
            continue
        seen.add(link.url)
        unique.append(link)
    return unique
