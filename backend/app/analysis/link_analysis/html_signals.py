import re
from dataclasses import dataclass

from bs4 import BeautifulSoup

BRAND_DOMAINS = {
    "PayPal": {"paypal.com"},
    "Microsoft": {"microsoft.com", "live.com", "office.com", "outlook.com"},
    "Google": {"google.com", "gmail.com"},
    "GitHub": {"github.com"},
}
ANTI_BOT_PATTERNS = {
    "CAPTCHA": re.compile(r"\b(?:captcha|recaptcha|hcaptcha)\b", re.IGNORECASE),
    "Cloudflare": re.compile(r"\b(?:cloudflare|cf-chl|turnstile)\b", re.IGNORECASE),
    "Browser check": re.compile(r"checking your browser|verify you are human", re.IGNORECASE),
}


@dataclass(frozen=True)
class HtmlSignals:
    password_form_detected: bool
    mentioned_brands: list[str]
    brand_domain_mismatches: list[str]
    anti_bot_signals: list[str]


class HtmlSignalExtractor:
    def extract(self, html: str, final_domain: str | None) -> HtmlSignals:
        if not html:
            return empty_html_signals()

        soup = BeautifulSoup(html, "lxml")
        visible_text = soup.get_text(" ", strip=True)
        text_lower = visible_text.lower()
        raw_lower = html.lower()
        mentioned_brands = [
            brand for brand in BRAND_DOMAINS if brand.lower() in text_lower
        ]
        brand_domain_mismatches = [
            brand
            for brand in mentioned_brands
            if final_domain and final_domain not in BRAND_DOMAINS[brand]
        ]
        anti_bot_signals = [
            label
            for label, pattern in ANTI_BOT_PATTERNS.items()
            if pattern.search(raw_lower) or pattern.search(text_lower)
        ]

        return HtmlSignals(
            password_form_detected=has_password_input(soup),
            mentioned_brands=mentioned_brands,
            brand_domain_mismatches=brand_domain_mismatches,
            anti_bot_signals=anti_bot_signals,
        )


def empty_html_signals() -> HtmlSignals:
    return HtmlSignals(
        password_form_detected=False,
        mentioned_brands=[],
        brand_domain_mismatches=[],
        anti_bot_signals=[],
    )


def has_password_input(soup: BeautifulSoup) -> bool:
    for input_tag in soup.find_all("input"):
        if str(input_tag.get("type", "")).lower() == "password":
            return True
    return False


def extract_html_signals(html: str, final_domain: str | None) -> dict[str, object]:
    signals = HtmlSignalExtractor().extract(html, final_domain)
    return {
        "password_form_detected": signals.password_form_detected,
        "mentioned_brands": signals.mentioned_brands,
        "brand_domain_mismatches": signals.brand_domain_mismatches,
        "anti_bot_signals": signals.anti_bot_signals,
    }
