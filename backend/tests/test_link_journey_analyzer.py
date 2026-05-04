import httpx
import pytest

from app.analysis.analyzers.link_journey import LinkJourneyAnalyzer
from app.analysis.analyzers.links import LinkCandidate


def primary_link(url: str) -> LinkCandidate:
    return LinkCandidate(url=url, text="Verify account", role="primary", source="html")


def secondary_link(url: str) -> LinkCandidate:
    return LinkCandidate(url=url, text="Privacy policy", role="secondary", source="html")


@pytest.mark.asyncio
async def test_secondary_links_are_never_fetched() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise AssertionError(f"Unexpected fetch: {request.url}")

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        result = await LinkJourneyAnalyzer(
            client=client,
            resolve_hosts=False,
        ).analyze([secondary_link("https://example.com/privacy")], sender_domain="example.com")

    assert result.journeys == []
    assert result.score == 0


@pytest.mark.asyncio
async def test_only_first_three_primary_links_are_fetched() -> None:
    requested_urls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requested_urls.append(str(request.url))
        return httpx.Response(200, content="<html></html>", request=request)

    links = [primary_link(f"https://link-{index}.example/login") for index in range(5)]

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        result = await LinkJourneyAnalyzer(
            client=client,
            resolve_hosts=False,
        ).analyze(links, sender_domain="example.com")

    assert requested_urls == [
        "https://link-0.example/login",
        "https://link-1.example/login",
        "https://link-2.example/login",
    ]
    assert len(result.journeys) == 3


@pytest.mark.asyncio
async def test_redirect_chain_records_original_intermediate_and_final_domains() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if str(request.url) == "https://bit.ly/start":
            return httpx.Response(
                302,
                headers={"Location": "https://secure-login-paypal.example.ru/login"},
                request=request,
            )

        return httpx.Response(
            200,
            content="<html><body>PayPal login<input type='password'></body></html>",
            request=request,
        )

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        result = await LinkJourneyAnalyzer(
            client=client,
            resolve_hosts=False,
        ).analyze([primary_link("https://bit.ly/start")], sender_domain="paypal.com")

    journey = result.journeys[0]
    assert [hop.domain for hop in journey.hops] == ["bit.ly", "example.ru"]
    assert [hop.status_code for hop in journey.hops] == [302, 200]
    assert journey.final_url == "https://secure-login-paypal.example.ru/login"
    assert journey.final_domain == "example.ru"
    assert journey.password_form_detected is True


@pytest.mark.asyncio
async def test_redirect_limit_stops_after_five_jumps() -> None:
    requested_urls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requested_urls.append(str(request.url))
        path_number = int(request.url.path.strip("/"))
        return httpx.Response(
            302,
            headers={"Location": f"https://chain.example/{path_number + 1}"},
            request=request,
        )

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        result = await LinkJourneyAnalyzer(
            max_redirects=5,
            client=client,
            resolve_hosts=False,
        ).analyze([primary_link("https://chain.example/0")], sender_domain="chain.example")

    journey = result.journeys[0]
    assert len(requested_urls) == 6
    assert journey.final_url == "https://chain.example/5"
    assert [hop.status_code for hop in journey.hops] == [302, 302, 302, 302, 302, 302]


@pytest.mark.asyncio
async def test_https_to_http_redirect_creates_evidence() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if str(request.url) == "https://secure.example/start":
            return httpx.Response(
                302,
                headers={"Location": "http://secure.example/login"},
                request=request,
            )

        return httpx.Response(200, content="<html></html>", request=request)

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        result = await LinkJourneyAnalyzer(
            client=client,
            resolve_hosts=False,
        ).analyze([primary_link("https://secure.example/start")], sender_domain="secure.example")

    assert result.journeys[0].https_to_http is True
    assert any(item.type == "https_to_http_redirect" for item in result.evidence)


@pytest.mark.asyncio
async def test_final_domain_mismatch_creates_evidence_and_external_primary_flag() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if str(request.url) == "https://bit.ly/start":
            return httpx.Response(
                302,
                headers={"Location": "https://secure-login-paypal.example.ru/login"},
                request=request,
            )

        return httpx.Response(200, content="<html></html>", request=request)

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        result = await LinkJourneyAnalyzer(
            client=client,
            resolve_hosts=False,
        ).analyze([primary_link("https://bit.ly/start")], sender_domain="paypal.com")

    assert result.journeys[0].final_domain_differs_from_original is True
    assert result.journeys[0].final_domain_differs_from_sender is True
    assert result.primary_external_domain is True
    assert any(item.type == "primary_link_final_domain_mismatch" for item in result.evidence)


@pytest.mark.asyncio
async def test_only_first_200kb_of_final_html_is_analyzed() -> None:
    body = (b"A" * 200_000) + b'<input type="password">'

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=body, request=request)

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        result = await LinkJourneyAnalyzer(
            max_html_bytes=200_000,
            client=client,
            resolve_hosts=False,
        ).analyze([primary_link("https://example.com/login")], sender_domain="example.com")

    assert result.journeys[0].password_form_detected is False
    assert not any(item.type == "password_form_on_final_page" for item in result.evidence)


@pytest.mark.asyncio
async def test_password_form_is_detected_on_final_page() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            content="<html><form><input type='password'></form></html>",
            request=request,
        )

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        result = await LinkJourneyAnalyzer(
            client=client,
            resolve_hosts=False,
        ).analyze([primary_link("https://example.com/login")], sender_domain="example.com")

    assert result.journeys[0].password_form_detected is True
    assert any(item.type == "password_form_on_final_page" for item in result.evidence)


@pytest.mark.asyncio
async def test_brand_mention_on_unrelated_domain_creates_evidence_and_finding() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            content="<html><body>PayPal secure login<input type='password'></body></html>",
            request=request,
        )

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        result = await LinkJourneyAnalyzer(
            client=client,
            resolve_hosts=False,
        ).analyze(
            [primary_link("https://secure-login-paypal.example.ru/login")],
            sender_domain="paypal.com",
        )

    journey = result.journeys[0]
    assert journey.mentioned_brands == ["PayPal"]
    assert journey.brand_domain_mismatches == ["PayPal"]
    assert journey.finding
    assert "PayPal" in journey.finding
    assert "password" in journey.finding
    assert any(item.type == "brand_on_unrelated_domain" for item in result.evidence)


@pytest.mark.asyncio
async def test_captcha_and_cloudflare_are_weak_signals_only() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            content="<html><body>Cloudflare CAPTCHA checking your browser</body></html>",
            request=request,
        )

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        result = await LinkJourneyAnalyzer(
            client=client,
            resolve_hosts=False,
        ).analyze([primary_link("https://example.com/check")], sender_domain="example.com")

    assert result.score == 2
    assert result.evidence[0].type == "anti_bot_page"
    assert result.evidence[0].severity == "low"
