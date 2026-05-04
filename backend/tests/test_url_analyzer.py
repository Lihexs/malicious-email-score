from app.analysis.analyzers.links import LinkAnalyzer, LinkCandidate, unwrap_tracking_url
from app.analysis.utils.domains import registered_domain


def test_registered_domain_uses_public_suffix_list() -> None:
    assert registered_domain("login.example.co.uk") == "example.co.uk"


def test_tracking_url_unwrap() -> None:
    url = "https://mailer.example/click?url=https%3A%2F%2Ftarget.example%2Flogin"
    assert unwrap_tracking_url(url) == "https://target.example/login"


def test_primary_link_domain_mismatch_scores_high_signal() -> None:
    links = [
        LinkCandidate(
            url="https://evil.example.ru/login",
            text="Verify account",
            role="primary",
            source="html",
        )
    ]

    result = LinkAnalyzer(known_bad_domains=set()).analyze(
        links,
        sender_domain="paypal.com",
    )

    assert result.primary_external_domain is True
    assert result.score >= 12
    assert any(item.type == "primary_link_domain_mismatch" for item in result.evidence)


def test_known_bad_domain_is_a_url_reputation_signal() -> None:
    links = [
        LinkCandidate(url="https://bad.example/login", text="Login", role="primary", source="html")
    ]

    result = LinkAnalyzer(known_bad_domains={"bad.example"}).analyze(
        links,
        sender_domain="example.com",
    )

    evidence = [item for item in result.evidence if item.type == "known_bad_domain"]
    assert result.score == 40
    assert evidence
    assert evidence[0].category == "url_reputation"


def test_duplicate_link_signals_do_not_over_inflate_score() -> None:
    links = [
        LinkCandidate(
            url="https://evil.example.ru/login",
            text="Verify account",
            role="primary",
            source="html",
        ),
        LinkCandidate(
            url="https://evil.example.ru/verify",
            text="Confirm account",
            role="primary",
            source="html",
        ),
    ]

    result = LinkAnalyzer(known_bad_domains=set()).analyze(
        links,
        sender_domain="paypal.com",
    )

    mismatch_evidence = [
        item for item in result.evidence if item.type == "primary_link_domain_mismatch"
    ]
    suspicious_path_evidence = [
        item for item in result.evidence if item.type == "suspicious_path_keyword"
    ]
    assert result.score == 15
    assert len(mismatch_evidence) == 1
    assert len(suspicious_path_evidence) == 1
