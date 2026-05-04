from app.analysis.utils.domains import email_domain, registered_domain


def test_email_domain_extracts_domain_from_display_address() -> None:
    assert email_domain("Example Security <security@mail.example.com>") == "mail.example.com"


def test_email_domain_returns_none_for_invalid_address() -> None:
    assert email_domain("not-an-email") is None


def test_registered_domain_uses_public_suffix_list() -> None:
    assert registered_domain("login.example.co.uk") == "example.co.uk"
