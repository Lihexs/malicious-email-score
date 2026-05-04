from email.utils import parseaddr

import tldextract


def email_domain(value: str | None) -> str | None:
    if not value:
        return None

    _, address = parseaddr(value)
    if "@" not in address:
        return None

    return address.rsplit("@", 1)[1].lower()


def registered_domain(value: str | None) -> str | None:
    if not value:
        return None

    extracted = tldextract.extract(value)
    if not extracted.domain or not extracted.suffix:
        return value.lower()

    return f"{extracted.domain}.{extracted.suffix}".lower()
