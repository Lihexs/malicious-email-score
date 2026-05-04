from app.analysis.enums import EvidenceCategory, Severity
from app.analysis.evidence import EvidenceBuilder
from app.api.schemas import Evidence, LinkJourney

EVIDENCE = EvidenceBuilder(EvidenceCategory.URL_REPUTATION)


def evidence_for_journey(journey: LinkJourney) -> list[Evidence]:
    evidence: list[Evidence] = []

    if journey.final_domain and (
        journey.final_domain_differs_from_original or journey.final_domain_differs_from_sender
    ):
        evidence.append(
            EVIDENCE.create(
                signal_type="primary_link_final_domain_mismatch",
                severity=Severity.HIGH,
                points=12,
                message=(
                    "The primary link ends on a domain that differs from the sender "
                    "or original link."
                ),
                details=journey_details(journey),
            )
        )

    if journey.https_to_http:
        evidence.append(
            EVIDENCE.create(
                signal_type="https_to_http_redirect",
                severity=Severity.MEDIUM,
                points=8,
                message="A primary link redirects from HTTPS to HTTP.",
                details=journey_details(journey),
            )
        )

    if journey.password_form_detected:
        evidence.append(
            EVIDENCE.create(
                signal_type="password_form_on_final_page",
                severity=Severity.HIGH,
                points=12,
                message="The final page reached by a primary link contains a password form.",
                details=journey_details(journey),
            )
        )

    if journey.brand_domain_mismatches:
        evidence.append(
            EVIDENCE.create(
                signal_type="brand_on_unrelated_domain",
                severity=Severity.HIGH,
                points=15,
                message="The final page mentions a known brand on an unrelated domain.",
                details=journey_details(journey),
            )
        )

    if journey.anti_bot_signals:
        evidence.append(
            EVIDENCE.create(
                signal_type="anti_bot_page",
                severity=Severity.LOW,
                points=2,
                message=(
                    "The final page shows CAPTCHA or anti-bot protection; "
                    "this is only a weak signal."
                ),
                details=journey_details(journey),
            )
        )

    return evidence


def journey_details(journey: LinkJourney) -> dict[str, object]:
    return {
        "original_url": journey.original_url,
        "original_domain": journey.original_domain,
        "sender_domain": journey.sender_domain,
        "final_url": journey.final_url,
        "final_domain": journey.final_domain,
        "hops": [hop.model_dump() for hop in journey.hops],
        "mentioned_brands": journey.mentioned_brands,
        "brand_domain_mismatches": journey.brand_domain_mismatches,
        "anti_bot_signals": journey.anti_bot_signals,
    }


def finding_for_journey(journey: LinkJourney) -> str | None:
    if journey.brand_domain_mismatches and journey.password_form_detected:
        brands = ", ".join(journey.brand_domain_mismatches)
        return (
            f"The final page mentions {brands}, but the primary action link ends on "
            f"{journey.final_domain} and asks for a password."
        )

    if journey.final_domain_differs_from_sender and journey.password_form_detected:
        return (
            f"The primary action link ends on {journey.final_domain}, not "
            f"{journey.sender_domain}, and asks for a password."
        )

    if journey.brand_domain_mismatches:
        brands = ", ".join(journey.brand_domain_mismatches)
        return f"The final page mentions {brands}, but it is hosted on {journey.final_domain}."

    if journey.final_domain_differs_from_original:
        return (
            f"The primary action link redirects from {journey.original_domain} "
            f"to {journey.final_domain}."
        )

    if journey.https_to_http:
        return "The primary action link downgrades from HTTPS to HTTP during redirects."

    if journey.anti_bot_signals:
        return "The final page shows anti-bot protection; treat this as a weak signal only."

    return None
