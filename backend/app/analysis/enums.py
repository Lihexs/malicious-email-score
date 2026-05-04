from enum import StrEnum


class EvidenceCategory(StrEnum):
    SENDER_AUTHENTICATION = "sender_authentication"
    URL_REPUTATION = "url_reputation"
    TEXT_SIGNALS = "text_signals"
    ATTACHMENTS = "attachments"


class Severity(StrEnum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class Verdict(StrEnum):
    LIKELY_SAFE = "likely_safe"
    SUSPICIOUS = "suspicious"
    LIKELY_MALICIOUS = "likely_malicious"
    MALICIOUS = "malicious"


class Confidence(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
