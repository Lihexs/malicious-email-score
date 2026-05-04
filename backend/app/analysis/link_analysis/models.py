from dataclasses import dataclass
from enum import StrEnum


class LinkRole(StrEnum):
    PRIMARY = "primary"
    SECONDARY = "secondary"


class LinkSource(StrEnum):
    HTML = "html"
    TEXT = "text"


@dataclass(frozen=True)
class LinkCandidate:
    url: str
    text: str
    role: LinkRole
    source: LinkSource
