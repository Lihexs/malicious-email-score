from functools import lru_cache

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_name: str = "Malicious Email Scorer"
    app_env: str = "development"
    max_email_body_chars: int = 200_000
    max_links: int = 30
    link_journey_enabled: bool = True
    max_link_journeys: int = 3
    max_link_redirects: int = 5
    max_link_html_bytes: int = 200_000
    link_request_timeout_seconds: float = 3.0
    known_bad_domains_csv: str = Field(default="", validation_alias="KNOWN_BAD_DOMAINS")

    @property
    def known_bad_domains(self) -> set[str]:
        return {
            item.strip().lower() for item in self.known_bad_domains_csv.split(",") if item.strip()
        }


@lru_cache
def get_settings() -> Settings:
    return Settings()
