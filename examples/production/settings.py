"""Read deployment settings once at startup. Never put them in an operation."""

from ipaddress import IPv4Address
from typing import Annotated

from pydantic import AfterValidator, BaseModel, ConfigDict, Field, SecretStr, ValidationError
from pydantic_settings import BaseSettings, SettingsConfigDict, SettingsError


def _credential(value: SecretStr) -> SecretStr:
    raw = value.get_secret_value()
    if not raw or not raw.isascii() or not raw.isprintable() or any(c.isspace() for c in raw):
        raise ValueError("Expected a non-empty credential without whitespace")
    return value


Credential = Annotated[SecretStr, AfterValidator(_credential)]


class ProviderSettings(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, hide_input_in_errors=True)


class CloudflareSettings(ProviderSettings):
    account_id: str = Field(pattern=r"^[A-Za-z0-9_-]+$")
    api_token: Credential = Field(exclude=True, repr=False)


class NamecheapSettings(ProviderSettings):
    api_user: str = Field(pattern=r"^\S+$")
    api_key: Credential = Field(exclude=True, repr=False)
    client_ip: IPv4Address
    sandbox: bool
    as_source: bool = False


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="DOMAINFLOW_",
        env_nested_delimiter="__",
        frozen=True,
        extra="forbid",
        hide_input_in_errors=True,
        allow_inf_nan=False,
    )

    cloudflare: CloudflareSettings
    namecheap: NamecheapSettings | None = None
    request_timeout: float = Field(default=10, gt=0)
    concurrency: int = Field(default=4, ge=1)


class ConfigurationError(Exception):
    """A startup failure safe for the application to report."""


def load_settings() -> Settings:
    """Strip validation input before a logger or error reporter can serialize it."""
    try:
        return Settings()
    except (SettingsError, ValidationError):
        pass
    # Raising outside the handler also removes the original exception context.
    raise ConfigurationError(
        "Invalid DomainFlow configuration. Check the required environment variables."
    )
