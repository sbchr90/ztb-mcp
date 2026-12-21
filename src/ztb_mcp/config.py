"""Server configuration, read from environment variables or a local .env file."""

from pydantic import Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """ZTB connection settings. Every field maps to a ZTB_* environment variable."""

    model_config = SettingsConfigDict(env_prefix="ZTB_", env_file=".env", extra="ignore")

    api_url: str = Field(description="Base URL of the ZTB tenant API, e.g. https://<tenant-api-host>")
    api_key: SecretStr = Field(description="ZTB API key used to obtain a delegate token")
    timeout: float = Field(default=30.0, gt=0, description="HTTP timeout in seconds")
    verify_tls: bool = Field(default=True, description="Verify the API's TLS certificate")
    ca_bundle: str | None = Field(
        default=None,
        description="Path to a PEM CA bundle to trust instead of the OS trust store "
        "(e.g. the Zscaler root CA inside Docker/CI)",
    )

    @field_validator("api_url")
    @classmethod
    def _normalize_url(cls, value: str) -> str:
        value = value.strip().rstrip("/")
        if not value.startswith(("https://", "http://")):
            raise ValueError("ZTB_API_URL must start with https://")
        return value
