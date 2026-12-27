"""Server configuration, read from environment variables or a local .env file."""

import os
from pathlib import Path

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
        description="Path to a PEM file of extra CAs to trust in addition to the OS trust store "
        "(e.g. the Zscaler root CA inside Docker/CI)",
    )
    mcp_http_token: SecretStr | None = Field(
        default=None,
        description="Bearer token clients must send to the streamable-http transport (required for it, "
        "unused on stdio). Env var ZTB_MCP_HTTP_TOKEN",
    )

    @field_validator("api_url", "api_key", "mcp_http_token", mode="before")
    @classmethod
    def _strip_quotes(cls, value: object) -> object:
        # `docker run --env-file` passes KEY="value" with the quotes; dotenv parsing does not.
        if isinstance(value, str):
            value = value.strip()
            if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
                value = value[1:-1].strip()
        return value

    @field_validator("api_url")
    @classmethod
    def _normalize_url(cls, value: str) -> str:
        value = value.strip().rstrip("/")
        if not value.startswith(("https://", "http://")):
            raise ValueError("ZTB_API_URL must start with https://")
        return value


ENV_FILE_VAR = "ZTB_ENV_FILE"


class ConfigFileError(Exception):
    """An explicitly named env file is missing or unreadable. The message names the path only."""


def env_file_path(cli_value: str | None = None) -> tuple[Path, bool]:
    """The env file to read and whether it was named explicitly.

    Order: the --env-file flag, then the ZTB_ENV_FILE environment variable, then `.env` in the working
    directory (optional, as before). An explicit path must exist and be readable: under `uvx` the
    working directory is wherever the MCP client starts the process, so a silent fallback would hide
    a typo behind "missing ZTB_API_KEY".
    """
    named = (cli_value or "").strip() or os.environ.get(ENV_FILE_VAR, "").strip()
    if not named:
        return Path(".env"), False
    return Path(named).expanduser(), True


def load_settings(cli_value: str | None = None) -> Settings:
    """Build Settings from the environment plus the env file chosen by `env_file_path()`.

    Raises ConfigFileError for an explicit env file that can't be read, and pydantic's
    ValidationError for missing or invalid settings.
    """
    path, explicit = env_file_path(cli_value)
    if explicit:
        if not path.exists():
            raise ConfigFileError(f"env file not found: {path}")
        if not path.is_file():
            raise ConfigFileError(f"env file is not a regular file: {path}")
        try:
            with path.open("rb"):
                pass
        except OSError as exc:
            raise ConfigFileError(
                f"env file not readable: {path} ({exc.strerror or type(exc).__name__})"
            ) from None
    return Settings(_env_file=path)
