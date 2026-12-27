"""Protection for the streamable-http transport: a static bearer token plus Host/Origin checks.

The server binds to a loopback address only, but any local process, and any web page through DNS
rebinding, can reach a loopback port. So every HTTP request needs `Authorization: Bearer <token>`
with the token from `ZTB_MCP_HTTP_TOKEN`, and the SDK's transport security rejects Host and Origin
headers other than this server's own `127.0.0.1:<port>` / `localhost:<port>`.

The token check uses the SDK's own auth path (`TokenVerifier` + `AuthSettings`): it gives RFC 6750
challenges and binds sessions to the authenticated principal. `AuthSettings` is configured as a
plain resource server without `resource_server_url`, so no OAuth metadata route is served and no
authorization server is advertised (there is none: the token is static). `issuer_url` is a
required field that is only read for those routes; it is set to the server's own origin.
"""

from __future__ import annotations

import hmac
import re
from dataclasses import dataclass

from mcp.server.auth.provider import AccessToken
from mcp.server.auth.settings import AuthSettings
from mcp.server.transport_security import TransportSecuritySettings
from pydantic import SecretStr

TOKEN_ENV = "ZTB_MCP_HTTP_TOKEN"
MIN_TOKEN_LENGTH = 32
MIN_DISTINCT_CHARS = 12
# The bind address stays loopback-only. Allowing others is a deliberate decision, not a flag value.
LOOPBACK_HOSTS = ("127.0.0.1", "localhost")
BIND_ADDRESS = "127.0.0.1"  # the listener address, whichever of LOOPBACK_HOSTS --host names
CLIENT_ID = "ztb-mcp-http"
GENERATE_HINT = (
    f'Generate one with: python -c "import secrets; print(secrets.token_urlsafe(32))" and put it in .env '
    f"as {TOKEN_ENV}=<value>"
)
_TOKEN_CHARS = re.compile(r"[\x21-\x7e]+")  # printable ASCII, no whitespace: it goes into a header


class HttpConfigError(ValueError):
    """The HTTP transport can't start with this configuration. Messages never contain the token."""


def check_token(token: SecretStr | None) -> SecretStr:
    """Return the token if it is set and strong enough; raise HttpConfigError (shape only) otherwise."""
    value = token.get_secret_value() if token is not None else ""
    if not value:
        raise HttpConfigError(
            f"{TOKEN_ENV} is not set; the streamable-http transport requires it. {GENERATE_HINT}"
        )
    if not _TOKEN_CHARS.fullmatch(value):
        raise HttpConfigError(f"{TOKEN_ENV} must be printable ASCII without spaces. {GENERATE_HINT}")
    if len(value) < MIN_TOKEN_LENGTH:
        raise HttpConfigError(
            f"{TOKEN_ENV} is too short ({len(value)} characters, minimum {MIN_TOKEN_LENGTH}). {GENERATE_HINT}"
        )
    if len(set(value)) < MIN_DISTINCT_CHARS:
        raise HttpConfigError(
            f"{TOKEN_ENV} is too predictable (too few distinct characters). {GENERATE_HINT}"
        )
    return SecretStr(value)


class StaticTokenVerifier:
    """A `TokenVerifier` that accepts exactly one token, compared in constant time."""

    def __init__(self, token: SecretStr) -> None:
        self._token = token

    async def verify_token(self, token: str) -> AccessToken | None:
        expected = self._token.get_secret_value().encode()
        if not hmac.compare_digest(token.encode(), expected):
            return None
        # The presented token isn't kept on the principal, so nothing downstream can echo it.
        return AccessToken(token="<redacted>", client_id=CLIENT_ID, scopes=[])


@dataclass(frozen=True)
class HttpSecurity:
    """Validated settings for one streamable-http listener."""

    host: str
    port: int
    token: SecretStr

    def _authorities(self) -> list[str]:
        names = [f"{name}:{self.port}" for name in LOOPBACK_HOSTS]
        if self.port == 80:  # clients omit the default port from Host and Origin
            names += list(LOOPBACK_HOSTS)
        return names

    def transport_security(self) -> TransportSecuritySettings:
        """Allow only this server's own Host values, and browser Origins on exactly that origin."""
        authorities = self._authorities()
        return TransportSecuritySettings(
            enable_dns_rebinding_protection=True,
            allowed_hosts=authorities,
            allowed_origins=[f"http://{authority}" for authority in authorities],
        )

    def auth_settings(self) -> AuthSettings:
        return AuthSettings(issuer_url=f"http://127.0.0.1:{self.port}", resource_server_url=None)

    def token_verifier(self) -> StaticTokenVerifier:
        return StaticTokenVerifier(self.token)


def http_security(token: SecretStr | None, host: str, port: int) -> HttpSecurity:
    """Validate the HTTP transport settings; raise HttpConfigError if it must not start."""
    if host not in LOOPBACK_HOSTS:
        raise HttpConfigError(
            f"--host must be one of {', '.join(LOOPBACK_HOSTS)}: the HTTP transport is local only"
        )
    if not 1 <= port <= 65535:
        raise HttpConfigError("--port must be between 1 and 65535")
    return HttpSecurity(host=host, port=port, token=check_token(token))
