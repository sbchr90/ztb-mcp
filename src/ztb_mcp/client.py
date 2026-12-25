"""Thin async client for the ZTB REST API.

Responsibilities:
- Log in with the API key (POST /api/v3/api-key-auth/login) and cache the delegate token,
  sent as `authorization: Bearer <token>` (tokens last ~1 hour).
- Refresh the token shortly before it expires, and log in again once after a 401.
- Retry transient failures with backoff. Reads (and idempotent PUT/DELETE) retry 429, 502-504 and
  network errors; POST/PATCH retry only when the server cannot have acted (429, connection not made).
- Turn HTTP and envelope errors into a single ZTBError type. `ZTBError.sent` says whether the request
  can have reached ZTB, so the write guard can tell "not applied" from "outcome unknown".
- Derive `tenant_ref`, an opaque hash of the API host and the tenant's customer ID (read from the
  delegate token's claims), so write plans can prove they target the tenant they were built for.

It never logs or returns the API key, the token or its claims.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import logging
import ssl
import time
from typing import Any, Literal
from urllib.parse import urlsplit

import httpx
import truststore

from .config import Settings

logger = logging.getLogger(__name__)

LOGIN_PATH = "/api/v3/api-key-auth/login"
RETRY_STATUSES = {429, 502, 503, 504}
WRITE_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})
IDEMPOTENT_METHODS = frozenset({"GET", "PUT", "DELETE"})
# Errors raised before the request reached the server: safe to retry even for POST/PATCH.
_NOT_SENT_ERRORS = (httpx.ConnectError, httpx.ConnectTimeout, httpx.PoolTimeout)
MAX_ATTEMPTS = 3
TOKEN_REFRESH_MARGIN_S = 60


TenantRefSource = Literal["customer_id", "customer_name", "unavailable"]


class ZTBError(Exception):
    """An error returned by (or while talking to) the ZTB API.

    `sent` tells what is known about the request: False means it never reached ZTB (connection not
    made), True means ZTB answered with this status, None means it may have arrived but no answer
    came back (read timeout, connection dropped). Together with a 5xx status, None is what the
    write guard treats as "outcome unknown".
    """

    def __init__(
        self,
        message: str,
        *,
        status: int | None = None,
        path: str | None = None,
        sent: bool | None = True,
    ):
        super().__init__(message)
        self.message = message
        self.status = status
        self.path = path
        self.sent = sent

    @property
    def outcome_unknown(self) -> bool:
        """True if a changing request may have been applied although it failed."""
        return self.sent is None or (self.status is not None and self.status >= 500)

    def __str__(self) -> str:
        where = f" ({self.path})" if self.path else ""
        code = f"HTTP {self.status}: " if self.status else ""
        return f"{code}{self.message}{where}"


def _jwt_claims(token: str) -> dict[str, Any]:
    """The payload of a JWT, decoded without verification ({} if it isn't a readable JWT).

    Only used to read `exp` and `customer_id`; the claims are never logged or returned.
    """
    try:
        payload = token.split(".")[1]
        payload += "=" * (-len(payload) % 4)
        claims = json.loads(base64.urlsafe_b64decode(payload))
    except (IndexError, ValueError, AttributeError, TypeError):
        return {}
    return claims if isinstance(claims, dict) else {}


def _jwt_expiry(token: str) -> float | None:
    """Return the `exp` claim of a JWT (unverified), or None if it isn't a readable JWT."""
    exp = _jwt_claims(token).get("exp")
    try:
        return float(exp) if exp is not None else None
    except (TypeError, ValueError):
        return None


def api_host(api_url: str) -> str:
    """The normalized host (lowercase, plus a non-default port) of the API URL."""
    parts = urlsplit(api_url)
    host = (parts.hostname or "").lower()
    if parts.port and parts.port not in (80, 443):
        host += f":{parts.port}"
    return host


def tenant_ref_for(api_url: str, value: str) -> str:
    """Opaque, stable tenant reference: "t_" + 16 hex chars of sha256(host NUL value)."""
    digest = hashlib.sha256(f"{api_host(api_url)}\0{value}".encode()).hexdigest()
    return "t_" + digest[:16]


def tls_verify(settings: Settings) -> ssl.SSLContext | bool:
    """How to verify the API's TLS certificate.

    By default, trust what the OS trusts (via truststore). That matters behind TLS inspection,
    e.g. Zscaler Client Connector, where certificates are re-signed by a corporate root CA that is
    in the macOS/Windows trust store but not in Python's bundled certifi list. Where the OS store lacks
    that CA (a Linux container), ZTB_CA_BUNDLE adds it to the default trust store.
    """
    if not settings.verify_tls:
        return False
    if settings.ca_bundle:
        # Additive: the OS defaults plus the extra CA, so it works whether or not traffic is inspected.
        ctx = ssl.create_default_context()
        ctx.load_verify_locations(cafile=settings.ca_bundle)
        # Python 3.13+ enables VERIFY_X509_STRICT, which rejects TLS-inspection roots such as the Zscaler
        # Root CA ("Basic Constraints of CA cert not marked critical"). Chain and hostname checks stay on.
        ctx.verify_flags &= ~ssl.VERIFY_X509_STRICT
        return ctx
    return truststore.SSLContext(ssl.PROTOCOL_TLS_CLIENT)


def _error_message(response: httpx.Response) -> str:
    try:
        body = response.json()
    except ValueError:
        return response.text.strip()[:300] or response.reason_phrase
    if isinstance(body, dict):
        for key in ("message", "detail", "error"):
            text = str(body.get(key) or "").strip()
            if text:
                return text[:300]
    return response.reason_phrase


class ZTBClient:
    """Async ZTB API client. Use as `async with ZTBClient(settings) as client:`."""

    def __init__(
        self,
        settings: Settings,
        *,
        transport: httpx.AsyncBaseTransport | None = None,
    ):
        self._settings = settings
        self._http = httpx.AsyncClient(
            base_url=settings.api_url,
            timeout=settings.timeout,
            verify=tls_verify(settings),
            headers={"Accept": "application/json", "User-Agent": "ztb-mcp/0.1"},
            transport=transport,
        )
        self._token: str | None = None
        self._token_expiry: float | None = None
        self._login_lock = asyncio.Lock()
        self.customer_name: str | None = None
        self.tenant_ref: str | None = None
        self.tenant_ref_source: TenantRefSource = "unavailable"

    async def __aenter__(self) -> ZTBClient:
        return self

    async def __aexit__(self, *exc: object) -> None:
        await self.aclose()

    async def aclose(self) -> None:
        await self._http.aclose()

    # ---- auth -------------------------------------------------------------------------

    def _token_valid(self) -> bool:
        if not self._token:
            return False
        if self._token_expiry is None:
            return True  # unknown lifetime: rely on the 401 retry
        return time.time() < self._token_expiry - TOKEN_REFRESH_MARGIN_S

    async def login(self, *, force: bool = False) -> None:
        """Exchange the API key for a delegate token (only one login runs at a time)."""
        async with self._login_lock:
            if not force and self._token_valid():
                return
            response = await self._send(
                "POST",
                LOGIN_PATH,
                json={"api_key": self._settings.api_key.get_secret_value()},
                authenticated=False,
                safe_to_repeat=True,  # a login only issues a token, so repeating it is harmless
            )
            if response.status_code >= 400:
                raise ZTBError(
                    f"Login failed: {_error_message(response)}. Check ZTB_API_KEY and ZTB_API_URL.",
                    status=response.status_code,
                    path=LOGIN_PATH,
                )
            result = (response.json() or {}).get("result") or {}
            token = result.get("delegate_token")
            if not token:
                raise ZTBError("Login response contained no delegate_token", path=LOGIN_PATH)
            self._token = token
            self._token_expiry = _jwt_expiry(token)
            self.customer_name = result.get("customer_name")
            self._set_tenant_ref(token)
            logger.info("Logged in to ZTB (customer=%s)", self.customer_name)

    def _set_tenant_ref(self, token: str) -> None:
        # GET /api/v2/Customer/config would also give customer_id, but it returns 403 for API-key
        # tokens (and carries infrastructure credentials), so the delegate token's claim is used.
        claims = _jwt_claims(token)
        customer_id = claims.get("customer_id")
        name = self.customer_name or claims.get("customer_name")
        if customer_id not in (None, ""):
            self.tenant_ref = tenant_ref_for(self._settings.api_url, str(customer_id))
            self.tenant_ref_source = "customer_id"
        elif name:
            self.tenant_ref = tenant_ref_for(self._settings.api_url, f"name:{name}")
            self.tenant_ref_source = "customer_name"
        else:
            self.tenant_ref = None
            self.tenant_ref_source = "unavailable"

    # ---- requests -----------------------------------------------------------------------

    async def _send(
        self,
        method: str,
        path: str,
        *,
        authenticated: bool = True,
        safe_to_repeat: bool | None = None,
        **kwargs: Any,
    ) -> httpx.Response:
        """Send one request, retrying transient failures. Does not handle 401.

        A POST or PATCH that may have reached the server is never resent: a 502 or a read timeout
        doesn't say whether ZTB applied the change, and applying it twice could duplicate objects.
        """
        idempotent = method in IDEMPOTENT_METHODS if safe_to_repeat is None else safe_to_repeat
        retry_statuses = RETRY_STATUSES if idempotent else {429}
        # True once an earlier attempt may have reached ZTB (5xx, read timeout): the final answer
        # then no longer says whether the change was applied (a resend may get "not found").
        earlier_unknown = False
        for attempt in range(1, MAX_ATTEMPTS + 1):
            headers = {}
            if authenticated:
                headers["authorization"] = f"Bearer {self._token}"  # verified live: raw token gets 401
            try:
                response = await self._http.request(method, path, headers=headers, **kwargs)
            except httpx.TransportError as exc:
                not_sent = isinstance(exc, _NOT_SENT_ERRORS)
                retryable = idempotent or not_sent
                if attempt == MAX_ATTEMPTS or not retryable:
                    sent = False if not_sent and not earlier_unknown else None
                    raise ZTBError(f"Could not reach the ZTB API: {exc}", path=path, sent=sent) from exc
                earlier_unknown = earlier_unknown or not not_sent
                await asyncio.sleep(0.5 * 2 ** (attempt - 1))
                continue
            response.extensions["ztb_earlier_attempt_unknown"] = earlier_unknown
            if response.status_code in retry_statuses and attempt < MAX_ATTEMPTS:
                earlier_unknown = earlier_unknown or response.status_code >= 500
                retry_after = response.headers.get("retry-after", "")
                delay = float(retry_after) if retry_after.isdigit() else 0.5 * 2 ** (attempt - 1)
                await asyncio.sleep(min(delay, 10))
                continue
            return response
        raise AssertionError("unreachable")

    async def request(self, method: str, path: str, **kwargs: Any) -> Any:
        """Make an authenticated request and return the decoded JSON body."""
        try:
            await self.login()
        except ZTBError as exc:
            exc.sent = False  # the request itself was never sent
            raise
        response = await self._send(method, path, **kwargs)
        earlier_unknown = bool(response.extensions.get("ztb_earlier_attempt_unknown"))
        if response.status_code == 401:
            await self.login(force=True)
            response = await self._send(method, path, **kwargs)
            earlier_unknown = earlier_unknown or bool(response.extensions.get("ztb_earlier_attempt_unknown"))
        # An earlier attempt may have been applied, so an error now doesn't mean "nothing changed".
        sent: bool | None = None if earlier_unknown else True

        if response.status_code >= 400:
            raise ZTBError(_error_message(response), status=response.status_code, path=path, sent=sent)
        if not response.content:
            return None
        try:
            body = response.json()
        except ValueError as exc:
            raise ZTBError(
                "ZTB API returned a non-JSON response", status=response.status_code, path=path
            ) from exc

        # Some endpoints report errors inside a 200 envelope.
        if isinstance(body, dict):
            status = body.get("statusCode")
            if isinstance(status, int) and status >= 400:
                message = str(body.get("message") or body.get("detail") or "").strip() or "error"
                raise ZTBError(message, status=status, path=path, sent=sent)
        return body

    async def get(self, path: str, params: dict[str, Any] | None = None) -> Any:
        """GET a path. Params whose value is None are dropped."""
        clean = {k: v for k, v in (params or {}).items() if v is not None}
        return await self.request("GET", path, params=clean)

    async def write(
        self,
        method: str,
        path: str,
        *,
        json: Any = None,
        params: dict[str, Any] | None = None,
        safe_to_repeat: bool = False,
    ) -> Any:
        """Send a changing request (POST, PUT, PATCH, DELETE). Only `tools/write/_guard.py` calls this.

        It is retried after a 502-504 or a lost response only if `safe_to_repeat` (the plan says that
        sending it twice has the same effect as once). Otherwise only failures that prove ZTB never
        acted (429, connection not made) are retried.
        """
        method = method.upper()
        if method not in WRITE_METHODS:
            raise ValueError(f"not a write method: {method}")
        kwargs: dict[str, Any] = {}
        if json is not None:
            kwargs["json"] = json
        if params:
            kwargs["params"] = {k: v for k, v in params.items() if v is not None}
        return await self.request(method, path, safe_to_repeat=safe_to_repeat, **kwargs)
