"""Live check of ZTB auth: logs in with the API key from .env and probes the header format.

Prints only status codes and metadata, never the API key or the token.
Usage: uv run python scripts/check_auth.py
"""

import asyncio
import time

import httpx

from ztb_mcp.client import ZTBClient, _jwt_expiry, tls_verify
from ztb_mcp.config import Settings


async def main() -> None:
    settings = Settings()
    print(f"API URL: {settings.api_url}")
    async with ZTBClient(settings) as client:
        await client.login()
        token = client._token or ""
        exp = _jwt_expiry(token)
        print(f"Login OK. customer_name={client.customer_name!r}, token is JWT: {token.count('.') == 2}")
        if exp:
            print(f"Token expires in {int(exp - time.time())} s")

        async with httpx.AsyncClient(
            base_url=settings.api_url, verify=tls_verify(settings), timeout=30
        ) as http:
            for label, value in [("raw token", token), ("Bearer token", f"Bearer {token}")]:
                r = await http.get("/api/v2/Site/", params={"limit": 1}, headers={"authorization": value})
                count = None
                if r.headers.get("content-type", "").startswith("application/json"):
                    count = ((r.json() or {}).get("result") or {}).get("count")
                print(f"GET /api/v2/Site/ with {label:13}: HTTP {r.status_code}, site count={count}")


asyncio.run(main())
