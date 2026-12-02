"""The HTTP client the endpoint-tool sources use. Read-only by construction: it only sends what a source asks,
and sources only ask GETs and the documented read/search POSTs.

Same rules as the workflow HTTP step: the address guard runs on every URL and the request goes to the vetted
address; a stored secret is used only for a host it is bound to, and only over https. On top of that:

- retries: a timeout, a connection error or a 5xx is tried again, up to ATTEMPTS, with a growing pause;
- rate limits: a 429 waits for Retry-After (capped) and tries again;
- a deadline for the whole pull: no request starts after it, and waits never run past it;
- errors never carry a provider's message or a URL with a query (both can hold secrets or device data):
  ToolError says which tool, what was being read and the status, nothing else.
"""
import asyncio
import json
import time
from typing import Any, Callable, Dict, Optional
from urllib.parse import urlencode, urlsplit

import httpx
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.tenant import Tenant
from app.models.tenant_secret import TenantSecret
from app.secrets.hosts import host_allowed
from app.utils.crypto import decrypt
from app.workflows.ssrf import SSRFError, assert_url_allowed

ATTEMPTS = 3
BACKOFF = (0.5, 1.5)        # pause before the 2nd and 3rd attempt
MAX_RETRY_AFTER = 10.0      # a 429 asking for longer than this ends the pull instead of holding a worker
MAX_BODY = 2_000_000
_TOKENS: Dict[tuple, tuple] = {}  # (tenant, token url, client id) -> (token, expires at, monotonic)


class ToolError(Exception):
    """A pull could not finish. `kind`: config (not set up), auth (401/403), rate_limited, unavailable (timeout,
    connection, 5xx after retries), bad_response, deadline."""

    def __init__(self, kind: str, message: str):
        super().__init__(message)
        self.kind = kind


class Client:
    def __init__(self, db: AsyncSession, tenant_id: int, tool: str, *, seconds: float = 40.0,
                 transport: Optional[Callable] = None, sleep: Callable = asyncio.sleep):
        self.db, self.tenant_id, self.tool = db, tenant_id, tool
        self.deadline = time.monotonic() + seconds
        self._transport = transport  # tests: async (method, url, headers, body, timeout) -> (status, headers, bytes)
        self._sleep = sleep
        self._allowlist: Optional[list] = None
        self.requests = 0

    async def secret(self, name: str, host: str) -> str:
        """A stored secret's value, only when it is bound to `host`."""
        row = (await self.db.execute(select(TenantSecret).where(
            TenantSecret.tenant_id == self.tenant_id, TenantSecret.name == name))).scalars().first()
        if row is None:
            raise ToolError("config", f"{self.tool}: the secret {name} is not set (Settings → Integrations → Secrets)")
        if not host_allowed(host, row.allowed_hosts):
            raise ToolError("config", f"{self.tool}: the secret {name} is not allowed for host {host}")
        try:
            return decrypt(row.value_enc)
        except Exception:
            raise ToolError("config", f"{self.tool}: the secret {name} could not be decrypted; enter it again") from None

    async def _pin(self, url: str) -> Optional[str]:
        if self._transport is not None:
            return None
        if self._allowlist is None:
            self._allowlist = (await self.db.execute(
                select(Tenant.workflow_http_allowlist).where(Tenant.id == self.tenant_id))).scalar() or []
        try:
            return await asyncio.to_thread(assert_url_allowed, url, self._allowlist)
        except SSRFError:
            raise ToolError("config", f"{self.tool}: the host {urlsplit(url).hostname} is not an address this "
                                      "deployment may call") from None

    async def _once(self, method, url, headers, body, timeout, pinned):
        if self._transport is not None:
            return await self._transport(method, url, headers, body, timeout)
        parsed = httpx.URL(url)
        target, extensions = url, {}
        if pinned:  # connect to the vetted address; Host, SNI and the certificate check keep the real name
            target = parsed.copy_with(host=pinned)
            headers = {**headers, "Host": parsed.netloc.decode("ascii")}
            extensions = {"sni_hostname": parsed.host}
        kwargs = {"json": body} if isinstance(body, (dict, list)) else ({"content": body} if body else {})
        buf = bytearray()
        async with httpx.AsyncClient(timeout=timeout, follow_redirects=False) as client:
            async with client.stream(method, target, headers=headers, extensions=extensions, **kwargs) as resp:
                async for chunk in resp.aiter_bytes():
                    buf.extend(chunk)
                    if len(buf) > MAX_BODY:
                        raise ToolError("bad_response", f"{self.tool}: the answer is larger than {MAX_BODY} bytes")
                return resp.status_code, dict(resp.headers), bytes(buf)

    async def request(self, method: str, url: str, *, what: str, headers: Optional[dict] = None, body: Any = None,
                      params: Optional[dict] = None, timeout: float = 15.0, missing_ok: bool = False) -> Any:
        """The parsed JSON answer. `what` names what is being read, for error text. A 404 returns None when
        `missing_ok`, otherwise it is an error. Retries and rate limits as described in the module docstring."""
        if params:
            url = f"{url}{'&' if '?' in url else '?'}{urlencode({k: v for k, v in params.items() if v is not None})}"
        if urlsplit(url).scheme != "https":
            raise ToolError("config", f"{self.tool}: only https hosts can be queried")
        pinned = await self._pin(url)
        last = "no answer"
        for attempt in range(ATTEMPTS):
            left = self.deadline - time.monotonic()
            if left <= 0:
                raise ToolError("deadline", f"{self.tool}: ran out of time while reading {what}")
            self.requests += 1
            try:
                status, resp_headers, raw = await asyncio.wait_for(
                    self._once(method, url, dict(headers or {}), body, min(timeout, left), pinned), min(timeout, left) + 1)
            except ToolError:
                raise
            except (asyncio.TimeoutError, httpx.TimeoutException):
                status, last = 0, "timed out"
            except httpx.HTTPError as e:  # connection refused, reset, TLS: the type only, never the text
                status, last = 0, f"connection failed ({type(e).__name__})"
            if status in (401, 403):
                raise ToolError("auth", f"{self.tool}: not authorised to read {what} (HTTP {status}); check the "
                                        "credential and its read scopes")
            if status == 404:
                if missing_ok:
                    return None
                raise ToolError("bad_response", f"{self.tool}: {what} was not found (HTTP 404)")
            if status == 429:
                wait = _retry_after({k.lower(): v for k, v in resp_headers.items()}.get("retry-after"))
                if wait > MAX_RETRY_AFTER or attempt == ATTEMPTS - 1:
                    raise ToolError("rate_limited", f"{self.tool}: rate limited while reading {what}; try again later")
                last = "rate limited"
            elif status >= 500:
                wait, last = BACKOFF[min(attempt, len(BACKOFF) - 1)], f"HTTP {status}"
            elif status == 0:
                wait = BACKOFF[min(attempt, len(BACKOFF) - 1)]
            elif 200 <= status < 300:
                if not raw:
                    return {}
                try:
                    return json.loads(raw)
                except ValueError:
                    raise ToolError("bad_response", f"{self.tool}: {what} did not come back as JSON") from None
            else:  # another 4xx: our request is wrong for this tool version; retrying will not help
                raise ToolError("bad_response", f"{self.tool}: reading {what} was refused (HTTP {status})")
            if attempt < ATTEMPTS - 1:
                await self._sleep(max(0.0, min(wait, self.deadline - time.monotonic())))
        raise ToolError("unavailable", f"{self.tool}: could not read {what} after {ATTEMPTS} attempts ({last})")

    async def oauth_token(self, token_url: str, client_id: str, client_secret: str, scope: Optional[str] = None) -> str:
        """A client-credentials access token, cached in this process until shortly before it expires."""
        key = (self.tenant_id, token_url, client_id)
        cached = _TOKENS.get(key)
        if cached and cached[1] > time.monotonic() + 60:
            return cached[0]
        form = {"grant_type": "client_credentials", "client_id": client_id, "client_secret": client_secret}
        if scope:
            form["scope"] = scope
        try:
            data = await self.request("POST", token_url, what="an access token", body=urlencode(form),
                                      headers={"Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json"})
        except ToolError as e:
            if e.kind == "bad_response":  # a 400 from a token endpoint means the client id or secret is wrong
                raise ToolError("auth", f"{self.tool}: the client id or secret was refused") from None
            raise
        token = (data or {}).get("access_token")
        if not isinstance(token, str) or not token:
            raise ToolError("auth", f"{self.tool}: the token endpoint returned no access token")
        try:
            ttl = float(data.get("expires_in") or 600)
        except (TypeError, ValueError):
            ttl = 600.0
        _TOKENS[key] = (token, time.monotonic() + max(60.0, ttl))
        return token


def _retry_after(value: Optional[str]) -> float:
    """Seconds a 429 asks to wait; 1 s when the header is missing or is a date (not worth parsing here)."""
    try:
        return max(0.0, float(value))
    except (TypeError, ValueError):
        return 1.0
