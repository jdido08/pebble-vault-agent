"""The public listener (phase 4): what Tailscale Funnel forwards from the internet.

Funnel terminates HTTPS on the ThinkPad (``https://<machine>.<tailnet>.ts.net``) and forwards each
request to a second vault-mcp listener on localhost (``VAULT_MCP_PUBLIC_LISTEN``, e.g.
``127.0.0.1:8780``). Everything that arrives there is treated as coming from the internet:

* **Only the sign-in and MCP paths exist.** The OAuth proxy's seven routes (discovery, registration,
  authorize, consent, GitHub callback, token) and ``/mcp``, each with its own methods. Any other path
  is a 404 and any other method a 405, before any work is done.
* **Only the public hostname.** A request whose Host isn't the ``VAULT_MCP_PUBLIC_URL`` host is a 404.
* **OAuth only.** ``/mcp`` accepts only an OAuth access token from the GitHub sign-in. A vault-mcp
  token (``vmcp_…``) is refused here even if valid, so a leaked Claude Code token is no use from the
  internet, and nobody is ever identified by address: Funnel's requests come from localhost, and the
  forwarded client address is used for rate limiting and the audit log only, never for identity.
* **Rate limits** (token buckets, in memory, reset on restart):

  - sign-in routes: per client, and across all clients;
  - client registration, which writes a file for each new client: much tighter, per client and in total;
  - ``/mcp`` without a valid sign-in: per client and in total; past the limit the answer is 429
    instead of 401, and nothing more goes to the audit log;
  - ``/mcp`` with a valid sign-in: per agent only, so strangers can't use up Duet's allowance.

  "Per client" is the address Funnel puts in ``X-Forwarded-For`` (the last entry, which is the one
  tailscaled adds; IPv6 addresses are grouped by /64). Without that header every client shares one
  key, which still caps the total.
"""

from __future__ import annotations

import ipaddress
import os
import threading
import time
from collections import OrderedDict
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from urllib.parse import urlparse

ENV_PUBLIC_LISTEN = "VAULT_MCP_PUBLIC_LISTEN"

MCP_METHODS = frozenset({"GET", "POST", "DELETE"})  # Streamable HTTP: messages, the event stream, session end


class PublicConfigError(Exception):
    pass


def parse_listen(value: str) -> tuple[str, int]:
    """``host:port`` (``[::1]:port`` for IPv6). The host must be loopback: Funnel forwards to
    localhost, and nothing else should reach this listener."""
    value = value.strip()
    host, sep, port = value.rpartition(":")
    if not sep or not port.isdigit():
        raise PublicConfigError(f"{ENV_PUBLIC_LISTEN} must look like 127.0.0.1:8780 (got {value!r})")
    host = host.strip("[]")
    try:
        loopback = ipaddress.ip_address(host).is_loopback
    except ValueError:
        loopback = False
    if not loopback:
        raise PublicConfigError(
            f"{ENV_PUBLIC_LISTEN} must be a loopback address such as 127.0.0.1 (got {host!r}); "
            "Tailscale Funnel forwards to localhost, and nothing else should reach the public listener")
    port_n = int(port)
    if not 0 < port_n < 65536:
        raise PublicConfigError(f"{ENV_PUBLIC_LISTEN}: bad port {port}")
    return host, port_n


def public_listen_from_env(env: Mapping[str, str] | None = None) -> tuple[str, int] | None:
    env = os.environ if env is None else env
    value = (env.get(ENV_PUBLIC_LISTEN) or "").strip()
    return parse_listen(value) if value else None


# ---- rate limiting ---------------------------------------------------------------------

@dataclass(frozen=True)
class Rate:
    burst: int          # requests allowed at once
    per_minute: float   # steady rate after that

    @property
    def per_second(self) -> float:
        return self.per_minute / 60.0


@dataclass(frozen=True)
class RateLimits:
    signin_per_client: Rate = Rate(burst=30, per_minute=30)
    signin_total: Rate = Rate(burst=120, per_minute=120)
    register_per_client: Rate = Rate(burst=5, per_minute=2)
    register_total: Rate = Rate(burst=20, per_minute=20 / 60)       # 20 an hour
    unauthenticated_per_client: Rate = Rate(burst=20, per_minute=20)
    unauthenticated_total: Rate = Rate(burst=200, per_minute=200)
    per_agent: Rate = Rate(burst=120, per_minute=300)


class _Buckets:
    """Token buckets by key, at most ``max_keys`` of them (least recently used dropped first)."""

    def __init__(self, rate: Rate, clock: Callable[[], float], max_keys: int = 4096):
        self.rate = rate
        self.clock = clock
        self.max_keys = max_keys
        self._b: OrderedDict[str, tuple[float, float]] = OrderedDict()  # key -> (tokens, last time)

    def wait(self, key: str) -> float:
        """Refill; 0 if a token is available, else seconds until one is."""
        now = self.clock()
        tokens, last = self._b.pop(key, (float(self.rate.burst), now))
        tokens = min(float(self.rate.burst), tokens + (now - last) * self.rate.per_second)
        self._b[key] = (tokens, now)
        while len(self._b) > self.max_keys:
            self._b.popitem(last=False)
        if tokens >= 1:
            return 0.0
        return (1 - tokens) / self.rate.per_second if self.rate.per_second > 0 else 3600.0

    def spend(self, key: str) -> None:
        tokens, last = self._b[key]
        self._b[key] = (tokens - 1, last)


@dataclass
class RateLimiter:
    limits: RateLimits = field(default_factory=RateLimits)
    clock: Callable[[], float] = time.monotonic

    def __post_init__(self):
        self._lock = threading.Lock()
        self._kinds = {name: _Buckets(getattr(self.limits, name), self.clock)
                       for name in RateLimits.__dataclass_fields__}

    def take(self, *charges: tuple[str, str]) -> float:
        """0 and charge every (bucket, key) if all allow it; otherwise charge none and return the
        longest wait in seconds (so a refused request doesn't use up anyone else's allowance)."""
        with self._lock:
            wait = max((self._kinds[kind].wait(key) for kind, key in charges), default=0.0)
            if not wait:
                for kind, key in charges:
                    self._kinds[kind].spend(key)
            return wait

    def signin(self, client: str, path: str) -> float:
        charges = [("signin_per_client", client), ("signin_total", "*")]
        if path == "/register":
            charges += [("register_per_client", client), ("register_total", "*")]
        return self.take(*charges)

    def unauthenticated(self, client: str) -> float:
        return self.take(("unauthenticated_per_client", client), ("unauthenticated_total", "*"))

    def agent(self, name: str) -> float:
        return self.take(("per_agent", name))


class CallLimiter:
    """Per-agent tool-call limit on every listener, tailnet and public alike: one token bucket per
    agent that holds a minute's worth of calls and refills at that rate. In memory, reset on restart.

    It counts tool calls (whoami, read_note, ...), not HTTP requests, so MCP's own housekeeping
    (initialize, notifications, listing tools) doesn't use up an agent's allowance."""

    def __init__(self, clock: Callable[[], float] = time.monotonic):
        self.clock = clock
        self._lock = threading.Lock()
        self._by_rate: dict[int, _Buckets] = {}

    def take(self, agent: str, per_minute: int) -> float:
        """0 and charge one call if the agent has one left; else seconds until it will (no charge)."""
        with self._lock:
            buckets = self._by_rate.get(per_minute)
            if buckets is None:
                buckets = self._by_rate[per_minute] = _Buckets(Rate(burst=per_minute, per_minute=per_minute), self.clock)
            wait = buckets.wait(agent)
            if not wait:
                buckets.spend(agent)
            return wait


def client_key(headers: Mapping[str, str], peer: str | None) -> str:
    """Who is calling, for rate limits and the audit log only (never for identity).

    The last X-Forwarded-For entry is the one tailscaled adds for the connection it received.
    IPv6 clients are grouped by /64, since one machine usually holds a whole /64."""
    forwarded = [p.strip() for p in (headers.get("x-forwarded-for") or "").split(",") if p.strip()]
    raw = forwarded[-1] if forwarded else (peer or "unknown")
    try:
        ip = ipaddress.ip_address(raw)
    except ValueError:
        return "unknown"
    if ip.version == 6:
        if ip.ipv4_mapped is not None:
            return str(ip.ipv4_mapped)
        return str(ipaddress.ip_network(f"{ip}/64", strict=False))
    return str(ip)


# ---- what the public listener serves -------------------------------------------------------

@dataclass(frozen=True)
class PublicSurface:
    """The public hostname and the exact paths (with their methods) the public listener serves."""

    host: str                               # e.g. myhost.example-tailnet.ts.net
    routes: Mapping[str, frozenset[str]]    # path -> allowed methods

    @classmethod
    def build(cls, public_url: str, oauth_routes, mcp_path: str) -> PublicSurface:
        routes: dict[str, frozenset[str]] = {}
        for r in oauth_routes:
            routes[r.path] = frozenset(m.upper() for m in (getattr(r, "methods", None) or {"GET"}))
        routes[mcp_path] = MCP_METHODS
        return cls(host=(urlparse(public_url).hostname or "").lower(), routes=routes)

    def host_ok(self, host_header: str | None) -> bool:
        host = (host_header or "").strip().lower()
        if host.endswith(":443"):
            host = host[:-4]
        return host == self.host

    def check(self, method: str, path: str) -> int:
        """0 if served, else the status to answer with (404 unknown path, 405 wrong method)."""
        methods = self.routes.get(path)
        if methods is None:
            return 404
        return 0 if method.upper() in methods else 405
