"""`vault-mcp health`: is vault-mcp up, and is it reachable from the internet? Alerts through ntfy.

Run every 5 minutes by vault-mcp-health.timer (deploy/vault-mcp-health.{service,timer}), as the
low-privilege vault-mcp user. Each run checks:

1. **service**: ``systemctl is-active vault-mcp`` says ``active``.
2. **tailnet**: the tailnet listener answers ``/mcp`` without a token with 401. Anything else is a
   failure, including 200, since that would mean it serves strangers. The request carries
   ``X-Vault-MCP-Probe: health`` so the audit log labels it ``health_check`` (see ``PROBE_HEADER``).
3. **funnel**: ``tailscale funnel status`` still exposes ``<public host>:443``.
4. **public**: from the internet side, through a Funnel relay: the public name is resolved with public
   DNS (not MagicDNS, which would answer with the tailnet address), and the OAuth discovery document
   is fetched from a relay over a fresh TLS connection verified against the public name. 200, and the
   issuer is the public URL. Passes if any relay does.

It also reads the certificate on that connection and warns once when it is within ``cert_warn_days``
(14) of expiring; Tailscale renews it well before that, so a warning means renewal is failing.

Alerts go to ntfy (the topic is a secret: it comes from a root-only file, handed to the service by
systemd as a credential, and is never logged). They fire on changes only:

* **down**: once, after ``confirm_runs`` (2) failing runs in a row, so one network blip doesn't page;
* **recovered**: once, on the first run where everything passes again;
* **certificate**: once when it enters the warning window, once when it leaves it;
* **started**: once, on the very first run (no state yet), as a test that alerts reach the phone.

A failed send is retried on the next run (the state only records an alert once ntfy accepted it).

``vault-mcp lockdown`` leaves a marker; while it is there, a Funnel that is off is expected and checks
3 and 4 are skipped, so a deliberate lockdown doesn't page. Turning Funnel back on clears the marker
and monitoring resumes. The service and tailnet checks always run.
"""

from __future__ import annotations

import http.client
import json
import os
import socket
import ssl
import subprocess
import sys
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

import httpx2

DEFAULT_MARKER = Path("/var/lib/vault-mcp/lockdown-active")

# The tailnet check marks its request with this header so vault-mcp's audit log labels it
# "health_check" instead of "unauthenticated". It only changes that label, and only for a request with
# no token at all, on the tailnet listener, from the ThinkPad's own address; it is still refused (401).
PROBE_HEADER = "X-Vault-MCP-Probe"
PROBE_VALUE = "health"
DISCOVERY_PATH = "/.well-known/oauth-authorization-server"
DOH_URLS = ("https://cloudflare-dns.com/dns-query", "https://dns.google/resolve")


@dataclass
class Config:
    service: str = "vault-mcp"
    tailnet_url: str = "http://100.64.0.10:8765/mcp"
    public_host: str = "myhost.example-tailnet.ts.net"
    state_file: Path = Path("/var/lib/vault-mcp-health/state.json")
    lockdown_marker: Path = DEFAULT_MARKER
    ntfy_server: str = "https://ntfy.sh"
    topic: str | None = None
    confirm_runs: int = 2
    cert_warn_days: int = 14
    timeout: float = 15.0


@dataclass
class Check:
    name: str
    ok: bool
    detail: str


@dataclass
class Report:
    checks: list[Check]
    cert_days: float | None = None   # None when the public check couldn't reach a relay
    locked_down: bool = False

    @property
    def failing(self) -> list[Check]:
        return [c for c in self.checks if not c.ok]


# ---- probing the real system (replaced by a fake in the tests) --------------------------------

class _VerifiedConnection(http.client.HTTPSConnection):
    """HTTPS to a given IP address, with TLS (SNI and certificate check) for the public name.

    A fresh connection each time, so every check does its own handshake and certificate check."""

    def __init__(self, name: str, ip: str, timeout: float, context: ssl.SSLContext):
        super().__init__(name, 443, timeout=timeout, context=context)
        self.ip = ip

    def connect(self):
        sock = socket.create_connection((self.ip, self.port), self.timeout)
        self.sock = self._context.wrap_socket(sock, server_hostname=self.host)


class Probe:
    def __init__(self, timeout: float = 15.0, ssl_context: ssl.SSLContext | None = None, port: int = 443):
        self.timeout = timeout
        self.ssl_context = ssl_context or ssl.create_default_context()
        self.port = port

    def _run(self, cmd: list[str]) -> subprocess.CompletedProcess:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=self.timeout)

    def service_state(self, service: str) -> str:
        return self._run(["systemctl", "is-active", service]).stdout.strip() or "unknown"

    def http_status(self, url: str) -> int:
        return httpx2.post(url, json={}, headers={PROBE_HEADER: PROBE_VALUE}, timeout=self.timeout).status_code

    def funnel_status(self) -> dict:
        r = self._run(["tailscale", "funnel", "status", "--json"])
        if r.returncode != 0:
            raise RuntimeError((r.stderr or r.stdout).strip() or f"exit {r.returncode}")
        return json.loads(r.stdout or "{}")

    def resolve_public(self, name: str) -> list[str]:
        """IPv4 addresses from public DNS over HTTPS (MagicDNS would give the tailnet address)."""
        last: Exception | None = None
        for url in DOH_URLS:
            try:
                r = httpx2.get(url, params={"name": name, "type": "A"},
                               headers={"Accept": "application/dns-json"}, timeout=self.timeout)
                r.raise_for_status()
                ips = [a["data"] for a in r.json().get("Answer", []) if a.get("type") == 1]
                if ips:
                    return ips
                last = RuntimeError("no A records")
            except Exception as e:  # noqa: BLE001 - try the next resolver
                last = e
        raise RuntimeError(f"public DNS lookup failed: {last}")

    def fetch_via(self, name: str, ip: str, path: str) -> tuple[int, bytes, float]:
        """(status, body, days until the certificate expires) for https://name/path, sent to ip."""
        conn = _VerifiedConnection(name, ip, self.timeout, self.ssl_context)
        conn.port = self.port
        try:
            conn.connect()  # TLS handshake, verified against `name`
            # Read the certificate now: http.client drops the socket once a "close" response is read.
            not_after = conn.sock.getpeercert()["notAfter"]
            days = (ssl.cert_time_to_seconds(not_after) - time.time()) / 86400
            conn.request("GET", path, headers={"User-Agent": "vault-mcp-health"})
            resp = conn.getresponse()
            return resp.status, resp.read(), days
        finally:
            conn.close()


# ---- the checks --------------------------------------------------------------------------------

def funnel_on(status: dict, host: str, port: int = 443) -> bool:
    return bool((status.get("AllowFunnel") or {}).get(f"{host}:{port}"))


def run_checks(cfg: Config, probe: Probe) -> Report:
    checks: list[Check] = []

    try:
        state = probe.service_state(cfg.service)
        checks.append(Check("service", state == "active", f"{cfg.service} is {state}"))
    except Exception as e:  # noqa: BLE001
        checks.append(Check("service", False, f"couldn't ask systemd: {e}"))

    try:
        code = probe.http_status(cfg.tailnet_url)
        checks.append(Check("tailnet", code == 401, f"{cfg.tailnet_url} answered {code}"
                            + ("" if code == 401 else " (expected 401)")))
    except Exception as e:  # noqa: BLE001
        checks.append(Check("tailnet", False, f"{cfg.tailnet_url} didn't answer: {type(e).__name__}"))

    locked_down = cfg.lockdown_marker.exists()
    try:
        on = funnel_on(probe.funnel_status(), cfg.public_host)
    except Exception as e:  # noqa: BLE001
        on = None
        funnel_error = f"couldn't read funnel status: {e}"
    if locked_down and on:
        # Funnel was turned back on after a lockdown: monitoring of the public side resumes.
        try:
            cfg.lockdown_marker.unlink()
        except OSError:
            pass
        locked_down = False
    if locked_down:
        since = _marker_time(cfg.lockdown_marker)
        checks.append(Check("funnel", True, f"skipped: locked down{since}"))
        checks.append(Check("public", True, "skipped: locked down"))
        return Report(checks, None, locked_down=True)

    if on is None:
        checks.append(Check("funnel", False, funnel_error))
    else:
        checks.append(Check("funnel", on, f"{cfg.public_host}:443 is {'public' if on else 'NOT public'}"))

    public, days = _public_check(cfg, probe)
    checks.append(public)
    return Report(checks, days)


def _marker_time(marker: Path) -> str:
    try:
        return f" since {json.loads(marker.read_text()).get('at', '?')}"
    except (OSError, ValueError):
        return ""


def _public_check(cfg: Config, probe: Probe) -> tuple[Check, float | None]:
    try:
        ips = probe.resolve_public(cfg.public_host)
    except Exception as e:  # noqa: BLE001
        return Check("public", False, str(e)), None
    want = f"https://{cfg.public_host}/"
    problems = []
    for ip in ips:
        try:
            status, body, days = probe.fetch_via(cfg.public_host, ip, DISCOVERY_PATH)
        except (OSError, ssl.SSLError, http.client.HTTPException) as e:
            problems.append(f"{ip}: {type(e).__name__}")
            continue
        issuer = None
        if status == 200:
            try:
                issuer = json.loads(body).get("issuer")
            except ValueError:
                pass
        if status == 200 and issuer == want:
            note = f" ({'; '.join(problems)} failed)" if problems else ""
            return Check("public", True, f"discovery 200 via relay {ip}{note}"), days
        problems.append(f"{ip}: {status}" + ("" if status != 200 else f", issuer {issuer!r}"))
    return Check("public", False, "no relay served the discovery document: " + "; ".join(problems)), None


# ---- deciding what to send ---------------------------------------------------------------------

@dataclass
class State:
    started: bool = False
    fail_runs: int = 0
    down_alerted: bool = False
    down_since: float | None = None
    cert_warned: bool = False

    @classmethod
    def load(cls, path: Path) -> State | None:
        try:
            data = json.loads(path.read_text())
        except FileNotFoundError:
            return None
        except (OSError, ValueError):
            return State(started=True)  # unreadable: carry on without re-sending "started"
        return cls(**{k: data[k] for k in cls.__dataclass_fields__ if k in data})

    def save(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_name(path.name + ".tmp")
        tmp.write_text(json.dumps(asdict(self)))
        os.replace(tmp, path)


@dataclass
class Alert:
    kind: str                  # started, down, recovered, cert_warn, cert_ok
    title: str
    body: str
    priority: str = "default"
    tags: list[str] = field(default_factory=list)


def _lines(report: Report) -> str:
    return "\n".join(f"{'OK  ' if c.ok else 'FAIL'} {c.name}: {c.detail}" for c in report.checks)


def decide(prev: State | None, report: Report, cfg: Config, now: float) -> tuple[State, list[Alert]]:
    """The next state and the alerts to send, assuming every send succeeds."""
    state = State(**asdict(prev)) if prev else State()
    alerts: list[Alert] = []

    if prev is None or not prev.started:  # first run, or its message never got through
        state.started = True
        alerts.append(Alert("started", "vault-mcp monitoring is on",
                            "Test notification: vault-mcp health checks run every 5 minutes and alert "
                            "here once on failure and once on recovery.\n\n" + _lines(report),
                            tags=["white_check_mark"]))

    if report.failing:
        state.fail_runs += 1
        if state.down_since is None:
            state.down_since = now
        if state.fail_runs >= cfg.confirm_runs and not state.down_alerted:
            state.down_alerted = True
            names = ", ".join(c.name for c in report.failing)
            alerts.append(Alert("down", f"vault-mcp DOWN: {names}", _lines(report),
                                priority="high", tags=["rotating_light"]))
    else:
        if state.down_alerted:
            mins = round((now - state.down_since) / 60) if state.down_since else None
            alerts.append(Alert("recovered", "vault-mcp recovered",
                                (f"Down for about {mins} min.\n\n" if mins is not None else "") + _lines(report),
                                tags=["white_check_mark"]))
        state.fail_runs, state.down_alerted, state.down_since = 0, False, None

    if report.cert_days is not None:
        if report.cert_days < cfg.cert_warn_days and not state.cert_warned:
            state.cert_warned = True
            alerts.append(Alert("cert_warn", "vault-mcp certificate expiring",
                                f"The public certificate for {cfg.public_host} expires in "
                                f"{report.cert_days:.1f} days. Tailscale normally renews it long before "
                                "this, so renewal is probably failing: check `journalctl -u tailscaled`.",
                                priority="high", tags=["warning"]))
        elif report.cert_days >= cfg.cert_warn_days and state.cert_warned:
            state.cert_warned = False
            alerts.append(Alert("cert_ok", "vault-mcp certificate renewed",
                                f"The certificate for {cfg.public_host} now has {report.cert_days:.0f} days left.",
                                tags=["white_check_mark"]))
    return state, alerts


def _undo(state: State, prev: State | None, kind: str) -> None:
    """A send failed: put that alert's flag back so the next run tries again."""
    before = prev or State()
    if kind == "started":
        state.started = False
    elif kind in ("down", "recovered"):
        state.down_alerted = before.down_alerted
        if kind == "recovered":  # still owe the recovery message: keep the outage open
            state.down_since, state.fail_runs = before.down_since, before.fail_runs
    elif kind in ("cert_warn", "cert_ok"):
        state.cert_warned = before.cert_warned


# ---- ntfy --------------------------------------------------------------------------------------

def read_topic(path: Path | None) -> str:
    if path is None:
        creds = os.environ.get("CREDENTIALS_DIRECTORY")
        if not creds:
            raise RuntimeError("no ntfy topic: pass --topic-file, or run under systemd with LoadCredential=ntfy-topic")
        path = Path(creds) / "ntfy-topic"
    topic = path.read_text().strip()
    if not topic or "/" in topic or any(ch.isspace() for ch in topic):
        raise RuntimeError(f"{path} doesn't hold a single ntfy topic name")
    return topic


def send(cfg: Config, alert: Alert, post=None) -> str | None:
    """Post to ntfy. Returns the message id, or None if ntfy didn't accept it. Never logs the topic."""
    post = post or httpx2.post
    try:
        r = post(f"{cfg.ntfy_server.rstrip('/')}/{cfg.topic}", content=alert.body.encode(),
                 headers={"Title": alert.title, "Priority": alert.priority, "Tags": ",".join(alert.tags)},
                 timeout=cfg.timeout)
    except Exception as e:  # noqa: BLE001
        print(f"vault-mcp-health: couldn't reach ntfy for '{alert.kind}': {type(e).__name__}", file=sys.stderr)
        return None
    if r.status_code != 200:
        print(f"vault-mcp-health: ntfy refused '{alert.kind}': HTTP {r.status_code}", file=sys.stderr)
        return None
    try:
        return str(r.json().get("id") or "?")
    except ValueError:
        return "?"


# ---- one run -----------------------------------------------------------------------------------

def run_once(cfg: Config, probe: Probe | None = None, post=None, now: float | None = None,
             out=sys.stdout) -> int:
    """Check, alert on changes, save state. 0 if every check passed, 1 if any failed, 2 if a send failed."""
    now = time.time() if now is None else now
    report = run_checks(cfg, probe or Probe(cfg.timeout))
    prev = State.load(cfg.state_file)
    state, alerts = decide(prev, report, cfg, now)
    print(_lines(report), file=out)
    if report.cert_days is not None:
        print(f"certificate: {report.cert_days:.1f} days left", file=out)
    send_failed = False
    for alert in alerts:
        msg_id = send(cfg, alert, post)
        if msg_id is None:
            send_failed = True
            _undo(state, prev, alert.kind)
        else:
            print(f"sent '{alert.kind}' alert (ntfy message {msg_id})", file=out)
    state.save(cfg.state_file)
    if send_failed:
        return 2
    return 1 if report.failing else 0


def send_test_notification(cfg: Config, post=None, out=sys.stdout) -> int:
    alert = Alert("test", "vault-mcp test notification",
                  "If you can read this on your phone, vault-mcp's alerts reach you.", tags=["bell"])
    msg_id = send(cfg, alert, post)
    if msg_id is None:
        return 2
    print(f"sent test notification (ntfy message {msg_id})", file=out)
    return 0


def write_lockdown_marker(path: Path = DEFAULT_MARKER) -> None:
    """Called by `vault-mcp lockdown`: Funnel being off is now expected, so it doesn't page."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
                                "note": "Funnel turned off by vault-mcp lockdown; cleared when Funnel is back on"}) + "\n")


def config_from(args: Any) -> Config:
    return Config(service=args.service, tailnet_url=args.tailnet_url, public_host=args.public_host,
                  state_file=args.state_file, lockdown_marker=args.lockdown_marker,
                  ntfy_server=args.ntfy_server, confirm_runs=args.confirm_runs,
                  cert_warn_days=args.cert_warn_days)
