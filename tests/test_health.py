"""`vault-mcp health`: the four checks, the certificate warning, alert-once logic, ntfy and lockdown."""

import datetime
import http.server
import json
import socket
import ssl
import sys
import threading
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from vault_mcp import health
from vault_mcp import lockdown as ld
from vault_mcp import server as srvmod

HOST = "thinkpad.example.ts.net"
TOPIC = "vault-mcp-secret-topic-1234"


class FakeProbe:
    """Everything healthy unless a test changes it."""

    def __init__(self):
        self.service = "active"
        self.tailnet = 401
        self.funnel = {"AllowFunnel": {f"{HOST}:443": True}}
        self.ips = ["198.51.100.1", "198.51.100.2"]
        self.relays = {ip: (200, json.dumps({"issuer": f"https://{HOST}/"}).encode(), 80.0) for ip in self.ips}
        self.errors = {}

    def _maybe_raise(self, what):
        if what in self.errors:
            raise self.errors[what]

    def service_state(self, service):
        self._maybe_raise("service")
        return self.service

    def http_status(self, url):
        self._maybe_raise("tailnet")
        return self.tailnet

    def funnel_status(self):
        self._maybe_raise("funnel")
        return self.funnel

    def resolve_public(self, name):
        self._maybe_raise("dns")
        return self.ips

    def fetch_via(self, name, ip, path):
        assert name == HOST and path == "/.well-known/oauth-authorization-server"
        r = self.relays[ip]
        if isinstance(r, Exception):
            raise r
        return r


class FakeNtfy:
    def __init__(self, status=200):
        self.status = status
        self.sent = []

    def __call__(self, url, content, headers, timeout):
        self.sent.append({"url": url, "body": content.decode(), **headers})

        class R:
            status_code = self.status

            def json(self_inner):
                return {"id": f"msg{len(self.sent)}"}
        if isinstance(self.status, Exception):
            raise self.status
        return R()

    def kinds(self):
        return [s["Title"] for s in self.sent]


@pytest.fixture
def cfg(tmp_path):
    return health.Config(public_host=HOST, state_file=tmp_path / "state" / "state.json",
                         lockdown_marker=tmp_path / "lockdown-active", topic=TOPIC)


def run(cfg, probe, ntfy, now=1_000_000.0, capsys=None):
    return health.run_once(cfg, probe, post=ntfy, now=now, out=open("/dev/null", "w"))


# ---- the four checks -----------------------------------------------------------------------------

def checks(cfg, probe):
    return {c.name: c for c in health.run_checks(cfg, probe).checks}


def test_all_healthy(cfg):
    r = health.run_checks(cfg, FakeProbe())
    assert [c.name for c in r.checks] == ["service", "tailnet", "funnel", "public"]
    assert not r.failing and r.cert_days == 80.0


@pytest.mark.parametrize("state", ["inactive", "failed", "activating"])
def test_service_not_active_fails(cfg, state):
    p = FakeProbe()
    p.service = state
    assert not checks(cfg, p)["service"].ok


@pytest.mark.parametrize("code", [200, 404, 500, 502])
def test_tailnet_must_answer_401(cfg, code):
    """200 would mean it serves strangers: that's a failure too, not just "up"."""
    p = FakeProbe()
    p.tailnet = code
    c = checks(cfg, p)["tailnet"]
    assert not c.ok and str(code) in c.detail


def test_tailnet_not_answering_fails(cfg):
    p = FakeProbe()
    p.errors["tailnet"] = ConnectionRefusedError()
    assert not checks(cfg, p)["tailnet"].ok


def test_funnel_off_fails(cfg):
    p = FakeProbe()
    p.funnel = {}
    assert not checks(cfg, p)["funnel"].ok
    p.funnel = {"AllowFunnel": {f"{HOST}:8443": True}}       # another port doesn't count
    assert not checks(cfg, p)["funnel"].ok


def test_funnel_status_unreadable_fails(cfg):
    p = FakeProbe()
    p.errors["funnel"] = RuntimeError("tailscaled not running")
    c = checks(cfg, p)["funnel"]
    assert not c.ok and "tailscaled not running" in c.detail


def test_public_passes_if_any_relay_works(cfg):
    p = FakeProbe()
    p.relays["198.51.100.1"] = ConnectionResetError()
    c = checks(cfg, p)["public"]
    assert c.ok and "198.51.100.2" in c.detail and "198.51.100.1" in c.detail


def test_public_fails_if_no_relay_works(cfg):
    p = FakeProbe()
    p.relays = {ip: ssl.SSLError("bad cert") for ip in p.ips}
    r = health.run_checks(cfg, p)
    assert not {c.name: c for c in r.checks}["public"].ok
    assert r.cert_days is None                                # no certificate to judge


@pytest.mark.parametrize("relay", [(404, b"nope", 80.0), (200, b"not json", 80.0),
                                   (200, json.dumps({"issuer": "https://evil.example/"}).encode(), 80.0)])
def test_public_needs_200_and_the_right_issuer(cfg, relay):
    p = FakeProbe()
    p.relays = {ip: relay for ip in p.ips}
    assert not checks(cfg, p)["public"].ok


def test_public_dns_failure_fails(cfg):
    p = FakeProbe()
    p.errors["dns"] = RuntimeError("public DNS lookup failed: timeout")
    assert not checks(cfg, p)["public"].ok


# ---- alert once on failure, once on recovery -------------------------------------------------------

def test_first_run_sends_one_started_test_notification(cfg):
    ntfy = FakeNtfy()
    assert run(cfg, FakeProbe(), ntfy) == 0
    assert ntfy.kinds() == ["vault-mcp monitoring is on"]
    assert "Test notification" in ntfy.sent[0]["body"]
    run(cfg, FakeProbe(), ntfy)
    assert len(ntfy.sent) == 1                                 # only ever once


def test_down_after_two_failing_runs_then_quiet_then_one_recovery(cfg):
    ntfy, p = FakeNtfy(), FakeProbe()
    run(cfg, p, ntfy)                                          # started
    p.service = "failed"
    assert run(cfg, p, ntfy, now=1_000_300) == 1               # first failure: no page yet (blip guard)
    assert ntfy.kinds() == ["vault-mcp monitoring is on"]
    run(cfg, p, ntfy, now=1_000_600)                           # second: page
    assert ntfy.kinds()[-1] == "vault-mcp DOWN: service"
    assert ntfy.sent[-1]["Priority"] == "high"
    for i in range(5):                                         # still down: no more pages
        run(cfg, p, ntfy, now=1_000_900 + 300 * i)
    assert len(ntfy.sent) == 2
    p.service = "active"
    assert run(cfg, p, ntfy, now=1_003_300) == 0
    assert ntfy.kinds()[-1] == "vault-mcp recovered"
    assert "Down for about 50 min" in ntfy.sent[-1]["body"]
    run(cfg, p, ntfy, now=1_003_600)
    assert len(ntfy.sent) == 3


def test_a_single_blip_never_pages(cfg):
    ntfy, p = FakeNtfy(), FakeProbe()
    run(cfg, p, ntfy)
    p.tailnet = 502
    run(cfg, p, ntfy)
    p.tailnet = 401
    run(cfg, p, ntfy)
    assert ntfy.kinds() == ["vault-mcp monitoring is on"]


def test_down_alert_lists_every_failing_check(cfg):
    ntfy, p = FakeNtfy(), FakeProbe()
    run(cfg, p, ntfy)
    p.funnel = {}
    p.relays = {ip: ConnectionResetError() for ip in p.ips}
    run(cfg, p, ntfy)
    run(cfg, p, ntfy)
    assert ntfy.kinds()[-1] == "vault-mcp DOWN: funnel, public"
    assert "FAIL funnel" in ntfy.sent[-1]["body"] and "FAIL public" in ntfy.sent[-1]["body"]


def test_a_failed_send_is_retried_next_run(cfg):
    p = FakeProbe()
    run(cfg, p, FakeNtfy())
    p.service = "failed"
    run(cfg, p, FakeNtfy())
    broken = FakeNtfy(status=500)
    assert run(cfg, p, broken) == 2                            # tried, refused
    ok = FakeNtfy()
    run(cfg, p, ok)
    assert ok.kinds() == ["vault-mcp DOWN: service"]           # retried, and only once
    run(cfg, p, ok)
    assert len(ok.sent) == 1


def test_a_failed_recovery_send_is_retried(cfg):
    p = FakeProbe()
    run(cfg, p, FakeNtfy())
    p.service = "failed"
    run(cfg, p, FakeNtfy())
    run(cfg, p, FakeNtfy())                                    # paged
    p.service = "active"
    run(cfg, p, FakeNtfy(status=ConnectionError("offline")))
    ok = FakeNtfy()
    run(cfg, p, ok)
    assert ok.kinds() == ["vault-mcp recovered"]


def test_unreachable_ntfy_is_retried_for_started_too(cfg):
    run(cfg, FakeProbe(), FakeNtfy(status=ConnectionError()))
    ok = FakeNtfy()
    run(cfg, FakeProbe(), ok)
    assert ok.kinds() == ["vault-mcp monitoring is on"]


# ---- certificate warning ---------------------------------------------------------------------------

def test_cert_warning_once_then_cleared_once(cfg):
    ntfy, p = FakeNtfy(), FakeProbe()
    run(cfg, p, ntfy)
    p.relays = {ip: (200, json.dumps({"issuer": f"https://{HOST}/"}).encode(), 13.5) for ip in p.ips}
    assert run(cfg, p, ntfy) == 0                              # a warning, not a failure
    assert ntfy.kinds()[-1] == "vault-mcp certificate expiring" and "13.5 days" in ntfy.sent[-1]["body"]
    run(cfg, p, ntfy)
    assert len(ntfy.sent) == 2
    p.relays = {ip: (200, json.dumps({"issuer": f"https://{HOST}/"}).encode(), 89.0) for ip in p.ips}
    run(cfg, p, ntfy)
    assert ntfy.kinds()[-1] == "vault-mcp certificate renewed"


def test_cert_at_exactly_14_days_is_fine(cfg):
    ntfy, p = FakeNtfy(), FakeProbe()
    p.relays = {ip: (200, json.dumps({"issuer": f"https://{HOST}/"}).encode(), 14.0) for ip in p.ips}
    run(cfg, p, ntfy)
    assert ntfy.kinds() == ["vault-mcp monitoring is on"]


# ---- lockdown --------------------------------------------------------------------------------------

def test_lockdown_marker_means_funnel_off_does_not_page(cfg):
    ntfy, p = FakeNtfy(), FakeProbe()
    run(cfg, p, ntfy)
    health.write_lockdown_marker(cfg.lockdown_marker)
    p.funnel = {}
    p.errors["dns"] = AssertionError("public check must be skipped while locked down")
    for _ in range(4):
        assert run(cfg, p, ntfy) == 0
    assert len(ntfy.sent) == 1
    r = health.run_checks(cfg, p)
    assert r.locked_down and all(c.ok for c in r.checks)
    assert "locked down since" in {c.name: c for c in r.checks}["funnel"].detail


def test_lockdown_still_watches_the_service_and_tailnet(cfg):
    ntfy, p = FakeNtfy(), FakeProbe()
    run(cfg, p, ntfy)
    health.write_lockdown_marker(cfg.lockdown_marker)
    p.funnel = {}
    p.service = "failed"
    run(cfg, p, ntfy)
    run(cfg, p, ntfy)
    assert ntfy.kinds()[-1] == "vault-mcp DOWN: service"


def test_funnel_back_on_clears_the_marker_and_monitoring_resumes(cfg):
    ntfy, p = FakeNtfy(), FakeProbe()
    run(cfg, p, ntfy)
    health.write_lockdown_marker(cfg.lockdown_marker)
    run(cfg, p, ntfy)                                          # Funnel is on again (step 13 re-run)
    assert not cfg.lockdown_marker.exists()
    p.funnel = {}                                              # now it going off is a real outage
    run(cfg, p, ntfy)
    run(cfg, p, ntfy)
    assert ntfy.kinds()[-1] == "vault-mcp DOWN: funnel, public" or ntfy.kinds()[-1].startswith("vault-mcp DOWN")


def test_lockdown_command_leaves_the_marker(tmp_path):
    from test_lockdown import FakeBox

    key = tmp_path / "oauth-signing-key"
    key.write_text("old\n")
    marker = tmp_path / "lockdown-active"
    steps = ld.lockdown(key, tmp_path / "oauth", run=FakeBox(), marker=marker)
    assert [s.name for s in steps][:2] == ["Funnel off", "Health check told"]
    assert all(s.ok for s in steps)
    assert "at" in json.loads(marker.read_text())


def test_lockdown_reports_an_unwritable_marker_and_carries_on(tmp_path):
    from test_lockdown import FakeBox

    key = tmp_path / "oauth-signing-key"
    key.write_text("old\n")
    blocker = tmp_path / "not-a-dir"
    blocker.write_text("")
    steps = ld.lockdown(key, tmp_path / "oauth", run=FakeBox(), marker=blocker / "lockdown-active")
    told = {s.name: s for s in steps}["Health check told"]
    assert not told.ok and "will page you" in told.detail
    assert {s.name: s for s in steps}["New signing key"].ok


def test_lockdown_cli_passes_the_default_marker(monkeypatch):
    seen = {}
    monkeypatch.setattr(sys, "argv", ["vault-mcp", "lockdown", "--yes"])
    monkeypatch.setattr(srvmod.os, "geteuid", lambda: 0)
    monkeypatch.setattr(ld, "lockdown", lambda *a, **kw: seen.update(kw) or [ld.Step("x", True, "")])
    srvmod.main()
    assert seen["marker"] == Path("/var/lib/vault-mcp/lockdown-active")


# ---- ntfy and the secret topic ---------------------------------------------------------------------

def test_messages_go_to_the_topic_and_the_topic_never_shows_in_output_or_state(cfg, capsys):
    p, ntfy = FakeProbe(), FakeNtfy()
    health.run_once(cfg, p, post=ntfy, now=1.0)
    p.service = "failed"
    health.run_once(cfg, p, post=ntfy, now=2.0)
    health.run_once(cfg, p, post=ntfy, now=3.0)
    health.run_once(cfg, p, post=FakeNtfy(status=500), now=4.0)
    out = capsys.readouterr()
    assert all(s["url"] == f"https://ntfy.sh/{TOPIC}" for s in ntfy.sent)
    assert TOPIC not in out.out + out.err
    assert TOPIC not in cfg.state_file.read_text()
    assert all(TOPIC not in s["body"] for s in ntfy.sent)


def test_topic_from_systemd_credential(tmp_path, monkeypatch):
    (tmp_path / "ntfy-topic").write_text(TOPIC + "\n")
    monkeypatch.setenv("CREDENTIALS_DIRECTORY", str(tmp_path))
    assert health.read_topic(None) == TOPIC


@pytest.mark.parametrize("bad", ["", "two words", "a/b", "   \n"])
def test_bad_topic_refused(tmp_path, bad):
    f = tmp_path / "t"
    f.write_text(bad)
    with pytest.raises(RuntimeError):
        health.read_topic(f)


def test_no_topic_at_all_refused(monkeypatch):
    monkeypatch.delenv("CREDENTIALS_DIRECTORY", raising=False)
    with pytest.raises(RuntimeError, match="no ntfy topic"):
        health.read_topic(None)


def test_test_notification(cfg, capsys):
    ntfy = FakeNtfy()
    assert health.send_test_notification(cfg, post=ntfy) == 0
    assert ntfy.kinds() == ["vault-mcp test notification"]
    assert health.send_test_notification(cfg, post=FakeNtfy(status=403)) == 2


def test_cli_test_notification_reads_the_topic_file(tmp_path, monkeypatch):
    (tmp_path / "topic").write_text(TOPIC)
    sent = []
    monkeypatch.setattr(health, "send", lambda cfg, alert, post=None: sent.append((cfg.topic, alert.kind)) or "id1")
    monkeypatch.setattr(sys, "argv", ["vault-mcp", "health", "--test-notification", "--topic-file", str(tmp_path / "topic")])
    with pytest.raises(SystemExit) as e:
        srvmod.main()
    assert e.value.code == 0 and sent == [(TOPIC, "test")]


# ---- the real TLS probe: verified against the public name ------------------------------------------

def _cert(name, days):
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "test CA")])
    now = datetime.datetime.now(datetime.timezone.utc)
    ca = (x509.CertificateBuilder().subject_name(ca_name).issuer_name(ca_name).public_key(ca_key.public_key())
          .serial_number(1).not_valid_before(now - datetime.timedelta(days=1)).not_valid_after(now + datetime.timedelta(days=365))
          .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
          .add_extension(x509.KeyUsage(digital_signature=True, key_cert_sign=True, crl_sign=True, content_commitment=False,
                                       key_encipherment=False, data_encipherment=False, key_agreement=False,
                                       encipher_only=False, decipher_only=False), critical=True)
          .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), critical=False)
          .sign(ca_key, hashes.SHA256()))
    key = ec.generate_private_key(ec.SECP256R1())
    leaf = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)]))
            .issuer_name(ca_name).public_key(key.public_key()).serial_number(2)
            .not_valid_before(now - datetime.timedelta(days=1)).not_valid_after(now + datetime.timedelta(days=days))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(name)]), critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False)
            .add_extension(x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .sign(ca_key, hashes.SHA256()))
    pem = lambda c: c.public_bytes(serialization.Encoding.PEM)
    key_pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    return pem(ca), pem(leaf), key_pem


@pytest.fixture
def tls_relay(tmp_path):
    """A local HTTPS server standing in for a Funnel relay, with a certificate for HOST good for 10 days."""
    ca, leaf, key = _cert(HOST, days=10)
    (tmp_path / "leaf.pem").write_bytes(leaf)
    (tmp_path / "key.pem").write_bytes(key)
    (tmp_path / "ca.pem").write_bytes(ca)

    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            body = json.dumps({"issuer": f"https://{HOST}/", "host_header": self.headers["Host"]}).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
    sctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    sctx.load_cert_chain(tmp_path / "leaf.pem", tmp_path / "key.pem")
    srv.socket = sctx.wrap_socket(srv.socket, server_side=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    cctx = ssl.create_default_context(cafile=str(tmp_path / "ca.pem"))
    yield srv.server_address[1], cctx
    srv.shutdown()


def test_probe_verifies_the_certificate_against_the_public_name(tls_relay):
    port, ctx = tls_relay
    probe = health.Probe(timeout=5, ssl_context=ctx, port=port)
    status, body, days = probe.fetch_via(HOST, "127.0.0.1", "/.well-known/oauth-authorization-server")
    assert status == 200 and json.loads(body)["host_header"].rsplit(":", 1)[0] == HOST  # :port only off 443
    assert 9 < days <= 10
    with pytest.raises(ssl.SSLCertVerificationError):
        probe.fetch_via("wrong.example.ts.net", "127.0.0.1", "/.well-known/oauth-authorization-server")


def test_probe_refuses_an_untrusted_certificate(tls_relay):
    port, _ = tls_relay
    probe = health.Probe(timeout=5, ssl_context=ssl.create_default_context(), port=port)  # system CAs only
    with pytest.raises(ssl.SSLCertVerificationError):
        probe.fetch_via(HOST, "127.0.0.1", "/")


def test_probe_cert_days_feed_the_warning(tls_relay, cfg):
    """End to end through the real TLS probe: a 10-day certificate triggers the warning."""
    port, ctx = tls_relay

    class P(FakeProbe):
        def __init__(self):
            super().__init__()
            self.ips = ["127.0.0.1"]
            self.real = health.Probe(timeout=5, ssl_context=ctx, port=port)

        def fetch_via(self, name, ip, path):
            return self.real.fetch_via(name, ip, path)

    ntfy = FakeNtfy()
    run(cfg, P(), ntfy)
    assert "vault-mcp certificate expiring" in ntfy.kinds()


# ---- the units -------------------------------------------------------------------------------------

def test_units_run_as_vault_mcp_with_the_topic_as_a_credential_and_every_5_minutes():
    svc = Path("deploy/vault-mcp-health.service").read_text()
    timer = Path("deploy/vault-mcp-health.timer").read_text()
    assert "User=vault-mcp" in svc and "LoadCredential=ntfy-topic:/etc/vault-mcp/ntfy-topic" in svc
    assert "ProtectHome=yes" in svc and "ProtectSystem=strict" in svc
    assert "--lockdown-marker /var/lib/vault-mcp/lockdown-active" in svc
    assert "OnUnitActiveSec=5min" in timer
    assert TOPIC not in svc and "ntfy.sh/" not in svc               # no topic in any committed file
