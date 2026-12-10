"""`vault-mcp lockdown`: Funnel off, every OAuth token revoked (new signing key, state wiped), restart."""

import json
import os
import stat
import subprocess
import sys

import pytest

from test_oauth import Server, mcp_status, signed_in, whoami
from vault_mcp import lockdown as ld
from vault_mcp import server as srvmod


class FakeBox:
    """Stands in for `tailscale` and `systemctl`, recording every command in order."""

    def __init__(self, funnel=("thinkpad.example.ts.net:443",), off_works=True, restart_works=True,
                 tailscale_missing=False):
        self.funnel = {hp: True for hp in funnel}
        self.off_works = off_works
        self.restart_works = restart_works
        self.tailscale_missing = tailscale_missing
        self.calls = []
        self.active = True

    def __call__(self, cmd):
        cmd = list(cmd)
        self.calls.append(cmd)
        ok = lambda out="": subprocess.CompletedProcess(cmd, 0, out, "")
        fail = lambda err: subprocess.CompletedProcess(cmd, 1, "", err)
        if cmd[0] == "tailscale":
            if self.tailscale_missing:
                raise FileNotFoundError("tailscale")
            if cmd[1:] == ["funnel", "status", "--json"]:
                return ok(json.dumps({"AllowFunnel": self.funnel} if self.funnel else {}))
            if cmd[1] == "funnel" and cmd[-1] == "off":
                if not self.off_works:
                    return fail("permission denied")
                port = cmd[2].split("=", 1)[1]
                self.funnel = {hp: on for hp, on in self.funnel.items() if not hp.endswith(":" + port)}
                return ok()
        if cmd[:2] == ["systemctl", "restart"]:
            if not self.restart_works:
                self.active = False
                return fail("Job for vault-mcp.service failed")
            return ok()
        if cmd[:2] == ["systemctl", "is-active"]:
            return ok("active\n" if self.active else "failed\n")
        raise AssertionError(f"unexpected command {cmd}")


@pytest.fixture
def files(tmp_path):
    key = tmp_path / "oauth-signing-key"
    key.write_text("old-key-material\n")
    key.chmod(0o600)
    state = tmp_path / "oauth"
    (state / "clients").mkdir(parents=True)
    (state / "clients" / "abc.json").write_text("{}")
    return key, state


def names(steps):
    return [(s.name, s.ok) for s in steps]


def test_full_lockdown_does_all_four_steps_in_order(files):
    key, state = files
    box = FakeBox()
    steps = ld.lockdown(key, state, "vault-mcp", run=box)
    assert names(steps) == [("Funnel off", True), ("New signing key", True),
                            ("OAuth state wiped", True), ("Service restarted", True)]
    assert box.funnel == {}
    assert ["tailscale", "funnel", "--https=443", "off"] in box.calls
    # Funnel goes off before anything else, and the restart comes last.
    assert box.calls[0][:2] == ["tailscale", "funnel"]
    assert box.calls[-2:] == [["systemctl", "restart", "vault-mcp"], ["systemctl", "is-active", "vault-mcp"]]
    new = key.read_text().strip()
    assert new != "old-key-material" and len(new) == 64
    assert stat.S_IMODE(key.stat().st_mode) == 0o600
    assert not state.exists()
    assert not [p for p in key.parent.iterdir() if p.name.startswith(".oauth-signing-key-")]


def test_every_funnel_entry_is_turned_off(files):
    key, state = files
    box = FakeBox(funnel=("thinkpad.example.ts.net:443", "thinkpad.example.ts.net:8443"))
    steps = ld.lockdown(key, state, run=box)
    assert steps[0].ok and box.funnel == {}
    assert ["tailscale", "funnel", "--https=8443", "off"] in box.calls


def test_funnel_already_off_is_fine(files):
    key, state = files
    steps = ld.lockdown(key, state, run=FakeBox(funnel=()))
    assert steps[0].ok and "already off" in steps[0].detail


def test_each_key_is_new(files):
    key, state = files
    ld.lockdown(key, state, run=FakeBox())
    first = key.read_text()
    ld.lockdown(key, state, run=FakeBox())
    assert key.read_text() != first


def test_funnel_failure_is_reported_but_tokens_are_still_revoked(files):
    key, state = files
    steps = ld.lockdown(key, state, run=FakeBox(off_works=False))
    assert names(steps) == [("Funnel off", False), ("New signing key", True),
                            ("OAuth state wiped", True), ("Service restarted", True)]
    assert "still public" in steps[0].detail
    assert not state.exists()


def test_missing_tailscale_is_reported_and_the_rest_still_runs(files):
    key, state = files
    steps = ld.lockdown(key, state, run=FakeBox(tailscale_missing=True))
    assert not steps[0].ok and all(s.ok for s in steps[1:])


def test_failed_restart_is_reported(files):
    key, state = files
    steps = ld.lockdown(key, state, run=FakeBox(restart_works=False))
    assert names(steps)[-1] == ("Service restarted", False)


def test_no_restart_is_flagged_as_incomplete(files):
    key, state = files
    box = FakeBox()
    steps = ld.lockdown(key, state, run=box, do_restart=False)
    assert steps[-1].name == "Service restarted" and not steps[-1].ok
    assert not any(c[0] == "systemctl" for c in box.calls)


def test_without_oauth_set_up_there_is_nothing_to_revoke(tmp_path):
    steps = ld.lockdown(tmp_path / "no-key", tmp_path / "no-state", run=FakeBox(funnel=()))
    assert all(s.ok for s in steps)
    assert not (tmp_path / "no-key").exists()


# ---- the real effect on an OAuth sign-in ---------------------------------------------------

def test_oauth_tokens_stop_working_after_lockdown(tmp_path):
    """Sign in as Duet, lock down, restart with the new key: the old access and refresh tokens are refused."""
    key = tmp_path / "oauth-signing-key"
    key.write_text(ld.new_signing_key() + "\n")
    with Server(tmp_path, signing_key=key.read_text().strip()) as s:
        client_id, tokens = signed_in(s)
        assert whoami(s, tokens["access_token"])["agent"] == "duet"
        state = s.tmp / "oauth"
        assert state.exists()

    steps = ld.lockdown(key, state, run=FakeBox())
    assert all(st.ok for st in steps)

    with Server(tmp_path, signing_key=key.read_text().strip()) as s:  # "the restart"
        assert mcp_status(s, tokens["access_token"]) == 401
        r = __import__("test_oauth").refresh(s, client_id, tokens["refresh_token"])
        assert r.status_code in (400, 401)
        # A fresh sign-in works again (once Funnel is back on, this is what reconnecting does).
        _, fresh = signed_in(s)
        assert whoami(s, fresh["access_token"])["agent"] == "duet"


def test_new_signing_key_alone_revokes_tokens(tmp_path):
    """Each half of the revocation works by itself: with the state left in place, the new key alone
    makes the old access and refresh tokens fail."""
    key = tmp_path / "oauth-signing-key"
    key.write_text(ld.new_signing_key() + "\n")
    with Server(tmp_path, signing_key=key.read_text().strip()) as s:
        client_id, tokens = signed_in(s)
        assert mcp_status(s, tokens["access_token"]) != 401
    assert ld.rotate_signing_key(key).ok
    assert (tmp_path / "oauth").exists()               # state not wiped
    with Server(tmp_path, signing_key=key.read_text().strip()) as s:
        assert mcp_status(s, tokens["access_token"]) == 401
        r = __import__("test_oauth").refresh(s, client_id, tokens["refresh_token"])
        assert r.status_code in (400, 401)


def test_wiping_state_alone_revokes_tokens(tmp_path):
    """And with the key kept, wiping the state (the upstream GitHub tokens) also refuses them."""
    with Server(tmp_path) as s:
        _, tokens = signed_in(s)
        assert mcp_status(s, tokens["access_token"]) != 401
    assert ld.wipe_oauth_state(tmp_path / "oauth").ok
    with Server(tmp_path) as s:
        assert mcp_status(s, tokens["access_token"]) == 401


# ---- the command ----------------------------------------------------------------------------

def run_cli(monkeypatch, capsys, args, euid=0, steps=None, tty=False, answer=""):
    monkeypatch.setattr(sys, "argv", ["vault-mcp", "lockdown", *args])
    monkeypatch.setattr(srvmod.os, "geteuid", lambda: euid)
    monkeypatch.setattr(sys.stdin, "isatty", lambda: tty, raising=False)
    monkeypatch.setattr("builtins.input", lambda prompt="": answer)
    called = []
    monkeypatch.setattr(ld, "lockdown", lambda *a, **kw: called.append((a, kw)) or steps or [
        ld.Step("Funnel off", True, "x"), ld.Step("New signing key", True, "x"),
        ld.Step("OAuth state wiped", True, "x"), ld.Step("Service restarted", True, "x")])
    code = 0
    try:
        srvmod.main()
    except SystemExit as e:
        code = e.code
    out = capsys.readouterr()
    return code, out.out + out.err, called


def test_cli_needs_root(monkeypatch, capsys):
    code, out, called = run_cli(monkeypatch, capsys, ["--yes"], euid=1000)
    assert code and "needs root" in str(code) and not called


def test_cli_unattended_needs_yes(monkeypatch, capsys):
    code, out, called = run_cli(monkeypatch, capsys, [], tty=False)
    assert "--yes" in str(code) and not called


def test_cli_asks_for_the_word(monkeypatch, capsys):
    code, _, called = run_cli(monkeypatch, capsys, [], tty=True, answer="yes")
    assert "nothing done" in str(code) and not called
    code, out, called = run_cli(monkeypatch, capsys, [], tty=True, answer="LOCKDOWN")
    assert not code and called and "Locked down" in out


def test_cli_exits_nonzero_if_a_step_failed(monkeypatch, capsys):
    steps = [ld.Step("Funnel off", False, "still public"), ld.Step("New signing key", True, "x")]
    code, out, _ = run_cli(monkeypatch, capsys, ["--yes"], steps=steps)
    assert code and "FAIL  Funnel off: still public" in out
