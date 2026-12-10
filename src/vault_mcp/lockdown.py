"""`vault-mcp lockdown`: cut every public and OAuth path into the vault in one step.

Run as root (`sudo /opt/vault-mcp/venv/bin/vault-mcp lockdown`). In order:

1. **Funnel off.** Every Funnel entry on the ThinkPad is turned off (normally just port 443), then
   `tailscale funnel status` is checked to confirm nothing is public. Strangers and Duet can no longer
   reach the public listener at all.
2. **New OAuth signing key.** vault-mcp's OAuth access and refresh tokens are JWTs signed with this
   key, so replacing it makes every one of them invalid, wherever it is. The encrypted OAuth state is
   keyed off it too.
3. **OAuth state wiped.** The encrypted client registrations and GitHub tokens in the state folder
   are deleted, so no client registration or upstream GitHub token survives.
4. **Service restarted**, so the new key is loaded (it is only read at start).
5. **Lockdown marker** left for the health check (`vault-mcp health`), so Funnel being off doesn't
   page. The health check clears it by itself once Funnel is turned back on.

Every step runs even if an earlier one fails, and the command exits non-zero if any failed. The
tailnet side is untouched: Claude Code's token and Harold's tailnet address keep working.

To come back: turn Funnel on again (RUNBOOK-phase4.md step 13) and reconnect the connector in Claude,
which signs in afresh. Optionally also revoke the app on GitHub (Settings > Applications > Authorized
OAuth Apps > vault-mcp), though no vault-mcp token signed with the old key can be used either way.
"""

from __future__ import annotations

import base64
import json
import os
import secrets
import shutil
import subprocess
import tempfile
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path

DEFAULT_SIGNING_KEY = Path("/etc/vault-mcp/oauth-signing-key")
DEFAULT_OAUTH_STATE = Path("/var/lib/vault-mcp/oauth")
DEFAULT_SERVICE = "vault-mcp"
DEFAULT_MARKER = Path("/var/lib/vault-mcp/lockdown-active")

Runner = Callable[[Sequence[str]], subprocess.CompletedProcess]


def _run(cmd: Sequence[str]) -> subprocess.CompletedProcess:
    return subprocess.run(list(cmd), capture_output=True, text=True, timeout=60)


@dataclass
class Step:
    name: str
    ok: bool
    detail: str


def funnel_entries(status: dict) -> list[str]:
    """host:port entries Funnel exposes, from `tailscale funnel status --json`."""
    return sorted(hp for hp, on in (status.get("AllowFunnel") or {}).items() if on)


def _funnel_status(run: Runner) -> dict:
    r = run(["tailscale", "funnel", "status", "--json"])
    if r.returncode != 0:
        raise RuntimeError((r.stderr or r.stdout).strip() or f"exit {r.returncode}")
    return json.loads(r.stdout or "{}")


def funnel_off(run: Runner) -> Step:
    try:
        entries = funnel_entries(_funnel_status(run))
        errors = []
        for hp in entries:
            port = hp.rsplit(":", 1)[1]
            r = run(["tailscale", "funnel", f"--https={port}", "off"])
            if r.returncode != 0:
                errors.append(f"{hp}: {(r.stderr or r.stdout).strip()}")
        left = funnel_entries(_funnel_status(run))
    except (RuntimeError, OSError, ValueError, subprocess.SubprocessError) as e:
        return Step("Funnel off", False, f"couldn't check or change Funnel: {e}")
    if left:
        return Step("Funnel off", False, f"still public: {', '.join(left)}" + (f" ({'; '.join(errors)})" if errors else ""))
    if not entries:
        return Step("Funnel off", True, "Funnel was already off")
    return Step("Funnel off", True, f"turned off {', '.join(entries)}; nothing is public")


def new_signing_key() -> str:
    return base64.b64encode(secrets.token_bytes(48)).decode()


def rotate_signing_key(path: Path) -> Step:
    if not path.exists():
        return Step("New signing key", True, f"no key at {path}: OAuth isn't set up, nothing to revoke")
    try:
        st = path.stat()
        fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".oauth-signing-key-", suffix=".tmp")
        try:
            with os.fdopen(fd, "w") as f:
                f.write(new_signing_key() + "\n")
                f.flush()
                os.fsync(f.fileno())
            os.chmod(tmp, 0o600)
            if os.geteuid() == 0:
                os.chown(tmp, st.st_uid, st.st_gid)
            os.replace(tmp, path)
        except BaseException:
            Path(tmp).unlink(missing_ok=True)
            raise
    except OSError as e:
        return Step("New signing key", False, f"couldn't replace {path}: {e}")
    return Step("New signing key", True, f"replaced {path}: every OAuth access and refresh token is now invalid")


def wipe_oauth_state(path: Path) -> Step:
    if not path.exists():
        return Step("OAuth state wiped", True, f"nothing at {path}")
    try:
        shutil.rmtree(path)
    except OSError as e:
        return Step("OAuth state wiped", False, f"couldn't delete {path}: {e}")
    return Step("OAuth state wiped", True, f"deleted {path} (client registrations and GitHub tokens)")


def restart(run: Runner, service: str) -> Step:
    r = run(["systemctl", "restart", service])
    if r.returncode != 0:
        return Step("Service restarted", False, (r.stderr or r.stdout).strip() or f"exit {r.returncode}")
    active = run(["systemctl", "is-active", service])
    if active.stdout.strip() != "active":
        return Step("Service restarted", False, f"{service} is {active.stdout.strip() or 'not active'} after restart")
    return Step("Service restarted", True, f"{service} is running with the new key")


def leave_marker(path: Path) -> Step:
    from .health import write_lockdown_marker

    try:
        write_lockdown_marker(path)
    except OSError as e:
        return Step("Health check told", False, f"couldn't write {path}: {e} (Funnel being off will page you)")
    return Step("Health check told", True, f"wrote {path}: Funnel being off won't page until it's back on")


def lockdown(signing_key: Path = DEFAULT_SIGNING_KEY, oauth_state: Path = DEFAULT_OAUTH_STATE,
             service: str = DEFAULT_SERVICE, run: Runner = _run, do_restart: bool = True,
             marker: Path | None = None) -> list[Step]:
    """All the steps, in order, each attempted whatever happened before it. The CLI always passes
    `marker` (DEFAULT_MARKER unless told otherwise); None skips that step."""
    steps = [funnel_off(run)]
    if marker is not None:  # right after Funnel goes off, before anything that could take a while
        steps.append(leave_marker(marker))
    steps += [rotate_signing_key(signing_key), wipe_oauth_state(oauth_state)]
    if do_restart:
        steps.append(restart(run, service))
    else:
        steps.append(Step("Service restarted", False, f"skipped (--no-restart): run `systemctl restart {service}` "
                                                      "or old OAuth tokens keep working until it restarts"))
    return steps
