"""Reload profiles.yaml without a restart.

The file is checked every couple of seconds and on SIGHUP (``systemctl reload vault-mcp``). A change is
validated in full first: the YAML, every profile, and with OAuth on, no loopback tailnet address and no
callback listed for two agents. If it's valid, the new profiles take effect from the next request, and so
does the callback -> agent map for OAuth. If it isn't, the running profiles are kept and the error is
logged. Every attempt is recorded in the audit log as agent "vault-mcp", tool "reload_profiles".

A file whose content didn't change (it was only touched) isn't reloaded; SIGHUP always reloads.
"""

from __future__ import annotations

import hashlib
import signal
import sys
import threading
from collections.abc import Callable
from pathlib import Path

from .auth import Auth
from .oauth import check_no_loopback_addresses, client_id_map, redirect_map
from .profiles import Profiles


class ProfileReloader:
    def __init__(self, config: Path, auth: Auth, audit, on_reload: Callable[[Profiles], dict] | None = None,
                 interval: float = 2.0):
        self.config = config
        self.auth = auth
        self.audit = audit
        self.on_reload = on_reload
        self.interval = interval
        self._stamp = self._file_stamp()
        self._digest = self._file_digest()
        self._hup = threading.Event()
        self._stop = threading.Event()
        self._lock = threading.Lock()
        self._thread: threading.Thread | None = None

    # ---- the file ----------------------------------------------------------------------

    def _file_stamp(self):
        try:
            st = self.config.stat()
        except OSError:
            return None
        return (st.st_ino, st.st_mtime_ns, st.st_size)

    def _file_digest(self) -> str | None:
        try:
            return hashlib.sha256(self.config.read_bytes()).hexdigest()
        except OSError:
            return None

    # ---- reloading ---------------------------------------------------------------------

    def validate(self, text: str) -> tuple[Profiles, tuple[dict, dict] | None]:
        """The new profiles (and OAuth callback and client ID maps), or raise if they're invalid."""
        profiles = Profiles.parse(text)
        mapping = None
        if self.auth.oauth is not None:
            check_no_loopback_addresses(profiles)
            mapping = (redirect_map(profiles), client_id_map(profiles))
        return profiles, mapping

    def reload(self, trigger: str) -> bool:
        """Validate and apply the file as it is now. True if the new profiles are in use."""
        with self._lock:
            try:
                data = self.config.read_bytes()
                profiles, mapping = self.validate(data.decode("utf-8"))
            except Exception as e:  # noqa: BLE001 - any problem with the new file keeps the old profiles
                reason = f"{type(e).__name__}: {e}"
                print(f"vault-mcp: profiles.yaml not reloaded ({trigger}), keeping the running profiles: {reason}",
                      file=sys.stderr)
                self.audit.record("vault-mcp", "reload_profiles", {"trigger": trigger}, "invalid", reason)
                return False
            self.auth.profiles = profiles
            if mapping is not None:
                self.auth.oauth.set_redirect_map(mapping[0])
                self.auth.oauth.set_client_id_map(mapping[1])
            self._digest = hashlib.sha256(data).hexdigest()
            extra: dict = {}
            if self.on_reload is not None:
                try:
                    extra = self.on_reload(profiles) or {}
                except Exception as e:  # noqa: BLE001 - the reload itself succeeded
                    extra = {"access_md_error": f"{type(e).__name__}: {e}"}
            self.audit.record("vault-mcp", "reload_profiles",
                              {"trigger": trigger, "agents": [p.name for p in profiles], **extra}, "ok")
            print(f"vault-mcp: profiles.yaml reloaded ({trigger}): {', '.join(p.name for p in profiles)}",
                  file=sys.stderr)
            return True

    def check(self) -> None:
        """One poll: reload on SIGHUP, or when the file's content changed."""
        stamp = self._file_stamp()
        if self._hup.is_set():
            self._hup.clear()
            self._stamp = stamp
            self.reload("signal")
            return
        if stamp == self._stamp:
            return
        self._stamp = stamp
        if stamp is None:
            self.audit.record("vault-mcp", "reload_profiles", {"trigger": "file"}, "invalid",
                              f"{self.config} is missing; keeping the running profiles")
            print(f"vault-mcp: {self.config} is missing; keeping the running profiles", file=sys.stderr)
            return
        if self._file_digest() != self._digest:
            self.reload("file")

    # ---- running -------------------------------------------------------------------------

    def request_reload(self) -> None:
        """From the SIGHUP handler: just set a flag; the watcher thread does the work."""
        self._hup.set()

    def install_sighup(self):
        """Make SIGHUP request a reload (uvicorn leaves SIGHUP alone). Returns the previous handler."""
        return signal.signal(signal.SIGHUP, lambda signum, frame: self.request_reload())

    def start(self) -> None:
        def loop():
            while not self._stop.wait(self.interval):
                try:
                    self.check()
                except Exception as e:  # noqa: BLE001 - never let the watcher die
                    print(f"vault-mcp: profile watcher error: {e}", file=sys.stderr)
        self._thread = threading.Thread(target=loop, name="profile-reloader", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=5)
