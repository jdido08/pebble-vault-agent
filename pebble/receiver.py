#!/usr/bin/env python3
"""Pebble Index webhook receiver for the ThinkPad.

Flow: ring -> Pebble app -> HTTPS (tailscale serve, tailnet only) -> this server on 127.0.0.1:8790
  1. Verify the HMAC signature, timestamp and delivery id (de-dup).
  2. Save the transcript to the vault: ~/vault/agents/inbox/pebble/<timestamp>.md
  3. Reply 200 to the app straight away.
  4. In the background (PEBBLE_WORKERS at a time, default 2), run `claude -p` in ~/workspace/pebble-agent
     (its CLAUDE.md + .claude/settings.json decide what it may do), then append
     Claude's one-line result under the note.

Standard library only (Python 3.12+). Config comes from environment variables
(see pebble-receiver.service); the signing secret is read from a file, never logged.
"""

import email.parser
import email.policy
import hashlib
import hmac
import json
import logging
import os
import queue
import subprocess
import threading
import time
import urllib.request
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from zoneinfo import ZoneInfo

HOME = Path.home()
LISTEN_HOST = "127.0.0.1"
LISTEN_PORT = int(os.environ.get("PEBBLE_PORT", "8790"))
SECRET_FILE = Path(os.environ.get("PEBBLE_SECRET_FILE", HOME / ".config/pebble-agent/secret"))
INBOX_DIR = Path(os.environ.get("PEBBLE_INBOX_DIR", HOME / "vault/agents/inbox/pebble"))
AGENT_DIR = Path(os.environ.get("PEBBLE_AGENT_DIR", HOME / "workspace/pebble-agent"))
STATE_FILE = Path(os.environ.get("PEBBLE_STATE_FILE", HOME / ".local/state/pebble-agent/seen.json"))
CLAUDE_BIN = os.environ.get("PEBBLE_CLAUDE_BIN", str(HOME / ".npm-global/bin/claude"))
RUN_CLAUDE = os.environ.get("PEBBLE_RUN_CLAUDE", "1") == "1"  # set 0 for capture-only
NTFY_URL = os.environ.get("PEBBLE_NTFY_URL", "")  # optional: ntfy topic URL for a phone alert
TZ = ZoneInfo("America/New_York")
MAX_BODY = 2 * 1024 * 1024  # Transcription-only payloads are tiny
MAX_SKEW = 300  # seconds
CLAUDE_TIMEOUT = int(os.environ.get("PEBBLE_CLAUDE_TIMEOUT", "1200"))  # research notes can take a while
WORKERS = int(os.environ.get("PEBBLE_WORKERS", "2"))  # so a long research run doesn't hold up a quick to-do

log = logging.getLogger("pebble")
jobs: "queue.Queue[tuple[Path, str, datetime]]" = queue.Queue()
seen_lock = threading.Lock()


def load_secret() -> bytes:
    return SECRET_FILE.read_text().strip().encode()


def load_seen() -> list[str]:
    try:
        return json.loads(STATE_FILE.read_text())
    except (FileNotFoundError, ValueError):
        return []


def mark_seen(delivery_id: str) -> bool:
    """Return False if this delivery was already handled."""
    with seen_lock:
        seen = load_seen()
        if delivery_id in seen:
            return False
        seen = (seen + [delivery_id])[-500:]
        STATE_FILE.parent.mkdir(parents=True, exist_ok=True)
        STATE_FILE.write_text(json.dumps(seen))
        return True


def parse_multipart(content_type: str, body: bytes) -> dict[str, str]:
    msg = email.parser.BytesParser(policy=email.policy.HTTP).parsebytes(
        b"Content-Type: " + content_type.encode() + b"\r\n\r\n" + body
    )
    fields = {}
    for part in msg.iter_parts():
        name = part.get_param("name", header="content-disposition")
        if name and name != "audio":
            fields[name] = part.get_content() if part.get_content_maintype() == "text" else part.get_payload(decode=True).decode("utf-8", "replace")
    return fields


def save_note(transcript: str, recorded: datetime, delivery_id: str) -> Path:
    INBOX_DIR.mkdir(parents=True, exist_ok=True)
    path = INBOX_DIR / f"{recorded:%Y-%m-%d-%H%M%S}.md"
    path.write_text(
        "---\n"
        "agent: pebble\n"
        "project: general\n"
        "status: active\n"
        "tags: [pebble]\n"
        f"recorded: {recorded.isoformat(timespec='seconds')}\n"
        f"delivery: {delivery_id}\n"
        "---\n\n"
        f"{transcript.strip()}\n"
    )
    return path


def append_result(path: Path, text: str) -> None:
    with path.open("a") as f:
        f.write(f"\n**Done ({datetime.now(TZ):%H:%M}):** {text.strip()}\n")


def notify(text: str) -> None:
    if not NTFY_URL:
        return
    try:
        urllib.request.urlopen(urllib.request.Request(
            NTFY_URL, data=text.encode(), headers={"Title": "Pebble"}, method="POST"), timeout=10)
    except Exception as e:
        log.warning("ntfy failed: %s", type(e).__name__)


def worker() -> None:
    while True:
        path, transcript, recorded = jobs.get()
        prompt = (
            f"Voice note from John's Pebble ring, recorded {recorded:%A %Y-%m-%d %H:%M} ET.\n"
            f"Saved at: agents/inbox/pebble/{path.name}\n\n"
            f"Transcript:\n<<<\n{transcript.strip()}\n>>>\n\n"
            "Act on it following CLAUDE.md. Finish with ONE line saying what you did."
        )
        try:
            out = subprocess.run(
                [CLAUDE_BIN, "-p", prompt, "--output-format", "text"],
                cwd=AGENT_DIR, capture_output=True, text=True, timeout=CLAUDE_TIMEOUT,
            )
            result = out.stdout.strip().splitlines()[-1] if out.stdout.strip() else f"Claude exited {out.returncode} with no output."
        except subprocess.TimeoutExpired:
            result = f"Claude timed out after {CLAUDE_TIMEOUT // 60} min; nothing confirmed. Please check this note."
        except Exception as e:  # keep the worker alive
            result = f"Could not run Claude ({type(e).__name__})."
        append_result(path, result)
        notify(result)
        log.info("handled %s: %s", path.name, result)
        jobs.task_done()


class Handler(BaseHTTPRequestHandler):
    server_version = "pebble-receiver"

    def _reply(self, code: int, msg: str = "") -> None:
        self.send_response(code)
        self.send_header("Content-Type", "text/plain")
        self.end_headers()
        self.wfile.write(msg.encode())

    def do_GET(self):
        self._reply(404)

    def do_POST(self):
        h = self.headers
        length = int(h.get("Content-Length") or 0)
        if length <= 0 or length > MAX_BODY:
            return self._reply(413)
        body = self.rfile.read(length)

        ts, sig = h.get("X-Index-Timestamp", ""), h.get("X-Index-Signature", "")
        delivery, trigger = h.get("X-Index-Delivery", ""), h.get("X-Index-Trigger", "")
        is_test = h.get("X-Index-Test", "").lower() == "true"
        if h.get("X-Index-Webhook-Version") != "1" or not (ts and sig and delivery and trigger):
            return self._reply(401)
        try:
            if abs(time.time() - int(ts)) > MAX_SKEW:
                return self._reply(401)
        except ValueError:
            return self._reply(401)
        signed = f"v1\n{ts}\n{delivery}\n{trigger}\n{'1' if is_test else '0'}\n".encode() + body
        expected = hmac.new(load_secret(), signed, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected, sig.lower()):
            log.warning("bad signature from %s", self.client_address[0])
            return self._reply(401)

        if not mark_seen(delivery):
            return self._reply(200, "duplicate")

        fields = parse_multipart(h.get("Content-Type", ""), body)
        if is_test:
            log.info("test event ok: %r", fields.get("transcription", ""))
            return self._reply(200, "test ok")

        transcript = fields.get("transcription", "").strip()
        if not transcript:
            return self._reply(200, "no transcript")
        try:
            recorded = datetime.fromtimestamp(int(fields.get("recordedAt", "0")) / 1000, TZ)
        except ValueError:
            recorded = datetime.now(TZ)

        path = save_note(transcript, recorded, delivery)
        log.info("saved %s", path.name)
        if RUN_CLAUDE:
            jobs.put((path, transcript, recorded))
        self._reply(200, "saved")

    def log_message(self, fmt, *args):  # quiet default access log
        log.debug(fmt, *args)


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    load_secret()  # fail fast if the secret file is missing
    for _ in range(WORKERS):
        threading.Thread(target=worker, daemon=True).start()
    ThreadingHTTPServer((LISTEN_HOST, LISTEN_PORT), Handler).serve_forever()


if __name__ == "__main__":
    main()
