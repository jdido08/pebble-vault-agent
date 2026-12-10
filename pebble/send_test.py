#!/usr/bin/env python3
"""Send a signed Pebble Index TEST event (X-Index-Test: true) to the receiver.
Usage: send_test.py [URL] [--bad-sig]   (default URL https://myhost.example-tailnet.ts.net:8443/)"""
import hashlib, hmac, sys, time, uuid, urllib.request, urllib.error
from pathlib import Path

args = [a for a in sys.argv[1:] if not a.startswith("--")]
url = args[0] if args else "https://myhost.example-tailnet.ts.net:8443/"
secret = (Path.home() / ".config/pebble-agent/secret").read_text().strip().encode()
ts, delivery, trigger = str(int(time.time())), str(uuid.uuid4()), "single-click-hold"
boundary = "pebbletest" + uuid.uuid4().hex
fields = {"transcription": "This is a test note from send_test.py", "recordedAt": str(int(time.time() * 1000)), "client": "ring"}
body = b"".join(
    f'--{boundary}\r\nContent-Disposition: form-data; name="{k}"\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n{v}\r\n'.encode()
    for k, v in fields.items()) + f"--{boundary}--\r\n".encode()
sig = hmac.new(secret, f"v1\n{ts}\n{delivery}\n{trigger}\n1\n".encode() + body, hashlib.sha256).hexdigest()
if "--bad-sig" in sys.argv:
    sig = "0" * 64
req = urllib.request.Request(url, data=body, method="POST", headers={
    "Content-Type": f"multipart/form-data; boundary={boundary}", "X-Index-Webhook-Version": "1",
    "X-Index-Timestamp": ts, "X-Index-Delivery": delivery, "X-Index-Trigger": trigger,
    "X-Index-Test": "true", "X-Index-Signature": sig})
try:
    with urllib.request.urlopen(req, timeout=15) as r:
        print(r.status, r.read().decode())
except urllib.error.HTTPError as e:
    print(e.code, e.read().decode())
