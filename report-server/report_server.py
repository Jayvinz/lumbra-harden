#!/usr/bin/env python3
"""Minimal self-hosted receiver for Lumbra harden enforcement events.

Stdlib only (no third-party packages). Accepts JSON events from the hardened desktop/Android
runtime at ``POST /event``, verifies the optional HMAC-SHA256 signature produced by the runtime
when a report secret was baked into the build, rejects replayed nonces and stores every accepted
event in SQLite for later aggregation via ``report_cli.py``.

Request contract
----------------
POST /event
  Content-Type: application/json
  X-Harden-Timestamp: <unix epoch milliseconds>
  X-Harden-Signature: hex(HMAC-SHA256(secret, "<timestamp>\\n<body>"))   (required unless --allow-unsigned)

Body (produced by EventReporter / HardenChecks):
  {"time":"2026-...Z","nonce":"uuid","platform":"jvm"|"android","pid":123,
   "signals":["..."], ...optional platform fields...}

Responses:
  200 {"status":"accepted","id":<n>}
  400 invalid JSON/schema
  401 missing/bad signature or timestamp outside the allowed skew
  409 replayed nonce
  413 body too large
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import re
import sqlite3
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

MAX_BODY_BYTES = 64 * 1024
MAX_SIGNALS = 64
MAX_SIGNAL_LEN = 256
DEFAULT_MAX_SKEW_S = 300
NONCE_RE = re.compile(r"^[A-Za-z0-9._:-]{8,128}$")

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    received_at INTEGER NOT NULL,
    event_time TEXT,
    nonce TEXT UNIQUE,
    platform TEXT NOT NULL,
    pid INTEGER,
    sdk INTEGER,
    os TEXT,
    java TEXT,
    signals TEXT NOT NULL,
    raw TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS nonces (
    nonce TEXT PRIMARY KEY,
    seen_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_events_received ON events(received_at);
CREATE INDEX IF NOT EXISTS idx_events_platform ON events(platform);
"""


def init_db(path: str) -> sqlite3.Connection:
    conn = sqlite3.connect(path, check_same_thread=False)
    conn.executescript(SCHEMA)
    conn.commit()
    return conn


def expected_signature(secret: str, timestamp: str, body: str) -> str:
    msg = (timestamp + "\n" + body).encode("utf-8")
    return hmac.new(secret.encode("utf-8"), msg, hashlib.sha256).hexdigest()


def validate_event(obj: Any) -> tuple[bool, str]:
    if not isinstance(obj, dict):
        return False, "body must be a JSON object"
    signals = obj.get("signals")
    if not isinstance(signals, list) or not signals:
        return False, "signals must be a non-empty array"
    if len(signals) > MAX_SIGNALS:
        return False, "too many signals"
    for s in signals:
        if not isinstance(s, str) or not s or len(s) > MAX_SIGNAL_LEN:
            return False, "each signal must be a non-empty string <= 256 chars"
    if obj.get("platform") not in ("jvm", "android"):
        return False, "platform must be jvm or android"
    if "nonce" in obj and obj["nonce"] is not None:
        nonce = obj["nonce"]
        if not isinstance(nonce, str) or not NONCE_RE.match(nonce):
            return False, "nonce must match [A-Za-z0-9._:-]{8,128}"
    if "pid" in obj and obj["pid"] is not None and not isinstance(obj["pid"], int):
        return False, "pid must be an integer"
    return True, ""


class EventStore:
    def __init__(self, db_path: str, secret: str | None, allow_unsigned: bool,
                 max_skew_s: int = DEFAULT_MAX_SKEW_S):
        self.db_path = db_path
        self.secret = secret or ""
        self.allow_unsigned = allow_unsigned
        self.max_skew_s = max_skew_s
        self.lock = threading.Lock()
        self.conn = init_db(db_path)

    def close(self) -> None:
        with self.lock:
            self.conn.close()

    def accept(self, body: bytes, timestamp_header: str | None, signature_header: str | None,
               now_ms: int | None = None) -> tuple[int, dict[str, Any]]:
        if len(body) > MAX_BODY_BYTES:
            return 413, {"error": "body too large"}
        try:
            text = body.decode("utf-8")
        except UnicodeDecodeError:
            return 400, {"error": "body must be UTF-8"}
        try:
            obj = json.loads(text)
        except json.JSONDecodeError:
            return 400, {"error": "invalid json"}
        ok, err = validate_event(obj)
        if not ok:
            return 400, {"error": err}

        now = int(time.time() * 1000) if now_ms is None else now_ms
        require_sig = bool(self.secret) and not self.allow_unsigned
        if self.secret and signature_header:
            if not timestamp_header:
                return 401, {"error": "missing timestamp"}
            try:
                ts = int(timestamp_header)
            except ValueError:
                return 401, {"error": "bad timestamp"}
            if abs(now - ts) > self.max_skew_s * 1000:
                return 401, {"error": "stale timestamp"}
            expected = expected_signature(self.secret, timestamp_header, text)
            if not hmac.compare_digest(expected, signature_header.strip().lower()):
                return 401, {"error": "bad signature"}
        elif require_sig:
            return 401, {"error": "signature required"}
        elif timestamp_header:
            try:
                ts = int(timestamp_header)
                if abs(now - ts) > self.max_skew_s * 1000:
                    return 401, {"error": "stale timestamp"}
            except ValueError:
                return 401, {"error": "bad timestamp"}

        nonce = obj.get("nonce")
        if not nonce:
            # Older clients may omit nonce; derive a deterministic one from the body so an exact
            # retransmission inside the skew window is still rejected.
            nonce = "body:" + hashlib.sha256(body).hexdigest()[:48]

        with self.lock:
            cur = self.conn.cursor()
            try:
                cur.execute("INSERT INTO nonces(nonce, seen_at) VALUES (?, ?)", (nonce, now))
            except sqlite3.IntegrityError:
                return 409, {"error": "replay"}
            signals = json.dumps(obj["signals"], ensure_ascii=False)
            cur.execute(
                """INSERT INTO events(received_at, event_time, nonce, platform, pid, sdk, os, java, signals, raw)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    now,
                    str(obj.get("time", "")),
                    nonce,
                    obj["platform"],
                    obj.get("pid") if isinstance(obj.get("pid"), int) else None,
                    obj.get("sdk") if isinstance(obj.get("sdk"), int) else None,
                    str(obj.get("os", "")) if obj.get("os") is not None else None,
                    str(obj.get("java", "")) if obj.get("java") is not None else None,
                    signals,
                    text,
                ),
            )
            self.conn.commit()
            event_id = cur.lastrowid
        return 200, {"status": "accepted", "id": event_id}


class Handler(BaseHTTPRequestHandler):
    server_version = "LumbraHardenReport/1"

    def _send(self, status: int, payload: dict[str, Any]) -> None:
        data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self) -> None:  # noqa: N802 (http.server API)
        if self.path == "/health":
            self._send(200, {"ok": True})
        else:
            self._send(404, {"error": "not found"})

    def do_POST(self) -> None:  # noqa: N802 (http.server API)
        if self.path != "/event":
            self._send(404, {"error": "not found"})
            return
        try:
            length = int(self.headers.get("Content-Length", ""))
        except ValueError:
            self._send(411, {"error": "content-length required"})
            return
        if length < 0 or length > MAX_BODY_BYTES:
            self._send(413, {"error": "body too large"})
            return
        body = self.rfile.read(length)
        store: EventStore = self.server.store  # type: ignore[attr-defined]
        status, payload = store.accept(
            body,
            self.headers.get("X-Harden-Timestamp"),
            self.headers.get("X-Harden-Signature"),
        )
        self._send(status, payload)

    def log_message(self, fmt: str, *args: Any) -> None:
        if os.environ.get("HARDEN_REPORT_VERBOSE"):
            super().log_message(fmt, *args)


def make_server(host: str, port: int, store: EventStore) -> ThreadingHTTPServer:
    httpd = ThreadingHTTPServer((host, port), Handler)
    httpd.store = store  # type: ignore[attr-defined]
    return httpd


def create_store(args: argparse.Namespace) -> EventStore:
    secret = args.secret or os.environ.get("HARDEN_REPORT_SECRET", "")
    if not secret and not args.allow_unsigned:
        raise SystemExit("report server: --secret (or HARDEN_REPORT_SECRET) is required unless --allow-unsigned")
    return EventStore(args.db, secret or None, args.allow_unsigned, args.max_skew)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Lumbra harden event report receiver")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=18555)
    ap.add_argument("--db", default="harden-events.db")
    ap.add_argument("--secret", default=None, help="shared HMAC secret (default: $HARDEN_REPORT_SECRET)")
    ap.add_argument("--allow-unsigned", action="store_true")
    ap.add_argument("--max-skew", type=int, default=DEFAULT_MAX_SKEW_S, help="allowed timestamp skew in seconds")
    args = ap.parse_args(argv)
    store = create_store(args)
    httpd = make_server(args.host, args.port, store)
    print(f"harden report server listening on http://{args.host}:{httpd.server_address[1]} db={args.db}", flush=True)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
        store.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
