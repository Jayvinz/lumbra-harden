import json
import os
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request

from report_cli import aggregate, connect, fetch_events
from report_server import EventStore, expected_signature, make_server

SECRET = "test-secret-123"


def all_events(db: str):
    conn = connect(db)
    try:
        return fetch_events(conn)
    finally:
        conn.close()


def event_json(nonce: str, platform: str = "jvm", signals=None) -> str:
    return json.dumps({
        "time": "2026-12-18T14:00:00.000Z",
        "nonce": nonce,
        "platform": platform,
        "pid": 4242,
        "signals": signals or ["missing-disable-attach-mechanism-option"],
    })


class ReportServerTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.db = os.path.join(self.tmp.name, "events.db")
        self.store = EventStore(self.db, SECRET, allow_unsigned=False, max_skew_s=300)
        self.httpd = make_server("127.0.0.1", 0, self.store)
        self.port = self.httpd.server_address[1]
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()
        self.store.close()
        self.tmp.cleanup()

    def post(self, body: str, timestamp: str | None = None, signature: str | None = None):
        data = body.encode("utf-8")
        req = urllib.request.Request(f"http://127.0.0.1:{self.port}/event", data=data, method="POST")
        req.add_header("Content-Type", "application/json; charset=utf-8")
        if timestamp is not None:
            req.add_header("X-Harden-Timestamp", timestamp)
        if signature is not None:
            req.add_header("X-Harden-Signature", signature)
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                return resp.status, json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read().decode("utf-8"))

    def signed(self, body: str, ts: int | None = None):
        stamp = str(int(time.time() * 1000) if ts is None else ts)
        return stamp, expected_signature(SECRET, stamp, body)

    def test_accepts_valid_signed_event_and_stores_it(self) -> None:
        body = event_json("nonce-00000001")
        ts, sig = self.signed(body)
        status, payload = self.post(body, ts, sig)
        self.assertEqual(200, status)
        self.assertEqual("accepted", payload["status"])
        events = all_events(self.db)
        self.assertEqual(1, len(events))
        self.assertEqual("jvm", events[0]["platform"])
        self.assertEqual(["missing-disable-attach-mechanism-option"], events[0]["signals"])
        stats = aggregate(events)
        self.assertEqual(1, stats["total_events"])
        self.assertEqual({"jvm": 1}, stats["by_platform"])

    def test_rejects_bad_signature(self) -> None:
        body = event_json("nonce-00000002")
        ts, _ = self.signed(body)
        status, payload = self.post(body, ts, "0" * 64)
        self.assertEqual(401, status)
        self.assertEqual("bad signature", payload["error"])
        self.assertEqual(0, len(all_events(self.db)))

    def test_rejects_missing_signature_when_required(self) -> None:
        body = event_json("nonce-00000003")
        status, _ = self.post(body, str(int(time.time() * 1000)), None)
        self.assertEqual(401, status)

    def test_rejects_stale_timestamp(self) -> None:
        body = event_json("nonce-00000004")
        ts, sig = self.signed(body, ts=int(time.time() * 1000) - 600_000)
        status, payload = self.post(body, ts, sig)
        self.assertEqual(401, status)
        self.assertEqual("stale timestamp", payload["error"])

    def test_rejects_replayed_nonce_even_with_valid_signature(self) -> None:
        body = event_json("nonce-00000005")
        ts, sig = self.signed(body)
        self.assertEqual(200, self.post(body, ts, sig)[0])
        status, payload = self.post(body, ts, sig)
        self.assertEqual(409, status)
        self.assertEqual("replay", payload["error"])
        self.assertEqual(1, len(all_events(self.db)))

    def test_rejects_invalid_schema_and_bad_json(self) -> None:
        body = '{"nonce":"nonce-00000006","platform":"jvm","signals":[]}'
        ts, sig = self.signed(body)
        self.assertEqual(400, self.post(body, ts, sig)[0])
        ts, sig = self.signed("not json")
        self.assertEqual(400, self.post("not json", ts, sig)[0])

    def test_error_signals_are_redacted_on_disk_by_client_contract(self) -> None:
        # Server stores whatever the client sent; aggregation groups by signal kind prefix.
        body = event_json("nonce-00000007", "android", ["maps-hit:frida", "maps-hit:frida", "signature-mismatch"])
        ts, sig = self.signed(body)
        self.assertEqual(200, self.post(body, ts, sig)[0])
        events = all_events(self.db)
        stats = aggregate(events)
        self.assertEqual(2, stats["by_signal"]["maps-hit"])
        self.assertEqual(1, stats["by_signal"]["signature-mismatch"])


class UnsignedModeTest(unittest.TestCase):
    def test_accept_unsigned_when_allowed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = EventStore(os.path.join(tmp, "e.db"), None, allow_unsigned=True)
            body = event_json("nonce-00000008")
            status, payload = store.accept(body.encode("utf-8"), None, None)
            self.assertEqual(200, status)
            self.assertEqual("accepted", payload["status"])
            store.close()


if __name__ == "__main__":
    unittest.main()
