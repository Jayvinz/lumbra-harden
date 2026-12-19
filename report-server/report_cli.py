#!/usr/bin/env python3
"""Query / aggregate the SQLite database written by report_server.py (stdlib only)."""

from __future__ import annotations

import argparse
import json
import sqlite3
import sys
import time
from collections import Counter
from typing import Any


def connect(db: str) -> sqlite3.Connection:
    conn = sqlite3.connect(db)
    conn.row_factory = sqlite3.Row
    return conn


def fetch_events(conn: sqlite3.Connection, since_ms: int | None = None, platform: str | None = None) -> list[dict[str, Any]]:
    sql = "SELECT * FROM events"
    clauses = []
    params: list[Any] = []
    if since_ms is not None:
        clauses.append("received_at >= ?")
        params.append(since_ms)
    if platform:
        clauses.append("platform = ?")
        params.append(platform)
    if clauses:
        sql += " WHERE " + " AND ".join(clauses)
    sql += " ORDER BY id ASC"
    out = []
    for row in conn.execute(sql, params):
        out.append({
            "id": row["id"],
            "received_at": row["received_at"],
            "time": row["event_time"],
            "platform": row["platform"],
            "pid": row["pid"],
            "sdk": row["sdk"],
            "signals": json.loads(row["signals"]) if row["signals"] else [],
            "raw": row["raw"],
        })
    return out


def aggregate(events: list[dict[str, Any]]) -> dict[str, Any]:
    by_platform = Counter()
    by_signal = Counter()
    for ev in events:
        by_platform[ev["platform"]] += 1
        for sig in ev["signals"]:
            kind = sig.split(":", 1)[0]
            by_signal[kind] += 1
    return {
        "total_events": len(events),
        "by_platform": dict(sorted(by_platform.items())),
        "by_signal": dict(by_signal.most_common()),
    }


def cmd_stats(args: argparse.Namespace) -> int:
    conn = connect(args.db)
    since = int((time.time() - args.days * 86400) * 1000) if args.days else None
    events = fetch_events(conn, since, args.platform)
    print(json.dumps(aggregate(events), indent=2, ensure_ascii=False))
    return 0


def cmd_tail(args: argparse.Namespace) -> int:
    conn = connect(args.db)
    events = fetch_events(conn, None, args.platform)
    for ev in events[-args.limit:]:
        print(ev["raw"])
    return 0


def cmd_export(args: argparse.Namespace) -> int:
    conn = connect(args.db)
    since = int((time.time() - args.days * 86400) * 1000) if args.days else None
    events = fetch_events(conn, since, args.platform)
    out = open(args.output, "w", encoding="utf-8") if args.output else sys.stdout
    try:
        for ev in events:
            out.write(ev["raw"] + "\n")
    finally:
        if args.output:
            out.close()
    return 0


def cmd_prune(args: argparse.Namespace) -> int:
    conn = connect(args.db)
    cutoff = int((time.time() - args.days * 86400) * 1000)
    cur = conn.execute("DELETE FROM events WHERE received_at < ?", (cutoff,))
    deleted_events = cur.rowcount
    # Nonces only need to live as long as the timestamp window allows a replay.
    nonce_cutoff = int((time.time() - 3600) * 1000)
    cur2 = conn.execute("DELETE FROM nonces WHERE seen_at < ?", (nonce_cutoff,))
    conn.commit()
    print(json.dumps({"deleted_events": deleted_events, "deleted_nonces": cur2.rowcount}))
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Query Lumbra harden event database")
    ap.add_argument("--db", default="harden-events.db")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("stats")
    p.add_argument("--days", type=int, default=0, help="0 = all time")
    p.add_argument("--platform", choices=["jvm", "android"], default=None)
    p.set_defaults(func=cmd_stats)

    p = sub.add_parser("tail")
    p.add_argument("--limit", type=int, default=20)
    p.add_argument("--platform", choices=["jvm", "android"], default=None)
    p.set_defaults(func=cmd_tail)

    p = sub.add_parser("export")
    p.add_argument("--days", type=int, default=0)
    p.add_argument("--platform", choices=["jvm", "android"], default=None)
    p.add_argument("--output", default=None)
    p.set_defaults(func=cmd_export)

    p = sub.add_parser("prune")
    p.add_argument("--days", type=int, default=30)
    p.set_defaults(func=cmd_prune)

    args = ap.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
