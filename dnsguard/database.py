"""Query history stored in a local SQLite database file."""

import sqlite3
import threading
from contextlib import closing
from pathlib import Path

from .dns_server import SOURCE_CHECK

# DNSGuard's own proof-of-delivery lookups are saved, but they are not "traffic",
# so the dashboard numbers leave them out. ("Protection check" is the name that
# older versions used, kept so that old history rows are still recognised.)
TRAFFIC = f"source NOT IN ('{SOURCE_CHECK}', 'Protection check')"

# Who asked? Filled in AFTER a real query has been logged (see label_origin).
ORIGIN_BROWSER = "browser"      # the protected browser, through the proxy
ORIGIN_DASHBOARD = "dashboard"  # the Test Domain button
                                # anything else (for example test_dns.py) stays ""

COLUMNS = ("timestamp", "client_ip", "client_port", "query_id", "protocol",
           "domain", "qtype", "status", "rcode", "source", "reason", "response_ms",
           "decision")

SCHEMA = """
CREATE TABLE IF NOT EXISTS queries (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp   TEXT    NOT NULL,
    client_ip   TEXT    NOT NULL,
    client_port INTEGER NOT NULL,
    query_id    INTEGER NOT NULL,  -- the ID number inside the DNS packet
    protocol    TEXT    NOT NULL,  -- UDP or TCP
    domain      TEXT    NOT NULL,
    qtype       TEXT    NOT NULL,  -- A, AAAA, MX ...
    status      TEXT    NOT NULL,  -- allowed, blocked or failed
    rcode       TEXT    NOT NULL,  -- NOERROR, NXDOMAIN, SERVFAIL ...
    source      TEXT    NOT NULL,  -- who produced the answer
    reason      TEXT    NOT NULL,
    response_ms REAL    NOT NULL,
    origin      TEXT    NOT NULL DEFAULT '',  -- browser, dashboard, or empty (unknown)
    decision    TEXT    NOT NULL DEFAULT ''   -- why: blocked by blacklist, by Default Deny ...
);
CREATE INDEX IF NOT EXISTS idx_status_domain ON queries (status, domain);
"""


class QueryLog:
    """Every method opens its own short connection, which is safe with threads."""

    def __init__(self, path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        # "WAL" mode makes saving much faster, which matters when a
        # browser sends many lookups at once.
        self._run(lambda db: db.execute("PRAGMA journal_mode=WAL"))
        self._run(lambda db: db.executescript(SCHEMA))
        self._run(self._add_newer_columns)

    @staticmethod
    def _add_newer_columns(db):
        """A history file from an older version lacks the "origin" and "decision" columns."""
        names = [row[1] for row in db.execute("PRAGMA table_info(queries)")]
        for column in ("origin", "decision"):
            if column not in names:
                db.execute(f"ALTER TABLE queries ADD COLUMN {column} TEXT NOT NULL DEFAULT ''")

    def _run(self, action):
        with self._lock, closing(sqlite3.connect(self.path, timeout=5)) as db:
            db.row_factory = sqlite3.Row
            db.execute("PRAGMA synchronous=NORMAL")
            with db:                      # commits automatically
                return action(db)

    def add(self, entry):
        # "?" placeholders keep domain text as DATA, preventing SQL injection.
        sql = (f"INSERT INTO queries ({', '.join(COLUMNS)}) "
               f"VALUES ({', '.join('?' * len(COLUMNS))})")
        values = [entry[column] for column in COLUMNS[:-1]] + [entry.get("decision", "")]
        return self._run(lambda db: db.execute(sql, values).lastrowid)

    def last_id(self):
        return self._run(lambda db: db.execute(
            "SELECT COALESCE(MAX(id), 0) FROM queries").fetchone()[0])

    def find(self, after_id, client_port, query_id, protocol):
        """Find the log row for one particular packet (used by Test Domain)."""
        row = self._run(lambda db: db.execute(
            "SELECT * FROM queries WHERE id > ? AND client_port = ? AND query_id = ? "
            "AND protocol = ? ORDER BY id DESC LIMIT 1",
            (after_id, client_port, query_id, protocol)).fetchone())
        return dict(row) if row else None

    def label_origin(self, after_id, client_port, query_id, protocol, origin):
        """Mark the row of ONE real query as coming from the browser or dashboard.
        The row is found the same way find() does it. Nothing is ever invented:
        if no such row exists, nothing changes."""
        return self._run(lambda db: db.execute(
            "UPDATE queries SET origin = ? WHERE id = (SELECT MAX(id) FROM queries "
            "WHERE id > ? AND client_port = ? AND query_id = ? AND protocol = ?)",
            (origin, after_id, client_port, query_id, protocol)).rowcount)

    def seen(self, domain, origin=None):
        """Has a lookup for exactly this name reached DNSGuard? With `origin`, only
        lookups that were labelled with that origin count."""
        sql, values = "SELECT 1 FROM queries WHERE domain = ?", [domain]
        if origin is not None:
            sql += " AND origin = ?"
            values.append(origin)
        return self._run(lambda db: db.execute(
            sql + " LIMIT 1", values).fetchone()) is not None

    def history(self, status="", search="", limit=100, offset=0, include_checks=False):
        where, values = [] if include_checks else [TRAFFIC], []
        if status:
            where.append("status = ?")
            values.append(status)
        if search:
            where.append("instr(domain, ?) > 0")
            values.append(search.lower())
        clause = (" WHERE " + " AND ".join(where)) if where else ""

        def action(db):
            total = db.execute("SELECT COUNT(*) FROM queries" + clause, values).fetchone()[0]
            rows = db.execute(
                "SELECT * FROM queries" + clause + " ORDER BY id DESC LIMIT ? OFFSET ?",
                values + [limit, offset]).fetchall()
            return total, [dict(row) for row in rows]

        return self._run(action)

    def domain_summary(self, search="", limit=1000):
        """One row per domain: how many requests, how many allowed / blocked / failed, and
        when it was last seen. Counted from the real history rows (checks are left out)."""
        where, values = [TRAFFIC], []
        if search:
            where.append("instr(domain, ?) > 0")
            values.append(search.lower())
        sql = ("SELECT domain, COUNT(*) AS total, "
               "SUM(status = 'allowed') AS allowed, SUM(status = 'blocked') AS blocked, "
               "SUM(status = 'failed') AS failed, MAX(timestamp) AS last_seen "
               "FROM queries WHERE " + " AND ".join(where) +
               " GROUP BY domain ORDER BY MAX(id) DESC LIMIT ?")
        return [dict(row) for row in self._run(
            lambda db: db.execute(sql, values + [limit]).fetchall())]

    def stats(self):
        """All numbers are counted from the rows that really exist."""
        def action(db):
            counts = dict(db.execute(
                f"SELECT status, COUNT(*) FROM queries WHERE {TRAFFIC} GROUP BY status"
            ).fetchall())
            top = db.execute(
                "SELECT domain, COUNT(*) AS count FROM queries WHERE status = 'blocked' "
                "GROUP BY domain ORDER BY count DESC, domain LIMIT 5").fetchall()
            recent = db.execute(
                f"SELECT * FROM queries WHERE {TRAFFIC} ORDER BY id DESC LIMIT 8").fetchall()
            return counts, [dict(r) for r in top], [dict(r) for r in recent]

        counts, top, recent = self._run(action)
        total = sum(counts.values())
        blocked = counts.get("blocked", 0)
        return {
            "total": total,
            "allowed": counts.get("allowed", 0),
            "blocked": blocked,
            "failed": counts.get("failed", 0),
            "block_percent": round(100 * blocked / total, 1) if total else 0.0,
            "top_blocked": top,
            "recent": recent,
        }

    def clear(self):
        self._run(lambda db: db.execute("DELETE FROM queries"))
