"""Local SQLite storage: API result cache and scan history.

The database lives in the user's data dir (0700 directory, 0600 file) because
it contains the indicators an analyst investigated.
"""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import threading
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager, suppress
from pathlib import Path
from typing import Any

import structlog

log = structlog.get_logger(__name__)

_SCHEMA = """
CREATE TABLE IF NOT EXISTS cache (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    expires_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at REAL NOT NULL,
    indicator TEXT NOT NULL,
    type TEXT NOT NULL,
    verdict TEXT NOT NULL,
    score REAL NOT NULL,
    report TEXT NOT NULL
);
"""
# Added later: a canonical match key ("domain:evil.com", "sha256:<hex>") so a new
# scan can find earlier sightings of the same IOC. Older rows have NULL here.
_MIGRATIONS = (("history", "ioc_key", "ALTER TABLE history ADD COLUMN ioc_key TEXT"),)
_INDEXES = "CREATE INDEX IF NOT EXISTS history_ioc_key ON history (ioc_key);"


class StoreError(Exception):
    """The database couldn't be read or written (locked, corrupt, disk full...)."""


def _fold(value: object) -> str:
    return str(value or "").casefold()


def _refang(value: object) -> str:
    from checker.report.export import refang_value

    return refang_value(str(value or "")).casefold()


def _like(text: str) -> str:
    """Substring LIKE pattern (case-folded) with the wildcards in `text` escaped."""
    escaped = text.casefold().replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    return f"%{escaped}%"


def cache_key(source: str, query: str) -> str:
    # Hashed so the cache table doesn't double as a plain-text IOC list.
    return hashlib.sha256(f"{source}|{query}".encode()).hexdigest()


class Store:
    def __init__(self, path: Path, history_limit: int = 200) -> None:
        self.path = path
        self.history_limit = history_limit
        self._lock = threading.Lock()
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        if not path.exists():
            # Create with restrictive permissions before SQLite touches it.
            os.close(os.open(path, os.O_CREAT | os.O_WRONLY, 0o600))
        os.chmod(path, 0o600)
        try:
            # timeout: wait for a lock held by another process (CLI + HUD at once).
            self._conn = sqlite3.connect(
                path, check_same_thread=False, isolation_level=None, timeout=5
            )
            self._conn.executescript(_SCHEMA)
            for table, column, ddl in _MIGRATIONS:
                cols = {r[1] for r in self._conn.execute(f"PRAGMA table_info({table})")}
                if column not in cols:
                    self._conn.execute(ddl)
            self._conn.executescript(_INDEXES)
            # Python-side case folding (SQLite's lower() is ASCII-only) and refanging.
            self._conn.create_function("fold", 1, _fold, deterministic=True)
            self._conn.create_function("refang", 1, _refang, deterministic=True)
        except sqlite3.Error as exc:
            raise StoreError(f"cannot open {path.name} ({type(exc).__name__}: {exc})") from exc

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    @contextmanager
    def _db(self, what: str) -> Iterator[sqlite3.Connection]:
        """Locked access; sqlite errors become StoreError (never a crash mid-scan)."""
        with self._lock:
            try:
                yield self._conn
            except sqlite3.Error as exc:
                log.warning("store.error", op=what, error_type=type(exc).__name__)
                raise StoreError(f"{what} failed ({type(exc).__name__})") from exc

    @contextmanager
    def _transaction(self, what: str) -> Iterator[sqlite3.Connection]:
        with self._db(what) as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                yield conn
                conn.execute("COMMIT")
            except BaseException:
                # Also when COMMIT itself fails (SQLITE_BUSY): never leave the
                # connection mid-transaction holding its write lock.
                if conn.in_transaction:
                    with suppress(sqlite3.Error):
                        conn.execute("ROLLBACK")
                raise

    # --- cache (best effort: a broken cache is just a miss) --------------
    def cache_get(self, key: str) -> str | None:
        try:
            with self._db("cache read") as conn:
                row = conn.execute(
                    "SELECT value, expires_at FROM cache WHERE key = ?", (key,)
                ).fetchone()
                if row is None:
                    return None
                if row[1] < time.time():
                    conn.execute("DELETE FROM cache WHERE key = ?", (key,))
                    return None
                return str(row[0])
        except StoreError:
            return None

    def cache_set(self, key: str, value: str, ttl: int) -> None:
        if ttl <= 0:
            return
        try:
            with self._db("cache write") as conn:
                conn.execute(
                    "INSERT OR REPLACE INTO cache (key, value, expires_at) VALUES (?, ?, ?)",
                    (key, value, time.time() + ttl),
                )
        except StoreError:
            return

    def cache_clear(self) -> None:
        with self._db("cache clear") as conn:
            conn.execute("DELETE FROM cache")

    # --- history ---------------------------------------------------------
    def history_record(
        self,
        indicator: str,
        ind_type: str,
        verdict: str,
        score: float,
        make_report: Callable[[int], dict[str, Any]],
        ioc_key: str | None = None,
    ) -> int:
        """Insert an entry, store the report built for its id, and prune old entries:
        all in one transaction, so there's never a half-written (empty) entry.
        Returns the id (0 = history disabled)."""
        if self.history_limit <= 0:
            return 0
        with self._transaction("history write") as conn:
            cur = conn.execute(
                "INSERT INTO history (created_at, indicator, type, verdict, score, report, ioc_key)"
                " VALUES (?, ?, ?, ?, ?, '{}', ?)",
                (time.time(), indicator, ind_type, verdict, score, ioc_key),
            )
            entry_id = int(cur.lastrowid or 0)
            conn.execute(
                "UPDATE history SET report = ? WHERE id = ?",
                (json.dumps(make_report(entry_id)), entry_id),
            )
            conn.execute(
                "DELETE FROM history WHERE id NOT IN "
                "(SELECT id FROM history ORDER BY id DESC LIMIT ?)",
                (self.history_limit,),
            )
        return entry_id

    def history_add(
        self, indicator: str, ind_type: str, verdict: str, score: float, report: dict[str, Any]
    ) -> int:
        return self.history_record(indicator, ind_type, verdict, score, lambda _id: report)

    def history_list(self, limit: int = 50, query: str | None = None) -> list[dict[str, Any]]:
        """Newest first; `query` filters by indicator/type/verdict (case-insensitive).
        Indicators are stored defanged, so both sides are compared refanged: "1.2.3",
        "evil." or "evil[.]com" all find "evil[.]com" / "1[.]2[.]3[.]4"."""
        from checker.report.export import refang_value

        sql = "SELECT id, created_at, indicator, type, verdict, score FROM history"
        params: list[Any] = []
        query = (query or "").strip()[:200]
        if query:
            pattern = _like(refang_value(query))
            sql += (
                " WHERE refang(indicator) LIKE ? ESCAPE '\\'"
                " OR fold(type) LIKE ? ESCAPE '\\' OR fold(verdict) LIKE ? ESCAPE '\\'"
            )
            params += [pattern, pattern, pattern]
        sql += " ORDER BY id DESC LIMIT ?"
        params.append(limit)
        with self._db("history read") as conn:
            rows = conn.execute(sql, params).fetchall()
        return [
            {
                "id": r[0],
                "created_at": r[1],
                "indicator": r[2],
                "type": r[3],
                "verdict": r[4],
                "score": r[5],
            }
            for r in rows
        ]

    def sightings(
        self, ioc_key: str, ind_type: str, value: str, *, exclude_id: int | None = None
    ) -> dict[str, Any] | None:
        """Earlier scans of the same IOC: count, first/last seen and their verdicts.

        Matches on the canonical key; rows written before the key existed fall back
        to the (refanged, case-folded) stored indicator of the same type."""
        sql = (
            "SELECT id, created_at, verdict, score FROM history "
            "WHERE (ioc_key = ? OR (ioc_key IS NULL AND type = ? AND refang(indicator) = ?))"
        )
        params: list[Any] = [ioc_key, ind_type, value.casefold()]
        if exclude_id:
            sql += " AND id != ?"
            params.append(exclude_id)
        sql += " ORDER BY id DESC LIMIT 500"
        with self._db("history read") as conn:
            rows = conn.execute(sql, params).fetchall()
        if not rows:
            return None
        verdicts: dict[str, int] = {}
        for r in rows:
            verdicts[r[2]] = verdicts.get(r[2], 0) + 1
        return {
            "count": len(rows),
            "first_seen": rows[-1][1],
            "last_seen": rows[0][1],
            "last_verdict": rows[0][2],
            "last_score": rows[0][3],
            "last_id": rows[0][0],
            "verdicts": verdicts,
        }

    def history_get(self, entry_id: int) -> dict[str, Any] | None:
        with self._db("history read") as conn:
            row = conn.execute("SELECT report FROM history WHERE id = ?", (entry_id,)).fetchone()
        if row is None:
            return None
        try:
            report = json.loads(row[0])
        except ValueError:
            return None
        return report if isinstance(report, dict) and report else None

    def history_clear(self) -> None:
        with self._db("history clear") as conn:
            conn.execute("DELETE FROM history")
