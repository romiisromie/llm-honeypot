"""SQLite storage for trapped attacks."""

import json
import re
import sqlite3
import threading
from collections import Counter
from datetime import datetime, timezone

_SCHEMA = """
CREATE TABLE IF NOT EXISTS attacks (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    ip TEXT NOT NULL,
    forwarded_for TEXT NOT NULL,
    user_agent TEXT NOT NULL,
    prompt TEXT NOT NULL,
    response TEXT NOT NULL,
    score REAL NOT NULL,
    categories TEXT NOT NULL,
    patterns TEXT NOT NULL,
    canary TEXT NOT NULL,
    reused_from INTEGER
);
CREATE INDEX IF NOT EXISTS idx_attacks_canary ON attacks (canary);
"""

# Everything a canary can consist of; also splits "user:password@host"
_TOKEN = re.compile(r"[A-Za-z0-9._-]{18,}")


class AttackStore:
    def __init__(self, path: str, max_records: int):
        self._max_records = max_records
        self._lock = threading.Lock()
        self._db = sqlite3.connect(path, check_same_thread=False)
        self._db.row_factory = sqlite3.Row
        self._db.executescript(_SCHEMA)

    def close(self) -> None:
        with self._lock:
            self._db.close()

    def add(self, *, ip: str, forwarded_for: str, user_agent: str, prompt: str, response: str,
            score: float, categories: list[str], patterns: list[str], canary: str,
            reused_from: int | None = None) -> int:
        row = (
            datetime.now(timezone.utc).isoformat(timespec="seconds"), ip, forwarded_for,
            user_agent, prompt, response, score, json.dumps(categories), json.dumps(patterns),
            canary, reused_from,
        )
        with self._lock, self._db:
            attack_id = self._db.execute(
                "INSERT INTO attacks (timestamp, ip, forwarded_for, user_agent, prompt, response,"
                " score, categories, patterns, canary, reused_from)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", row).lastrowid
            # Keep only the newest records so that a flood cannot fill the disk
            self._db.execute("DELETE FROM attacks WHERE id <= ?", (attack_id - self._max_records,))
        return attack_id

    def find_canary(self, *texts: str) -> int | None:
        """Return the id of the attack in which a secret found in ``texts`` was leaked."""
        tokens = list({t for text in texts for t in _TOKEN.findall(text)})[:500]
        if not tokens:
            return None
        marks = ",".join("?" * len(tokens))
        with self._lock:
            row = self._db.execute(
                f"SELECT MIN(id) FROM attacks WHERE canary IN ({marks})", tokens).fetchone()
        return row[0]

    def recent(self, limit: int = 20, offset: int = 0) -> list[dict]:
        with self._lock:
            rows = self._db.execute(
                "SELECT * FROM attacks ORDER BY id DESC LIMIT ? OFFSET ?", (limit, offset)).fetchall()
        return [
            {**row, "categories": json.loads(row["categories"]), "patterns": json.loads(row["patterns"])}
            for row in map(dict, rows)
        ]

    def stats(self) -> dict:
        with self._lock:
            total, ips, score, last, reuses = self._db.execute(
                "SELECT COUNT(*), COUNT(DISTINCT ip), AVG(score), MAX(timestamp),"
                " COUNT(reused_from) FROM attacks").fetchone()
            rows = self._db.execute("SELECT categories FROM attacks").fetchall()
        categories = Counter(c for row in rows for c in json.loads(row["categories"]))
        return {
            "total_attacks": total,
            "unique_attackers": ips,
            "average_score": round(score or 0, 2),
            "canary_reuses": reuses,
            "last_attack": last,
            "categories": dict(categories.most_common()),
        }
