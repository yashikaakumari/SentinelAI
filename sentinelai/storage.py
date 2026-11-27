"""Keep scan results in a small SQLite database."""
import sqlite3
from contextlib import contextmanager
from pathlib import Path

from sentinelai.models import ScanResult

SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    created_at TEXT NOT NULL,
    score INTEGER NOT NULL,
    grade TEXT NOT NULL,
    finding_count INTEGER NOT NULL,
    data TEXT NOT NULL
)
"""


class ScanStore:
    def __init__(self, path: str):
        self.path = path
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as connection:
            connection.execute(SCHEMA)

    @contextmanager
    def _connect(self):
        """One connection per operation, committed on success and always closed."""
        connection = sqlite3.connect(self.path, timeout=10)
        connection.row_factory = sqlite3.Row
        try:
            with connection:
                yield connection
        finally:
            connection.close()

    def save(self, result: ScanResult) -> None:
        row = (
            result.id,
            result.name,
            result.created_at,
            result.score,
            result.grade,
            len(result.findings),
            result.model_dump_json(),
        )
        with self._connect() as connection:
            connection.execute("INSERT INTO scans VALUES (?, ?, ?, ?, ?, ?, ?)", row)

    def get(self, scan_id: str) -> ScanResult | None:
        with self._connect() as connection:
            row = connection.execute(
                "SELECT data FROM scans WHERE id = ?", (scan_id,)
            ).fetchone()
        return ScanResult.model_validate_json(row["data"]) if row else None

    def recent(self, limit: int = 20) -> list[dict]:
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT id, name, created_at, score, grade, finding_count FROM scans "
                "ORDER BY created_at DESC, rowid DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [dict(row) for row in rows]

    def delete(self, scan_id: str) -> bool:
        with self._connect() as connection:
            cursor = connection.execute("DELETE FROM scans WHERE id = ?", (scan_id,))
            return cursor.rowcount > 0
