import json
import sqlite3
from pathlib import Path
from typing import Any


class InvestigationStore:
    def __init__(self, path: Path) -> None:
        self.path = path
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as connection:
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS investigations (
                    investigation_id TEXT PRIMARY KEY,
                    analyzed_at TEXT NOT NULL,
                    analysis_json TEXT NOT NULL
                )
                """
            )

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.path, timeout=5)
        connection.row_factory = sqlite3.Row
        return connection

    def save(self, analysis: dict[str, Any]) -> None:
        payload = json.dumps(analysis, ensure_ascii=False, separators=(",", ":"))
        with self._connect() as connection:
            connection.execute(
                """
                INSERT INTO investigations (investigation_id, analyzed_at, analysis_json)
                VALUES (?, ?, ?)
                """,
                (analysis["investigation_id"], analysis["analyzed_at"], payload),
            )

    def get(self, investigation_id: str) -> dict[str, Any] | None:
        with self._connect() as connection:
            row = connection.execute(
                "SELECT analysis_json FROM investigations WHERE investigation_id = ?",
                (investigation_id,),
            ).fetchone()
        return json.loads(row["analysis_json"]) if row else None

    def list(self, limit: int) -> list[dict[str, Any]]:
        with self._connect() as connection:
            rows = connection.execute(
                """
                SELECT investigation_id, analyzed_at, analysis_json
                FROM investigations
                ORDER BY analyzed_at DESC, investigation_id DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
        results = []
        for row in rows:
            analysis = json.loads(row["analysis_json"])
            results.append(
                {
                    "investigation_id": row["investigation_id"],
                    "analyzed_at": row["analyzed_at"],
                    "files": analysis["files"],
                    "summary": analysis["summary"],
                    "conclusion": analysis["conclusion"],
                }
            )
        return results

    def delete(self, investigation_id: str) -> bool:
        with self._connect() as connection:
            cursor = connection.execute(
                "DELETE FROM investigations WHERE investigation_id = ?",
                (investigation_id,),
            )
            return cursor.rowcount > 0
