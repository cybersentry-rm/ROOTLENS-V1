import hashlib
import hmac
import secrets
import sqlite3
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any


class AuthStore:
    def __init__(self, path: Path, session_ttl_seconds: int = 604800) -> None:
        self.path = path
        self.session_ttl_seconds = session_ttl_seconds
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as connection:
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS users (
                    user_id TEXT PRIMARY KEY,
                    email TEXT NOT NULL UNIQUE COLLATE NOCASE,
                    password_salt BLOB NOT NULL,
                    password_hash BLOB NOT NULL,
                    created_at TEXT NOT NULL
                )
                """
            )
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS sessions (
                    token_hash TEXT PRIMARY KEY,
                    user_id TEXT NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
                    expires_at TEXT NOT NULL
                )
                """
            )
            connection.execute(
                "CREATE INDEX IF NOT EXISTS sessions_user_id ON sessions(user_id)"
            )

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.path, timeout=5)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        return connection

    @staticmethod
    def _password_hash(password: str, salt: bytes) -> bytes:
        return hashlib.scrypt(password.encode("utf-8"), salt=salt, n=2**14, r=8, p=1)

    def register(self, email: str, password: str) -> dict[str, Any]:
        normalized_email = email.strip().lower()
        salt = secrets.token_bytes(16)
        user = {
            "user_id": str(uuid.uuid4()),
            "email": normalized_email,
            "password_salt": salt,
            "password_hash": self._password_hash(password, salt),
            "created_at": datetime.now(UTC).isoformat(),
        }
        with self._connect() as connection:
            connection.execute(
                """
                INSERT INTO users (user_id, email, password_salt, password_hash, created_at)
                VALUES (:user_id, :email, :password_salt, :password_hash, :created_at)
                """,
                user,
            )
        return {"user_id": user["user_id"], "email": user["email"]}

    def create_session(self, email: str, password: str) -> tuple[dict[str, str], str] | None:
        with self._connect() as connection:
            user = connection.execute(
                """
                SELECT user_id, email, password_salt, password_hash
                FROM users WHERE email = ?
                """,
                (email.strip().lower(),),
            ).fetchone()
        salt = bytes(user["password_salt"]) if user else bytes(16)
        expected = bytes(user["password_hash"]) if user else self._password_hash("invalid", salt)
        actual = self._password_hash(password, salt)
        if not hmac.compare_digest(actual, expected) or user is None:
            return None

        token = secrets.token_urlsafe(32)
        token_hash = hashlib.sha256(token.encode("ascii")).hexdigest()
        expires_at = (datetime.now(UTC) + timedelta(seconds=self.session_ttl_seconds)).isoformat()
        with self._connect() as connection:
            connection.execute(
                "INSERT INTO sessions (token_hash, user_id, expires_at) VALUES (?, ?, ?)",
                (token_hash, user["user_id"], expires_at),
            )
        return {"user_id": user["user_id"], "email": user["email"]}, token

    def get_user(self, token: str) -> dict[str, str] | None:
        token_hash = hashlib.sha256(token.encode("ascii")).hexdigest()
        now = datetime.now(UTC).isoformat()
        with self._connect() as connection:
            row = connection.execute(
                """
                SELECT users.user_id, users.email, sessions.expires_at
                FROM sessions JOIN users USING (user_id)
                WHERE sessions.token_hash = ?
                """,
                (token_hash,),
            ).fetchone()
            if row and row["expires_at"] <= now:
                connection.execute("DELETE FROM sessions WHERE token_hash = ?", (token_hash,))
                return None
        if not row:
            return None
        return {"user_id": row["user_id"], "email": row["email"]}

    def revoke_session(self, token: str) -> None:
        token_hash = hashlib.sha256(token.encode("ascii")).hexdigest()
        with self._connect() as connection:
            connection.execute("DELETE FROM sessions WHERE token_hash = ?", (token_hash,))


def create_auth_store(path: Path, session_ttl_seconds: int = 604800) -> AuthStore:
    return AuthStore(path, session_ttl_seconds)
