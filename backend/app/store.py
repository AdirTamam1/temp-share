"""Storage abstraction and PostgreSQL implementation for ephemeral shares."""

import hashlib
import secrets
import threading
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Protocol

from psycopg import errors as pg_errors
from psycopg_pool import ConnectionPool

from app.schemas import AuthMode

# Unambiguous 32-character alphabet (omits 0/O and 1/I/L for easier mobile entry).
CODE_ALPHABET = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ"
CODE_LENGTH = 4
_CODE_ALPHABET_SET = frozenset(CODE_ALPHABET)


class DuplicateCodeError(Exception):
    """Raised when a generated share code collides with an active entry."""


@dataclass(frozen=True, slots=True)
class ShareRecord:
    """Stored representation of an encrypted ephemeral share."""

    code_hash: str
    ciphertext: str
    iv: str
    salt: str
    auth_mode: AuthMode
    burn_after_read: bool
    expires_at: datetime


def generate_share_code(length: int = CODE_LENGTH) -> str:
    """Generate a cryptographically random, human-friendly access code."""
    return "".join(secrets.choice(CODE_ALPHABET) for _ in range(length))


def normalize_share_code(code: str) -> str | None:
    """Normalize and validate an incoming share code; return None if malformed."""
    cleaned = code.strip().upper().replace("-", "").replace(" ", "")
    if len(cleaned) != CODE_LENGTH or any(ch not in _CODE_ALPHABET_SET for ch in cleaned):
        return None
    return cleaned


def hash_share_code(code: str) -> str:
    """Return the SHA-256 hex digest of a normalized share code."""
    return hashlib.sha256(code.encode("utf-8")).hexdigest()


class ShareStore(Protocol):
    """Persistence contract for ephemeral encrypted shares."""

    def init_schema(self) -> None: ...
    def create(self, record: ShareRecord) -> None: ...
    def reveal(self, code_hash: str, now: datetime) -> ShareRecord | None: ...
    def purge_expired(self, now: datetime) -> int: ...
    def healthcheck(self) -> bool: ...
    def close(self) -> None: ...


class PostgresShareStore:
    """PostgreSQL-backed store with row-level locking for atomic burn-after-read."""

    def __init__(self, database_url: str, min_size: int = 1, max_size: int = 10) -> None:
        self._pool = ConnectionPool(
            conninfo=database_url,
            min_size=min_size,
            max_size=max_size,
            open=False,
        )
        self._opened = False

    def _ensure_open(self) -> None:
        if not self._opened:
            self._pool.open(wait=True)
            self._opened = True

    def init_schema(self) -> None:
        """Open connection pool and create the shares table if absent."""
        self._ensure_open()
        with self._pool.connection() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS shares (
                    code_hash TEXT PRIMARY KEY,
                    ciphertext TEXT NOT NULL,
                    iv TEXT NOT NULL,
                    salt TEXT NOT NULL,
                    auth_mode TEXT NOT NULL CHECK (
                        auth_mode IN ('key_fragment', 'split_code', 'passphrase')
                    ),
                    burn_after_read BOOLEAN NOT NULL,
                    expires_at TIMESTAMPTZ NOT NULL,
                    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
                );
                """
            )
            conn.execute(
                """
                ALTER TABLE shares
                    DROP CONSTRAINT IF EXISTS shares_auth_mode_check;
                """
            )
            conn.execute(
                """
                ALTER TABLE shares
                    ADD CONSTRAINT shares_auth_mode_check
                    CHECK (auth_mode IN ('key_fragment', 'split_code', 'passphrase'));
                """
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_shares_expires_at ON shares (expires_at);"
            )
            conn.commit()

    def create(self, record: ShareRecord) -> None:
        """Persist a new share or raise DuplicateCodeError on active collision."""
        self._ensure_open()
        try:
            with self._pool.connection() as conn:
                with conn.transaction():
                    # Remove an already-expired entry if its code hash happens to collide.
                    conn.execute(
                        "DELETE FROM shares WHERE code_hash = %s AND expires_at <= NOW()",
                        (record.code_hash,),
                    )
                    conn.execute(
                        """
                        INSERT INTO shares (
                            code_hash, ciphertext, iv, salt, auth_mode, burn_after_read, expires_at
                        )
                        VALUES (%s, %s, %s, %s, %s, %s, %s)
                        """,
                        (
                            record.code_hash,
                            record.ciphertext,
                            record.iv,
                            record.salt,
                            record.auth_mode,
                            record.burn_after_read,
                            record.expires_at,
                        ),
                    )
        except pg_errors.UniqueViolation as exc:
            raise DuplicateCodeError("Share code collision") from exc

    def reveal(self, code_hash: str, now: datetime) -> ShareRecord | None:
        """Atomically fetch an active share and delete it if burn_after_read is enabled."""
        self._ensure_open()
        with self._pool.connection() as conn:
            with conn.transaction():
                row = conn.execute(
                    """
                    SELECT code_hash, ciphertext, iv, salt, auth_mode, burn_after_read, expires_at
                    FROM shares
                    WHERE code_hash = %s AND expires_at > %s
                    FOR UPDATE
                    """,
                    (code_hash, now),
                ).fetchone()
                if row is None:
                    return None

                record = ShareRecord(
                    code_hash=row[0],
                    ciphertext=row[1],
                    iv=row[2],
                    salt=row[3],
                    auth_mode=row[4],
                    burn_after_read=row[5],
                    expires_at=row[6],
                )
                if record.burn_after_read:
                    conn.execute("DELETE FROM shares WHERE code_hash = %s", (code_hash,))
                return record

    def purge_expired(self, now: datetime) -> int:
        """Delete expired rows and return the number removed."""
        self._ensure_open()
        with self._pool.connection() as conn:
            with conn.transaction():
                cur = conn.execute("DELETE FROM shares WHERE expires_at <= %s", (now,))
                return cur.rowcount or 0

    def healthcheck(self) -> bool:
        """Verify PostgreSQL connectivity."""
        try:
            self._ensure_open()
            with self._pool.connection() as conn:
                conn.execute("SELECT 1").fetchone()
            return True
        except Exception:
            return False

    def close(self) -> None:
        """Close the underlying connection pool."""
        if self._opened:
            self._pool.close()
            self._opened = False


class InMemoryShareStore:
    """Thread-safe in-memory store matching PostgresShareStore semantics for unit tests."""

    def __init__(self) -> None:
        self._items: dict[str, ShareRecord] = {}
        self._lock = threading.Lock()

    def init_schema(self) -> None:
        return None

    def create(self, record: ShareRecord) -> None:
        with self._lock:
            now = datetime.now(UTC)
            existing = self._items.get(record.code_hash)
            if existing is not None and existing.expires_at > now:
                raise DuplicateCodeError("Share code collision")
            self._items[record.code_hash] = record

    def reveal(self, code_hash: str, now: datetime) -> ShareRecord | None:
        with self._lock:
            record = self._items.get(code_hash)
            if record is None or record.expires_at <= now:
                return None
            if record.burn_after_read:
                del self._items[code_hash]
            return record

    def purge_expired(self, now: datetime) -> int:
        with self._lock:
            expired_keys = [k for k, v in self._items.items() if v.expires_at <= now]
            for key in expired_keys:
                del self._items[key]
            return len(expired_keys)

    def healthcheck(self) -> bool:
        return True

    def close(self) -> None:
        with self._lock:
            self._items.clear()
