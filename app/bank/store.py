"""SQLite storage. Every query is parameterised and every read is owner-scoped."""

from __future__ import annotations

import sqlite3
import threading
import uuid
from collections.abc import Iterator
from contextlib import contextmanager

from .auth import DUMMY_HASH, hash_password, verify_password

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (id TEXT PRIMARY KEY, password TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS accounts (
    id TEXT PRIMARY KEY,
    owner TEXT NOT NULL REFERENCES users(id),
    name TEXT NOT NULL,
    balance_cents INTEGER NOT NULL CHECK (balance_cents >= 0)
);
CREATE TABLE IF NOT EXISTS transfers (
    id TEXT PRIMARY KEY,
    requested_by TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    source TEXT NOT NULL REFERENCES accounts(id),
    destination TEXT NOT NULL REFERENCES accounts(id),
    amount_cents INTEGER NOT NULL CHECK (amount_cents > 0),
    reference TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    UNIQUE (requested_by, idempotency_key)
);
"""


class TransferError(Exception):
    """A transfer the bank refuses. The message is safe to show the customer."""


class IdempotencyConflict(TransferError):
    pass


class Store:
    def __init__(self, database: str) -> None:
        self._db = sqlite3.connect(database, check_same_thread=False, isolation_level=None)
        self._db.row_factory = sqlite3.Row
        self._db.execute("PRAGMA foreign_keys = ON")
        self._db.executescript(SCHEMA)
        self._lock = threading.Lock()

    def close(self) -> None:
        self._db.close()

    @contextmanager
    def _transaction(self) -> Iterator[sqlite3.Connection]:
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                yield self._db
            except BaseException:
                self._db.execute("ROLLBACK")
                raise
            self._db.execute("COMMIT")

    def _all(self, sql: str, params: tuple) -> list[dict]:
        with self._lock:
            return [dict(row) for row in self._db.execute(sql, params).fetchall()]

    def add_user(self, user_id: str, password: str) -> None:
        with self._transaction() as db:
            db.execute("INSERT INTO users VALUES (?, ?)", (user_id, hash_password(password)))

    def add_account(self, account_id: str, owner: str, name: str, balance_cents: int) -> None:
        with self._transaction() as db:
            db.execute(
                "INSERT INTO accounts VALUES (?, ?, ?, ?)",
                (account_id, owner, name, balance_cents),
            )

    def check_login(self, user_id: str, password: str) -> bool:
        rows = self._all("SELECT password FROM users WHERE id = ?", (user_id,))
        valid = verify_password(password, rows[0]["password"] if rows else DUMMY_HASH)
        return valid and bool(rows)

    def accounts(self, owner: str) -> list[dict]:
        return self._all(
            "SELECT id, name, balance_cents FROM accounts WHERE owner = ? ORDER BY id", (owner,)
        )

    def account(self, owner: str, account_id: str) -> dict | None:
        rows = self._all(
            "SELECT id, name, balance_cents FROM accounts WHERE owner = ? AND id = ?",
            (owner, account_id),
        )
        return rows[0] if rows else None

    def transactions(self, owner: str, account_id: str, limit: int = 20) -> list[dict]:
        return self._all(
            """SELECT t.id, t.source, t.destination, t.amount_cents, t.reference, t.created_at
               FROM transfers t
               WHERE (t.source = ? OR t.destination = ?)
                 AND EXISTS (SELECT 1 FROM accounts a WHERE a.id = ? AND a.owner = ?)
               ORDER BY t.created_at DESC, t.rowid DESC LIMIT ?""",
            (account_id, account_id, account_id, owner, limit),
        )

    def transfer(
        self,
        owner: str,
        key: str,
        source: str,
        destination: str,
        amount_cents: int,
        reference: str,
    ) -> tuple[dict, bool]:
        """Move money once per idempotency key. Returns (transfer, created)."""
        wanted = {
            "source": source,
            "destination": destination,
            "amount_cents": amount_cents,
            "reference": reference,
        }
        with self._transaction() as db:
            seen = db.execute(
                """SELECT id, source, destination, amount_cents, reference FROM transfers
                   WHERE requested_by = ? AND idempotency_key = ?""",
                (owner, key),
            ).fetchone()
            if seen:
                if {name: seen[name] for name in wanted} != wanted:
                    raise IdempotencyConflict("This key was already used for another transfer")
                return dict(seen), False
            if source == destination:
                raise TransferError("Source and destination must differ")
            if not db.execute("SELECT 1 FROM accounts WHERE id = ?", (destination,)).fetchone():
                raise TransferError("Transfer could not be completed")
            moved = db.execute(
                """UPDATE accounts SET balance_cents = balance_cents - ?
                   WHERE id = ? AND owner = ? AND balance_cents >= ?""",
                (amount_cents, source, owner, amount_cents),
            )
            if moved.rowcount != 1:
                raise TransferError("Transfer could not be completed")
            db.execute(
                "UPDATE accounts SET balance_cents = balance_cents + ? WHERE id = ?",
                (amount_cents, destination),
            )
            transfer_id = str(uuid.uuid4())
            db.execute(
                """INSERT INTO transfers
                   (id, requested_by, idempotency_key, source, destination, amount_cents, reference)
                   VALUES (?, ?, ?, ?, ?, ?, ?)""",
                (transfer_id, owner, key, source, destination, amount_cents, reference),
            )
        return {"id": transfer_id, **wanted}, True
