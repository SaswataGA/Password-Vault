"""
database.py
-----------
SQLite storage for the vault. Stores ONLY ciphertext for passwords
and notes - the database file itself contains no plaintext secrets
and no master password, only the salts/verification hash needed to
re-derive the encryption key when the correct master password is
supplied again on a future unlock.
"""

import sqlite3
import base64
import logging
import os
from src.models import VaultEntry, VaultMeta

logger = logging.getLogger("password_vault.database")


class Database:
    def __init__(self, db_path: str):
        db_dir = os.path.dirname(db_path)
        if db_dir and not os.path.exists(db_dir):
            os.makedirs(db_dir, exist_ok=True)

        self.db_path = db_path
        self.conn = sqlite3.connect(db_path)
        self.conn.row_factory = sqlite3.Row
        self._create_tables()

    def _create_tables(self):
        cursor = self.conn.cursor()
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS vault_meta (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                verification_salt TEXT NOT NULL,
                verification_hash TEXT NOT NULL,
                encryption_salt TEXT NOT NULL,
                iterations INTEGER NOT NULL,
                created_date TEXT NOT NULL
            )
        """)
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS entries (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                service TEXT NOT NULL,
                username TEXT NOT NULL,
                encrypted_password TEXT NOT NULL,
                encrypted_notes TEXT NOT NULL,
                created_date TEXT NOT NULL
            )
        """)
        self.conn.commit()
        logger.debug("Database tables verified/created.")

    # ---------------- Vault meta ----------------

    def is_vault_initialized(self) -> bool:
        cursor = self.conn.cursor()
        cursor.execute("SELECT 1 FROM vault_meta WHERE id = 1")
        return cursor.fetchone() is not None

    def create_vault_meta(self, meta: VaultMeta):
        cursor = self.conn.cursor()
        cursor.execute(
            """INSERT INTO vault_meta (id, verification_salt, verification_hash,
                                        encryption_salt, iterations, created_date)
               VALUES (1, ?, ?, ?, ?, ?)""",
            (
                base64.b64encode(meta.verification_salt).decode("utf-8"),
                meta.verification_hash,
                base64.b64encode(meta.encryption_salt).decode("utf-8"),
                meta.iterations,
                meta.created_date,
            )
        )
        self.conn.commit()
        logger.info("Vault initialized.")

    def get_vault_meta(self) -> VaultMeta | None:
        cursor = self.conn.cursor()
        cursor.execute("SELECT * FROM vault_meta WHERE id = 1")
        row = cursor.fetchone()
        if not row:
            return None
        return VaultMeta(
            verification_salt=base64.b64decode(row["verification_salt"]),
            verification_hash=row["verification_hash"],
            encryption_salt=base64.b64decode(row["encryption_salt"]),
            iterations=row["iterations"],
            created_date=row["created_date"],
        )

    def update_vault_meta(self, meta: VaultMeta):
        cursor = self.conn.cursor()
        cursor.execute(
            """UPDATE vault_meta SET verification_salt = ?, verification_hash = ?,
                                       encryption_salt = ?, iterations = ?
               WHERE id = 1""",
            (
                base64.b64encode(meta.verification_salt).decode("utf-8"),
                meta.verification_hash,
                base64.b64encode(meta.encryption_salt).decode("utf-8"),
                meta.iterations,
            )
        )
        self.conn.commit()
        logger.info("Vault meta updated (master password changed).")

    # ---------------- Entries ----------------

    def add_entry(self, entry: VaultEntry) -> int:
        cursor = self.conn.cursor()
        cursor.execute(
            """INSERT INTO entries (service, username, encrypted_password, encrypted_notes, created_date)
               VALUES (?, ?, ?, ?, ?)""",
            (entry.service, entry.username, entry.encrypted_password,
             entry.encrypted_notes, entry.created_date)
        )
        self.conn.commit()
        new_id = cursor.lastrowid
        logger.info("Entry added: id=%s service=%s", new_id, entry.service)
        return new_id

    def get_all_entries(self) -> list[VaultEntry]:
        cursor = self.conn.cursor()
        cursor.execute("SELECT * FROM entries ORDER BY service")
        return [self._row_to_entry(row) for row in cursor.fetchall()]

    def get_entry_by_id(self, entry_id: int) -> VaultEntry | None:
        cursor = self.conn.cursor()
        cursor.execute("SELECT * FROM entries WHERE id = ?", (entry_id,))
        row = cursor.fetchone()
        return self._row_to_entry(row) if row else None

    def search_entries(self, keyword: str) -> list[VaultEntry]:
        cursor = self.conn.cursor()
        cursor.execute(
            "SELECT * FROM entries WHERE service LIKE ? ORDER BY service",
            (f"%{keyword}%",)
        )
        return [self._row_to_entry(row) for row in cursor.fetchall()]

    def delete_entry(self, entry_id: int) -> bool:
        cursor = self.conn.cursor()
        cursor.execute("DELETE FROM entries WHERE id = ?", (entry_id,))
        self.conn.commit()
        deleted = cursor.rowcount > 0
        if deleted:
            logger.info("Entry deleted: id=%s", entry_id)
        else:
            logger.warning("Attempted to delete non-existent entry id=%s", entry_id)
        return deleted

    def update_entry_ciphertext(self, entry_id: int, new_encrypted_password: str,
                                 new_encrypted_notes: str):
        """Used only during master-password change (bulk re-encryption)."""
        cursor = self.conn.cursor()
        cursor.execute(
            "UPDATE entries SET encrypted_password = ?, encrypted_notes = ? WHERE id = ?",
            (new_encrypted_password, new_encrypted_notes, entry_id)
        )
        self.conn.commit()

    @staticmethod
    def _row_to_entry(row: sqlite3.Row) -> VaultEntry:
        return VaultEntry(
            id=row["id"],
            service=row["service"],
            username=row["username"],
            encrypted_password=row["encrypted_password"],
            encrypted_notes=row["encrypted_notes"],
            created_date=row["created_date"],
        )

    def close(self):
        self.conn.close()
        logger.debug("Database connection closed.")
