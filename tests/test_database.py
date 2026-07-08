"""
Unit tests for src/database.py

Uses in-memory SQLite (":memory:"). Includes an end-to-end test of
the master-password-change re-encryption workflow, since that's the
highest-risk piece of logic in the whole project (a bug there could
silently corrupt or lose every stored secret).
"""

import unittest
from src.database import Database
from src.models import VaultEntry, VaultMeta
from src.crypto_utils import (
    generate_salt, derive_verification_hash, derive_encryption_key,
    encrypt_text, decrypt_text,
)

TEST_ITERATIONS = 10_000


class TestVaultMeta(unittest.TestCase):

    def setUp(self):
        self.db = Database(":memory:")

    def tearDown(self):
        self.db.close()

    def test_not_initialized_before_setup(self):
        self.assertFalse(self.db.is_vault_initialized())

    def test_initialized_after_create(self):
        meta = VaultMeta(
            verification_salt=generate_salt(),
            verification_hash="fake_hash",
            encryption_salt=generate_salt(),
            iterations=TEST_ITERATIONS,
            created_date="2026-07-08",
        )
        self.db.create_vault_meta(meta)
        self.assertTrue(self.db.is_vault_initialized())

    def test_meta_round_trips_correctly_through_storage(self):
        salt_v = generate_salt()
        salt_e = generate_salt()
        meta = VaultMeta(
            verification_salt=salt_v,
            verification_hash="somehash",
            encryption_salt=salt_e,
            iterations=TEST_ITERATIONS,
            created_date="2026-07-08",
        )
        self.db.create_vault_meta(meta)
        retrieved = self.db.get_vault_meta()
        # Salts are bytes -> base64 text -> bytes again; must match exactly
        self.assertEqual(retrieved.verification_salt, salt_v)
        self.assertEqual(retrieved.encryption_salt, salt_e)
        self.assertEqual(retrieved.iterations, TEST_ITERATIONS)


class TestVaultEntries(unittest.TestCase):

    def setUp(self):
        self.db = Database(":memory:")

    def tearDown(self):
        self.db.close()

    def test_add_and_get_entry(self):
        entry = VaultEntry(id=None, service="GitHub", username="dev@example.com",
                            encrypted_password="ct1", encrypted_notes="ct2",
                            created_date="2026-07-08")
        new_id = self.db.add_entry(entry)
        result = self.db.get_entry_by_id(new_id)
        self.assertEqual(result.service, "GitHub")

    def test_search_entries_partial_match(self):
        self.db.add_entry(VaultEntry(id=None, service="GitHub", username="a",
                                      encrypted_password="c", encrypted_notes="c",
                                      created_date="2026-07-08"))
        self.db.add_entry(VaultEntry(id=None, service="GitLab", username="b",
                                      encrypted_password="c", encrypted_notes="c",
                                      created_date="2026-07-08"))
        results = self.db.search_entries("Git")
        self.assertEqual(len(results), 2)

    def test_delete_entry(self):
        entry_id = self.db.add_entry(VaultEntry(
            id=None, service="GitHub", username="a",
            encrypted_password="c", encrypted_notes="c", created_date="2026-07-08"
        ))
        self.assertTrue(self.db.delete_entry(entry_id))
        self.assertIsNone(self.db.get_entry_by_id(entry_id))

    def test_delete_nonexistent_entry_returns_false(self):
        self.assertFalse(self.db.delete_entry(9999))


class TestMasterPasswordChangeReEncryption(unittest.TestCase):
    """
    End-to-end test of the exact re-encryption workflow used by
    change_master_password_flow() in main.py, but exercised directly
    against the database/crypto layers so it's testable without
    simulating CLI input.
    """

    def setUp(self):
        self.db = Database(":memory:")

        self.old_password = "old master password 123"
        self.old_v_salt = generate_salt()
        self.old_e_salt = generate_salt()
        self.old_key = derive_encryption_key(self.old_password, self.old_e_salt, TEST_ITERATIONS)

        meta = VaultMeta(
            verification_salt=self.old_v_salt,
            verification_hash=derive_verification_hash(self.old_password, self.old_v_salt, TEST_ITERATIONS),
            encryption_salt=self.old_e_salt,
            iterations=TEST_ITERATIONS,
            created_date="2026-07-08",
        )
        self.db.create_vault_meta(meta)

        # Seed a couple of real entries encrypted under the OLD key
        self.secret_values = {
            "GitHub": "SuperSecretGH!123",
            "Gmail": "AnotherSecret456",
        }
        for service, secret in self.secret_values.items():
            self.db.add_entry(VaultEntry(
                id=None, service=service, username=f"{service.lower()}_user",
                encrypted_password=encrypt_text(secret, self.old_key),
                encrypted_notes=encrypt_text("", self.old_key),
                created_date="2026-07-08",
            ))

    def tearDown(self):
        self.db.close()

    def test_reencryption_preserves_original_secrets_under_new_key(self):
        new_password = "brand new master password 456"
        new_v_salt = generate_salt()
        new_e_salt = generate_salt()
        new_key = derive_encryption_key(new_password, new_e_salt, TEST_ITERATIONS)

        # Perform the same re-encryption loop main.py's change flow does
        for entry in self.db.get_all_entries():
            plaintext_password = decrypt_text(entry.encrypted_password, self.old_key)
            plaintext_notes = decrypt_text(entry.encrypted_notes, self.old_key)
            self.db.update_entry_ciphertext(
                entry.id,
                encrypt_text(plaintext_password, new_key),
                encrypt_text(plaintext_notes, new_key),
            )

        new_meta = VaultMeta(
            verification_salt=new_v_salt,
            verification_hash=derive_verification_hash(new_password, new_v_salt, TEST_ITERATIONS),
            encryption_salt=new_e_salt,
            iterations=TEST_ITERATIONS,
            created_date="2026-07-08",
        )
        self.db.update_vault_meta(new_meta)

        # Verify every secret is recoverable under the NEW key with correct values
        for entry in self.db.get_all_entries():
            recovered = decrypt_text(entry.encrypted_password, new_key)
            self.assertEqual(recovered, self.secret_values[entry.service])

        # And verify the OLD key can no longer decrypt the (now re-encrypted) data
        any_entry = self.db.get_all_entries()[0]
        with self.assertRaises(ValueError):
            decrypt_text(any_entry.encrypted_password, self.old_key)


if __name__ == "__main__":
    unittest.main()
