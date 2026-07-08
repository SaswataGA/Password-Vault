"""Unit tests for src/models.py"""

import unittest
from src.models import VaultEntry


class TestVaultEntry(unittest.TestCase):

    def test_valid_entry(self):
        e = VaultEntry(id=None, service="GitHub", username="dev@example.com",
                        encrypted_password="ciphertext1", encrypted_notes="ciphertext2",
                        created_date="2026-07-08")
        self.assertEqual(e.service, "GitHub")

    def test_empty_service_raises(self):
        with self.assertRaises(ValueError):
            VaultEntry(id=None, service="   ", username="dev@example.com",
                       encrypted_password="c1", encrypted_notes="c2",
                       created_date="2026-07-08")

    def test_empty_username_raises(self):
        with self.assertRaises(ValueError):
            VaultEntry(id=None, service="GitHub", username="",
                       encrypted_password="c1", encrypted_notes="c2",
                       created_date="2026-07-08")


if __name__ == "__main__":
    unittest.main()
