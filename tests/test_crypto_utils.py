"""
Unit tests for src/crypto_utils.py

Uses a low iteration count (10,000 instead of the production default
of 480,000) purely so the test suite runs fast - it exercises the
exact same code path, just faster.
"""

import unittest
from src.crypto_utils import (
    generate_salt, derive_verification_hash, verify_master_password,
    derive_encryption_key, encrypt_text, decrypt_text,
    generate_strong_password, SYMBOLS,
)

TEST_ITERATIONS = 10_000


class TestKeyDerivation(unittest.TestCase):

    def test_verification_hash_is_deterministic(self):
        salt = generate_salt()
        h1 = derive_verification_hash("correct horse", salt, TEST_ITERATIONS)
        h2 = derive_verification_hash("correct horse", salt, TEST_ITERATIONS)
        self.assertEqual(h1, h2)

    def test_verification_hash_differs_with_different_password(self):
        salt = generate_salt()
        h1 = derive_verification_hash("password one", salt, TEST_ITERATIONS)
        h2 = derive_verification_hash("password two", salt, TEST_ITERATIONS)
        self.assertNotEqual(h1, h2)

    def test_verification_hash_differs_with_different_salt(self):
        h1 = derive_verification_hash("same password", generate_salt(), TEST_ITERATIONS)
        h2 = derive_verification_hash("same password", generate_salt(), TEST_ITERATIONS)
        self.assertNotEqual(h1, h2)

    def test_verify_master_password_correct(self):
        salt = generate_salt()
        stored_hash = derive_verification_hash("hunter2", salt, TEST_ITERATIONS)
        self.assertTrue(verify_master_password("hunter2", salt, TEST_ITERATIONS, stored_hash))

    def test_verify_master_password_incorrect(self):
        salt = generate_salt()
        stored_hash = derive_verification_hash("hunter2", salt, TEST_ITERATIONS)
        self.assertFalse(verify_master_password("wrong_password", salt, TEST_ITERATIONS, stored_hash))

    def test_encryption_key_is_deterministic_given_same_inputs(self):
        salt = generate_salt()
        k1 = derive_encryption_key("my password", salt, TEST_ITERATIONS)
        k2 = derive_encryption_key("my password", salt, TEST_ITERATIONS)
        self.assertEqual(k1, k2)

    def test_verification_and_encryption_derivations_never_collide(self):
        # Same password, but separate salts/purposes - must never produce
        # the same output, or the verification hash could double as a key.
        v_hash = derive_verification_hash("shared password", generate_salt(), TEST_ITERATIONS)
        enc_key = derive_encryption_key("shared password", generate_salt(), TEST_ITERATIONS)
        self.assertNotEqual(v_hash, enc_key.decode("utf-8"))


class TestEncryption(unittest.TestCase):

    def setUp(self):
        self.key = derive_encryption_key("test master password", generate_salt(), TEST_ITERATIONS)

    def test_encrypt_decrypt_round_trip(self):
        original = "my-secret-password-123!"
        ciphertext = encrypt_text(original, self.key)
        self.assertEqual(decrypt_text(ciphertext, self.key), original)

    def test_ciphertext_does_not_contain_plaintext(self):
        original = "SuperSecretValue"
        ciphertext = encrypt_text(original, self.key)
        self.assertNotIn(original, ciphertext)

    def test_wrong_key_fails_to_decrypt(self):
        ciphertext = encrypt_text("some secret", self.key)
        wrong_key = derive_encryption_key("different password", generate_salt(), TEST_ITERATIONS)
        with self.assertRaises(ValueError):
            decrypt_text(ciphertext, wrong_key)

    def test_encrypting_empty_string(self):
        ciphertext = encrypt_text("", self.key)
        self.assertEqual(decrypt_text(ciphertext, self.key), "")

    def test_two_encryptions_of_same_plaintext_differ(self):
        # Fernet includes a random IV each time, so ciphertext should
        # differ even for identical plaintext + key (prevents pattern analysis).
        c1 = encrypt_text("same value", self.key)
        c2 = encrypt_text("same value", self.key)
        self.assertNotEqual(c1, c2)


class TestPasswordGenerator(unittest.TestCase):

    def test_default_length(self):
        self.assertEqual(len(generate_strong_password()), 16)

    def test_custom_length(self):
        self.assertEqual(len(generate_strong_password(length=24)), 24)

    def test_contains_upper_lower_digit(self):
        pw = generate_strong_password(length=20)
        self.assertTrue(any(c.isupper() for c in pw))
        self.assertTrue(any(c.islower() for c in pw))
        self.assertTrue(any(c.isdigit() for c in pw))

    def test_too_short_raises(self):
        with self.assertRaises(ValueError):
            generate_strong_password(length=4)

    def test_passwords_are_random_each_time(self):
        self.assertNotEqual(generate_strong_password(), generate_strong_password())

    def test_no_symbols_when_disabled(self):
        pw = generate_strong_password(length=30, use_symbols=False)
        self.assertFalse(any(c in SYMBOLS for c in pw))

    def test_symbols_present_when_enabled_over_many_trials(self):
        # Symbol inclusion is guaranteed by design (one required symbol
        # char is always injected) - verify across a few generations.
        results = [generate_strong_password(length=16, use_symbols=True) for _ in range(5)]
        for pw in results:
            self.assertTrue(any(c in SYMBOLS for c in pw))


if __name__ == "__main__":
    unittest.main()
