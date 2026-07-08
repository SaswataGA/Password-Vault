"""
crypto_utils.py
---------------
All cryptographic operations for the vault, isolated in one module so
the security-critical code is easy to review, audit, and test.

DESIGN DECISIONS (worth understanding, not just using):

1. The master password is NEVER stored anywhere, in any form.

2. Two independent values are derived FROM the master password using
   PBKDF2-HMAC-SHA256, each with its own random salt:
     - a "verification hash"  -> used only to check the master password
       is correct when unlocking the vault.
     - an "encryption key"    -> used only to encrypt/decrypt entries.
   Using separate salts for these two derivations means the
   verification hash (which sits in the database) can never be used
   to reconstruct the encryption key, even if the database is stolen.

3. Encryption uses Fernet (from the `cryptography` library), which is
   authenticated encryption (AES-128-CBC + HMAC-SHA256) - it does not
   just hide data, it also detects tampering. This project deliberately
   does NOT hand-roll a custom cipher: rolling your own crypto is a
   well-known anti-pattern, so we lean on a vetted, audited library.

4. The PBKDF2 iteration count is stored per-vault (not hard-coded and
   read at runtime), so if this project's default iteration count is
   increased later for new vaults, existing vaults still work correctly
   with the iteration count they were created with.
"""

import base64
import hashlib
import hmac
import secrets
import string
from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

# OWASP-recommended minimum for PBKDF2-HMAC-SHA256 (as of 2023+ guidance).
DEFAULT_PBKDF2_ITERATIONS = 480_000
SALT_SIZE_BYTES = 16
SYMBOLS = "!@#$%^&*()-_=+"


def generate_salt() -> bytes:
    """Generate a cryptographically secure random salt."""
    return secrets.token_bytes(SALT_SIZE_BYTES)


def derive_verification_hash(master_password: str, salt: bytes, iterations: int) -> str:
    """Derive a value used ONLY to verify the master password on unlock."""
    dk = hashlib.pbkdf2_hmac("sha256", master_password.encode("utf-8"), salt, iterations)
    return base64.urlsafe_b64encode(dk).decode("utf-8")


def verify_master_password(master_password: str, salt: bytes, iterations: int,
                            stored_hash: str) -> bool:
    """
    Check whether master_password is correct.
    Uses hmac.compare_digest (constant-time) instead of `==` to avoid
    leaking information about how much of the hash matched via timing.
    """
    candidate = derive_verification_hash(master_password, salt, iterations)
    return hmac.compare_digest(candidate, stored_hash)


def derive_encryption_key(master_password: str, salt: bytes, iterations: int) -> bytes:
    """Derive a Fernet-compatible (32-byte, url-safe base64) encryption key."""
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=iterations)
    raw_key = kdf.derive(master_password.encode("utf-8"))
    return base64.urlsafe_b64encode(raw_key)


def encrypt_text(plaintext: str, key: bytes) -> str:
    """Encrypt a string. Returns a text token safe to store in a SQLite TEXT column."""
    return Fernet(key).encrypt(plaintext.encode("utf-8")).decode("utf-8")


def decrypt_text(ciphertext: str, key: bytes) -> str:
    """
    Decrypt a token produced by encrypt_text().
    Raises ValueError (not the raw cryptography exception) so calling
    code has one clear failure type to handle - either the key was
    wrong, or the data was corrupted/tampered with.
    """
    try:
        return Fernet(key).decrypt(ciphertext.encode("utf-8")).decode("utf-8")
    except InvalidToken as exc:
        raise ValueError("Decryption failed: wrong master password or corrupted data.") from exc


def generate_strong_password(length: int = 16, use_symbols: bool = True) -> str:
    """
    Generate a cryptographically secure random password using the
    `secrets` module (never the `random` module, which is not safe
    for anything security-related).

    Guarantees at least one uppercase letter, one lowercase letter,
    one digit, and (if enabled) one symbol, then fills the remaining
    length randomly and shuffles so the guaranteed characters aren't
    always in the same position.
    """
    if length < 8:
        raise ValueError("Password length must be at least 8 characters for adequate security.")

    alphabet = string.ascii_letters + string.digits + (SYMBOLS if use_symbols else "")

    required_chars = [
        secrets.choice(string.ascii_uppercase),
        secrets.choice(string.ascii_lowercase),
        secrets.choice(string.digits),
    ]
    if use_symbols:
        required_chars.append(secrets.choice(SYMBOLS))

    remaining_count = length - len(required_chars)
    all_chars = required_chars + [secrets.choice(alphabet) for _ in range(remaining_count)]

    secrets.SystemRandom().shuffle(all_chars)
    return "".join(all_chars)
