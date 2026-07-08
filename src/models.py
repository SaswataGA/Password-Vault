"""
models.py
---------
Domain models for the vault.
"""

from dataclasses import dataclass


@dataclass
class VaultEntry:
    """A single stored secret: credentials for one service/website."""
    id: int | None
    service: str
    username: str
    encrypted_password: str
    encrypted_notes: str
    created_date: str

    def __post_init__(self):
        if not self.service.strip():
            raise ValueError("Service name cannot be empty.")
        if not self.username.strip():
            raise ValueError("Username cannot be empty.")


@dataclass
class VaultMeta:
    """
    Vault-wide metadata needed to unlock and derive keys.
    Contains NO secrets and NO password - only salts, a verification
    hash, and the iteration count used when the vault was created
    (or last had its master password changed).
    """
    verification_salt: bytes
    verification_hash: str
    encryption_salt: bytes
    iterations: int
    created_date: str
