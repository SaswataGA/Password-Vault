"""
main.py
-------
Command-line entry point for the Password & Secrets Vault.

Run with:
    python -m src.main
"""

import sys
import os
import shutil
import getpass
from datetime import date

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from src.config import load_config
from src.logger_setup import setup_logging
from src.database import Database
from src.models import VaultEntry, VaultMeta
from src.crypto_utils import (
    generate_salt, derive_verification_hash, verify_master_password,
    derive_encryption_key, encrypt_text, decrypt_text,
    generate_strong_password, DEFAULT_PBKDF2_ITERATIONS,
)
from src.validators import password_strength_score, strength_label, is_non_empty

MAX_UNLOCK_ATTEMPTS = 3

MENU = """
==================================
   Password & Secrets Vault
==================================
1. Add New Entry
2. View All Entries
3. Reveal Entry Password
4. Search Entries
5. Delete Entry
6. Generate Strong Password
7. Change Master Password
8. Export Encrypted Backup
9. Exit
==================================
"""


def prompt(text: str) -> str:
    return input(text).strip()


def prompt_password(text: str) -> str:
    """
    Use getpass so the master password isn't echoed to the screen in a
    real terminal. If stdin isn't a real TTY (e.g. piped input during
    automated testing), getpass safely falls back to a normal read.
    """
    return getpass.getpass(text)


def setup_new_vault(db: Database, min_score: int) -> bytes:
    print("\n🔐 No vault found. Let's create one.")
    print("Your master password protects everything - choose something strong and memorable.")
    print("(It is never stored anywhere - if you forget it, entries cannot be recovered.)")

    while True:
        pw1 = prompt_password("Create master password: ")
        score, suggestions = password_strength_score(pw1)
        if score < min_score:
            print(f"⚠️  That password is rated '{strength_label(score)}'. Suggestions:")
            for s in suggestions:
                print(f"   - {s}")
            proceed = prompt("Use it anyway? (y/n): ").lower()
            if proceed != "y":
                continue
        pw2 = prompt_password("Confirm master password: ")
        if pw1 != pw2:
            print("❌ Passwords didn't match. Try again.\n")
            continue
        break

    verification_salt = generate_salt()
    encryption_salt = generate_salt()
    iterations = DEFAULT_PBKDF2_ITERATIONS
    verification_hash = derive_verification_hash(pw1, verification_salt, iterations)

    meta = VaultMeta(
        verification_salt=verification_salt,
        verification_hash=verification_hash,
        encryption_salt=encryption_salt,
        iterations=iterations,
        created_date=date.today().isoformat(),
    )
    db.create_vault_meta(meta)

    key = derive_encryption_key(pw1, encryption_salt, iterations)
    print("✅ Vault created and unlocked.\n")
    return key


def unlock_existing_vault(db: Database) -> bytes | None:
    meta = db.get_vault_meta()
    for attempt in range(1, MAX_UNLOCK_ATTEMPTS + 1):
        pw = prompt_password("Enter master password to unlock vault: ")
        if verify_master_password(pw, meta.verification_salt, meta.iterations, meta.verification_hash):
            print("✅ Vault unlocked.\n")
            return derive_encryption_key(pw, meta.encryption_salt, meta.iterations)
        remaining = MAX_UNLOCK_ATTEMPTS - attempt
        if remaining > 0:
            print(f"❌ Incorrect master password. {remaining} attempt(s) remaining.")
    print("❌ Too many failed attempts. Exiting for safety.")
    return None


def add_entry_flow(db: Database, key: bytes):
    print("\n-- Add New Entry --")
    service = prompt("Service/website name: ")
    while not is_non_empty(service):
        print("Service name cannot be empty.")
        service = prompt("Service/website name: ")

    username = prompt("Username/email: ")
    while not is_non_empty(username):
        print("Username cannot be empty.")
        username = prompt("Username/email: ")

    choice = prompt("Enter password manually or generate one? (m/g) [g]: ").lower() or "g"
    if choice == "g":
        length_str = prompt("Password length [16]: ") or "16"
        length = int(length_str) if length_str.isdigit() and int(length_str) >= 8 else 16
        password = generate_strong_password(length=length)
        print(f"Generated password: {password}")
    else:
        password = prompt_password("Password: ")

    score, _ = password_strength_score(password)
    print(f"Password strength: {strength_label(score)}")

    notes = prompt("Notes (optional): ")

    entry = VaultEntry(
        id=None,
        service=service,
        username=username,
        encrypted_password=encrypt_text(password, key),
        encrypted_notes=encrypt_text(notes, key),
        created_date=date.today().isoformat(),
    )
    new_id = db.add_entry(entry)
    print(f"✅ Entry saved with ID {new_id}.")


def view_all_entries_flow(db: Database):
    entries = db.get_all_entries()
    if not entries:
        print("\nNo entries saved yet.")
        return
    print(f"\n{'ID':<5}{'Service':<20}{'Username':<25}{'Created'}")
    print("-" * 65)
    for e in entries:
        print(f"{e.id:<5}{e.service:<20}{e.username:<25}{e.created_date}")
    print("\n(Passwords are hidden by default - use option 3 to reveal one.)")


def reveal_entry_flow(db: Database, key: bytes):
    entry_id_str = prompt("\nEnter entry ID to reveal: ")
    if not entry_id_str.isdigit():
        print("❌ Invalid ID.")
        return
    entry = db.get_entry_by_id(int(entry_id_str))
    if not entry:
        print("❌ No entry found with that ID.")
        return
    try:
        password = decrypt_text(entry.encrypted_password, key)
        notes = decrypt_text(entry.encrypted_notes, key)
    except ValueError as e:
        print(f"❌ {e}")
        return

    print(f"\nService:  {entry.service}")
    print(f"Username: {entry.username}")
    print(f"Password: {password}")
    if notes:
        print(f"Notes:    {notes}")


def search_entries_flow(db: Database):
    keyword = prompt("\nSearch service name: ")
    results = db.search_entries(keyword)
    if not results:
        print("No matching entries.")
        return
    for e in results:
        print(f"  {e.id}. {e.service} ({e.username})")


def delete_entry_flow(db: Database):
    entry_id_str = prompt("\nEnter entry ID to delete: ")
    if not entry_id_str.isdigit():
        print("❌ Invalid ID.")
        return
    if db.delete_entry(int(entry_id_str)):
        print("✅ Entry deleted.")
    else:
        print("❌ No entry found with that ID.")


def generate_password_flow():
    length_str = prompt("\nPassword length [16]: ") or "16"
    length = int(length_str) if length_str.isdigit() and int(length_str) >= 8 else 16
    use_symbols = (prompt("Include symbols? (y/n) [y]: ").lower() or "y") == "y"
    password = generate_strong_password(length=length, use_symbols=use_symbols)
    score, _ = password_strength_score(password)
    print(f"Generated password: {password}")
    print(f"Strength: {strength_label(score)}")


def change_master_password_flow(db: Database, current_key: bytes, min_score: int) -> bytes:
    print("\n-- Change Master Password --")
    meta = db.get_vault_meta()
    old_pw = prompt_password("Current master password: ")
    if not verify_master_password(old_pw, meta.verification_salt, meta.iterations, meta.verification_hash):
        print("❌ Incorrect current password. No changes made.")
        return current_key

    new_pw1 = prompt_password("New master password: ")
    score, suggestions = password_strength_score(new_pw1)
    if score < min_score:
        print(f"⚠️  That password is rated '{strength_label(score)}'.")
        for s in suggestions:
            print(f"   - {s}")
        if prompt("Use it anyway? (y/n): ").lower() != "y":
            print("❌ Master password change cancelled.")
            return current_key

    new_pw2 = prompt_password("Confirm new master password: ")
    if new_pw1 != new_pw2:
        print("❌ Passwords didn't match. No changes made.")
        return current_key

    # Full key rotation: brand-new salts, not reused from the old vault meta.
    new_verification_salt = generate_salt()
    new_encryption_salt = generate_salt()
    iterations = meta.iterations
    new_verification_hash = derive_verification_hash(new_pw1, new_verification_salt, iterations)
    new_key = derive_encryption_key(new_pw1, new_encryption_salt, iterations)

    # Re-encrypt every existing entry under the new key BEFORE committing
    # the new meta, so a crash mid-way never leaves entries unreadable.
    entries = db.get_all_entries()
    for entry in entries:
        password = decrypt_text(entry.encrypted_password, current_key)
        notes = decrypt_text(entry.encrypted_notes, current_key)
        db.update_entry_ciphertext(
            entry.id,
            encrypt_text(password, new_key),
            encrypt_text(notes, new_key),
        )

    new_meta = VaultMeta(
        verification_salt=new_verification_salt,
        verification_hash=new_verification_hash,
        encryption_salt=new_encryption_salt,
        iterations=iterations,
        created_date=meta.created_date,
    )
    db.update_vault_meta(new_meta)

    print(f"✅ Master password changed. Re-encrypted {len(entries)} entries.")
    return new_key


def export_backup_flow(db: Database, db_path: str):
    dest = prompt("\nBackup file path [vault_backup.db]: ") or "vault_backup.db"
    shutil.copy(db_path, dest)
    print(f"✅ Encrypted backup saved to {dest}.")
    print("   (Everything in it is still encrypted - but treat the file itself as sensitive.)")


def main():
    config = load_config()
    logger = setup_logging(config["log_file"])
    logger.info("Application started.")

    db = Database(config["database_path"])

    try:
        if not db.is_vault_initialized():
            key = setup_new_vault(db, config["min_master_password_score"])
        else:
            key = unlock_existing_vault(db)
            if key is None:
                return

        while True:
            print(MENU)
            choice = prompt("Choose an option: ")

            if choice == "1":
                add_entry_flow(db, key)
            elif choice == "2":
                view_all_entries_flow(db)
            elif choice == "3":
                reveal_entry_flow(db, key)
            elif choice == "4":
                search_entries_flow(db)
            elif choice == "5":
                delete_entry_flow(db)
            elif choice == "6":
                generate_password_flow()
            elif choice == "7":
                key = change_master_password_flow(db, key, config["min_master_password_score"])
            elif choice == "8":
                export_backup_flow(db, config["database_path"])
            elif choice == "9":
                print("Goodbye! 🔒 Your vault is locked.")
                logger.info("Application exited normally.")
                break
            else:
                print("❌ Invalid option, try again.")

    except KeyboardInterrupt:
        print("\nInterrupted. Vault locked safely.")
        logger.warning("Application interrupted by user.")
    finally:
        db.close()


if __name__ == "__main__":
    main()
