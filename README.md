# 🔐 Password & Secrets Vault

A command-line password manager that encrypts every stored secret with a
key derived from your master password — which is never stored anywhere,
in any form. Built to demonstrate real security engineering practices:
proper key derivation, authenticated encryption, constant-time comparison,
and safe master-password rotation with full re-encryption.

---

## 📋 Table of Contents

- [Features](#-features)
- [Security Model](#-security-model-read-this)
- [Demo](#-demo)
- [Folder Structure](#-folder-structure)
- [Technologies](#-technologies)
- [Installation](#-installation)
- [Usage](#-usage)
- [Running Tests](#-running-tests)
- [Configuration](#-configuration)
- [Troubleshooting / FAQ](#-troubleshooting--faq)
- [Future Work](#-future-work)
- [License](#-license)
- [Author](#-author)

---

## ✨ Features

- ✅ Master-password-protected vault — nothing unlocks without it
- ✅ Store service/website credentials with username, password, and notes
- ✅ **Generate** cryptographically secure random passwords (via `secrets`, never `random`)
- ✅ Password strength scoring with actionable suggestions
- ✅ Passwords hidden by default — explicit "reveal" action required to view one
- ✅ Full-text search across saved services
- ✅ **Change master password** with automatic re-encryption of every stored entry
- ✅ Encrypted backup export
- ✅ Failed-unlock-attempt limiting (3 tries, then exits)
- ✅ 41 unit tests, including a full end-to-end re-encryption correctness test

---

## 🔒 Security Model (read this)

This is the part that makes the project worth talking about in an interview.

**What's stored on disk:** Only ciphertext. Passwords and notes are encrypted
with [Fernet](https://cryptography.io/en/latest/fernet/) (AES-128-CBC +
HMAC-SHA256 — authenticated encryption, so tampering is detected, not just
hidden).

**What's NEVER stored:** The master password itself, in any form — not
plaintext, not hashed, not anywhere.

**How unlocking works without storing the password:**
1. Two independent values are derived *from* the master password using
   PBKDF2-HMAC-SHA256, each with its own random salt:
   - a **verification hash** — used only to check you typed the right
     master password.
   - an **encryption key** — used only to encrypt/decrypt entries.
2. Because these use separate salts, the verification hash (which does
   live in the database) can never be reverse-derived into the encryption
   key, even if the database file were stolen.
3. PBKDF2 iteration count is stored *per vault* (480,000 by default,
   OWASP's current recommendation), not hard-coded — so if this project's
   default is increased later, older vaults keep working with the count
   they were created under.

**Changing your master password** doesn't just update a hash — it decrypts
every entry with the old key and re-encrypts it with a brand-new key derived
from brand-new salts, then commits the new metadata. See
`tests/test_database.py::TestMasterPasswordChangeReEncryption` for a test
that proves this round-trips correctly and that the old key is truly dead
afterward.

**Honest limitations (a real engineer states these, doesn't hide them):**
- This is an educational/personal-use project, not an audited product.
  For anything beyond personal use, use an established, audited password
  manager (Bitwarden, 1Password, KeePass).
- There's no protection against someone with access to your unlocked
  terminal session or your machine's memory while the vault is open.
- If you forget your master password, your data is unrecoverable — by
  design. There is no backdoor.

---

## 🖥 Demo

```
🔐 No vault found. Let's create one.
Create master password: ********
Confirm master password: ********
✅ Vault created and unlocked.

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

Choose an option: 6
Password length [16]: 20
Include symbols? (y/n) [y]: y
Generated password: SQ7(5NyF28=nfy2B5@=v
Strength: Strong
```

---

## 📁 Folder Structure

```
password-vault/
├── src/
│   ├── __init__.py
│   ├── main.py               # CLI entry point, vault setup/unlock flow
│   ├── crypto_utils.py       # Key derivation, encryption, password generation
│   ├── models.py             # VaultEntry & VaultMeta dataclasses
│   ├── database.py           # SQLite storage (ciphertext only)
│   ├── validators.py         # Input validation & strength scoring
│   ├── config.py             # Config loader
│   └── logger_setup.py       # Logging (never logs secrets)
├── tests/
│   ├── __init__.py
│   ├── test_crypto_utils.py       # KDF, encryption, password generator
│   ├── test_validators.py
│   ├── test_models.py
│   └── test_database.py           # Includes full re-encryption test
├── config/
│   └── settings.json
├── data/                      # vault.db created here at runtime (gitignored!)
├── logs/                      # App logs (gitignored)
├── requirements.txt
├── .gitignore
├── LICENSE
└── README.md
```

---

## 🛠 Technologies

- **Python 3.11+**
- **cryptography** library (Fernet, PBKDF2HMAC) — the one external dependency, used deliberately instead of hand-rolled crypto
- **SQLite3** (built-in `sqlite3`)
- **secrets** module for cryptographically secure randomness
- **unittest** for testing

---

## ⚙️ Installation

```bash
git clone https://github.com/<your-username>/password-vault.git
cd password-vault

python3 -m venv venv
source venv/bin/activate      # Windows: venv\Scripts\activate

pip install -r requirements.txt
```

The `cryptography` package is required (not optional, unlike the previous
two projects in this portfolio) — the `pip install` step above must succeed
before running the app.

---

## ▶️ Usage

```bash
python3 -m src.main
```

First run: you'll be asked to create a master password. Every run after
that, you'll be asked to enter it to unlock the vault. Use option 1 to add
your first entry.

---

## 🧪 Running Tests

```bash
python3 -m unittest discover -s tests -v
```

Expected: **41 tests, all passing** — including a full simulation of
changing the master password and confirming every secret is still
recoverable afterward (and that the old key no longer works).

---

## 🔧 Configuration

Edit `config/settings.json`:

```json
{
    "database_path": "data/vault.db",
    "log_file": "logs/app.log",
    "min_master_password_score": 2
}
```

`min_master_password_score` (0–4) sets the minimum strength required
before the app warns you about a weak master password (you can still
proceed anyway — the app advises, it doesn't block).

---

## ❓ Troubleshooting / FAQ

**Q: `ModuleNotFoundError: No module named 'cryptography'`**
A: Run `pip install -r requirements.txt` inside your virtual environment first.

**Q: I forgot my master password.**
A: There is no recovery mechanism, by design — that's what makes it secure.
This is also why testing with a password you'll remember matters.

**Q: My terminal shows my password as I type it during setup.**
A: The app uses `getpass`, which hides input on a normal terminal. Some
restricted/piped environments can't suppress echo and will show a warning
— this doesn't affect real terminal usage.

**Q: Why not just use SQLite encryption (SQLCipher) instead of encrypting fields?**
A: Field-level encryption keeps the project dependency-light and makes the
security model easy to explain and reason about — a good discussion point
if asked about trade-offs in an interview.

---

## 🚀 Future Work

- [ ] Clipboard copy with auto-clear after N seconds
- [ ] TOTP (2FA) code generation for stored accounts
- [ ] "Unarchive"-style soft delete instead of hard delete
- [ ] HaveIBeenPwned API integration to flag breached passwords
- [ ] Browser extension or GUI front-end

---

## 📄 License

MIT License — see [LICENSE](LICENSE).

---

## 👤 Author

**[Your Name]**
GitHub: [@your-username](https://github.com/your-username)
