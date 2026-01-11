# Secure Password Vault

A production-grade, cryptographically secure password manager implementing AES-256-GCM encryption and PBKDF2 key derivation with defensive security best practices.

![Security](https://img.shields.io/badge/security-hardened-brightgreen)
![Crypto](https://img.shields.io/badge/encryption-AES--256--GCM-blue)
![Python](https://img.shields.io/badge/python-3.8+-blue.svg)

## 🔐 Security Architecture

### Cryptographic Foundation

**Encryption: AES-256-GCM**
- 256-bit advanced encryption standard with Galois/Counter Mode
- Provides both **confidentiality** (encryption) and **authenticity** (tamper detection)
- Prevents both passive eavesdropping and active tampering
- Each password encrypted with unique random nonce (96-bit IV)
- Authentication tag ensures vault integrity

**Key Derivation: PBKDF2-HMAC-SHA256**
- Master password never stored or directly used
- Derives encryption key through 600,000 iterations (configurable)
- Unique per-vault salt (256 bits) prevents rainbow table attacks
- Computationally expensive → slows brute-force attacks
- Resistant to GPU/ASIC acceleration

**Randomness**
- All cryptographic randomness via `os.urandom()` (OS entropy pool)
- Salts: 256 bits (SALT_LENGTH = 32)
- Nonces: 96 bits (NONCE_LENGTH = 12) - optimal for GCM
- Meets NIST randomness requirements

### Defensive Security Practices

**Memory Management**
- Sensitive data (passwords, keys) zeroed after use
- Memory overwrite via `ctypes.memmove()`
- Mitigates memory forensics attacks
- Reduces exposure window for sensitive plaintext

**Secure CLI Input**
- `getpass()` hides password input from screen
- No echo to terminal
- Not stored in shell history
- Prevents shoulder-surfing attacks

**Tamper Detection**
- GCM authentication tag prevents undetected modifications
- Detects bit-flipping and corruption
- Generic error message on tampering (no information leakage)

**Error Handling**
- Generic messages: "Authentication failed" (not "wrong password")
- Prevents attackers from identifying vault existence
- Security warning on tampered vault files
- Graceful exception handling

**Clipboard Management**
- Passwords copied to clipboard (not displayed)
- Auto-clear after 30 seconds (configurable)
- Background thread prevents UI blocking
- Reduces accidental password exposure

**Logging**
- Tracks actions (add, delete, retrieve)
- **NEVER logs sensitive data** (passwords, keys, salts)
- Logs to both file and console
- Audit trail for accountability

### Threat Model

#### ✓ Protects Against
- **Offline Password Cracking**: 600,000 PBKDF2 iterations slows brute-force
- **Dictionary Attacks**: High iteration count + random salt
- **Vault Tampering**: GCM authentication tag detects modifications
- **Memory Forensics**: Sensitive data zeroed from memory
- **Shoulder Surfing**: getpass() hides input, clipboard auto-clears
- **Shell History**: getpass() input not stored in history
- **Rainbow Tables**: Unique per-vault salt

#### ✗ Does NOT Protect Against
- **Keyloggers**: Can capture password during entry
- **Memory-Resident Malware**: Can read decrypted data in memory
- **Root/Admin Access**: OS-level access defeats protections
- **Clipboard Monitoring**: Malware can read clipboard
- **Side-Channel Attacks**: Timing attacks on key derivation
- **Physical Access**: Cold boot attacks, DMA attacks

## Installation

### Prerequisites
- Python 3.8 or higher
- pip (Python package manager)

### Setup

```bash
git clone https://github.com/Ziyan909/Password-Vault.git
cd Password-Vault
pip install -r requirements.txt
chmod +x vault.py
```

### Security: File Permissions
The vault automatically sets restrictive permissions:
```bash
chmod 600 vault.json  # Owner read/write only
```

## Usage

### Initialize Vault
Create a new encrypted vault with master password:
```bash
python3 vault.py --init
```
- Generates cryptographically secure salt
- Prompts for master password (minimum 8 characters)
- Creates encrypted `vault.json` file
- Sets file permissions to 0o600 (owner only)

### Add Password
Store a new service password:
```bash
python3 vault.py --add github your.email@example.com
```
- Prompts for password
- Prompts for confirmation
- Encrypts and stores securely
- Each entry uses unique nonce

### Retrieve Password
Get password and copy to clipboard:
```bash
python3 vault.py --get github
```
- Decrypts password
- Copies to clipboard
- Auto-clears clipboard after 30 seconds
- Displays username for verification
- Never displays password on screen

### List Services
View all stored services (without passwords):
```bash
python3 vault.py --list
```
Shows table of services and usernames only

### Delete Entry
Remove a password:
```bash
python3 vault.py --delete github
```

### Delete Vault
Securely delete entire vault:
```bash
python3 vault.py --delete-vault
```
- Overwrites file with random data
- Prevents file recovery

## Data Structure

### vault.json
```json
{
  "vault_salt": "a1b2c3d4...",
  "entries": [
    {
      "ciphertext": "encrypted_data_hex",
      "nonce": "random_iv_hex",
      "auth_tag": "authentication_tag_hex"
    }
  ]
}
```

### Entry Format (Encrypted)
```json
{
  "service": "github",
  "username": "user@example.com",
  "password": "secret_password"
}
```

## Security Best Practices

### Master Password Requirements
- ✅ Minimum 8 characters (enforced)
- ✅ Mix of uppercase, lowercase, numbers, symbols (recommended)
- ✅ Not a dictionary word or personally identifiable info
- ✅ Unique to this vault (don't reuse)
- ❌ Don't write it down
- ❌ Don't share it

### Vault File Management
- Store on encrypted filesystem (BitLocker, FileVault, LUKS)
- Backup encrypted vault regularly
- Keep backups secure
- Don't expose to untrusted networks
- Version control: Use .gitignore for vault.json

```bash
# .gitignore
vault.json
vault.log
*.tmp
```

### Environment Best Practices
- Run on trusted, up-to-date OS
- Use antivirus/malware protection
- Regular security updates
- No public WiFi for vault access
- Consider air-gap for highly sensitive passwords

## Performance Metrics

| Operation | Time |
|-----------|------|
| Vault Init | ~600ms (PBKDF2) |
| Add Password | ~600ms (key derivation + encryption) |
| Get Password | ~600ms (key derivation + decryption) |
| List Services | ~600ms (key derivation + decryption all) |

**Note**: PBKDF2 iterations intentionally slow to resist brute-force

## Technical Details

### AES-256-GCM Flow
```
Master Password
    ↓ (PBKDF2 with salt)
Derived Key (256-bit)
    ↓ (with random nonce)
AES-256-GCM Encryption
    ↓ (produces ciphertext + auth tag)
Encrypted Entry
```

### Security Strengths
- **Key Size**: 256 bits (256-bit security level)
- **Authentication**: GCM provides AEAD (authenticated encryption)
- **Randomness**: Cryptographically secure via os.urandom()
- **Iterations**: 600,000 (OWASP recommendation: 600,000+)
- **Nonce**: 96 bits (optimal for GCM)
- **Authentication Tag**: 128 bits (standard for GCM)

## Logging

Logs stored in `vault.log`:
```
2026-01-11 10:45:26 - INFO - Vault initialized successfully
2026-01-11 10:46:15 - INFO - Password added for service: github
2026-01-11 10:47:30 - INFO - Password retrieved for service: github
2026-01-11 10:48:45 - INFO - Listed 5 entries
2026-01-11 10:49:10 - WARNING - Vault file appears tampered (invalid auth tag)
```

**Security Note**: Logs NEVER contain passwords, keys, or salts - only action descriptions.

## Limitations & Future Improvements

### Current Limitations
- Single master password (no multi-factor)
- In-memory storage during runtime
- No automatic vault locking after timeout
- Single-user only

### Planned Improvements
- Auto-lock after 5 minutes of inactivity
- Password strength meter
- Import/export from other vault formats
- Multi-master passwords with threshold encryption
- Auto-backup functionality
- Web interface with authentication
- Hardware key support (FIDO2)

## Troubleshooting

### "Authentication failed. Invalid master password"
- Master password is incorrect
- Vault file may be corrupted
- Check file permissions: `ls -la vault.json`

### "Vault file has been tampered with"
- Critical security warning
- Vault.json has been modified
- Do not trust decrypted data
- Restore from backup if available

### Clipboard not working
- Install pyperclip: `pip install pyperclip`
- Some Linux systems need xsel/xclip: `sudo apt install xsel`

### Slow performance
- Normal for first run (PBKDF2 takes ~600ms)
- Intentional security feature
- Cannot be disabled

## Legal & Ethical

⚠️ **Legal Disclaimer**
- This tool is for personal/authorized use only
- Never use to access systems without permission
- Comply with laws regarding cryptography in your jurisdiction
- Author assumes no liability for misuse

## Development

### Code Structure
- `generate_salt()` / `generate_nonce()`: Cryptographic randomness
- `derive_key()`: PBKDF2 key derivation
- `encrypt_entry()` / `decrypt_entry()`: AES-256-GCM operations
- `secure_delete()`: Memory sanitization
- `load_vault()` / `save_vault()`: File I/O with atomic operations
- CLI functions: `init_vault()`, `add_password()`, `get_password()`, etc.

### Testing
```bash
# Test initialization
python3 vault.py --init

# Test add
python3 vault.py --add github testuser@example.com

# Test get
python3 vault.py --get github

# Test list
python3 vault.py --list

# Test delete
python3 vault.py --delete github

# Test tamper detection (manually edit vault.json)
# Then: python3 vault.py --get github
```

## References

### Security Standards
- NIST SP 800-132: PBKDF2
- NIST SP 800-38D: GCM
- OWASP Password Storage Cheat Sheet
- OWASP Cryptographic Storage Cheat Sheet

### Libraries
- `cryptography`: Industry-standard Python crypto
- `pyperclip`: Clipboard integration
- `getpass`: Secure password input

## License

MIT License - See LICENSE file for details

## Author

**Ziyan909** - Security Engineer & Ethical Hacker

---

**Remember**: This tool is only as secure as your master password and the system it runs on. Use strong passwords and keep your system secure.
