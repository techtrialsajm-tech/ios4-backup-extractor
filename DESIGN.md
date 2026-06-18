# ios4-backup-extractor — Design Notes

## Problem statement

iOS 4.x backups created by iTunes are AES-256 encrypted at the file level. Apple does not provide a public API or tool to decrypt individual files from a backup without restoring the entire device. This project implements the decryption chain from first principles so archived backups can be read without device access.

## iOS 4.x backup format

### Directory layout

```
<backup-hash>/
  Manifest.plist       ← keybag, device info, encryption flag
  Manifest.mbdb        ← binary index of all files (domain, path, size, keys)
  Manifest.mdbd        ← (may be absent on older backups)
  Info.plist           ← iTunes sync metadata
  <sha1-hex>           ← encrypted file content, named by hash of "domain-path"
  <sha1-hex>
  ...
```

File content is stored flat in the backup root. The filename is `sha1("domain-path")` where domain and path are UTF-8 strings joined with a hyphen.

### Manifest.mbdb binary format

The mbdb file starts with a 6-byte magic header `mbdb\x05\x00`, followed by one record per file. Each record has the following layout:

```
[str]  domain           ← e.g. "CameraRollDomain"
[str]  path             ← e.g. "Media/DCIM/100APPLE/IMG_0001.JPG"
[str]  link_target      ← symlink target (usually empty: 0xFFFF)
[str]  data_hash        ← SHA1 of file content (usually empty in encrypted backups)
[str]  encryption_key   ← iOS 4.x ONLY: 4 bytes LE protection class + 40 bytes wrapped AES key
[u16]  mode             ← Unix file mode (0x8000 = regular file)
[u64]  inode
[u32]  uid
[u32]  gid
[u32]  mtime
[u32]  atime
[u32]  ctime
[u64]  file_size
[u8]   flag
[u8]   num_properties
[prop] ...              ← num_properties key/value string pairs
```

Each string is encoded as a 2-byte big-endian length prefix followed by the string bytes. The sentinel `0xFFFF` means null/empty (no bytes follow).

**iOS 4.x key difference:** The per-file encryption key is embedded as the 5th string field (`encryption_key` above), not as a named property. iOS 5+ moved it to a named property `EncryptionKey`. The script handles both.

### Protection classes

iOS uses hardware-backed protection classes that determine when a file's key is accessible (e.g., only when unlocked, always available). The protection class number is stored in the first 4 bytes of the encryption key field and is used to select the correct class key during decryption.

| Class | Name                     | Accessible when         |
|-------|--------------------------|-------------------------|
| 1     | CompleteProtection       | Device unlocked         |
| 2     | ProtectedUnlessOpen      | File open before lock   |
| 3     | ProtectedUntilFirstAuth  | After first unlock      |
| 4     | NoProtection             | Always                  |

## Decryption pipeline

```
password (UTF-8)
      │
      ▼
PBKDF2-HMAC-SHA1 (or SHA256 if DPSL present)
  key = KDF(password, SALT, ITER)          ← parameters from keybag header
      │
      ▼
RFC 3394 AES key unwrap  (for each class entry in keybag)
  class_key[N] = AES_UNWRAP(key, WPKY[N])  ← if WRAP flag includes WRAP_PASSCODE
      │
      ▼
RFC 3394 AES key unwrap  (for each file)
  file_key = AES_UNWRAP(class_key[prot_class], wrapped_file_key)
      │
      ▼
AES-256-CBC decrypt
  plaintext = AES_CBC(file_key, IV=0x00*16, ciphertext)
      │
      ▼
PKCS7 unpad
  data = plaintext[:-plaintext[-1]]
```

### Key derivation detail

The keybag header tags used:

| Tag  | Meaning                                     |
|------|---------------------------------------------|
| SALT | Salt for PBKDF2                             |
| ITER | Iteration count (typically 10,000)          |
| DPSL | Derived passcode salt (second PBKDF2 stage) |

If `DPSL` is present (newer iOS 4.3.x devices), key derivation runs two PBKDF2 rounds:
1. `k1 = PBKDF2-HMAC-SHA256(password, DPSL, 32, 10000)`
2. `k2 = PBKDF2-HMAC-SHA1(k1, SALT, 32, ITER)`

If absent (older devices), a single PBKDF2-HMAC-SHA1 round is used.

### RFC 3394 key unwrap

The standard AES Key Wrap algorithm (RFC 3394). The script implements it directly using AES-ECB from pycryptodome. No external key-wrap library is required.

The integrity check accepts either the standard IV `0xa6a6a6a6a6a6a6a6` or an all-zero IV (some Apple implementations use zero).

## File hash naming

The backup filename for each file is:

```python
hashlib.sha1(f"{domain}-{path}".encode()).hexdigest()
```

This is reconstructed from the mbdb record and used to locate the encrypted blob on disk.

## Categorization

Files are categorized by domain and extension:

| Category  | Rule                                                                |
|-----------|---------------------------------------------------------------------|
| Photos    | Extension in photo set                                              |
| Videos    | Extension in video set                                              |
| Voicemail | Path contains "voicemail" AND extension in `.amr`/`.m4a`/`.caf`/`` |
| Messages  | Filename is `sms.db` or `chat.db`                                   |
| Contacts  | Filename is `AddressBook.sqlitedb`                                  |
| Audio     | Extension in audio set                                              |

Files that don't match any category are skipped (thumbnails, preference plists, caches, etc.).

## Output

Extracted files are written to `<backup>_readable/<Category>/` using the original filename from the path field. Filename collisions are resolved by appending `_2`, `_3`, etc.

## Known limitations

- **iOS 5+ incompatible.** The mbdb format changed in iOS 5 (Manifest.db SQLite replaced mbdb; keybag structure differs). This tool is iOS 4.0–4.3.x only.
- **Hardware class keys not recoverable.** Class 1 (CompleteProtection) files whose class key depends on the device's hardware UID cannot be decrypted from the backup alone; only the passcode-wrapped class keys are recovered. In practice most media and database files use class 3 or 4.
- **No integrity verification.** Decrypted output is not verified against a stored hash (data_hash in mbdb is typically empty for encrypted backups).
- **Voicemail caller identification not included.** The extractor does not join against voicemail.db or AddressBook.sqlitedb to rename files with caller names; that is a post-processing step.

## Dependencies

| Package      | Purpose                              |
|--------------|--------------------------------------|
| pycryptodome | AES-ECB (key unwrap), AES-CBC (file decrypt), PBKDF2 |

The standard library covers everything else: `struct`, `hashlib`, `hmac`, `plistlib`, `os`, `sys`, `shutil`.
