"""
ios4_backup_extractor.py
------------------------
Extract and decrypt files from encrypted iOS 4.x iTunes backup (Manifest.mbdb format).

Supports iOS 4.0 – 4.3.x backups created by iTunes on Windows or macOS.
Extracts: Photos, Videos, Voicemail, iMessages (sms.db), Contacts (AddressBook.sqlitedb), Audio.

Usage:
    python ios4_backup_extractor.py -p PASSWORD --backup /path/to/backup     # dry run
    python ios4_backup_extractor.py -p PASSWORD --backup /path/to/backup --execute

The backup directory is the hex-named folder inside:
    Windows: C:\\Users\\<user>\\AppData\\Roaming\\Apple Computer\\MobileSync\\Backup\\<hash>
    macOS:   ~/Library/Application Support/MobileSync/Backup/<hash>

Requirements:
    pip install pycryptodome
"""

import os
import sys
import struct
import hashlib
import hmac
import plistlib
import shutil
from pathlib import Path

BACKUP = None   # set via --backup flag
OUTPUT = None   # derived as <backup>_readable

MEDIA_EXTS  = {'.jpg', '.jpeg', '.png', '.gif', '.heic', '.tiff', '.bmp', '.webp'}
VIDEO_EXTS  = {'.mp4', '.mov', '.m4v', '.avi', '.3gp', '.m4r'}
AUDIO_EXTS  = {'.mp3', '.m4a', '.aac', '.wav', '.amr', '.ogg', '.caf'}


def categorize(domain, path):
    ext   = os.path.splitext(path)[1].lower()
    low   = path.lower()
    fname = os.path.basename(low)
    if 'sms.db' in fname or 'chat.db' in fname:
        return 'Messages'
    if 'addressbook.sqlitedb' in fname:
        return 'Contacts'
    if 'voicemail' in low and ext in ('.amr', '.m4a', '.caf', ''):
        return 'Voicemail'
    if ext in MEDIA_EXTS:
        return 'Photos'
    if ext in VIDEO_EXTS:
        return 'Videos'
    if ext in AUDIO_EXTS:
        return 'Audio'
    return None


# ── Keybag + AES decryption ───────────────────────────────────────────────────

try:
    from Crypto.Cipher import AES
    from Crypto.Protocol.KDF import PBKDF2
except ImportError:
    sys.exit("Missing dependency — install with:  pip install pycryptodome")

WRAP_PASSCODE = 2


def aes_unwrap(kek, wrapped):
    """RFC 3394 AES key unwrap."""
    n = len(wrapped) // 8 - 1
    R = [wrapped[i*8:(i+1)*8] for i in range(n+1)]
    A = bytearray(R[0])
    for j in range(5, -1, -1):
        for i in range(n, 0, -1):
            t = (n * j + i).to_bytes(8, 'big')
            B = AES.new(kek, AES.MODE_ECB).decrypt(
                bytes(bytearray(A[k] ^ t[k] for k in range(8)) + R[i]))
            A = bytearray(B[:8])
            R[i] = B[8:]
    RFC_IV = b'\xa6\xa6\xa6\xa6\xa6\xa6\xa6\xa6'
    return bytes(R[1]) + b''.join(R[2:]) if bytes(A) in (RFC_IV, bytes(8)) else None


def unlock_keybag(manifest_plist, password):
    """Derive per-class AES keys from backup password using the keybag in Manifest.plist."""
    kb_bytes = bytes(manifest_plist['BackupKeyBag'])

    i = 0
    entries = []
    while i + 8 <= len(kb_bytes):
        tag = kb_bytes[i:i+4].decode('ascii', 'replace')
        ln  = struct.unpack_from('>I', kb_bytes, i+4)[0]
        val = kb_bytes[i+8:i+8+ln]
        entries.append((tag, val))
        i += 8 + ln

    salt = b''
    itr  = 10000
    dpsl = None
    for tag, val in entries:
        if tag == 'SALT':   salt = val
        elif tag == 'ITER': itr  = struct.unpack('>I', val)[0]
        elif tag == 'DPSL': dpsl = val

    pw = password.encode('utf-8')
    if dpsl:
        key = PBKDF2(pw, dpsl, 32, count=10000,
                     prf=lambda p, s: hmac.new(p, s, hashlib.sha256).digest())
        key = PBKDF2(key, salt, 32, count=itr,
                     prf=lambda p, s: hmac.new(p, s, hashlib.sha1).digest())
    else:
        key = PBKDF2(pw, salt, 32, count=itr,
                     prf=lambda p, s: hmac.new(p, s, hashlib.sha1).digest())

    class_keys = {}
    cur = {}
    first_uuid = True
    for tag, val in entries:
        if tag == 'UUID':
            if first_uuid:
                first_uuid = False
                continue
            if cur:
                wpky = cur.get('WPKY')
                clas = cur.get('CLAS')
                wrap = cur.get('WRAP', 0)
                if wpky and clas and (wrap & WRAP_PASSCODE):
                    unwrapped = aes_unwrap(key, wpky)
                    if unwrapped:
                        class_keys[clas] = unwrapped
            cur = {}
        elif tag == 'CLAS': cur['CLAS'] = struct.unpack('>I', val)[0]
        elif tag == 'WRAP': cur['WRAP'] = struct.unpack('>I', val)[0]
        elif tag == 'WPKY': cur['WPKY'] = val

    if cur:
        wpky = cur.get('WPKY')
        clas = cur.get('CLAS')
        wrap = cur.get('WRAP', 0)
        if wpky and clas and (wrap & WRAP_PASSCODE):
            unwrapped = aes_unwrap(key, wpky)
            if unwrapped:
                class_keys[clas] = unwrapped

    return class_keys


def decrypt_file(src_path, class_keys, protection_class, file_key_wrapped):
    """Decrypt a single backup file. Returns decrypted bytes or None."""
    ck = class_keys.get(protection_class)
    if not ck:
        return None
    file_key = aes_unwrap(ck, file_key_wrapped)
    if not file_key:
        return None
    file_key = file_key[:32]
    with open(src_path, 'rb') as f:
        data = f.read()
    cipher = AES.new(file_key, AES.MODE_CBC, b'\x00' * 16)
    return cipher.decrypt(data)


# ── Manifest.mbdb parser ──────────────────────────────────────────────────────

def read_mbdb(mbdb_path):
    """
    Parse iOS 4.x Manifest.mbdb binary file.

    Key insight: in iOS 4.x the per-file EncryptionKey is stored as the 5th
    string field in each record (4 bytes LE protection class + 40 bytes wrapped
    AES-256 key), NOT as a named property as in later iOS versions.
    """
    with open(mbdb_path, 'rb') as f:
        data = f.read()

    i = 6  # skip 'mbdb\x05\x00' header

    def read_str(pos):
        length = struct.unpack_from('>H', data, pos)[0]
        pos += 2
        if length == 0xFFFF:
            return b'', pos
        return data[pos:pos+length], pos + length

    entries = []
    while i < len(data):
        try:
            domain_b,   i = read_str(i)
            path_b,     i = read_str(i)
            _,          i = read_str(i)   # linktarget
            _,          i = read_str(i)   # datahash
            enc_field,  i = read_str(i)   # 5th field: EncryptionKey in iOS 4.x

            # fixed fields: mode(2) inode(8) uid(4) gid(4) mtime(4) atime(4) ctime(4) size(8) flag(1) numprops(1)
            mode, = struct.unpack_from('>H', data, i); i += 2
            i += 8 + 4 + 4 + 4 + 4 + 4   # inode, uid, gid, mtime, atime, ctime
            size, = struct.unpack_from('>Q', data, i); i += 8
            i += 1  # flag
            num_props = data[i]; i += 1

            # iOS 4.x: 44-byte enc_field = 4 bytes LE protection class + 40 bytes wrapped key
            prot_class = 4
            file_key   = None
            if len(enc_field) == 44:
                prot_class = struct.unpack_from('<I', enc_field, 0)[0]
                file_key   = enc_field[4:]

            for _ in range(num_props):
                k, i = read_str(i)
                v, i = read_str(i)
                if k == b'EncryptionKey':
                    prot_class = struct.unpack_from('>I', v, 0)[0]
                    file_key   = v[4:]
                elif k == b'ProtectionClass':
                    prot_class = struct.unpack_from('>I', v, 0)[0]

            domain = domain_b.decode('utf-8', errors='replace')
            path   = path_b.decode('utf-8', errors='replace')

            if not domain or not path:
                continue
            if mode & 0xE000 != 0x8000:   # regular files only
                continue

            hash_hex = hashlib.sha1(f"{domain}-{path}".encode()).hexdigest()
            entries.append((domain, path, hash_hex, size, prot_class, file_key))

        except Exception:
            break

    return entries


# ── main ─────────────────────────────────────────────────────────────────────

def unique_path(path):
    if not os.path.exists(path):
        return path
    base, ext = os.path.splitext(path)
    n = 2
    while os.path.exists(f"{base}_{n}{ext}"):
        n += 1
    return f"{base}_{n}{ext}"


if __name__ == '__main__':
    execute  = '--execute' in sys.argv
    pw_idx   = sys.argv.index('-p') if '-p' in sys.argv else None
    password = sys.argv[pw_idx + 1] if pw_idx is not None else None
    bk_idx   = sys.argv.index('--backup') if '--backup' in sys.argv else None
    if bk_idx is not None:
        BACKUP = sys.argv[bk_idx + 1]
        OUTPUT = BACKUP.rstrip('/\\') + '_readable'

    if not password or not BACKUP:
        print(__doc__)
        sys.exit("Usage: python ios4_backup_extractor.py -p PASSWORD --backup DIR [--execute]")

    with open(os.path.join(BACKUP, 'Manifest.plist'), 'rb') as f:
        manifest_plist = plistlib.load(f)

    encrypted = manifest_plist.get('IsEncrypted', False)
    lockdown  = manifest_plist.get('Lockdown', {})
    print(f"Encrypted:  {encrypted}")
    print(f"iOS:        {lockdown.get('ProductVersion', '?')}")
    print(f"Device:     {lockdown.get('DeviceName', '?')}\n")

    if not encrypted:
        sys.exit("This backup is not encrypted — no decryption needed. Use a standard tool instead.")

    print("Deriving keys from password...")
    class_keys = unlock_keybag(manifest_plist, password)
    print(f"Unlocked {len(class_keys)} class keys\n")

    if not class_keys:
        sys.exit("ERROR: No class keys unlocked — wrong password?")

    print("Parsing Manifest.mbdb...")
    entries = read_mbdb(os.path.join(BACKUP, 'Manifest.mbdb'))
    print(f"Found {len(entries):,} file entries\n")

    counts  = {}
    missing = 0
    errors  = []

    for domain, path, hash_hex, size, prot_class, file_key in entries:
        cat = categorize(domain, path)
        if cat is None:
            continue

        src = os.path.join(BACKUP, hash_hex)
        if not os.path.exists(src):
            missing += 1
            continue

        fname = os.path.basename(path)
        counts[cat] = counts.get(cat, 0) + 1

        if execute:
            dst_dir = os.path.join(OUTPUT, cat)
            os.makedirs(dst_dir, exist_ok=True)
            dst = unique_path(os.path.join(dst_dir, fname))

            try:
                if encrypted and file_key is not None:
                    decrypted = decrypt_file(src, class_keys, prot_class, file_key)
                    if decrypted:
                        pad = decrypted[-1]
                        if 1 <= pad <= 16:
                            decrypted = decrypted[:-pad]
                        with open(dst, 'wb') as f:
                            f.write(decrypted)
                    else:
                        errors.append((src, "decryption failed"))
                else:
                    shutil.copy2(src, dst)
            except Exception as e:
                errors.append((src, str(e)))

    print("=" * 50)
    print("SUMMARY" + (" (DRY RUN)" if not execute else ""))
    print("=" * 50)
    for cat, n in sorted(counts.items()):
        print(f"  {cat}: {n} files")
    print(f"\n  Missing hash files: {missing}")
    if errors:
        print(f"  Errors: {len(errors)}")
        for s, e in errors[:10]:
            print(f"    {s}: {e}")
    if not execute:
        print(f"\nRun with --execute to extract files to:\n  {OUTPUT}")
