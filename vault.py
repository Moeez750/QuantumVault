"""Encrypted vault file with two indistinguishable slots (this is what makes the duress password possible).

File = slot A + slot B, each exactly the same size and each looking like pure random bytes:
    slot = salt(16) | nonce(8) | body | tag(32)
    body = AES-256-CTR( length(4) + JSON data )  followed by random padding up to the slot size
    tag  = HMAC-SHA256(mac_key, salt + nonce + body)      (encrypt-then-MAC, checked BEFORE decrypting)
Keys come from scrypt(master password [+ key file], salt). One slot holds the real vault, the other holds a decoy
vault (duress password) or just random bytes. Without a password nobody can tell which is which.

Version 3 changes: no more .bak copy (it leaked which slot is real and kept old passwords alive); EVERY save replaces the
bytes of BOTH slots (a fresh nonce for the real one, a re-encrypted decoy or fresh random bytes for the other), so
comparing two snapshots of the file reveals nothing; slots grow by themselves when the vault gets full; the decoy vault
has believable encrypted files of its own."""
import base64
import hashlib
import hmac
import json
import os
import secrets
import time

import filecrypt
import harden
import keyfile as keyfile_mod
import passwords
import pq
from crypto import aes, totp

N, R, P = 2 ** 15, 8, 1                      # scrypt cost (~32 MB of RAM)
SLOT_BODY = 512 * 1024                       # starting size of a slot: room for roughly 2000 entries
MIN_BODY, MAX_BODY = 4096, 16 * 1024 * 1024  # a slot doubles in size when full, up to 16 MB
OVERHEAD = 16 + 8 + 32
SLOT_SIZE = OVERHEAD + SLOT_BODY
FIELDS = ("title", "username", "password", "url", "notes", "totp", "category")
MAX_FILE = 25 * 1024 * 1024                  # largest single file
MAX_FILES = 300
CATEGORIES = ("Personal", "Work", "Finance", "Social", "Shopping", "Other")
SECRET_FIELDS = ("password", "notes", "totp", "history")      # kept encrypted one by one, never plain in memory
b64, unb64 = (lambda b: base64.b64encode(b).decode()), base64.b64decode


def delay_for(n):
    """Seconds to wait after the n-th wrong attempt in a row."""
    return min(5 * 2 ** (n - 3), 900) if n >= 3 else 0


def valid_file_size(n):
    """Is a vault file of n bytes plausible? (two equal slots, between the minimum and maximum size)"""
    return n % 2 == 0 and MIN_BODY <= n // 2 - OVERHEAD <= MAX_BODY


def derive(password, salt, keyfile=b""):
    """Returns (encryption_key, mac_key), 32 bytes each."""
    secret = password.encode()
    if keyfile:
        secret = hmac.new(hashlib.sha256(keyfile_mod.material(keyfile)).digest(), secret, "sha256").digest()
    k = hashlib.scrypt(secret, salt=salt, n=N, r=R, p=P, maxmem=512 * 1024 * 1024, dklen=64)
    return k[:32], k[32:]


def _tag(mac_key, salt, nonce, body):
    return hmac.new(mac_key, b"PWV2" + salt + nonce + body, "sha256").digest()


def _parts(slot):
    return slot[:16], slot[16:24], slot[24:-32], slot[-32:]


def _seal(data, salt, keys, body_len):
    ek, mk = keys
    plain = json.dumps(data).encode()
    if 4 + len(plain) > body_len:
        raise ValueError("the vault is full")
    nonce = secrets.token_bytes(8)
    body = aes.ctr(ek, nonce, len(plain).to_bytes(4, "big") + plain)
    body += secrets.token_bytes(body_len - len(body))           # random padding, looks like ciphertext
    return salt + nonce + body + _tag(mk, salt, nonce, body)


def _open_with_keys(slot, keys):
    """Returns the data if these keys open this slot (MAC checked first), else None."""
    salt, nonce, body, tag = _parts(slot)
    if not hmac.compare_digest(_tag(keys[1], salt, nonce, body), tag):
        return None
    n = int.from_bytes(aes.ctr(keys[0], nonce, body[:4]), "big")
    if 4 + n > len(body):
        return None
    return json.loads(aes.ctr(keys[0], nonce, body[:4 + n])[4:])


def _open_slot(slot, password, keyfile):
    """Returns (salt, keys, data) if the password opens this slot, else None."""
    salt = slot[:16]
    keys = derive(password, salt, keyfile)
    data = _open_with_keys(slot, keys)
    return None if data is None else (salt, keys, data)


def _shred(path):
    """Best effort: overwrite a file with random bytes, then delete it (cannot be guaranteed on SSDs)."""
    try:
        size = os.path.getsize(path)
        with open(path, "r+b") as f:
            f.write(secrets.token_bytes(size))
            f.flush()
            os.fsync(f.fileno())
        os.remove(path)
    except OSError:
        pass


# ---------- per-entry encryption ----------
# Every entry keeps title / username / url / category in the clear (inside the encrypted vault) so lists and searches work,
# but password, notes, 2FA secret and old passwords live in ONE small encrypted blob per entry, with its own key:
#     entry key = HMAC-SHA256(vault encryption key, "PWV-ENTRY" + entry id)
# A secret is decrypted only for the moment it is shown, copied or shared; unlocking decrypts none of them.
def _entry_key(enc_key, eid):
    return hmac.new(enc_key, b"PWV-ENTRY" + str(eid).encode(), "sha256").digest()


def password_fp(mac_key, password):
    """Keyed fingerprint of a password: lets the app spot reused passwords without opening any entry."""
    return hmac.new(mac_key, b"PWV-FP" + password.encode(), "sha256").hexdigest()[:16] if password else ""


def seal_entry(keys, e):
    """Plain entry (with secrets) -> stored entry (public fields + one encrypted blob + a few harmless summaries)."""
    secret = {k: e.get(k, [] if k == "history" else "") for k in SECRET_FIELDS}
    pw = secret["password"]
    out = {k: v for k, v in e.items() if k not in SECRET_FIELDS}
    out["enc"] = b64(filecrypt.seal(_entry_key(keys[0], e["id"]), json.dumps(secret).encode()))
    out.update(has_pw=bool(pw), has_totp=bool(secret["totp"]), has_history=bool(secret["history"]),
               fp=password_fp(keys[1], pw), bits=passwords.strength(pw)["bits"] if pw else 0,
               strength=passwords.strength(pw)["label"] if pw else "empty")
    return out


def open_entry(keys, stored):
    """Stored entry -> plain entry (secrets merged back in). Raises ValueError if the blob was modified."""
    if "enc" not in stored:
        return dict(stored)                                          # old format: still plain
    secret = json.loads(filecrypt.unseal(_entry_key(keys[0], stored["id"]), unb64(stored["enc"])))
    out = {k: v for k, v in stored.items() if k not in ("enc", "has_pw", "has_totp", "has_history", "fp", "bits", "strength")}
    out.update(secret)
    return out


def _clean(e):
    out = {k: str(e.get(k) or "").strip()[:2000] for k in FIELDS}
    if not out["title"]:
        raise ValueError("title is required")
    if out["category"] not in CATEGORIES:
        out["category"] = "Other"
    if out["totp"]:
        out["totp"] = out["totp"].replace(" ", "").upper()
        out["totp"] += "=" * (-len(out["totp"]) % 8)
        try:
            totp.code(out["totp"])
        except Exception:
            raise ValueError("invalid 2FA secret (it must be a base32 code like JBSWY3DPEHPK3PXP)")
    return out


def _put_file(files_dir, name, content, mime=""):
    """Encrypts content with its own random key and stores the blob. Returns the metadata (including the key)."""
    clean = "".join(c for c in os.path.basename(str(name).replace("\\", "/")) if c.isprintable()).strip()[:200] or "file"
    fid, key = secrets.token_hex(8), secrets.token_bytes(32)
    os.makedirs(files_dir, exist_ok=True)
    path = os.path.join(files_dir, fid + ".enc")
    with open(path + ".tmp", "wb") as f:
        f.write(filecrypt.seal(key, content))
    os.replace(path + ".tmp", path)
    return {"id": fid, "name": clean, "size": len(content), "mime": str(mime)[:100], "added": int(time.time()), "key": b64(key)}


_NOTES = (
    ("Shopping list.txt", ("milk", "eggs", "bread", "rice", "tomatoes", "chicken", "tea", "apples", "yoghurt", "onions", "soap", "coffee")),
    ("Weekend plans.txt", ("call mum", "pick up parcel", "dinner with Sam", "wash the car", "book dentist", "finish report", "cinema 8pm")),
    ("Gym schedule.txt", ("Mon: legs", "Tue: rest", "Wed: back + biceps", "Thu: cardio 30 min", "Fri: chest + triceps", "Sat: long walk")),
    ("Trip ideas.txt", ("Lahore food street", "Hunza in spring", "Murree weekend", "Swat valley", "Karachi beach day", "Skardu lakes")),
)


def _decoy_files(files_dir):
    """A few believable encrypted notes for the decoy vault, stored next to the real files so the folder looks consistent."""
    rng, out = secrets.SystemRandom(), []
    for name, lines in rng.sample(_NOTES, 3):
        text, n = [], 0
        for _ in range(rng.randint(40, 600)):
            n += 1
            text.append(f"{n}. {rng.choice(lines)}")
        out.append(_put_file(files_dir, name, "\n".join(text).encode(), "text/plain"))
    return out


def _decoy_data(files_dir):
    """Believable fake vault shown when the duress password is used."""
    now, entries = int(time.time()), []
    for title, url, user in (("Netflix", "https://netflix.com", "john.smith84@gmail.com"),
                             ("Facebook", "https://facebook.com", "john.smith84@gmail.com"),
                             ("Amazon", "https://amazon.com", "john.smith84@gmail.com"),
                             ("Spotify", "https://spotify.com", "jsmith84"),
                             ("Online banking", "", "js84")):
        t = now - secrets.randbelow(300 * 86400)
        entries.append({"id": secrets.token_hex(4), "title": title, "username": user, "url": url, "notes": "", "totp": "",
                        "password": passwords.generate(14), "created": t, "updated": t, "pw_changed": t,
                        "category": "Social" if title in ("Facebook", "Spotify", "Netflix") else "Shopping" if title == "Amazon" else "Finance",
                        "favorite": False, "history": []})
    return {"entries": entries, "audit": [], "alerts": [], "decoy": True, "files": _decoy_files(files_dir)}


class Vault:
    def __init__(self, path):
        self.path = path
        self.data = self.slot = self.salt = self._keys = self._new_decoy = None
        self._kf = bytearray()                                     # the key file that opened this vault (kept for the session)
        self._dirty = False

    def _set_keys(self, keys, keyfile):
        """Keeps the session keys and the key file in bytearrays (locked in RAM when possible) so lock() can wipe them."""
        self._wipe_keys()
        self._keys = tuple(harden.secure(k) for k in keys)
        self._kf = harden.secure(keyfile)

    def _wipe_keys(self):
        for k in (self._keys or ()):
            harden.wipe(k)
        harden.wipe(self._kf)
        self._keys, self._kf = None, bytearray()

    # ---------- file ----------
    def exists(self):
        return os.path.exists(self.path)

    @property
    def unlocked(self):
        return self.data is not None

    def _read(self):
        """Returns ([slot A, slot B], body size). The slot size is simply half of the file."""
        with open(self.path, "rb") as f:
            raw = f.read()
        if not valid_file_size(len(raw)):
            raise ValueError("vault file is damaged or from an older version")
        half = len(raw) // 2
        return [raw[:half], raw[half:]], half - OVERHEAD

    def _slots(self):
        return self._read()[0]

    def _write(self, slots):
        os.makedirs(os.path.dirname(self.path) or ".", exist_ok=True)
        tmp = self.path + ".tmp"
        with open(tmp, "wb") as f:
            f.write(b"".join(slots))
            f.flush()
            os.fsync(f.fileno())                                   # on disk before the old file is replaced
        try:
            os.chmod(tmp, 0o600)
        except OSError:
            pass
        os.replace(tmp, self.path)                                 # atomic: a crash leaves the old or the new file, never half
        _shred(self.path + ".bak")                                 # old versions made a .bak copy: it must not stay around

    def _fresh_other(self, old, body_len):
        """New bytes for the OTHER slot, so that both slots change on every save."""
        if self.data.get("decoy"):
            return old                                             # inside the decoy we can never touch the real slot
        if self._new_decoy:                                        # a duress password was just set
            data, salt, keys = self._new_decoy
            self._new_decoy = None
            return _seal(data, salt, keys, body_len)
        dk = self.data.get("duress_keys")
        if dk:                                                     # re-encrypt the decoy with a fresh nonce and padding
            keys = (unb64(dk["ek"]), unb64(dk["mk"]))
            data = _open_with_keys(old, keys)
            if data is not None:
                return _seal(data, unb64(dk["salt"]), keys, body_len)
            if len(old) == OVERHEAD + body_len:
                return old                                         # decoy slot damaged: leave it alone
        return old[:16] + secrets.token_bytes(OVERHEAD + body_len - 16)   # unused slot: fresh random bytes (same salt field)

    def save(self):
        slots, body = self._read()
        need, new_body = 4 + len(json.dumps(self.data).encode()), body
        while new_body < need:                                     # full: both slots double in size
            new_body *= 2
        if new_body != body and (new_body > MAX_BODY or self.data.get("decoy")):
            raise ValueError("the vault is full")
        slots[1 - self.slot] = self._fresh_other(slots[1 - self.slot], new_body)
        slots[self.slot] = _seal(self.data, self.salt, self._keys, new_body)
        self._write(slots)
        self._dirty = False

    # ---------- lifecycle ----------
    def _set_verifier(self, password):
        """Lets the app tell later whether another password equals this vault's master password (stored inside the vault)."""
        salt = secrets.token_bytes(16)
        h = hashlib.scrypt(password.encode(), salt=salt, n=N, r=R, p=P, maxmem=512 * 1024 * 1024, dklen=32)
        self.data["pw_verifier"] = {"salt": b64(salt), "hash": b64(h)}

    def ensure_pq(self):
        """The vault's post-quantum identity (ML-KEM-768 + ML-DSA-65 keys, stored inside the encrypted vault).
        Vaults made before this feature get theirs the first time it is needed."""
        if not self.data.get("pq"):
            self.data["pq"] = pq.new_identity()
            self.log("PQ_KEYS_CREATED")
            self.save()
        return self.data["pq"]

    def same_password(self, password):
        v = self.data.get("pw_verifier")
        if not v:
            return False
        h = hashlib.scrypt(password.encode(), salt=unb64(v["salt"]), n=N, r=R, p=P, maxmem=512 * 1024 * 1024, dklen=32)
        return hmac.compare_digest(h, unb64(v["hash"]))

    def create(self, password, keyfile=b"", vault_id=""):
        if self.exists():
            raise ValueError("a vault already exists")
        self.slot, self.salt = secrets.randbelow(2), secrets.token_bytes(16)       # real slot position is random
        self._set_keys(derive(password, self.salt, keyfile), keyfile)
        self.data = {"entries": [], "audit": [], "alerts": [], "keyfile": bool(keyfile), "vault_id": vault_id,
                     "master_bits": passwords.strength(password)["bits"], "pq": pq.new_identity()}
        self._set_verifier(password)
        self.log("CREATED", "with key file" if keyfile else "")
        size = OVERHEAD + SLOT_BODY
        slots = [secrets.token_bytes(size), secrets.token_bytes(size)]             # unused slot = random bytes
        slots[self.slot] = _seal(self.data, self.salt, self._keys, SLOT_BODY)
        self._write(slots)
        self._dirty = False

    def unlock(self, password, keyfile=b""):
        """Tries both slots (always both, so timing does not reveal which one matched)."""
        found = None
        for i, slot in enumerate(self._slots()):
            for kf in ([keyfile, b""] if keyfile else [b""]):      # the duress slot never needs the key file
                r = _open_slot(slot, password, kf)
                if r and not found:
                    found = (i, r, kf)
        if not found:
            raise ValueError("wrong password or key file, or the vault file was modified")
        self.slot = found[0]
        self.salt, keys, self.data = found[1]
        self._set_keys(keys, found[2])
        self._dirty = False
        self.migrate()                                             # old plain entries -> per-entry encryption
        _shred(self.path + ".bak")                                 # leftover from older versions

    def verify_password(self, password, keyfile=None):
        """Re-checks the master password (the key file of this session is used unless another one is given)."""
        if not _open_slot(self._slots()[self.slot], password, bytes(self._kf) if keyfile is None else keyfile):
            raise ValueError("wrong password or key file")

    def lock(self):
        if self.data is not None and self._dirty:
            try:
                self.save()
            except Exception:
                pass
        self._wipe_keys()                                          # zero the keys in memory before dropping them
        self.data = self.slot = self.salt = self._new_decoy = None
        self._dirty = False

    def change_password(self, new_password, keyfile=None):
        keyfile = bytes(self._kf) if keyfile is None else keyfile   # the vault keeps its own key file
        self.salt = secrets.token_bytes(16)                         # new salt -> completely new keys
        self._set_keys(derive(new_password, self.salt, keyfile), keyfile)
        self.data["keyfile"], self.data["master_bits"] = bool(keyfile), passwords.strength(new_password)["bits"]
        self._set_verifier(new_password)
        self.log("MASTER_PASSWORD_CHANGED")
        self.save()                                                 # (no .bak is kept, so the old password opens nothing)

    def _drop_decoy_files(self):
        """Deletes the encrypted files of the current decoy vault (before a new decoy is made)."""
        dk = self.data.get("duress_keys")
        if not dk:
            return
        try:
            old = _open_with_keys(self._slots()[1 - self.slot], (unb64(dk["ek"]), unb64(dk["mk"])))
        except (OSError, ValueError):
            return
        for f in (old or {}).get("files", []):
            _shred(os.path.join(self.files_dir, f["id"] + ".enc"))

    def set_duress(self, password):
        """Writes a decoy vault (with a few encrypted notes) into the other slot, protected by the duress password.
        The decoy's keys are kept inside the real vault so the decoy can be re-encrypted on every save."""
        if self.data.get("decoy"):
            return                                                  # inside the decoy: pretend it worked, change nothing
        self._drop_decoy_files()
        salt = secrets.token_bytes(16)
        keys = derive(password, salt)
        before = {k: self.data.get(k) for k in ("duress_set", "duress_keys")}
        decoy = _decoy_data(self.files_dir)
        decoy["entries"] = [seal_entry(keys, e) for e in decoy["entries"]]
        self._new_decoy = (decoy, salt, keys)
        self.data["duress_set"] = True
        self.data["duress_keys"] = {"salt": b64(salt), "ek": b64(keys[0]), "mk": b64(keys[1])}
        self.log("DURESS_PASSWORD_SET")
        try:
            self.save()
        except Exception:
            self._new_decoy = None
            self.data.update(before)
            raise

    # ---------- entries ----------
    def log(self, event, detail=""):
        self.data["audit"].append({"ts": int(time.time()), "event": event, "detail": detail})
        del self.data["audit"][:-200]
        self._dirty = True

    def get_public(self, eid):
        """The stored entry (no password, notes, 2FA secret or history: those stay encrypted)."""
        for e in self.data["entries"]:
            if e["id"] == eid:
                return e
        raise ValueError("entry not found")

    def get(self, eid):
        """A decrypted COPY of an entry, with its secrets. Use it only when a secret is really needed."""
        return open_entry(self._keys, self.get_public(eid))

    def _store(self, e):
        return seal_entry(self._keys, e)

    def migrate(self):
        """Entries saved by older versions (plain passwords inside the vault) are converted to the per-entry format."""
        changed = False
        for i, e in enumerate(self.data["entries"]):
            if "enc" not in e:
                e.setdefault("history", [])
                self.data["entries"][i] = self._store(e)
                changed = True
        if changed:
            self._dirty = True
        return changed

    def add(self, fields):
        now = int(time.time())
        e = {**_clean(fields), "id": secrets.token_hex(4), "created": now, "updated": now, "pw_changed": now,
             "favorite": False, "history": []}
        self.data["entries"].append(self._store(e))
        self.log("ADD", e["title"])
        self.save()
        return e["id"]

    def add_trap(self, title):
        """A fake entry that looks real. Opening it springs the alarm (see main.spring_trap)."""
        now = int(time.time())
        e = {"id": secrets.token_hex(4), "title": (str(title).strip()[:200] or "Bank backup login"),
             "username": "backup." + secrets.token_hex(3) + "@mail.com", "password": passwords.generate(18),
             "url": "", "notes": "", "totp": "", "created": now, "updated": now, "pw_changed": now, "honey": True,
             "category": "Finance", "favorite": False, "history": []}
        self.data["entries"].append(self._store(e))
        self.log("TRAP_ADDED", e["title"])
        self.save()
        return e["id"]

    def edit(self, eid, fields):
        stored = self.get_public(eid)
        e = open_entry(self._keys, stored)
        fields = {k: v for k, v in fields.items() if k in FIELDS}
        if not fields.get("totp"):
            fields.pop("totp", None)                                # empty = keep the current 2FA secret
        new = _clean({**e, **fields})
        if new["password"] != e["password"]:
            if e["password"]:                                       # keep the last 5 old passwords
                e["history"] = (e.get("history", []) + [{"pw": e["password"], "ts": int(time.time())}])[-5:]
            e["pw_changed"] = int(time.time())
        e.update(new)
        e["updated"] = int(time.time())
        stored.clear()
        stored.update(self._store(e))
        self.log("EDIT", e["title"])
        self.save()

    def toggle_favorite(self, eid):
        e = self.get_public(eid)
        e["favorite"] = not e.get("favorite", False)
        self.log("FAVORITE" if e["favorite"] else "UNFAVORITE", e["title"])
        self.save()

    def import_entries(self, rows):
        """Adds many entries at once (e.g. from a browser's CSV export). Duplicates are skipped."""
        added = skipped = 0
        before, before_log = len(self.data["entries"]), len(self.data["audit"])
        seen = {(e["url"], e["username"], e.get("fp", "")) for e in self.data["entries"]}
        for r in rows:
            try:
                clean = _clean(r)
            except ValueError:
                skipped += 1
                continue
            key = (clean["url"], clean["username"], password_fp(self._keys[1], clean["password"]))
            if not clean["password"] or key in seen:
                skipped += 1
                continue
            seen.add(key)
            now = int(time.time())
            self.data["entries"].append(self._store({**clean, "id": secrets.token_hex(4), "created": now, "updated": now,
                                                     "pw_changed": now, "favorite": False, "history": []}))
            added += 1
        self.log("IMPORT", f"{added} added, {skipped} skipped")
        try:
            self.save()
        except ValueError:                                           # vault full: undo everything
            del self.data["entries"][before:]
            del self.data["audit"][before_log:]
            raise
        return {"added": added, "skipped": skipped}

    def delete(self, eid):
        e = self.get_public(eid)
        self.data["entries"].remove(e)
        self.log("DELETE", e["title"])
        self.save()

    # ---------- encrypted files (photos, documents) ----------
    @property
    def files_dir(self):
        return os.path.join(os.path.dirname(self.path), "files")

    def list_files(self):
        return [{k: f[k] for k in ("id", "name", "size", "mime", "added")} for f in self.data.get("files", [])]

    def _file(self, fid):
        for f in self.data.get("files", []):
            if f["id"] == fid:
                return f
        raise ValueError("file not found")

    def add_file(self, name, content, mime=""):
        """Encrypts the file with its own random key (kept inside the encrypted vault) and stores it as a blob."""
        files = self.data.setdefault("files", [])
        if len(files) >= MAX_FILES:
            raise ValueError("The vault cannot hold more files.")
        if not content:
            raise ValueError("The file is empty.")
        if len(content) > MAX_FILE:
            raise ValueError(f"The file is too large (maximum {MAX_FILE // 1024 // 1024} MB).")
        meta = _put_file(self.files_dir, name, content, mime)
        files.append(meta)
        self.log("FILE_ADDED", meta["name"])
        try:
            self.save()
        except ValueError:                                           # no room left for the file list: undo
            files.pop()
            self.data["audit"].pop()
            _shred(os.path.join(self.files_dir, meta["id"] + ".enc"))
            raise
        return {"id": meta["id"], "name": meta["name"], "size": meta["size"]}

    def read_file(self, fid):
        meta = self._file(fid)
        try:
            with open(os.path.join(self.files_dir, fid + ".enc"), "rb") as f:
                blob = f.read()
        except OSError:
            raise ValueError("the encrypted file is missing")
        data = filecrypt.unseal(base64.b64decode(meta["key"]), blob)
        self.log("FILE_DOWNLOADED", meta["name"])
        return data

    def delete_file(self, fid):
        meta = self._file(fid)
        self.data["files"].remove(meta)
        self.log("FILE_DELETED", meta["name"])
        self.save()
        _shred(os.path.join(self.files_dir, fid + ".enc"))

    def tamper_test(self):
        """Security Lab: flips one random bit of a COPY of the stored vault and checks that the MAC rejects it."""
        salt, nonce, body, tag = _parts(self._slots()[self.slot])
        used = 4 + len(json.dumps(self.data).encode())
        pos, bad = secrets.randbelow(min(used, len(body))), bytearray(body)
        bad[pos] ^= 1 << secrets.randbelow(8)
        return {"original_accepted": hmac.compare_digest(_tag(self._keys[1], salt, nonce, body), tag),
                "flipped_byte": pos, "bytes_in_vault": used,
                "tampered_rejected": not hmac.compare_digest(_tag(self._keys[1], salt, nonce, bytes(bad)), tag)}

    # ---------- brute-force protection (counts wrong unlock attempts) ----------
    def _fails(self):
        try:
            with open(self.path + ".lock") as f:
                return json.load(f)
        except (OSError, ValueError):
            return {"fails": 0, "until": 0}

    def wait_seconds(self):
        return max(0, int(self._fails()["until"] - time.time() + 0.999))

    def fail(self):
        """Counts one wrong attempt; returns how many in a row there have been."""
        s = self._fails()
        s["fails"] += 1
        s["until"] = time.time() + delay_for(s["fails"])
        os.makedirs(os.path.dirname(self.path) or ".", exist_ok=True)
        with open(self.path + ".lock", "w") as f:
            json.dump(s, f)
        return s["fails"]

    def ok(self):
        """Successful unlock: returns how many wrong attempts happened before, and resets the counter."""
        n = self._fails()["fails"]
        try:
            os.remove(self.path + ".lock")
        except OSError:
            pass
        return n
