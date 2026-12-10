"""Key files. Every vault gets its own key file, which carries the vault's ID and 32 random bytes:

    PWV-KEYFILE-1
    vault-id: VLT-1A2B-3C4D-5E6F
    key: <base64 of 32 random bytes>

Only the 32 key bytes are used for encryption (so changed line endings or an extra newline do not break the file).
The ID is just a label: it lets the app tell you when you picked the key file of a different vault."""
import base64
import re
import secrets

MAGIC = "PWV-KEYFILE-1"
ID_RE = re.compile(r"VLT-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}")


def new_id():
    return "VLT-" + "-".join(secrets.token_hex(2).upper() for _ in range(3))


def valid_id(vault_id):
    return isinstance(vault_id, str) and ID_RE.fullmatch(vault_id) is not None


def make(vault_id):
    """Returns the bytes of a brand-new key file for this vault ID."""
    key = base64.b64encode(secrets.token_bytes(32)).decode()
    return f"{MAGIC}\nvault-id: {vault_id}\nkey: {key}\n".encode()


def parse(raw):
    """Returns (vault_id, key_bytes) for a key file made by this app, or None for any other bytes (legacy raw key files)."""
    try:
        lines = [x.strip() for x in raw.decode("utf-8").splitlines() if x.strip()]
    except UnicodeDecodeError:
        return None
    if len(lines) != 3 or lines[0] != MAGIC or not lines[1].startswith("vault-id:") or not lines[2].startswith("key:"):
        return None
    vault_id, b64 = lines[1][9:].strip(), lines[2][4:].strip()
    try:
        key = base64.b64decode(b64, validate=True)
    except ValueError:
        return None
    if not valid_id(vault_id) or len(key) != 32:
        return None
    return vault_id, key


def material(raw):
    """The bytes that are mixed into the encryption key."""
    p = parse(raw)
    return p[1] if p else raw
