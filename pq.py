"""Post-quantum features of the vault (NIST FIPS 203 ML-KEM and FIPS 204 ML-DSA).

Why: today's public-key cryptography (RSA, Diffie-Hellman, elliptic curves) is broken by Shor's algorithm on a large quantum
computer, and attackers can record encrypted data now and decrypt it later ("harvest now, decrypt later"). ML-KEM and ML-DSA
are lattice-based standards that no known quantum algorithm breaks.

Every vault has a post-quantum identity, created with the vault and stored INSIDE the encrypted vault:
    ML-KEM-768 key pair  -> people can send you things that only you can open (quantum-safe key exchange)
    ML-DSA-65  key pair  -> you can sign things so that anybody can check they are genuine and unmodified
Only the small private seeds are stored; the full keys are rebuilt from them.

Used for:
  1. Quantum-safe sharing  (.pqshare file): entries encrypted with a key that comes from ML-KEM, then AES-256 + HMAC, then
     signed with the sender's ML-DSA key.
  2. Signed backups: the backup zip carries an ML-DSA signature over everything inside it.
Symmetric parts (AES-256, HMAC-SHA256, scrypt) are already considered quantum-safe (Grover only halves their strength)."""
import base64
import hashlib
import hmac
import json
import secrets
import time

from crypto import aes, mldsa, mlkem

b64, unb64 = (lambda b: base64.b64encode(b).decode()), (lambda s: base64.b64decode(s, validate=True))
SHARE_MAGIC, PUB_MAGIC, SIG_MAGIC = "PWV-PQSHARE-1", "PWV-PQPUBLIC-1", "PWV-PQBACKUPSIG-1"
SHARE_ALG = "ML-KEM-768 + AES-256-CTR + HMAC-SHA256, signed with ML-DSA-65"
CTX_SHARE, CTX_BACKUP = b"PWV-SHARE", b"PWV-BACKUP"
MAX_SHARE = 1_800_000                                 # stays below the web server's request limit (about 1500 entries)


def canon(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


def fingerprint(kem_pub, dsa_pub):
    """Short, readable identifier of a public identity (compare it with the owner over a trusted channel)."""
    h = hashlib.sha3_256(b"PWV-PQ-ID" + kem_pub + dsa_pub).hexdigest().upper()[:24]
    return "-".join(h[i:i + 4] for i in range(0, 24, 4))


def new_identity():
    kem_seed, kem_pub = mlkem.keygen()
    dsa_seed, dsa_pub = mldsa.keygen()
    return {"kem_seed": b64(kem_seed), "kem_pub": b64(kem_pub), "dsa_seed": b64(dsa_seed), "dsa_pub": b64(dsa_pub),
            "created": int(time.time())}


def _pubs(ident):
    return unb64(ident["kem_pub"]), unb64(ident["dsa_pub"])


def identity_fp(ident):
    return fingerprint(*_pubs(ident))


def public_bundle(ident, vault_id, name):
    """What you give to other people so they can send you things (contains no secrets)."""
    kem_pub, dsa_pub = _pubs(ident)
    return {"format": PUB_MAGIC, "vault_id": vault_id, "name": name, "kem_pub": ident["kem_pub"], "dsa_pub": ident["dsa_pub"],
            "fingerprint": fingerprint(kem_pub, dsa_pub)}


def parse_bundle(obj):
    """Validates somebody's public bundle (a dict). Returns the raw keys; the fingerprint is recomputed, never trusted."""
    try:
        if obj.get("format") != PUB_MAGIC:
            raise ValueError
        kem_pub, dsa_pub = unb64(obj["kem_pub"]), unb64(obj["dsa_pub"])
        if len(kem_pub) != mlkem.EK_LEN or len(dsa_pub) != mldsa.PK_LEN:
            raise ValueError
    except (ValueError, KeyError, TypeError, AttributeError):
        raise ValueError("This is not a valid post-quantum public key file (.pqpub).")
    return {"kem_pub": kem_pub, "dsa_pub": dsa_pub, "fingerprint": fingerprint(kem_pub, dsa_pub),
            "name": str(obj.get("name", ""))[:60], "vault_id": str(obj.get("vault_id", ""))[:40]}


def _keys(ss):
    return hmac.new(ss, b"PWV-SHARE-ENC", "sha256").digest(), hmac.new(ss, b"PWV-SHARE-MAC", "sha256").digest()


# ---------------- 1. quantum-safe sharing ----------------
def seal_share(ident, sender_name, sender_id, recipient, entries):
    """Encrypts entries (a list of dicts) for the owner of `recipient` (parse_bundle result) and signs the package."""
    kem_ct, ss = mlkem.encaps(recipient["kem_pub"])
    enc_key, mac_key = _keys(ss)
    nonce = secrets.token_bytes(8)
    plain = canon({"entries": entries, "ts": int(time.time())})
    body = aes.ctr(enc_key, nonce, plain)
    kem_pub, dsa_pub = _pubs(ident)
    header = {"format": SHARE_MAGIC, "alg": SHARE_ALG, "to": recipient["fingerprint"],
              "from": {"name": sender_name, "vault_id": sender_id, "fingerprint": fingerprint(kem_pub, dsa_pub),
                       "kem_pub": b64(kem_pub), "dsa_pub": b64(dsa_pub)},
              "kem_ct": b64(kem_ct), "nonce": b64(nonce), "body": b64(body)}
    header["tag"] = b64(hmac.new(mac_key, canon(header), "sha256").digest())
    header["sig"] = b64(mldsa.sign(unb64(ident["dsa_seed"]), canon(header), CTX_SHARE))
    return json.dumps(header)


def open_share(ident, text):
    """Checks (signature, then MAC) and decrypts a package made for this vault. Returns {entries, sender, ts}."""
    if len(text) > MAX_SHARE:
        raise ValueError("The file is too large.")
    bad = ValueError("This is not a valid shared-entries file (.pqshare), or it was damaged.")
    try:
        pkg = json.loads(text)
        if pkg.get("format") != SHARE_MAGIC:
            raise bad
        sender = pkg["from"]
        s_kem, s_dsa = unb64(sender["kem_pub"]), unb64(sender["dsa_pub"])
        sig, tag = unb64(pkg["sig"]), unb64(pkg["tag"])
        kem_ct, nonce, body = unb64(pkg["kem_ct"]), unb64(pkg["nonce"]), unb64(pkg["body"])
        if len(kem_ct) != mlkem.CT_LEN or len(nonce) != 8 or len(s_kem) != mlkem.EK_LEN or len(s_dsa) != mldsa.PK_LEN:
            raise bad
    except (ValueError, KeyError, TypeError, AttributeError):
        raise bad
    unsigned = {k: v for k, v in pkg.items() if k not in ("sig",)}
    if not mldsa.verify(s_dsa, canon(unsigned), sig, CTX_SHARE):
        raise ValueError("The signature is INVALID: this file was modified or was not made by the key it claims.")
    if fingerprint(s_kem, s_dsa) != sender.get("fingerprint"):
        raise ValueError("The sender's key does not match its fingerprint: the file was modified.")
    if pkg.get("to") != identity_fp(ident):
        raise ValueError("This file was made for a different vault (its public key is not this vault's).")
    enc_key, mac_key = _keys(mlkem.decaps(unb64(ident["kem_seed"]), kem_ct))
    unauth = {k: v for k, v in pkg.items() if k not in ("sig", "tag")}
    if not hmac.compare_digest(hmac.new(mac_key, canon(unauth), "sha256").digest(), tag):
        raise ValueError("The file's integrity check failed: it was modified or is not for this vault.")
    try:
        data = json.loads(aes.ctr(enc_key, nonce, body))
        entries = [e for e in data["entries"] if isinstance(e, dict)]
    except (ValueError, KeyError, TypeError):
        raise bad
    return {"entries": entries, "ts": int(data.get("ts", 0)),
            "sender": {"name": str(sender.get("name", ""))[:60], "vault_id": str(sender.get("vault_id", ""))[:40],
                       "fingerprint": sender["fingerprint"]}}


# ---------------- 2. signed backups ----------------
file_hash = lambda data: hashlib.sha3_256(data).digest()


def backup_digest(hashes):
    """hashes = {file name in the zip: file_hash(content)}. One hash over every name and content, in a fixed order."""
    h = hashlib.sha3_256(b"PWV-BACKUP-DIGEST")
    for name in sorted(hashes):
        h.update(hashlib.sha3_256(name.encode()).digest() + hashes[name])
    return h.digest()


def sign_backup(ident, hashes):
    kem_pub, dsa_pub = _pubs(ident)
    sig = mldsa.sign(unb64(ident["dsa_seed"]), backup_digest(hashes), CTX_BACKUP)
    return json.dumps({"format": SIG_MAGIC, "alg": "ML-DSA-65", "fingerprint": fingerprint(kem_pub, dsa_pub),
                       "kem_pub": b64(kem_pub), "dsa_pub": b64(dsa_pub), "sig": b64(sig), "signed": int(time.time())}).encode()


def verify_backup(hashes, sig_json):
    """Returns the signer's fingerprint if the signature is valid for exactly these files (see backup_digest), else raises ValueError."""
    try:
        s = json.loads(sig_json)
        if s.get("format") != SIG_MAGIC:
            raise ValueError
        kem_pub, dsa_pub, sig = unb64(s["kem_pub"]), unb64(s["dsa_pub"]), unb64(s["sig"])
    except (ValueError, KeyError, TypeError, AttributeError):
        raise ValueError("The signature file inside the backup is damaged.")
    if not mldsa.verify(dsa_pub, backup_digest(hashes), sig, CTX_BACKUP):
        raise ValueError("The backup's post-quantum signature is INVALID: the backup was modified or is damaged.")
    return fingerprint(kem_pub, dsa_pub)


# ---------------- Security Lab demo ----------------
def demo():
    """Runs both algorithms live and shows that tampering is detected."""
    t = time.perf_counter()
    kem_seed, kem_pub = mlkem.keygen()
    t_keygen = time.perf_counter() - t
    t = time.perf_counter()
    ct, ss = mlkem.encaps(kem_pub)
    t_enc = time.perf_counter() - t
    t = time.perf_counter()
    ss2 = mlkem.decaps(kem_seed, ct)
    t_dec = time.perf_counter() - t
    bad = bytearray(ct)
    bad[secrets.randbelow(len(bad))] ^= 1 << secrets.randbelow(8)
    ss_bad = mlkem.decaps(kem_seed, bytes(bad))
    msg = b"quantum-safe test message"
    t = time.perf_counter()
    dsa_seed, dsa_pub = mldsa.keygen()
    t_dkey = time.perf_counter() - t
    t = time.perf_counter()
    sig = mldsa.sign(dsa_seed, msg)
    t_sign = time.perf_counter() - t
    t = time.perf_counter()
    ok = mldsa.verify(dsa_pub, msg, sig)
    t_ver = time.perf_counter() - t
    bad_sig = bytearray(sig)
    bad_sig[secrets.randbelow(len(bad_sig))] ^= 1 << secrets.randbelow(8)
    ms = lambda x: round(x * 1000, 2)
    return {"kem": {"backend": mlkem.BACKEND, "public_key": len(kem_pub), "ciphertext": len(ct), "secret": len(ss),
                    "keygen_ms": ms(t_keygen), "encaps_ms": ms(t_enc), "decaps_ms": ms(t_dec),
                    "same_secret": ss == ss2, "tampered_secret_differs": ss_bad != ss},
            "dsa": {"backend": mldsa.BACKEND, "public_key": len(dsa_pub), "signature": len(sig),
                    "keygen_ms": ms(t_dkey), "sign_ms": ms(t_sign), "verify_ms": ms(t_ver),
                    "valid_accepted": ok, "tampered_signature_rejected": not mldsa.verify(dsa_pub, msg, bytes(bad_sig)),
                    "changed_message_rejected": not mldsa.verify(dsa_pub, msg + b"!", sig)},
            "compare": [["RSA-2048 / ECDH / ECDSA", "Shor's algorithm breaks them", "no"],
                        ["AES-256, HMAC-SHA256, scrypt", "Grover only halves the strength (AES-256 stays ~128-bit)", "yes"],
                        ["ML-KEM-768 (FIPS 203)", "No known quantum attack (lattice, Module-LWE)", "yes"],
                        ["ML-DSA-65 (FIPS 204)", "No known quantum attack (lattice, Module-LWE/SIS)", "yes"]]}
