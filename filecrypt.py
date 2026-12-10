"""Encryption for big files (photos, PDFs, documents).
Cipher   : SHAKE-256 used as a keyed stream cipher. It comes from the standard library (C speed); our own pure-Python AES
           would need minutes per megabyte. Every file gets its own random 32-byte key, so a keystream is never reused.
Integrity: HMAC-SHA256 over nonce + ciphertext, checked BEFORE decrypting (encrypt-then-MAC).
Blob     : nonce(16) | ciphertext | tag(32)"""
import hashlib
import hmac
import secrets


def _sub(key, label):
    return hmac.new(key, label, "sha256").digest()


def _xor(key, nonce, data):
    if not data:
        return b""
    stream = hashlib.shake_256(b"PWV-FILE-STREAM" + key + nonce).digest(len(data))
    return (int.from_bytes(data, "big") ^ int.from_bytes(stream, "big")).to_bytes(len(data), "big")


def seal(file_key, data):
    nonce = secrets.token_bytes(16)
    ct = _xor(_sub(file_key, b"enc"), nonce, data)
    return nonce + ct + hmac.new(_sub(file_key, b"mac"), nonce + ct, "sha256").digest()


def unseal(file_key, blob):
    if len(blob) < 48:
        raise ValueError("the encrypted file is damaged")
    nonce, ct, tag = blob[:16], blob[16:-32], blob[-32:]
    if not hmac.compare_digest(hmac.new(_sub(file_key, b"mac"), nonce + ct, "sha256").digest(), tag):
        raise ValueError("the encrypted file was modified or damaged")
    return _xor(_sub(file_key, b"enc"), nonce, ct)
