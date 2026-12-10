"""Security Lab: measures this computer and shows what the vault's defences are worth."""
import hashlib
import time

import vault
from passwords import strength


def human(seconds):
    y = seconds / 31_557_600
    if y >= 1e12:
        return "more than a trillion years"
    for size, name in ((1e9, "billion years"), (1e6, "million years"), (1, "years")):
        if y >= size:
            return f"{y / size:,.0f} {name}"
    for size, name in ((86400, "days"), (3600, "hours"), (60, "minutes")):
        if seconds >= size:
            return f"{seconds / size:,.0f} {name}"
    return "under a minute" if seconds >= 1 else "instantly"


def _rates():
    """How many password guesses per second this computer can try: scrypt (the vault) vs plain SHA-256."""
    t, n = time.perf_counter(), 3
    for _ in range(n):
        hashlib.scrypt(b"benchmark", salt=b"0" * 16, n=vault.N, r=vault.R, p=vault.P, maxmem=512 * 1024 * 1024, dklen=64)
    scrypt_rate = n / (time.perf_counter() - t)
    t, n, h = time.perf_counter(), 200_000, b"x"
    for _ in range(n):
        h = hashlib.sha256(h).digest()
    return scrypt_rate, n / (time.perf_counter() - t)


def crack(password):
    s = strength(password)
    scrypt_rate, sha_rate = _rates()
    guesses = 2.0 ** min(s["bits"], 400) / 2                    # on average the attacker needs half of all guesses
    show = lambda rate, machines=1: human(guesses / (rate * machines))
    return {"bits": s["bits"], "label": s["label"], "scrypt_per_sec": round(scrypt_rate, 1), "sha256_per_sec": int(sha_rate),
            "slowdown": int(sha_rate / scrypt_rate),
            "scenarios": [
                {"name": "This vault (scrypt), one computer like this one", "time": show(scrypt_rate)},
                {"name": "This vault (scrypt), 10,000 computers", "time": show(scrypt_rate, 10_000)},
                {"name": "Same password protected only by plain SHA-256, one computer", "time": show(sha_rate)}]}


def lockout_table(rows=12):
    total, out = 0, []
    for i in range(1, rows + 1):
        total += vault.delay_for(i)
        out.append({"attempt": i, "wait": vault.delay_for(i), "total": total})
    return {"rows": out, "online_1000": human(sum(vault.delay_for(i) for i in range(1, 1001)))}
