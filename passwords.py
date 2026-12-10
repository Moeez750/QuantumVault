"""Password tools: generator, strength estimate, vault health report, breach check."""
import hashlib
import math
import secrets
import string
import time
import urllib.request

SYMBOLS = "!@#$%^&*()-_=+[]{};:,.?"
COMMON = {"password", "123456", "12345678", "123456789", "1234567890", "qwerty", "qwerty123", "abc123", "password1",
          "111111", "000000", "iloveyou", "admin", "welcome", "letmein", "monkey", "dragon", "football", "passw0rd",
          "sunshine", "princess", "login", "master", "shadow", "superman", "trustno1", "whatever", "freedom"}
WORDS = COMMON | {"summer", "winter", "spring", "autumn", "january", "february", "march", "april", "june", "july", "august",
                  "september", "october", "november", "december", "pakistan", "lahore", "karachi", "islamabad", "hello",
                  "test", "guest", "user", "root", "secret", "cricket", "ronaldo", "messi", "batman", "mustang", "baseball",
                  "soccer", "hockey", "ranger", "jordan", "harley", "hunter", "buster", "thomas", "tigger", "charlie",
                  "jennifer", "michael", "ashley", "nicole", "daniel", "jessica", "pepper", "cookie", "internet", "computer",
                  "samsung", "google", "facebook", "netflix", "iloveyou", "babygirl", "lovely", "ginger", "hottie"}
LEET = str.maketrans("@0134$5!7", "aoleassit")           # p@ssw0rd -> password
SEQUENCES = ["0123456789", "abcdefghijklmnopqrstuvwxyz", "qwertyuiop", "asdfghjkl", "zxcvbnm"]


def generate(length=20, symbols=True):
    """Random password using the OS secure random generator; contains every character type."""
    length = max(8, min(int(length), 128))
    sets = [string.ascii_lowercase, string.ascii_uppercase, string.digits] + ([SYMBOLS] if symbols else [])
    chars = [secrets.choice(s) for s in sets] + [secrets.choice("".join(sets)) for _ in range(length - len(sets))]
    secrets.SystemRandom().shuffle(chars)
    return "".join(chars)


def common_core(low):
    """The common word a password is built around ("summer" in "Summer2020!"), or "" when there is none."""
    stripped = low.strip(string.digits + SYMBOLS)
    for cand in (stripped, stripped.translate(LEET)):
        cand = "".join(c for c in cand if c.isalpha())
        if cand in WORDS:
            return cand
    return ""


def strength(pw):
    """Rough entropy estimate (bits) with penalties for common, repetitive and sequential passwords."""
    pool = (26 * any(c.islower() for c in pw) + 26 * any(c.isupper() for c in pw)
            + 10 * any(c.isdigit() for c in pw) + 32 * any(not c.isalnum() for c in pw))
    bits, tips, low = (len(pw) * math.log2(pool) if pool else 0), [], pw.lower()
    if low in COMMON:
        bits, tips = 0, ["This is a very common password."]
    core = common_core(low)
    if core and len(low) - len(core) <= 8:                       # a common word plus a few digits / symbols: easy to guess
        bits = min(bits, 14 + 3.3 * (len(low) - len(core)))
        tips.append("Built on a common word (\"" + core + "\") with digits or symbols added: attackers try these first.")
    if pw and len(set(pw)) < len(pw) / 3:
        bits /= 2
        tips.append("Too repetitive.")
    if any(s[i:i + 4] in low or s[i:i + 4][::-1] in low for s in SEQUENCES for i in range(len(s) - 3)):
        bits -= 15
        tips.append("Avoid sequences like 1234 or abcd.")
    if len(pw) < 12:
        tips.append("Use at least 12 characters.")
    if pool and pool < 94:
        tips.append("Mix upper/lower case, digits and symbols.")
    bits = max(0, round(bits))
    return {"bits": bits, "label": "weak" if bits < 40 else "fair" if bits < 60 else "good" if bits < 80 else "strong",
            "tips": tips}


def health(entries):
    """Weak, reused and old (6+ months) passwords. Returns lists of entry ids."""
    now, groups = time.time(), {}
    # Stored entries carry a keyed fingerprint ("fp"), the strength in bits ("bits") and "has_pw": no password is opened.
    # Plain entries (with "password") are accepted too, so the function also works on simple dictionaries.
    has = lambda e: e["has_pw"] if "has_pw" in e else bool(e.get("password"))
    same = lambda e: e["fp"] if "fp" in e else e.get("password", "")
    bits = lambda e: e["bits"] if "bits" in e else strength(e["password"])["bits"]
    for e in entries:
        if has(e):
            groups.setdefault(same(e), []).append(e["id"])
    return {"weak": [e["id"] for e in entries if has(e) and bits(e) < 50],
            "reused": [ids for ids in groups.values() if len(ids) > 1],
            "old": [e["id"] for e in entries if has(e) and now - e.get("pw_changed", e["created"]) > 180 * 86400]}


def parse_range(text, suffix):
    """Reads a HaveIBeenPwned range response; returns how many times the hash suffix was seen."""
    for line in text.splitlines():
        s, _, n = line.partition(":")
        if s.strip() == suffix:
            return int(n)
    return 0


def pwned_count(pw):
    """k-anonymity breach check: only the first 5 characters of the SHA-1 hash leave this computer.
    Returns None if the service cannot be reached (offline)."""
    h = hashlib.sha1(pw.encode()).hexdigest().upper()
    req = urllib.request.Request("https://api.pwnedpasswords.com/range/" + h[:5],
                                 headers={"User-Agent": "secure-password-vault", "Add-Padding": "true"})
    try:
        with urllib.request.urlopen(req, timeout=6) as r:
            return parse_range(r.read().decode(), h[5:])
    except OSError:
        return None


def score(entries, flags):
    """Overall security score 0-100 with a breakdown. `entries` must not contain trap entries.
    flags: master_bits, keyfile, duress_set, traps, phishing (number of suspicious saved websites)."""
    n, h = len(entries), health(entries)
    reused = sum(len(g) for g in h["reused"])
    ratio = lambda bad: (1 - bad / n) if n else 0
    master = min(flags.get("master_bits", 0), 80) / 80
    parts = [
        ("Strong passwords", 30 * ratio(len(h["weak"])), 30,
         "Add your passwords to get a score." if not n else f"{len(h['weak'])} weak password(s): replace them with generated ones." if h["weak"] else "All passwords are strong."),
        ("Unique passwords", 20 * ratio(reused), 20,
         "Add your passwords to get a score." if not n else f"{reused} entries share a password: give each site its own." if reused else "No password is reused."),
        ("Recently changed", 10 * ratio(len(h["old"])), 10,
         "Add your passwords to get a score." if not n else f"{len(h['old'])} password(s) not changed for 6+ months." if h["old"] else "Nothing is older than 6 months."),
        ("Master password", 15 * master, 15,
         "Great master password." if master >= 1 else "Use a longer master password (Settings)."),
        ("Key file", 7 if flags.get("keyfile") else 0, 7,
         "Key file is required to unlock." if flags.get("keyfile") else "Create a vault with a key file for a second factor."),
        ("Duress password", 8 if flags.get("duress_set") else 0, 8,
         "Duress password is set." if flags.get("duress_set") else "Set a duress password (Settings)."),
        ("Trap entries", 5 if flags.get("traps") else 0, 5,
         "Traps are armed." if flags.get("traps") else "Add at least one trap entry (Settings)."),
        ("Safe websites", 5 if not flags.get("phishing") else 0, 5,
         "No suspicious saved websites." if not flags.get("phishing") else f"{flags['phishing']} saved website(s) look suspicious."),
    ]
    total = round(sum(p[1] for p in parts))
    return {"score": total, "level": "Excellent" if total >= 85 else "Good" if total >= 70 else "Fair" if total >= 50 else "At risk",
            "parts": [{"name": a, "points": round(b, 1), "max": c, "tip": t} for a, b, c, t in parts]}
