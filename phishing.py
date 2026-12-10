"""Look-alike / phishing warnings for website addresses (works offline)."""
import ipaddress
from urllib.parse import urlparse

BRANDS = ["google.com", "gmail.com", "youtube.com", "facebook.com", "instagram.com", "whatsapp.com", "twitter.com", "x.com",
          "linkedin.com", "github.com", "microsoft.com", "outlook.com", "office.com", "apple.com", "icloud.com", "amazon.com",
          "paypal.com", "netflix.com", "spotify.com", "dropbox.com", "yahoo.com", "ebay.com", "tiktok.com", "snapchat.com",
          "telegram.org", "binance.com", "coinbase.com", "discord.com", "zoom.us", "adobe.com", "wikipedia.org", "daraz.pk",
          "easypaisa.com.pk", "jazzcash.com.pk", "meezanbank.com", "hbl.com", "ubl.com.pk", "alfalah.com", "chase.com",
          "bankofamerica.com", "wellsfargo.com", "hsbc.com"]
TWO_LEVEL = {"com.pk", "org.pk", "net.pk", "edu.pk", "gov.pk", "co.uk", "org.uk", "co.in", "com.au", "co.za", "com.tr"}
BAD_TLDS = {"zip", "mov", "top", "xyz", "click", "loan", "work", "gq", "tk", "ml", "cf", "ga", "icu", "cyou"}
LOOK = str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "$": "s"})


def _registered(host):
    labels = host.split(".")
    n = 3 if len(labels) >= 3 and ".".join(labels[-2:]) in TWO_LEVEL else 2
    return ".".join(labels[-n:])


def _close(a, b):
    """True if the words differ by one typo: one wrong, missing, extra or swapped letter."""
    if a == b or abs(len(a) - len(b)) > 1:
        return False
    if len(a) == len(b):
        diff = [i for i in range(len(a)) if a[i] != b[i]]
        return len(diff) == 1 or (len(diff) == 2 and diff[1] == diff[0] + 1 and a[diff[0]] == b[diff[1]] and a[diff[1]] == b[diff[0]])
    short, long = sorted((a, b), key=len)
    return any(long[:i] + long[i + 1:] == short for i in range(len(long)))


def check(url):
    """Returns {"level": none|ok|warn|danger, "messages": [...]}."""
    url = str(url).strip()
    if not url:
        return {"level": "none", "messages": []}
    p = urlparse(url if "://" in url else "https://" + url)
    host, danger, warn = (p.hostname or "").lower(), [], []
    if not host or " " in url:
        return {"level": "warn", "messages": ["This does not look like a valid web address."]}
    if "@" in p.netloc:
        danger.append("The address contains '@', a trick used to disguise the real website.")
    try:
        ipaddress.ip_address(host)
        return {"level": "danger", "messages": danger + ["The address is a raw IP number, not a normal website name."]}
    except ValueError:
        pass
    if "xn--" in host or not host.isascii():
        danger.append("Contains look-alike international characters (possible spoofing).")
    if url.lower().startswith("http://"):
        warn.append("Not encrypted (http): a password could be seen on the network.")
    reg = _registered(host)
    name, tld = reg.split(".")[0], reg.split(".")[-1]
    note = ""
    if reg in BRANDS:
        note = f"Matches the real {reg}."
    else:
        norm = name.translate(LOOK).replace("rn", "m").replace("vv", "w")
        for b in BRANDS:
            bn = b.split(".")[0]
            if norm == bn or (len(bn) >= 5 and (_close(name, bn) or _close(norm, bn))):
                danger.append(f"Looks like {b} but is {reg}. It could be a fake site.")
                break
            if host.startswith(b + ".") or "." + b + "." in host:
                danger.append(f"Contains '{b}' in front of a different site ({reg}): a common phishing trick.")
                break
            if len(bn) >= 6 and bn in name:
                warn.append(f"Contains the name '{bn}' but is not {b}. Check it carefully.")
                break
    if tld in BAD_TLDS:
        warn.append(f"The '.{tld}' ending is often used by scam sites.")
    if host.count(".") >= 4:
        warn.append("The address has an unusually long chain of sub-domains.")
    return {"level": "danger" if danger else "warn" if warn else "ok", "messages": danger + warn or [note or "No obvious problems."]}
