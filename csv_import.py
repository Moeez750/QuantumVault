"""Reads a password CSV exported from Chrome, Edge, Firefox or similar."""
import csv
import io
from urllib.parse import urlparse


def parse(text):
    reader = csv.DictReader(io.StringIO(text.lstrip("\ufeff")))
    names = [(n or "").strip().lower() for n in (reader.fieldnames or [])]
    if "password" not in names and "login_password" not in names:
        raise ValueError("This does not look like a password export: there is no 'password' column.")
    out = []
    for i, raw in enumerate(reader):
        if i >= 1000:
            break
        r = {(k or "").strip().lower(): (v or "").strip() for k, v in raw.items() if isinstance(v, str) or v is None}
        url = r.get("url") or r.get("login_uri") or r.get("website") or ""
        title = r.get("name") or r.get("title") or (urlparse(url if "//" in url else "//" + url).hostname or "")
        out.append({"title": title, "url": url, "username": r.get("username") or r.get("login_username") or "",
                    "password": r.get("password") or r.get("login_password") or "", "notes": r.get("note") or r.get("notes") or ""})
    return out
