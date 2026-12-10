"""Run:  python main.py   -> opens http://localhost:8000 (the server only listens on this computer)."""
import base64
import hmac
import io
import json
import os
import re
import secrets
import shutil
import sys
import threading
import time
import traceback
import webbrowser
import zipfile
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote

import csv_import
import harden
import keyfile as keyfile_mod
import lab
import passwords
import phishing
import pq
import vault as vault_module
from alarm import AFTER_CHOICES, Alarm
from crypto import aes, mldsa, mlkem, totp
from registry import Registry, clean_name
from vault import Vault

BASE = os.path.dirname(os.path.abspath(__file__))
PORT = int(os.environ.get("PWV_PORT", 8000))
DATA_DIR = os.environ.get("PWV_DATA", os.path.join(BASE, "data"))
STATE = {"vault": None, "vid": None, "token": None, "last": 0, "authed_at": 0, "covered": False}
REG = ALARM = None
LOCK = threading.RLock()                           # the idle watchdog and the request handler never run at the same time

# Protection when you step away: how long a master-password confirmation stays valid, auto-lock, lock-when-hidden, privacy cover
LEVELS = {"strict": 5, "balanced": 120, "relaxed": 900}          # seconds a confirmation stays valid
IDLE_CHOICES, HIDE_CHOICES = (1, 2, 5, 10, 15), (0, 30, 60, 300)  # minutes of inactivity / seconds the page may stay hidden
COVER_CHOICES = (0, 30, 60, 120, 300)                            # seconds of inactivity before the list is covered (0 = never)
DEFAULTS = {"level": "strict", "idle": 2, "hide": 30, "cover": 60}
# Actions that need a recent master-password confirmation (so a stranger at your unlocked computer cannot use them)
SENSITIVE = {"/api/reveal", "/api/totp", "/api/history", "/api/edit", "/api/delete", "/api/files/download",
             "/api/files/delete", "/api/backup", "/api/import", "/api/traps/add", "/api/traps/remove", "/api/settings/save",
             "/api/vaults/create", "/api/alarm/save", "/api/pq/share", "/api/pq/import"}
TRAP_ROUTES = {"/api/reveal", "/api/totp", "/api/history", "/api/favorite", "/api/edit", "/api/delete"}
PUBLIC = {"/api/status", "/api/create", "/api/unlock", "/api/strength", "/api/restore"}
UPLOADS = {"/api/files/upload": vault_module.MAX_FILE + 1_000_000, "/api/restore": 300 * 1024 * 1024}
COVER_OK = {"/api/confirm", "/api/lock", "/api/settings", "/api/cover", "/api/alarm"}   # allowed while the screen is covered


class TooMany(Exception):
    pass


class NeedAuth(Exception):
    pass


class Intruder(PermissionError):
    """An unauthorized attempt was detected: the alarm is on and the vault is locked."""


def init(data_dir=None, beep=True):
    """(Re)initialises the data folder, the list of vaults and the alarm. Tests call this with a temporary folder."""
    global DATA_DIR, REG, ALARM
    DATA_DIR = data_dir or DATA_DIR
    os.makedirs(DATA_DIR, exist_ok=True)
    REG, ALARM = Registry(DATA_DIR), Alarm(DATA_DIR, beep=beep)
    STATE.update(vault=None, vid=None, token=None, last=0, authed_at=0, covered=False)


v = lambda: STATE["vault"]
unlocked = lambda: bool(STATE["vault"] and STATE["vault"].unlocked)
keyfile = lambda d: base64.b64decode(d["keyfile"]) if d.get("keyfile") else b""
session_keyfile = lambda d: base64.b64decode(d["keyfile"]) if d.get("keyfile") else None   # None = use the key file of this session


def prefs():
    return {**DEFAULTS, **(v().data.get("settings", {}) if unlocked() else {})}


idle_limit = lambda: prefs()["idle"] * 60


def new_session():
    STATE["token"], STATE["last"], STATE["authed_at"] = secrets.token_urlsafe(32), time.time(), time.time()
    STATE["covered"] = False
    return STATE["token"]


def update_cover():
    """Server-side privacy cover: after a quiet period the list is hidden until the master password is typed again."""
    cover = prefs()["cover"]
    if cover and STATE["token"] and not STATE["covered"] and time.time() - STATE["last"] > cover:
        STATE["covered"] = True


def trigger(reason, vid=""):
    """Unauthorized attempt: start the alarm and lock the vault at once."""
    ALARM.raise_(reason, vid or "")
    lock()


def raise_alarm(reason, vid="", message=None):
    trigger(reason, vid)
    raise Intruder(message or ("ALARM: " + reason))


def require_fresh(path, data):
    """Called for every request with a valid token. Traps spring first; then sensitive actions need a recent password."""
    if path in TRAP_ROUTES and data.get("id"):
        for e in v().data["entries"]:
            if e["id"] == data["id"] and e.get("honey"):
                spring_trap(e)
    if STATE["covered"] and path not in COVER_OK:
        raise NeedAuth("The screen is covered. Please enter your master password to continue.")
    if path in SENSITIVE and time.time() - STATE["authed_at"] > LEVELS[prefs()["level"]]:
        raise NeedAuth("Please confirm your master password to continue.")


def watchdog_tick():
    with LOCK:
        if STATE["token"] and time.time() - STATE["last"] > idle_limit():
            lock()                                   # wipes the keys and data from memory even if nobody sends a request
        else:
            update_cover()


def watchdog():
    while True:
        time.sleep(5)
        watchdog_tick()


def lock():
    if v():
        v().lock()
    STATE["token"], STATE["covered"] = None, False


def check_password_strength(pw):
    s = passwords.strength(pw)
    if len(pw) < 12 or s["bits"] < 60:
        raise ValueError("Master password too weak. Use 12+ characters mixing letters, digits and symbols. "
                         + " ".join(s["tips"]))


def public_entry(e):
    """Traps look exactly like normal entries."""
    return {"id": e["id"], "title": e["title"], "username": e["username"], "url": e["url"], "updated": e["updated"],
            "has_totp": bool(e.get("has_totp")), "category": e.get("category", "Other"), "favorite": bool(e.get("favorite")),
            "has_history": bool(e.get("has_history")), "strength": e.get("strength", "empty")}


def real_entries():
    return [e for e in v().data["entries"] if not e.get("honey")]


def reauth(password, kf):
    """Re-check the current master password. Wrong guesses count like wrong unlocks and can raise the alarm."""
    wait = v().wait_seconds()
    if wait:
        raise TooMany(f"Too many wrong attempts. Try again in {wait} seconds.")
    try:
        v().verify_password(str(password), kf)
    except ValueError:
        n = v().fail()
        if ALARM.enabled and n >= ALARM.after:
            raise_alarm(f"{n} wrong master passwords in a row while the vault was open", STATE["vid"],
                        "Wrong master password. ALARM: too many wrong attempts, the vault was locked.")
        raise ValueError("The current master password (or key file) is wrong.")
    v().ok()


def spring_trap(e):
    """Someone opened a trap entry: record it, lock the vault at once, sound the alarm, show the alert at the next unlock."""
    v().data["alerts"].append({"ts": int(time.time()), "title": e["title"]})
    v().log("INTRUDER_ALERT", e["title"])
    v().save()
    raise_alarm(f"A trap entry was opened: \"{e['title']}\"", STATE["vid"], "vault is locked")


def entry(eid):
    """The stored entry WITHOUT its secrets (those stay encrypted until reveal / totp / history ask for them)."""
    e = v().get_public(eid)
    if e.get("honey"):
        spring_trap(e)
    return e


# ---------------- API ----------------
def vault_list():
    return [{**x, "wait": Vault(REG.path(x["id"])).wait_seconds()} for x in REG.list()]


def status(d):
    if STATE["token"] and time.time() - STATE["last"] > idle_limit():
        lock()
    vaults, open_ = vault_list(), unlocked()
    return {"vaults": vaults, "exists": bool(vaults), "unlocked": open_, "current": STATE["vid"] if open_ else None,
            "covered": bool(open_ and STATE["covered"]), "alarm": ALARM.public(), "cipher": aes.BACKEND}


def make_vault(name, password, current=None):
    """Creates a new vault with its own ID, master password and key file. Returns (id, vault, key file bytes)."""
    check_password_strength(password)
    if current is not None and current.same_password(password):
        raise ValueError("Every vault needs its own master password: this one is the same as the vault you are in.")
    vid = REG.new_id()
    kf = keyfile_mod.make(vid)
    vault = Vault(os.path.join(REG.folder(vid), "vault.json"))
    try:
        vault.create(password, kf, vault_id=vid)
        REG.add(vid, name)
    except Exception:
        shutil.rmtree(REG.folder(vid), ignore_errors=True)
        raise
    return vid, vault, kf


def created(vid, kf, name):
    return {"id": vid, "name": clean_name(name), "keyfile": base64.b64encode(kf).decode(), "filename": vid + ".keyfile"}


def create(d):
    """Home page: create a new vault and open it."""
    if unlocked():
        raise ValueError("Lock the open vault first, or use Settings > Create a new vault.")
    vid, vault, kf = make_vault(d.get("name"), str(d["password"]))
    STATE["vault"], STATE["vid"] = vault, vid
    return {**created(vid, kf, d.get("name")), "token": new_session()}


def create_more(d):
    """Settings: create another vault. It stays closed; you stay in the vault you are in."""
    vid, vault, kf = make_vault(d.get("name"), str(d["password"]), current=v())
    vault.lock()
    v().log("VAULT_CREATED", vid)
    v().save()
    return created(vid, kf, d.get("name"))


def unlock(d):
    if unlocked():
        raise ValueError("Another vault is open. Lock it first.")
    vid = str(d.get("id", ""))
    vault = Vault(REG.path(vid))                         # raises "unknown vault" for anything that is not in the list
    wait = vault.wait_seconds()
    if wait:
        raise TooMany(f"Too many wrong attempts. Try again in {wait} seconds.")
    kf = keyfile(d)
    info = keyfile_mod.parse(kf) if kf else None
    if info and info[0] != vid:                          # a mix-up, not an attack: does not count as a wrong attempt
        raise ValueError(f"This key file belongs to vault {info[0]}, not {vid}. Choose the file named {vid}.keyfile.")
    try:
        vault.unlock(str(d["password"]), kf)
    except ValueError as e:
        n = vault.fail()
        if ALARM.enabled and n >= ALARM.after:
            raise_alarm(f"{n} wrong master passwords in a row on vault {vid}", vid,
                        f"{e} ALARM: too many wrong attempts.")
        raise PermissionError(str(e))
    n = vault.ok()
    STATE["vault"], STATE["vid"] = vault, vid
    alarms = ALARM.take(vid)                            # what happened while you were away
    ALARM.clear_for(vid)                                # the owner is here: silence the siren
    vault.log("UNLOCK", f"{n} wrong attempts before this" if n else "")
    signer, check = REG.take_signer(vid), None
    if signer:                                           # first unlock after "Restore from backup": was it signed by THIS vault's key?
        own = vault.data.get("pq")
        check = "match" if own and pq.identity_fp(own) == signer else "mismatch"
        vault.log("BACKUP_SIGNATURE_" + check.upper(), signer)
    vault.save()
    return {"token": new_session(), "id": vid, "failed_attempts": n, "alerts": vault.data.get("alerts", []), "alarms": alarms,
            "backup_check": check}


def restore(d):
    """Home page: bring back a vault from a backup zip (made in Settings) as a new entry in the list."""
    try:
        z = zipfile.ZipFile(io.BytesIO(d["raw"]))
    except zipfile.BadZipFile:
        raise ValueError("This is not a backup zip made by the vault.")
    files = z.infolist()
    names = {i.filename for i in files}
    if "vault.json" not in names or any(n not in ("vault.json", "meta.json", "backup.sig") and not re.fullmatch(r"files/[0-9a-f]{16}\.enc", n)
                                         for n in names) or len(names) != len(files):
        raise ValueError("This zip does not look like a vault backup.")
    if sum(i.file_size for i in files) > UPLOADS["/api/restore"]:
        raise ValueError("The backup is too large.")
    blob = z.read("vault.json")
    if not vault_module.valid_file_size(len(blob)):
        raise ValueError("The vault file inside the backup is damaged.")
    signature, signer = "none", ""                       # a signed backup is checked BEFORE anything is written to disk
    if "backup.sig" in names:
        signer = pq.verify_backup({n: pq.file_hash(z.read(n)) for n in names if n != "backup.sig"}, z.read("backup.sig"))
        signature = "valid"
    meta = {}
    if "meta.json" in names:
        try:
            meta = json.loads(z.read("meta.json"))
        except ValueError:
            meta = {}
    vid = meta.get("id") if isinstance(meta, dict) else None
    if keyfile_mod.valid_id(vid) and REG.has(vid):
        raise ValueError(f"The vault {vid} is already on this computer.")
    if not keyfile_mod.valid_id(vid):
        vid = REG.new_id()
    folder = REG.folder(vid)
    try:
        os.makedirs(os.path.join(folder, "files"), exist_ok=True)
        with open(os.path.join(folder, "vault.json"), "wb") as f:
            f.write(blob)
        for n in names:
            if n.startswith("files/"):
                with open(os.path.join(folder, n), "wb") as f:
                    f.write(z.read(n))
        REG.add(vid, (meta.get("name") if isinstance(meta, dict) else "") or "Restored vault", signer)
    except Exception:
        shutil.rmtree(folder, ignore_errors=True)
        raise
    return {"id": vid, "signature": signature, "signer": signer}


def entries(d):
    data = v().data
    return {"entries": [public_entry(e) for e in data["entries"]], "duress_set": bool(data.get("duress_set")),
            "traps": sum(1 for e in data["entries"] if e.get("honey"))}


def reveal(d):
    e = entry(d["id"])
    v().log("VIEW", e["title"])
    s = v().get(e["id"])                                  # only now is this one entry decrypted
    return {"password": s["password"], "notes": s["notes"]}


def totp_code(d):
    e = entry(d["id"])
    if not e.get("has_totp"):
        raise ValueError("this entry has no 2FA secret")
    return {"code": totp.code(v().get(e["id"])["totp"]), "seconds": 30 - int(time.time()) % 30}


def edit(d):
    entry(d["id"])
    v().edit(d["id"], d)
    return {"ok": True}


def delete(d):
    entry(d["id"])
    v().delete(d["id"])
    return {"ok": True}


def titles(ids):
    return [{"id": i, "title": v().get(i)["title"]} for i in ids]


def suspicious_sites():
    out = []
    for e in real_entries():
        r = phishing.check(e["url"])
        if r["level"] == "danger":
            out.append({"id": e["id"], "title": e["title"], "messages": r["messages"]})
    return out


def health(d):
    h = passwords.health(real_entries())
    return {"weak": titles(h["weak"]), "reused": [titles(g) for g in h["reused"]], "old": titles(h["old"]),
            "phishing": suspicious_sites()}


def score(d):
    data = v().data
    flags = {"master_bits": data.get("master_bits", 0), "keyfile": data.get("keyfile"), "duress_set": data.get("duress_set"),
             "traps": sum(1 for e in data["entries"] if e.get("honey")), "phishing": len(suspicious_sites())}
    return passwords.score(real_entries(), flags)


def history(d):
    e = entry(d["id"])
    v().log("VIEW_HISTORY", e["title"])
    return {"history": [{"ts": h["ts"], "password": h["pw"]} for h in v().get(e["id"]).get("history", [])][::-1]}


def favorite(d):
    entry(d["id"])
    v().toggle_favorite(d["id"])
    return {"ok": True}


def import_csv(d):
    text = str(d["csv"])
    if len(text) > 1_500_000:
        raise ValueError("The file is too large.")
    return v().import_entries(csv_import.parse(text))


def breach(d):
    out = []
    for e in real_entries():
        pw = v().get(e["id"])["password"] if e.get("has_pw") else ""      # each password is opened only for its own check
        if pw:
            n = passwords.pwned_count(pw)
            if n is None:
                return {"offline": True, "results": out}
            if n:
                out.append({"title": e["title"], "count": n})
    return {"offline": False, "results": out}


def change_master(d):
    kf = session_keyfile(d)
    reauth(d["old"], kf)
    check_password_strength(str(d["new"]))
    v().change_password(str(d["new"]), kf)
    return {"ok": True}


def duress(d):
    reauth(d["current"], session_keyfile(d))
    pw = str(d["duress"])
    if pw == str(d["current"]):
        raise ValueError("The duress password must be different from your master password.")
    if len(pw) < 8:
        raise ValueError("The duress password needs at least 8 characters.")
    v().set_duress(pw)
    return {"ok": True}


def traps_list(d):
    return {"traps": [{"id": e["id"], "title": e["title"]} for e in v().data["entries"] if e.get("honey")]}


def ack_alerts(d):
    v().data["alerts"] = []
    v().log("ALERTS_ACKNOWLEDGED")
    v().save()
    return {"ok": True}


def backup(d):
    """Zip with the encrypted vault, all encrypted files and an ML-DSA-65 signature over everything (all content is encrypted)."""
    ident = v().ensure_pq()
    v().log("BACKUP")
    v().save()
    info = next((x for x in REG.list() if x["id"] == STATE["vid"]), {})
    with open(v().path, "rb") as f:
        items = {"vault.json": f.read(),
                 "meta.json": json.dumps({"id": STATE["vid"], "name": info.get("name", ""), "created": info.get("created", 0)}).encode()}
    hashes, paths = {k: pq.file_hash(x) for k, x in items.items()}, {}
    if os.path.isdir(v().files_dir):
        for name in sorted(os.listdir(v().files_dir)):
            if name.endswith(".enc"):
                paths["files/" + name] = os.path.join(v().files_dir, name)
                with open(paths["files/" + name], "rb") as f:
                    hashes["files/" + name] = pq.file_hash(f.read())
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_STORED) as z:
        for name, data in items.items():
            z.writestr(name, data)
        for name, path in paths.items():
            z.write(path, name)
        z.writestr("backup.sig", pq.sign_backup(ident, hashes))
    return {"name": time.strftime("vault-backup-%Y%m%d.zip"), "data": base64.b64encode(buf.getvalue()).decode(),
            "fingerprint": pq.identity_fp(ident)}


# ---------------- post-quantum features ----------------
def pq_identity(d):
    ident = v().ensure_pq()
    me = next((x for x in REG.list() if x["id"] == STATE["vid"]), {})
    bundle = pq.public_bundle(ident, STATE["vid"], me.get("name", ""))
    return {"fingerprint": bundle["fingerprint"], "bundle": bundle, "filename": STATE["vid"] + ".pqpub",
            "kem": mlkem.BACKEND, "dsa": mldsa.BACKEND, "created": ident["created"],
            "sizes": {"kem_public": mlkem.EK_LEN, "kem_ciphertext": mlkem.CT_LEN, "dsa_public": mldsa.PK_LEN, "dsa_signature": mldsa.SIG_LEN}}


def pq_share(d):
    """Encrypts chosen entries (never trap entries) for the owner of a public key file and signs the package."""
    ident = v().ensure_pq()
    try:
        recipient = pq.parse_bundle(json.loads(str(d["recipient"])))
    except json.JSONDecodeError:
        raise ValueError("This is not a valid post-quantum public key file (.pqpub).")
    if recipient["fingerprint"] == pq.identity_fp(ident):
        raise ValueError("That is this vault's own public key. Choose the .pqpub file of the vault you want to share with.")
    ids = d.get("ids")
    chosen = [e for e in real_entries() if ids is None or e["id"] in set(map(str, ids))]
    if not chosen:
        raise ValueError("Choose at least one entry to share.")
    me = next((x for x in REG.list() if x["id"] == STATE["vid"]), {})
    text = pq.seal_share(ident, me.get("name", ""), STATE["vid"], recipient,
                         [{k: s[k] for k in vault_module.FIELDS} for s in (v().get(e["id"]) for e in chosen)])
    v().log("PQ_SHARE", f"{len(chosen)} entries for {recipient['fingerprint']}")
    v().save()
    return {"filename": f"shared-{len(chosen)}-entries.pqshare", "data": base64.b64encode(text.encode()).decode(),
            "count": len(chosen), "to": recipient["fingerprint"], "to_name": recipient["name"]}


def pq_import(d):
    """Step 1 (no confirm): check signature + integrity, decrypt, show who sent it. Step 2 (confirm): add the entries."""
    ident = v().ensure_pq()
    res = pq.open_share(ident, str(d["package"]))
    if not d.get("confirm"):
        return {"preview": True, "sender": res["sender"], "count": len(res["entries"]), "ts": res["ts"],
                "titles": [str(e.get("title", ""))[:60] for e in res["entries"]][:50]}
    out = v().import_entries(res["entries"])
    v().log("PQ_IMPORT", f"{out['added']} entries from {res['sender']['fingerprint']}")
    v().save()
    return {**out, "sender": res["sender"]}


def files_list(d):
    fl = v().list_files()
    return {"files": fl, "total": sum(f["size"] for f in fl), "max_file": vault_module.MAX_FILE}


def confirm(d):
    reauth(d["password"], session_keyfile(d))       # wrong guesses count like wrong unlocks
    STATE["authed_at"] = time.time()
    STATE["covered"] = False
    return {"ok": True}


def cover(d):
    STATE["covered"] = True
    return {"ok": True}


def alarm_save(d):
    ALARM.set_config(bool(d.get("enabled")), d.get("after", ALARM.after))
    v().log("ALARM_SETTINGS", f"{'on' if ALARM.enabled else 'off'}, after {ALARM.after} wrong passwords")
    v().save()
    return ALARM.public()
def settings_save(d):
    level, idle, hide, cover = str(d["level"]), int(d["idle"]), int(d["hide"]), int(d.get("cover", DEFAULTS["cover"]))
    if level not in LEVELS or idle not in IDLE_CHOICES or hide not in HIDE_CHOICES or cover not in COVER_CHOICES:
        raise ValueError("invalid setting")
    v().data["settings"] = {"level": level, "idle": idle, "hide": hide, "cover": cover}
    v().log("SETTINGS_CHANGED", f"{level}, auto-lock {idle} min, hidden-lock {hide} s, cover {cover} s")
    v().save()
    return prefs()


def do_lock(d):
    lock()
    return {"ok": True}

ROUTES = {
    "/api/status": status,
    "/api/create": create,
    "/api/unlock": unlock,
    "/api/lock": do_lock,
    "/api/confirm": confirm,
    "/api/cover": cover,
    "/api/restore": restore,
    "/api/vaults": lambda d: {"vaults": vault_list(), "current": STATE["vid"]},
    "/api/vaults/create": create_more,
    "/api/alarm": lambda d: ALARM.public(),
    "/api/alarm/save": alarm_save,
    "/api/settings": lambda d: prefs(),
    "/api/settings/save": settings_save,
    "/api/strength": lambda d: passwords.strength(str(d.get("password", ""))),
    "/api/generate": lambda d: {"password": passwords.generate(d.get("length", 20), bool(d.get("symbols", True)))},
    "/api/entries": entries,
    "/api/reveal": reveal,
    "/api/totp": totp_code,
    "/api/add": lambda d: {"id": v().add(d)},
    "/api/edit": edit,
    "/api/delete": delete,
    "/api/health": health,
    "/api/score": score,
    "/api/check_url": lambda d: phishing.check(str(d.get("url", ""))),
    "/api/favorite": favorite,
    "/api/history": history,
    "/api/import": import_csv,
    "/api/breach": breach,
    "/api/change_master": change_master,
    "/api/duress": duress,
    "/api/traps": traps_list,
    "/api/traps/add": lambda d: {"id": v().add_trap(d.get("title", ""))},
    "/api/traps/remove": lambda d: v().delete(d["id"]) or {"ok": True},
    "/api/ack_alerts": ack_alerts,
    "/api/backup": backup,
    "/api/files": files_list,
    "/api/files/upload": lambda d: v().add_file(d["name"], d["raw"], d["mime"]),
    "/api/files/download": lambda d: (v().read_file(d["id"]), "application/octet-stream"),
    "/api/files/delete": lambda d: v().delete_file(d["id"]) or {"ok": True},
    "/api/audit": lambda d: {"log": v().data["audit"][::-1][:100]},
    "/api/lab/crack": lambda d: lab.crack(str(d.get("password", ""))),
    "/api/lab/tamper": lambda d: {**v().tamper_test(), "cipher": aes.BACKEND},
    "/api/lab/lockout": lambda d: lab.lockout_table(),
    "/api/lab/pq": lambda d: pq.demo(),
    "/api/pq/identity": pq_identity,
    "/api/pq/share": pq_share,
    "/api/pq/import": pq_import,
}
STATIC = {"/": ("index.html", "text/html; charset=utf-8"), "/app.js": ("app.js", "text/javascript"),
          "/style.css": ("style.css", "text/css")}

class Handler(BaseHTTPRequestHandler):
    def _send(self, code, body, ctype="application/json"):
        data = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.send_response(code)
        for k, val in (("Content-Type", ctype), ("Content-Length", str(len(data))), ("Cache-Control", "no-store"),
                       ("X-Content-Type-Options", "nosniff"), ("X-Frame-Options", "DENY"),
                       ("Content-Security-Policy", "default-src 'self'; img-src 'self' blob:")):
            self.send_header(k, val)
        self.end_headers()
        self.wfile.write(data)

    def _allowed(self, header, prefix=""):
        port = self.server.server_port
        return self.headers.get(header) in (f"{prefix}localhost:{port}", f"{prefix}127.0.0.1:{port}")

    def _forbid(self, message):
        with LOCK:                                     # requests from other websites / hosts: repeated ones sound the alarm
            if ALARM.enabled and ALARM.hit("forbidden", 3):
                trigger("Repeated requests from another website or host were blocked", STATE["vid"] or "")
        self._send(403, {"error": message})

    def _check_token(self):
        tok = self.headers.get("X-Token", "").encode()
        if not STATE["token"] or not hmac.compare_digest(tok, STATE["token"].encode()):
            if STATE["token"] and ALARM.enabled and ALARM.hit("token", 5):
                raise_alarm("Repeated requests with a wrong session token while the vault was open", STATE["vid"])
            raise PermissionError("vault is locked")
        if time.time() - STATE["last"] > idle_limit():
            lock()
            raise PermissionError("vault was locked after a period of inactivity")
        update_cover()                                 # long quiet period: cover the screen before serving this request
        STATE["last"] = time.time()

    def do_GET(self):
        if not self._allowed("Host"):                  # blocks DNS-rebinding attacks
            return self._forbid("forbidden host")
        if self.path not in STATIC:
            return self._send(404, {"error": "not found"})
        name, ctype = STATIC[self.path]
        with open(os.path.join(BASE, "web", name), "rb") as f:
            self._send(200, f.read(), ctype)

    def do_POST(self):
        origin = self.headers.get("Origin")
        if not self._allowed("Host") or (origin and not self._allowed("Origin", "http://")):
            return self._forbid("forbidden origin")                 # blocks cross-site requests (CSRF)
        route = ROUTES.get(self.path)
        if not route:
            return self._send(404, {"error": "not found"})
        try:
            n = int(self.headers.get("Content-Length", 0))
            upload = self.path in UPLOADS
            if n < 0 or n > (UPLOADS[self.path] if upload else 2_000_000):
                raise ValueError("request too large")
            body = self.rfile.read(n)
            data = ({"raw": body, "name": unquote(self.headers.get("X-Filename", "")), "mime": self.headers.get("X-Mime", "")}
                    if upload else json.loads(body or b"{}"))
            with LOCK:
                if self.path not in PUBLIC:
                    self._check_token()
                    require_fresh(self.path, data)
                res = route(data)
            self._send(200, *res) if isinstance(res, tuple) else self._send(200, res)
        except TooMany as e:
            self._send(429, {"error": str(e)})
        except NeedAuth as e:
            self._send(428, {"error": str(e), "need_password": True})
        except PermissionError as e:
            self._send(401, {"error": str(e), "alarm": ALARM.enabled} if isinstance(e, Intruder) else {"error": str(e)})
        except KeyError as e:
            self._send(400, {"error": f"missing field {e}"})
        except ValueError as e:
            self._send(400, {"error": str(e)})
        except Exception:
            traceback.print_exc()
            self._send(500, {"error": "internal error"})

    def log_message(self, *args):
        pass
init()
if __name__ == "__main__":
    print("Memory protection:", harden.no_core_dumps())   # no crash dumps, no memory peeking by other programs
    server = HTTPServer(("127.0.0.1", PORT), Handler)       # 127.0.0.1 = this computer only
    threading.Thread(target=watchdog, daemon=True).start()
    print(f"Secure Password Vault running at http://localhost:{PORT}  (Ctrl+C to stop)")
    print(f"AES back end: {aes.BACKEND}")
    webbrowser.open(f"http://localhost:{PORT}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        lock()
        sys.exit(0)
