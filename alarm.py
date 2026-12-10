"""Intruder alarm.

What counts as an unauthorized attempt:
  * N wrong master passwords in a row (when unlocking, or in the "confirm it is you" dialog)  -> N is set in Settings
  * opening a trap entry
  * repeated requests from another website / host (DNS-rebinding or cross-site attacks on the local server)
  * repeated requests with a wrong session token while the vault is open
What happens: the vault is locked at once, the siren starts (in the browser, plus a beep from the server on Windows)
and it keeps sounding until the owner unlocks with the correct master password. Every alarm is also written to a log
that the owner sees at the next unlock."""
import json
import os
import sys
import threading
import time

AFTER_CHOICES = (2, 3, 5, 10)                          # wrong passwords in a row before the alarm
DEFAULTS = {"enabled": True, "after": 3}
SIREN_SECONDS = 600                                    # the server beep stops by itself after 10 minutes


class Alarm:
    def __init__(self, base, beep=True):
        self.base = base
        self.cfg_file = os.path.join(base, "config.json")
        self.log_file = os.path.join(base, "alarm_log.json")
        self.beep = beep and not os.environ.get("PWV_NO_BEEP")
        self.active, self.reason, self.ts, self.vault_id = False, "", 0, ""
        self.hits = {}
        self._thread = None
        self.cfg = dict(DEFAULTS)
        try:
            with open(self.cfg_file, encoding="utf-8") as f:
                self.set_config(**json.load(f), save=False)
        except (OSError, ValueError, TypeError):
            pass

    # ---------- settings ----------
    enabled = property(lambda self: self.cfg["enabled"])
    after = property(lambda self: self.cfg["after"])

    def set_config(self, enabled=True, after=3, save=True):
        after = int(after)
        if after not in AFTER_CHOICES:
            raise ValueError("invalid setting")
        self.cfg = {"enabled": bool(enabled), "after": after}
        if not enabled:
            self.active = False
        if save:
            self._write(self.cfg_file, self.cfg)

    @staticmethod
    def _write(path, data):
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(data, f)
        os.replace(tmp, path)

    # ---------- detection helpers ----------
    def hit(self, kind, limit, seconds=60):
        """Records one suspicious event; True when `limit` of them happened within `seconds`."""
        now = time.time()
        self.hits[kind] = [t for t in self.hits.get(kind, []) if now - t < seconds] + [now]
        if len(self.hits[kind]) >= limit:
            self.hits[kind] = []
            return True
        return False

    # ---------- the alarm itself ----------
    def raise_(self, reason, vault_id=""):
        """Starts the alarm (once per episode) and remembers it for the owner."""
        if self.active and self.vault_id == vault_id:
            return
        self.reason, self.ts, self.vault_id = reason, int(time.time()), vault_id
        self._remember({"ts": self.ts, "reason": reason, "vault": vault_id})
        if self.enabled:
            self.active = True
            self._start_beep()

    def clear_for(self, vault_id):
        """The owner unlocked this vault with the right password: silence the alarm."""
        if self.active and self.vault_id in ("", vault_id):
            self.active = False

    def public(self):
        return {"enabled": self.enabled, "after": self.after, "active": self.enabled and self.active,
                "reason": self.reason if self.active else "", "ts": self.ts if self.active else 0}

    # ---------- log shown to the owner at the next unlock ----------
    def _entries(self):
        try:
            with open(self.log_file, encoding="utf-8") as f:
                return json.load(f)
        except (OSError, ValueError):
            return []

    def _remember(self, item):
        try:
            self._write(self.log_file, (self._entries() + [item])[-50:])
        except OSError:
            pass

    def take(self, vault_id):
        """Returns and removes the alarm records of this vault (and of general ones)."""
        items = self._entries()
        mine = [x for x in items if x.get("vault") in ("", vault_id)]
        if mine:
            try:
                self._write(self.log_file, [x for x in items if x not in mine])
            except OSError:
                pass
        return mine

    # ---------- siren on the computer running the server (works even if the browser is minimised) ----------
    def _start_beep(self):
        if not self.beep or (self._thread and self._thread.is_alive()):
            return
        self._thread = threading.Thread(target=self._siren, daemon=True)
        self._thread.start()

    def _siren(self):
        try:
            import winsound
            tone = winsound.Beep
        except ImportError:                                        # Linux / macOS: terminal bell
            def tone(freq, ms):
                sys.stdout.write("\a")
                sys.stdout.flush()
                time.sleep(ms / 1000)
        end = time.time() + SIREN_SECONDS
        while self.active and time.time() < end:
            try:
                tone(1000, 350)
                tone(700, 350)
            except Exception:
                return
