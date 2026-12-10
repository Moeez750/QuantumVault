"""List of vaults. Each vault lives in its own folder  data/vaults/<id>/  with its own vault file, encrypted files and
brute-force counter. The list itself (registry.json) only holds the ID, a display name and the creation date: no secrets."""
import json
import os
import shutil
import time

import keyfile


class Registry:
    def __init__(self, base):
        self.base = base
        self.file = os.path.join(base, "registry.json")
        os.makedirs(os.path.join(base, "vaults"), exist_ok=True)
        self._migrate_legacy()

    def _load(self):
        try:
            with open(self.file, encoding="utf-8") as f:
                return [x for x in json.load(f) if keyfile.valid_id(x.get("id"))]
        except (OSError, ValueError):
            return []

    def _save(self, items):
        tmp = self.file + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(items, f, indent=1)
        os.replace(tmp, self.file)

    def list(self):
        return sorted(self._load(), key=lambda x: x["created"])

    def has(self, vault_id):
        return any(x["id"] == vault_id for x in self._load())

    def new_id(self):
        while True:
            vault_id = keyfile.new_id()
            if not self.has(vault_id) and not os.path.exists(self.folder(vault_id)):
                return vault_id

    def folder(self, vault_id):
        if not keyfile.valid_id(vault_id):                       # the ID becomes a folder name: never accept anything else
            raise ValueError("unknown vault")
        return os.path.join(self.base, "vaults", vault_id.lower())

    def path(self, vault_id):
        if not self.has(vault_id):
            raise ValueError("unknown vault")
        return os.path.join(self.folder(vault_id), "vault.json")

    def add(self, vault_id, name, signer=""):
        items = self._load()
        if any(x["id"] == vault_id for x in items):
            raise ValueError("a vault with this ID already exists")
        item = {"id": vault_id, "name": clean_name(name), "created": int(time.time())}
        if signer:
            item["signer"] = signer                          # fingerprint that signed the restored backup (checked at first unlock)
        items.append(item)
        self._save(items)

    def take_signer(self, vault_id):
        """Returns the pending backup-signer fingerprint of this vault (if any) and forgets it."""
        items, found = self._load(), ""
        for x in items:
            if x["id"] == vault_id and x.get("signer"):
                found = x.pop("signer")
        if found:
            self._save(items)
        return found

    def _migrate_legacy(self):
        """Older versions kept a single data/vault.json. Move it into a vault folder with a new ID."""
        old = os.path.join(self.base, "vault.json")
        if not os.path.exists(old) or self._load():
            return
        vault_id = self.new_id()
        folder = self.folder(vault_id)
        os.makedirs(folder)
        for name in ("vault.json", "vault.json.lock", "vault.json.bak", "files"):
            src = os.path.join(self.base, name)
            if os.path.exists(src):
                shutil.move(src, os.path.join(folder, name))
        self.add(vault_id, "My vault")


def clean_name(name):
    clean = "".join(c for c in str(name or "") if c.isprintable()).strip()[:60]
    return clean or "My vault"
