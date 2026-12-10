# Secure Password Vault (Python, standard library only; `cryptography` is used automatically if installed)

**Problem:** people reuse weak passwords and store them in notes/browsers; one leak, one stolen laptop or one forced
"unlock it for me" exposes everything.
**Solution:** strong master passwords protect encrypted vaults on your own computer. Nothing is sent to any server.
Defence in depth: **Prevent -> Detect -> Deceive -> Alarm**, with **post-quantum cryptography** (ML-KEM-768 and ML-DSA-65).

## Run
    python main.py        (Windows: double-click start.bat)
The browser opens http://localhost:8000. Optional environment variables: `PWV_PORT` (port), `PWV_DATA` (data folder),
`PWV_NO_BEEP=1` (no beep from the server; the siren in the browser still plays).

## Tests
    python -m unittest tests.test_vault tests.test_api tests.test_pq        (125 tests)

## Version 4 - post-quantum cryptography (NIST FIPS 203 and FIPS 204)
**Why:** a large quantum computer breaks RSA, Diffie-Hellman and elliptic curves (Shor's algorithm), and attackers can record
encrypted data today to open it later ("harvest now, decrypt later"). The two lattice-based NIST standards below have no
known quantum attack.

| Algorithm | Standard | Used for here |
|---|---|---|
| **ML-KEM-768** (CRYSTALS-Kyber) | FIPS 203, key encapsulation | **Quantum-safe sharing**: entries are encrypted for another vault's public key |
| **ML-DSA-65** (CRYSTALS-Dilithium) | FIPS 204, digital signature | **Signed backups** and signed shared files |

- **Post-quantum identity:** every vault gets an ML-KEM and an ML-DSA key pair when it is created (older vaults get theirs the
  first time it is needed). Only the small private seeds are stored, inside the encrypted vault. Its **fingerprint**
  (for example `2075-B292-B0F6-116B-750A-8FD6`) is shown in Settings > Post-quantum protection; give it to the other person over a
  trusted channel so they know your public key file (`<vault-id>.pqpub`, no secrets inside) is really yours.
- **Quantum-safe sharing:** choose the recipient's `.pqpub` and the entries (trap entries are never shared). ML-KEM makes a fresh
  shared secret for that recipient, from it come an AES-256 key and an HMAC key, and the whole package (`.pqshare`) is signed with
  your ML-DSA key. The recipient's vault first checks the signature, then the HMAC, then decrypts, and shows **who sent it
  (name + fingerprint) before anything is added**. A modified file, or a file for another vault, is rejected.
- **Signed backups:** every backup zip contains `backup.sig`, an ML-DSA-65 signature over every file in the zip. "Restore from
  backup" refuses a zip that was modified, extended or shortened, before writing anything to disk. Backups made by older versions
  (no signature) still restore, with a note. At the first unlock of a restored vault the app also checks that the signer is that
  vault's **own** key: a valid signature by a stranger's key is flagged ("mismatch") in the log and as a warning.
- **Security Lab test 4** runs both algorithms live: sizes, timings, a flipped bit in a ciphertext (ML-KEM answers with a useless
  secret, "implicit rejection"), a flipped bit in a signature, a changed message.
- **Implementation:** `crypto/mlkem.py` and `crypto/mldsa.py` contain our own pure-Python implementations (standard library only,
  educational, not constant time) AND use the `cryptography` package (OpenSSL) automatically when it is installed. At start-up the
  two are cross-checked on a fixed seed (same public key, each opens what the other made); if they disagree the package is not used.
  The tests also compare them on random inputs.
- **Already quantum-safe:** AES-256, HMAC-SHA256, SHAKE-256 and scrypt use symmetric primitives (Grover's algorithm only halves their
  strength; AES-256 stays at about 128 bits). The vault key itself comes only from your password, key file and scrypt.

**Limits of the post-quantum part:** a fingerprint proves who signed only if you compare it with the real owner over a channel the
attacker does not control. Signature and public-key sizes are large (ML-DSA-65: 1952-byte key, 3309-byte signature; ML-KEM-768: 1184-byte
key, 1088-byte ciphertext). Shared files are limited to about 1500 entries. The pure-Python versions are not constant time, so
prefer the `cryptography` package; use audited libraries for production.

## Version 3 - what is new

### 1. Many vaults, each with a unique ID, its own master password and its own key file
- Home page: **＋ Create new vault**. Inside the app: **Settings > Your vaults > Create a new vault**.
- Every vault gets a unique ID such as `VLT-1A2B-3C4D-5E6F`, its own folder (`data/vaults/<id>/`), its own master password
  and its own key file `<id>.keyfile` (made by the app and downloaded when you create the vault).
- To open a vault you need **all three**: pick it from the list (its ID), type its master password and choose its key file.
- A new vault must have a different master password from the vault you are in. Choosing the key file of another vault is
  detected and explained (it is a mix-up, not counted as an attack).
- Each vault has its own brute-force counter, activity log, settings, encrypted files and duress password.
- Old single-vault data and backups are migrated / restored as a new vault with a new ID ("Restore from backup" on the home page).

### 2. Intruder alarm (siren)
The alarm sounds when someone tries to get in without permission:
| Trigger | Default |
|---|---|
| N wrong master passwords in a row (unlock, or the "confirm it is you" dialog) | 3 (choose 2, 3, 5 or 10) |
| A trap (honeytoken) entry is opened | immediately |
| Repeated requests from another website or host (CSRF / DNS-rebinding attempts) | 3 in a minute |
| Repeated requests with a wrong session token while the vault is open | 5 in a minute |

What happens: the vault **locks at once**, a red banner appears, a **loud two-tone siren** plays in the browser and the
server also beeps (Windows `winsound`, terminal bell elsewhere). It keeps sounding until the owner unlocks that vault with
the correct master password and key file (or up to 10 minutes). At the next unlock the owner sees what happened and when.
Settings > Intruder alarm: switch on/off, change the threshold, test the siren. Browsers only allow sound after one click
or key press on the page; the banner shows regardless.

### 3. Fixes for the weaknesses found in version 2
| Weakness | Fix |
|---|---|
| `vault.json.bak` showed which of the two slots was the real one (by comparing old and new file) and kept old passwords alive after a password change | The `.bak` file is gone (and shredded if an old one exists). Writes are still atomic (temp file + fsync + replace) |
| Comparing two snapshots of the vault file could still reveal the real slot | **Every save replaces the bytes of BOTH slots**: new nonce for the real slot, a re-encrypted decoy (or fresh random bytes) for the other |
| The decoy vault had no files, so `data/files` could make a stranger suspect a hidden vault | The decoy gets believable encrypted files of its own |
| Fixed capacity of about 500 entries | Slots start at 512 KB (about 2000 entries) and **double automatically** up to 16 MB, always staying the same size as each other |
| Our own AES uses table look-ups (not constant time) | If the `cryptography` package is installed it is used automatically (AES-NI, constant time); both implementations are checked against each other and the NIST vector at start-up. The pure-Python code is only the fallback |
| Old versions of the backup and deleted files lingered | Deleted files and old vault files are overwritten before removal (best effort on SSDs) |

## Features
| | Feature | What it does |
|---|---|---|
| Prevent | **Security Lab** | The vault attacks itself live: estimates crack time (scrypt vs plain SHA-256), flips a random bit in a copy of the vault to show the integrity check rejecting it, shows the brute-force delay schedule. |
| Detect | **Honeytoken traps** | Fake entries that look real. Opening one locks the vault, sounds the alarm and shows an intruder alert at the next unlock. Traps are excluded from health reports. |
| Deceive | **Duress password** | A second password that opens a believable decoy vault. The file holds two same-size slots that both look like random bytes. |
| Alarm | **Siren** | See above. |
| Quantum | **ML-KEM / ML-DSA** | Quantum-safe sharing and signed backups, see Version 4. |

Also: step-up re-authentication for sensitive actions, privacy cover and auto-lock enforced by a server-side watchdog,
encrypted files (up to 25 MB each), security score, offline phishing warnings, password history, browser CSV import,
categories/favorites/search, password generator, HaveIBeenPwned k-anonymity check, TOTP 2FA codes, encrypted backup zip,
activity log, dark mode.

## Security design
| Concept | How |
|---|---|
| Confidentiality | AES-256-CTR, fresh random nonce on every save |
| Encrypted files | SHAKE-256 keystream + HMAC-SHA256 checked before decrypting; a new random 32-byte key per file, stored only inside the encrypted vault |
| Key derivation | scrypt (32 MB memory-hard) + random 16-byte salt per slot; master password and key file are mixed (HMAC); neither is stored |
| Integrity | HMAC-SHA256 over salt+nonce+body, verified BEFORE decrypting (encrypt-then-MAC) |
| Plausible deniability | Two equal-size slots, no header or magic bytes, real slot position random, both slots rewritten on every save |
| Key file | Per vault: `PWV-KEYFILE-1`, vault ID and 32 random bytes (only the 32 bytes are used); the duress slot never needs it |
| Brute-force | scrypt cost + attempt counter (5 s, 10 s, 20 s ... up to 15 min) per vault + the alarm |
| Web-app attacks | 127.0.0.1 only; Host check (DNS rebinding); Origin check (CSRF); per-session token; CSP `default-src 'self'`; no inline scripts; `textContent` only (no XSS); vault IDs validated before use as folder names (no path traversal) |
| Post-quantum | ML-KEM-768 key exchange + ML-DSA-65 signatures (FIPS 203 / 204) for sharing and backups |
| Safe writes | Temp file + fsync + atomic replace |

## Threat model and honest limits
**Protected against:** stolen/copied vault file or backup; offline guessing; file modification; other websites talking to
the local server; shoulder-surfing and leftover clipboard; a coerced "unlock it" (duress password); someone browsing your
unlocked app (traps, privacy cover, step-up password, alarm).
**NOT protected against:** malware/keylogger on your computer; someone who reads the process memory while a vault is
unlocked; a weak master password (12+ characters and minimum strength enforced); a lost master password **or lost key
file** (no recovery, by design). Python cannot reliably erase secrets from memory.
**Limits:**
- Keep each key file somewhere other than the vault folder (USB stick, another device). Whoever has password + key file + vault file can open the vault.
- The alarm is a deterrent and a detector, not a lock: real protection is the encryption. The siren needs working speakers; an attacker who simply switches off the computer or kills the process silences it (the vault stays encrypted).
- Files: the number and sizes of the encrypted blobs in `files/` are visible on disk (names and contents are not).
- A downloaded file is a normal, unencrypted copy: delete it when done.
- Deniability still weakens if the attacker watches the file for a long time and sees its size grow (slots double when full), or already knows the feature exists (open source).
- Backup is a zip (vault + encrypted files + signature); restore it from the home page. A signature proves the files are unchanged since signing, not that you trust the signer: check the fingerprint.
- Phishing checks are offline heuristics; the security score and crack-time numbers are estimates.
- For production use, rely on audited libraries and a security review.
