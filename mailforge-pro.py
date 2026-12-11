#!/usr/bin/env python3
"""
MailForge Pro
=============
Copyright (c) 2026 Tetra Technology. Licensed under the Apache License, Version 2.0.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0
Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.

A Windows / macOS / Linux desktop bulk-mailer that sends through
YOUR OWN SMTP servers, enforcing each provider's OFFICIAL send limits.

Features
--------
- Unlimited SMTP servers (add as many as you own) with rotation,
  connection tester and a live test-email sender
- Provider auto-detection: adding a server fills in its official
  daily cap, per-minute cap and max recipients per message
- Hard limit enforcement: a server is skipped once it reaches its
  cap for the calendar day, the sender rotates to the next
  server, and a campaign auto-pauses when the whole pool is capped
- Unlimited contact lists: import TXT / CSV, de-duplicate, validate,
  blacklist suppression and country / domain (TLD) filtering
- Templates with personalisation: {name} {email} {company} {city}
  {country} plus any CSV column, plain-text or HTML, spintax {a|b|c}
- Campaigns: multiple saved campaigns, custom delay, optional
  batch pause (pause after every N sends), live progress,
  pause / resume / stop, full send log
- Reports: export results to CSV (opens in Excel)
- Everything is stored locally in mailforge_data.json next to this file

Requirements: Python 3.9+ only. No pip installs - stdlib only
(tkinter, smtplib, ssl, csv, json, threading).

SECURITY NOTE: on Windows, server passwords are encrypted with
Windows DPAPI and stored as DPAPI: values in mailforge_data.json.
On macOS / Linux they are stored in plain text (no encryption -
see the warning in the SMTP tab). Keep that file private, never
share or upload it, and prefer App Passwords over main passwords.

Run:  python mailforge-pro.py
      (on Windows: double-click, or `py mailforge-pro.py`)

IMPORTANT - about "unlimited"
-----------------------------
The app itself puts no artificial cap on servers, lists or
campaigns. Real sending is capped by YOUR provider (Gmail,
Outlook, Amazon SES, ...). This app enforces those official caps
so your accounts do not get blocked. If your provider approves a
higher quota for you, override the cap per-server in the editor.
"""
import base64
import copy
import csv
import html as _html
import json
import os
import random
import re
import smtplib
import ssl
import sys
import threading
import time
from datetime import date, datetime
from email.message import EmailMessage
from email.utils import formataddr
try:
    import tkinter as tk
    from tkinter import filedialog, messagebox, simpledialog, ttk
except Exception:  # headless test/CI environments without Tk
    tk = None
    filedialog = messagebox = simpledialog = ttk = None

APP_NAME = "MailForge Pro"
APP_COPYRIGHT = "Copyright (c) 2026 Tetra Technology. Licensed under the Apache License, Version 2.0."
APP_OWNER = "Tetra Technology"
APP_VERSION = "1.4.0"  # v1.4: safety fixes, send-engine integrity, data safety/import, visual overhaul, first tests
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_FILE = os.path.join(BASE_DIR, "mailforge_data.json")
LEGACY_DATA_FILE = os.path.join(BASE_DIR, "atlas_data.json")  # pre-rename name, migrated on load (T1)
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]{2,}$")

# ------------------------------------------------------------------
# Password protection (v1.3)
# On Windows, SMTP passwords are encrypted with DPAPI
# (CryptProtectData) via ctypes and stored as "DPAPI:<base64>".
# DPAPI keys are tied to the Windows user account, so the value
# only decrypts on the same PC / user. On non-Windows, or if DPAPI
# is unavailable, passwords stay in plain text and the in-app
# warning applies. Nothing here ever raises on DPAPI failure.
# ------------------------------------------------------------------
def _dpapi_available():
    return os.name == "nt"

def dpapi_encrypt(plain):
    """Encrypt with Windows DPAPI. Returns 'DPAPI:<b64>' or None."""
    if not plain or not _dpapi_available():
        return None
    try:
        import ctypes
        from ctypes import wintypes
        crypt32 = ctypes.windll.crypt32
        kernel32 = ctypes.windll.kernel32
        class DATA_BLOB(ctypes.Structure):
            _fields_ = [("cbData", wintypes.DWORD), ("pbData", wintypes.LPBYTE)]
        data_in = plain.encode("utf-8")
        blob_in = DATA_BLOB(len(data_in), ctypes.cast(ctypes.create_string_buffer(data_in, len(data_in)), wintypes.LPBYTE))
        blob_out = DATA_BLOB()
        ok = crypt32.CryptProtectData(ctypes.byref(blob_in), None, None, None, None, 0x01, ctypes.byref(blob_out))
        if not ok:
            return None
        try:
            raw = ctypes.string_at(blob_out.pbData, blob_out.cbData)
            return "DPAPI:" + base64.b64encode(raw).decode("ascii")
        finally:
            kernel32.LocalFree(blob_out.pbData)
    except Exception:
        return None

def dpapi_decrypt(value):
    """Decrypt a 'DPAPI:<b64>' value. Returns plain text or None."""
    if not value or not str(value).startswith("DPAPI:"):
        return None
    if not _dpapi_available():
        return None
    try:
        import ctypes
        from ctypes import wintypes
        raw = base64.b64decode(str(value)[6:])
        crypt32 = ctypes.windll.crypt32
        kernel32 = ctypes.windll.kernel32
        class DATA_BLOB(ctypes.Structure):
            _fields_ = [("cbData", wintypes.DWORD), ("pbData", wintypes.LPBYTE)]
        blob_in = DATA_BLOB(len(raw), ctypes.cast(ctypes.create_string_buffer(raw, len(raw)), wintypes.LPBYTE))
        blob_out = DATA_BLOB()
        ok = crypt32.CryptUnprotectData(ctypes.byref(blob_in), None, None, None, None, 0x01, ctypes.byref(blob_out))
        if not ok:
            return None
        try:
            return ctypes.string_at(blob_out.pbData, blob_out.cbData).decode("utf-8")
        finally:
            kernel32.LocalFree(blob_out.pbData)
    except Exception:
        return None

def resolve_password(server):
    """Return the usable password for a server dict: decrypt DPAPI
    values, pass plain-text values through unchanged."""
    pw = server.get("password", "") or ""
    if str(pw).startswith("DPAPI:"):
        dec = dpapi_decrypt(pw)
        return dec if dec is not None else ""
    return pw

def encrypt_password_for_storage(plain):
    """DPAPI-encrypt on Windows; otherwise return plain unchanged."""
    if not plain:
        return plain
    enc = dpapi_encrypt(plain)
    return enc if enc is not None else plain


# ------------------------------------------------------------------
# OFFICIAL PROVIDER SEND LIMITS
# daily = messages/recipients per day (None = no fixed published cap,
#         set your approved quota on the server)
# per_minute = sending rate cap or None
# per_message = max recipients in a single message or None
# ------------------------------------------------------------------
PROVIDERS = [
 dict(name="Gmail (free)", match=["gmail", "googlemail"],
      daily=500, per_minute=None, per_message=500,
      notes="Free Gmail: 500 emails / day."),
 dict(name="Google Workspace", match=["workspace"],
      daily=2000, per_minute=None, per_message=2000,
      notes="Workspace accounts: 2,000 / day (trial: 500 / day)."),
 dict(name="Google Workspace (trial)", match=[],
      daily=500, per_minute=None, per_message=500,
      notes="Workspace trial accounts are capped at 500 / day."),
 dict(name="Outlook.com", match=["outlook.com", "hotmail", "live.com"],
      daily=5000, per_minute=None, per_message=None,
      notes="Outlook.com: 5,000 recipients / day."),
 dict(name="Microsoft 365 / Outlook", match=["office365", "outlook"],
      daily=10000, per_minute=30, per_message=500,
      notes="10,000 recipients / day and 30 messages / minute per mailbox."),
 dict(name="Amazon SES (sandbox)", match=[],
      daily=200, per_minute=60, per_message=50,
      notes="Sandbox: 200 / day at 1 / second, 50 recipients / message."),
 dict(name="Amazon SES (production)", match=["amazonaws.com"],
      daily=None, per_minute=None, per_message=50,
      notes="Production quota is per-account - enter your approved quota."),
 dict(name="SendGrid (free trial)", match=[],
      daily=100, per_minute=None, per_message=None,
      notes="Free trial: 100 / day for 60 days."),
 dict(name="SendGrid", match=["sendgrid"],
      daily=None, per_minute=None, per_message=None,
      notes="Paid plans vary - enter the daily cap of your plan."),
 dict(name="Mailgun (free)", match=[],
      daily=100, per_minute=None, per_message=None,
      notes="Free plan: 100 / day."),
 dict(name="Mailgun", match=["mailgun"],
      daily=None, per_minute=None, per_message=None,
      notes="Paid plans vary - enter the daily cap of your plan."),
 dict(name="SMTP2GO (free)", match=["smtp2go"],
      daily=200, per_minute=None, per_message=None, monthly=1000,
      notes="Free: 200 / day, 1,000 / month."),
 dict(name="Yahoo Mail", match=["yahoo"],
      daily=None, per_minute=None, per_message=None,
      notes="No fixed daily cap published; hourly limits are reputation-based."),
 dict(name="Zoho Mail", match=["zoho"],
      daily=None, per_minute=None, per_message=None,
      notes="No single fixed daily cap published; limits vary by plan."),
 dict(name="Custom / Own server", match=[],
      daily=None, per_minute=None, per_message=None,
      notes="Your own server - set any cap you want, or leave blank."),
]

def detect_provider(host="", username=""):
    """Host-primary provider detection (T14): a username containing
    e.g. 'outlook' on a custom host must not mis-detect. The
    username is consulted only via its domain part, and only when
    the host matched nothing. Trial/free tiers are picker-only."""
    def best_in(text):
        best, best_len = None, -1
        for p in PROVIDERS:
            for m in p["match"]:
                if m and m in text and len(m) > best_len:
                    best, best_len = p, len(m)
        return best
    found = best_in((host or "").lower())
    if found:
        return found
    domain = (username or "").lower().rsplit("@", 1)[-1]
    return best_in(domain) or PROVIDERS[-1]

def spin(text):
    """Expand spintax {a|b|c} (one level, repeatable)."""
    def repl(m):
        return random.choice(m.group(1).split("|"))
    prev = None
    while prev != text:
        prev = text
        text = re.sub(r"\{([^{}]*\|[^{}]*)\}", repl, text)
    return text

def find_unknown_placeholders(text, contact):
    """Placeholders not a contact field, checked BEFORE spintax so
    an unknown inside any spintax branch is reported (T16).
    Placeholder names match contact fields case-insensitively."""
    expanded = text or ""
    for _ in range(10):  # unfold {a|b} into "a b" so branches are checked
        new = re.sub(r"\{([^{}]*\|[^{}]*)\}",
                     lambda m: m.group(1).replace("|", " "), expanded)
        if new == expanded:
            break
        expanded = new
    known = {str(k).lower() for k in (contact or {}).keys()}
    found = re.findall(r"\{([a-zA-Z0-9_]+)\}", expanded)
    return sorted({f for f in found if f.lower() not in known})

def personalise(text, contact, escape_html=False):
    """Single-pass personalisation (T16): substituted values are
    never re-scanned, so a value containing {company} stays literal.
    Unknown placeholders are left visible. With escape_html, values
    are HTML-escaped (T18) while the template markup is untouched."""
    lookup = {str(k).lower(): str(v or "")
              for k, v in (contact or {}).items()}
    def repl(m):
        key = m.group(1).lower()
        if key not in lookup:
            return m.group(0)
        value = lookup[key]
        return _html.escape(value, quote=True) if escape_html else value
    return re.sub(r"\{([a-zA-Z0-9_]+)\}", repl, spin(text or ""))

def html_to_text(markup):
    """Derive a readable plain-text part from an HTML body (T18)."""
    text = re.sub(r"(?is)<(script|style).*?>.*?</\1>", "", markup or "")
    text = re.sub(r"(?i)<br\s*/?>", "\n", text)
    text = re.sub(r"(?i)</(p|div|li|tr|h[1-6])>", "\n\n", text)
    text = re.sub(r"(?s)<[^>]+>", "", text)
    text = _html.unescape(text)
    return re.sub(r"\n{3,}", "\n\n", text).strip()

def validate_email_address(value, label="Email address"):
    """Return the cleaned address or raise ValueError (T17)."""
    addr = str(value or "").strip()
    if not EMAIL_RE.match(addr):
        raise ValueError(f"{label} {addr!r} is not a valid email address.")
    return addr

# ------------------------------------------------------------------
# Local storage
# ------------------------------------------------------------------
SCHEMA_VERSION = 2

def empty_data():
    return dict(schema_version=SCHEMA_VERSION,
                servers=[], lists=[], templates=[], campaigns=[],
                blacklist=[], log=[], daily_counts={}, monthly_counts={},
                campaign_progress={}, onboarding=dict(tested=False,
                test_sent=False), settings=dict(
                    delay_seconds=5, skip_blacklist=True,
                    theme="Light"))
                # NOTE (v1.2, Group 4): batch_size / batch_pause /
                # verify_before_send were stored but never enforced and
                # had no UI, so they were removed. Batch pause is now
                # a visible per-campaign field (off by default), and
                # format/blacklist validation runs on every send.

def validate_data(loaded):
    """Validate/normalise a loaded data dict (T12). Returns
    (normalised_data, error_string). error is '' when usable.
    Unknown extra keys are kept for forward compatibility."""
    if not isinstance(loaded, dict):
        return None, "top level is not a JSON object"
    base = empty_data()
    for key in ("servers", "lists", "templates", "campaigns", "log"):
        value = loaded.get(key, [])
        if not isinstance(value, list) or not all(
                isinstance(x, dict) for x in value):
            return None, f"'{key}' must be a list of objects"
        base[key] = value
    blacklist = loaded.get("blacklist", [])
    if not isinstance(blacklist, list) or not all(
            isinstance(x, str) for x in blacklist):
        return None, "'blacklist' must be a list of email addresses"
    base["blacklist"] = blacklist
    for key in ("daily_counts", "monthly_counts", "campaign_progress"):
        value = loaded.get(key) or {}
        if not isinstance(value, dict):
            return None, f"'{key}' must be an object"
        base[key] = value
    for key in ("settings", "onboarding"):
        value = loaded.get(key) or {}
        if not isinstance(value, dict):
            return None, f"'{key}' must be an object"
        base[key] = {**empty_data()[key], **value}
    for srv in base["servers"]:
        for key in ("daily_limit", "per_minute", "monthly_limit", "port"):
            value = srv.get(key)
            if value is not None and value != "":
                try:
                    srv[key] = int(value)
                except (TypeError, ValueError):
                    return None, f"server '{key}' must be a number"
        sec = str(srv.get("security") or "STARTTLS").strip().upper()
        if sec not in ("STARTTLS", "SSL", "NONE"):
            return None, f"server security {srv.get('security')!r} is not recognised"
        srv["security"] = "None" if sec == "NONE" else sec
    theme = str(base["settings"].get("theme", "Light")).strip().lower()
    base["settings"]["theme"] = "Dark" if theme == "dark" else "Light"
    for key, value in loaded.items():
        base.setdefault(key, value)
    base["schema_version"] = SCHEMA_VERSION
    return base, ""

def acquire_single_instance(lock_path=None):
    """Hold an OS file lock so two instances cannot clobber the
    data file / double-spend caps (T13). Returns the open handle
    to keep for the process lifetime, or None if already running.
    Best-effort: if locking is unavailable, returns a handle."""
    path = lock_path or (DATA_FILE + ".lock")
    try:
        handle = open(path, "a+")
    except Exception:
        return None
    try:
        if os.name == "nt":
            import msvcrt
            handle.seek(0)
            msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl
            fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except Exception:
        try:
            handle.close()
        except Exception:
            pass
        return None
    return handle

class Store:
    def __init__(self):
        self.data = empty_data()
        self.load_warning = ""
        self.save_error = ""
        self.dpapi_warning = ""
        self._save_lock = threading.RLock()
        self._today_cache = {}
        self.load()
    def load(self):
        # v1.3 migration: if mailforge_data.json is missing but the
        # old atlas_data.json exists in the same folder, load the old
        # file and save it as mailforge_data.json. Old file is kept.
        self._migrated_from_legacy = False
        src_file = DATA_FILE
        if not os.path.exists(DATA_FILE) and os.path.exists(LEGACY_DATA_FILE):
            src_file = LEGACY_DATA_FILE
            self._migrated_from_legacy = True
        if not os.path.exists(src_file):
            return
        try:
            with open(src_file, encoding="utf-8") as f:
                loaded = json.load(f)
            _normalised, _err = validate_data(loaded)
            if _err:
                raise ValueError(f"invalid data file: {_err}")
            loaded = _normalised
        except Exception:
            # Corrupt main file: try the backup instead of wiping
            # everything, and keep the corrupt file for inspection.
            bak = src_file + ".bak"
            try:
                with open(bak, encoding="utf-8") as f:
                    loaded = json.load(f)
                _normalised, _err = validate_data(loaded)
                if _err:
                    raise ValueError(f"invalid backup: {_err}")
                loaded = _normalised
                self.load_warning = ("mailforge_data.json was corrupt, "
                                     "restored from mailforge_data.json.bak")
            except Exception:
                stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
                corrupt = src_file + f".corrupt-{stamp}"
                try:
                    os.replace(src_file, corrupt)
                except Exception:
                    pass
                self.data = empty_data()
                self.load_warning = ("mailforge_data.json was corrupt and "
                                     f"could not be restored; kept as {corrupt}")
                return
        self.data = loaded  # already validated + normalised (T12)
        self._today_cache = {}
        if getattr(self, "_migrated_from_legacy", False):
            self.load_warning = ("Loaded your old atlas_data.json and "
                                 "saved it as mailforge_data.json. "
                                 "The old file was kept.")
            # Save as the new name (passwords DPAPI-encrypted on Windows).
            self.save()
    def save(self):
        """Atomic, locked save (T13). Returns True on success;
        failures set self.save_error instead of being swallowed.
        On Windows plain passwords migrate to DPAPI; an encrypt
        failure sets self.dpapi_warning (T20) — never silent."""
        with self._save_lock:
            self.dpapi_warning = ""
            if _dpapi_available():
                for srv in self.data.get("servers", []):
                    pw = srv.get("password", "") or ""
                    if pw and not str(pw).startswith("DPAPI:"):
                        enc = dpapi_encrypt(pw)
                        if enc:
                            srv["password"] = enc
                        else:
                            self.dpapi_warning = (
                                "Windows DPAPI encryption failed for "
                                f"server '{srv.get('name','')}' — its "
                                "password is stored in PLAIN TEXT. "
                                "Keep mailforge_data.json private.")
            self.data["schema_version"] = SCHEMA_VERSION
            snapshot = copy.deepcopy(self.data)
            tmp = f"{DATA_FILE}.{os.getpid()}.{threading.get_ident()}.tmp"
            bak = DATA_FILE + ".bak"
            try:
                with open(tmp, "w", encoding="utf-8") as f:
                    if os.name != "nt":
                        try:
                            os.chmod(tmp, 0o600)
                        except Exception:
                            pass
                    json.dump(snapshot, f, indent=1, ensure_ascii=False)
                    f.flush()
                    os.fsync(f.fileno())
                if os.path.exists(DATA_FILE):
                    try:
                        import shutil
                        shutil.copyfile(DATA_FILE, bak)
                    except Exception:
                        pass
                os.replace(tmp, DATA_FILE)
                try:
                    if os.name != "nt":
                        os.chmod(DATA_FILE, 0o600)
                        if os.path.exists(bak):
                            os.chmod(bak, 0o600)
                except Exception:
                    pass
                self.save_error = ""
                return True
            except Exception as e:
                self.save_error = f"Could not save data: {e}"
                print(self.save_error)
                try:
                    if os.path.exists(tmp):
                        os.remove(tmp)
                except Exception:
                    pass
                return False
    # -- daily usage -------------------------------------------------
    # Daily counts live in a separate daily_counts dict, keyed by the
    # server's host+username (not its generated id), so neither
    # clearing the log nor deleting and re-adding a server resets them.
    def _counter_key(self, server):
        host = str(server.get("host", "")).strip().lower()
        user = str(server.get("username", "")).strip().lower()
        if host or user:
            return f"{host}|{user}"
        return str(server.get("id", ""))
    def record_sent(self, server):
        if not server:
            return
        today = date.today().isoformat()
        day = self.data.setdefault("daily_counts", {}).setdefault(today, {})
        key = self._counter_key(server)
        day[key] = int(day.get(key, 0)) + 1
        month = self.data.setdefault("monthly_counts", {}).setdefault(
            today[:7], {})
        month[key] = int(month.get(key, 0)) + 1
        # Group 2: keep the cached daily count in step, so
        # sent_today() never needs to re-scan the log.
        ck = (today, key)
        if ck in self._today_cache:
            self._today_cache[ck] = int(self._today_cache[ck]) + 1
    def sent_today(self, server):
        # server may be a dict (new callers) or an id string (legacy).
        if isinstance(server, dict):
            server_id = server.get("id")
            key = self._counter_key(server)
        else:
            server_id = server
            key = str(server)
        today = date.today().isoformat()
        # Group 2: cache the (expensive) log scan per server per day.
        # The cache is filled on first use, bumped by record_sent(),
        # and cleared on load(). Clearing the log does not clear the
        # cache, so counts survive a cleared log by design.
        ck = (today, key)
        if ck in self._today_cache:
            return int(self._today_cache[ck])
        counted = int(self.data.get("daily_counts", {}).get(today, {}).get(key, 0))
        log_count = sum(1 for r in self.data["log"]
                        if r.get("server_id") == server_id
                        and r.get("status") == "sent"
                        and str(r.get("time", "")).startswith(today))
        # max(): counts survive a cleared log; the log covers data
        # saved before daily_counts existed.
        value = max(counted, log_count)
        self._today_cache[ck] = value
        return value
    def remaining(self, server):
        cap = server.get("daily_limit")
        if cap is None or cap == "":
            return None  # no fixed cap set
        try:
            cap = int(cap)
        except (TypeError, ValueError):
            return 0  # unreadable cap: block rather than uncap (T8)
        if cap <= 0:
            return 0  # 0 means blocked, never unlimited (T8)
        left = max(0, cap - self.sent_today(server))
        monthly = server.get("monthly_limit")
        if monthly is None and "smtp2go" in str(
                server.get("provider", "")).lower():
            monthly = 1000  # SMTP2GO free tier (T23)
        if monthly:
            month_left = max(0, int(monthly) - self.sent_this_month(server))
            left = min(left, month_left)
        return left
    def sent_this_month(self, server):
        key = self._counter_key(server) if isinstance(server, dict) else str(server)
        return int(self.data.get("monthly_counts", {})
                   .get(date.today().isoformat()[:7], {}).get(key, 0))
    def migrate_counter_key(self, old_server, new_server):
        """Carry today/month counts across a host/username edit so
        editing a server cannot reset its cap (T7)."""
        old_key = self._counter_key(old_server)
        new_key = self._counter_key(new_server)
        if old_key == new_key:
            return
        for store_key, period in (("daily_counts", date.today().isoformat()),
                                  ("monthly_counts", date.today().isoformat()[:7])):
            bucket = self.data.get(store_key, {}).get(period, {})
            if old_key in bucket:
                bucket[new_key] = int(bucket.get(new_key, 0)) + int(bucket.pop(old_key))
        self._today_cache.clear()

# ------------------------------------------------------------------
# Real SMTP sending
# ------------------------------------------------------------------
def smtp_connect(server):
    """Open (and log in to) an SMTP server.

    Group 3: "None" security must NOT log in over plain SMTP.
    A username + "None" raises unless the user explicitly
    confirmed plain-text login in ServerDialog (allow_plain_login).
    With no username, a plain connection without login is allowed
    (some local / no-auth servers), but no password is ever sent.
    """
    host, port = server["host"], int(server.get("port") or 587)
    security = str(server.get("security") or "STARTTLS").strip().upper()
    if security not in ("STARTTLS", "SSL", "NONE"):
        # T3: never fall through to a cleartext login on a typo or
        # hand-edited/restored value.
        raise ValueError(
            f"Unknown SMTP security {server.get('security')!r}. "
            "Use STARTTLS (port 587), SSL (port 465) or None.")
    # Refuse BEFORE opening any connection: no point connecting
    # to a server we will not log in to.
    if (security == "NONE" and server.get("username")
            and not server.get("allow_plain_login")):
        raise ValueError(
            "Plain SMTP login refused: this server uses security "
            "'None', so your password would travel unencrypted. "
            "Choose STARTTLS (port 587) or SSL (port 465) instead.")
    ctx = ssl.create_default_context()
    if security == "SSL":
        conn = smtplib.SMTP_SSL(host, port, timeout=30, context=ctx)
    elif security == "NONE":
        conn = smtplib.SMTP(host, port, timeout=30)
        conn.ehlo()
    else:
        conn = smtplib.SMTP(host, port, timeout=30)
        conn.ehlo()
        if security == "STARTTLS":
            conn.starttls(context=ctx)
            conn.ehlo()
    if server.get("username"):
        conn.login(server["username"], resolve_password(server))
    return conn

def _smtp_code(err):
    """SMTP reply code from the exception itself, never scraped from
    message text (T10: a port/date/address fragment must not be
    mistaken for a reply code)."""
    code = getattr(err, "smtp_code", None)
    if isinstance(code, int):
        return code
    if isinstance(err, smtplib.SMTPRecipientsRefused) and err.recipients:
        codes = [v[0] for v in err.recipients.values()
                 if isinstance(v, (tuple, list)) and v]
        return codes[0] if codes else None
    return None

def _friendly_error(err):
    """Map a raw SMTP error to a short, actionable message (T10:
    classified by exception type / smtp_code, not substrings)."""
    code = _smtp_code(err)
    if code == 535 or isinstance(err, smtplib.SMTPAuthenticationError):
        return ("Wrong password / App Password (535). Use an App "
                "Password, not your normal password, and check for "
                "extra spaces.")
    if code in (550, 551, 553):
        return f"Mailbox not found / rejected by the server ({code})."
    if code is not None and 400 <= code < 500:
        return (f"Temporary server failure ({code}). This is retried "
                "automatically a few times before it is marked failed.")
    if code is not None and code >= 500:
        return f"Server refused the message ({code}): {err}"
    if isinstance(err, (TimeoutError,)) or "timed out" in str(err).lower():
        return "Connection timed out — check host, port and firewall."
    if isinstance(err, (ConnectionRefusedError,)):
        return "Could not reach the server — check host and port."
    if isinstance(err, smtplib.SMTPServerDisconnected):
        return "Server closed the connection (idle timeout or drop)."
    return str(err)

def _is_disconnect_error(err):
    return isinstance(err, (smtplib.SMTPServerDisconnected,
                            ConnectionResetError, BrokenPipeError,
                            ConnectionAbortedError))

def _is_transient_error(err):
    """True for failures worth retrying: SMTP 4xx, disconnects,
    timeouts and temporary network errors. 5xx is permanent (T9/T10)."""
    code = _smtp_code(err)
    if code is not None:
        return 400 <= code < 500
    if _is_disconnect_error(err):
        return True
    if isinstance(err, (TimeoutError, ConnectionError, OSError)):
        return not isinstance(err, ConnectionRefusedError)
    low = str(err).lower()
    return any(m in low for m in ("temporarily", "try again",
                                  "rate limit", "too many"))

def _close_conn(conn):
    try:
        conn.quit()
    except Exception:
        try:
            conn.close()
        except Exception:
            pass

def send_via_cached(server, contact, template, conns, reply_to=None):
    """Group 2: reuse one SMTP connection per server per campaign.
    conns maps server id -> open connection. On failure the cached
    connection is closed and dropped, so the next attempt reconnects.
    Returns (True, "") or raises the original exception."""
    key = server.get("id") or server.get("host")
    conn = conns.get(key)
    if conn is None:
        conn = smtp_connect(server)
        conns[key] = conn
    try:
        conn.send_message(build_message(server, contact, template, reply_to=reply_to))
    except Exception:
        _close_conn(conn)
        conns.pop(key, None)
        raise
    return True, ""

def send_with_retry(server, contact, template, conns, stop_check=None, max_attempts=3, reply_to=None):
    """Group 3: retry transient failures 2-3x with backoff.
    Returns (ok, friendly_error_or_"", attempts). Permanent (5xx)
    failures fail immediately; transient ones sleep 2s then 5s
    (interruptible via stop_check) before retrying."""
    last_err = ""
    for attempt in range(1, max_attempts + 1):
        try:
            send_via_cached(server, contact, template, conns, reply_to=reply_to)
            return True, "", attempt
        except Exception as e:
            last_err = _friendly_error(e)
            # T9: a stale cached connection dropped by the server is
            # retried once on a fresh connection (send_via_cached has
            # already dropped it), instead of failing that recipient.
            if attempt >= max_attempts or not _is_transient_error(e):
                return False, last_err, attempt
            wait = 2.0 if attempt == 1 else 5.0
            end = time.time() + wait
            while time.time() < end:
                if stop_check and stop_check():
                    return False, last_err + " (stopped during retry wait)", attempt
                time.sleep(0.2)
    return False, last_err, max_attempts

def capacity_plan(need, remaining_today, full_daily_cap, delay=0,
                  per_minute_total=None, batch_size=0, batch_pause=0):
    """Honest capacity maths (T15). Returns (days, eta_minutes):
    days counts today plus full-cap days for the overflow, ETA uses
    the slowest of delay / aggregate per-minute rate, plus batch
    pauses. days is None when there is no capped capacity at all."""
    need = max(0, int(need))
    if need == 0:
        return 0, 0.0
    if remaining_today is not None and need <= remaining_today:
        days = 1
    elif full_daily_cap:
        overflow = need - max(0, int(remaining_today or 0))
        days = 1 + -(-overflow // int(full_daily_cap))
    else:
        days = None
    per_msg = max(0.0, float(delay or 0))
    if per_minute_total:
        per_msg = max(per_msg, 60.0 / float(per_minute_total))
    eta = need * per_msg / 60.0
    if batch_size and batch_pause:
        eta += ((need - 1) // int(batch_size)) * float(batch_pause) / 60.0
    return days, eta

def progress_key(name, list_name="", template_name=""):
    """Resume identity (T5): campaign name + list + template, so
    reusing a name with a different list never skips people."""
    return "|".join(str(x or "").strip().lower()
                    for x in (name, list_name, template_name))

_CONTACT_FIELDS = ("email", "name", "company", "city", "country")

def parse_contacts(raw):
    """Parse imported contacts transactionally (T11): returns
    (contacts, skipped_count, encoding_note). Handles headered and
    headerless CSV, comma/semicolon/tab delimiters, duplicate
    headers, and non-UTF-8 files (cp1252 fallback, reported).
    Nothing is mutated here — the caller commits on success."""
    if isinstance(raw, bytes):
        try:
            text, note = raw.decode("utf-8-sig"), ""
        except UnicodeDecodeError:
            text = raw.decode("cp1252", errors="replace")
            note = "File was not UTF-8; decoded as Windows-1252."
    else:
        text, note = raw, ""
    lines = [ln for ln in text.splitlines() if ln.strip()]
    if not lines:
        return [], 0, note
    sample = "\n".join(lines[:20])
    delimiter = ","
    for cand in ("\t", ";", ","):
        if cand in sample:
            delimiter = cand
            break
    rows = list(csv.reader(lines, delimiter=delimiter))
    first = [c.strip().lower() for c in rows[0]]
    header_words = {"email", "e-mail", "mail", "name", "company",
                    "city", "country", "first name", "last name"}
    has_header = bool(set(first) & header_words) or not any(
        "@" in c for c in first)
    if has_header:
        headers, data_rows = [], rows[1:]
        seen = {}
        for h in first:
            h = h or "column"
            seen[h] = seen.get(h, 0) + 1
            headers.append(h if seen[h] == 1 else f"{h}_{seen[h]}")
    else:
        headers, data_rows = list(_CONTACT_FIELDS), rows
    contacts, skipped, seen_emails = [], 0, set()
    for row in data_rows:
        low = {}
        for i, value in enumerate(row):
            key = headers[i] if i < len(headers) else f"column_{i+1}"
            low[key] = (value or "").strip()
        email = (low.get("email") or low.get("e-mail") or low.get("mail")
                 or next((v for v in low.values() if "@" in v), "")).lower()
        if not EMAIL_RE.match(email) or email in seen_emails:
            skipped += 1
            continue
        contact = dict(email=email,
                       name=low.get("name") or email.split("@")[0],
                       company=low.get("company", ""),
                       city=low.get("city", ""),
                       country=low.get("country", ""))
        for k, v in low.items():
            if v:
                contact[k] = v
        contact["email"] = email
        if not contact.get("name"):
            contact["name"] = email.split("@")[0]
        seen_emails.add(email)
        contacts.append(contact)
    return contacts, skipped, note

def csv_safe_cell(value):
    """Neutralise spreadsheet formula injection in exported CSV (T19)."""
    text = "" if value is None else str(value)
    if text.lstrip()[:1] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + text
    return text

def build_message(server, contact, template, reply_to=None):
    msg = EmailMessage()
    from_email = validate_email_address(
        server.get("from_email") or server.get("username", ""),
        "From email")
    to_email = validate_email_address(contact.get("email", ""), "Recipient")
    # T17: strip CR/LF from personalised header values so a contact
    # field can never break (or inject into) a header.
    def header_safe(value):
        return re.sub(r"[\r\n]+", " ", str(value or "")).strip()
    from_name = header_safe(personalise(server.get("from_name", ""), contact)) or from_email
    msg["From"] = formataddr((from_name, from_email))
    msg["To"] = to_email
    rt_raw = (reply_to or (template or {}).get("reply_to") or from_email or "").strip()
    if rt_raw:
        msg["Reply-To"] = validate_email_address(rt_raw, "Reply-To")
    msg["List-Unsubscribe"] = f"<mailto:{from_email}>"
    msg["Subject"] = header_safe(personalise(template.get("subject", ""), contact))
    if (template.get("format") or "Plain text") == "HTML":
        # T18: contact values escaped inside HTML; real text part.
        body_html = personalise(template.get("body", ""), contact,
                                escape_html=True)
        msg.set_content(html_to_text(body_html) or
                        "This message requires an HTML mail reader.")
        msg.add_alternative(body_html, subtype="html")
    else:
        msg.set_content(personalise(template.get("body", ""), contact))
    return msg

def send_one(server, contact, template, reply_to=None):
    """Send one real email. Returns (True,'') or (False, error)."""
    conn = smtp_connect(server)
    try:
        conn.send_message(build_message(server, contact, template, reply_to=reply_to))
    finally:
        try:
            conn.quit()
        except Exception:
            pass
    return True, ""

def test_server(server):
    conn = smtp_connect(server)
    try:
        conn.noop()
    finally:
        try:
            conn.quit()
        except Exception:
            pass
    return True

# ------------------------------------------------------------------
# Main window
# ------------------------------------------------------------------
class App(tk.Tk if tk is not None else object):
    def __init__(self):
        super().__init__()
        self.title(f"{APP_NAME}  v{APP_VERSION}")
        self.geometry("1080x720")
        self.minsize(900, 600)
        self.store = Store()
        self._text_widgets = []
        self._trees = []
        self._wrap_labels = []
        self._state_buttons = {}
        self._apply_theme()
        self._set_icon()
        self.send_thread = None
        self.send_state = dict(running=False, paused=False, stop=False)
        self._pending_saves = 0
        self._last_flush = time.time()  # T4: flush at least every ~5s
        self._last_ui_refresh = 0.0
        self._build_ui()
        self.refresh_all()
        self.protocol("WM_DELETE_WINDOW", self._on_close)

    def _on_close(self):
        # T4: never lose log/cap/progress by closing mid-campaign.
        if self.send_state.get("running"):
            if not messagebox.askyesno(
                    APP_NAME, "A campaign is still sending. Stop it and "
                    "close? Progress is saved, so you can resume later."):
                return
            self.send_state["stop"] = True
        self._flush_save(force=True)
        self.destroy()

    def _guard_not_sending(self, action):
        """Block data mutations while a campaign runs (T12)."""
        if self.send_state.get("running"):
            messagebox.showinfo(
                APP_NAME, f"Stop the running campaign before you {action}.")
            return False
        return True

    def _surface_save_problems(self):
        for attr in ("save_error", "dpapi_warning"):
            msg = getattr(self.store, attr, "")
            if msg and getattr(self, "_warned_" + attr, "") != msg:
                setattr(self, "_warned_" + attr, msg)
                messagebox.showwarning(APP_NAME, msg)

    def _build_ui(self):
        top = ttk.Frame(self, padding=10)
        top.pack(fill="x")
        ttk.Label(top, text=APP_NAME, font=("TkDefaultFont", 16, "bold")).pack(side="left")
        ttk.Label(top, text="  Sends through your own SMTP servers - "
                  "official provider limits enforced").pack(side="left")
        menubar = tk.Menu(self)
        self._menubar = menubar
        help_menu = tk.Menu(menubar, tearoff=0)
        self._help_menu = help_menu
        self._apply_theme()
        help_menu.add_command(label="About MailForge Pro", command=self._show_about)
        menubar.add_cascade(label="Help", menu=help_menu, underline=0)
        self.config(menu=menubar)
        self.nb = ttk.Notebook(self)
        self.nb.pack(fill="both", expand=True, padx=10, pady=(0, 10))
        self.tab_dash = ttk.Frame(self.nb, padding=10)
        self.tab_smtp = ttk.Frame(self.nb, padding=10)
        self.tab_contacts = ttk.Frame(self.nb, padding=10)
        self.tab_templates = ttk.Frame(self.nb, padding=10)
        self.tab_send = ttk.Frame(self.nb, padding=10)
        self.tab_limits = ttk.Frame(self.nb, padding=10)
        self.tab_black = ttk.Frame(self.nb, padding=10)
        self.tab_reports = ttk.Frame(self.nb, padding=10)
        for tab, label in [
                (self.tab_dash, "Dashboard"), (self.tab_smtp, "SMTP Servers"),
                (self.tab_contacts, "Contacts"), (self.tab_templates, "Templates"),
                (self.tab_send, "Campaigns / Send"),
                (self.tab_limits, "Send Limits"),
                (self.tab_black, "Blacklist"),
                (self.tab_reports, "Reports / Log")]:
            self.nb.add(tab, text=label)
        self._dashboard_tab(); self._smtp_tab(); self._contacts_tab()
        self._templates_tab(); self._send_tab(); self._limits_tab()
        self._blacklist_tab(); self._reports_tab()

    # ---------------- v1.3: theme, About, backup / restore --------
    PALETTES = {
        "Light": dict(bg="#f4f4f5", fg="#18181b", muted="#52525b",
                      surface="#ffffff", field="#ffffff",
                      border="#d4d4d8", accent="#0f766e",
                      accent_fg="#ffffff", danger="#b91c1c",
                      danger_fg="#ffffff", zebra="#f4f4f5",
                      selected="#ccfbf1", selected_fg="#134e4a",
                      warning="#991b1b", ok="#15803d", amber="#b45309",
                      trough="#e4e4e7", tab="#e4e4e7"),
        "Dark": dict(bg="#1c1c1f", fg="#f4f4f5", muted="#a1a1aa",
                     surface="#27272a", field="#27272a",
                     border="#3f3f46", accent="#14b8a6",
                     accent_fg="#04211d", danger="#f87171",
                     danger_fg="#2a0a0a", zebra="#232326",
                     selected="#115e59", selected_fg="#f0fdfa",
                     warning="#fca5a5", ok="#4ade80", amber="#fbbf24",
                     trough="#3f3f46", tab="#27272a"),
    }

    def _apply_theme(self):
        """Complete explicit palette applied in BOTH branches (V1/V2):
        every widget class is configured every time, so dark is
        readable and toggling back to light fully resets."""
        try:
            style = ttk.Style(self)
            style.theme_use("clam")
        except Exception:
            style = ttk.Style(self)
        theme = (self.store.data.get("settings", {}) or {}).get("theme", "Light")
        theme = "Dark" if str(theme).lower() == "dark" else "Light"
        self._theme = theme
        c = self.PALETTES[theme]
        self._palette = c
        try:
            style.configure(".", background=c["bg"], foreground=c["fg"],
                            fieldbackground=c["field"],
                            bordercolor=c["border"], troughcolor=c["trough"],
                            focuscolor=c["accent"])
            for name in ("TFrame", "TLabelframe"):
                style.configure(name, background=c["bg"],
                                foreground=c["fg"], bordercolor=c["border"])
            style.configure("TLabelframe.Label", background=c["bg"],
                            foreground=c["fg"])
            style.configure("TLabel", background=c["bg"], foreground=c["fg"])
            style.configure("Heading.TLabel", background=c["bg"],
                            foreground=c["fg"],
                            font=("TkDefaultFont", 11, "bold"))
            style.configure("Muted.TLabel", background=c["bg"],
                            foreground=c["muted"])
            style.configure("Warning.TLabel", background=c["bg"],
                            foreground=c["warning"],
                            font=("TkDefaultFont", 10, "bold"))
            style.configure("TButton", background=c["surface"],
                            foreground=c["fg"], bordercolor=c["border"],
                            padding=(8, 4))
            style.map("TButton",
                      background=[("active", c["selected"]),
                                  ("disabled", c["bg"])],
                      foreground=[("disabled", c["muted"])])
            style.configure("Primary.TButton", background=c["accent"],
                            foreground=c["accent_fg"],
                            font=("TkDefaultFont", 10, "bold"), padding=(10, 5))
            style.map("Primary.TButton",
                      background=[("active", c["accent"]),
                                  ("disabled", c["trough"])],
                      foreground=[("disabled", c["muted"])])
            style.configure("Danger.TButton", background=c["danger"],
                            foreground=c["danger_fg"], padding=(8, 4))
            style.map("Danger.TButton",
                      background=[("active", c["danger"]),
                                  ("disabled", c["bg"])],
                      foreground=[("disabled", c["muted"])])
            for name in ("TEntry", "TCombobox", "TSpinbox"):
                style.configure(name, fieldbackground=c["field"],
                                foreground=c["fg"], bordercolor=c["border"],
                                insertcolor=c["fg"])
            style.map("TCombobox",
                      fieldbackground=[("readonly", c["field"])],
                      foreground=[("readonly", c["fg"])],
                      selectbackground=[("readonly", c["field"])],
                      selectforeground=[("readonly", c["fg"])])
            style.configure("Treeview", background=c["field"],
                            fieldbackground=c["field"], foreground=c["fg"],
                            bordercolor=c["border"], rowheight=22)
            style.configure("Treeview.Heading", background=c["tab"],
                            foreground=c["fg"], bordercolor=c["border"],
                            font=("TkDefaultFont", 10, "bold"))
            style.map("Treeview",
                      background=[("selected", c["selected"])],
                      foreground=[("selected", c["selected_fg"])])
            style.configure("TNotebook", background=c["bg"],
                            bordercolor=c["border"])
            style.configure("TNotebook.Tab", background=c["tab"],
                            foreground=c["muted"], padding=(10, 5))
            style.map("TNotebook.Tab",
                      background=[("selected", c["bg"])],
                      foreground=[("selected", c["fg"])])
            for suffix, colour in (("", c["accent"]), ("Ok.", c["ok"]),
                                   ("Amber.", c["amber"]),
                                   ("Red.", c["danger"])):
                style.configure(f"{suffix}Horizontal.TProgressbar",
                                background=colour, troughcolor=c["trough"],
                                bordercolor=c["border"])
            style.configure("TScrollbar", background=c["tab"],
                            troughcolor=c["bg"], bordercolor=c["border"],
                            arrowcolor=c["fg"])
            for name in ("TCheckbutton", "TRadiobutton"):
                style.configure(name, background=c["bg"], foreground=c["fg"])
            style.configure("TSeparator", background=c["border"])
            self.configure(background=c["bg"])
            for menu in (getattr(self, "_menubar", None),
                         getattr(self, "_help_menu", None)):
                if menu is not None:
                    try:
                        menu.configure(background=c["bg"],
                                       foreground=c["fg"],
                                       activebackground=c["selected"],
                                       activeforeground=c["selected_fg"])
                    except Exception:
                        pass
            for w in getattr(self, "_text_widgets", []):
                try:
                    w.configure(background=c["field"], foreground=c["fg"],
                                insertbackground=c["fg"],
                                selectbackground=c["selected"],
                                selectforeground=c["selected_fg"],
                                highlightbackground=c["border"],
                                highlightcolor=c["accent"])
                except Exception:
                    pass
            for tree in getattr(self, "_trees", []):
                try:
                    tree.tag_configure("odd", background=c["zebra"])
                    tree.tag_configure("even", background=c["field"])
                    tree.tag_configure("sent", foreground=c["ok"])
                    tree.tag_configure("failed", foreground=c["danger"])
                    tree.tag_configure("skipped", foreground=c["amber"])
                except Exception:
                    pass
        except Exception:
            pass

    def _set_icon(self):
        """Draw a simple envelope icon with stdlib PhotoImage (V13)."""
        try:
            img = tk.PhotoImage(width=32, height=32)
            accent = self._palette["accent"]
            img.put(accent, to=(0, 0, 32, 32))
            img.put("#ffffff", to=(4, 9, 28, 24))
            for i in range(12):
                img.put(accent, to=(4 + i, 9 + i // 2, 5 + i, 10 + i // 2))
                img.put(accent, to=(27 - i, 9 + i // 2, 28 - i, 10 + i // 2))
            self._icon = img
            self.iconphoto(True, img)
        except Exception:
            pass

    def _register_text(self, widget):
        self._text_widgets.append(widget)
        self._apply_theme()
        return widget

    def _make_tree(self, parent, columns):
        """Treeview with scrollbars, stretch columns, zebra (V4/V5).
        columns: list of (key, title, width, anchor, stretch)."""
        frame = ttk.Frame(parent)
        tree = ttk.Treeview(frame, columns=[c[0] for c in columns],
                            show="headings", height=12)
        for key, title, width, anchor, stretch in columns:
            tree.heading(key, text=title)
            tree.column(key, width=width, minwidth=50, anchor=anchor,
                        stretch=stretch)
        ybar = ttk.Scrollbar(frame, orient="vertical", command=tree.yview)
        xbar = ttk.Scrollbar(frame, orient="horizontal", command=tree.xview)
        tree.configure(yscrollcommand=ybar.set, xscrollcommand=xbar.set)
        tree.grid(row=0, column=0, sticky="nsew")
        ybar.grid(row=0, column=1, sticky="ns")
        xbar.grid(row=1, column=0, sticky="ew")
        frame.rowconfigure(0, weight=1)
        frame.columnconfigure(0, weight=1)
        self._trees.append(tree)
        self._apply_theme()
        return frame, tree

    def _wrap_label(self, parent, text, style=None):
        """Label whose wraplength follows the window width (V8)."""
        lab = ttk.Label(parent, text=text, style=style or "TLabel")
        self._wrap_labels.append(lab)
        def _resize(event, lab=lab):
            lab.configure(wraplength=max(200, event.width - 24))
        parent.bind("<Configure>", _resize, add="+")
        return lab

    def _tooltip(self, widget, text):
        tip = {"win": None}
        def show(_event):
            if tip["win"] is not None:
                return
            x = widget.winfo_rootx() + 12
            y = widget.winfo_rooty() + widget.winfo_height() + 4
            win = tk.Toplevel(widget)
            win.wm_overrideredirect(True)
            win.wm_geometry(f"+{x}+{y}")
            ttk.Label(win, text=text, padding=6,
                      relief="solid", borderwidth=1).pack()
            tip["win"] = win
        def hide(_event):
            if tip["win"] is not None:
                tip["win"].destroy()
                tip["win"] = None
        widget.bind("<Enter>", show, add="+")
        widget.bind("<Leave>", hide, add="+")
        return widget

    def _setup_dialog(self, dlg, focus=None, on_save=None):
        """Centre, transient, focus, Esc/Enter handling (V7)."""
        dlg.transient(self)
        dlg.configure(background=self._palette["bg"])
        dlg.update_idletasks()
        x = self.winfo_rootx() + max(0, (self.winfo_width() - dlg.winfo_reqwidth()) // 2)
        y = self.winfo_rooty() + max(0, (self.winfo_height() - dlg.winfo_reqheight()) // 2)
        dlg.geometry(f"+{x}+{y}")
        dlg.bind("<Escape>", lambda e: dlg.destroy())
        if on_save:
            dlg.bind("<Return>", lambda e: on_save())
        if focus is not None:
            focus.focus_set()

    def _toggle_theme(self):
        cur = (self.store.data.get("settings", {}) or {}).get("theme", "Light")
        new = "Dark" if cur == "Light" else "Light"
        self.store.data.setdefault("settings", {})["theme"] = new
        self.store.save()
        self._apply_theme()
        self.refresh_all()

    def _show_about(self):
        messagebox.showinfo(
            "About MailForge Pro",
            f"MailForge Pro  v{APP_VERSION}\n\n"
            f"{APP_COPYRIGHT}\n\n"
            "A desktop bulk-mailer by Tetra Technology. Sends real email "
            "through your own SMTP servers, enforcing each provider's "
            "official send limits.")

    def _backup_data(self):
        if not messagebox.askyesno(
                APP_NAME, "The backup contains your SMTP servers "
                "including passwords (DPAPI-encrypted on Windows, "
                "plain text elsewhere). Keep it private and never "
                "share or upload it.\n\nSave the backup?"):
            return
        self.store.save()
        self._surface_save_problems()
        path = filedialog.asksaveasfilename(
            defaultextension=".json", filetypes=[("JSON backup", "*.json")],
            initialfile=f"mailforge-backup-{date.today().isoformat()}.json")
        if not path:
            return
        try:
            import shutil
            shutil.copyfile(DATA_FILE, path)
            messagebox.showinfo(APP_NAME, f"Backup saved:\n{path}")
        except Exception as e:
            messagebox.showerror(APP_NAME, f"Backup failed:\n{e}")

    def _restore_data(self):
        if not self._guard_not_sending("restore a backup"):
            return
        path = filedialog.askopenfilename(
            filetypes=[("JSON backup", "*.json"), ("All files", "*.*")])
        if not path:
            return
        try:
            with open(path, encoding="utf-8") as f:
                _loaded = json.load(f)
            _normalised, _err = validate_data(_loaded)
            if _err:
                raise ValueError(_err)
        except Exception as e:
            messagebox.showerror(
                APP_NAME, f"That file is not a valid MailForge backup:\n{e}"
                "\n\nYour current data was not changed.")
            return
        if not messagebox.askyesno(
                APP_NAME,
                "Restore this backup? Your current data will be kept as a "
                "safety copy first, then replaced by the backup."):
            return
        try:
            import shutil
            stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
            safety = DATA_FILE + f".before-restore-{stamp}"
            if os.path.exists(DATA_FILE):
                shutil.copyfile(DATA_FILE, safety)
            with open(DATA_FILE, "w", encoding="utf-8") as f:
                json.dump(_normalised, f, indent=1, ensure_ascii=False)
            self.store = Store()
            self._apply_theme()
            self.refresh_all()
            messagebox.showinfo(
                APP_NAME, f"Restored from:\n{path}\n\nSafety copy kept as:\n{safety}")
        except Exception as e:
            messagebox.showerror(APP_NAME, f"Restore failed:\n{e}")

    def _update_button_states(self):
        """State-aware enabling (V6): selection actions need a
        selection; Pause/Stop need a running campaign."""
        running = bool(self.send_state.get("running"))
        def set_state(key, enabled):
            btn = self._state_buttons.get(key)
            if btn is not None:
                btn.config(state="normal" if enabled else "disabled")
        srv = bool(getattr(self, "srv_tree", None)
                   and self.srv_tree.selection())
        for key in ("srv_edit", "srv_delete", "srv_test", "srv_test_email"):
            set_state(key, srv and not running)
        tpl = bool(getattr(self, "tpl_tree", None)
                   and self.tpl_tree.selection())
        for key in ("tpl_edit", "tpl_delete", "tpl_preview"):
            set_state(key, tpl and not running)
        contact = bool(getattr(self, "contact_tree", None)
                       and self.contact_tree.selection())
        set_state("contact_remove", contact and not running)
        set_state("send_start", not running)
        set_state("send_pause", running)
        set_state("send_stop", running)

    def refresh_all(self):
        self._surface_save_problems()
        self._update_button_states()
        self._refresh_dashboard(); self._refresh_servers()
        self._refresh_lists(); self._refresh_templates()
        self._refresh_campaigns(); self._refresh_blacklist()
        self._refresh_log()

    # ---------------- Dashboard ------------------------------------
    def _dashboard_tab(self):
        self.onboard_frame = ttk.LabelFrame(
            self.tab_dash, text="First run — 3 steps", padding=8)
        self.onboard_frame.pack(fill="x", pady=(0, 6))
        self.onboard_labels = []
        for _ in range(3):
            lab = ttk.Label(self.onboard_frame, text="")
            lab.pack(anchor="w")
            self.onboard_labels.append(lab)
        self.onboard_btn = ttk.Button(
            self.onboard_frame, text="Go to SMTP Servers",
            style="Primary.TButton",
            command=lambda: self.nb.select(self.tab_smtp))
        self.onboard_btn.pack(anchor="w", pady=(4, 0))
        cap_frame = ttk.LabelFrame(self.tab_dash, text="Daily capacity (calendar day)",
                                   padding=8)
        cap_frame.pack(fill="x", pady=(0, 6))
        self.dash_total_label = ttk.Label(cap_frame, text="",
                                          style="Heading.TLabel")
        self.dash_total_label.pack(anchor="w")
        self.dash_total_progress = ttk.Progressbar(
            cap_frame, mode="determinate", maximum=100)
        self.dash_total_progress.pack(fill="x", pady=4)
        self.dash_server_bars = ttk.Frame(cap_frame)
        self.dash_server_bars.pack(fill="x")
        # V9: stat rows instead of the monospace text wall.
        stats = ttk.LabelFrame(self.tab_dash, text="At a glance", padding=8)
        stats.pack(fill="x", pady=(0, 6))
        self.dash_stats = {}
        for row, (key, label) in enumerate([
                ("servers", "SMTP servers"), ("lists", "Contact lists"),
                ("templates", "Templates"), ("campaigns", "Campaigns"),
                ("blacklist", "Blacklisted"), ("log", "Emails logged")]):
            ttk.Label(stats, text=label, style="Muted.TLabel").grid(
                row=row // 3, column=(row % 3) * 2, sticky="w", padx=(0, 6), pady=2)
            val = ttk.Label(stats, text="0", style="Heading.TLabel")
            val.grid(row=row // 3, column=(row % 3) * 2 + 1,
                     sticky="w", padx=(0, 24), pady=2)
            self.dash_stats[key] = val
        self.dash_note = self._wrap_label(
            self.tab_dash,
            "How it works: pick a list + template in Campaigns / Send. "
            "The sender rotates through your servers, skips any server "
            "that has hit its official daily cap, and auto-pauses when "
            "the whole pool is capped.", style="Muted.TLabel")
        self.dash_note.pack(anchor="w", fill="x")
        self.dash_warning = ttk.Label(self.tab_dash, text="",
                                      style="Warning.TLabel")
        self.dash_warning.pack(anchor="w")
        # Action bar + footer packed BEFORE any expanding area (V3).
        bar = ttk.Frame(self.tab_dash); bar.pack(fill="x", pady=6)
        ttk.Button(bar, text="Refresh", command=self._refresh_dashboard).pack(side="left")
        ttk.Button(bar, text="Add SMTP server", style="Primary.TButton",
                   command=lambda: self.nb.select(self.tab_smtp)).pack(side="left", padx=6)
        ttk.Button(bar, text="Import contacts",
                   command=lambda: self.nb.select(self.tab_contacts)).pack(side="left")
        ttk.Button(bar, text="Backup data", command=self._backup_data).pack(side="left", padx=6)
        ttk.Button(bar, text="Restore data", command=self._restore_data).pack(side="left")
        theme_btn = ttk.Button(bar, text="Light / Dark theme",
                               command=self._toggle_theme)
        theme_btn.pack(side="left", padx=6)
        self._tooltip(theme_btn, "Switch between light and dark theme")
        ttk.Button(bar, text="About", command=self._show_about).pack(side="left")
        ttk.Label(self.tab_dash, text=APP_COPYRIGHT,
                  style="Muted.TLabel").pack(anchor="w")

    @staticmethod
    def _bar_style(pct):
        if pct >= 95:
            return "Red.Horizontal.TProgressbar"
        if pct >= 75:
            return "Amber.Horizontal.TProgressbar"
        return "Ok.Horizontal.TProgressbar"

    def _refresh_dashboard(self):
        d = self.store.data
        if hasattr(self, "onboard_labels"):
            ob = d.get("onboarding", {}) or {}
            steps = [
                (bool(d["servers"]),
                 "1. Add an SMTP server  (SMTP Servers tab)"),
                (bool(ob.get("tested")),
                 "2. Test the connection  (SMTP Servers > Test connection)"),
                (bool(ob.get("test_sent")),
                 "3. Send a test email to yourself  "
                 "(SMTP Servers > Send test email)"),
            ]
            for lab, (done, text) in zip(self.onboard_labels, steps):
                lab.config(text=("✓ " if done else "☐ ") + text)
            done_all = all(x for x, _ in steps)
            self.onboard_frame.config(
                text="First run — done ✓" if done_all
                else "First run — 3 steps")
            # Collapse once complete so the dashboard fits 900x600 (V3/V11).
            if done_all:
                self.onboard_frame.pack_forget()
            elif not self.onboard_frame.winfo_ismapped():
                self.onboard_frame.pack(fill="x", pady=(0, 6),
                                        before=self.dash_total_label.master)
        # Dedupe identical host+username counters in totals (T7).
        seen, total_cap, total_left = set(), 0, 0
        for s in d["servers"]:
            key = self.store._counter_key(s)
            if key in seen:
                continue
            seen.add(key)
            total_cap += int(s.get("daily_limit") or 0)
            total_left += int(self.store.remaining(s) or 0)
        if hasattr(self, "dash_total_progress"):
            used = max(0, total_cap - total_left)
            pct = (100.0 * used / total_cap) if total_cap else 0
            self.dash_total_progress.config(
                value=pct, style=self._bar_style(pct))
            self.dash_total_label.config(
                text=(f"Sent today: {used} of {total_cap} daily capacity "
                      f"({pct:.0f}% used)  |  Remaining today: {total_left}"
                      if d["servers"] else
                      "No SMTP servers yet — add one in the SMTP Servers tab."))
            for w in self.dash_server_bars.winfo_children():
                w.destroy()
            for srv in d["servers"]:
                cap = srv.get("daily_limit")
                row = ttk.Frame(self.dash_server_bars)
                row.pack(fill="x", pady=1)
                row.columnconfigure(0, weight=1)
                row.columnconfigure(1, weight=2)
                ttk.Label(row, text=f"{srv.get('name','')} "
                          f"({srv.get('provider','')})").grid(
                              row=0, column=0, sticky="w")
                if cap:
                    su = self.store.sent_today(srv)
                    spct = 100.0 * su / int(cap)
                    ttk.Progressbar(row, mode="determinate", maximum=100,
                                    value=spct,
                                    style=self._bar_style(spct)).grid(
                                        row=0, column=1, sticky="ew", padx=6)
                    ttk.Label(row, text=f"{su}/{cap}").grid(
                        row=0, column=2, sticky="e")
                else:
                    ttk.Label(row, text="no fixed cap set",
                              style="Muted.TLabel").grid(
                                  row=0, column=1, sticky="w", padx=6)
        if hasattr(self, "dash_stats"):
            contacts = sum(len(x.get("contacts", [])) for x in d["lists"])
            values = dict(
                servers=str(len(d["servers"])),
                lists=f"{len(d['lists'])} ({contacts} contacts)",
                templates=str(len(d["templates"])),
                campaigns=str(len(d["campaigns"])),
                blacklist=str(len(d["blacklist"])),
                log=str(len(d["log"])))
            for key, val in values.items():
                self.dash_stats[key].config(text=val)
        if hasattr(self, "dash_warning"):
            warning = getattr(self.store, "load_warning", "")
            self.dash_warning.config(
                text=("Note: " + warning) if warning else "")

    # ---------------- SMTP servers ---------------------------------
    def _smtp_tab(self):
        frame, self.srv_tree = self._make_tree(self.tab_smtp, [
            ("name", "Name", 160, "w", True), ("host", "Host", 190, "w", True),
            ("user", "Username", 200, "w", True),
            ("provider", "Provider", 160, "w", True),
            ("cap", "Daily cap", 90, "e", False),
            ("sent", "Sent today", 90, "e", False),
            ("left", "Remaining", 90, "e", False)])
        frame.pack(fill="both", expand=True)
        self.srv_tree.bind("<<TreeviewSelect>>",
                           lambda e: self._update_button_states())
        self.srv_empty = ttk.Label(
            self.tab_smtp, style="Muted.TLabel",
            text="No servers yet — click Add server to add your first "
                 "SMTP server (Gmail, Outlook, SES, your own…).")
        self.srv_empty.pack(anchor="w", pady=(4, 0))
        bar = ttk.Frame(self.tab_smtp); bar.pack(fill="x", pady=8)
        ttk.Button(bar, text="Add server", style="Primary.TButton",
                   command=self._add_server).pack(side="left")
        for key, label, cmd in [
                ("srv_edit", "Edit", self._edit_server),
                ("srv_delete", "Delete", self._delete_server),
                ("srv_test", "Test connection", self._test_server),
                ("srv_test_email", "Send test email", self._test_email)]:
            btn = ttk.Button(bar, text=label, command=cmd,
                             style="Danger.TButton" if key == "srv_delete"
                             else "TButton")
            btn.pack(side="left", padx=6)
            self._state_buttons[key] = btn
        self._wrap_label(
            self.tab_smtp,
            "Tip: for Gmail use an App Password (Google Account > "
            "Security > App passwords), not your normal password. "
            "Same for Outlook / Yahoo where offered.").pack(anchor="w", fill="x")
        self._wrap_label(
            self.tab_smtp,
            "Security: on Windows, passwords are encrypted with "
            "Windows DPAPI in mailforge_data.json. On macOS / Linux "
            "they are stored in plain text — keep that file private "
            "and never share or upload it. Use an App Password, not "
            "your main account password.",
            style="Muted.TLabel").pack(anchor="w", fill="x", pady=(6, 0))

    def _refresh_servers(self):
        if not hasattr(self, "srv_tree"):
            return
        self.srv_tree.delete(*self.srv_tree.get_children())
        for i, s in enumerate(self.store.data["servers"]):
            left = self.store.remaining(s)
            self.srv_tree.insert("", "end", iid=s["id"], tags=(
                "odd" if i % 2 else "even",), values=(
                s.get("name", ""), f"{s.get('host','')}:{s.get('port','')}",
                s.get("username", ""), s.get("provider", ""),
                s.get("daily_limit") if s.get("daily_limit") is not None else "-",
                self.store.sent_today(s),
                left if left is not None else "-"))
        if hasattr(self, "srv_empty"):
            self.srv_empty.pack(anchor="w", pady=(4, 0)) \
                if not self.store.data["servers"] else self.srv_empty.pack_forget()
        self._update_button_states()

    def _selected_server(self):
        sel = self.srv_tree.selection()
        if not sel:
            messagebox.showinfo(APP_NAME, "Select a server first.")
            return None
        return next((s for s in self.store.data["servers"]
                     if s["id"] == sel[0]), None)

    def _add_server(self):
        dlg = ServerDialog(self)
        if dlg.result:
            dlg.result["id"] = f"s{int(time.time()*1000)}"
            self.store.data["servers"].append(dlg.result)
            self.store.save(); self.refresh_all()

    def _edit_server(self):
        if not self._guard_not_sending("edit a server"):
            return
        s = self._selected_server()
        if not s:
            return
        dlg = ServerDialog(self, s)
        if dlg.result:
            old = dict(s)
            s.update(dlg.result)
            self.store.migrate_counter_key(old, s)  # T7
            self.store.save(); self.refresh_all()

    def _delete_server(self):
        if not self._guard_not_sending("delete a server"):
            return
        s = self._selected_server()
        if s and messagebox.askyesno(APP_NAME, f"Delete server {s.get('name')}?"):
            self.store.data["servers"] = [
                x for x in self.store.data["servers"] if x["id"] != s["id"]]
            self.store.save(); self.refresh_all()

    def _test_server(self):
        s = self._selected_server()
        if not s:
            return
        def work():
            try:
                test_server(s)
                self.store.data.setdefault("onboarding", {})["tested"] = True
                self.store.save()
                self.after(0, lambda: messagebox.showinfo(
                    APP_NAME, f"Connected and logged in to {s['host']} OK."))
            except Exception as e:
                msg = _friendly_error(e)
                self.after(0, lambda: messagebox.showerror(
                    APP_NAME, f"Connection failed:\n{msg}\n\nDetails: {e}"))
        threading.Thread(target=work, daemon=True).start()

    def _test_email(self):
        s = self._selected_server()
        if not s:
            return
        to = simpledialog.askstring(APP_NAME, "Send test email to:")
        if not to:
            return
        tpl = dict(subject="Test email from MailForge Pro",
                   body="Hello {name},\n\nThis is a test email. "
                        "Your SMTP server is working.\n",
                   format="Plain text")
        contact = dict(email=to.strip(), name=to.split("@")[0])
        def work():
            try:
                send_one(s, contact, tpl)
                self.store.data.setdefault("onboarding", {})["test_sent"] = True
                self._log(s, contact["email"], tpl["subject"], "sent", "")
                self._flush_save(force=True)
                self.after(0, lambda: messagebox.showinfo(
                    APP_NAME, f"Test email sent to {to}."))
            except Exception as e:
                msg = _friendly_error(e)
                self.after(0, lambda: messagebox.showerror(
                    APP_NAME, f"Send failed:\n{msg}\n\nDetails: {e}"))
        threading.Thread(target=work, daemon=True).start()

    # ---------------- Contacts -------------------------------------
    def _contacts_tab(self):
        top = ttk.Frame(self.tab_contacts); top.pack(fill="x")
        ttk.Label(top, text="List:").pack(side="left")
        self.list_var = tk.StringVar()
        self.list_box = ttk.Combobox(top, textvariable=self.list_var,
                                     state="readonly", width=40)
        self.list_box.pack(side="left", padx=6)
        self.list_box.bind("<<ComboboxSelected>>", lambda e: self._show_contacts())
        ttk.Button(top, text="New list", command=self._new_list).pack(side="left")
        ttk.Button(top, text="Delete list", command=self._delete_list).pack(side="left", padx=6)
        search_row = ttk.Frame(self.tab_contacts); search_row.pack(fill="x", pady=(4, 0))
        ttk.Label(search_row, text="Search contacts:").pack(side="left")
        self.contact_search_var = tk.StringVar()
        self.contact_search = ttk.Entry(search_row, textvariable=self.contact_search_var, width=40)
        self.contact_search.pack(side="left", padx=6)
        self.contact_search.bind("<KeyRelease>", lambda e: self._show_contacts())
        frame, self.contact_tree = self._make_tree(self.tab_contacts, [
            ("email", "Email", 280, "w", True), ("name", "Name", 180, "w", True),
            ("company", "Company", 200, "w", True),
            ("country", "Country", 130, "w", True)])
        frame.pack(fill="both", expand=True, pady=8)
        self.contact_tree.bind("<<TreeviewSelect>>",
                               lambda e: self._update_button_states())
        bar = ttk.Frame(self.tab_contacts); bar.pack(fill="x")
        ttk.Button(bar, text="Import TXT / CSV", style="Primary.TButton",
                   command=self._import_contacts).pack(side="left")
        ttk.Button(bar, text="Add one", command=self._add_contact).pack(side="left", padx=6)
        remove_btn = ttk.Button(bar, text="Remove selected",
                                style="Danger.TButton",
                                command=self._remove_contact)
        remove_btn.pack(side="left")
        self._state_buttons["contact_remove"] = remove_btn
        ttk.Button(bar, text="Validate list", command=self._validate_list).pack(side="left", padx=6)
        ttk.Button(bar, text="Filter to a new list…", command=self._filter_list).pack(side="left")
        self.contact_info = ttk.Label(self.tab_contacts, text="")
        self.contact_info.pack(anchor="w", pady=4)

    def _current_list(self):
        name = self.list_var.get()
        return next((x for x in self.store.data["lists"]
                     if x["name"] == name), None)

    def _refresh_lists(self):
        if not hasattr(self, "list_box"):
            return
        names = [x["name"] for x in self.store.data["lists"]]
        self.list_box["values"] = names
        if names and self.list_var.get() not in names:
            self.list_var.set(names[0])
        self._show_contacts()

    def _show_contacts(self):
        if not hasattr(self, "contact_tree"):
            return
        self.contact_tree.delete(*self.contact_tree.get_children())
        lst = self._current_list()
        contacts = lst.get("contacts", []) if lst else []
        # v1.3 search: filter displayed contacts by email/name/company/city/country.
        q = (self.contact_search_var.get() if hasattr(self, "contact_search_var") else "").strip().lower()
        indexed = list(enumerate(contacts))  # (index in FULL list, contact)
        if q:
            indexed = [(i, c) for i, c in indexed
                       if q in " ".join(str(c.get(k, "")) for k in
                                        ("email", "name", "company", "city", "country")).lower()]
        contacts = [c for _i, c in indexed]
        for i, c in indexed[:2000]:  # T2: iid = full-list index, so
            # deletion under a search filter removes the shown person.
            self.contact_tree.insert("", "end", iid=str(i), tags=(
                "odd" if len(self.contact_tree.get_children()) % 2 else "even",),
                values=(
                c.get("email", ""), c.get("name", ""),
                c.get("company", ""), c.get("country", "")))
        total = len(lst.get("contacts", [])) if lst else 0
        shown = f"{len(contacts)} contacts"
        if q:
            shown += f" matching '{q}' (of {total})"
        elif total > 2000:
            shown += " (showing first 2,000)"
        self.contact_info.config(text=shown)

    def _new_list(self):
        name = simpledialog.askstring(APP_NAME, "Name for the new list:")
        if name and name.strip():
            self.store.data["lists"].append(
                dict(name=name.strip(), contacts=[]))
            self.store.save(); self.list_var.set(name.strip())
            self.refresh_all()

    def _delete_list(self):
        if not self._guard_not_sending("delete a list"):
            return
        lst = self._current_list()
        if lst and messagebox.askyesno(APP_NAME, f"Delete list {lst['name']}?"):
            self.store.data["lists"].remove(lst)
            self.store.save(); self.refresh_all()

    def _import_contacts(self):
        if not self._guard_not_sending("import contacts"):
            return
        lst = self._current_list()
        if not lst:
            messagebox.showinfo(APP_NAME, "Create a list first.")
            return
        path = filedialog.askopenfilename(
            title="Import contacts",
            filetypes=[("CSV / TXT", "*.csv *.txt"), ("All files", "*.*")])
        if not path:
            return
        try:
            with open(path, "rb") as f:
                raw = f.read()
            parsed, skipped, note = parse_contacts(raw)
        except Exception as e:
            messagebox.showerror(APP_NAME, f"Import failed:\n{e}")
            return
        # Transactional (T11): commit only after a clean parse.
        existing = {c["email"].lower() for c in lst["contacts"]}
        fresh = [c for c in parsed if c["email"] not in existing]
        skipped += len(parsed) - len(fresh)
        lst["contacts"].extend(fresh)
        self.store.save(); self.refresh_all()
        messagebox.showinfo(
            APP_NAME, f"Imported {len(fresh)} new contacts "
            f"({skipped} skipped: invalid or duplicate)."
            + (f"\n{note}" if note else ""))

    def _add_contact(self):
        lst = self._current_list()
        if not lst:
            return
        email = simpledialog.askstring(APP_NAME, "Email address:")
        if email and EMAIL_RE.match(email.strip()) and \
                email.strip().lower() in {c["email"].lower()
                                          for c in lst["contacts"]}:
            messagebox.showinfo(APP_NAME, "That contact is already in the list.")
        elif email and EMAIL_RE.match(email.strip()):
            lst["contacts"].append(dict(
                email=email.strip().lower(),
                name=email.split("@")[0], company="", city="", country=""))
            self.store.save(); self.refresh_all()
        elif email:
            messagebox.showerror(APP_NAME, "That does not look like a valid email.")

    def _remove_contact(self):
        if not self._guard_not_sending("remove contacts"):
            return
        lst = self._current_list()
        sel = self.contact_tree.selection()
        if lst and sel:
            idx = sorted((int(x) for x in sel), reverse=True)
            for i in idx:
                if i < len(lst["contacts"]):
                    del lst["contacts"][i]
            self.store.save(); self.refresh_all()

    def _validate_list(self):
        lst = self._current_list()
        if not lst:
            return
        black = {b.lower() for b in self.store.data["blacklist"]}
        bad = [c for c in lst["contacts"] if not EMAIL_RE.match(c.get("email", ""))]
        blocked = [c for c in lst["contacts"] if c["email"].lower() in black]
        messagebox.showinfo(APP_NAME,
            f"{len(lst['contacts'])} contacts\nValid format: "
            f"{len(lst['contacts'])-len(bad)}\nInvalid format: {len(bad)}\n"
            f"On blacklist: {len(blocked)}\n\nNote: this checks address "
            "format and your blacklist. It cannot guarantee a mailbox "
            "exists - only the receiving server knows that.")

    def _filter_list(self):
        # Group 5: non-destructive. The original list is kept; the
        # filtered contacts go into a NEW list, only after a confirm
        # dialog showing before -> after.
        lst = self._current_list()
        if not lst:
            return
        term = simpledialog.askstring(
            APP_NAME, "Keep only contacts matching country or domain/TLD\n"
                      "(e.g.  PK   or   .pk   or   gmail.com):\n"
                      "This creates a NEW list — the original is kept.")
        if not term:
            return
        t = term.strip().lower()
        before = len(lst["contacts"])
        kept = [c for c in lst["contacts"]
                if t in (c.get("country", "").lower())
                or c["email"].lower().endswith(t)
                or t in c["email"].lower().split("@")[-1]]
        if not messagebox.askyesno(
                APP_NAME,
                f"Filter '{lst['name']}' by '{term}'?\n\n"
                f"Before: {before} contacts\nAfter: {len(kept)} contacts\n\n"
                f"A new list will be created. The original list is kept."):
            return
        base_name = f"{lst['name']} (filtered: {term})"
        name = base_name
        n = 2
        existing = {x["name"] for x in self.store.data["lists"]}
        while name in existing:
            name = f"{base_name} ({n})"; n += 1
        self.store.data["lists"].append(dict(name=name, contacts=list(kept)))
        self.store.save(); self.list_var.set(name); self.refresh_all()
        messagebox.showinfo(APP_NAME,
                            f"Created list '{name}' with {len(kept)} of "
                            f"{before} contacts. Original list kept.")

    # ---------------- Templates ------------------------------------
    def _templates_tab(self):
        frame, self.tpl_tree = self._make_tree(self.tab_templates, [
            ("name", "Name", 220, "w", True),
            ("subject", "Subject", 480, "w", True),
            ("format", "Format", 110, "w", False)])
        frame.pack(fill="both", expand=True)
        self.tpl_tree.bind("<<TreeviewSelect>>",
                           lambda e: self._update_button_states())
        self.tpl_empty = ttk.Label(
            self.tab_templates, style="Muted.TLabel",
            text="No templates yet — click New template to write your "
                 "first email (placeholders like {name} are filled per "
                 "contact).")
        self.tpl_empty.pack(anchor="w", pady=(4, 0))
        bar = ttk.Frame(self.tab_templates); bar.pack(fill="x", pady=8)
        ttk.Button(bar, text="New template", style="Primary.TButton",
                   command=self._add_template).pack(side="left")
        for key, label, cmd in [
                ("tpl_edit", "Edit", self._edit_template),
                ("tpl_delete", "Delete", self._delete_template),
                ("tpl_preview", "Preview with first contact",
                 self._preview_template)]:
            btn = ttk.Button(bar, text=label, command=cmd,
                             style="Danger.TButton" if key == "tpl_delete"
                             else "TButton")
            btn.pack(side="left", padx=6)
            self._state_buttons[key] = btn
        self._wrap_label(
            self.tab_templates,
            "Placeholders: {name} {email} {company} {city} {country} "
            "- plus any column from your CSV.  Spintax: {Hello|Hi|Hey} "
            "picks one at random per email.").pack(anchor="w", fill="x")

    def _refresh_templates(self):
        if not hasattr(self, "tpl_tree"):
            return
        self.tpl_tree.delete(*self.tpl_tree.get_children())
        for i, t in enumerate(self.store.data["templates"]):
            self.tpl_tree.insert("", "end", iid=t["id"], tags=(
                "odd" if i % 2 else "even",), values=(
                t.get("name", ""), t.get("subject", ""), t.get("format", "")))
        if hasattr(self, "tpl_empty"):
            self.tpl_empty.pack(anchor="w", pady=(4, 0)) \
                if not self.store.data["templates"] else self.tpl_empty.pack_forget()
        self._update_button_states()

    def _preview_template(self):
        # Group 5: render the selected template for the first contact
        # of the first list, or a sample contact if there is no list.
        t = self._selected_template()
        if not t:
            messagebox.showinfo(APP_NAME, "Select a template first."); return
        contact = None
        for lst in self.store.data["lists"]:
            if lst.get("contacts"):
                contact = lst["contacts"][0]; break
        if contact is None:
            contact = dict(email="sample@example.com", name="Sample",
                           company="Sample Co", city="Lahore", country="PK")
            note = "(sample contact — no list yet)"
        else:
            note = f"(first contact of '{lst['name']}')"
        dlg = tk.Toplevel(self)
        dlg.title(f"Preview — {t.get('name','')}")
        dlg.configure(background=self._palette["bg"])
        ttk.Label(dlg, text=f"To: {contact.get('email','')}  {note}",
                  padding=8).pack(anchor="w")
        ttk.Label(dlg, text="Subject: " + personalise(t.get("subject", ""), contact),
                  padding=8, wraplength=640).pack(anchor="w")
        # v1.3: warn about unknown placeholders instead of deleting them.
        _unk = sorted(set(find_unknown_placeholders(t.get("subject", ""), contact)) |
                      set(find_unknown_placeholders(t.get("body", ""), contact)))
        if _unk:
            ttk.Label(dlg, text="Warning: unknown placeholders left as-is: " +
                      ", ".join("{" + u + "}" for u in _unk),
                      padding=8, wraplength=640,
                      style="Warning.TLabel").pack(anchor="w")
        body_frame = ttk.Frame(dlg)
        body_frame.pack(fill="both", expand=True, padx=8, pady=8)
        body = tk.Text(body_frame, width=72, height=16, wrap="word")
        ybar = ttk.Scrollbar(body_frame, orient="vertical",
                             command=body.yview)
        body.configure(yscrollcommand=ybar.set)
        body.grid(row=0, column=0, sticky="nsew")
        ybar.grid(row=0, column=1, sticky="ns")
        body_frame.rowconfigure(0, weight=1)
        body_frame.columnconfigure(0, weight=1)
        self._register_text(body)
        body.insert("1.0", personalise(t.get("body", ""), contact))
        body.config(state="disabled")
        close_btn = ttk.Button(dlg, text="Close", style="Primary.TButton",
                               command=dlg.destroy)
        close_btn.pack(pady=8)
        self._setup_dialog(dlg, focus=close_btn)

    def _selected_template(self):
        sel = self.tpl_tree.selection()
        return next((t for t in self.store.data["templates"]
                     if sel and t["id"] == sel[0]), None)

    def _add_template(self):
        dlg = TemplateDialog(self)
        if dlg.result:
            dlg.result["id"] = f"t{int(time.time()*1000)}"
            self.store.data["templates"].append(dlg.result)
            self.store.save(); self.refresh_all()

    def _edit_template(self):
        if not self._guard_not_sending("edit a template"):
            return
        t = self._selected_template()
        if not t:
            messagebox.showinfo(APP_NAME, "Select a template first."); return
        dlg = TemplateDialog(self, t)
        if dlg.result:
            t.update(dlg.result); self.store.save(); self.refresh_all()

    def _delete_template(self):
        if not self._guard_not_sending("delete a template"):
            return
        t = self._selected_template()
        if t and messagebox.askyesno(APP_NAME, f"Delete template {t.get('name')}?"):
            self.store.data["templates"].remove(t)
            self.store.save(); self.refresh_all()

    # ---------------- Blacklist ------------------------------------
    def _blacklist_tab(self):
        self._wrap_label(
            self.tab_black,
            "One email per line. Blacklisted addresses are skipped in "
            "every campaign. Example:  someone@example.com").pack(
                anchor="w", fill="x", pady=(0, 6))
        frame = ttk.Frame(self.tab_black)
        frame.pack(fill="both", expand=True)
        self.black_text = tk.Text(frame, height=18, wrap="none")
        ybar = ttk.Scrollbar(frame, orient="vertical",
                             command=self.black_text.yview)
        xbar = ttk.Scrollbar(frame, orient="horizontal",
                             command=self.black_text.xview)
        self.black_text.configure(yscrollcommand=ybar.set,
                                  xscrollcommand=xbar.set)
        self.black_text.grid(row=0, column=0, sticky="nsew")
        ybar.grid(row=0, column=1, sticky="ns")
        xbar.grid(row=1, column=0, sticky="ew")
        frame.rowconfigure(0, weight=1)
        frame.columnconfigure(0, weight=1)
        self._register_text(self.black_text)
        bar = ttk.Frame(self.tab_black); bar.pack(fill="x", pady=8)
        ttk.Button(bar, text="Save blacklist", style="Primary.TButton",
                   command=self._save_blacklist).pack(side="left")
        ttk.Button(bar, text="Import TXT", command=self._import_blacklist).pack(side="left", padx=6)
        self.black_count = ttk.Label(bar, text="", style="Muted.TLabel")
        self.black_count.pack(side="left", padx=12)

    def _refresh_blacklist(self):
        if not hasattr(self, "black_text"):
            return
        self.black_text.delete("1.0", "end")
        self.black_text.insert("1.0", "\n".join(self.store.data["blacklist"]))
        if hasattr(self, "black_count"):
            n = len(self.store.data["blacklist"])
            self.black_count.config(
                text=f"{n} blacklisted address(es)" if n else
                "Blacklist is empty")

    def _save_blacklist(self):
        if not self._guard_not_sending("change the blacklist"):
            return
        raw = self.black_text.get("1.0", "end").splitlines()
        self.store.data["blacklist"] = sorted(
            {x.strip().lower() for x in raw if x.strip()})
        self.store.save(); self.refresh_all()
        messagebox.showinfo(APP_NAME, "Blacklist saved.")

    def _import_blacklist(self):
        path = filedialog.askopenfilename(filetypes=[("Text", "*.txt"), ("All", "*.*")])
        if path:
            with open(path, encoding="utf-8", errors="ignore") as f:
                extra = [x.strip().lower() for x in f if x.strip()]
            self.store.data["blacklist"] = sorted(
                set(self.store.data["blacklist"]) | set(extra))
            self.store.save(); self.refresh_all()

    # ---------------- Campaigns / Send -----------------------------
    def _send_tab(self):
        form = ttk.Frame(self.tab_send); form.pack(fill="x")
        form.columnconfigure(0, minsize=190)
        form.columnconfigure(1, weight=1)
        def field(row, label, widget, sticky="ew"):
            ttk.Label(form, text=label).grid(
                row=row, column=0, sticky="w", pady=3, padx=(0, 8))
            widget.grid(row=row, column=1, sticky=sticky, pady=3)
            return widget
        self.camp_name = field(0, "Campaign name:", ttk.Entry(form))
        self.camp_list = field(1, "Contact list:",
                               ttk.Combobox(form, state="readonly"))
        self.camp_tpl = field(2, "Template:",
                              ttk.Combobox(form, state="readonly"))
        self.camp_delay = field(3, "Delay between emails (seconds):",
                                ttk.Entry(form, width=10), sticky="w")
        self.camp_delay.insert(
            0, str(self.store.data["settings"]["delay_seconds"]))
        self.camp_batch_size = field(
            4, "Batch size (sends per batch):", ttk.Entry(form, width=10),
            sticky="w")
        self.camp_batch_size.insert(0, "50")
        self.camp_batch_pause = field(
            5, "Then pause for (seconds, 0 = off):",
            ttk.Entry(form, width=10), sticky="w")
        self.camp_batch_pause.insert(0, "0")
        self.camp_reply = field(
            6, "Reply-To (optional):", ttk.Entry(form))
        self._wrap_label(
            form, "All SMTP servers are used in rotation. Servers at "
            "their official daily cap are skipped automatically.",
            style="Muted.TLabel").grid(
                row=7, column=0, columnspan=2, sticky="w", pady=4)
        self.capacity_label = self._wrap_label(self.tab_send, "")
        self.capacity_label.pack(anchor="w", fill="x")
        bar = ttk.Frame(self.tab_send); bar.pack(fill="x", pady=6)
        ttk.Button(bar, text="Check capacity",
                   command=self._check_capacity).pack(side="left")
        ttk.Button(bar, text="Save campaign",
                   command=self._save_campaign).pack(side="left", padx=6)
        start_btn = ttk.Button(bar, text="START SENDING",
                               style="Primary.TButton", underline=0,
                               command=self._start_send)
        start_btn.pack(side="left", padx=6)
        self._state_buttons["send_start"] = start_btn
        self._tooltip(start_btn, "Start sending this campaign now")
        pause_btn = ttk.Button(bar, text="Pause / Resume",
                               command=self._pause_send)
        pause_btn.pack(side="left")
        self._state_buttons["send_pause"] = pause_btn
        stop_btn = ttk.Button(bar, text="Stop", style="Danger.TButton",
                              command=self._stop_send)
        stop_btn.pack(side="left", padx=6)
        self._state_buttons["send_stop"] = stop_btn
        self.progress = ttk.Progressbar(self.tab_send, mode="determinate")
        self.progress.pack(fill="x", pady=4)
        # Saved row packed before the expanding log (V3).
        saved = ttk.Frame(self.tab_send); saved.pack(fill="x", pady=4)
        ttk.Label(saved, text="Saved campaigns:").pack(side="left")
        self.camp_saved = ttk.Combobox(saved, state="readonly", width=42)
        self.camp_saved.pack(side="left", padx=6)
        ttk.Button(saved, text="Load", command=self._load_campaign).pack(side="left")
        log_frame = ttk.Frame(self.tab_send)
        log_frame.pack(fill="both", expand=True)
        self.send_log = tk.Text(log_frame, height=10, wrap="word")
        ybar = ttk.Scrollbar(log_frame, orient="vertical",
                             command=self.send_log.yview)
        self.send_log.configure(yscrollcommand=ybar.set)
        self.send_log.grid(row=0, column=0, sticky="nsew")
        ybar.grid(row=0, column=1, sticky="ns")
        log_frame.rowconfigure(0, weight=1)
        log_frame.columnconfigure(0, weight=1)
        self._register_text(self.send_log)
        self.send_log.insert(
            "end", "Campaign log will appear here when you start "
            "sending.\n")

    def _refresh_campaigns(self):
        if not hasattr(self, "camp_list"):
            return
        self.camp_list["values"] = [x["name"] for x in self.store.data["lists"]]
        self.camp_tpl["values"] = [t["name"] for t in self.store.data["templates"]]
        self.camp_saved["values"] = [c["name"] for c in self.store.data["campaigns"]]

    def _campaign_inputs(self):
        lst = next((x for x in self.store.data["lists"]
                    if x["name"] == self.camp_list.get()), None)
        tpl = next((t for t in self.store.data["templates"]
                    if t["name"] == self.camp_tpl.get()), None)
        try:
            delay = max(0, float(self.camp_delay.get()))
        except Exception:
            delay = 5
        return lst, tpl, delay

    def _sendable_contacts(self, lst):
        # Group 4: count only contacts the sender will actually try.
        black = {b.lower() for b in self.store.data["blacklist"]}
        skip_black = self.store.data["settings"].get("skip_blacklist", True)
        sendable, n_black, n_invalid = [], 0, 0
        seen = set()
        for c in lst.get("contacts", []):
            email = (c.get("email", "") or "").strip()
            if not EMAIL_RE.match(email):
                n_invalid += 1; continue
            if email.lower() in seen:  # duplicate row: never mail twice
                continue
            seen.add(email.lower())
            if skip_black and email.lower() in black:
                n_black += 1; continue
            sendable.append(c)
        return sendable, n_black, n_invalid

    def _check_capacity(self):
        # Group 4: count sendable contacts only; treat uncapped
        # servers as "unknown — not counted" (never as automatic
        # FITS); treat a 0 cap as blocked, not as "about N days".
        lst, tpl, delay = self._campaign_inputs()
        if not lst:
            messagebox.showinfo(APP_NAME, "Pick a contact list first."); return
        sendable, n_black, n_invalid = self._sendable_contacts(lst)
        need = len(sendable)
        caps = [self.store.remaining(s) for s in self.store.data["servers"]]
        cap = sum(int(r or 0) for r in caps if r is not None)
        uncapped = any(r is None for r in caps)
        blocked = cap == 0 and not uncapped and bool(caps)
        full_cap = sum(int(s.get("daily_limit") or 0)
                       for s in self.store.data["servers"]
                       if s.get("daily_limit"))
        pm_total = sum(int(s["per_minute"]) for s in self.store.data["servers"]
                       if s.get("per_minute")) or None
        try:
            _bs = int(self.camp_batch_size.get() or 0)
            _bp = float(self.camp_batch_pause.get() or 0)
        except Exception:
            _bs, _bp = 0, 0.0
        days, eta_min = capacity_plan(need, cap, full_cap, delay,
                                      pm_total, _bs, _bp)
        _sample = sendable[0] if sendable else dict(email="sample@example.com", name="Sample")
        _unk = sorted(set(find_unknown_placeholders(tpl.get("subject", ""), _sample)) |
                      set(find_unknown_placeholders(tpl.get("body", ""), _sample)))
        msg = (f"Recipients in list: {len(lst.get('contacts', []))}  "
               f"Sendable: {need}  Skipped: {n_black} blacklisted, "
               f"{n_invalid} invalid\nRemaining capacity today "
               f"(capped servers): {cap}")
        if _unk:
            msg += ("\nWARNING: unknown placeholders in this template, left as-is: "
                    + ", ".join("{" + u + "}" for u in _unk))
        if uncapped:
            msg += ("\nPlus: at least one server has no fixed cap set — "
                    "its capacity is unknown and is NOT counted.")
        if need == 0:
            msg += "\n\nNothing sendable in this list."
        elif blocked:
            msg += "\n\nBLOCKED: all capped servers are at 0 today."
        elif cap >= need:
            msg += (f"\n\nThis campaign FITS within today's capacity. "
                    f"Estimated sending time: ~{eta_min:.0f} min "
                    f"(delay, rate caps and batch pauses included).")
        else:
            msg += (f"\n\nThis campaign does NOT fit today on capped "
                    f"servers. About {days} day(s) in total at the full "
                    f"daily capacity of {full_cap}/day, "
                    f"or add more SMTP servers.")
            if uncapped:
                msg += " (Uncapped server(s) may cover the rest — unknown.)"
        self.capacity_label.config(text=msg.replace("\n", "  "))
        messagebox.showinfo(APP_NAME, msg)

    def _save_campaign(self):
        lst, tpl, delay = self._campaign_inputs()
        name = self.camp_name.get().strip()
        if not (name and lst and tpl):
            messagebox.showinfo(APP_NAME, "Give a name and pick a list + template.")
            return
        self.store.data["campaigns"] = [
            c for c in self.store.data["campaigns"] if c["name"] != name]
        try:
            _bs = int(self.camp_batch_size.get() or 0)
            _bp = float(self.camp_batch_pause.get() or 0)
        except Exception:
            _bs, _bp = 0, 0.0
        self.store.data["campaigns"].append(dict(
            name=name, list=lst["name"], template=tpl["name"], delay=delay,
            batch_size=_bs, batch_pause=_bp,
            reply_to=self.camp_reply.get().strip()))
        self.store.save(); self.refresh_all()
        messagebox.showinfo(APP_NAME, f"Campaign '{name}' saved.")

    def _load_campaign(self):
        c = next((x for x in self.store.data["campaigns"]
                  if x["name"] == self.camp_saved.get()), None)
        if c:
            self.camp_name.delete(0, "end"); self.camp_name.insert(0, c["name"])
            self.camp_list.set(c["list"]); self.camp_tpl.set(c["template"])
            self.camp_delay.delete(0, "end"); self.camp_delay.insert(0, str(c["delay"]))
            self.camp_reply.delete(0, "end"); self.camp_reply.insert(0, c.get("reply_to", ""))
            self.camp_batch_size.delete(0, "end")
            self.camp_batch_size.insert(0, str(c.get("batch_size", 50)))
            self.camp_batch_pause.delete(0, "end")
            self.camp_batch_pause.insert(0, str(c.get("batch_pause", 0)))

    # ---------------- Send engine (real SMTP, limits enforced) -----
    def _flush_save(self, force=False):
        # T4: flush when forced, every 20 rows, or ~5s since the last
        # flush — a crash/close loses at most a few seconds of sends.
        pending = getattr(self, "_pending_saves", 0)
        if pending and (force or pending >= 20
                        or time.time() - getattr(self, "_last_flush", 0) >= 5):
            self.store.save()
            self._pending_saves = 0
            self._last_flush = time.time()

    def _sleep_interruptible(self, seconds):
        # Sleep in small chunks so Stop / Pause take effect quickly.
        end = time.time() + max(0.0, float(seconds or 0))
        while time.time() < end:
            if self.send_state.get("stop"):
                break
            time.sleep(min(0.2, end - time.time()))

    def _log(self, server, email, subject, status, error):
        # Group 2: batch saves — append in memory, flush to disk
        # every 20 log rows (or on campaign end / stop), instead of
        # rewriting the whole mailforge_data.json on every email.
        if status == "sent" and server:
            self.store.record_sent(server)
        self.store.data["log"].append(dict(
            time=datetime.now().isoformat(timespec="seconds"),
            server_id=server["id"] if server else "",
            server=server.get("name", "") if server else "",
            email=email, subject=subject, status=status, error=error))
        self._pending_saves = getattr(self, "_pending_saves", 0) + 1
        self._flush_save()

    def _say(self, text):
        self.send_log.insert("end", text + "\n"); self.send_log.see("end")

    # -- campaign resume (Group 1) --------------------------------
    def _progress(self, key):
        return self.store.data.setdefault("campaign_progress", {}).get(key or "")
    def _mark_progress_sent(self, key, email):
        if not key:
            return
        prog = self.store.data.setdefault("campaign_progress", {}).setdefault(
            key, dict(sent_emails=[], failed_emails=[], list="", template=""))
        sent = prog.setdefault("sent_emails", [])
        if email.lower() not in {e.lower() for e in sent}:
            sent.append(email)
        failed = prog.setdefault("failed_emails", [])
        prog["failed_emails"] = [e for e in failed
                                 if e.lower() != email.lower()]
    def _mark_progress_failed(self, key, email):
        if not key:
            return
        prog = self.store.data.setdefault("campaign_progress", {}).setdefault(
            key, dict(sent_emails=[], failed_emails=[], list="", template=""))
        failed = prog.setdefault("failed_emails", [])
        if email.lower() not in {e.lower() for e in failed}:
            failed.append(email)
    def _clear_progress(self, key):
        if key:
            self.store.data.setdefault("campaign_progress", {}).pop(key, None)

    def _start_send(self):
        if self.send_state["running"]:
            messagebox.showinfo(APP_NAME, "A campaign is already running."); return
        lst, tpl, delay = self._campaign_inputs()
        servers = [s for s in self.store.data["servers"] if s.get("active", True)]
        if not lst or not tpl:
            messagebox.showinfo(APP_NAME, "Pick a contact list and a template."); return
        if not servers:
            messagebox.showinfo(APP_NAME, "Add at least one SMTP server first."); return
        if not lst.get("contacts"):
            messagebox.showinfo(APP_NAME, "That contact list is empty."); return
        # Resume: if this campaign name already sent to some contacts,
        # offer to continue from there instead of re-sending from the top.
        camp_name = self.camp_name.get().strip()
        if not camp_name:
            # T5: unnamed campaigns still get resume, under an
            # automatic name derived from list + template.
            camp_name = f"{lst['name']} -> {tpl['name']}"
            self.camp_name.insert(0, camp_name)
        key = progress_key(camp_name, lst["name"], tpl["name"])
        resume_emails = set()
        prog = self._progress(key)
        if prog is None:
            # Legacy (pre-v1.4) progress was keyed by name only; adopt
            # it only when its list/template match (or are blank).
            legacy = self._progress(camp_name)
            if legacy and legacy.get("list", "") in ("", lst["name"]) \
                    and legacy.get("template", "") in ("", tpl["name"]):
                prog = legacy
                self.store.data["campaign_progress"][key] = prog
                self.store.data["campaign_progress"].pop(camp_name, None)
        already = prog.get("sent_emails", []) if prog else []
        failed_before = prog.get("failed_emails", []) if prog else []
        if already or failed_before:
            if messagebox.askyesno(
                    APP_NAME,
                    f"This campaign (same name, list and template) "
                    f"already sent to {len(already)} contact(s)"
                    + (f", with {len(failed_before)} failure(s) that "
                       f"will be retried" if failed_before else "")
                    + f".\n\nResume from where it stopped?\n"
                    f"Yes = resume (skip the {len(already)} already sent), "
                    f"No = start over and send to everyone again."):
                resume_emails = {e.lower() for e in already}
            else:
                self._clear_progress(key)
                self.store.save()
        p = self.store.data.setdefault("campaign_progress", {}).setdefault(
            key, dict(sent_emails=[], failed_emails=[], list="", template=""))
        p["name"] = camp_name
        p["list"] = lst["name"]; p["template"] = tpl["name"]
        p.setdefault("failed_emails", [])
        self.store.save()
        # Group 4: read the visible batch-pause fields here, on the
        # main thread — the worker thread must not read Tk widgets.
        try:
            batch_size = int(self.camp_batch_size.get() or 0)
        except Exception:
            batch_size = 0
        try:
            batch_pause = float(self.camp_batch_pause.get() or 0)
        except Exception:
            batch_pause = 0.0
        self.send_state = dict(running=True, paused=False, stop=False)
        self._update_button_states()
        _reply_to = self.camp_reply.get().strip() if hasattr(self, "camp_reply") else ""
        self.send_thread = threading.Thread(
            target=self._send_worker,
            args=(lst, tpl, delay, servers, key, resume_emails,
                  max(0, batch_size), max(0.0, batch_pause), _reply_to),
            daemon=True)
        self.send_thread.start()

    def _pause_send(self):
        if self.send_state["running"]:
            self.send_state["paused"] = not self.send_state["paused"]
            self._say("Paused." if self.send_state["paused"] else "Resumed.")

    def _stop_send(self):
        self.send_state["stop"] = True

    def _send_worker(self, lst, tpl, delay, servers, camp_name="", resume_emails=None,
                     batch_size=0, batch_pause=0.0, reply_to=""):
        # Group 2: one reused SMTP connection per server (conns),
        # cached daily counts via Store.sent_today(), batched saves
        # via _log()/_flush_save(), throttled UI refresh.
        # Group 3: transient failures retried via send_with_retry().
        # Group 4: batch pause after every batch_size sends.
        black = {b.lower() for b in self.store.data["blacklist"]}
        skip_black = self.store.data["settings"].get("skip_blacklist", True)
        contacts, _seen = [], set()
        for _c in lst.get("contacts", []):
            _e = (_c.get("email", "") or "").strip().lower()
            if _e in _seen:
                continue
            _seen.add(_e); contacts.append(_c)
        total = len(contacts); done = sent = failed = skipped = resumed = 0
        resume_emails = resume_emails or set()
        sendable, n_black, n_invalid = self._sendable_contacts(lst)
        capped_out = False
        idx = 0  # rotation pointer
        last_send_per_server = {}
        conns = {}
        sent_since_batch = 0
        self.after(0, lambda: self._say(
            f"Starting: {total} recipients ({len(sendable)} sendable, "
            f"{n_black} blacklisted, {n_invalid} invalid), "
            f"{len(servers)} server(s), delay {delay}s. Official daily "
            f"caps are enforced."))
        try:
            for contact in contacts:
                while self.send_state["paused"] and not self.send_state["stop"]:
                    time.sleep(0.4)
                if self.send_state["stop"]:
                    self.after(0, lambda: self._say(
                        "Stopped by user. Progress saved - start the same "
                        "campaign again to resume."))
                    break
                done += 1
                email = contact.get("email", "")
                if email.lower() in resume_emails:
                    resumed += 1
                    self.after(0, lambda d=done: self.progress.config(
                        maximum=total, value=d))
                    continue
                if skip_black and email.lower() in black:
                    skipped += 1
                    self._log(None, email, tpl.get("subject", ""), "skipped-blacklist", "")
                    continue
                if not EMAIL_RE.match(email):
                    skipped += 1
                    self._log(None, email, tpl.get("subject", ""), "skipped-invalid", "")
                    continue
                # --- pick next server that is under its official cap -----
                # Group 2: call remaining() once per candidate, not twice.
                server = None
                for _ in range(len(servers)):
                    cand = servers[idx % len(servers)]; idx += 1
                    left = self.store.remaining(cand)
                    if left is None or left > 0:
                        server = cand; break
                if server is None:
                    self.after(0, lambda: self._say(
                        "ALL servers have reached their official daily limit. "
                        "Campaign auto-paused - add another server or wait "
                        "until tomorrow."))
                    capped_out = True
                    self._log(None, email, "", "paused-all-capped",
                              "All SMTP servers at their official daily limit")
                    break
                # --- per-minute rate cap --------------------------------
                pm = server.get("per_minute")
                if pm:
                    wait = 60.0 / float(pm) - (time.time() - last_send_per_server.get(server["id"], 0))
                    if wait > 0:
                        self._sleep_interruptible(min(wait, 60))
                        if self.send_state["stop"]:
                            break
                # --- send, with retry for transient failures ------------
                ok, err, attempts = send_with_retry(
                    server, contact, tpl, conns,
                    stop_check=lambda: self.send_state["stop"], reply_to=reply_to)
                if ok:
                    last_send_per_server[server["id"]] = time.time()
                    sent += 1
                    sent_since_batch += 1
                    self._mark_progress_sent(camp_name, email)
                    self._log(server, email, personalise(tpl.get("subject", ""), contact), "sent", "")
                    self.after(0, lambda e=email, s=server: self._say(f"Sent -> {e}  via {s.get('name','')}"))
                    # Group 4: batch pause (visible campaign setting).
                    if (batch_size > 0 and batch_pause > 0
                            and sent_since_batch >= batch_size
                            and done < total and not self.send_state["stop"]):
                        self.after(0, lambda: self._say(
                            f"Batch pause: {batch_pause:g}s after "
                            f"{batch_size} sends."))
                        self._flush_save()
                        self._sleep_interruptible(batch_pause)
                        sent_since_batch = 0
                else:
                    failed += 1
                    self._mark_progress_failed(camp_name, email)
                    self._log(server, email, tpl.get("subject", ""), "failed", err)
                    retry_note = f" (after {attempts} attempts)" if attempts > 1 else ""
                    self.after(0, lambda e=email, err=err, rn=retry_note: self._say(f"FAILED -> {e}{rn}: {err}"))
                # Group 2: refresh the server/dashboard counts at most
                # every 20 emails, not after every single email.
                if done % 20 == 0 or done >= total:
                    self.after(0, lambda d=done: (
                        self.progress.config(maximum=total, value=d),
                        self._refresh_servers(), self._refresh_dashboard()))
                else:
                    self.after(0, lambda d=done: self.progress.config(
                        maximum=total, value=d))
                if delay:
                    self._sleep_interruptible(delay)
        except Exception as e:  # T21: never wedge in "running"
            self.after(0, lambda e=e: self._say(
                f"Campaign stopped by an internal error: {e} "
                f"Progress is saved; start again to resume."))
        finally:
            for conn in list(conns.values()):
                _close_conn(conn)
            conns.clear()
            # T6: progress is cleared only when every sendable contact
            # succeeded (or was skipped/resumed). Failures or a cap-out
            # keep progress, so resume retries exactly what's left.
            completed = (not self.send_state["stop"] and not capped_out
                         and done >= total and failed == 0)
            if completed:
                self._clear_progress(camp_name)
            self._pending_saves = getattr(self, "_pending_saves", 0) + 1
            self._flush_save(force=True)
            self.send_state["running"] = False
            self.send_state["paused"] = False
            self.after(0, lambda: (
                self._say(f"Finished. Sent: {sent}  Failed: {failed}  "
                          f"Skipped: {skipped}  Resumed (already sent): {resumed}"
                          + ("" if completed else
                             "  Progress kept — start again to resume/retry.")),
                self.refresh_all()))

    # ---------------- Send Limits tab ------------------------------
    def _limits_tab(self):
        frame, tree = self._make_tree(self.tab_limits, [
            ("provider", "Provider", 210, "w", True),
            ("daily", "Daily cap", 130, "e", False),
            ("minute", "Per minute", 100, "e", False),
            ("message", "Per message", 110, "e", False),
            ("notes", "Notes", 460, "w", True)])
        frame.pack(fill="both", expand=True)
        for i, p in enumerate(PROVIDERS):
            tree.insert("", "end", tags=("odd" if i % 2 else "even",),
                        values=(
                p["name"],
                p["daily"] if p["daily"] is not None else "Per account / plan",
                p["per_minute"] if p["per_minute"] else "-",
                p["per_message"] if p["per_message"] else "-",
                p["notes"] + (f" Monthly cap {p['monthly']} enforced."
                              if p.get("monthly") else "")))
        self._wrap_label(
            self.tab_limits,
            "These are the providers' official published limits, "
            "enforced per calendar day. Where a provider publishes "
            "no fixed cap, or your quota is account-specific (e.g. "
            "Amazon SES production), enter your approved quota on "
            "that server — any auto-filled cap can be overridden in "
            "the server editor. Trial/free tiers (Workspace trial, "
            "SES sandbox, SendGrid/Mailgun free) are chosen in the "
            "server editor's provider picker. "
            "MailForge Pro by Tetra Technology.",
            style="Muted.TLabel").pack(anchor="w", fill="x", pady=8)

    # ---------------- Reports / Log --------------------------------
    def _reports_tab(self):
        search_row = ttk.Frame(self.tab_reports)
        search_row.pack(fill="x", pady=(0, 6))
        ttk.Label(search_row, text="Search log:").pack(side="left")
        self.log_search_var = tk.StringVar()
        self.log_search = ttk.Entry(search_row,
                                    textvariable=self.log_search_var, width=40)
        self.log_search.pack(side="left", padx=6)
        self.log_search.bind("<KeyRelease>", lambda e: self._refresh_log())
        frame, self.log_tree = self._make_tree(self.tab_reports, [
            ("time", "Time", 150, "w", False),
            ("server", "Server", 130, "w", True),
            ("email", "Email", 220, "w", True),
            ("subject", "Subject", 260, "w", True),
            ("status", "Status", 140, "w", False),
            ("error", "Error", 280, "w", True)])
        frame.pack(fill="both", expand=True)
        self.log_empty = ttk.Label(
            self.tab_reports, style="Muted.TLabel",
            text="No emails logged yet — sent, failed and skipped "
                 "messages will appear here.")
        self.log_empty.pack(anchor="w", pady=(4, 0))
        bar = ttk.Frame(self.tab_reports); bar.pack(fill="x", pady=8)
        ttk.Button(bar, text="Refresh", command=self._refresh_log).pack(side="left")
        ttk.Button(bar, text="Export report to CSV (Excel)",
                   style="Primary.TButton",
                   command=self._export_csv).pack(side="left", padx=6)
        ttk.Button(bar, text="Clear log", style="Danger.TButton",
                   command=self._clear_log).pack(side="left")

    def _refresh_log(self):
        if not hasattr(self, "log_tree"):
            return
        self.log_tree.delete(*self.log_tree.get_children())
        # v1.3 search: filter by recipient / server / subject / status / error.
        _q = (self.log_search_var.get() if hasattr(self, "log_search_var") else "").strip().lower()
        _rows = self.store.data["log"]
        if _q:
            _rows = [r for r in _rows if _q in " ".join(str(r.get(k, "")) for k in
                        ("time", "server", "email", "subject", "status", "error")).lower()]
        for i, r in enumerate(_rows[-2000:]):
            status = str(r.get("status", ""))
            tag = ("sent" if status == "sent" else
                   "failed" if status == "failed" else
                   "skipped" if status.startswith(("skipped", "paused"))
                   else "odd" if i % 2 else "even")
            self.log_tree.insert("", "end", tags=(tag,), values=(
                r.get("time", ""), r.get("server", ""), r.get("email", ""),
                r.get("subject", ""), status, r.get("error", "")))
        if hasattr(self, "log_empty"):
            self.log_empty.pack(anchor="w", pady=(4, 0)) \
                if not _rows else self.log_empty.pack_forget()

    def _export_csv(self):
        path = filedialog.asksaveasfilename(
            defaultextension=".csv", filetypes=[("CSV", "*.csv")],
            initialfile=f"mailforge-report-{date.today().isoformat()}.csv")
        if not path:
            return
        with open(path, "w", newline="", encoding="utf-8") as f:
            w = csv.writer(f)
            w.writerow([f"MailForge Pro report - {APP_COPYRIGHT}"])
            w.writerow(["time", "server", "email", "subject", "status", "error"])
            for r in self.store.data["log"]:
                w.writerow([csv_safe_cell(r.get(k, "")) for k in
                            ("time", "server", "email", "subject", "status", "error")])
        messagebox.showinfo(APP_NAME, f"Report saved:\n{path}")

    def _clear_log(self):
        if not self._guard_not_sending("clear the log"):
            return
        if messagebox.askyesno(APP_NAME, "Clear the whole send log? "
                               "Today's sent counts are kept separately, "
                               "so clearing the log does NOT reset them."):
            self.store.data["log"] = []; self.store.save(); self.refresh_all()

# ------------------------------------------------------------------
# Dialogs
# ------------------------------------------------------------------
class ServerDialog(tk.Toplevel if tk is not None else object):
    FIELDS = [
        ("name", "Server name (e.g. My Gmail)"),
        ("host", "SMTP host (e.g. smtp.gmail.com)"),
        ("port", "Port (587 STARTTLS / 465 SSL / 25)"),
        ("username", "Username / login email"),
        ("password", "Password / App Password"),
        ("from_email", "From email"),
        ("from_name", "From name"),
        ("daily_limit", "Daily limit (auto-filled from provider, editable)"),
        ("per_minute", "Per-minute limit (optional)"),
    ]
    def __init__(self, parent, server=None):
        super().__init__(parent)
        self.title("SMTP server")
        self.result = None
        self.entries = {}
        row = 0
        for key, label in self.FIELDS:
            ttk.Label(self, text=label).grid(row=row, column=0, sticky="w", padx=8, pady=3)
            show = "*" if key == "password" else ""
            e = ttk.Entry(self, width=46, show=show)
            e.grid(row=row, column=1, padx=8, pady=3)
            if server and server.get(key) is not None:
                val = server.get(key)
                if key == "password" and str(val).startswith("DPAPI:"):
                    val = dpapi_decrypt(val) or ""
                e.insert(0, str(val))
            self.entries[key] = e; row += 1
        # Group 3: warn about plain-text storage right where the
        # password is entered, not only in the README.
        ttk.Label(self, wraplength=520, text=(
            "On Windows, passwords are encrypted with Windows DPAPI when "
            "saved. On macOS / Linux they are stored in plain text in "
            "mailforge_data.json — keep that file private, never share it, "
            "and use an App Password, not your main password.")).grid(
                row=row, column=0, columnspan=2, padx=8, pady=4); row += 1
        ttk.Label(self, text="Security").grid(row=row, column=0, sticky="w", padx=8, pady=3)
        self.security = ttk.Combobox(self, values=["STARTTLS", "SSL", "None"],
                                     state="readonly", width=43)
        self.security.set((server or {}).get("security", "STARTTLS"))
        self.security.grid(row=row, column=1, padx=8, pady=3); row += 1
        # Group 4: explicit provider / tier picker. "Auto-detect" is
        # the default; picking a tier fills its official cap, so a
        # Google Workspace account on smtp.gmail.com can be 2,000/day
        # instead of Gmail free's 500/day.
        ttk.Label(self, text="Provider / tier (explicit)").grid(row=row, column=0, sticky="w", padx=8, pady=3)
        self.provider_var = tk.StringVar(value="Auto-detect")
        self.provider_box = ttk.Combobox(
            self, textvariable=self.provider_var,
            values=["Auto-detect"] + [p["name"] for p in PROVIDERS],
            state="readonly", width=43)
        self.provider_box.grid(row=row, column=1, padx=8, pady=3); row += 1
        self.provider_box.bind("<<ComboboxSelected>>",
                               lambda e: self._on_provider_pick())
        self._orig_password = (server or {}).get("password", "") or ""
        self._provider_manual = False
        self._auto_caps = {}
        self._last_host = self.entries["host"].get().strip().lower()
        self._provider = (server or {}).get("provider", "Custom / Own server")
        if self._provider in [p["name"] for p in PROVIDERS]:
            self.provider_var.set(self._provider)
            # Not "manual": changing the host re-detects and refills
            # caps (T14); an explicit picker choice sets manual.
        self.provider_label = ttk.Label(self, text="")
        self.provider_label.grid(row=row, column=0, columnspan=2, padx=8, pady=4); row += 1
        self.entries["host"].bind("<FocusOut>", lambda e: self._autodetect())
        self.entries["username"].bind("<FocusOut>", lambda e: self._autodetect())
        if not server:
            self.entries["port"].insert(0, "587")
        bar = ttk.Frame(self); bar.grid(row=row, column=0, columnspan=2, pady=10)
        ttk.Button(bar, text="Detect provider", command=self._autodetect).pack(side="left")
        ttk.Button(bar, text="Save", style="Primary.TButton",
                   command=self._save).pack(side="left", padx=8)
        ttk.Button(bar, text="Cancel", command=self.destroy).pack(side="left")
        if parent is not None and hasattr(parent, "_setup_dialog"):
            parent._setup_dialog(self, focus=self.entries["name"],
                                 on_save=self._save)
        self.grab_set(); self.wait_window()

    def _on_provider_pick(self):
        # Group 4: an explicit tier pick fills its official cap
        # immediately (overwriting the auto-detected cap), because
        # that is what the user just asked for.
        name = self.provider_var.get()
        p = next((x for x in PROVIDERS if x["name"] == name), None)
        if p is None:
            self._provider_manual = False
            self._autodetect()
            return
        self._provider_manual = True
        self._provider = p["name"]
        self.provider_label.config(text=f"Provider: {p['name']} - {p['notes']}")
        self._monthly_limit = p.get("monthly")
        for key, val in (("daily_limit", p["daily"]),
                         ("per_minute", p["per_minute"])):
            e = self.entries[key]
            e.delete(0, "end")
            if val is not None:
                e.insert(0, str(val))
            self._auto_caps[key] = "" if val is None else str(val)

    def _autodetect(self):
        # T14: refill caps when the host changed (Gmail -> Outlook
        # must not keep 500/day), but never overwrite a cap the user
        # typed themselves (differs from the last auto-filled value).
        if getattr(self, "_provider_manual", False):
            return
        host = self.entries["host"].get().strip().lower()
        host_changed = host != getattr(self, "_last_host", "")
        p = detect_provider(host, self.entries["username"].get())
        self.provider_label.config(text=f"Provider: {p['name']} - {p['notes']}")
        if hasattr(self, "provider_var"):
            self.provider_var.set(p["name"])
        self._monthly_limit = p.get("monthly")
        for key, val in (("daily_limit", p["daily"]),
                         ("per_minute", p["per_minute"])):
            e = self.entries[key]
            current = e.get().strip()
            auto_before = self._auto_caps.get(key)
            if current == "" or (host_changed and current == auto_before):
                e.delete(0, "end")
                if val is not None:
                    e.insert(0, str(val))
                self._auto_caps[key] = "" if val is None else str(val)
        self._provider = p["name"]
        self._last_host = host

    def _save(self):
        def num(key):
            v = self.entries[key].get().strip()
            return int(v) if v.isdigit() else None
        host = self.entries["host"].get().strip()
        if not host:
            messagebox.showerror(APP_NAME, "SMTP host is required.", parent=self)
            return
        security = self.security.get()
        username = self.entries["username"].get().strip()
        # Group 3: plain-text login needs explicit confirmation here,
        # and is still refused by smtp_connect() unless this flag is set.
        allow_plain = False
        if security == "None" and username:
            if not messagebox.askyesno(
                    APP_NAME,
                    "Security 'None' will send your password UNENCRYPTED "
                    "over plain SMTP.\n\nUse STARTTLS (port 587) or SSL "
                    "(port 465) instead if your provider supports it.\n\n"
                    "Save anyway with plain-text login?",
                    parent=self):
                return
            allow_plain = True
        from_email = self.entries["from_email"].get().strip()
        if from_email:
            try:
                from_email = validate_email_address(from_email, "From email")
            except ValueError as e:
                messagebox.showerror(APP_NAME, str(e), parent=self)
                return
        if getattr(self, "_provider_manual", False):
            pass
        else:
            self._autodetect()
        password = self.entries["password"].get()
        if not password and str(self._orig_password).startswith("DPAPI:"):
            # T20: blank field because DPAPI could not decrypt here;
            # never overwrite the stored value with blank.
            password = self._orig_password
        self.result = dict(
            name=self.entries["name"].get().strip() or host,
            host=host, port=num("port") or 587,
            username=username,
            password=password,
            from_email=from_email,
            from_name=self.entries["from_name"].get().strip(),
            daily_limit=num("daily_limit"), per_minute=num("per_minute"),
            monthly_limit=getattr(self, "_monthly_limit", None),
            security=security, active=True, allow_plain_login=allow_plain,
            provider=getattr(self, "_provider", "Custom / Own server"))
        self.destroy()

class TemplateDialog(tk.Toplevel if tk is not None else object):
    def __init__(self, parent, template=None):
        super().__init__(parent)
        self.title("Template"); self.result = None
        ttk.Label(self, text="Template name").grid(row=0, column=0, sticky="w", padx=8, pady=3)
        self.name_e = ttk.Entry(self, width=60); self.name_e.grid(row=0, column=1, padx=8, pady=3)
        ttk.Label(self, text="Subject").grid(row=1, column=0, sticky="w", padx=8, pady=3)
        self.subj_e = ttk.Entry(self, width=60); self.subj_e.grid(row=1, column=1, padx=8, pady=3)
        ttk.Label(self, text="Format").grid(row=2, column=0, sticky="w", padx=8, pady=3)
        self.fmt = ttk.Combobox(self, values=["Plain text", "HTML"],
                                state="readonly", width=58)
        self.fmt.set("Plain text"); self.fmt.grid(row=2, column=1, padx=8, pady=3)
        ttk.Label(self, text="Reply-To (optional)").grid(row=3, column=0, sticky="w", padx=8, pady=3)
        self.reply_e = ttk.Entry(self, width=60); self.reply_e.grid(row=3, column=1, padx=8, pady=3)
        ttk.Label(self, text="Body").grid(row=4, column=0, sticky="nw", padx=8, pady=3)
        body_frame = ttk.Frame(self)
        body_frame.grid(row=4, column=1, padx=8, pady=3, sticky="nsew")
        self.body = tk.Text(body_frame, width=72, height=16, wrap="word")
        ybar = ttk.Scrollbar(body_frame, orient="vertical",
                             command=self.body.yview)
        self.body.configure(yscrollcommand=ybar.set)
        self.body.grid(row=0, column=0, sticky="nsew")
        ybar.grid(row=0, column=1, sticky="ns")
        body_frame.rowconfigure(0, weight=1)
        body_frame.columnconfigure(0, weight=1)
        if parent is not None and hasattr(parent, "_register_text"):
            parent._register_text(self.body)
        if template:
            self.name_e.insert(0, template.get("name", ""))
            self.subj_e.insert(0, template.get("subject", ""))
            self.fmt.set(template.get("format", "Plain text"))
            self.reply_e.insert(0, template.get("reply_to", ""))
            self.body.insert("1.0", template.get("body", ""))
        else:
            self.body.insert("1.0", "Hello {name},\n\nWrite your message here.\n\nBest regards")
        bar = ttk.Frame(self); bar.grid(row=5, column=0, columnspan=2, pady=10)
        ttk.Button(bar, text="Save", style="Primary.TButton",
                   command=self._save).pack(side="left")
        ttk.Button(bar, text="Cancel", command=self.destroy).pack(side="left", padx=8)
        if parent is not None and hasattr(parent, "_setup_dialog"):
            parent._setup_dialog(self, focus=self.name_e)
            self.bind("<Control-Return>", lambda e: self._save())
        self.grab_set(); self.wait_window()

    def _save(self):
        if not self.name_e.get().strip():
            messagebox.showerror(APP_NAME, "Template name is required.", parent=self)
            return
        reply = self.reply_e.get().strip()
        if reply:
            try:
                reply = validate_email_address(reply, "Reply-To")
            except ValueError as e:
                messagebox.showerror(APP_NAME, str(e), parent=self)
                return
        self.result = dict(name=self.name_e.get().strip(),
                           subject=self.subj_e.get(),
                           format=self.fmt.get(),
                           reply_to=reply,
                           body=self.body.get("1.0", "end").rstrip())
        self.destroy()

def main():
    if tk is None:
        print("MailForge Pro needs Tkinter (included with the "
              "python.org installer).")
        return
    lock = acquire_single_instance()
    if lock is None:
        # T13: a second instance would clobber data / double-spend caps.
        root = tk.Tk(); root.withdraw()
        messagebox.showerror(
            APP_NAME, "MailForge Pro is already running. "
            "Use the open window instead of starting a second copy.")
        root.destroy()
        return
    app = App()
    app._instance_lock = lock
    app.mainloop()

if __name__ == "__main__":
    main()
