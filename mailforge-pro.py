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
- Campaigns: saved/clone/rename, delay, batch pause, preflight
  checklist, scheduling + send window while the app is open,
  attachments, A/B subject split, CC/BCC (cap-counted), dry-run
  simulation, pause / resume / stop
- Suppression centre (addresses + whole domains incl.
  subdomains, import/export with reason/source, ALWAYS
  honoured), footer/postal block, seed-list tests, consent
  source/date fields, guided SPF/DKIM/DMARC checklist (no DNS
  lookups), full-workspace zip export/import with attachments
- Local analytics by campaign (stable ID) x variant, template
  and server, with date-range filter (no tracking pixels, no
  open/click tracking, by design)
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
import hashlib
import logging
import math
import mimetypes
import csv
import html as _html
import json
import os
import random
import re
import smtplib
import ssl
import shutil
import tempfile
import threading
import time
import zipfile
import uuid
from datetime import date, datetime
from email.message import EmailMessage
from email.utils import formataddr
try:
    import tkinter as tk
    from tkinter import filedialog, messagebox, simpledialog, ttk
except Exception:  # headless test/CI environments without Tk
    tk = None
    filedialog = messagebox = simpledialog = ttk = None

# Theme failures (v1.9 M3) and other diagnostics go here; with no
# logging configured they land on stderr, so a terminal launch
# shows them instead of swallowing them silently.
logger = logging.getLogger("mailforge")

APP_NAME = "MailForge Pro"
APP_COPYRIGHT = "Copyright (c) 2026 Tetra Technology. Licensed under the Apache License, Version 2.0."
APP_OWNER = "Tetra Technology"
APP_VERSION = "3.1.0"  # v3.1: orphan delete names the failed files; capture script finally guard (destroy cannot skip temp cleanup)
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_FILE = os.path.join(BASE_DIR, "mailforge_data.json")
LEGACY_DATA_FILE = os.path.join(BASE_DIR, "atlas_data.json")  # pre-rename name, migrated on load (T1)
EMAIL_RE = re.compile(r"^[^@\s]+@(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}$")
DOMAIN_RE = re.compile(r"^(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,}$")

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
        if dec is None:
            raise ValueError(
                "Stored password is DPAPI-encrypted and cannot be "
                "decrypted on this PC/user. Re-enter the password "
                "for this server (the stored value was not changed).")
        return dec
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
    known = {str(k).lower() for k in (contact or {})}
    found = re.findall(r"\{([a-zA-Z0-9_]+)(?::[^{}]*)?\}", expanded)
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
        fallback = m.group(2)
        if key not in lookup:
            if fallback is None:
                return m.group(0)
            value = fallback
        else:
            value = lookup[key] or (fallback if fallback is not None else "")
        return _html.escape(value, quote=True) if escape_html else value
    return re.sub(r"\{([a-zA-Z0-9_]+)(?::([^{}]*))?\}", repl,
                  spin(text or ""))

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

def parse_int_field(text, label, allow_blank=False, minimum=None,
                    maximum=None):
    """Strict numeric field parsing: a typo is an error, never a
    silent 'no cap' (v1.5 A). Returns int or None (blank+allowed)."""
    raw = str(text or "").strip()
    if not raw:
        if allow_blank:
            return None
        raise ValueError(f"{label} is required.")
    try:
        value = int(raw, 10)
    except ValueError:
        raise ValueError(f"{label} must be a whole number, got {raw!r}.") from None
    if minimum is not None and value < minimum:
        raise ValueError(f"{label} must be at least {minimum}.")
    if maximum is not None and value > maximum:
        raise ValueError(f"{label} must be at most {maximum}.")
    return value

def parse_float_field(text, label, allow_blank=False, minimum=None,
                      maximum=None):
    raw = str(text or "").strip()
    if not raw:
        if allow_blank:
            return None
        raise ValueError(f"{label} is required.")
    try:
        value = float(raw)
    except ValueError:
        raise ValueError(f"{label} must be a number, got {raw!r}.") from None
    if not math.isfinite(value):
        raise ValueError(f"{label} must be a finite number.")
    if minimum is not None and value < minimum:
        raise ValueError(f"{label} must be at least {minimum}.")
    if maximum is not None and value > maximum:
        raise ValueError(f"{label} must be at most {maximum}.")
    return value

def unique_name(name, existing):
    """Return name, or 'name (2)', 'name (3)'... not in existing
    (case-insensitive). Duplicate names must never share identity."""
    taken = {str(x).strip().lower() for x in existing}
    base = str(name or "").strip() or "Untitled"
    if base.lower() not in taken:
        return base
    n = 2
    while f"{base} ({n})".lower() in taken:
        n += 1
    return f"{base} ({n})"

def new_id(prefix=""):
    return prefix + uuid.uuid4().hex

# ------------------------------------------------------------------
# Local storage
# ------------------------------------------------------------------
SCHEMA_VERSION = 3  # v1.5: log attribution (campaign/template/variant/server)

def empty_data():
    return dict(schema_version=SCHEMA_VERSION,
                servers=[], lists=[], templates=[], campaigns=[],
                blacklist=[], log=[], daily_counts={}, monthly_counts={},
                campaign_progress={}, suppression={}, onboarding=dict(
                tested=False, test_sent=False), settings=dict(
                    delay_seconds=5, skip_blacklist=True,
                    theme="Light", footer_text="", postal_address="",
                    auto_suppress=False, domain_delay=0,
                    seed_emails="", log_retention_days=0,
                    auto_backup=True))
                # NOTE (v1.2, Group 4): batch_size / batch_pause /
                # verify_before_send were stored but never enforced and
                # had no UI, so they were removed. Batch pause is now
                # a visible per-campaign field (off by default), and
                # format/blacklist validation runs on every send.

def _finite_walk(value, path="data"):
    if isinstance(value, float) and not math.isfinite(value):
        return f"'{path}' must be a finite number"
    if isinstance(value, dict):
        for k, v in value.items():
            err = _finite_walk(v, f"{path}.{k}")
            if err:
                return err
    elif isinstance(value, list):
        for i, v in enumerate(value):
            err = _finite_walk(v, f"{path}[{i}]")
            if err:
                return err
    return ""

def _is_int(value):
    return isinstance(value, int) and not isinstance(value, bool)

def _normalise_progress_lists(prog):
    """One list per recipient (v2.2 L1): a confirmed send wins
    over uncertainty, and uncertainty wins over a plain failure.
    A v2.1 file can already hold a dual-listed address (certain
    failure in run 1, send-phase disconnect on resume in run 2),
    so loading normalises it instead of carrying it silently.
    Within a list, duplicates are dropped, first occurrence kept."""
    def _dedup(items):
        seen = set()
        out = []
        for e in items or []:
            if str(e).lower() not in seen:
                seen.add(str(e).lower())
                out.append(e)
        return out
    sent = _dedup(prog.get("sent_emails"))
    sent_lower = {e.lower() for e in sent}
    uncertain = [e for e in _dedup(prog.get("uncertain_emails"))
                 if e.lower() not in sent_lower]
    uncertain_lower = {e.lower() for e in uncertain}
    failed = [e for e in _dedup(prog.get("failed_emails"))
              if e.lower() not in sent_lower
              and e.lower() not in uncertain_lower]
    prog["sent_emails"] = sent
    prog["uncertain_emails"] = uncertain
    prog["failed_emails"] = failed


def validate_data(loaded):
    """Deep-validate/normalise a loaded data dict (v1.5 A1: nested
    junk must be rejected BEFORE the file is replaced, a future
    schema is refused rather than silently downgraded, and
    Infinity/NaN never survive). Returns (data, error); error ''
    when usable. Unknown extra keys are kept (finite-checked)."""
    if not isinstance(loaded, dict):
        return None, "top level is not a JSON object"
    loaded = copy.deepcopy(loaded)
    err = _finite_walk(loaded)
    if err:
        return None, err
    schema = loaded.get("schema_version", 1)
    if not _is_int(schema) or schema < 1:
        return None, "'schema_version' must be a positive whole number"
    if schema > SCHEMA_VERSION:
        return None, (f"data file schema v{schema} is newer than this "
                      f"app supports (v{SCHEMA_VERSION}); update "
                      "MailForge Pro instead of restoring it here")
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
    base["blacklist"] = [x.strip().lower() for x in blacklist if x.strip()]
    for key in ("daily_counts", "monthly_counts"):
        value = loaded.get(key) or {}
        if not isinstance(value, dict):
            return None, f"'{key}' must be an object"
        for period, bucket in value.items():
            if not isinstance(bucket, dict) or not all(
                    _is_int(v) and v >= 0 for v in bucket.values()):
                return None, f"'{key}.{period}' must map servers to counts"
        base[key] = value
    progress = loaded.get("campaign_progress") or {}
    if not isinstance(progress, dict):
        return None, "'campaign_progress' must be an object"
    for key, prog in progress.items():
        if not isinstance(prog, dict):
            return None, f"'campaign_progress.{key}' must be an object"
        for field in ("sent_emails", "failed_emails",
                      "uncertain_emails"):
            emails = prog.get(field, [])
            if not isinstance(emails, list) or not all(
                    isinstance(e, str) for e in emails):
                return None, (f"'campaign_progress.{key}.{field}' "
                              "must be a list of email addresses")
            prog[field] = emails
        for field in ("name", "list", "template", "campaign_id",
                      "list_id", "template_id"):
            if prog.get(field) is not None and not isinstance(
                    prog[field], str):
                return None, (f"'campaign_progress.{key}.{field}' "
                              "must be text")
    base["campaign_progress"] = progress
    for key in ("settings", "onboarding"):
        value = loaded.get(key) or {}
        if not isinstance(value, dict):
            return None, f"'{key}' must be an object"
        base[key] = {**empty_data()[key], **value}
    # settings numerics/booleans
    delay = base["settings"].get("delay_seconds", 5)
    if isinstance(delay, bool) or not isinstance(delay, (int, float)) \
            or not math.isfinite(delay) or delay < 0:
        return None, "'settings.delay_seconds' must be a finite number >= 0"
    # v1.6 M5: type-check every v1.5 settings field — a restored
    # junk value must be rejected here, never crash the dashboard.
    for key in ("footer_text", "postal_address", "seed_emails"):
        if base["settings"].get(key) is not None and not isinstance(
                base["settings"][key], str):
            return None, f"'settings.{key}' must be text"
    for key in ("skip_blacklist", "auto_suppress", "auto_backup"):
        if key in base["settings"] and not isinstance(
                base["settings"][key], bool):
            return None, f"'settings.{key}' must be true or false"
    _dd = base["settings"].get("domain_delay", 0)
    if isinstance(_dd, bool) or not isinstance(_dd, (int, float)) \
            or not math.isfinite(_dd) or _dd < 0:
        return None, "'settings.domain_delay' must be a finite number >= 0"
    _ret = base["settings"].get("log_retention_days", 0)
    if not _is_int(_ret) or _ret < 0:
        return None, "'settings.log_retention_days' must be a whole number >= 0"
    for key in ("tested", "test_sent"):
        if key in base["onboarding"] and not isinstance(
                base["onboarding"][key], bool):
            return None, f"'onboarding.{key}' must be true or false"
    # servers
    for srv in base["servers"]:
        for key in ("name", "host", "username", "password", "from_email",
                    "from_name", "provider", "security"):
            if srv.get(key) is not None and not isinstance(srv[key], str):
                return None, f"server '{key}' must be text"
        for key in ("daily_limit", "per_minute", "monthly_limit", "port"):
            value = srv.get(key)
            if value is None or value == "":
                srv[key] = None if key != "port" else 587
                continue
            if isinstance(value, str) and value.strip().isdigit():
                value = int(value.strip())
            if not _is_int(value) or value < 0:
                return None, f"server '{key}' must be a whole number >= 0"
            srv[key] = value
        if not 1 <= srv["port"] <= 65535:
            return None, "server 'port' must be between 1 and 65535"
        sec = str(srv.get("security") or "STARTTLS").strip().upper()
        if sec not in ("STARTTLS", "SSL", "NONE"):
            return None, f"server security {srv.get('security')!r} is not recognised"
        srv["security"] = "None" if sec == "NONE" else sec
        for flag in ("active", "allow_plain_login", "auto_disabled",
                     "last_ok"):
            if flag in srv and not isinstance(srv[flag], bool):
                return None, f"server '{flag}' must be true or false"
        # v1.6 M5: warm-up / health / auto-disable fields (v1.5).
        for key in ("warmup_start_cap", "warmup_daily_increase"):
            value = srv.get(key)
            if value is None or value == "":
                srv[key] = None if key == "warmup_start_cap" else 0
                continue
            if isinstance(value, str) and value.strip().isdigit():
                value = int(value.strip())
            if not _is_int(value) or value < 0:
                return None, f"server '{key}' must be a whole number >= 0"
            srv[key] = value
        _ws = srv.get("warmup_start") or ""
        if not isinstance(_ws, str):
            return None, "server 'warmup_start' must be text (YYYY-MM-DD)"
        if _ws:
            try:
                date.fromisoformat(_ws)
            except ValueError:
                return None, "server 'warmup_start' must be YYYY-MM-DD"
        srv["warmup_start"] = _ws
        health = srv.get("health") or []
        if not isinstance(health, list) or not all(
                isinstance(h, dict) for h in health):
            return None, "server 'health' must be a list of objects"
        for h in health:
            if "ok" in h and not isinstance(h["ok"], bool):
                return None, "server health 'ok' must be true or false"
            for key in ("time", "error"):
                if h.get(key) is not None and not isinstance(h[key], str):
                    return None, f"server health '{key}' must be text"
        srv["health"] = health[-50:]
        for key in ("auto_disabled_reason", "last_error"):
            if srv.get(key) is not None and not isinstance(srv[key], str):
                return None, f"server '{key}' must be text"
    # lists + contacts
    for lst in base["lists"]:
        if not isinstance(lst.get("name", ""), str):
            return None, "list 'name' must be text"
        contacts = lst.get("contacts", [])
        if not isinstance(contacts, list) or not all(
                isinstance(c, dict) for c in contacts):
            return None, f"list '{lst.get('name','')}' contacts must be objects"
        for contact in contacts:
            for k, v in contact.items():
                if isinstance(v, (dict, list)):
                    return None, f"contact field '{k}' must be plain text"
                contact[k] = "" if v is None else str(v)
            if not isinstance(contact.get("email", ""), str):
                return None, "contact 'email' must be text"
        lst["contacts"] = contacts
    # templates / campaigns / log scalar fields
    for tpl in base["templates"]:
        for key in ("name", "subject", "body", "format", "reply_to"):
            if tpl.get(key) is not None and not isinstance(tpl[key], str):
                return None, f"template '{key}' must be text"
    for camp in base["campaigns"]:
        for key in ("name", "list", "template", "reply_to"):
            if camp.get(key) is not None and not isinstance(camp[key], str):
                return None, f"campaign '{key}' must be text"
        for key in ("delay", "batch_pause"):
            value = camp.get(key, 0)
            if isinstance(value, bool) or not isinstance(
                    value, (int, float)) or value < 0:
                return None, f"campaign '{key}' must be a number >= 0"
        if "batch_size" in camp and (not _is_int(camp["batch_size"])
                                     or camp["batch_size"] < 0):
            return None, "campaign 'batch_size' must be a whole number >= 0"
        for key in ("subject_b", "schedule_at", "window_start",
                    "window_end", "footer"):
            if camp.get(key) is not None and not isinstance(camp[key], str):
                return None, f"campaign '{key}' must be text"
        if camp.get("attachments") is not None and (
                not isinstance(camp["attachments"], list) or not all(
                    isinstance(a, str) for a in camp["attachments"])):
            return None, "campaign 'attachments' must be a list of paths"
        for key in ("ab_enabled", "auto_resume", "dry_run"):
            if key in camp and not isinstance(camp[key], bool):
                return None, f"campaign '{key}' must be true or false"
        _cd = camp.get("domain_delay", 0)
        if isinstance(_cd, bool) or not isinstance(_cd, (int, float)) \
                or _cd < 0:
            return None, "campaign 'domain_delay' must be a number >= 0"
        for key in ("cc", "bcc", "list_id", "template_id"):
            if camp.get(key) is not None and not isinstance(camp[key], str):
                return None, f"campaign '{key}' must be text"
    for row in base["log"]:
        for k, v in row.items():
            if isinstance(v, (dict, list)):
                return None, f"log field '{k}' must be plain text"
        # schema v3 attribution: old (v2) rows simply lack these
        for key in ("campaign", "campaign_id", "template",
                    "template_id", "variant"):
            row.setdefault(key, "")
    # ids: assign UUIDs where missing/duplicated; names unique
    for key, prefix in (("servers", "s"), ("templates", "t"),
                        ("lists", "l"), ("campaigns", "c")):
        seen_ids, seen_names = set(), []
        for item in base[key]:
            if not item.get("id") or item["id"] in seen_ids \
                    or not isinstance(item["id"], str):
                item["id"] = new_id(prefix)
            seen_ids.add(item["id"])
            name = str(item.get("name", "") or "").strip()
            if name:
                item["name"] = unique_name(name, seen_names)
                seen_names.append(item["name"])
    # v1.6 M12: identity references follow uniquified names. A
    # campaign/progress entry carrying list_id/template_id/
    # campaign_id is re-pointed at that object's (possibly
    # renamed) name; progress keys are rebuilt. Name-only legacy
    # references keep pointing at the first item of that name,
    # which is the only honest reading of ambiguous old data.
    _by_id = {key: {x["id"]: x for x in base[key]}
              for key in ("lists", "templates", "campaigns")}
    for camp in base["campaigns"]:
        lst = _by_id["lists"].get(camp.get("list_id", ""))
        if lst:
            camp["list"] = lst["name"]
        tpl = _by_id["templates"].get(camp.get("template_id", ""))
        if tpl:
            camp["template"] = tpl["name"]
    _new_progress = {}
    for _key, prog in base["campaign_progress"].items():
        camp = _by_id["campaigns"].get(prog.get("campaign_id", ""))
        if camp:
            prog["name"] = camp["name"]
        lst = _by_id["lists"].get(prog.get("list_id", ""))
        if lst:
            prog["list"] = lst["name"]
        tpl = _by_id["templates"].get(prog.get("template_id", ""))
        if tpl:
            prog["template"] = tpl["name"]
        # v1.7 H3: progress is keyed by stable campaign id when
        # one is stored, so a rename can never orphan resume state.
        if prog.get("campaign_id"):
            _key = progress_key_for(prog["campaign_id"], prog.get("name", ""),
                                    prog.get("list", ""),
                                    prog.get("template", ""))
        elif prog.get("name") and prog.get("list") and prog.get("template"):
            _key = progress_key(prog["name"], prog["list"],
                                prog["template"])
        if _key in _new_progress:  # merge, never lose resume state
            _old = _new_progress[_key]
            for _f in ("sent_emails", "failed_emails",
                       "uncertain_emails"):
                _seen = {e.lower() for e in _old.get(_f, [])}
                _old[_f] = list(_old.get(_f, [])) + [
                    e for e in prog.get(_f, [])
                    if e.lower() not in _seen]
        else:
            _new_progress[_key] = prog
        # v2.2 L1: a merged entry can still hold a dual-listed
        # address (two keys, one list each) — normalise it here
        # so no load path ever carries one.
        _normalise_progress_lists(_new_progress[_key])
    base["campaign_progress"] = _new_progress
    suppression = loaded.get("suppression") or {}
    if not isinstance(suppression, dict) or not all(
            isinstance(v, dict) for v in suppression.values()):
        return None, "'suppression' must map entries to objects"
    # v1.7 M5: normalise suppression keys (mixed case, bare
    # domains) and drop junk blacklist entries on load, so a
    # restored mixed-case key can never bypass the
    # always-honoured suppression check.
    _norm_suppression = {}
    for _entry, _meta in suppression.items():
        for key in ("reason", "source", "added", "updated"):
            if _meta.get(key) is not None and not isinstance(
                    _meta[key], str):
                return None, f"suppression '{key}' must be text"
        _norm = normalise_suppression_entry(_entry)
        if not _norm:
            continue
        if _norm in _norm_suppression:
            _old = _norm_suppression[_norm]
            for key in ("reason", "source", "added", "updated"):
                _old.setdefault(key, _meta.get(key, ""))
        else:
            _norm_suppression[_norm] = dict(_meta)
    base["suppression"] = _norm_suppression
    base["blacklist"] = sorted({
        normalise_suppression_entry(x)
        for x in base["blacklist"]} - {""})
    # v1.7 M12/validate extras: template format, schedule/window
    # formats, CC/BCC syntax, suppression key shape.
    for tpl in base["templates"]:
        if tpl.get("format") not in (None, "Plain text", "HTML"):
            return None, f"template format {tpl.get('format')!r} is not recognised"
    for camp in base["campaigns"]:
        _sched = str(camp.get("schedule_at") or "").strip()
        if _sched:
            try:
                datetime.strptime(_sched, "%Y-%m-%d %H:%M")
            except ValueError:
                return None, "campaign 'schedule_at' must be YYYY-MM-DD HH:MM"
        for _w in (camp.get("window_start", ""), camp.get("window_end", "")):
            _w = str(_w or "").strip()
            if _w:
                try:
                    _h, _m = _w.split(":")
                    if not (0 <= int(_h) < 24 and 0 <= int(_m) < 60):
                        raise ValueError
                except (ValueError, TypeError):
                    return None, "campaign send window must be HH:MM"
        for _field in ("cc", "bcc"):
            _raw = camp.get(_field, "")
            if _raw:
                try:
                    parse_address_list(_raw, _field.upper())
                except ValueError as e:
                    return None, str(e)
    for _entry in base["suppression"]:
        if normalise_suppression_entry(_entry) != _entry:
            return None, f"suppression entry {_entry!r} is not normalised"
    theme = str(base["settings"].get("theme", "Light")).strip().lower()
    base["settings"]["theme"] = "Dark" if theme == "dark" else "Light"
    for key, value in loaded.items():
        base.setdefault(key, value)
    base["schema_version"] = SCHEMA_VERSION
    return base, ""

def _reject_constant(value):
    raise ValueError(f"non-finite number {value!r} is not allowed in data")

def acquire_single_instance(lock_path=None):
    """Hold an OS file lock so two instances cannot clobber the
    data file / double-spend caps (T13). Returns the open handle
    to keep for the process lifetime, or None if already running.
    Best-effort: if locking is unavailable, returns a handle."""
    path = lock_path or (DATA_FILE + ".lock")
    try:
        handle = open(path, "a+")  # noqa: SIM115 - lock held for process life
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

def _log_row_recipients(row):
    """Recipients a log row accounts for (v1.8 M5): rows since v1.7
    store recipient_count; older rows count 1 (one message)."""
    try:
        return max(1, int(row.get("recipient_count") or 1))
    except (TypeError, ValueError):
        return 1


def _autohide_scrollbar(bar, first, last):
    """v2.7 A: grid a scrollbar only while its view is incomplete.
    A ttk Scrollbar whose view is complete still draws its trough
    as a dead grey strip, so a fitting table showed a track under
    every table and down its right edge. grid() with no arguments
    restores the bar's previous grid options."""
    bar.set(first, last)
    if float(first) > 0 or float(last) < 1:
        bar.grid()
    else:
        bar.grid_remove()


def _autohide_scrollbar_pack(bar, first, last):
    """v2.8 A: pack variant of _autohide_scrollbar, for the
    _scrollable canvas bar, which is packed (not gridded) —
    pack_forget() hides it, pack() with the same options
    restores it. The bar stays wired while hidden, so it
    re-appears the moment the view becomes incomplete."""
    bar.set(first, last)
    if float(first) > 0 or float(last) < 1:
        bar.pack(side="right", fill="y")
    else:
        bar.pack_forget()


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
                loaded = json.load(f, parse_constant=_reject_constant)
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
                    loaded = json.load(f, parse_constant=_reject_constant)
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
                    json.dump(snapshot, f, indent=1, ensure_ascii=False, allow_nan=False)
                    f.flush()
                    os.fsync(f.fileno())
                if os.path.exists(DATA_FILE):
                    try:
                        import shutil
                        shutil.copyfile(DATA_FILE, bak)
                    except Exception as e:
                        # v2.1 L2: a failed safety backup used to
                        # pass silently — the save still proceeds,
                        # but the .bak safety net is gone, so say so.
                        logger.warning(
                            "Could not back up data file before "
                            "save: %s", e)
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
    def record_sent(self, server, count=1):
        if not server:
            return
        with self._save_lock:
            self._record_sent_locked(server, count=count)
    def _record_sent_locked(self, server, count=1):
        count = max(1, int(count or 1))
        today = date.today().isoformat()
        day = self.data.setdefault("daily_counts", {}).setdefault(today, {})
        key = self._counter_key(server)
        day[key] = int(day.get(key, 0)) + count
        month = self.data.setdefault("monthly_counts", {}).setdefault(
            today[:7], {})
        month[key] = int(month.get(key, 0)) + count
        # Group 2: keep the cached daily count in step, so
        # sent_today() never needs to re-scan the log.
        ck = (today, key)
        if ck in self._today_cache:
            self._today_cache[ck] = int(self._today_cache[ck]) + count
    def sent_today(self, server, today=None):
        # server may be a dict (new callers) or an id string (legacy).
        # today is injectable (v1.8 H1) so capacity helpers and their
        # tests can pin a date instead of assuming "today".
        if isinstance(server, dict):
            server_id = server.get("id")
            key = self._counter_key(server)
        else:
            server_id = server
            key = str(server)
        today = (today or date.today()).isoformat()
        # Group 2: cache the (expensive) log scan per server per day.
        # The cache is filled on first use, bumped by record_sent(),
        # and cleared on load(). Clearing the log does not clear the
        # cache, so counts survive a cleared log by design.
        ck = (today, key)
        if ck in self._today_cache:
            return int(self._today_cache[ck])
        counted = int(self.data.get("daily_counts", {}).get(today, {}).get(key, 0))
        # v1.8 M5: the log fallback counts RECIPIENTS (as record_sent
        # does), not rows — a CC/BCC message is more than one send.
        log_count = sum(_log_row_recipients(r) for r in self.data["log"]
                        if r.get("server_id") == server_id
                        and r.get("status") == "sent"
                        and str(r.get("time", "")).startswith(today))
        # max(): counts survive a cleared log; the log covers data
        # saved before daily_counts existed.
        value = max(counted, log_count)
        self._today_cache[ck] = value
        return value
    def remaining(self, server, today=None):
        # Monthly cap binds even when there is no daily cap, and an
        # unreadable/zero cap blocks rather than uncapping (T8, A).
        left = None
        cap = effective_daily_limit(server, today=today)
        if cap is not None and cap != "":
            try:
                cap = int(cap)
            except (TypeError, ValueError):
                return 0
            if cap <= 0:
                return 0
            left = max(0, cap - self.sent_today(server, today=today))
        monthly = server.get("monthly_limit")
        if monthly is None and "smtp2go" in str(
                server.get("provider", "")).lower():
            monthly = 1000  # SMTP2GO free tier (T23)
        if monthly is not None and monthly != "":
            try:
                monthly = int(monthly)
            except (TypeError, ValueError):
                return 0
            if monthly <= 0:
                return 0
            month_left = max(0, monthly - self.sent_this_month(
                server, today=today))
            left = month_left if left is None else min(left, month_left)
        return left
    def sent_this_month(self, server, today=None):
        # v1.8 M5: like sent_today, fall back to the log (counting
        # recipients) when monthly_counts has nothing — pre-v1.6
        # monthly use used to read as zero.
        if isinstance(server, dict):
            server_id = server.get("id")
            key = self._counter_key(server)
        else:
            server_id = server
            key = str(server)
        month = (today or date.today()).isoformat()[:7]
        counted = int(self.data.get("monthly_counts", {})
                      .get(month, {}).get(key, 0))
        log_count = sum(_log_row_recipients(r) for r in self.data["log"]
                        if r.get("server_id") == server_id
                        and r.get("status") == "sent"
                        and str(r.get("time", "")).startswith(month))
        return max(counted, log_count)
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
    if isinstance(err, ConnectPhaseError):
        err = err.original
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
    if isinstance(err, ConnectPhaseError):
        err = err.original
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

class LocalBuildError(Exception):
    """The message itself could not be built (bad From, missing
    attachment, invalid header) — no server was involved, so no
    recipient may be failed and no other server can help (v1.7 M1).
    Carries the original exception in .original."""
    def __init__(self, original):
        super().__init__(str(original))
        self.original = original


class ConnectPhaseError(Exception):
    """The connection/login phase failed (timeout, refused,
    greeting, SSL) — certainly before any message was accepted,
    so failover cannot duplicate mail (v1.7 M1). Carries the
    original exception in .original."""
    def __init__(self, original):
        super().__init__(str(original))
        self.original = original


UNCERTAIN_DELIVERY_NOTE = ("delivery uncertain — the server dropped "
    "the connection after sending; check before retrying")


class SendPhaseDisconnectError(smtplib.SMTPServerDisconnected):
    """A disconnect raised by send_message itself (v2.0 M2): the
    server may already have accepted the message and then dropped
    the connection before the 250 reply, so this must never be
    retried or failed over — retrying could duplicate the message
    to every recipient. Carries the original exception in
    .original. Subclassing SMTPServerDisconnected keeps the
    friendly error text and the server-level classification, while
    is_pre_send_error stays False (nothing was certainly
    pre-send), so the worker marks the recipient failed instead
    of trying another server."""
    def __init__(self, original):
        super().__init__(str(original))
        self.original = original


def _uncertain_error_text(err):
    """Friendly error text with the delivery-uncertain note when
    the failure is a send-phase disconnect (v2.1 M1/L3): the
    server may already have accepted the message, so a retry
    could duplicate it. Any other error is unchanged."""
    msg = _friendly_error(err)
    if isinstance(err, SendPhaseDisconnectError):
        return f"{msg} ({UNCERTAIN_DELIVERY_NOTE})"
    return msg


def send_message_checked(conn, msg):
    """Send one message, returning the refused-recipients dict
    smtplib returns ({address: (code, response)}). An empty dict
    means every recipient accepted. SMTPRecipientsRefused (all
    recipients refused) is normalised to the same dict instead of
    raising, so callers can tell partial from total refusal."""
    try:
        refused = conn.send_message(msg)
    except smtplib.SMTPRecipientsRefused as e:
        return dict(e.recipients or {})
    return dict(refused or {})


def send_via_cached(server, contact, template, conns, reply_to=None, **message_kwargs):
    """Group 2: reuse one SMTP connection per server per campaign.
    conns maps server id -> open connection. On failure the cached
    connection is closed and dropped, so the next attempt reconnects.
    Returns (True, "", refused) where refused maps refused
    recipients to (code, response); raises on other failures.
    A refused To is a recipient failure, NOT a server failure —
    the message was partially delivered, so it must never be
    retried (v1.7 H1)."""
    key = server.get("id") or server.get("host")
    conn = conns.get(key)
    if conn is None:
        try:
            conn = smtp_connect(server)
        except Exception as e:
            raise ConnectPhaseError(e) from e
        conns[key] = conn
    try:
        msg = build_message(server, contact, template,
                            reply_to=reply_to, **message_kwargs)
    except Exception as e:
        raise LocalBuildError(e) from e
    try:
        refused = send_message_checked(conn, msg)
    except Exception as e:
        _close_conn(conn)
        conns.pop(key, None)
        if _is_disconnect_error(e):
            # v2.0 M2: tag the phase — a disconnect from
            # send_message is ambiguous (the server may already
            # have accepted the message), so the retry loop must
            # not retry it.
            raise SendPhaseDisconnectError(e) from e
        raise
    return True, "", refused

def send_with_retry(server, contact, template, conns, stop_check=None, max_attempts=3, reply_to=None, **message_kwargs):
    """Retry transient failures; returns (ok, error, attempts).
    Partial-refusal info is available via send_with_retry_ex."""
    ok, err, attempts, _exc, _refused = send_with_retry_ex(
        server, contact, template, conns, stop_check=stop_check,
        max_attempts=max_attempts, reply_to=reply_to, **message_kwargs)
    return ok, err, attempts

def is_server_level_error(err):
    """Auth/connect failures implicate the server, not the
    recipient (v1.5 B2 circuit breaker)."""
    if isinstance(err, ConnectPhaseError):
        return True
    if isinstance(err, smtplib.SMTPAuthenticationError):
        return True
    if _smtp_code(err) in (421, 454, 530, 535, 538):
        return True
    return isinstance(err, (ConnectionRefusedError, TimeoutError,
                            smtplib.SMTPServerDisconnected)) or \
        type(err).__name__ in ("gaierror", "SMTPConnectError")

def is_pre_send_error(err):
    """Failures that certainly happened before any message was
    accepted, so trying another server cannot duplicate mail.
    Includes the connect phase (timeout, greeting 421/454, SSL,
    disconnect during connect/login) and greeting failures —
    none of them can have accepted a message (v1.7 M1)."""
    if isinstance(err, ConnectPhaseError):
        return True
    return isinstance(err, (smtplib.SMTPAuthenticationError,
                            ConnectionRefusedError)) or \
        _smtp_code(err) in (421, 454, 530, 535, 538) or \
        type(err).__name__ in ("gaierror", "SMTPConnectError")

def refused_for(recipient, refused):
    """(code, response) for one recipient in a refused dict,
    case-insensitively, or None."""
    target = str(recipient or "").strip().lower()
    for addr, value in (refused or {}).items():
        if str(addr).strip().lower() == target:
            return value
    return None


def send_with_retry_ex(server, contact, template, conns,
                       stop_check=None, max_attempts=3, reply_to=None,
                       **message_kwargs):
    """send_with_retry plus the final exception and the refused
    recipients, for the circuit breaker / suppression logic.
    Returns (ok, error, attempts, exc, refused).
    A refused To (even with CC/BCC accepted) is a recipient
    failure, returned as ok=False with the refusal code — it is
    NEVER retried, because part of the message was delivered
    (v1.7 H1). A refusal of only CC/BCC returns ok=True with
    the refused dict, so the worker can count only the accepted
    recipients."""
    last_err, last_exc = "", None
    to_addr = str((contact or {}).get("email", "")).strip().lower()
    for attempt in range(1, max_attempts + 1):
        try:
            _ok, _err, refused = send_via_cached(
                server, contact, template, conns,
                reply_to=reply_to, **message_kwargs)
            if refused:
                entry = refused_for(to_addr, refused)
                if entry is not None:
                    code = entry[0] if isinstance(
                        entry, (tuple, list)) and entry else None
                    resp = entry[1] if isinstance(
                        entry, (tuple, list)) and len(entry) > 1 else ""
                    if isinstance(resp, bytes):
                        resp = resp.decode("utf-8", "replace")
                    return (False,
                            f"Recipient refused ({code}): {resp}".strip(),
                            attempt, None, dict(refused))
                return True, "", attempt, None, dict(refused)
            return True, "", attempt, None, {}
        except LocalBuildError as e:
            # The message could not be built: no server can help
            # and no recipient may be failed (v1.7 M1).
            return False, _friendly_error(e.original), attempt, e, {}
        except ConnectPhaseError as cpe:
            e = cpe.original
            last_err, last_exc = _friendly_error(e), cpe
            if attempt >= max_attempts or not _is_transient_error(e) \
                    or (is_server_level_error(e)
                        and not _is_disconnect_error(e)):
                return False, last_err, attempt, cpe, {}
            wait = 2.0 if attempt == 1 else 5.0
            end = time.time() + wait
            while time.time() < end:
                if stop_check and stop_check():
                    return (False, last_err + " (stopped during retry wait)",
                            attempt, cpe, {})
                time.sleep(0.2)
        except SendPhaseDisconnectError as spe:
            # v2.0 M2: the disconnect came from send_message
            # itself — the server may already have accepted the
            # message, so retrying could duplicate it to every
            # recipient. Return at once, never retry.
            return False, _friendly_error(spe.original), attempt, spe, {}
        except Exception as e:
            last_err, last_exc = _friendly_error(e), e
            if attempt >= max_attempts or not _is_transient_error(e) \
                    or (is_server_level_error(e)
                        and not _is_disconnect_error(e)):
                return False, last_err, attempt, e, {}
            wait = 2.0 if attempt == 1 else 5.0
            end = time.time() + wait
            while time.time() < end:
                if stop_check and stop_check():
                    return (False, last_err + " (stopped during retry wait)",
                            attempt, e, {})
                time.sleep(0.2)
    return False, last_err, max_attempts, last_exc, {}

def effective_daily_limit(server, today=None):
    """Daily cap after the warm-up ramp (v1.5 B): a new server
    starts at warmup_start_cap and grows by warmup_daily_increase
    per day from warmup_start, never above the provider cap."""
    cap = server.get("daily_limit")
    start_cap = server.get("warmup_start_cap")
    if not start_cap:
        return cap
    try:
        start_cap = int(start_cap)
        increase = int(server.get("warmup_daily_increase") or 0)
        cap = None if cap is None else int(cap)
    except (TypeError, ValueError):
        return 0  # unreadable warm-up blocks, never crashes/uncaps
    try:
        start = date.fromisoformat(str(server.get("warmup_start") or ""))
    except ValueError:
        start = today or date.today()
    days = max(0, ((today or date.today()) - start).days)
    ramp = start_cap + days * increase
    return ramp if cap is None else min(cap, ramp)

def full_daily_capacity(servers, today=None):
    """Sum of warm-up-effective daily caps (v1.6 M5): capacity
    estimates during a warm-up ramp must not use the raw provider
    cap. Uncapped servers contribute 0 (unknown, not counted)."""
    total = 0
    for srv in servers or []:
        cap = effective_daily_limit(srv, today=today)
        if cap:
            try:
                total += int(cap)
            except (TypeError, ValueError):
                pass
    return total

def domain_aligns(host, domain):
    """Label-boundary domain match (v1.7 M7): 'mail.example.com'
    aligns with 'example.com', but 'notexample.com' does NOT
    (the old endswith check said it did)."""
    host = str(host or "").strip().lower()
    domain = str(domain or "").strip().lower().lstrip(".")
    return bool(domain) and (host == domain
                             or host.endswith("." + domain))


def effective_capacity_summary(servers, store, today=None):
    """One effective-capacity helper (v1.7 M9): warm-up-aware
    caps, deduplicated counters, disabled and uncapped servers
    listed as exclusions instead of folded in silently.
    Returns (total_cap, total_left, excluded_labels).
    today is injectable (v1.8 H1): without it the warm-up ramp
    is evaluated against the real current date."""
    seen, total_cap, total_left = set(), 0, 0
    excluded = []
    for srv in servers or []:
        name = srv.get("name", "")
        if not srv.get("active", True):
            excluded.append(f"{name} (disabled)")
            continue
        key = store._counter_key(srv)
        if key in seen:
            continue
        seen.add(key)
        cap = effective_daily_limit(srv, today=today)
        if cap is None:
            excluded.append(f"{name} (no fixed cap)")
            continue
        total_cap += int(cap)
        left = store.remaining(srv, today=today)
        total_left += int(left or 0)
    return total_cap, total_left, excluded


def cc_bcc_recipients(cc=None, bcc=None):
    """Deduped CC/BCC recipient set (v1.9 M1): addresses are
    lower-cased and stripped, and repeats across CC and BCC count
    once — the same set the worker builds per message. Every
    recipient count that adds CC/BCC must use this helper, not
    len(cc) + len(bcc): CC'ing yourself used to read as an extra
    recipient and could even block a send at a provider limit."""
    return {str(a).strip().lower()
            for a in list(cc or []) + list(bcc or [])
            if str(a).strip()}


def preflight_checks(lst, tpl, servers, sendable, n_suppressed=0,
                     n_invalid=0, footer="", attachments=None,
                     remaining_total=None, subject_b="",
                     reply_to="", cc=None, bcc=None):
    """Advisory preflight checklist (v1.5 B, completed v1.6 M7).
    Returns [(level, text)] with level 'error' (blocks), 'warn'
    or 'ok'. Heuristics only — deliberately NO fake spam score."""
    checks = []
    enabled = [x for x in servers if x.get("active", True)]
    cc, bcc = list(cc or []), list(bcc or [])
    # v1.9 M1: deduped per message. Preflight DOES receive the
    # sendable contacts, so the honest count is the worst case
    # over them — |{To} ∪ CC/BCC| per contact — not 1 + |CC/BCC|,
    # which still double-counts a CC that equals the To (the
    # audit's "no per-contact To" premise was wrong; the count
    # here proves it: CC'ing yourself at a limit of 50 must read
    # 50, not 51). total_recipients is the exact sum, used for
    # the capacity warning; per_message is the worst case, used
    # for the provider per-message limit check.
    _cc_bcc = cc_bcc_recipients(cc, bcc)
    _per_contact = [len({str(c.get("email", "")).strip().lower()}
                       | _cc_bcc) for c in (sendable or [])]
    per_message = max(_per_contact) if _per_contact \
        else 1 + len(_cc_bcc)
    total_recipients = sum(_per_contact)
    if not lst:
        checks.append(("error", "No contact list selected."))
    if not tpl:
        checks.append(("error", "No template selected."))
    if not enabled:
        checks.append(("error", "No enabled SMTP server."))
    if lst and not sendable:
        checks.append(("error", "No sendable contacts (all suppressed, "
                                "invalid or duplicate)."))
    if sendable:
        checks.append(("ok", f"{len(sendable)} sendable message(s) "
                             f"({total_recipients} recipients "
                             f"counting CC/BCC); {n_suppressed} "
                             f"suppressed, {n_invalid} invalid skipped."))
    if remaining_total is not None and sendable \
            and remaining_total < total_recipients:
        checks.append(("warn", f"Today's capped capacity "
                               f"({remaining_total}) is less than "
                               f"{total_recipients} recipients "
                               "— the campaign will auto-pause at "
                               "the cap."))
    # From / Reply-To validity + alignment (M7/C).
    for srv in enabled:
        from_addr = str(srv.get("from_email") or
                        srv.get("username") or "").strip()
        if not EMAIL_RE.match(from_addr):
            checks.append(("error",
                           f"Server '{srv.get('name','')}' From "
                           f"address {from_addr!r} is not valid."))
            continue
        from_domain = from_addr.rsplit("@", 1)[-1].lower()
        user_domain = str(srv.get("username") or "").rsplit(
            "@", 1)[-1].lower()
        host = str(srv.get("host") or "").lower()
        if user_domain != from_domain and \
                not domain_aligns(host, from_domain):
            checks.append(("warn",
                           f"From domain @{from_domain} differs from "
                           f"server '{srv.get('name','')}' login/host "
                           "— verify SPF/DKIM authorise this server "
                           "for the From domain (DNS checklist)."))
    effective_reply = str(reply_to or (tpl or {}).get("reply_to")
                          or "").strip()
    if effective_reply and not EMAIL_RE.match(effective_reply):
        checks.append(("error",
                       f"Reply-To {effective_reply!r} is not a "
                       "valid email address."))
    for label, addresses in (("CC", cc), ("BCC", bcc)):
        for addr in addresses:
            if not EMAIL_RE.match(str(addr)):
                checks.append(("error",
                               f"{label} address {addr!r} is invalid."))
    if per_message > 1:
        limits = []
        for srv in enabled:
            prov = next((x for x in PROVIDERS
                         if x["name"] == srv.get("provider")), None)
            if prov and prov.get("per_message"):
                limits.append(prov["per_message"])
        if limits and per_message > min(limits):
            checks.append(("error",
                           f"{per_message} recipients per message "
                           f"exceeds a provider per-message limit "
                           f"of {min(limits)}."))
    if tpl:
        # Placeholder scan across ALL sendable contacts (M7).
        contacts = sendable or [dict(email="sample@example.com",
                                     name="Sample")]
        unknown, fallback = scan_placeholders(
            [tpl.get("subject", ""), tpl.get("body", ""),
             subject_b or "", footer or ""], contacts)
        if unknown:
            checks.append(("warn", "Unknown placeholders left as-is: "
                           + ", ".join(
                               f"{{{k}}} for {v} contact(s)"
                               for k, v in sorted(unknown.items()))))
        if fallback:
            checks.append(("ok", "Fallback will fire: " + ", ".join(
                f"{{{k}:...}} for {v} contact(s)"
                for k, v in sorted(fallback.items()))))
        for label, subject in (("Subject", tpl.get("subject", "")),
                               ("Subject B", subject_b or "")):
            if label == "Subject B" and not subject.strip():
                continue
            if not subject.strip():
                checks.append(("warn", f"{label} is empty."))
            if len(subject) > 78:
                checks.append(("warn", f"{label} is long "
                                       f"({len(subject)} chars; many "
                                       "inboxes truncate ~60)."))
            letters = [c for c in subject if c.isalpha()]
            if letters and sum(c.isupper() for c in letters) \
                    / len(letters) > 0.7 and len(letters) > 8:
                checks.append(("warn",
                               f"{label} is mostly CAPITAL LETTERS."))
            if subject.count("!") >= 3:
                checks.append(("warn",
                               f"{label} has many exclamation marks."))
        body = tpl.get("body", "")
        links = len(re.findall(r"https?://", body))
        if links > 10:
            checks.append(("warn", f"Body contains {links} links."))
        if (tpl.get("format") == "HTML" and "<img" in body.lower()
                and len(html_to_text(body)) < 40):
            checks.append(("warn", "HTML body is mostly images with "
                                   "little text."))
        if not body.strip():
            checks.append(("error", "Template body is empty."))
    if not footer.strip():
        checks.append(("warn", "No footer / postal address set — many "
                               "jurisdictions require a physical "
                               "address and unsubscribe route. "
                               "List-Unsubscribe header is added "
                               "automatically."))
    else:
        checks.append(("ok", "Footer/postal block will be appended."))
        if len(footer.strip()) < 20 or not any(
                ch.isdigit() for ch in footer):
            checks.append(("warn", "Footer looks short / has no "
                                   "postal-address number — check it "
                                   "contains a real physical address."))
        if "unsubscribe" not in footer.lower():
            checks.append(("warn", "Footer has no visible unsubscribe "
                                   "wording (the List-Unsubscribe "
                                   "header is added, but visible "
                                   "wording helps recipients)."))
    attach_list = list(attachments or [])
    if len(attach_list) != len(set(attach_list)):
        checks.append(("warn", "Duplicate attachment paths were "
                               "de-duplicated (attached once)."))
    total_attach = 0
    for path in dict.fromkeys(attach_list):
        try:
            size = os.path.getsize(path)
            total_attach += size
            if size > 20 * 1024 * 1024:
                checks.append(("error",
                               f"Attachment over 20 MB — refused: "
                               f"{os.path.basename(path)}"))
        except OSError:
            checks.append(("error", f"Attachment missing: {path}"))
    encoded = int(total_attach * 1.37)  # base64/MIME overhead (M7)
    if encoded > 20 * 1024 * 1024:
        checks.append(("error",
                       f"Attachments encode to ~{encoded // 1048576} "
                       "MB (over 20 MB) — refused."))
    elif encoded > 5 * 1024 * 1024:
        checks.append(("warn",
                       f"Attachments encode to ~{encoded // 1048576} "
                       "MB — many providers reject or clip large "
                       "mail."))
    if sendable:
        domains = {}
        for c in sendable:
            d = str(c.get("email", "")).rsplit("@", 1)[-1].lower()
            domains[d] = domains.get(d, 0) + 1
        top_domain, top_n = max(domains.items(), key=lambda kv: kv[1])
        if top_n > 100 and top_n / len(sendable) > 0.5:
            checks.append(("warn", f"{top_n} recipients share "
                                   f"@{top_domain} — consider a "
                                   "per-domain delay."))
        missing_consent = sum(
            1 for c in sendable
            if not str(c.get("consent_source", "")).strip()
            or not str(c.get("consent_date", "")).strip())
        if missing_consent:
            checks.append(("warn",
                           f"{missing_consent} contact(s) have no "
                           "consent source/date recorded — record "
                           "how/when they agreed to hear from you."))
        bad_dates = 0
        for c in sendable:
            value = str(c.get("consent_date", "")).strip()
            if value:
                try:
                    date.fromisoformat(value)
                except ValueError:
                    bad_dates += 1
        if bad_dates:
            checks.append(("warn",
                           f"{bad_dates} consent date(s) are not "
                           "YYYY-MM-DD."))
    checks.append(("ok", "No tracking pixels or open/click tracking "
                         "are used (by design)."))
    return checks

def log_analytics(log, date_from="", date_to="",
                  include_seed_test=False, campaign_names=None):
    """Local analytics from the send log (v1.5 C, v1.6 M2):
    campaigns grouped by stable campaign_id with the current name
    as label (renames no longer split history), campaign x variant
    cross-tab, optional inclusive date range, seed/test rows
    excluded by default. No tracking — only what the app sent."""
    def bucket():
        # v2.2 L2: uncertain deliveries get their own bucket —
        # keyed on the log note text, never on a changed stored
        # status (the row stays "failed", so analytics history
        # and older exports keep their meaning).
        return dict(sent=0, failed=0, uncertain=0, skipped=0, other=0)
    result = dict(total=bucket(), by_campaign={}, by_template={},
                  by_variant={}, by_server={},
                  by_campaign_variant={})
    # v1.7 M11: an invalid date filter used to silently filter
    # by string compare — reject it loudly instead.
    for _label, _value in (("date_from", date_from),
                           ("date_to", date_to)):
        if _value:
            try:
                date.fromisoformat(str(_value))
            except ValueError:
                raise ValueError(
                    f"{_label} {_value!r} is not a valid YYYY-MM-DD date"
                ) from None
    campaign_names = campaign_names or {}
    for row in log or []:
        day = str(row.get("time", ""))[:10]
        if date_from and day < date_from:
            continue
        if date_to and day > date_to:
            continue
        if not include_seed_test and (
                row.get("campaign_id") in ("seed-test", "test-email")
                or row.get("campaign") in ("(seed test)",
                                           "(test email)")):
            continue
        status = str(row.get("status", ""))
        kind = (("uncertain" if UNCERTAIN_DELIVERY_NOTE in str(
                    row.get("error", "")) else "failed")
                if status == "failed" else
                "sent" if status == "sent" else
                "skipped" if status.startswith("skipped") else "other")
        # v1.7 M11: counts are RECIPIENTS, not messages — a row
        # with CC/BCC counts its accepted recipients.
        count = max(1, int(row.get("recipient_count") or 1))
        result["total"][kind] += count
        camp_key = str(row.get("campaign_id") or
                       row.get("campaign") or "(none)")
        camp_label = campaign_names.get(
            camp_key, str(row.get("campaign") or camp_key))
        for key, group, label in (
                (camp_key, "by_campaign", camp_label),
                (str(row.get("template") or "(none)"), "by_template",
                 str(row.get("template") or "(none)")),
                (str(row.get("variant") or "(none)"), "by_variant",
                 str(row.get("variant") or "(none)")),
                (str(row.get("server") or "(none)"), "by_server",
                 str(row.get("server") or "(none)"))):
            entry = result[group].setdefault(key, bucket())
            entry["label"] = label
            entry[kind] += count
        variant = str(row.get("variant") or "(none)")
        cross = result["by_campaign_variant"].setdefault(
            f"{camp_key}|{variant}", bucket())
        cross["label"] = camp_label
        cross["variant"] = variant
        cross[kind] += count
    return result


def analytics_rate(bucket):
    """"Sent %" for one analytics bucket (v2.3 L1): the denominator
    counts uncertain deliveries too — an uncertain delivery is an
    attempted delivery with unknown outcome, so counting it is
    the conservative direction; it can never inflate the rate.
    Before v2.3 the denominator was sent + failed only, so a
    campaign with 10 sent / 0 failed / 10 uncertain read "100%"."""
    denom = (bucket.get("sent", 0) + bucket.get("failed", 0)
             + bucket.get("uncertain", 0))
    if not denom:
        return "-"
    # v2.4 L3.1: round half-up, not half-even — 1/8 = 12.5%
    # must display "13%", not "12%" (Python's :.0f% rounds
    # half to even). int(x + 0.5) is exact here: the inputs are
    # small non-negative counts, so no float edge bites.
    pct = int(100.0 * bucket.get("sent", 0) / denom + 0.5)
    return f"{pct}%"


def analytics_csv_rows(stats):
    """Rows for the Analytics CSV export (v2.4 L1): the honest
    "Sent %" rate must leave the app — the export used to write
    only raw counts, so anyone quoting from the file recomputed
    by hand, and the natural recompute sent / (sent + failed)
    is exactly the v2.3 overstatement (10/0/10 reads "100%" on
    paper, "50%" on screen). Every row carries a sent_pct column
    filled with analytics_rate(), including the Total row. The
    group order and labels match the dialog's rows."""
    rows = [["group", "name", "sent", "failed", "uncertain",
             "skipped", "other", "sent_pct"]]
    total = stats["total"]
    rows.append(["Total", "all", total["sent"], total["failed"],
                 total["uncertain"], total["skipped"],
                 total["other"], analytics_rate(total)])
    for title, group in (
            ("Campaign", "by_campaign"),
            ("Campaign × variant", "by_campaign_variant"),
            ("Template", "by_template"),
            ("A/B variant", "by_variant"),
            ("Server", "by_server")):
        for key in sorted(stats[group], key=lambda k: str(
                stats[group][k].get("label", k))):
            b = stats[group][key]
            label = b.get("label", key)
            if group == "by_campaign_variant":
                label = (f"{label} — variant "
                         f"{b.get('variant','')}")
            rows.append([title, csv_safe_cell(label), b["sent"],
                         b["failed"], b["uncertain"], b["skipped"],
                         b["other"], analytics_rate(b)])
    return rows


def analytics_dialog_rows(stats):
    """Rows for the Analytics dialog tree (v2.5 L1): the dialog
    must show every bucket the export already shows — before
    v2.5 it had no "Other" column, so a campaign that
    auto-paused on its first contact (bad From, wrong SMTP
    password, all servers capped) showed a group row of all
    zeros with rate "-", indistinguishable from no activity.
    The columns mirror the CSV export (group, name, sent,
    failed, uncertain, skipped, other, rate) in the same group
    order, so the two views can be joined by eye. Paused rows
    are never attempted, so analytics_rate() still excludes
    "other" from the denominator — see the v2.5 audit."""
    rows = []
    for title, group in (
            ("Campaign", "by_campaign"),
            ("Campaign × variant", "by_campaign_variant"),
            ("Template", "by_template"),
            ("A/B variant", "by_variant"),
            ("Server", "by_server")):
        for key in sorted(stats[group], key=lambda k: str(
                stats[group][k].get("label", k))):
            b = stats[group][key]
            label = b.get("label", key)
            if group == "by_campaign_variant":
                label = (f"{label} — variant "
                         f"{b.get('variant','')}")
            rows.append((title, label, b["sent"], b["failed"],
                         b["uncertain"], b["skipped"], b["other"],
                         analytics_rate(b)))
    return rows


def log_row_tag(status, error):
    """Send-log row tag for one log row (v2.3 L2): uncertain
    deliveries get their own "uncertain" tag (amber, like
    "skipped") instead of the plain red "failed" tag — keyed on
    the same UNCERTAIN_DELIVERY_NOTE substring log_analytics
    already uses, and the stored status stays "failed".
    Returns None when the caller should use the zebra tag."""
    status = str(status or "")
    if status == "sent":
        return "sent"
    if status == "failed":
        if UNCERTAIN_DELIVERY_NOTE in str(error or ""):
            return "uncertain"
        return "failed"
    if status.startswith(("skipped", "paused")):
        return "skipped"
    return None


def cell_text_fits(text, col_width_px, char_px=7):
    """Whether a cell's text fits its column width (v2.3 L3):
    the hover tooltip should only fire when the text is actually
    clipped, not for a fixed 45-char threshold — the Limits Notes
    column stretches to ~390 px at 900x600 (~55 chars), while the
    SMTP Host column is only 120 px (~17 chars).
    Known approximation (v2.4 L3.2): char_px=7 is a fixed average
    for a proportional font — wide glyphs (W, M, ~11 px in
    Segoe UI 9 pt) can clip with no tooltip, narrow glyphs
    (i, l, .) over-trigger one. Kept deliberately: measuring with
    tkinter.font would break this pure function (no Tk needed)
    and the pinned tests; the error is one tooltip either way,
    never a lost value — the full text is always in the CSV."""
    return len(str(text or "")) * char_px <= col_width_px


def relative_attachment_path(path, base_dir=None):
    """Store attachment paths relative to the app folder when
    they live under it (v1.7 M3): a workspace exported on one PC
    must import on another, instead of pointing at the exporter's
    absolute paths. Paths outside the app folder stay absolute."""
    base = os.path.abspath(base_dir or BASE_DIR)
    full = os.path.abspath(str(path or ""))
    try:
        rel = os.path.relpath(full, base)
    except ValueError:
        return str(path or "")
    if rel == ".." or rel.startswith(".." + os.sep):
        return str(path or "")
    return rel.replace(os.sep, "/")


def resolve_attachment_path(path, base_dir=None):
    """Resolve a stored attachment path (relative or absolute)
    to a real filesystem path."""
    path = str(path or "")
    if os.path.isabs(path):
        return path
    return os.path.join(base_dir or BASE_DIR, *path.split("/"))


def _clean_attachment_name(name):
    """Recipient-visible filename: no hash prefix leaks (v1.6 M9).
    Legacy stored names '<12-hex>-file.pdf' are cleaned too.
    Non-ASCII letters are kept (v1.7): only control characters
    and path separators are replaced."""
    base = os.path.basename(str(name or ""))
    base = re.sub(r"^[0-9a-f]{12}-", "", base)
    base = "".join(ch if (ch.isalnum() or ch in "._- ") else "_"
                   for ch in base)
    base = base.strip()
    return base or "attachment"

def copy_attachment(path, dest_dir=None):
    """Copy an attachment into attachments/<full-sha256>/<clean
    name> so the campaign keeps working if the original moves
    (v1.6 M9: full hash, no 48-bit collisions, recipients see the
    clean filename). Returns the stored path. Refuses >20 MB."""
    size = os.path.getsize(path)
    if size > 20 * 1024 * 1024:
        raise ValueError(
            f"Attachment {os.path.basename(path)} is over 20 MB "
            "and was refused.")
    dest_dir = dest_dir or os.path.join(BASE_DIR, "attachments")
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            digest.update(chunk)
    folder = os.path.join(dest_dir, digest.hexdigest())
    os.makedirs(folder, exist_ok=True)
    dest = os.path.join(folder, _clean_attachment_name(path))
    if os.path.abspath(path) != os.path.abspath(dest):
        if not (os.path.exists(dest)
                and os.path.getsize(dest) == size):
            tmp = dest + f".{os.getpid()}.tmp"
            shutil.copyfile(path, tmp)
            os.replace(tmp, dest)
    return dest

def prepare_attachments(paths, dest_dir=None):
    """Every attachment — picked or manually typed — goes through
    the same copy + 20 MB refusal, de-duplicated by content
    (v1.6 M9). Returns stored paths."""
    stored, seen = [], set()
    for path in paths or []:
        if not path:
            continue
        dest = copy_attachment(path, dest_dir=dest_dir)
        if dest not in seen:
            seen.add(dest); stored.append(dest)
    return stored

def parse_attachment_field(text):
    """Attachment field: ';'-separated, backslash-semicolon escapes a literal
    semicolon in a path; newlines also separate (v1.6 M9)."""
    parts, current, i = [], "", 0
    text = str(text or "")
    while i < len(text):
        ch = text[i]
        if ch == "\\" and i + 1 < len(text) and text[i + 1] == ";":
            current += ";"; i += 2; continue
        if ch in ";\n":
            if current.strip():
                parts.append(current.strip())
            current = ""; i += 1; continue
        current += ch; i += 1
    if current.strip():
        parts.append(current.strip())
    return parts

def format_attachment_field(paths):
    return ";".join(str(p).replace(";", "\\;") for p in paths or [])

def find_orphan_attachments(data, attachments_dir=None):
    """Files under attachments/ no saved campaign references
    (v1.6 M9 orphan report)."""
    attachments_dir = attachments_dir or os.path.join(
        BASE_DIR, "attachments")
    referenced = set()
    _base = os.path.dirname(os.path.abspath(attachments_dir))
    for camp in (data or {}).get("campaigns", []):
        for path in camp.get("attachments", []) or []:
            referenced.add(os.path.abspath(
                path if os.path.isabs(path)
                else os.path.join(_base, *str(path).split("/"))))
    orphans = []
    if os.path.isdir(attachments_dir):
        for root, _dirs, files in os.walk(attachments_dir):
            for name in files:
                full = os.path.join(root, name)
                if os.path.abspath(full) not in referenced:
                    orphans.append(full)
    return sorted(orphans)

def delete_orphan_attachments(paths, attachments_dir=None):
    """Delete orphan files, refusing anything outside
    attachments/; prune now-empty hash folders. Returns
    (deleted, failed, failed_paths): paths skipped by the
    guard or refused by os.remove count as failed (v3.0 L1),
    and the failed paths are returned too (v3.1 L1), so a
    partial delete can name the survivors instead of only
    counting them."""
    attachments_dir = os.path.abspath(attachments_dir or os.path.join(
        BASE_DIR, "attachments"))
    deleted = 0
    failed = 0
    failed_paths = []
    for path in paths or []:
        full = os.path.abspath(path)
        if os.path.commonpath([full, attachments_dir]) != attachments_dir:
            failed += 1
            failed_paths.append(full)
            continue
        try:
            os.remove(full); deleted += 1
        except OSError:
            failed += 1
            failed_paths.append(full)
            continue
        folder = os.path.dirname(full)
        while folder != attachments_dir:
            try:
                os.rmdir(folder)
            except OSError:
                break
            folder = os.path.dirname(folder)
    return deleted, failed, failed_paths


def format_failed_orphan_names(paths, max_names=5):
    """Name failed orphan paths for the partial-delete
    message (v3.1 L1): basenames when they are unique,
    parent folder + basename when two orphans share a
    filename, capped at max_names with a "+N more" tail."""
    basenames = [os.path.basename(p) for p in paths]
    if len(set(basenames)) == len(basenames):
        shown = basenames
    else:
        shown = [os.path.basename(os.path.dirname(p)) + "/"
                 + os.path.basename(p) for p in paths]
    if len(shown) > max_names:
        shown = shown[:max_names] + [
            f"+{len(shown) - max_names} more"]
    return ", ".join(shown)

def export_workspace(data, zip_path, attachments_dir=None):
    """Full-workspace export (v1.6 M9, portable v1.7 M3): data
    JSON + attachments/ in one zip. Campaign attachment paths
    are stored RELATIVE to the app folder, so the zip imports
    on another PC/folder. Contains passwords — keep it private.
    Returns the number of attachment files included."""
    attachments_dir = attachments_dir or os.path.join(
        BASE_DIR, "attachments")
    count = 0
    export_data = copy.deepcopy(data)
    for camp in export_data.get("campaigns", []):
        camp["attachments"] = [
            relative_attachment_path(p, os.path.dirname(
                os.path.abspath(attachments_dir)))
            for p in camp.get("attachments", []) or []]
    with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("mailforge_data.json", json.dumps(
            export_data, indent=1, ensure_ascii=False, allow_nan=False))
        zf.writestr("workspace-manifest.json", json.dumps(dict(
            app=APP_NAME, version=APP_VERSION,
            schema_version=SCHEMA_VERSION,
            exported=datetime.now().isoformat(timespec="seconds"))))
        if os.path.isdir(attachments_dir):
            for root, _dirs, files in os.walk(attachments_dir):
                for name in files:
                    full = os.path.join(root, name)
                    arc = os.path.relpath(full, os.path.dirname(
                        attachments_dir))
                    zf.write(full, arc.replace(os.sep, "/"))
                    count += 1
    if os.name != "nt":
        try:
            os.chmod(zip_path, 0o600)
        except OSError:
            pass
    return count

def prune_safety_copies(base_dir=None, keep=3):
    """Delete all but the newest `keep` safety copies (v1.8 M6):
    mailforge_data.json.before-restore-* files and
    attachments.before-import-* directories. Every restore/import
    leaves one behind, and they contain full data (passwords
    included), so they must not accumulate forever. Returns the
    number of copies removed; failures are ignored, never fatal."""
    base_dir = base_dir or BASE_DIR
    removed = 0
    try:
        # Grouped by kind: the newest 3 data copies AND the newest
        # 3 attachment copies are kept (a shared budget could delete
        # a just-made data copy because 3 attachment copies are
        # newer than it).
        groups = {"mailforge_data.json.before-restore-": [],
                  "attachments.before-import-": []}
        for name in os.listdir(base_dir):
            for prefix, entries in groups.items():
                if name.startswith(prefix):
                    path = os.path.join(base_dir, name)
                    try:
                        entries.append((os.path.getmtime(path), path))
                    except OSError:
                        pass
                    break
        for entries in groups.values():
            entries.sort(reverse=True)
            for _mtime, path in entries[keep:]:
                try:
                    if os.path.isdir(path):
                        shutil.rmtree(path, ignore_errors=True)
                    else:
                        os.remove(path)
                    removed += 1
                except OSError:
                    continue
    except OSError:
        pass
    return removed


def import_workspace(zip_path, dest_base=None):
    """Import a workspace zip: validates the data, refuses path
    traversal / oversized archives, extracts attachments/ under
    dest_base. Returns (validated_data, attachment_count).
    Nothing is extracted if validation fails."""
    dest_base = dest_base or BASE_DIR
    os.makedirs(dest_base, exist_ok=True)
    with zipfile.ZipFile(zip_path) as zf:
        infos = zf.infolist()
        if len(infos) > 10000:
            raise ValueError("Workspace zip has too many files.")
        total = sum(i.file_size for i in infos)
        if total > 200 * 1024 * 1024:
            raise ValueError("Workspace zip is over 200 MB uncompressed.")
        names = [i.filename.replace("\\", "/") for i in infos]
        for name in names:
            if name.startswith("/") or ".." in name.split("/"):
                raise ValueError(f"Unsafe path in workspace zip: {name}")
            if name not in ("mailforge_data.json",
                            "workspace-manifest.json") and \
                    not name.startswith("attachments/"):
                raise ValueError(
                    f"Unexpected file in workspace zip: {name}")
        if "mailforge_data.json" not in names:
            raise ValueError("Workspace zip has no mailforge_data.json.")
        if "workspace-manifest.json" in names:
            try:
                manifest = json.loads(zf.read(
                    "workspace-manifest.json").decode("utf-8"))
            except Exception:
                raise ValueError(
                    "Workspace manifest is not valid JSON.") from None
            if not isinstance(manifest, dict) \
                    or manifest.get("app") != APP_NAME:
                raise ValueError(
                    "Workspace manifest is not a MailForge Pro export.")
            _ms = manifest.get("schema_version")
            if _ms is not None and (
                    not isinstance(_ms, int) or _ms > SCHEMA_VERSION):
                raise ValueError(
                    "Workspace was exported by a newer MailForge Pro.")
        loaded = json.loads(zf.read("mailforge_data.json").decode(
            "utf-8"), parse_constant=_reject_constant)
        data, err = validate_data(loaded)
        if err:
            raise ValueError(f"Invalid workspace data: {err}")
        # Extract attachments to a STAGING dir first (v1.7 M3):
        # nothing live is touched until the whole zip validates.
        staging = tempfile.mkdtemp(prefix=".import-staging-",
                                   dir=dest_base)
        count = 0
        try:
            for info, name in zip(infos, names):
                if not name.startswith("attachments/") or name.endswith("/"):
                    continue
                dest = os.path.join(staging, *name.split("/"))
                os.makedirs(os.path.dirname(dest), exist_ok=True)
                tmp = dest + f".{os.getpid()}.tmp"
                with open(tmp, "wb") as fh:
                    fh.write(zf.read(info.filename))
                os.replace(tmp, dest)
                count += 1
            # Rewrite absolute attachment paths (legacy exports)
            # to the relative paths of the staged files.
            staged_files = {}
            for _root, _dirs, _files in os.walk(
                    os.path.join(staging, "attachments")):
                for _f in _files:
                    _full = os.path.join(_root, _f)
                    _rel = os.path.relpath(_full, staging).replace(
                        os.sep, "/")
                    # Keyed by the attachment's parent folder
                    # name (the sha256 dir), matching the lookup
                    # below which uses basename(dirname(path)).
                    staged_files[(_rel.split("/")[-2]
                                  if _rel.count("/") >= 2 else "",
                                  _f)] = _rel
            for camp in data.get("campaigns", []):
                rewritten = []
                for path in camp.get("attachments", []) or []:
                    if not os.path.isabs(path):
                        rewritten.append(path)
                        continue
                    _folder = os.path.basename(os.path.dirname(path))
                    _file = os.path.basename(path)
                    rewritten.append(staged_files.get(
                        (_folder, _file),
                        relative_attachment_path(path, dest_base)))
                camp["attachments"] = rewritten
            # Swap staged attachments in atomically: the current
            # attachments/ is kept as a safety copy first.
            live = os.path.join(dest_base, "attachments")
            staged_att = os.path.join(staging, "attachments")
            safety = None
            if os.path.isdir(staged_att):
                if os.path.isdir(live):
                    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
                    safety = live + f".before-import-{stamp}"
                    os.replace(live, safety)
                try:
                    os.replace(staged_att, live)
                except Exception:
                    if safety and os.path.isdir(safety):
                        os.replace(safety, live)
                    raise
        finally:
            shutil.rmtree(staging, ignore_errors=True)
    # v1.8 M6: an import that swapped attachments in may have left
    # a safety copy behind — prune old ones now.
    prune_safety_copies(dest_base)
    return data, count

def parse_template_import(raw, filename=""):
    """Template import with size/count/type caps (v1.6 M11):
    whole import rejected on junk, never silently stringified.
    Returns a list of template dicts (no ids/names uniquified)."""
    text = raw if isinstance(raw, str) else raw.decode("utf-8")
    if len(text.encode("utf-8")) > 2 * 1024 * 1024:
        raise ValueError("Template file is over 2 MB — refused.")
    if str(filename).lower().endswith(".json") or \
            text.lstrip()[:1] in "[{":
        data = json.loads(text)
        items = data if isinstance(data, list) else [data]
    else:
        lines = text.splitlines()
        items = [dict(name=os.path.splitext(
            os.path.basename(filename or "Imported template"))[0],
            subject=lines[0].strip() if lines else "",
            body="\n".join(lines[1:]).strip(),
            format="Plain text", reply_to="")]
    if len(items) > 100:
        raise ValueError(
            f"Template file contains {len(items)} templates; "
            "the limit per import is 100.")
    out = []
    for item in items:
        if not isinstance(item, dict):
            raise ValueError("Each template must be a JSON object.")
        tpl = {}
        for key in ("name", "subject", "body", "reply_to"):
            value = item.get(key, "")
            if not isinstance(value, str):
                raise ValueError(f"Template '{key}' must be text.")
            tpl[key] = value
        if len(tpl["body"]) > 500000:
            raise ValueError("A template body is over 500,000 chars.")
        if len(tpl["subject"]) > 1000:
            raise ValueError("A template subject is over 1,000 chars.")
        fmt = item.get("format", "Plain text")
        if fmt not in ("Plain text", "HTML"):
            raise ValueError(f"Template format {fmt!r} is not recognised.")
        tpl["format"] = fmt
        if tpl["reply_to"].strip():
            tpl["reply_to"] = validate_email_address(
                tpl["reply_to"], "Reply-To")
        tpl["name"] = tpl["name"].strip() or "Imported template"
        out.append(tpl)
    return out

def prune_log(data, retention_days, today=None):
    """Remove log rows older than retention_days (0 = keep all).
    Returns removed rows (caller archives them first)."""
    if not retention_days or int(retention_days) <= 0:
        return []
    cutoff = (today or date.today()).toordinal() - int(retention_days)
    kept, removed = [], []
    for row in data.get("log", []):
        try:
            row_day = date.fromisoformat(str(row.get("time", ""))[:10])
            old = row_day.toordinal() < cutoff
        except ValueError:
            old = False
        (removed if old else kept).append(row)
    data["log"] = kept
    return removed

def prune_old_counts(data, today=None):
    """Drop daily counters >90 days and monthly >13 months."""
    today = today or date.today()
    daily = data.get("daily_counts", {})
    for period in list(daily):
        try:
            if (today - date.fromisoformat(period)).days > 90:
                del daily[period]
        except ValueError:
            del daily[period]
    monthly = data.get("monthly_counts", {})
    for period in list(monthly):
        try:
            year, month = int(period[:4]), int(period[5:7])
            if (today.year - year) * 12 + today.month - month > 13:
                del monthly[period]
        except (ValueError, IndexError):
            del monthly[period]

def atomic_copy(src, dest):
    """Copy via temp file + fsync + replace, 0600 on POSIX
    (v1.6 M10): a crash never leaves a half-written backup, and
    a password-bearing file is never world-readable."""
    folder = os.path.dirname(os.path.abspath(dest))
    os.makedirs(folder, exist_ok=True)
    tmp = dest + f".{os.getpid()}.tmp"
    with open(src, "rb") as fin, open(tmp, "wb") as fout:
        shutil.copyfileobj(fin, fout)
        fout.flush()
        os.fsync(fout.fileno())
    if os.name != "nt":
        try:
            os.chmod(tmp, 0o600)
        except OSError:
            pass
    os.replace(tmp, dest)
    if os.name != "nt":
        try:
            os.chmod(dest, 0o600)
        except OSError:
            pass
    return dest

def _is_own_backup(path):
    """Strict pattern + content check (v1.6 M10): rotation only
    ever deletes files MailForge itself created — a user file
    that merely matches the name pattern is left alone."""
    if not re.match(r"^mailforge-backup-\d{4}-\d{2}-\d{2}\.json$",
                    os.path.basename(path)):
        return False
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
    except Exception:
        return False
    return isinstance(data, dict) and "schema_version" in data \
        and isinstance(data.get("servers"), list) \
        and isinstance(data.get("lists"), list)

def rotate_backups(data_file=None, keep=7, backup_dir=None):
    """Copy the data file into backups/ once per day, keeping the
    newest `keep` copies WE created (manifest + strict content
    check, v1.6 M10). Atomic, 0600. Returns path or None."""
    data_file = data_file or DATA_FILE
    if not os.path.exists(data_file):
        return None
    backup_dir = backup_dir or os.path.join(
        os.path.dirname(os.path.abspath(data_file)), "backups")
    os.makedirs(backup_dir, exist_ok=True)
    dest = os.path.join(
        backup_dir, f"mailforge-backup-{date.today().isoformat()}.json")
    manifest_path = os.path.join(backup_dir, ".mailforge-backups.json")
    try:
        with open(manifest_path, encoding="utf-8") as fh:
            manifest = [str(x) for x in json.load(fh)]
    except Exception:
        manifest = []
    if not os.path.exists(dest):
        atomic_copy(data_file, dest)
        if os.path.basename(dest) not in manifest:
            manifest.append(os.path.basename(dest))
    candidates = []
    for name in os.listdir(backup_dir):
        full = os.path.join(backup_dir, name)
        if name in manifest or _is_own_backup(full):
            candidates.append(full)
    candidates.sort(reverse=True)
    for old in candidates[keep:]:
        try:
            os.remove(old)
        except OSError:
            pass
    manifest = [os.path.basename(c) for c in candidates[:keep]
                if os.path.exists(c)]
    try:
        tmp = manifest_path + f".{os.getpid()}.tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(manifest, fh)
        os.replace(tmp, manifest_path)
    except OSError:
        pass
    return dest

def archive_pruned_log(removed, archive_dir, today=None):
    """Archive pruned log rows atomically (v1.6 M10): a corrupt
    existing archive is moved aside, never overwritten blindly;
    rows are de-duplicated so a crash between archive and save
    cannot duplicate them next start. Raises on failure — the
    caller must then NOT prune."""
    os.makedirs(archive_dir, exist_ok=True)
    archive = os.path.join(
        archive_dir,
        f"log-archive-{(today or date.today()).isoformat()}.json")
    existing = []
    if os.path.exists(archive):
        try:
            with open(archive, encoding="utf-8") as fh:
                existing = json.load(fh)
            if not isinstance(existing, list):
                raise ValueError("archive is not a list")
        except Exception:
            stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
            os.replace(archive, archive + f".corrupt-{stamp}")
            existing = []
    def row_key(r):
        return (str(r.get("time", "")), str(r.get("email", "")),
                str(r.get("server", "")), str(r.get("status", "")),
                str(r.get("subject", "")),
                str(r.get("campaign_id", "")))
    seen = {row_key(r) for r in existing if isinstance(r, dict)}
    merged = list(existing)
    for row in removed or []:
        if row_key(row) not in seen:
            seen.add(row_key(row)); merged.append(row)
    tmp = archive + f".{os.getpid()}.tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(merged, fh, indent=1, ensure_ascii=False)
        fh.flush()
        os.fsync(fh.fileno())
    if os.name != "nt":
        try:
            os.chmod(tmp, 0o600)
        except OSError:
            pass
    os.replace(tmp, archive)
    return archive

def list_export_fields(contacts):
    """CSV export columns (v1.7 M12): the canonical fields first,
    then every custom column any contact carries, so export no
    longer silently drops custom data."""
    fields = ["email", "name", "company", "city", "country", "tags",
              "consent_source", "consent_date"]
    extra = sorted({k for c in contacts or [] for k in c
                    if k not in fields})
    return fields + extra


def validate_contact_edit(new_email, other_emails, consent_date=""):
    """Validate an edited contact's email / consent date.
    Returns an error string, or '' when fine (v1.7 M12)."""
    email = str(new_email or "").strip().lower()
    if not EMAIL_RE.match(email):
        return "That does not look like a valid email address."
    if email in {str(e).strip().lower() for e in other_emails or []}:
        return "That email is already in this list."
    value = str(consent_date or "").strip()
    if value:
        try:
            date.fromisoformat(value)
        except ValueError:
            return "Consent date must be YYYY-MM-DD (or blank)."
    return ""


def merge_contacts(existing, incoming):
    """Merge contact lists deduped by email; existing wins.
    Returns (merged, added_count)."""
    seen = {str(c.get("email", "")).lower() for c in existing}
    merged = list(existing); added = 0
    for contact in incoming:
        email = str(contact.get("email", "")).lower()
        if email and email not in seen:
            seen.add(email); merged.append(contact); added += 1
    return merged, added

def count_duplicate_contacts(existing, incoming):
    """Genuine duplicates in incoming: a non-empty email already
    in existing (case-insensitive). Empty-email rows are skipped
    by merge_contacts but are not duplicates (v3.2 L1)."""
    seen = {str(c.get("email", "")).strip().lower()
            for c in existing if str(c.get("email", "")).strip()}
    return sum(1 for c in incoming
               if str(c.get("email", "")).strip().lower() in seen)

def segment_contacts(contacts, tag="", country="", domain=""):
    """Filter contacts into a segment by tag/country/domain."""
    out = []
    for c in contacts:
        tags = {t.strip().lower() for t in
                str(c.get("tags", "")).split(",") if t.strip()}
        if tag and tag.strip().lower() not in tags:
            continue
        if country and str(c.get("country", "")).lower() != country.lower():
            continue
        if domain and not str(c.get("email", "")).lower().endswith(
                domain.lower().lstrip("@")):
            continue
        out.append(c)
    return out

def dedupe_servers(servers, counter_key):
    """Enabled servers with duplicate host+username counted once
    (they share one cap counter)."""
    seen, out = set(), []
    for srv in servers:
        if not srv.get("active", True):
            continue
        key = counter_key(srv)
        if key not in seen:
            seen.add(key); out.append(srv)
    return out

def capacity_plan(need, remaining_today, full_daily_cap, delay=0,
                  per_minute_total=None, batch_size=0, batch_pause=0,
                  domain_delay=0, max_domain_share=0,
                  window_minutes=None, attachment_bytes=0,
                  recipients_per_message=1):
    """Honest capacity maths (T15, v1.6 M6). need = messages;
    caps count RECIPIENTS (CC/BCC included). per_minute_total is
    the effective SERIAL rate (the worker sends one message at a
    time, so per-server rates are not summed). ETA also reflects
    per-domain delay (weighted by the largest domain's share),
    encoded attachment size (~1s per encoded MB), batch pauses
    and the send window. Returns (days, eta_minutes)."""
    need = max(0, int(need))
    if need == 0:
        return 0, 0.0
    recipient_need = need * max(1, int(recipients_per_message or 1))
    if remaining_today is not None and recipient_need <= remaining_today:
        days = 1
    elif full_daily_cap:
        overflow = recipient_need - max(0, int(remaining_today or 0))
        days = 1 + -(-overflow // int(full_daily_cap))
    else:
        days = None
    per_msg = max(0.0, float(delay or 0))
    if per_minute_total:
        per_msg = max(per_msg, 60.0 / float(per_minute_total))
    if domain_delay and max_domain_share:
        per_msg = max(per_msg, float(domain_delay)
                      * float(max_domain_share))
    if attachment_bytes:
        per_msg += float(attachment_bytes) * 1.37 / (1024 * 1024)
    eta = need * per_msg / 60.0
    if batch_size and batch_pause:
        eta += ((need - 1) // int(batch_size)) * float(batch_pause) / 60.0
    if window_minutes:
        window_days = -(-int(eta * 60) // int(window_minutes * 60)) \
            if eta > 0 else 1
        days = max(days or 1, window_days)
    return days, eta

def progress_key(name, list_name="", template_name=""):
    """Resume identity (T5): campaign name + list + template, so
    reusing a name with a different list never skips people.
    Legacy key — new campaigns use progress_key_for() below."""
    return "|".join(str(x or "").strip().lower()
                    for x in (name, list_name, template_name))


def progress_key_for(campaign_id, name, list_name="", template_name=""):
    """Resume identity (v1.7 H3): keyed by the STABLE campaign id,
    so renaming a half-sent campaign can never orphan its resume
    progress and re-mail everyone already sent. Campaigns without
    an id yet fall back to the legacy name key."""
    cid = str(campaign_id or "").strip()
    if cid:
        return f"id:{cid}"
    return progress_key(name, list_name, template_name)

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
            # Normalise "first name" -> "first_name" so spaced
            # duplicate headers collapse instead of coexisting
            # alongside their normalised twin (v1.7 M12).
            h = re.sub(r"\s+", "_", (h or "column").strip().lower())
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
                       country=low.get("country", ""),
                       consent_source=(low.get("consent_source")
                                       or low.get("consent source")
                                       or low.get("consent") or ""),
                       consent_date=(low.get("consent_date")
                                     or low.get("consent date")
                                     or ""))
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

def normalise_suppression_entry(value):
    """Return a suppression entry (address or @domain) or ''.
    Junk like '@.com', 'a@.com' or '@-bad-.com' is rejected
    (v1.6 M8): every domain label must be valid."""
    v = str(value or "").strip().lower().strip(",;")
    if not v or v.startswith("#") or " " in v:
        return ""
    if v.startswith("@"):
        return v if DOMAIN_RE.match(v[1:]) else ""
    if EMAIL_RE.match(v):
        return v
    if DOMAIN_RE.match(v):
        return "@" + v
    return ""

def add_suppression(data, entries, reason="", source="manual",
                    update_existing=True):
    """Add entries to blacklist + suppression metadata. Returns
    count newly added. Re-importing an existing entry updates its
    reason/source when new ones are supplied (v1.6 M8); the manual
    editor passes update_existing=False so it never clobbers them."""
    meta = data.setdefault("suppression", {})
    added = 0
    current = set(data.get("blacklist", []))
    for raw in entries:
        entry = normalise_suppression_entry(raw)
        if not entry:
            continue
        if entry not in current:
            current.add(entry); added += 1
        if entry not in meta:
            meta[entry] = dict(reason=reason, source=source,
                               added=date.today().isoformat())
        elif update_existing and (reason or source):
            if reason:
                meta[entry]["reason"] = reason
            if source:
                meta[entry]["source"] = source
            meta[entry]["updated"] = date.today().isoformat()
    data["blacklist"] = sorted(current)
    return added

def parse_suppression_import(text):
    """Parse suppression import: one entry per line, or CSV with
    email/domain[,reason[,source]] columns. Returns list of
    (entry, reason, source)."""
    rows = []
    # csv.reader over the whole text: quoted multiline fields and
    # a real header row are handled explicitly (v1.6 M8).
    reader = csv.reader(str(text or "").splitlines())
    header_words = {"entry", "email", "e-mail", "address", "domain",
                    "reason", "source", "added"}
    for parts in reader:
        if not parts or not any(p.strip() for p in parts):
            continue
        first = parts[0].strip()
        if first.startswith("#"):
            continue
        if first.lower() in header_words and any(
                p.strip().lower() in header_words for p in parts[1:]) \
                or first.lower() in ("entry", "email", "address",
                                     "domain") and len(parts) > 1 and \
                parts[1].strip().lower() in ("reason", "source", "added"):
            continue  # header row
        entry = normalise_suppression_entry(first)
        if not entry:
            continue
        reason = parts[1].strip() if len(parts) > 1 else ""
        source = parts[2].strip() if len(parts) > 2 else "import"
        rows.append((entry, reason, source or "import"))
    return rows

# Second-level public suffixes (a small curated set): a domain
# entry like @co.uk would suppress a whole public suffix, which
# is almost never what the user meant (v1.7 M5).
PUBLIC_SUFFIXES = frozenset({
    "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk", "net.uk",
    "com.au", "net.au", "org.au", "co.nz", "org.nz", "co.jp",
    "co.in", "co.za", "com.br", "com.cn", "co.kr", "com.mx",
    "com.ar", "com.tr", "co.il", "com.sg", "com.hk", "com.tw",
    "co.th", "com.ph", "com.my", "com.vn", "com.pl", "com.es",
    "com.de", "com.fr", "com.it", "com.nl", "com.be", "com.ch",
    "com.se", "com.no", "com.dk", "com.fi", "com.pt", "com.gr",
    "com.ie", "com.ru", "com.ua", "com.eg", "com.ng", "com.ke",
    "co.ke", "com.gh", "com.pk", "com.bd", "com.np", "com.lk",
})


def is_public_suffix_entry(entry):
    """True when a domain suppression entry is a public suffix
    (e.g. @co.uk) — suppressing it would block a whole suffix."""
    domain = str(entry or "").strip().lower().lstrip("@")
    return domain in PUBLIC_SUFFIXES


def public_suffix_warnings(entries):
    """Entries in the list that are public-suffix-like."""
    return [e for e in entries if is_public_suffix_entry(e)]


def suppression_match(email, entries):
    """Return the entry matching email, or ''. A domain entry
    '@example.com' matches example.com AND every subdomain
    (mail.example.com) — documented decision, v1.6 M8."""
    addr = str(email or "").strip().lower()
    if addr in entries:
        return addr
    domain = addr.rsplit("@", 1)[-1] if "@" in addr else ""
    if not domain:
        return ""
    for entry in entries:
        e = str(entry).strip().lower()
        edom = e[1:] if e.startswith("@") else (
            e if "@" not in e else "")
        if edom and (domain == edom or domain.endswith("." + edom)):
            return e
    return ""

def is_suppressed(email, entries):
    """Suppression match: exact address, or a domain entry written
    as '@example.com' or 'example.com' (incl. subdomains)."""
    return bool(suppression_match(email, entries))

def is_blocked_recipient(email, blacklist, suppression_meta,
                         skip_blacklist=True):
    """Compliance rule (v1.6 M8): suppression-list entries (those
    with suppression metadata) are ALWAYS honoured, whatever the
    skip_blacklist setting says. skip_blacklist=False only lets
    legacy blacklist-only entries through."""
    meta_entries = set((suppression_meta or {}).keys())
    if suppression_match(email, meta_entries):
        return True
    return bool(skip_blacklist and suppression_match(
        email, set(blacklist or [])))

def parse_address_list(text, label="Address"):
    """CC/BCC field: comma/semicolon separated, validated,
    de-duplicated (v1.6 C). Raises ValueError on junk."""
    out, seen = [], set()
    for part in re.split(r"[,;]+", str(text or "")):
        if not part.strip():
            continue
        addr = validate_email_address(part.strip(), label)
        if addr.lower() not in seen:
            seen.add(addr.lower()); out.append(addr)
    return out

def scan_placeholders(texts, contacts):
    """Placeholder scan across ALL sendable contacts (v1.6 M7):
    returns (unknown_counts, fallback_counts) — how many contacts
    would see each {placeholder} left as-is, and how many would
    trigger each {field:fallback}."""
    fields = []
    for text in texts or []:
        expanded = text or ""
        for _ in range(10):
            new = re.sub(r"\{([^{}]*\|[^{}]*)\}",
                         lambda m: m.group(1).replace("|", " "),
                         expanded)
            if new == expanded:
                break
            expanded = new
        fields += [(m.group(1).lower(), m.group(2)) for m in
                   re.finditer(r"\{([a-zA-Z0-9_]+)(?::([^{}]*))?\}",
                               expanded)]
    unknown, fallback = {}, {}
    for contact in contacts or []:
        lookup = {str(k).lower(): str(v or "")
                  for k, v in (contact or {}).items()}
        seen_unknown, seen_fallback = set(), set()
        for key, fb in fields:
            if fb is None and key not in lookup:
                seen_unknown.add(key)
            elif fb is not None and not lookup.get(key):
                seen_fallback.add(key)
        for key in seen_unknown:
            unknown[key] = unknown.get(key, 0) + 1
        for key in seen_fallback:
            fallback[key] = fallback.get(key, 0) + 1
    return unknown, fallback

# SPF includes that really exist (v1.7 M7). SES, SendGrid and
# Mailgun are NOT here: SES authenticates via DKIM + a custom
# MAIL FROM subdomain, SendGrid/Mailgun via CNAME domain
# authentication — none of them has an SPF include to add to
# your domain's SPF record, and the old includes were wrong.
_SPF_INCLUDES = {
    "Gmail (free)": "_spf.google.com",
    "Google Workspace": "_spf.google.com",
    "Google Workspace (trial)": "_spf.google.com",
    "Outlook.com": "spf.protection.outlook.com",
    "Microsoft 365 / Outlook": "spf.protection.outlook.com",
    "SMTP2GO (free)": "spf.smtp2go.com",
    "Zoho Mail": "zohomail.com",
    "Yahoo Mail": "_spf.mail.yahoo.com",
}

_DNS_PROVIDER_NOTES = {
    "Amazon SES (sandbox)": (
        "SES has NO SPF include for your domain: set up Easy DKIM "
        "(CNAME records shown in the SES console) and a custom "
        "MAIL FROM subdomain — the MAIL FROM SPF record lives on "
        "that subdomain, not on your main domain."),
    "Amazon SES (production)": (
        "SES has NO SPF include for your domain: set up Easy DKIM "
        "(CNAME records shown in the SES console) and a custom "
        "MAIL FROM subdomain — the MAIL FROM SPF record lives on "
        "that subdomain, not on your main domain."),
    "SendGrid (free trial)": (
        "SendGrid domain authentication is CNAME-based (Settings > "
        "Sender Authentication in the SendGrid console) — there "
        "is no SPF include to add; the CNAMEs cover SPF alignment."),
    "SendGrid": (
        "SendGrid domain authentication is CNAME-based (Settings > "
        "Sender Authentication in the SendGrid console) — there "
        "is no SPF include to add; the CNAMEs cover SPF alignment."),
    "Mailgun (free)": (
        "Mailgun domain verification is CNAME/TXT-based (Sending > "
        "Domains in the Mailgun console) — add exactly the records "
        "Mailgun shows; there is no SPF include to add."),
    "Mailgun": (
        "Mailgun domain verification is CNAME/TXT-based (Sending > "
        "Domains in the Mailgun console) — add exactly the records "
        "Mailgun shows; there is no SPF include to add."),
}

def dns_checklist(domain, provider_name="", server_host=""):
    """Guided SPF/DKIM/DMARC checklist (v1.6 C): generates the
    exact records to verify for the From domain. NO DNS lookup
    or network code — you check/publish these at your DNS host."""
    domain = str(domain or "").strip().lower() or "your-domain.example"
    include = _SPF_INCLUDES.get(provider_name)
    note = _DNS_PROVIDER_NOTES.get(provider_name)
    if note:
        spf_lines = [
            "   This provider has NO SPF include for your domain:",
            f"   {note}",
        ]
    elif include:
        spf_lines = [
            f"   Value: v=spf1 include:{include} -all",
            "   One SPF record only; merge includes if you use several",
            "   senders. End with -all (hard fail) once confident.",
        ]
    else:
        spf_lines = [
            "   Value: v=spf1 include:YOUR-PROVIDER-SPF-INCLUDE -all",
            "   (Fill in your provider's published SPF include; one",
            "   SPF record only — merge includes if you use several",
            "   senders.)",
        ]
    lines = [
        f"Deliverability DNS checklist for {domain}",
        "(MailForge does not look up DNS — verify/publish these",
        "records at your DNS host, then allow time to propagate.)",
        "",
        "1. SPF — authorises your provider to send for the domain.",
        f"   Host: {domain}   Type: TXT",
    ] + spf_lines + [
        "",
        "2. DKIM — cryptographic signature; your provider generates",
        "   the key and selector in its admin console.",
        f"   Host: <selector>._domainkey.{domain}   Type: TXT or CNAME",
        "   Value: exactly what your provider shows (never invent it).",
        "   Enable DKIM signing in the provider after publishing.",
        "",
        "3. DMARC — policy + reporting, aligned with SPF/DKIM.",
        f"   Host: _dmarc.{domain}   Type: TXT",
        f"   Value: v=DMARC1; p=none; rua=mailto:dmarc@{domain}",
        f"   (Create dmarc@{domain} first, or use a mailbox you "
        "already monitor — the reports go there.)",
        "   Start p=none, read reports, then tighten to",
        "   p=quarantine and finally p=reject.",
        "",
        "4. Alignment: the From domain should match the domain",
        "   SPF/DKIM authenticate. Sending as one domain through",
        "   another domain's server is a common spam-folder cause.",
    ]
    if server_host:
        lines.append(f"   Current server host: {server_host}")
    lines += [
        "",
        "Provider documentation (open in your browser):",
        "  Google Workspace: support.google.com/a/answer/33786",
        "  Microsoft 365: learn.microsoft.com/microsoft-365/security/"
        "office-365-security/email-authentication-about",
        "  Amazon SES: docs.aws.amazon.com/ses/latest/dg/"
        "send-email-authentication.html",
        "  SendGrid: docs.sendgrid.com/ui/account-and-settings/"
        "how-to-set-up-domain-authentication",
        "  Mailgun: documentation.mailgun.com/docs/mailgun/"
        "user-manual/sending-messages/",
    ]
    return "\n".join(lines)

def dns_checklist_for_servers(servers):
    """One DNS checklist section per enabled server (v1.7 M7):
    each server authenticates its own From domain, so a rotation
    pool needs a checklist per server, not just the first."""
    enabled = [x for x in (servers or []) if x.get("active", True)]
    if not enabled:
        return dns_checklist("", "", "")
    parts = []
    for srv in enabled:
        from_addr = str(srv.get("from_email") or
                        srv.get("username") or "")
        domain = from_addr.rsplit("@", 1)[-1] if "@" in from_addr else ""
        parts.append(
            f"--- Server '{srv.get('name', '')}' "
            f"({srv.get('provider', '')}) ---\n"
            + dns_checklist(domain, srv.get("provider", ""),
                            srv.get("host", "")))
    return "\n\n".join(parts)


def simulate_campaign(store, sendable, options, servers,
                      already_sent=(), window_start="", window_end="",
                      now=None):
    """Read-only simulation of the worker's selection logic (v1.7
    M8): resume state, whole-message cap fit (H2), send window,
    attachment existence and ETA. Nothing is mutated — no SMTP,
    no cap use, no progress marking. Returns a dict."""
    options = options or {}
    already = {str(e).lower() for e in already_sent or ()}
    pending = [c for c in sendable
               if str(c.get("email", "")).lower() not in already]
    cc = options.get("cc") or []
    bcc = options.get("bcc") or []
    # v1.8 M1 / v1.9 M1: CC/BCC are deduped against each other AND
    # against each message's To, exactly as the worker does — via
    # the shared cc_bcc_recipients() helper, so preflight, the
    # simulator and the worker can never drift apart again.
    # per_message is the worst case (To distinct from CC/BCC),
    # used for the ETA maths; each message is fitted with its own
    # deduped count.
    _cc_bcc = cc_bcc_recipients(cc, bcc)
    per_message = 1 + len(_cc_bcc)
    deduped = dedupe_servers(servers, store._counter_key)
    # Worker-style assignment, read-only: a message goes to the
    # first enabled server whose remaining cap covers the WHOLE
    # message (To + CC + BCC); uncapped servers always fit.
    left = {}
    for srv in deduped:
        if srv.get("active", True):
            left[id(srv)] = store.remaining(srv)
    would_send = would_pause = 0
    total_recipients = 0
    _max_pm = 0
    for _c in pending:
        _pm = len({str(_c.get("email", "")).strip().lower()} | _cc_bcc)
        total_recipients += _pm
        _max_pm = max(_max_pm, _pm)
        placed = False
        for srv in deduped:
            if not srv.get("active", True):
                continue
            rem = left[id(srv)]
            if rem is None or rem >= _pm:
                if rem is not None:
                    left[id(srv)] = rem - _pm
                placed = True
                break
        if placed:
            would_send += 1
        else:
            would_pause += 1
    # per_message reports the largest deduped message in THIS
    # campaign (worst case for the ETA maths); with no pending
    # messages it stays the To-distinct worst case.
    if pending:
        per_message = _max_pm
    domains = {}
    for c in pending:
        d = str(c.get("email", "")).rsplit("@", 1)[-1].lower()
        domains[d] = domains.get(d, 0) + 1
    variant_a = variant_b = 0
    if options.get("ab_enabled") and options.get("subject_b"):
        for c in pending:
            if ab_variant(c.get("email", ""),
                          options.get("campaign_id") or
                          options.get("campaign_name", "")) == "A":
                variant_a += 1
            else:
                variant_b += 1
    missing = [a for a in options.get("attachments") or []
               if not os.path.exists(resolve_attachment_path(a))]
    _attach_bytes = 0
    for _p in dict.fromkeys(options.get("attachments") or []):
        try:
            _attach_bytes += os.path.getsize(resolve_attachment_path(_p))
        except OSError:
            pass
    _window_minutes = None
    if window_start and window_end:
        try:
            def _mins(v):
                _h, _m = str(v).split(":")
                return int(_h) * 60 + int(_m)
            _window_minutes = (_mins(window_end) - _mins(window_start)) \
                % (24 * 60) or None
        except Exception:
            _window_minutes = None
    _pm = max([int(s["per_minute"]) for s in deduped
               if s.get("per_minute")] or [0]) or None
    _finite = [v for v in left.values() if v is not None]
    _remaining_total = None if any(v is None for v in left.values()) \
        else sum(_finite)
    _share = (max(domains.values()) / len(pending)) if pending else 0
    days, eta = capacity_plan(
        len(pending), _remaining_total, full_daily_capacity(deduped),
        delay=options.get("delay", 0), per_minute_total=_pm,
        domain_delay=options.get("domain_delay", 0),
        max_domain_share=_share, window_minutes=_window_minutes,
        attachment_bytes=_attach_bytes,
        recipients_per_message=per_message)
    return dict(pending=len(pending),
                already_sent=len(sendable) - len(pending),
                would_send=would_send, would_pause=would_pause,
                per_message=per_message,
                recipients=total_recipients,
                in_window=in_send_window(window_start, window_end,
                                         now=now),
                window_start=window_start, window_end=window_end,
                missing_attachments=missing,
                remaining_total=_remaining_total,
                days=days, eta_minutes=eta,
                variant_a=variant_a, variant_b=variant_b,
                domains=len(domains),
                largest_domain=max(domains.values()) if domains else 0)


def dry_run_summary(sendable, n_suppressed, n_invalid, options=None,
                    remaining_total=None, simulation=None):
    """Dry-run report (v1.6 C, true simulation v1.7 M8): with a
    simulation dict it reports would-send / would-pause / ETA /
    window / missing attachments; without one it reports the
    plain counts (legacy callers). No SMTP, no cap use, no
    progress marking either way."""
    options = options or {}
    cc = options.get("cc") or []
    bcc = options.get("bcc") or []
    # v1.9 M1: same deduped count as preflight and the simulator
    # (this legacy no-simulation path had the same 1 + len(CC) +
    # len(BCC) over-count).
    per_message = 1 + len(cc_bcc_recipients(cc, bcc))
    if simulation is not None:
        sendable_n = simulation["pending"]
        recipients = simulation["recipients"]
        per_message = simulation["per_message"]
        n_domains = simulation["domains"]
        largest = simulation["largest_domain"]
    else:
        sendable_n = len(sendable)
        # v2.0 L2: dedupe per contact, like the simulator — a CC
        # equal to the To is one recipient, not two. (v1.9 M1
        # deduped CC against BCC here, but not against the To.)
        _cc_bcc = cc_bcc_recipients(cc, bcc)
        _counts = [len({str(c.get("email", "")).strip().lower()}
                       | _cc_bcc) for c in sendable]
        recipients = sum(_counts)
        per_message = max(_counts) if _counts else per_message
        domains = {}
        for c in sendable:
            d = str(c.get("email", "")).rsplit("@", 1)[-1].lower()
            domains[d] = domains.get(d, 0) + 1
        n_domains = len(domains)
        largest = max(domains.values()) if domains else 0
    variant_a = variant_b = 0
    if simulation is not None:
        variant_a, variant_b = (simulation["variant_a"],
                                simulation["variant_b"])
    elif options.get("ab_enabled") and options.get("subject_b"):
        for c in sendable:
            if ab_variant(c.get("email", ""),
                          options.get("campaign_id") or
                          options.get("campaign_name", "")) == "A":
                variant_a += 1
            else:
                variant_b += 1
    lines = [
        "DRY RUN — nothing was sent, no SMTP connection was made,",
        "no cap was used and no resume progress was marked.",
        "",
        f"Sendable messages: {sendable_n}",
        f"Recipients counting CC/BCC: {recipients} "
        f"({per_message} per message)",
        f"Suppressed skipped: {n_suppressed}",
        f"Invalid skipped: {n_invalid}",
        f"Recipient domains: {n_domains}"
        + (f" (largest: {largest} at one domain)" if n_domains else ""),
    ]
    if simulation is not None:
        if simulation["already_sent"]:
            lines.append(
                f"Already sent (resume skips them): "
                f"{simulation['already_sent']}")
        if not simulation["in_window"]:
            lines.append(
                f"OUTSIDE the send window "
                f"{simulation['window_start']}–{simulation['window_end']} "
                "— the worker would wait, not send.")
        if simulation["missing_attachments"]:
            lines.append(
                "MISSING attachments (send would be blocked): "
                + ", ".join(_clean_attachment_name(a) for a in
                            simulation["missing_attachments"]))
        if simulation["would_pause"]:
            lines.append(
                f"Would send now: {simulation['would_send']}; "
                f"would auto-pause at the cap: "
                f"{simulation['would_pause']} message(s).")
        else:
            lines.append(
                f"Would send now: {simulation['would_send']} "
                "(fits today's remaining capacity).")
        # v1.9 M2: the simulator assigns each message to the FIRST
        # fitting server; the live worker round-robins across
        # servers. Totals, would-send/would-pause and ETA agree;
        # a per-server split would not, so none is claimed.
        lines.append(
            "Server split in this simulation is first-fit (each "
            "message to the first server with room for it); the "
            "live worker round-robins, so per-server counts may "
            "differ while the totals above agree.")
        if simulation["days"]:
            lines.append(
                f"Estimated: ~{simulation['eta_minutes']:.0f} min to "
                f"send, {simulation['days']} day(s) at full capacity.")
    if variant_a or variant_b:
        lines.append(f"A/B split: A={variant_a}, B={variant_b}")
    if remaining_total is not None and simulation is None:
        lines.append(
            f"Capped capacity remaining today: {remaining_total} — "
            + ("fits." if remaining_total >= recipients
               else "does NOT fit; campaign would auto-pause."))
    if simulation is not None and \
            simulation["remaining_total"] is not None:
        lines.append(
            "Capped capacity remaining today: "
            f"{simulation['remaining_total']}")
    if options.get("attachments"):
        lines.append("Attachments: " + ", ".join(
            _clean_attachment_name(a)
            for a in options["attachments"]))
    return "\n".join(lines)

def parse_seed_addresses(raw):
    """Seed addresses: validated + de-duplicated (v1.6 M3).
    Raises ValueError on the first invalid address."""
    seeds, seen = [], set()
    for part in re.split(r"[,;\s]+", str(raw or "").strip()):
        if not part:
            continue
        addr = validate_email_address(part, "Seed")
        if addr.lower() not in seen:
            seen.add(addr.lower()); seeds.append(addr)
    return seeds

def ab_variant(email, campaign_key=""):
    """Deterministic A/B subject split: same contact + campaign
    always gets the same variant, ~50/50 (v1.5 C)."""
    digest = hashlib.sha256(
        f"{campaign_key}|{str(email).strip().lower()}".encode()).digest()
    return "A" if digest[0] % 2 == 0 else "B"

def in_send_window(start, end, now=None):
    """True when local time is inside HH:MM-HH:MM (wraps midnight).
    Empty bounds mean no window."""
    if not start or not end:
        return True
    try:
        def minutes(v):
            h, m = str(v).split(":"); return int(h) * 60 + int(m)
        cur = (now or datetime.now()).hour * 60 + (now or datetime.now()).minute
        lo, hi = minutes(start), minutes(end)
    except Exception:
        return True
    return lo <= cur < hi if lo <= hi else (cur >= lo or cur < hi)

def record_server_health(server, ok, error=""):
    """Keep a small per-server health history (v1.5 B)."""
    if not server:
        return
    hist = server.setdefault("health", [])
    hist.append(dict(time=datetime.now().isoformat(timespec="seconds"),
                     ok=bool(ok), error=str(error or "")[:200]))
    del hist[:-50]
    server["last_ok"] = bool(ok)
    if not ok:
        server["last_error"] = str(error or "")[:200]

def build_message(server, contact, template, reply_to=None, footer="",
                  attachments=None, cc=None, bcc=None):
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
    for header, addresses in (("Cc", cc), ("Bcc", bcc)):
        cleaned = [validate_email_address(a, header)
                   for a in (addresses or [])]
        if cleaned:
            msg[header] = ", ".join(cleaned)
    rt_raw = (reply_to or (template or {}).get("reply_to") or from_email or "").strip()
    if rt_raw:
        msg["Reply-To"] = validate_email_address(rt_raw, "Reply-To")
    msg["List-Unsubscribe"] = f"<mailto:{from_email}>"
    msg["Subject"] = header_safe(personalise(template.get("subject", ""), contact))
    footer_text = personalise(footer, contact) if footer else ""
    if (template.get("format") or "Plain text") == "HTML":
        body_html = personalise(template.get("body", ""), contact,
                                escape_html=True)
        if footer_text:
            body_html += ("<hr><p>" + _html.escape(footer_text)
                          .replace("\n", "<br>") + "</p>")
        msg.set_content(html_to_text(body_html) or
                        "This message requires an HTML mail reader.")
        msg.add_alternative(body_html, subtype="html")
    else:
        body = personalise(template.get("body", ""), contact)
        if footer_text:
            body = body.rstrip() + "\n\n--\n" + footer_text
        msg.set_content(body)
    for path in attachments or []:
        ctype, _enc = mimetypes.guess_type(path)
        maintype, subtype = (ctype.split("/", 1) if ctype
                             else ("application", "octet-stream"))
        msg.add_attachment(_attachment_bytes(path), maintype=maintype,
                           subtype=subtype,
                           filename=_clean_attachment_name(path))
    return msg

_ATTACH_CACHE = {}
_ATTACH_CACHE_BYTES = [0]  # mutable total, so eviction is bounded


def _attachment_bytes(path):
    # Bytes cached by path+mtime+size: no re-read per recipient.
    # Bounded to 20 entries AND 64 MB total (v1.7): a campaign
    # with many large attachments must not grow RAM unbounded.
    stat = os.stat(path)
    key = (os.path.abspath(path), stat.st_mtime_ns, stat.st_size)
    data = _ATTACH_CACHE.get(key)
    if data is None:
        with open(path, "rb") as fh:
            data = fh.read()
        while (_ATTACH_CACHE and
               (_ATTACH_CACHE_BYTES[0] + len(data) > 64 * 1024 * 1024
                or len(_ATTACH_CACHE) >= 20)):
            _old_key, _old = _ATTACH_CACHE.pop(next(iter(_ATTACH_CACHE)))
            _ATTACH_CACHE_BYTES[0] -= len(_old)
        _ATTACH_CACHE[key] = data
        _ATTACH_CACHE_BYTES[0] += len(data)
    return data

def send_one(server, contact, template, reply_to=None, **message_kwargs):
    """Send one real email. Returns (True, "", refused) — refused
    maps refused recipients to (code, response); an empty dict
    means everyone accepted (v1.7 H1). Raises on other failures."""
    conn = smtp_connect(server)
    try:
        refused = send_message_checked(
            conn, build_message(server, contact, template,
                                reply_to=reply_to, **message_kwargs))
    except Exception as e:
        # v2.1 L3: smtp_connect is outside this try, so any
        # disconnect here came from send_message itself — the
        # server may already have accepted the message. Tag the
        # phase (as send_via_cached does) so callers can surface
        # the delivery uncertainty instead of a plain failure.
        if _is_disconnect_error(e):
            raise SendPhaseDisconnectError(e) from e
        raise
    finally:
        try:
            conn.quit()
        except Exception:
            pass
    return True, "", refused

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
        self._startup_maintenance()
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
        self._progress_sets = {}  # O(1) resume marking (v1.5 B1)
        self._pending_suppress = []
        self._auto_resume_campaign = ""
        self._aux_threads = []  # seed/test threads (v1.6 M3)
        self._schedule_notice = ""
        self._schedule_declined = set()
        self._schedule_retry_after = {}
        self._loaded_campaign_id = ""
        self._last_input_error = ""
        self.dash_notice = None
        self.send_log = None
        self._last_ui_refresh = 0.0
        self._build_ui()
        self.refresh_all()
        self.protocol("WM_DELETE_WINDOW", self._on_close)
        self.after(5000, self._periodic_flush)
        self.after(30000, self._schedule_check)

    def _startup_maintenance(self):
        """Auto-backup + log retention (v1.6 M10): archive FIRST,
        prune only after the archive is safely on disk; failures
        are surfaced, never swallowed, and rows are never lost
        or duplicated."""
        settings = self.store.data.get("settings", {})
        try:
            if settings.get("auto_backup", True):
                rotate_backups()
        except Exception as e:
            self.store.load_warning = f"Automatic backup failed: {e}"
        try:
            retention = int(settings.get("log_retention_days") or 0)
        except (TypeError, ValueError):
            retention = 0
        if retention > 0:
            probe = dict(self.store.data)
            probe["log"] = list(self.store.data.get("log", []))
            removed = prune_log(probe, retention)
            if removed:
                try:
                    archive_pruned_log(
                        removed, os.path.join(BASE_DIR, "backups"))
                except Exception as e:
                    self.store.load_warning = (
                        f"Log archive failed ({e}); old log rows "
                        "were KEPT, not pruned.")
                    removed = []
                if removed:
                    prune_log(self.store.data, retention)
                    if not self.store.save():
                        self.store.load_warning = (
                            "Log was archived but the pruned data "
                            "could not be saved; rows will be "
                            "de-duplicated on next start.")
        try:
            prune_old_counts(self.store.data)
        except Exception as e:
            self.store.load_warning = f"Counter pruning failed: {e}"

    def _periodic_flush(self):
        # Time-based flush even between sends (v1.5 A): pending
        # log/progress reaches disk within ~5s, not only every
        # 20 rows or at campaign end.
        # v2.1 L2: a failed flush used to die silently AND stop
        # the loop — log it and re-arm anyway, so the next tick
        # retries instead of losing saves for the session.
        try:
            self._flush_save()
        except Exception:
            logger.exception("Periodic flush failed")
        try:
            self.after(5000, self._periodic_flush)
        except Exception:
            logger.exception("Periodic flush re-arm failed")

    def _set_schedule_notice(self, text):
        """Persistent dashboard notice for scheduled/auto sends
        (v1.6 H3): warnings and blocks are surfaced where the user
        will see them, not in a modal that fires unseen at 3am."""
        self._schedule_notice = text
        label = self.__dict__.get("dash_notice")
        if label is not None:
            try:
                label.config(text=text)
            except Exception as e:
                # v2.1 L2: a notice that cannot be shown is a lost
                # warning — log it instead of swallowing it.
                logger.warning("Schedule notice label update failed: %s", e)
        if self.__dict__.get("send_log") is not None:
            try:
                self._say(text)
            except Exception as e:
                logger.warning("Schedule notice could not be shown: %s", e)

    def _schedule_check(self):
        """Fire due scheduled campaigns while the app is open;
        prompt about missed ones; auto-resume capped campaigns
        when capacity returns. v1.6 H3: a schedule is cleared
        ONLY after validation + successful start; a blocked
        schedule is kept, surfaced on the dashboard, and retried
        at most every 5 minutes (no modal spam every 30s)."""
        try:
            if not self.send_state.get("running") \
                    and not self._aux_running():
                now = datetime.now()
                due_camps = []
                for camp in list(self.store.data.get("campaigns", [])):
                    when = str(camp.get("schedule_at") or "").strip()
                    if not when:
                        continue
                    try:
                        due = datetime.strptime(when, "%Y-%m-%d %H:%M")
                    except ValueError:
                        continue
                    if due > now:
                        continue
                    key = (camp.get("id", ""), when)
                    if key in self._schedule_declined:
                        continue
                    if time.time() < self._schedule_retry_after.get(key, 0):
                        continue
                    due_camps.append((camp, when, due, key))
                if due_camps:
                    # Never clobber unsaved form edits (v1.7 M4):
                    # surface the due campaigns and retry later.
                    if self._form_dirty():
                        names = ", ".join(
                            f"'{c['name']}' ({w})"
                            for c, w, _d, _k in due_camps)
                        self._set_schedule_notice(
                            f"Scheduled campaign(s) due: {names} — "
                            "your unsaved campaign edits were kept; "
                            "load one from Campaigns to send it.")
                        for _c, _w, _d, key in due_camps:
                            self._schedule_retry_after[key] = \
                                time.time() + 300
                    else:
                        camp, when, due, key = due_camps[0]
                        self.camp_saved.set(camp["name"])
                        self._load_campaign()
                        if (now - due).total_seconds() > 900:
                            if not messagebox.askyesno(
                                    APP_NAME,
                                    f"Campaign '{camp['name']}' was "
                                    f"scheduled for {when} while the app "
                                    "was closed/off. Send it now?"):
                                self._schedule_declined.add(key)
                                # Offer to clear it (v1.7 M4): a
                                # declined schedule no longer stays
                                # armed for the whole session.
                                if messagebox.askyesno(
                                        APP_NAME,
                                        "Clear this schedule so it "
                                        "doesn't ask again?"):
                                    camp["schedule_at"] = ""
                                    self.store.save()
                                    self._set_schedule_notice(
                                        f"Schedule cleared for "
                                        f"'{camp['name']}'.")
                                else:
                                    self._set_schedule_notice(
                                        f"Scheduled campaign "
                                        f"'{camp['name']}' ({when}) was "
                                        "not sent. Its schedule is kept "
                                        "— edit or clear it in Campaigns.")
                        elif not self._start_send(
                                auto=True, scheduled_campaign=camp):
                            # Blocked: schedule kept (H3), retry later.
                            self._schedule_retry_after[key] = \
                                time.time() + 300
                        if len(due_camps) > 1:
                            others = ", ".join(
                                f"'{c['name']}' ({w})"
                                for c, w, _d, _k in due_camps[1:])
                            self._set_schedule_notice(
                                f"Also due (not started yet): {others}.")
                pending = getattr(self, "_auto_resume_campaign", "")
                if pending and not self.send_state.get("running") \
                        and not self._aux_running():
                    servers = [x for x in self.store.data["servers"]
                               if x.get("active", True)]
                    caps = [self.store.remaining(x) for x in servers]
                    if servers and (any(c is None for c in caps)
                                    or sum(c or 0 for c in caps) > 0):
                        if time.time() >= getattr(
                                self, "_auto_resume_retry_after", 0):
                            # v1.8 M3: same dirty-form guard as the due
                            # branch (v1.7 M4) — an auto-resume must
                            # not clobber unsaved edits either; defer
                            # it 5 minutes and say so.
                            # v1.9 H1 (defence in depth): the named
                            # campaign must still exist in the store.
                            # A restore/import can leave a stale armed
                            # resume behind, and _load_campaign leaves
                            # the form as-is when the name is missing —
                            # without this check _start_send would
                            # auto-send whatever is loaded instead.
                            if not any(c.get("name") == pending
                                      for c in self.store.data.get(
                                          "campaigns", [])):
                                self._auto_resume_campaign = ""
                                self._auto_resume_retry_after = 0
                                self._set_schedule_notice(
                                    f"Auto-resume for '{pending}' was "
                                    "dropped: that campaign is no "
                                    "longer in the data (restored or "
                                    "imported workspace) — nothing "
                                    "was sent.")
                            elif self._form_dirty():
                                self._set_schedule_notice(
                                    "Auto-resume deferred: campaign "
                                    f"'{pending}' has capacity again, "
                                    "but your unsaved campaign edits "
                                    "were kept — it will resume "
                                    "automatically once the form is "
                                    "saved or cleared.")
                                self._auto_resume_retry_after = \
                                    time.time() + 300
                            else:
                                self.camp_saved.set(pending)
                                self._load_campaign()
                                if self._start_send(auto=True):
                                    self._auto_resume_campaign = ""
                                else:
                                    self._auto_resume_retry_after = \
                                        time.time() + 300
        except Exception:
            # v2.0 L4: the tick used to swallow everything — a
            # failure was invisible (the re-arm below still ran,
            # so ticks continued). Log it; the tick self-heals
            # on the next 30 s pass.
            logger.exception("Schedule check failed")
        try:
            self.after(30000, self._schedule_check)
        except Exception:
            # v2.1 L2: a failed re-arm silently kills the
            # scheduler for the session — log it.
            logger.exception("Schedule check re-arm failed")

    def _on_close(self):
        # T4: never lose log/cap/progress by closing mid-campaign.
        if self.send_state.get("running"):
            if not messagebox.askyesno(
                    APP_NAME, "A campaign is still sending. Stop it and "
                    "close? Progress is saved, so you can resume later."):
                return
            self.send_state["stop"] = True
            # Wait for the worker so a send in flight is logged
            # before close — otherwise resume could duplicate it.
            thread = self.send_thread
            if thread is not None and thread.is_alive():
                thread.join(timeout=20)
            if thread is not None and thread.is_alive():
                if not messagebox.askyesno(
                        APP_NAME, "The sender is still finishing a "
                        "message. Closing now could re-send it on "
                        "resume. Close anyway?"):
                    return
        aux = [t for t in getattr(self, "_aux_threads", [])
               if t.is_alive()]
        if aux:
            for t in aux:
                t.join(timeout=20)
            if any(t.is_alive() for t in aux):
                if not messagebox.askyesno(
                        APP_NAME, "A seed/test send is still "
                        "finishing. Close anyway?"):
                    return
        self._flush_save(force=True)
        self.destroy()

    def _aux_running(self):
        self._aux_threads = [t for t in getattr(self, "_aux_threads", [])
                             if t.is_alive()]
        return bool(self._aux_threads)

    def _start_aux(self, work):
        """Run a seed/test thread under mutual exclusion with
        campaigns (v1.6 M3): tracked so close can wait for it and
        a campaign cannot start in parallel (cap race)."""
        thread = threading.Thread(target=work, daemon=True)
        self._aux_threads.append(thread)
        thread.start()
        return thread

    def _guard_not_sending(self, action):
        """Block data mutations while a campaign runs (T12) or a
        seed/test send is in flight (v1.6 M3)."""
        if self.send_state.get("running"):
            messagebox.showinfo(
                APP_NAME, f"Stop the running campaign before you {action}.")
            return False
        if self._aux_running():
            messagebox.showinfo(
                APP_NAME, f"Wait for the seed/test send to finish "
                f"before you {action}.")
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
        self.tab_settings = ttk.Frame(self.nb, padding=10)
        for tab, label in [
                (self.tab_dash, "Dashboard"), (self.tab_smtp, "SMTP"),
                (self.tab_contacts, "Contacts"), (self.tab_templates, "Templates"),
                (self.tab_send, "Campaigns"),
                (self.tab_limits, "Limits"),
                (self.tab_black, "Suppression"),
                (self.tab_reports, "Reports"),
                (self.tab_settings, "Settings")]:
            self.nb.add(tab, text=label)
        self._dashboard_tab(); self._smtp_tab(); self._contacts_tab()
        self._templates_tab(); self._send_tab(); self._limits_tab()
        self._blacklist_tab(); self._reports_tab(); self._settings_tab()
        self._bind_shortcuts()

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

    def _log_theme_error(self, where, exc):
        """Log a theme failure instead of swallowing it (v1.9 M3):
        a broken theme used to be invisible. The traceback goes
        to the module logger (stderr by default)."""
        logger.warning("Theme %s failed: %s", where, exc, exc_info=True)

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
            style.configure("Compact.TButton", background=c["surface"],
                            foreground=c["fg"], bordercolor=c["border"],
                            padding=(4, 4))
            style.map("Compact.TButton",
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
            for pattern, value in (
                    ("*Listbox.background", c["field"]),
                    ("*Listbox.foreground", c["fg"]),
                    ("*Listbox.selectBackground", c["selected"]),
                    ("*Listbox.selectForeground", c["selected_fg"]),
                    ("*TCombobox*Listbox.background", c["field"]),
                    ("*TCombobox*Listbox.foreground", c["fg"]),
                    ("*TCombobox*Listbox.selectBackground", c["selected"]),
                    ("*TCombobox*Listbox.selectForeground",
                     c["selected_fg"]),
                    ("*Entry.background", c["field"]),
                    ("*Entry.foreground", c["fg"]),
                    ("*Text.background", c["field"]),
                    ("*Text.foreground", c["fg"]),
                    ("*Menu.background", c["bg"]),
                    ("*Menu.foreground", c["fg"]),
                    ("*Menu.activeBackground", c["selected"]),
                    ("*Menu.activeForeground", c["selected_fg"])):
                try:
                    self.option_add(pattern, value)
                except Exception as e:
                    self._log_theme_error("option_add", e)
            for menu in (getattr(self, "_menubar", None),
                         getattr(self, "_help_menu", None)):
                if menu is not None:
                    try:
                        menu.configure(background=c["bg"],
                                       foreground=c["fg"],
                                       activebackground=c["selected"],
                                       activeforeground=c["selected_fg"])
                    except Exception as e:
                        self._log_theme_error("menu", e)
            for canvas in getattr(self, "_canvases", []):
                try:
                    canvas.configure(background=c["bg"])
                except Exception as e:
                    self._log_theme_error("canvas", e)
            # Drop widgets from destroyed dialogs (v1.7 D): the
            # lists used to grow forever as dialogs opened/closed.
            self._text_widgets = [
                w for w in getattr(self, "_text_widgets", [])
                if w.winfo_exists()]
            self._trees = [
                t for t in getattr(self, "_trees", [])
                if t.winfo_exists()]
            for w in self._text_widgets:
                self._apply_theme_to_text(w)
            for tree in self._trees:
                self._apply_theme_to_tree(tree)
        except Exception as e:
            self._log_theme_error("apply", e)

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
        except Exception as e:
            self._log_theme_error("icon", e)

    def _log_theme_error_once(self, kind, widget, exc):
        """Log the first theme failure per widget class (v2.0 L1):
        a broken per-widget theme used to be invisible (bare
        except: pass), and logging every widget would spam — one
        line per class per session is the bounded middle."""
        # __dict__ (not getattr): App inherits Tk, whose
        # __getattr__ delegates unknown attributes to self.tk
        # and raises instead of returning a default.
        logged = self.__dict__.get("_theme_error_logged")
        if logged is None:
            logged = self.__dict__["_theme_error_logged"] = set()
        key = (kind, type(widget).__name__)
        if key not in logged:
            logged.add(key)
            self._log_theme_error(f"{kind}:{type(widget).__name__}", exc)

    def _apply_theme_to_text(self, widget):
        """Lightweight per-widget theme (v1.7 D): _register_text
        used to re-run the whole _apply_theme() for every text
        widget. Only this widget's colours are set here."""
        c = getattr(self, "_palette", None)
        if c is None:
            return
        try:
            widget.configure(background=c["field"], foreground=c["fg"],
                             insertbackground=c["fg"],
                             selectbackground=c["selected"],
                             selectforeground=c["selected_fg"],
                             highlightbackground=c["border"],
                             highlightcolor=c["accent"])
        except Exception as e:
            self._log_theme_error_once("text", widget, e)

    def _apply_theme_to_tree(self, tree):
        """Lightweight per-tree theme (v1.7 D): tag colours only."""
        c = getattr(self, "_palette", None)
        if c is None:
            return
        try:
            tree.tag_configure("odd", background=c["zebra"])
            tree.tag_configure("even", background=c["field"])
            tree.tag_configure("sent", foreground=c["ok"])
            tree.tag_configure("failed", foreground=c["danger"])
            tree.tag_configure("uncertain", foreground=c["amber"])
            tree.tag_configure("skipped", foreground=c["amber"])
        except Exception as e:
            self._log_theme_error_once("tree", tree, e)

    def _register_text(self, widget):
        self._text_widgets.append(widget)
        self._apply_theme_to_text(widget)
        return widget

    def _make_tree(self, parent, columns, height=12):
        """Treeview with scrollbars, stretch columns, zebra (V4/V5).
        columns: list of (key, title, width, anchor, stretch).
        height: visible rows; 12 everywhere except Contacts (10 —
        v2.8 L2, the tab overran 900x600 and clipped its count
        label at the bottom edge)."""
        frame = ttk.Frame(parent)
        tree = ttk.Treeview(frame, columns=[c[0] for c in columns],
                            show="headings", height=height)
        tree._sort_titles = {c[0]: c[1] for c in columns}
        for key, title, width, anchor, stretch in columns:
            tree.heading(key, text=title,
                         command=lambda k=key, t=tree:
                         self._sort_tree(t, k))
            tree.column(key, width=width, minwidth=30, anchor=anchor,
                        stretch=stretch)
        ybar = ttk.Scrollbar(frame, orient="vertical", command=tree.yview)
        xbar = ttk.Scrollbar(frame, orient="horizontal", command=tree.xview)
        # v2.7 A: show/hide callbacks instead of plain set — a
        # complete view hides the bar instead of drawing a dead
        # grey track under every table.
        tree.configure(
            yscrollcommand=lambda f, l: _autohide_scrollbar(ybar, f, l),
            xscrollcommand=lambda f, l: _autohide_scrollbar(xbar, f, l))
        tree.grid(row=0, column=0, sticky="nsew")
        ybar.grid(row=0, column=1, sticky="ns")
        xbar.grid(row=1, column=0, sticky="ew")
        # Invoke once after first layout so the initial state is
        # right (an empty tree is a complete view: both bars hide).
        def _initial_bars():
            if frame.winfo_exists():
                _autohide_scrollbar(ybar, *tree.yview())
                _autohide_scrollbar(xbar, *tree.xview())
        frame.after_idle(_initial_bars)
        frame.rowconfigure(0, weight=1)
        frame.columnconfigure(0, weight=1)
        self._trees = [t for t in getattr(self, "_trees", [])
                       if t.winfo_exists()]
        self._trees.append(tree)
        self._apply_theme_to_tree(tree)
        return frame, tree

    def _scrollable(self, parent):
        """Canvas-scrolled inner frame so tabs fit 900x600 (V1/V2)."""
        canvas = tk.Canvas(parent, highlightthickness=0,
                           background=self._palette["bg"])
        if not hasattr(self, "_canvases"):
            self._canvases = []
        self._canvases.append(canvas)
        ybar = ttk.Scrollbar(parent, orient="vertical",
                             command=canvas.yview)
        # v2.8 A: pack variant of the v2.7 auto-hide — a complete
        # view hides the bar instead of drawing a dead track down
        # the tab's right edge.
        canvas.configure(
            yscrollcommand=lambda f, l: _autohide_scrollbar_pack(
                ybar, f, l))
        canvas.pack(side="left", fill="both", expand=True)
        ybar.pack(side="right", fill="y")
        inner = ttk.Frame(canvas)
        win = canvas.create_window((0, 0), window=inner, anchor="nw")
        inner.bind("<Configure>", lambda e: canvas.configure(
            scrollregion=canvas.bbox("all")))
        def _on_canvas_configure(event):
            canvas.itemconfigure(win, width=event.width)
            # v2.8 A: re-evaluate the bar on resize — the view
            # fraction changes with the canvas height, and the
            # scrollcommand alone is not guaranteed to fire.
            # Idempotent: hiding an already-hidden bar changes
            # nothing, so this settles instead of looping.
            _autohide_scrollbar_pack(ybar, *canvas.yview())
        canvas.bind("<Configure>", _on_canvas_configure)
        # v2.8 A: invoke once after first layout so the bar starts
        # hidden on a complete view.
        def _initial_canvas_bar():
            if canvas.winfo_exists():
                _autohide_scrollbar_pack(ybar, *canvas.yview())
        canvas.after_idle(_initial_canvas_bar)
        def _wheel(event):
            # Linux Button-4/5 carry no delta; Windows/macOS do.
            if getattr(event, "num", None) == 4:
                canvas.yview_scroll(-1, "units")
            elif getattr(event, "num", None) == 5:
                canvas.yview_scroll(1, "units")
            else:
                canvas.yview_scroll(int(-event.delta / 120) or
                                    (-1 if event.delta > 0 else 1),
                                    "units")
        # Bind globally ONLY while this canvas is hovered, so the
        # wheel scrolls one canvas, not every tab/dialog (M13).
        def _enter(_event):
            canvas.bind_all("<MouseWheel>", _wheel)
            canvas.bind_all("<Button-4>", _wheel)
            canvas.bind_all("<Button-5>", _wheel)
        def _leave(_event):
            canvas.unbind_all("<MouseWheel>")
            canvas.unbind_all("<Button-4>")
            canvas.unbind_all("<Button-5>")
        canvas.bind("<Enter>", _enter, add="+")
        canvas.bind("<Leave>", _leave, add="+")
        inner.bind("<Enter>", _enter, add="+")
        # v1.7 D: the inner frame had Enter but no Leave, so the
        # global wheel binding could strand active over a combobox
        # popdown opened from inside it.
        inner.bind("<Leave>", _leave, add="+")
        return inner

    def _sort_tree(self, tree, key):
        """Sort with a visible indicator; numbers sort numerically,
        blanks/'-' always last in either direction (v1.6 M13)."""
        rows = [(tree.set(iid, key), iid, index)
                for index, iid in enumerate(tree.get_children(""))]
        def numeric(value):
            text = str(value).strip().replace(",", "").rstrip("%")
            if text in ("", "-", "—"):
                return None
            try:
                return float(text)
            except ValueError:
                return None
        present = [r for r in rows if str(r[0]).strip()
                   not in ("", "-", "—")]
        missing = [r for r in rows if str(r[0]).strip()
                   in ("", "-", "—")]
        reverse = getattr(tree, "_sort_reverse", {}).get(key, False)
        # Stable secondary key (v1.7 D): sort by original row
        # order first; the primary sort is stable, so equal
        # values keep their original order in either direction.
        present.sort(key=lambda item: item[2])
        missing.sort(key=lambda item: item[2])
        if present and all(numeric(v) is not None for v, _i, _n in present):
            present.sort(key=lambda item: numeric(item[0]),
                         reverse=reverse)
        else:
            present.sort(key=lambda item: str(item[0]).lower(),
                         reverse=reverse)
        if not hasattr(tree, "_sort_reverse"):
            tree._sort_reverse = {}
        tree._sort_reverse[key] = not reverse
        titles = getattr(tree, "_sort_titles", {})
        for col, title in titles.items():
            tree.heading(col, text=title + (
                (" ▼" if reverse else " ▲") if col == key else ""))
        for index, (_value, iid, _n) in enumerate(present + missing):
            tree.move(iid, "", index)

    def _debounce(self, attr, fn, delay_ms=250):
        job = getattr(self, attr, None)
        if job:
            try:
                self.after_cancel(job)
            except Exception:
                pass
        setattr(self, attr, self.after(delay_ms, fn))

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

    def _bind_cell_tooltip(self, tree, columns, key=None):
        """Hover tooltip for clipped Treeview cells (v2.2 C, v2.3 L3,
        v2.6 L1): Treeview clips long text inside its cell and
        cannot wrap, so the full text is shown on hover (and on
        selection) when it is actually too long to fit the cell —
        the threshold is the column's live width
        (cell_text_fits), not a fixed char count, so the stretched
        Notes column (~390 px at 900x600) and the narrow SMTP Host
        column (120 px) both behave. The table itself stays narrow
        enough for 900x600.
        v2.3 L3: the tip hides on tab change / focus-out, and the
        bottom-edge clamp uses the tip's real height after packing,
        so a very long note cannot run past the screen edge.
        v2.6 L1: `columns` is a column->key MAP, not one pair —
        one binding set per tree, ONE shared tip window. The old
        shape bound one private tip per call, so a tree with two
        bindings (the log tree: Subject + Error) showed two
        overlapping tips on selection, because <<TreeviewSelect>>
        fires every handler bound with add="+" and each hide()
        destroyed only its own window. Now the selection path
        shows at most one tip: the first clipped column in map
        order. A single pair is still accepted for convenience
        (_bind_cell_tooltip(tree, "#5", "notes")).
        v2.6 L4 probe (recorded, no change): tree.column(c,
        "width") already returns the LIVE stretched width
        (Limits Notes reads 441 px, matching its bbox — not the
        configured 300 px), so a note that fits the displayed
        column does not over-trigger; the hover threshold needs
        no bbox switch."""
        if isinstance(columns, dict):
            mapping = dict(columns)
        else:
            mapping = {columns: key}
        tip = {"win": None, "row": None, "column": None}
        def hide(_event=None):
            if tip["win"] is not None:
                tip["win"].destroy()
                tip["win"] = None
            tip["row"] = None
            tip["column"] = None
        def show_at(text, x, y):
            hide()
            win = tk.Toplevel(tree)
            win.wm_overrideredirect(True)
            ttk.Label(win, text=text, padding=6, relief="solid",
                      borderwidth=1, wraplength=420).pack()
            # Measure the real tip, then clamp it on-screen.
            win.update_idletasks()
            w = win.winfo_reqwidth()
            h = win.winfo_reqheight()
            x = max(0, min(x, tree.winfo_screenwidth() - w - 4))
            y = max(0, min(y, tree.winfo_screenheight() - h - 4))
            win.wm_geometry(f"+{x}+{y}")
            tip["win"] = win
        def show(event):
            row = tree.identify_row(event.y)
            column = tree.identify_column(event.x)
            if column not in mapping or not row:
                hide()
                return
            text = tree.set(row, mapping[column])
            if not text or cell_text_fits(
                    text, tree.column(column, "width")):
                hide()
                return
            if (tip["row"] == row and tip["column"] == column
                    and tip["win"] is not None):
                return
            tip["row"] = row
            tip["column"] = column
            show_at(text, event.x_root + 12, event.y_root + 16)
        def show_selected(_event=None):
            sel = tree.selection()
            if not sel:
                hide()
                return
            row = sel[0]
            # v2.6 L1: one shared tip — the first clipped column
            # in map order wins; a second binding can no longer
            # stack another tip on top of it.
            for column, key in mapping.items():
                text = tree.set(row, key)
                if not text or cell_text_fits(
                        text, tree.column(column, "width")):
                    continue
                box = tree.bbox(row, column)
                if not box:
                    continue
                tip["row"] = row
                tip["column"] = column
                show_at(text, tree.winfo_rootx() + box[0] + 12,
                        tree.winfo_rooty() + box[1] + box[3] + 4)
                return
            hide()
        tree.bind("<Motion>", show, add="+")
        tree.bind("<Leave>", hide, add="+")
        tree.bind("<ButtonPress>", hide, add="+")
        tree.bind("<<TreeviewSelect>>", show_selected, add="+")
        # v2.3 L3: a floating tip must not linger over the next
        # tab, or over the window after focus leaves it.
        if hasattr(self, "nb"):
            self.nb.bind("<<NotebookTabChanged>>", hide, add="+")
        tree.winfo_toplevel().bind("<FocusOut>", hide, add="+")
        return tree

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
        # Preserve unsaved suppression edits + selections (visual V):
        # refresh_all() rebuilds trees/text from stored data.
        black_text = (self.black_text.get("1.0", "end-1c")
                      if hasattr(self, "black_text") else None)
        selections = {}
        for attr in ("srv_tree", "tpl_tree", "contact_tree", "log_tree"):
            tree = getattr(self, attr, None)
            if tree is not None:
                selections[attr] = tree.selection()
        list_name = self.list_var.get() if hasattr(self, "list_var") else ""
        self.store.data.setdefault("settings", {})["theme"] = new
        self.store.save()
        self._apply_theme()
        self.refresh_all()
        if hasattr(self, "_settings_theme"):
            self._settings_theme.set(new)
        if black_text is not None:
            self.black_text.delete("1.0", "end")
            self.black_text.insert("1.0", black_text)
        if list_name:
            self.list_var.set(list_name)
            self._show_contacts()
        for attr, sel in selections.items():
            tree = getattr(self, attr, None)
            if tree is not None and sel:
                keep = [iid for iid in sel if tree.exists(iid)]
                if keep:
                    tree.selection_set(keep)
        self._update_button_states()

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
            atomic_copy(DATA_FILE, path)
            messagebox.showinfo(APP_NAME, f"Backup saved:\n{path}")
        except Exception as e:
            messagebox.showerror(APP_NAME, f"Backup failed:\n{e}")

    def _reset_store(self):
        """Replace the whole data store and drop every App-level
        cache keyed on the old store (v1.8 H2, completed v1.9 H1):
        the progress sets, the schedule-decline/retry state, and
        the armed auto-resume, pending suppressions and loaded
        campaign id. A stale auto-resume after a restore/import
        can auto-send the wrong campaign (the restored store may
        not contain it, so _load_campaign leaves the form as-is
        and _start_send mails whatever is loaded); a stale
        _pending_suppress would suppress addresses that never
        bounced in the restored workspace, and a stale loaded id
        could make a save overwrite a campaign in the new store."""
        self.store = Store()
        self._progress_sets = {}
        self._schedule_declined = set()
        self._schedule_retry_after = {}
        self._auto_resume_campaign = ""
        self._auto_resume_retry_after = 0
        self._pending_suppress = []
        self._loaded_campaign_id = ""

    def _restore_data(self):
        if not self._guard_not_sending("restore a backup"):
            return
        path = filedialog.askopenfilename(
            filetypes=[("JSON backup", "*.json"), ("All files", "*.*")])
        if not path:
            return
        try:
            with open(path, encoding="utf-8") as f:
                _loaded = json.load(f, parse_constant=_reject_constant)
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
            _tmp = DATA_FILE + ".restore.tmp"
            with open(_tmp, "w", encoding="utf-8") as f:
                json.dump(_normalised, f, indent=1, ensure_ascii=False,
                          allow_nan=False)
                f.flush(); os.fsync(f.fileno())
            os.replace(_tmp, DATA_FILE)  # atomic: never half-restored
            self._reset_store()  # v1.8 H2: drop the stale progress cache
            prune_safety_copies()  # v1.8 M6: keep only the newest 3
            self._apply_theme()
            self.refresh_all()
            messagebox.showinfo(
                APP_NAME, f"Restored from:\n{path}\n\nSafety copy kept as:\n{safety}")
        except Exception as e:
            messagebox.showerror(APP_NAME, f"Restore failed:\n{e}")

    def _backup_files(self):
        """Rotating backup files MailForge itself created."""
        backup_dir = os.path.join(BASE_DIR, "backups")
        if not os.path.isdir(backup_dir):
            return []
        return sorted(
            (os.path.join(backup_dir, f) for f in os.listdir(backup_dir)
             if f.startswith("mailforge-backup-")
             and f.endswith(".json")),
            reverse=True)

    def _refresh_backups(self):
        if not hasattr(self, "_backup_listbox"):
            return
        self._backup_listbox.delete(0, "end")
        for path in self._backup_files():
            self._backup_listbox.insert("end", os.path.basename(path))

    def _restore_backup(self):
        """Restore a rotating backup: safety-copy the current
        data first, then replace it atomically (v1.7 B)."""
        if not self._guard_not_sending("restore a backup"):
            return
        if not hasattr(self, "_backup_listbox"):
            return
        sel = self._backup_listbox.curselection()
        if not sel:
            messagebox.showinfo(APP_NAME, "Select a backup first.")
            return
        path = self._backup_files()[sel[0]]
        if not messagebox.askyesno(
                APP_NAME, f"Restore backup {os.path.basename(path)}? "
                "Current data is kept as a safety copy first."):
            return
        try:
            stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
            safety = DATA_FILE + f".before-restore-{stamp}"
            if os.path.exists(DATA_FILE):
                atomic_copy(DATA_FILE, safety)
            atomic_copy(path, DATA_FILE)
            self._reset_store()  # v1.8 H2: drop the stale progress cache
            prune_safety_copies()  # v1.8 M6: keep only the newest 3
            self._apply_theme(); self.refresh_all()
            messagebox.showinfo(
                APP_NAME, f"Backup restored. Safety copy: {safety}")
        except Exception as e:
            messagebox.showerror(
                APP_NAME, f"Restore failed; current data kept:\n{e}")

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
        for key in ("srv_edit", "srv_delete", "srv_test",
                    "srv_test_email", "srv_toggle", "srv_health"):
            set_state(key, srv and not running)
        tpl = bool(getattr(self, "tpl_tree", None)
                   and self.tpl_tree.selection())
        for key in ("tpl_edit", "tpl_delete", "tpl_preview"):
            set_state(key, tpl and not running)
        contact = bool(getattr(self, "contact_tree", None)
                       and self.contact_tree.selection())
        set_state("contact_remove", contact and not running)
        configured = bool(
            [x for x in self.store.data.get("servers", [])
             if x.get("active", True)]
            and getattr(self, "camp_list", None)
            and self.camp_list.get()
            and getattr(self, "camp_tpl", None)
            and self.camp_tpl.get())
        set_state("send_start", configured and not running)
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
        parent = self._scrollable(self.tab_dash)
        self._dash_parent = parent
        self.onboard_frame = ttk.LabelFrame(
            parent, text="First run — 3 steps", padding=8)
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
        cap_frame = ttk.LabelFrame(parent, text="Daily capacity (calendar day)",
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
        stats = ttk.LabelFrame(parent, text="At a glance", padding=8)
        stats.pack(fill="x", pady=(0, 6))
        self.dash_stats = {}
        for row, (key, label) in enumerate([
                ("servers", "SMTP servers"), ("lists", "Contact lists"),
                ("templates", "Templates"), ("campaigns", "Campaigns"),
                ("blacklist", "Suppressed"), ("log", "Emails logged")]):
            ttk.Label(stats, text=label, style="Muted.TLabel").grid(
                row=row // 3, column=(row % 3) * 2, sticky="w", padx=(0, 6), pady=2)
            val = ttk.Label(stats, text="0", style="Heading.TLabel")
            val.grid(row=row // 3, column=(row % 3) * 2 + 1,
                     sticky="w", padx=(0, 24), pady=2)
            self.dash_stats[key] = val
        self.dash_note = self._wrap_label(
            parent,
            "How it works: pick a list + template in Campaigns. "
            "The sender rotates through your servers, skips any server "
            "that has hit its official daily cap, and auto-pauses when "
            "the whole pool is capped.", style="Muted.TLabel")
        self.dash_note.pack(anchor="w", fill="x")
        self.dash_warning = ttk.Label(parent, text="",
                                      style="Warning.TLabel")
        self.dash_warning.pack(anchor="w")
        self.dash_notice = ttk.Label(parent, text="",
                                     style="Warning.TLabel",
                                     wraplength=820)
        self.dash_notice.pack(anchor="w")
        # Action bar + footer packed BEFORE any expanding area (V3).
        bar = ttk.Frame(parent); bar.pack(fill="x", pady=6)
        ttk.Button(bar, text="Refresh", command=self._refresh_dashboard).pack(side="left")
        ttk.Button(bar, text="Search…", command=self._global_search).pack(side="left", padx=6)
        ttk.Button(bar, text="Add SMTP server", style="Primary.TButton",
                   command=lambda: self.nb.select(self.tab_smtp)).pack(side="left", padx=6)
        ttk.Button(bar, text="Import contacts",
                   command=lambda: self.nb.select(self.tab_contacts)).pack(side="left")
        ttk.Button(bar, text="Backup data", command=self._backup_data).pack(side="left", padx=6)
        ttk.Button(bar, text="Restore data", command=self._restore_data).pack(side="left")
        theme_btn = ttk.Button(bar, text="Light / Dark",
                               command=self._toggle_theme)
        theme_btn.pack(side="left", padx=6)
        self._tooltip(theme_btn, "Switch between light and dark theme")
        ttk.Button(bar, text="About", command=self._show_about).pack(side="left")
        ttk.Label(parent, text=APP_COPYRIGHT,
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
        # One effective-capacity helper (v1.7 M9): warm-up-aware
        # caps, deduplicated, disabled/uncapped labelled, never
        # folded in silently.
        total_cap, total_left, _excluded = effective_capacity_summary(
            d["servers"], self.store)
        if hasattr(self, "dash_total_progress"):
            used = max(0, total_cap - total_left)
            pct = (100.0 * used / total_cap) if total_cap else 0
            self.dash_total_progress.config(
                value=pct, style=self._bar_style(pct))
            _excl = ("  |  Excluded: " + ", ".join(_excluded)
                     if _excluded else "")
            self.dash_total_label.config(
                text=(f"Sent today: {used} of {total_cap} daily capacity "
                      f"({pct:.0f}% used)  |  Remaining today: {total_left}"
                      f"{_excl}"
                      if d["servers"] else
                      "No SMTP servers yet — add one in the SMTP Servers tab."))
            for w in self.dash_server_bars.winfo_children():
                w.destroy()
            for srv in d["servers"]:
                # Warm-up-effective cap (M9): the bar agrees with
                # the SMTP tab instead of using the raw provider cap.
                cap = effective_daily_limit(srv)
                row = ttk.Frame(self.dash_server_bars)
                row.pack(fill="x", pady=1)
                row.columnconfigure(0, minsize=280)
                row.columnconfigure(1, weight=1)
                row.columnconfigure(2, minsize=80)
                ttk.Label(row, text=f"{srv.get('name','')} "
                          f"({srv.get('provider','')})").grid(
                              row=0, column=0, sticky="w")
                if not srv.get("active", True):
                    ttk.Label(row, text="disabled",
                              style="Muted.TLabel").grid(
                                  row=0, column=1, sticky="w", padx=6)
                elif cap:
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
        if self.__dict__.get("dash_notice") is not None:
            self.dash_notice.config(
                text=getattr(self, "_schedule_notice", ""))

    def _global_search(self):
        """Search across lists, templates and campaigns by name
        (v1.7 D); double-click (or Open) jumps to the item."""
        dlg = tk.Toplevel(self); dlg.title("Search")
        dlg.configure(background=self._palette["bg"])
        ttk.Label(dlg, text="Search lists, templates and campaigns:",
                  padding=6).pack(anchor="w")
        search_var = tk.StringVar()
        ttk.Entry(dlg, textvariable=search_var, width=50).pack(
            fill="x", padx=8)
        lb_frame = ttk.Frame(dlg)
        lb_frame.pack(fill="both", expand=True, padx=8, pady=8)
        listbox = tk.Listbox(lb_frame, width=64, height=14)
        lb_ybar = ttk.Scrollbar(lb_frame, orient="vertical",
                                command=listbox.yview)
        # v2.9 A: same auto-hide as the dialog bodies — past 14
        # items the list had no scroll affordance at all.
        listbox.configure(
            yscrollcommand=lambda f, l: _autohide_scrollbar(lb_ybar, f, l))
        listbox.grid(row=0, column=0, sticky="nsew")
        lb_ybar.grid(row=0, column=1, sticky="ns")
        def _initial_search_bar():
            if lb_frame.winfo_exists():
                _autohide_scrollbar(lb_ybar, *listbox.yview())
        lb_frame.after_idle(_initial_search_bar)
        lb_frame.rowconfigure(0, weight=1)
        lb_frame.columnconfigure(0, weight=1)
        shown = []
        def refill(*_args):
            q = search_var.get().strip().lower()
            shown.clear(); listbox.delete(0, "end")
            items = []
            for lst in self.store.data["lists"]:
                items.append(("List", lst["name"], "contacts", lst["name"]))
            for tpl in self.store.data["templates"]:
                items.append(("Template", tpl["name"], "templates",
                              tpl["name"]))
            for camp in self.store.data["campaigns"]:
                items.append(("Campaign", camp["name"], "campaigns",
                              camp["name"]))
            for kind, name, tab, key in items:
                label = f"{kind}: {name}"
                if q and q not in label.lower():
                    continue
                shown.append((kind, tab, key))
                listbox.insert("end", label)
                if len(shown) >= 500:
                    break
        search_var.trace_add("write", refill); refill()
        def open_item():
            sel = listbox.curselection()
            if not sel:
                return
            kind, tab, key = shown[sel[0]]
            dlg.destroy()
            if tab == "contacts":
                self.list_var.set(key)
                self.nb.select(self.tab_contacts)
                self._show_contacts()
            elif tab == "templates":
                self.nb.select(self.tab_templates)
                for iid in self.tpl_tree.get_children(""):
                    if self.tpl_tree.set(iid, "name") == key:
                        self.tpl_tree.selection_set(iid)
                        self.tpl_tree.see(iid)
                        break
            else:
                self.camp_saved.set(key)
                self.nb.select(self.tab_send)
                self._load_campaign()
        ttk.Button(dlg, text="Open", style="Primary.TButton",
                   command=open_item).pack(pady=6)
        listbox.bind("<Double-Button-1>", lambda e: open_item())
        self._setup_dialog(dlg)

    # ---------------- SMTP servers ---------------------------------
    def _smtp_tab(self):
        # v2.1 L1: column widths total 756 (was 844) so the
        # table fits the 900x600 minimum window without a
        # horizontal scrollbar; stretch columns take up the slack.
        frame, self.srv_tree = self._make_tree(self.tab_smtp, [
            ("name", "Name", 96, "w", True), ("host", "Host", 120, "w", True),
            ("user", "Username", 120, "w", True),
            ("provider", "Provider", 96, "w", True),
            ("cap", "Cap", 52, "e", False),
            ("sent", "Sent", 52, "e", False),
            ("left", "Left", 52, "e", False),
            ("enabled", "On", 58, "w", False),
            ("health", "Health", 110, "w", True)])
        frame.pack(fill="both", expand=True)
        self.srv_tree.bind("<<TreeviewSelect>>",
                           lambda e: self._update_button_states())
        # v2.3 L3: the Host column (120 px) clips long hostnames
        # with no tooltip — same hover/selection helper as the
        # Limits Notes column, width-aware.
        # v2.6 L1: column->key map, one shared tip per tree.
        # v2.6 L3: Name, Username and Health clip too.
        self._bind_cell_tooltip(self.srv_tree, {
            "#1": "name", "#2": "host", "#3": "user",
            "#9": "health"})
        self.srv_empty = ttk.Label(
            self.tab_smtp, style="Muted.TLabel",
            text="No servers yet — click Add server to add your first "
                 "SMTP server (Gmail, Outlook, SES, your own…).")
        self.srv_empty.pack(anchor="w", pady=(4, 0))
        bar = ttk.Frame(self.tab_smtp); bar.pack(fill="x", pady=8)
        self.srv_bar = bar
        ttk.Button(bar, text="Add server", style="Primary.TButton",
                   command=self._add_server).pack(side="left")
        for key, label, cmd in [
                ("srv_edit", "Edit", self._edit_server),
                ("srv_delete", "Delete", self._delete_server),
                ("srv_test", "Test conn.", self._test_server),
                ("srv_test_email", "Test email", self._test_email),
                ("srv_toggle", "Enable/Disable", self._toggle_server),
                ("srv_health", "Health", self._server_health)]:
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
                effective_daily_limit(s)
                if effective_daily_limit(s) is not None else "-",
                self.store.sent_today(s),
                left if left is not None else "-",
                "yes" if s.get("active", True) else "DISABLED",
                ("auto-disabled: " + str(s.get("auto_disabled_reason", ""))[:60]
                 if s.get("auto_disabled") else
                 "ok" if s.get("last_ok") else
                 str(s.get("last_error", ""))[:60] or "—")))
        if hasattr(self, "srv_empty"):
            self.srv_empty.pack(anchor="w", pady=(4, 0),
                                  before=getattr(self, "srv_bar", None)) \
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
        if not self._guard_not_sending("add a server"):
            return
        dlg = ServerDialog(self)
        if dlg.result:
            dlg.result["id"] = new_id("s")
            dlg.result["name"] = unique_name(
                dlg.result["name"],
                [x.get("name", "") for x in self.store.data["servers"]])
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
            dlg.result["name"] = unique_name(
                dlg.result["name"],
                [x.get("name", "") for x in self.store.data["servers"]
                 if x["id"] != s["id"]])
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

    def _toggle_server(self):
        if not self._guard_not_sending("enable/disable a server"):
            return
        s = self._selected_server()
        if not s:
            return
        s["active"] = not s.get("active", True)
        if s["active"]:
            s.pop("auto_disabled", None)
            s.pop("auto_disabled_reason", None)
        self.store.save(); self.refresh_all()

    def _server_health(self):
        s = self._selected_server()
        if not s:
            return
        hist = s.get("health", [])
        text = "\n".join(
            f"{h.get('time','')}  {'OK' if h.get('ok') else 'FAIL'}  "
            f"{h.get('error','')}" for h in reversed(hist)) or \
            "No health history yet — test the connection or send."
        if len(hist) >= 50:
            # v3.2 L2: the history is capped at 50
            # (record_server_health), so say so when full —
            # mirroring the log view's "newest 2,000" note.
            text = ("Showing the latest 50 entries — older history "
                    "is not kept.\n" + text)
        dlg = tk.Toplevel(self); dlg.title(f"Health — {s.get('name','')}")
        dlg.configure(background=self._palette["bg"])
        body_frame = ttk.Frame(dlg)
        body_frame.pack(fill="both", expand=True, padx=8, pady=8)
        body = tk.Text(body_frame, width=76, height=16, wrap="word")
        ybar = ttk.Scrollbar(body_frame, orient="vertical",
                             command=body.yview)
        # v2.9 A: same auto-hide as the preview/editor bodies — a
        # server with a long health history exceeds 16 lines, and
        # the bar is the only affordance that more content exists.
        body.configure(
            yscrollcommand=lambda f, l: _autohide_scrollbar(ybar, f, l))
        body.grid(row=0, column=0, sticky="nsew")
        ybar.grid(row=0, column=1, sticky="ns")
        def _initial_health_bar():
            if body_frame.winfo_exists():
                _autohide_scrollbar(ybar, *body.yview())
        body_frame.after_idle(_initial_health_bar)
        body_frame.rowconfigure(0, weight=1)
        body_frame.columnconfigure(0, weight=1)
        self._register_text(body)
        body.insert("1.0", text); body.config(state="disabled")
        ttk.Button(dlg, text="Close", command=dlg.destroy).pack(pady=6)
        self._setup_dialog(dlg)

    def _test_server(self):
        if not self._guard_not_sending("test a server"):
            return
        s = self._selected_server()
        if not s:
            return
        def work():
            try:
                test_server(s)
                record_server_health(s, True, "")
                self.store.data.setdefault("onboarding", {})["tested"] = True
                self.store.save()
                self.after(0, lambda: messagebox.showinfo(
                    APP_NAME, f"Connected and logged in to {s['host']} OK."))
            except Exception as e:
                record_server_health(s, False, _friendly_error(e))
                self.store.save()
                msg = _friendly_error(e)
                self.after(0, lambda msg=msg, e=e: messagebox.showerror(
                    APP_NAME, f"Connection failed:\n{msg}\n\nDetails: {e}"))
        self._start_aux(work)

    def _test_email(self):
        if not self._guard_not_sending("send a test email"):
            return
        s = self._selected_server()
        if not s:
            return
        if not s.get("active", True):
            messagebox.showinfo(APP_NAME, "That server is disabled.")
            return
        if self.store.remaining(s) == 0:
            messagebox.showinfo(
                APP_NAME, "That server has reached its cap for "
                "today/month — a test email would exceed it, so "
                "none was sent.")
            return
        to = simpledialog.askstring(APP_NAME, "Send test email to:")
        if not to:
            return
        try:
            to = validate_email_address(to, "Test recipient")
        except ValueError as e:
            messagebox.showerror(APP_NAME, str(e)); return
        tpl = dict(subject="Test email from MailForge Pro",
                   body="Hello {name},\n\nThis is a test email. "
                        "Your SMTP server is working.\n",
                   format="Plain text")
        contact = dict(email=to.strip(), name=to.split("@")[0])
        settings = self.store.data.get("settings", {})
        footer = str(settings.get("footer_text", "") or "").strip()
        postal = str(settings.get("postal_address", "") or "").strip()
        if postal:
            footer = (footer + "\n" + postal) if footer else postal
        def work():
            try:
                send_one(s, contact, tpl, footer=footer)
                self.store.data.setdefault("onboarding", {})["test_sent"] = True
                record_server_health(s, True, "")
                self._log(s, contact["email"], tpl["subject"], "sent", "",
                          campaign="(test email)",
                          campaign_id="test-email")
                self._flush_save(force=True)
                self.after(0, lambda: messagebox.showinfo(
                    APP_NAME, f"Test email sent to {to}."))
            except Exception as e:
                record_server_health(s, False, _friendly_error(e))
                # v2.1 L3: a send-phase disconnect is ambiguous
                # even for a test email — say so, so a manual
                # resend does not silently duplicate it.
                self._log(s, contact["email"], tpl["subject"], "failed",
                          _uncertain_error_text(e), campaign="(test email)",
                          campaign_id="test-email")
                self._flush_save(force=True)
                msg = _uncertain_error_text(e)
                self.after(0, lambda msg=msg, e=e: messagebox.showerror(
                    APP_NAME, f"Send failed:\n{msg}\n\nDetails: {e}"))
        self._start_aux(work)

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
        ttk.Button(top, text="Rename list…", command=self._rename_list).pack(side="left", padx=6)
        ttk.Button(top, text="Delete list", command=self._delete_list).pack(side="left")
        search_row = ttk.Frame(self.tab_contacts); search_row.pack(fill="x", pady=(4, 0))
        ttk.Label(search_row, text="Search contacts:").pack(side="left")
        self.contact_search_var = tk.StringVar()
        self.contact_search = ttk.Entry(search_row, textvariable=self.contact_search_var, width=40)
        self.contact_search.pack(side="left", padx=6)
        self.contact_search.bind(
            "<KeyRelease>", lambda e: self._debounce(
                "_contact_search_job", self._show_contacts))
        # v2.8 L2: height 10 (was 12) — the tab's content overran
        # 900x600 and the count label below was half-clipped at
        # the bottom edge; two fewer rows plus the trimmed
        # padding below free ~60 px. No other tab's tree changes.
        frame, self.contact_tree = self._make_tree(self.tab_contacts, [
            ("email", "Email", 260, "w", True), ("name", "Name", 160, "w", True),
            ("company", "Company", 150, "w", True),
            ("country", "Country", 100, "w", True),
            ("tags", "Tags", 140, "w", True)], height=10)
        frame.pack(fill="both", expand=True, pady=4)
        # v2.5 L2: Tags (150 px) clips at ~21 chars — a contact
        # with several tags needs the hover/selection tooltip.
        # v2.6 L1: column->key map, one shared tip per tree.
        # v2.6 L2: columns total 810 px (was 890), so the table
        # fits 900x600 with no horizontal scrollbar.
        # v2.6 L3: every remaining text column is bound too.
        self._bind_cell_tooltip(self.contact_tree, {
            "#1": "email", "#2": "name", "#3": "company",
            "#4": "country", "#5": "tags"})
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
        bar2 = ttk.Frame(self.tab_contacts); bar2.pack(fill="x", pady=(6, 0))
        for label, cmd in [("Edit contact…", self._edit_contact),
                           ("Segment by tag…", self._segment_by_tag),
                           ("Merge list in…", self._merge_list),
                           ("Export list CSV…", self._export_list)]:
            ttk.Button(bar2, text=label, command=cmd).pack(side="left", padx=(0, 6))
        self.contact_info = ttk.Label(self.tab_contacts, text="")
        self.contact_info.pack(anchor="w", pady=2)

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
                c.get("company", ""), c.get("country", ""),
                c.get("tags", "")))
        total = len(lst.get("contacts", [])) if lst else 0
        shown = f"{len(contacts)} contacts"
        if q:
            shown += f" matching '{q}' (of {total})"
        elif total > 2000:
            shown += " (showing first 2,000)"
        self.contact_info.config(text=shown)

    def _new_list(self):
        if not self._guard_not_sending("create a list"):
            return
        name = simpledialog.askstring(APP_NAME, "Name for the new list:")
        if name and name.strip():
            name = unique_name(name.strip(), [x["name"] for x in
                                              self.store.data["lists"]])
            self.store.data["lists"].append(
                dict(id=new_id("l"), name=name, contacts=[]))
            self.store.save(); self.list_var.set(name)
            self.refresh_all()

    def _rename_list(self):
        """Rename a list; campaigns and resume progress store the
        list NAME as well as its id, so both are remapped (v1.7 D)
        instead of silently pointing at the old name."""
        if not self._guard_not_sending("rename a list"):
            return
        lst = self._current_list()
        if not lst:
            messagebox.showinfo(APP_NAME, "Create a list first.")
            return
        name = simpledialog.askstring(
            APP_NAME, "New list name:", initialvalue=lst["name"])
        if not name or not name.strip():
            return
        name = unique_name(name.strip(), [
            x["name"] for x in self.store.data["lists"] if x is not lst])
        old = lst["name"]
        lst["name"] = name
        for camp in self.store.data.get("campaigns", []):
            if camp.get("list_id") == lst.get("id") or \
                    camp.get("list") == old:
                camp["list"] = name
        for prog in self.store.data.get(
                "campaign_progress", {}).values():
            if prog.get("list") == old:
                prog["list"] = name
        self.store.save(); self.list_var.set(name); self.refresh_all()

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
        if not self._guard_not_sending("add contacts"):
            return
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

    def _edit_contact(self):
        if not self._guard_not_sending("edit contacts"):
            return
        lst = self._current_list()
        sel = self.contact_tree.selection()
        if not lst or not sel:
            messagebox.showinfo(APP_NAME, "Select a contact first.")
            return
        contact = lst["contacts"][int(sel[0])]
        dlg = tk.Toplevel(self); dlg.title("Edit contact")
        dlg.configure(background=self._palette["bg"])
        entries = {}
        _canonical = ["email", "name", "company", "city", "country",
                      "tags", "consent_source", "consent_date"]
        _labels = {"email": "Email", "name": "Name",
                   "company": "Company", "city": "City",
                   "country": "Country",
                   "tags": "Tags (comma separated)",
                   "consent_source": "Consent source (how they agreed)",
                   "consent_date": "Consent date (YYYY-MM-DD)"}
        _extra = sorted(k for k in contact if k not in _canonical)
        _fields = _canonical + _extra
        for row, key in enumerate(_fields):
            ttk.Label(dlg, text=_labels.get(key, key)).grid(
                row=row, column=0, sticky="w", padx=8, pady=3)
            entry = ttk.Entry(dlg, width=44)
            entry.insert(0, contact.get(key, ""))
            entry.grid(row=row, column=1, padx=8, pady=3)
            entries[key] = entry
        def save():
            _others = [c.get("email", "") for c in lst["contacts"]
                       if c is not contact]
            _err = validate_contact_edit(
                entries["email"].get(), _others,
                entries["consent_date"].get())
            if _err:
                messagebox.showerror(APP_NAME, _err)
                return
            for key, entry in entries.items():
                contact[key] = entry.get().strip()
            self.store.save(); dlg.destroy(); self.refresh_all()
        bar = ttk.Frame(dlg); bar.grid(
            row=len(_fields), column=0, columnspan=2, pady=8)
        ttk.Button(bar, text="Save", style="Primary.TButton",
                   command=save).pack(side="left")
        ttk.Button(bar, text="Cancel", command=dlg.destroy).pack(
            side="left", padx=8)
        self._setup_dialog(dlg, focus=entries["name"], on_save=save)

    def _segment_by_tag(self):
        if not self._guard_not_sending("create a segment"):
            return
        lst = self._current_list()
        if not lst:
            return
        tag = simpledialog.askstring(
            APP_NAME, "Tag to segment by (contacts get tags via "
            "Edit contact):")
        if not tag:
            return
        kept = segment_contacts(lst["contacts"], tag=tag)
        if not kept:
            messagebox.showinfo(APP_NAME, f"No contacts tagged '{tag}'.")
            return
        name = unique_name(f"{lst['name']} [{tag.strip()}]",
                           [x["name"] for x in self.store.data["lists"]])
        self.store.data["lists"].append(dict(
            id=new_id("l"), name=name,
            contacts=copy.deepcopy(kept)))
        self.store.save(); self.list_var.set(name); self.refresh_all()
        messagebox.showinfo(
            APP_NAME, f"Segment '{name}' created with {len(kept)} of "
            f"{len(lst['contacts'])} contacts. Original list kept.")

    def _merge_list(self):
        if not self._guard_not_sending("merge lists"):
            return
        lst = self._current_list()
        others = [x for x in self.store.data["lists"] if x is not lst]
        if not lst or not others:
            messagebox.showinfo(APP_NAME, "Need another list to merge in.")
            return
        dlg = tk.Toplevel(self); dlg.title("Merge list in")
        dlg.configure(background=self._palette["bg"])
        ttk.Label(dlg, text=f"Merge into '{lst['name']}' from:",
                  padding=8).pack(anchor="w")
        var = tk.StringVar(value=others[0]["name"])
        ttk.Combobox(dlg, textvariable=var, state="readonly",
                     values=[x["name"] for x in others],
                     width=40).pack(padx=8, pady=4)
        def do_merge():
            src = next(x for x in others if x["name"] == var.get())
            duplicates = count_duplicate_contacts(
                lst["contacts"], src["contacts"])
            merged, added = merge_contacts(
                lst["contacts"], copy.deepcopy(src["contacts"]))
            lst["contacts"] = merged
            self.store.save(); dlg.destroy(); self.refresh_all()
            messagebox.showinfo(
                APP_NAME, f"Merged {added} new contacts from "
                f"'{src['name']}' into '{lst['name']}' "
                f"({duplicates} duplicate(s) skipped, source list "
                "kept).")
        ttk.Button(dlg, text="Merge", style="Primary.TButton",
                   command=do_merge).pack(pady=8)
        self._setup_dialog(dlg)

    def _export_list(self):
        lst = self._current_list()
        if not lst:
            return
        path = filedialog.asksaveasfilename(
            defaultextension=".csv", filetypes=[("CSV", "*.csv")],
            initialfile=f"{lst['name']}.csv")
        if not path:
            return
        fields = list_export_fields(lst["contacts"])
        with open(path, "w", newline="", encoding="utf-8") as f:
            w = csv.writer(f); w.writerow(fields)
            for c in lst["contacts"]:
                w.writerow([csv_safe_cell(c.get(k, "")) for k in fields])
        messagebox.showinfo(APP_NAME, f"List exported:\n{path}")

    def _validate_list(self):
        lst = self._current_list()
        if not lst:
            return
        black = {b.lower() for b in self.store.data["blacklist"]}
        bad = [c for c in lst["contacts"] if not EMAIL_RE.match(c.get("email", ""))]
        # Domain + subdomain entries count too (v1.6 M8).
        blocked = [c for c in lst["contacts"]
                   if is_suppressed(c["email"], black)]
        messagebox.showinfo(APP_NAME,
            f"{len(lst['contacts'])} contacts\nValid format: "
            f"{len(lst['contacts'])-len(bad)}\nInvalid format: {len(bad)}\n"
            f"Suppressed (address, domain or subdomain entry): "
            f"{len(blocked)}\n\nNote: this checks address "
            "format and your suppression list. It cannot guarantee a "
            "mailbox exists - only the receiving server knows that.")

    def _filter_list(self):
        # Group 5: non-destructive. The original list is kept; the
        # filtered contacts go into a NEW list, only after a confirm
        # dialog showing before -> after.
        if not self._guard_not_sending("filter a list"):
            return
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
        # v2.5 L2: Subject stretches but still clips long subjects
        # at 900x600 (~68 chars) — same hover/selection tooltip.
        # v2.6 L1: column->key map, one shared tip per tree.
        # v2.6 L3: long template names clip too.
        self._bind_cell_tooltip(self.tpl_tree,
                                {"#1": "name", "#2": "subject"})
        self.tpl_tree.bind("<<TreeviewSelect>>",
                           lambda e: self._update_button_states())
        self.tpl_empty = ttk.Label(
            self.tab_templates, style="Muted.TLabel",
            text="No templates yet — click New template to write your "
                 "first email (placeholders like {name} are filled per "
                 "contact).")
        self.tpl_empty.pack(anchor="w", pady=(4, 0))
        bar = ttk.Frame(self.tab_templates); bar.pack(fill="x", pady=8)
        self.tpl_bar = bar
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
        ttk.Button(bar, text="Preview for a contact…",
                   command=self._preview_any_contact).pack(side="left", padx=6)
        bar2 = ttk.Frame(self.tab_templates); bar2.pack(fill="x", pady=(6, 0))
        for label, cmd in [("Rename…", self._rename_template),
                           ("Duplicate", self._duplicate_template),
                           ("Import…", self._import_template),
                           ("Export…", self._export_template)]:
            ttk.Button(bar2, text=label, command=cmd).pack(
                side="left", padx=(0, 6))
        # v2.7 L2: the Fallbacks hint was clipped at the window's
        # right edge at 900x600, packed after four buttons with no
        # wraplength — its own wrapped row, the pattern already used
        # below for the Placeholders hint. No text change.
        self._wrap_label(
            self.tab_templates,
            "Fallbacks: {name:friend} uses 'friend' when the field "
            "is empty.").pack(anchor="w", fill="x", pady=(6, 0))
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
            self.tpl_empty.pack(anchor="w", pady=(4, 0),
                                  before=getattr(self, "tpl_bar", None)) \
                if not self.store.data["templates"] else self.tpl_empty.pack_forget()
        self._update_button_states()

    def _preview_any_contact(self):
        t = self._selected_template()
        if not t:
            messagebox.showinfo(APP_NAME, "Select a template first."); return
        contacts = []
        for lst in self.store.data["lists"]:
            for c in lst.get("contacts", []):
                contacts.append((lst["name"], c))
        if not contacts:
            messagebox.showinfo(APP_NAME, "No contacts yet."); return
        dlg = tk.Toplevel(self); dlg.title("Preview for a contact")
        dlg.configure(background=self._palette["bg"])
        ttk.Label(dlg, text="Search:", padding=6).pack(anchor="w")
        search_var = tk.StringVar()
        ttk.Entry(dlg, textvariable=search_var, width=50).pack(
            fill="x", padx=8)
        lb_frame = ttk.Frame(dlg)
        lb_frame.pack(fill="both", expand=True, padx=8, pady=8)
        listbox = tk.Listbox(lb_frame, width=64, height=14)
        lb_ybar = ttk.Scrollbar(lb_frame, orient="vertical",
                                command=listbox.yview)
        # v2.9 A: same auto-hide as the search dialog — past 14
        # contacts the list had no scroll affordance at all.
        listbox.configure(
            yscrollcommand=lambda f, l: _autohide_scrollbar(lb_ybar, f, l))
        listbox.grid(row=0, column=0, sticky="nsew")
        lb_ybar.grid(row=0, column=1, sticky="ns")
        def _initial_preview_lb_bar():
            if lb_frame.winfo_exists():
                _autohide_scrollbar(lb_ybar, *listbox.yview())
        lb_frame.after_idle(_initial_preview_lb_bar)
        lb_frame.rowconfigure(0, weight=1)
        lb_frame.columnconfigure(0, weight=1)
        shown = []
        def refill(*_args):
            q = search_var.get().strip().lower()
            shown.clear(); listbox.delete(0, "end")
            for list_name, c in contacts:
                label = f"{c.get('email','')}  ({c.get('name','')}) — {list_name}"
                if q and q not in label.lower():
                    continue
                shown.append(c); listbox.insert("end", label)
                if len(shown) >= 500:
                    break
        search_var.trace_add("write", refill); refill()
        def choose():
            sel = listbox.curselection()
            if sel:
                contact = shown[sel[0]]
                dlg.destroy()
                self._preview_template(contact=contact)
        ttk.Button(dlg, text="Preview", style="Primary.TButton",
                   command=choose).pack(pady=6)
        listbox.bind("<Double-Button-1>", lambda e: choose())
        self._setup_dialog(dlg)

    def _preview_template(self, contact=None):
        # Group 5: render the selected template for the first contact
        # of the first list, or a sample contact if there is no list.
        t = self._selected_template()
        if not t:
            messagebox.showinfo(APP_NAME, "Select a template first."); return
        note = "(chosen contact)"
        if contact is None:
            for lst in self.store.data["lists"]:
                if lst.get("contacts"):
                    contact = lst["contacts"][0]; break
        if contact is None:
            contact = dict(email="sample@example.com", name="Sample",
                           company="Sample Co", city="Lahore", country="PK")
            note = "(sample contact — no list yet)"
        elif note != "(chosen contact)":
            note = "(first contact)"
        dlg = tk.Toplevel(self)
        dlg.title(f"Preview — {t.get('name','')}")
        dlg.configure(background=self._palette["bg"])
        ttk.Label(dlg, text=f"To: {contact.get('email','')}  {note}",
                  padding=8).pack(anchor="w")
        ttk.Label(dlg, text="Subject A: " + personalise(t.get("subject", ""), contact),
                  padding=8, wraplength=640).pack(anchor="w")
        _subject_b = (self.camp_subject_b.get().strip()
                      if self.__dict__.get("camp_subject_b") is not None
                      else "")
        if _subject_b:
            ttk.Label(dlg, text="Subject B: " + personalise(
                _subject_b, contact), padding=8,
                wraplength=640).pack(anchor="w")
        _attach = (parse_attachment_field(self.camp_attachments.get())
                   if self.__dict__.get("camp_attachments") is not None
                   else [])
        if _attach:
            ttk.Label(dlg, text="Attachments: " + ", ".join(
                _clean_attachment_name(a) for a in _attach),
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
        # v2.8 A: same auto-hide as _make_tree — a short template
        # preview showed a dead track down the body's right edge.
        body.configure(
            yscrollcommand=lambda f, l: _autohide_scrollbar(ybar, f, l))
        body.grid(row=0, column=0, sticky="nsew")
        ybar.grid(row=0, column=1, sticky="ns")
        def _initial_preview_bar():
            if body_frame.winfo_exists():
                _autohide_scrollbar(ybar, *body.yview())
        body_frame.after_idle(_initial_preview_bar)
        body_frame.rowconfigure(0, weight=1)
        body_frame.columnconfigure(0, weight=1)
        self._register_text(body)
        _footer = (self.camp_footer.get().strip()
                   if self.__dict__.get("camp_footer") is not None
                   else self.store.data.get("settings", {}).get(
                       "footer_text", ""))
        if (t.get("format") or "Plain text") == "HTML":
            _html_body = personalise(t.get("body", ""), contact,
                                     escape_html=True)
            _rendered = html_to_text(_html_body)
            if _footer:
                _rendered += "\n\n--\n" + personalise(_footer, contact)
            body.insert("1.0", _rendered
                        + "\n\n----- HTML source -----\n"
                        + _html_body)
        else:
            _text = personalise(t.get("body", ""), contact)
            if _footer:
                _text = _text.rstrip() + "\n\n--\n" + personalise(
                    _footer, contact)
            body.insert("1.0", _text)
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
        if not self._guard_not_sending("add a template"):
            return
        dlg = TemplateDialog(self)
        if dlg.result:
            dlg.result["id"] = new_id("t")
            dlg.result["name"] = unique_name(
                dlg.result["name"],
                [x.get("name", "") for x in self.store.data["templates"]])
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
            dlg.result["name"] = unique_name(
                dlg.result["name"],
                [x.get("name", "") for x in self.store.data["templates"]
                 if x["id"] != t["id"]])
            t.update(dlg.result); self.store.save(); self.refresh_all()

    def _rename_template(self):
        """Rename a template; campaigns and resume progress store
        the template NAME as well as its id, so both are remapped
        (v1.7 D)."""
        if not self._guard_not_sending("rename a template"):
            return
        tpl = self._selected_template()
        if not tpl:
            messagebox.showinfo(APP_NAME, "Select a template first.")
            return
        name = simpledialog.askstring(
            APP_NAME, "New template name:", initialvalue=tpl["name"])
        if not name or not name.strip():
            return
        name = unique_name(name.strip(), [
            x["name"] for x in self.store.data["templates"]
            if x is not tpl])
        old = tpl["name"]
        tpl["name"] = name
        for camp in self.store.data.get("campaigns", []):
            if camp.get("template_id") == tpl.get("id") or \
                    camp.get("template") == old:
                camp["template"] = name
        for prog in self.store.data.get(
                "campaign_progress", {}).values():
            if prog.get("template") == old:
                prog["template"] = name
        self.store.save(); self.refresh_all()

    def _delete_template(self):
        if not self._guard_not_sending("delete a template"):
            return
        t = self._selected_template()
        if t and messagebox.askyesno(APP_NAME, f"Delete template {t.get('name')}?"):
            self.store.data["templates"].remove(t)
            self.store.save(); self.refresh_all()

    def _duplicate_template(self):
        if not self._guard_not_sending("duplicate a template"):
            return
        t = self._selected_template()
        if not t:
            messagebox.showinfo(APP_NAME, "Select a template first."); return
        clone = copy.deepcopy(t)
        clone["id"] = new_id("t")
        clone["name"] = unique_name(
            t["name"] + " copy",
            [x["name"] for x in self.store.data["templates"]])
        self.store.data["templates"].append(clone)
        self.store.save(); self.refresh_all()

    def _import_template(self):
        if not self._guard_not_sending("import a template"):
            return
        path = filedialog.askopenfilename(
            filetypes=[("Template JSON / text", "*.json *.txt"),
                       ("All files", "*.*")])
        if not path:
            return
        try:
            with open(path, encoding="utf-8") as f:
                raw = f.read()
            items = parse_template_import(raw, filename=path)
            for item in items:
                item["id"] = new_id("t")
                item["name"] = unique_name(
                    item["name"],
                    [x["name"] for x in self.store.data["templates"]])
                self.store.data["templates"].append(item)
            self.store.save(); self.refresh_all()
            messagebox.showinfo(
                APP_NAME, f"Imported {len(items)} template(s).")
        except Exception as e:
            messagebox.showerror(
                APP_NAME, f"Import failed (nothing imported):\n{e}")

    def _export_template(self):
        t = self._selected_template()
        if not t:
            messagebox.showinfo(APP_NAME, "Select a template first."); return
        path = filedialog.asksaveasfilename(
            defaultextension=".json", filetypes=[("JSON", "*.json")],
            initialfile=f"{t['name']}.json")
        if not path:
            return
        export = {k: t.get(k, "") for k in
                  ("name", "subject", "body", "format", "reply_to")}
        with open(path, "w", encoding="utf-8") as f:
            json.dump(export, f, indent=1, ensure_ascii=False)
        messagebox.showinfo(APP_NAME, f"Template exported:\n{path}")

    # ---------------- Blacklist ------------------------------------
    def _blacklist_tab(self):
        self._wrap_label(
            self.tab_black,
            "Suppression centre: one entry per line — an address "
            "(someone@example.com) or a whole domain (@example.com, "
            "which also covers subdomains like mail.example.com). "
            "Suppressed recipients are ALWAYS skipped, in every "
            "campaign, whatever the legacy blacklist setting says. "
            "Import accepts CSV: entry,reason,source.").pack(
                anchor="w", fill="x", pady=(0, 6))
        frame = ttk.Frame(self.tab_black)
        frame.pack(fill="both", expand=True)
        self.black_text = tk.Text(frame, height=18, wrap="none")
        ybar = ttk.Scrollbar(frame, orient="vertical",
                             command=self.black_text.yview)
        xbar = ttk.Scrollbar(frame, orient="horizontal",
                             command=self.black_text.xview)
        self.black_text.configure(
            yscrollcommand=lambda f, l: _autohide_scrollbar(ybar, f, l),
            xscrollcommand=lambda f, l: _autohide_scrollbar(xbar, f, l))
        self.black_text.grid(row=0, column=0, sticky="nsew")
        ybar.grid(row=0, column=1, sticky="ns")
        xbar.grid(row=1, column=0, sticky="ew")
        # v2.7 A: same auto-hide as _make_tree — invoke once after
        # first layout so the bars start hidden on a complete view.
        def _initial_black_bars():
            if frame.winfo_exists():
                _autohide_scrollbar(ybar, *self.black_text.yview())
                _autohide_scrollbar(xbar, *self.black_text.xview())
        frame.after_idle(_initial_black_bars)
        frame.rowconfigure(0, weight=1)
        frame.columnconfigure(0, weight=1)
        self._register_text(self.black_text)
        bar = ttk.Frame(self.tab_black); bar.pack(fill="x", pady=8)
        ttk.Button(bar, text="Save suppression list", style="Primary.TButton",
                   command=self._save_blacklist).pack(side="left")
        ttk.Button(bar, text="Import…", command=self._import_blacklist).pack(side="left", padx=6)
        ttk.Button(bar, text="Export CSV…", command=self._export_suppression).pack(side="left")
        self.black_count = ttk.Label(bar, text="", style="Muted.TLabel")
        self.black_count.pack(side="left", padx=12)

    def _refresh_blacklist(self, force=False):
        if self.__dict__.get("black_text") is None:
            return
        stored = "\n".join(self.store.data["blacklist"])
        current = self.black_text.get("1.0", "end-1c")
        # Preserve unsaved edits across refresh/F5/settings save/
        # theme toggle (v1.6 M13): only overwrite when the widget
        # still shows the last stored rendering, or forced after
        # an explicit save/import.
        if force or getattr(self, "_black_rendered", None) is None \
                or current == self._black_rendered \
                or current == stored:
            self.black_text.delete("1.0", "end")
            self.black_text.insert("1.0", stored)
            self._black_rendered = stored
        if hasattr(self, "black_count"):
            n = len(self.store.data["blacklist"])
            self.black_count.config(
                text=f"{n} suppressed entr(ies)" if n else
                "Suppression list is empty")

    def _save_blacklist(self):
        if not self._guard_not_sending("change the suppression list"):
            return
        raw = self.black_text.get("1.0", "end").splitlines()
        entries, invalid = [], 0
        for line in raw:
            if not line.strip():
                continue
            entry = normalise_suppression_entry(line)
            if entry:
                entries.append(entry)
            else:
                invalid += 1
        _suffix = public_suffix_warnings(entries)
        self.store.data["blacklist"] = []
        add_suppression(self.store.data, entries, source="manual edit",
                        update_existing=False)
        # Prune metadata for entries the user removed.
        keep = set(self.store.data["blacklist"])
        self.store.data["suppression"] = {
            k: v for k, v in self.store.data.get(
                "suppression", {}).items() if k in keep}
        self.store.save()
        self._black_rendered = None
        self.refresh_all()
        self._refresh_blacklist(force=True)
        if _suffix:
            messagebox.showwarning(
                APP_NAME, "These entries suppress a whole public "
                "suffix (e.g. @co.uk covers every .co.uk domain) — "
                "check they are really what you meant:\n\n"
                + "\n".join(_suffix))
        messagebox.showinfo(
            APP_NAME, f"Suppression list saved ({len(entries)} entries"
            + (f", {invalid} invalid line(s) ignored" if invalid else "")
            + ").")

    def _import_blacklist(self):
        if not self._guard_not_sending("import suppression entries"):
            return
        path = filedialog.askopenfilename(
            filetypes=[("Text / CSV", "*.txt *.csv"), ("All", "*.*")])
        if not path:
            return
        with open(path, encoding="utf-8", errors="ignore") as f:
            rows = parse_suppression_import(f.read())
        if not rows:
            messagebox.showinfo(APP_NAME, "No valid entries found.")
            return
        reason = simpledialog.askstring(
            APP_NAME, "Reason for these suppressions (e.g. unsubscribe, "
            "hard bounce) — leave blank to use the file's reasons:") or ""
        added = 0
        for entry, file_reason, source in rows:
            added += add_suppression(
                self.store.data, [entry],
                reason=reason or file_reason, source=source)
        self.store.save()
        self._black_rendered = None
        self.refresh_all()
        self._refresh_blacklist(force=True)
        _suffix = public_suffix_warnings([e for e, _r, _s in rows])
        if _suffix:
            messagebox.showwarning(
                APP_NAME, "These imported entries suppress a whole "
                "public suffix (e.g. @co.uk covers every .co.uk "
                "domain) — check they are really what you meant:\n\n"
                + "\n".join(_suffix))
        messagebox.showinfo(
            APP_NAME, f"Imported {added} new suppression entr(ies) "
            f"({len(rows)} in file).")

    def _export_suppression(self):
        path = filedialog.asksaveasfilename(
            defaultextension=".csv", filetypes=[("CSV", "*.csv")],
            initialfile="mailforge-suppression.csv")
        if not path:
            return
        meta = self.store.data.get("suppression", {})
        with open(path, "w", newline="", encoding="utf-8") as f:
            w = csv.writer(f)
            w.writerow(["entry", "reason", "source", "added"])
            for entry in self.store.data["blacklist"]:
                m = meta.get(entry, {})
                w.writerow([csv_safe_cell(entry),
                            csv_safe_cell(m.get("reason", "")),
                            csv_safe_cell(m.get("source", "")),
                            csv_safe_cell(m.get("added", ""))])
        messagebox.showinfo(APP_NAME, f"Suppression list saved:\n{path}")

    # ---------------- Campaigns / Send -----------------------------
    def _send_tab(self):
        self._send_bar = ttk.Frame(self.tab_send)
        self._send_bar.pack(fill="x", pady=(0, 6))
        parent = self._scrollable(self.tab_send)
        self._send_parent = parent
        form = ttk.Frame(parent); form.pack(fill="x")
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
        for _box in (self.camp_list, self.camp_tpl):
            _box.bind("<<ComboboxSelected>>",
                      lambda e: self._update_button_states())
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
        self.camp_domain_delay = field(
            7, "Per-domain delay (seconds, 0 = off):",
            ttk.Entry(form, width=10), sticky="w")
        self.camp_domain_delay.insert(0, "0")
        settings = self.store.data.get("settings", {})
        self.camp_footer = field(
            8, "Footer / postal address (appended):",
            ttk.Entry(form))
        _footer = settings.get("footer_text", "")
        if settings.get("postal_address"):
            _footer = (_footer + " " if _footer else "") + \
                settings["postal_address"]
        self.camp_footer.insert(0, _footer)
        self.camp_auto_suppress_var = tk.BooleanVar(
            value=bool(settings.get("auto_suppress", False)))
        ttk.Checkbutton(
            form, text="Offer to auto-suppress hard bounces "
            "(550/551/553) after the campaign",
            variable=self.camp_auto_suppress_var).grid(
                row=9, column=0, columnspan=2, sticky="w", pady=3)
        self._extra_campaign_fields(form, field, 10)
        self._wrap_label(
            form, "All enabled SMTP servers are used in rotation. "
            "Servers at their official daily cap are skipped.",
            style="Muted.TLabel").grid(
                row=20, column=0, columnspan=2, sticky="w", pady=4)
        self.capacity_label = self._wrap_label(parent, "")
        self.capacity_label.pack(anchor="w", fill="x")
        bar = self._send_bar
        ttk.Button(bar, text="Capacity", style="Compact.TButton",
                   command=self._check_capacity).pack(side="left")
        ttk.Button(bar, text="Preflight", style="Compact.TButton",
                   command=self._show_preflight).pack(side="left", padx=3)
        ttk.Button(bar, text="Seed…", style="Compact.TButton",
                   command=self._seed_test).pack(side="left")
        ttk.Button(bar, text="DNS…", style="Compact.TButton",
                   command=self._show_dns_checklist).pack(
                       side="left", padx=3)
        ttk.Button(bar, text="Save", style="Compact.TButton",
                   command=self._save_campaign).pack(side="left", padx=3)
        start_btn = ttk.Button(bar, text="START SENDING",
                               style="Primary.TButton", underline=0,
                               command=self._start_send)
        start_btn.pack(side="left", padx=3)
        self._state_buttons["send_start"] = start_btn
        self._tooltip(start_btn, "Start sending this campaign now")
        pause_btn = ttk.Button(bar, text="Pause", style="Compact.TButton",
                               command=self._pause_send)
        pause_btn.pack(side="left")
        self._state_buttons["send_pause"] = pause_btn
        stop_btn = ttk.Button(bar, text="Stop", style="Danger.TButton",
                              command=self._stop_send)
        stop_btn.pack(side="left", padx=3)
        self._state_buttons["send_stop"] = stop_btn
        self.progress = ttk.Progressbar(parent, mode="determinate")
        self.progress.pack(fill="x", pady=4)
        # Saved row packed before the expanding log (V3).
        saved = ttk.Frame(parent); saved.pack(fill="x", pady=4)
        ttk.Label(saved, text="Saved campaigns:").pack(side="left")
        self.camp_saved = ttk.Combobox(saved, state="readonly", width=42)
        self.camp_saved.pack(side="left", padx=6)
        ttk.Button(saved, text="Load", command=self._load_campaign).pack(side="left")
        ttk.Button(saved, text="Clone", command=self._clone_campaign).pack(side="left", padx=6)
        ttk.Button(saved, text="Rename…", command=self._rename_campaign).pack(side="left")
        ttk.Button(saved, text="Delete", style="Danger.TButton",
                   command=self._delete_campaign).pack(side="left", padx=6)
        log_frame = ttk.Frame(parent)
        log_frame.pack(fill="both", expand=True)
        self.send_log = tk.Text(log_frame, height=10, wrap="word")
        ybar = ttk.Scrollbar(log_frame, orient="vertical",
                             command=self.send_log.yview)
        # v2.8 A: same auto-hide as _make_tree — the log starts
        # with a single line, so the dead track was the normal
        # state of this tab, not an edge case.
        self.send_log.configure(
            yscrollcommand=lambda f, l: _autohide_scrollbar(ybar, f, l))
        self.send_log.grid(row=0, column=0, sticky="nsew")
        ybar.grid(row=0, column=1, sticky="ns")
        def _initial_sendlog_bar():
            if log_frame.winfo_exists():
                _autohide_scrollbar(ybar, *self.send_log.yview())
        log_frame.after_idle(_initial_sendlog_bar)
        log_frame.rowconfigure(0, weight=1)
        log_frame.columnconfigure(0, weight=1)
        self._register_text(self.send_log)
        self.send_log.insert(
            "end", "Campaign log will appear here when you start "
            "sending.\n")

    def _refresh_campaigns(self):
        if not hasattr(self, "camp_list"):
            return
        lists = [x["name"] for x in self.store.data["lists"]]
        templates = [t["name"] for t in self.store.data["templates"]]
        self.camp_list["values"] = lists
        self.camp_tpl["values"] = templates
        self.camp_saved["values"] = [c["name"] for c in self.store.data["campaigns"]]
        if lists and self.camp_list.get() not in lists:
            self.camp_list.set(lists[0])
        if templates and self.camp_tpl.get() not in templates:
            self.camp_tpl.set(templates[0])
        self._update_button_states()

    def _campaign_inputs(self):
        lst = next((x for x in self.store.data["lists"]
                    if x["name"] == self.camp_list.get()), None)
        tpl = next((t for t in self.store.data["templates"]
                    if t["name"] == self.camp_tpl.get()), None)
        try:
            delay = parse_float_field(
                self.camp_delay.get(), "Delay between emails",
                minimum=0, maximum=86400)
        except ValueError:
            delay = None  # caller must surface this, never guess
        return lst, tpl, delay

    def _campaign_numbers(self, quiet=False):
        """(delay, batch_size, batch_pause) or None after showing
        the exact numeric error (quiet: stored for the caller, no
        modal — scheduled sends, v1.6 H3). Typos never uncap."""
        try:
            delay = parse_float_field(self.camp_delay.get(),
                                      "Delay between emails",
                                      minimum=0, maximum=86400)
            batch_size = parse_int_field(self.camp_batch_size.get(),
                                         "Batch size", allow_blank=True,
                                         minimum=0) or 0
            batch_pause = parse_float_field(
                self.camp_batch_pause.get(), "Batch pause",
                allow_blank=True, minimum=0, maximum=86400) or 0.0
        except ValueError as e:
            self._last_input_error = str(e)
            if not quiet:
                messagebox.showerror(APP_NAME, str(e))
            return None
        return delay, batch_size, batch_pause

    def _sendable_contacts(self, lst):
        # Group 4: count only contacts the sender will actually try.
        black = {b.lower() for b in self.store.data["blacklist"]}
        skip_black = self.store.data["settings"].get("skip_blacklist", True)
        meta = self.store.data.get("suppression", {})
        sendable, n_black, n_invalid = [], 0, 0
        seen = set()
        for c in lst.get("contacts", []):
            email = (c.get("email", "") or "").strip()
            if not EMAIL_RE.match(email):
                n_invalid += 1; continue
            if email.lower() in seen:  # duplicate row: never mail twice
                continue
            seen.add(email.lower())
            # Suppression ALWAYS honoured (v1.6 M8).
            if is_blocked_recipient(email, black, meta, skip_black):
                n_black += 1; continue
            sendable.append(c)
        return sendable, n_black, n_invalid

    def _extra_campaign_fields(self, form, field, row):
        """Bundle C: A/B subject, attachments, scheduling."""
        self.camp_subject_b = field(
            row, "A/B subject B (optional):", ttk.Entry(form)); row += 1
        self.camp_ab_var = tk.BooleanVar(value=False)
        ttk.Checkbutton(
            form, text="A/B subject split (deterministic per contact; "
            "judge the winner manually in Reports analytics — no "
            "open/click tracking)",
            variable=self.camp_ab_var).grid(
                row=row, column=0, columnspan=2, sticky="w", pady=3)
        row += 1
        attach_frame = ttk.Frame(form)
        self.camp_attachments = ttk.Entry(attach_frame)
        self.camp_attachments.pack(side="left", fill="x", expand=True)
        ttk.Button(attach_frame, text="Add file…",
                   command=self._add_attachment).pack(side="left", padx=6)
        field(row, "Attachments (; separated):", attach_frame); row += 1
        self.camp_schedule = field(
            row, "Schedule (YYYY-MM-DD HH:MM, blank = manual):",
            ttk.Entry(form, width=22), sticky="w"); row += 1
        window_frame = ttk.Frame(form)
        self.camp_window_start = ttk.Entry(window_frame, width=8)
        self.camp_window_start.pack(side="left")
        ttk.Label(window_frame, text=" to ").pack(side="left")
        self.camp_window_end = ttk.Entry(window_frame, width=8)
        self.camp_window_end.pack(side="left")
        ttk.Label(window_frame, text="  (HH:MM, blank = any time)",
                  style="Muted.TLabel").pack(side="left")
        field(row, "Send window:", window_frame, sticky="w"); row += 1
        self.camp_cc = field(
            row, "CC (comma separated, counts toward caps):",
            ttk.Entry(form)); row += 1
        self.camp_bcc = field(
            row, "BCC (comma separated, counts toward caps):",
            ttk.Entry(form)); row += 1
        self.camp_auto_resume_var = tk.BooleanVar(value=False)
        ttk.Checkbutton(
            form, text="Auto-resume when capacity returns after a "
            "cap-out (app + PC must stay on)",
            variable=self.camp_auto_resume_var).grid(
                row=row, column=0, columnspan=2, sticky="w", pady=3)
        row += 1
        self.camp_dry_run_var = tk.BooleanVar(value=False)
        ttk.Checkbutton(
            form, text="Dry run (simulate only — no SMTP connection, "
            "no cap use, no progress marking)",
            variable=self.camp_dry_run_var).grid(
                row=row, column=0, columnspan=2, sticky="w", pady=3)
        row += 1
        self._wrap_label(
            form, "Scheduling only works while MailForge Pro is open "
            "and the PC is on — it is not a background service.",
            style="Muted.TLabel").grid(
                row=row, column=0, columnspan=2, sticky="w", pady=2)
        self._extra_row = row + 1

    def _add_attachment(self):
        path = filedialog.askopenfilename(title="Add attachment")
        if not path:
            return
        try:
            stored = copy_attachment(path)
        except Exception as e:
            messagebox.showerror(APP_NAME, str(e)); return
        size = os.path.getsize(stored)
        if size > 5 * 1024 * 1024:
            messagebox.showwarning(
                APP_NAME, "That attachment is over 5 MB — many "
                "providers reject or clip large mail.")
        current = self.camp_attachments.get().strip()
        self.camp_attachments.delete(0, "end")
        paths = parse_attachment_field(current) + [stored]
        self.camp_attachments.insert(
            0, format_attachment_field(paths))

    def _campaign_options(self, quiet=False):
        try:
            domain_delay = parse_float_field(
                self.camp_domain_delay.get(), "Per-domain delay",
                allow_blank=True, minimum=0, maximum=86400) or 0.0
            cc = parse_address_list(
                self.camp_cc.get() if self.__dict__.get("camp_cc")
                is not None else "", "CC")
            bcc = parse_address_list(
                self.camp_bcc.get() if self.__dict__.get("camp_bcc")
                is not None else "", "BCC")
        except ValueError as e:
            self._last_input_error = str(e)
            if not quiet:
                messagebox.showerror(APP_NAME, str(e))
            return None
        options = dict(
            campaign_name=self.camp_name.get().strip(),
            footer=self.camp_footer.get().strip(),
            domain_delay=domain_delay,
            cc=cc, bcc=bcc,
            cc_text=", ".join(cc), bcc_text=", ".join(bcc),
            dry_run=bool(self.camp_dry_run_var.get())
            if self.__dict__.get("camp_dry_run_var") is not None
            else False,
            auto_suppress=bool(self.camp_auto_suppress_var.get()))
        options.update(self._extra_campaign_options())
        return options

    def _extra_campaign_options(self):
        attachments = []
        for part in parse_attachment_field(self.camp_attachments.get()):
            attachments.append(part if os.path.isabs(part)
                               else os.path.join(BASE_DIR, part))
        return dict(
            subject_b=self.camp_subject_b.get().strip(),
            ab_enabled=bool(self.camp_ab_var.get()
                            and self.camp_subject_b.get().strip()),
            attachments=attachments,
            schedule_at=self.camp_schedule.get().strip(),
            window_start=self.camp_window_start.get().strip(),
            window_end=self.camp_window_end.get().strip(),
            auto_resume=bool(self.camp_auto_resume_var.get()))

    def _load_extra_campaign(self, camp):
        self.camp_subject_b.delete(0, "end")
        self.camp_subject_b.insert(0, camp.get("subject_b", ""))
        self.camp_ab_var.set(bool(camp.get("ab_enabled")))
        self.camp_attachments.delete(0, "end")
        self.camp_attachments.insert(
            0, format_attachment_field(camp.get("attachments", [])))
        self.camp_schedule.delete(0, "end")
        self.camp_schedule.insert(0, camp.get("schedule_at", ""))
        self.camp_window_start.delete(0, "end")
        self.camp_window_start.insert(0, camp.get("window_start", ""))
        self.camp_window_end.delete(0, "end")
        self.camp_window_end.insert(0, camp.get("window_end", ""))
        self.camp_auto_resume_var.set(bool(camp.get("auto_resume")))
        for attr, key in (("camp_cc", "cc"), ("camp_bcc", "bcc")):
            widget = self.__dict__.get(attr)
            if widget is not None:
                widget.delete(0, "end")
                value = camp.get(key, "")
                widget.insert(0, ", ".join(value)
                              if isinstance(value, list) else value)
        if self.__dict__.get("camp_dry_run_var") is not None:
            self.camp_dry_run_var.set(bool(camp.get("dry_run")))

    def _preflight(self, quiet=False):
        lst, tpl, _delay = self._campaign_inputs()
        options = self._campaign_options(quiet=quiet)
        if options is None:
            return None
        sendable, n_black, n_invalid = ([], 0, 0)
        if lst:
            sendable, n_black, n_invalid = self._sendable_contacts(lst)
        servers = dedupe_servers(self.store.data["servers"],
                                 self.store._counter_key)
        caps = [self.store.remaining(x) for x in servers]
        remaining = (None if any(c is None for c in caps)
                     else sum(caps))
        return preflight_checks(
            lst, tpl, self.store.data["servers"], sendable,
            n_black, n_invalid, footer=options.get("footer", ""),
            attachments=options.get("attachments") or [],
            remaining_total=remaining,
            subject_b=options.get("subject_b", "")
            if options.get("ab_enabled") else "",
            reply_to=self.camp_reply.get().strip()
            if self.__dict__.get("camp_reply") is not None else "",
            cc=options.get("cc") or [], bcc=options.get("bcc") or [])

    def _show_preflight(self):
        checks = self._preflight()
        if checks is None:
            return
        dlg = tk.Toplevel(self); dlg.title("Preflight checklist")
        dlg.configure(background=self._palette["bg"])
        ttk.Label(dlg, padding=8, wraplength=640, text=(
            "Advisory checks only — no spam score is calculated, "
            "because no local heuristic can honestly predict "
            "inbox placement.")).pack(anchor="w")
        body_frame = ttk.Frame(dlg)
        body_frame.pack(fill="both", expand=True, padx=8, pady=8)
        body = tk.Text(body_frame, width=78, height=16, wrap="word")
        ybar = ttk.Scrollbar(body_frame, orient="vertical",
                             command=body.yview)
        # v2.9 A: same auto-hide as the preview/editor bodies — a
        # campaign failing many checks exceeds 16 lines.
        body.configure(
            yscrollcommand=lambda f, l: _autohide_scrollbar(ybar, f, l))
        body.grid(row=0, column=0, sticky="nsew")
        ybar.grid(row=0, column=1, sticky="ns")
        def _initial_preflight_bar():
            if body_frame.winfo_exists():
                _autohide_scrollbar(ybar, *body.yview())
        body_frame.after_idle(_initial_preflight_bar)
        body_frame.rowconfigure(0, weight=1)
        body_frame.columnconfigure(0, weight=1)
        self._register_text(body)
        icons = {"error": "✗ BLOCKS:", "warn": "⚠", "ok": "✓"}
        body.insert("1.0", "\n".join(
            f"{icons.get(level, level)} {text}"
            for level, text in checks))
        body.config(state="disabled")
        ttk.Button(dlg, text="Close", style="Primary.TButton",
                   command=dlg.destroy).pack(pady=6)
        self._setup_dialog(dlg)

    def _show_dns_checklist(self):
        """Guided SPF/DKIM/DMARC checklist (v1.6 C). Generates
        records to verify; performs NO DNS lookup."""
        text = dns_checklist_for_servers(self.store.data["servers"])
        dlg = tk.Toplevel(self); dlg.title("DNS checklist")
        dlg.configure(background=self._palette["bg"])
        body_frame = ttk.Frame(dlg)
        body_frame.pack(fill="both", expand=True, padx=8, pady=8)
        body = tk.Text(body_frame, width=78, height=24, wrap="word")
        ybar = ttk.Scrollbar(body_frame, orient="vertical",
                             command=body.yview)
        # v2.9 A: same auto-hide as the preview/editor bodies —
        # the checklist repeats per server, so two or three
        # servers exceed 24 lines.
        body.configure(
            yscrollcommand=lambda f, l: _autohide_scrollbar(ybar, f, l))
        body.grid(row=0, column=0, sticky="nsew")
        ybar.grid(row=0, column=1, sticky="ns")
        def _initial_dns_bar():
            if body_frame.winfo_exists():
                _autohide_scrollbar(ybar, *body.yview())
        body_frame.after_idle(_initial_dns_bar)
        body_frame.rowconfigure(0, weight=1)
        body_frame.columnconfigure(0, weight=1)
        self._register_text(body)
        body.insert("1.0", text)
        ttk.Button(dlg, text="Close", style="Primary.TButton",
                   command=dlg.destroy).pack(pady=6)
        self._setup_dialog(dlg)

    def _seed_test(self):
        """Send the selected template to seed addresses you control,
        through the first enabled server, respecting its cap.
        v1.6 M3: mutually exclusive with campaigns, addresses
        de-duplicated, neutral sample fields (never a real
        contact's personal data), cap re-checked per send."""
        if not self._guard_not_sending("send a seed test"):
            return
        lst, tpl, _delay = self._campaign_inputs()
        if not tpl:
            messagebox.showinfo(APP_NAME, "Pick a template first.")
            return
        servers = [x for x in self.store.data["servers"]
                   if x.get("active", True)]
        if not servers:
            messagebox.showinfo(APP_NAME, "Add/enable an SMTP server first.")
            return
        default = self.store.data.get("settings", {}).get("seed_emails", "")
        raw = simpledialog.askstring(
            APP_NAME, "Seed addresses (comma separated) — use "
            "mailboxes you control. Personalisation uses neutral "
            "sample values, not a real contact:", initialvalue=default)
        if not raw:
            return
        try:
            seeds = parse_seed_addresses(raw)
        except ValueError as e:
            messagebox.showerror(APP_NAME, str(e)); return
        if not seeds:
            return
        server = servers[0]
        left = self.store.remaining(server)
        if left is not None and left < len(seeds):
            messagebox.showinfo(
                APP_NAME, f"Server '{server.get('name','')}' has only "
                f"{left} send(s) left under its cap; seed test of "
                f"{len(seeds)} would exceed it. Nothing sent.")
            return
        if not messagebox.askyesno(
                APP_NAME, f"Send '{tpl.get('name','')}' to "
                f"{len(seeds)} seed address(es) via "
                f"{server.get('name','')}?"):
            return
        self.store.data.setdefault("settings", {})["seed_emails"] = raw
        options = self._campaign_options() or {}
        try:
            options["attachments"] = prepare_attachments(
                options.get("attachments") or [])
        except Exception as e:
            messagebox.showerror(APP_NAME, str(e)); return
        reply_to = self.camp_reply.get().strip()
        def work():
            sent = 0
            for seed in seeds:
                if self.store.remaining(server) == 0:
                    break  # cap reached mid-test: stop, never exceed
                contact = dict(email=seed, name="Seed",
                               company="Sample Co", city="Sample City",
                               country="")
                # Exact campaign message (v1.7 M6): CC/BCC, footer,
                # attachments AND the A/B subject variant this seed
                # address itself would get — not a cut-down sample.
                seed_tpl = tpl
                if options.get("ab_enabled") and options.get("subject_b"):
                    if ab_variant(seed, options.get("campaign_id") or
                                  options.get("campaign_name", "")) == "B":
                        seed_tpl = dict(tpl)
                        seed_tpl["subject"] = options["subject_b"]
                try:
                    send_one(server, contact, seed_tpl,
                             reply_to=reply_to,
                             footer=options.get("footer", ""),
                             cc=options.get("cc") or [],
                             bcc=options.get("bcc") or [],
                             attachments=options.get("attachments") or [])
                    sent += 1
                    record_server_health(server, True, "")
                    self._log(server, seed, tpl.get("subject", ""),
                              "sent", "", campaign="(seed test)",
                              campaign_id="seed-test",
                              template=tpl.get("name", ""),
                              template_id=tpl.get("id", ""))
                except Exception as e:
                    record_server_health(server, False,
                                         _friendly_error(e))
                    # v2.1 L3: same delivery-uncertain wording as
                    # a campaign send — a seed resend can duplicate
                    # to the user's own seed address too.
                    self._log(server, seed, tpl.get("subject", ""),
                              "failed", _uncertain_error_text(e),
                              campaign="(seed test)",
                              campaign_id="seed-test",
                              template=tpl.get("name", ""),
                              template_id=tpl.get("id", ""))
            self._flush_save(force=True)
            self.after(0, lambda: (self.refresh_all(),
                                   messagebox.showinfo(
                                       APP_NAME, f"Seed test sent to "
                                       f"{sent}/{len(seeds)}.")))
        self._start_aux(work)

    def _check_capacity(self):
        # Group 4: count sendable contacts only; treat uncapped
        # servers as "unknown — not counted" (never as automatic
        # FITS); treat a 0 cap as blocked, not as "about N days".
        lst, tpl, delay = self._campaign_inputs()
        if not lst:
            messagebox.showinfo(APP_NAME, "Pick a contact list first."); return
        numbers = self._campaign_numbers()
        if numbers is None:
            return
        delay, _bs, _bp = numbers
        sendable, n_black, n_invalid = self._sendable_contacts(lst)
        need = len(sendable)
        # Dedupe identical host+username: one counter, counted once.
        _servers = dedupe_servers(self.store.data["servers"],
                                  self.store._counter_key)
        caps = [self.store.remaining(s) for s in _servers]
        cap = sum(int(r or 0) for r in caps if r is not None)
        uncapped = any(r is None for r in caps)
        blocked = cap == 0 and not uncapped and bool(caps)
        full_cap = full_daily_capacity(_servers)  # warm-up aware (M5)
        # Serial worker: effective rate is the fastest single
        # server's per-minute cap, never the sum (v1.6 M6).
        pm_total = max([int(s["per_minute"]) for s in _servers
                        if s.get("per_minute")] or [0]) or None
        options = self._campaign_options() or {}
        _domains = {}
        for _c in sendable:
            _d = str(_c.get("email", "")).rsplit("@", 1)[-1].lower()
            _domains[_d] = _domains.get(_d, 0) + 1
        _share = (max(_domains.values()) / need) if need and _domains else 0
        _window_minutes = None
        _ws, _we = options.get("window_start", ""), options.get(
            "window_end", "")
        if _ws and _we:
            try:
                def _mins(v):
                    _h, _m = str(v).split(":")
                    return int(_h) * 60 + int(_m)
                _window_minutes = (_mins(_we) - _mins(_ws)) % (24 * 60) \
                    or None
            except Exception:
                _window_minutes = None
        _attach_bytes = 0
        for _path in dict.fromkeys(options.get("attachments") or []):
            try:
                _attach_bytes += os.path.getsize(_path)
            except OSError:
                pass
        _rpm = 1 + len(options.get("cc") or []) + len(
            options.get("bcc") or [])
        days, eta_min = capacity_plan(
            need, cap, full_cap, delay, pm_total, _bs, _bp,
            domain_delay=options.get("domain_delay", 0),
            max_domain_share=_share, window_minutes=_window_minutes,
            attachment_bytes=_attach_bytes, recipients_per_message=_rpm)
        _unk_map, _fb_map = scan_placeholders(
            [(tpl or {}).get("subject", ""), (tpl or {}).get("body", ""),
             options.get("subject_b", "") if options.get(
                 "ab_enabled") else ""],
            sendable or [dict(email="sample@example.com", name="Sample")])
        _unk = sorted(_unk_map)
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
        elif cap >= need * _rpm:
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
        if not self._guard_not_sending("save a campaign"):
            return
        lst, tpl, delay = self._campaign_inputs()
        numbers = self._campaign_numbers()
        if numbers is None:
            return
        delay, _bs, _bp = numbers
        name = self.camp_name.get().strip()
        if not (name and lst and tpl):
            messagebox.showinfo(APP_NAME, "Give a name and pick a list + template.")
            return
        options = self._campaign_options()
        if options is None:
            return
        try:
            # Typed paths get the same copy + 20 MB refusal (M9).
            options["attachments"] = prepare_attachments(
                options.get("attachments") or [])
        except Exception as e:
            messagebox.showerror(APP_NAME, str(e)); return
        # Stored relative to the app folder (v1.7 M3): the saved
        # campaign (and any workspace export) stays portable.
        options["attachments"] = [
            relative_attachment_path(a)
            for a in options["attachments"]]
        self.camp_attachments.delete(0, "end")
        self.camp_attachments.insert(
            0, format_attachment_field(options["attachments"]))
        loaded_id = getattr(self, "_loaded_campaign_id", "")
        existing = None
        if loaded_id:
            existing = next(
                (c for c in self.store.data["campaigns"]
                 if c.get("id") == loaded_id), None)
            if existing is None:
                # Loaded campaign is gone (deleted / restored
                # away): fall back to the name only because names
                # are unique on load, so a match is the same
                # campaign, not a different one.
                existing = next((c for c in self.store.data["campaigns"]
                                 if c["name"] == name), None)
        if existing is not None:
            # Saving a loaded campaign under an edited name that
            # collides with another campaign must not overwrite
            # that one either — uniquify, like rename/clone.
            if name != existing["name"] and any(
                    c["name"] == name
                    for c in self.store.data["campaigns"]
                    if c is not existing):
                name = unique_name(
                    name, [c["name"] for c in self.store.data["campaigns"]])
        else:
            # v2.0 M1: fresh form (nothing loaded) — a colliding
            # name gets a " (2)" suffix instead of silently
            # overwriting the campaign that already has the name
            # (and inheriting its resume state on the next send).
            name = unique_name(
                name, [c["name"] for c in self.store.data["campaigns"]])
        camp = dict(
            # Stable identity preserved on save (v1.6 M2); saving
            # under an edited name updates the loaded campaign
            # instead of forking a second one (v1.7 H3).
            id=existing.get("id") if existing else new_id("c"),
            name=name, list=lst["name"], template=tpl["name"],
            list_id=lst.get("id", ""), template_id=tpl.get("id", ""),
            delay=delay, batch_size=_bs, batch_pause=_bp,
            reply_to=self.camp_reply.get().strip())
        camp.update({k: v for k, v in options.items()
                     if k not in ("campaign_name", "cc", "bcc",
                                  "cc_text", "bcc_text")})
        camp["cc"] = options.get("cc_text", "")
        camp["bcc"] = options.get("bcc_text", "")
        self.store.data["campaigns"] = [
            c for c in self.store.data["campaigns"]
            if c.get("id") != camp["id"]]
        self.store.data["campaigns"].append(camp)
        self._loaded_campaign_id = camp["id"]
        self.store.save(); self.refresh_all()
        self._snapshot_form()
        messagebox.showinfo(APP_NAME, f"Campaign '{name}' saved.")

    def _load_campaign(self):
        c = next((x for x in self.store.data["campaigns"]
                  if x["name"] == self.camp_saved.get()), None)
        self._loaded_campaign_id = c.get("id", "") if c else ""
        if c:
            self.camp_name.delete(0, "end"); self.camp_name.insert(0, c["name"])
            _lst = next((x for x in self.store.data["lists"]
                         if x.get("id") == c.get("list_id")), None)
            _tpl = next((x for x in self.store.data["templates"]
                         if x.get("id") == c.get("template_id")), None)
            self.camp_list.set(_lst["name"] if _lst else c["list"])
            self.camp_tpl.set(_tpl["name"] if _tpl else c["template"])
            self.camp_delay.delete(0, "end"); self.camp_delay.insert(0, str(c["delay"]))
            self.camp_reply.delete(0, "end"); self.camp_reply.insert(0, c.get("reply_to", ""))
            self.camp_batch_size.delete(0, "end")
            self.camp_batch_size.insert(0, str(c.get("batch_size", 50)))
            self.camp_batch_pause.delete(0, "end")
            self.camp_batch_pause.insert(0, str(c.get("batch_pause", 0)))
            self.camp_domain_delay.delete(0, "end")
            self.camp_domain_delay.insert(0, str(c.get("domain_delay", 0)))
            self.camp_footer.delete(0, "end")
            self.camp_footer.insert(0, c.get("footer", ""))
            self.camp_auto_suppress_var.set(bool(c.get("auto_suppress")))
            self._load_extra_campaign(c)
            self._snapshot_form()

    def _form_state(self):
        """Snapshot of the campaign form (v1.7 M4): used to tell
        unsaved edits apart from a freshly loaded campaign."""
        try:
            def _get(widget, default=""):
                return widget.get().strip() if widget is not None else default
            return (
                _get(getattr(self, "camp_name", None)),
                _get(getattr(self, "camp_list", None)),
                _get(getattr(self, "camp_tpl", None)),
                _get(getattr(self, "camp_delay", None)),
                _get(getattr(self, "camp_reply", None)),
                _get(getattr(self, "camp_batch_size", None)),
                _get(getattr(self, "camp_batch_pause", None)),
                _get(getattr(self, "camp_domain_delay", None)),
                _get(getattr(self, "camp_footer", None)),
                _get(getattr(self, "camp_subject_b", None)),
                bool(getattr(self, "camp_ab_var", None) and
                     self.camp_ab_var.get()),
                _get(getattr(self, "camp_attachments", None)),
                _get(getattr(self, "camp_schedule", None)),
                _get(getattr(self, "camp_window_start", None)),
                _get(getattr(self, "camp_window_end", None)),
                _get(getattr(self, "camp_cc", None)),
                _get(getattr(self, "camp_bcc", None)),
                bool(getattr(self, "camp_auto_resume_var", None) and
                     self.camp_auto_resume_var.get()),
                bool(getattr(self, "camp_dry_run_var", None) and
                     self.camp_dry_run_var.get()),
                bool(getattr(self, "camp_auto_suppress_var", None) and
                     self.camp_auto_suppress_var.get()),
            )
        except Exception:
            # v2.1 L2: an unreadable form used to fail silently,
            # leaving the dirty check blind (unsaved edits could
            # then be clobbered) — log it; None still means
            # "not dirty", as before.
            logger.exception("Campaign form state could not be read")
            return None

    def _snapshot_form(self):
        state = self._form_state()
        if state is not None:
            self._form_snapshot = state

    def _form_dirty(self):
        """True when the form differs from the last loaded/saved
        campaign (v1.7 M4): the scheduler must not clobber it."""
        snapshot = getattr(self, "_form_snapshot", None)
        if snapshot is None:
            return False
        state = self._form_state()
        return state is not None and state != snapshot

    def _saved_campaign(self):
        return next((c for c in self.store.data["campaigns"]
                     if c["name"] == self.camp_saved.get()), None)

    def _clone_campaign(self):
        if not self._guard_not_sending("clone a campaign"):
            return
        camp = self._saved_campaign()
        if not camp:
            messagebox.showinfo(APP_NAME, "Select a saved campaign first.")
            return
        clone = copy.deepcopy(camp)
        clone["id"] = new_id("c")
        clone["name"] = unique_name(
            camp["name"] + " copy",
            [c["name"] for c in self.store.data["campaigns"]])
        clone["schedule_at"] = ""  # a clone never fires unexpectedly
        self.store.data["campaigns"].append(clone)
        self._loaded_campaign_id = clone["id"]
        self.store.save(); self.refresh_all()
        messagebox.showinfo(APP_NAME, f"Cloned as '{clone['name']}'.")

    def _rename_campaign(self):
        if not self._guard_not_sending("rename a campaign"):
            return
        camp = self._saved_campaign()
        if not camp:
            messagebox.showinfo(APP_NAME, "Select a saved campaign first.")
            return
        name = simpledialog.askstring(
            APP_NAME, "New campaign name:", initialvalue=camp["name"])
        if name and name.strip():
            camp["name"] = unique_name(
                name.strip(),
                [c["name"] for c in self.store.data["campaigns"]
                 if c is not camp])
            # Resume progress is keyed by campaign id, so the
            # rename cannot orphan it; keep its label in step.
            for prog in self.store.data.get(
                    "campaign_progress", {}).values():
                if prog.get("campaign_id") == camp.get("id"):
                    prog["name"] = camp["name"]
            self.store.save(); self.refresh_all()

    def _delete_campaign(self):
        if not self._guard_not_sending("delete a campaign"):
            return
        camp = self._saved_campaign()
        if camp and messagebox.askyesno(
                APP_NAME, f"Delete campaign '{camp['name']}'?"):
            self.store.data["campaigns"].remove(camp)
            if getattr(self, "_loaded_campaign_id", "") == camp.get("id"):
                self._loaded_campaign_id = ""
            self.store.save(); self.refresh_all()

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

    def _log(self, server, email, subject, status, error, campaign="",
             campaign_id="", template="", template_id="", variant="",
             recipient_count=1):
        # Group 2: batch saves — append in memory, flush to disk
        # every 20 log rows (or on campaign end / stop), instead of
        # rewriting the whole mailforge_data.json on every email.
        if status == "sent" and server:
            self.store.record_sent(server, count=recipient_count)
        self.store.data["log"].append(dict(
            time=datetime.now().isoformat(timespec="seconds"),
            server_id=server["id"] if server else "",
            server=server.get("name", "") if server else "",
            email=email, subject=subject, status=status, error=error,
            campaign=campaign, campaign_id=campaign_id,
            template=template, template_id=template_id,
            variant=variant,
            recipient_count=max(1, int(recipient_count or 1))))
        self._pending_saves = getattr(self, "_pending_saves", 0) + 1
        self._flush_save()

    def _say(self, text):
        self.send_log.insert("end", text + "\n"); self.send_log.see("end")

    # -- campaign resume (Group 1) --------------------------------
    def _progress(self, key):
        return self.store.data.setdefault("campaign_progress", {}).get(key or "")
    def _progress_set(self, key, field):
        cache_key = (key, field)
        cached = self._progress_sets.get(cache_key)
        if cached is None:
            prog = self._progress(key) or {}
            cached = {str(e).lower() for e in prog.get(field, [])}
            self._progress_sets[cache_key] = cached
        return cached
    def _mark_progress_sent(self, key, email):
        # O(1) per send (v1.5 B1): set lookup, list append only.
        if not key:
            return
        prog = self.store.data.setdefault("campaign_progress", {}).setdefault(
            key, dict(sent_emails=[], failed_emails=[],
                      uncertain_emails=[], list="", template=""))
        sent_set = self._progress_set(key, "sent_emails")
        if email.lower() not in sent_set:
            sent_set.add(email.lower())
            prog.setdefault("sent_emails", []).append(email)
        failed_set = self._progress_set(key, "failed_emails")
        if email.lower() in failed_set:
            failed_set.discard(email.lower())
            prog["failed_emails"] = [e for e in prog.get("failed_emails", [])
                                     if e.lower() != email.lower()]
        # v2.1 M1: a confirmed send resolves the uncertainty too.
        uncertain_set = self._progress_set(key, "uncertain_emails")
        if email.lower() in uncertain_set:
            uncertain_set.discard(email.lower())
            prog["uncertain_emails"] = [
                e for e in prog.get("uncertain_emails", [])
                if e.lower() != email.lower()]
    def _mark_progress_failed(self, key, email, uncertain=False):
        # v2.1 M1: a send-phase disconnect is ambiguous (the
        # server may already have accepted the message), so it
        # is tracked in a separate uncertain_emails list instead
        # of plain failed_emails — a resume must never blindly
        # re-mail it. A later certain failure supersedes the
        # uncertainty, and vice versa.
        if not key:
            return
        prog = self.store.data.setdefault("campaign_progress", {}).setdefault(
            key, dict(sent_emails=[], failed_emails=[],
                      uncertain_emails=[], list="", template=""))
        if uncertain:
            # v2.2 L1: uncertainty supersedes a plain failure —
            # a recipient must never sit in both lists at once
            # (certain failure in run 1, disconnect on resume
            # in run 2), or the resume prompt double-counts it.
            failed_set = self._progress_set(key, "failed_emails")
            if email.lower() in failed_set:
                failed_set.discard(email.lower())
                prog["failed_emails"] = [
                    e for e in prog.get("failed_emails", [])
                    if e.lower() != email.lower()]
            uncertain_set = self._progress_set(key, "uncertain_emails")
            if email.lower() not in uncertain_set:
                uncertain_set.add(email.lower())
                prog.setdefault("uncertain_emails", []).append(email)
            return
        failed_set = self._progress_set(key, "failed_emails")
        if email.lower() not in failed_set:
            failed_set.add(email.lower())
            prog.setdefault("failed_emails", []).append(email)
        uncertain_set = self._progress_set(key, "uncertain_emails")
        if email.lower() in uncertain_set:
            uncertain_set.discard(email.lower())
            prog["uncertain_emails"] = [
                e for e in prog.get("uncertain_emails", [])
                if e.lower() != email.lower()]
    def _clear_progress(self, key):
        if key:
            self.store.data.setdefault("campaign_progress", {}).pop(key, None)
            self._progress_sets.pop((key, "sent_emails"), None)
            self._progress_sets.pop((key, "failed_emails"), None)
            self._progress_sets.pop((key, "uncertain_emails"), None)

    def _send_problem(self, message, auto):
        """Surface a start-send problem: modal for a manual start,
        persistent dashboard notice for a scheduled/auto start
        (v1.6 H3 — never an unseen modal, never silent)."""
        if auto:
            self._set_schedule_notice(message)
        else:
            messagebox.showerror(APP_NAME, message)
        return False

    def _start_send(self, auto=False, scheduled_campaign=None):
        """Validate EVERYTHING before mutating any progress
        (v1.6 M1/H3): numbers, options, preflight and the resume
        choice all pass before resume state is touched or a
        schedule is cleared. Returns True iff the worker started."""
        if self.send_state["running"]:
            return self._send_problem(
                "A campaign is already running.", auto)
        if self._aux_running():
            return self._send_problem(
                "A seed/test send is in flight — campaign not "
                "started. It will be retried if scheduled.", auto)
        lst, tpl, delay = self._campaign_inputs()
        servers = [x for x in self.store.data["servers"]
                   if x.get("active", True)]
        if not lst or not tpl:
            return self._send_problem(
                "Pick a contact list and a template.", auto)
        if not servers:
            return self._send_problem(
                "Add/enable at least one SMTP server first. "
                "Scheduled campaign kept, not sent.", auto)
        if not lst.get("contacts"):
            return self._send_problem(
                "That contact list is empty.", auto)
        camp_name = self.camp_name.get().strip()
        if not camp_name:
            camp_name = f"{lst['name']} -> {tpl['name']}"
            self.camp_name.insert(0, camp_name)
        # --- validation phase: no progress mutation below here ---
        numbers = self._campaign_numbers(quiet=auto)
        if numbers is None:
            return self._send_problem(
                getattr(self, "_last_input_error",
                        "Invalid numeric field.")
                + " Nothing was sent; resume state unchanged.", auto)
        delay, batch_size, batch_pause = numbers
        options = self._campaign_options(quiet=auto)
        if options is None:
            return self._send_problem(
                getattr(self, "_last_input_error", "Invalid option.")
                + " Nothing was sent; resume state unchanged.", auto)
        checks = self._preflight(quiet=auto)
        if checks is None:
            return self._send_problem(
                getattr(self, "_last_input_error", "Invalid option.")
                + " Nothing was sent; resume state unchanged.", auto)
        errors = [t for level, t in checks if level == "error"]
        warnings = [t for level, t in checks if level == "warn"]
        if errors:
            return self._send_problem(
                "Preflight blocks this send:\n\n"
                + "\n".join("✗ " + t for t in errors)
                + ("\n\nThe schedule is kept and will be retried."
                   if scheduled_campaign else ""), auto)
        if warnings and auto:
            # Honoured + surfaced persistently, not silently
            # ignored and not a blocking modal (H3).
            self._set_schedule_notice(
                f"Campaign '{camp_name}' started automatically "
                "with preflight warnings: " + "; ".join(warnings))
        elif warnings and not messagebox.askyesno(
                APP_NAME, "Preflight warnings:\n\n"
                + "\n".join("⚠ " + t for t in warnings)
                + "\n\nSend anyway?"):
            return False
        # Attachments are prepared inside the validation phase
        # (v1.7 M2): a missing/oversize file must block the send
        # BEFORE any resume state is touched.
        try:
            options["attachments"] = prepare_attachments(
                options.get("attachments") or [])
        except Exception as e:
            return self._send_problem(
                f"Attachment problem: {e} Nothing was sent; "
                "resume state unchanged.", auto)
        # Stable campaign identity, resolved BEFORE the resume
        # decision (v1.7 H3): the loaded/scheduled campaign's id,
        # else an id already persisted in progress, else a new id.
        loaded_id = getattr(self, "_loaded_campaign_id", "") or (
            scheduled_campaign or {}).get("id", "")
        saved = None
        if loaded_id:
            saved = next((c for c in self.store.data["campaigns"]
                          if c.get("id") == loaded_id), None)
            if saved is None:
                # Loaded campaign is gone; names are unique on
                # load, so a name match is the same campaign.
                saved = next((c for c in self.store.data["campaigns"]
                              if c["name"] == camp_name), None)
        # v2.0 M1: with no loaded/scheduled campaign there is no
        # name fallback here — a fresh form whose name collides
        # with a saved campaign must NOT resolve to that
        # campaign's id (Save already uniquifies it; a send must
        # never inherit the other campaign's resume state).
        campaign_id = saved.get("id", "") if saved else ""
        key = None
        prog = None
        legacy_key = None
        if campaign_id:
            for _k, _v in self.store.data.get(
                    "campaign_progress", {}).items():
                if _v.get("campaign_id") == campaign_id:
                    key, prog = _k, _v
                    break
        if key is None:
            legacy_key = progress_key(camp_name, lst["name"], tpl["name"])
            prog = self._progress(legacy_key)
            if prog is None:
                legacy = self._progress(camp_name)
                if legacy and legacy.get("list", "") in (
                        "", lst["name"]) and legacy.get("template", "") in (
                        "", tpl["name"]):
                    prog, legacy_key = legacy, camp_name
            if not loaded_id and prog is not None \
                    and prog.get("campaign_id"):
                # v2.0 M1: fresh form — this progress belongs to a
                # saved campaign (same name/list/template), not to
                # this new send. Drop it and start fresh with a
                # new id; only progress entries that genuinely
                # have no campaign id (pre-id legacy) are kept.
                prog, legacy_key = None, None
            if not campaign_id:
                campaign_id = (prog.get("campaign_id")
                               if prog else None) or new_id("c")
            key = progress_key_for(campaign_id, camp_name,
                                   lst["name"], tpl["name"])
        options["campaign_name"] = camp_name
        options["campaign_id"] = campaign_id
        if options.get("dry_run"):
            sendable, n_black, n_invalid = self._sendable_contacts(lst)
            # True simulation (v1.7 M8): resume state, whole-message
            # cap fit, send window, attachment existence, ETA —
            # the worker's selection logic, read-only.
            sim = simulate_campaign(
                self.store, sendable, dict(options, delay=delay),
                servers,
                already_sent=(prog.get("sent_emails", [])
                              if prog else []),
                window_start=options.get("window_start", ""),
                window_end=options.get("window_end", ""))
            summary = dry_run_summary(sendable, n_black, n_invalid,
                                      options, simulation=sim)
            if auto:
                # A scheduled dry-run is parked explicitly (v1.7
                # M4): it is consumed, not retried forever.
                if scheduled_campaign is not None:
                    scheduled_campaign["schedule_at"] = ""
                    self.store.save()
                self._set_schedule_notice(
                    f"Dry run for '{camp_name}':\n" + summary)
                return False
            self._say(summary)
            messagebox.showinfo(APP_NAME, summary)
            # v1.9: a manual dry-run starts no worker, so it must
            # return False — the docstring promises True iff the
            # worker started (the auto dry-run branch already
            # returned False).
            return False
        # --- resume decision (still no mutation until chosen) ---
        already = prog.get("sent_emails", []) if prog else []
        failed_before = prog.get("failed_emails", []) if prog else []
        # v2.1 M1: delivery-uncertain recipients are NOT blindly
        # retried. An auto-resume never retries them; a manual
        # resume asks a second, explicit question about them.
        uncertain_before = prog.get("uncertain_emails", []) \
            if prog else []
        resume_emails = set()
        uncertain_skip = set()
        start_over = False
        if already or failed_before or uncertain_before:
            _bits = [f"already sent to {len(already)} contact(s)"]
            if failed_before:
                _bits.append(f"{len(failed_before)} failure(s) that "
                             "will be retried")
            if uncertain_before:
                _bits.append(f"{len(uncertain_before)} delivery-"
                             "uncertain (server dropped after sending — "
                             "check before retrying)")
            if auto or messagebox.askyesno(
                    APP_NAME,
                    "This campaign (same name, list and template) "
                    + ", with ".join(_bits)
                    + ".\n\nResume from where it stopped?\n"
                    f"Yes = resume (skip the {len(already)} already sent), "
                    f"No = start over and send to everyone again."):
                resume_emails = {e.lower() for e in already}
                if auto:
                    uncertain_skip = {e.lower()
                                      for e in uncertain_before}
                elif uncertain_before and messagebox.askyesno(
                        APP_NAME,
                        f"{len(uncertain_before)} contact(s) had "
                        "their delivery left uncertain — the server "
                        "dropped the connection after sending, so a "
                        "copy may already have been delivered.\n\n"
                        "Retry them too?\n"
                        "Yes = retry them as well, No = retry only "
                        "the certain failures; the uncertain ones "
                        "stay marked and are not mailed this run."):
                    uncertain_skip = set()
                else:
                    uncertain_skip = {e.lower()
                                      for e in uncertain_before}
            else:
                # v2.2 L3: starting over also re-mails the
                # delivery-uncertain recipients, whose copies
                # may already have been delivered — confirm
                # that explicitly; declining cancels the send
                # and keeps the saved progress.
                if uncertain_before and not messagebox.askyesno(
                        APP_NAME,
                        f"Starting over will also re-mail "
                        f"{len(uncertain_before)} delivery-uncertain "
                        "contact(s) — the server dropped the "
                        "connection after sending, so a copy may "
                        "already have been delivered.\n\n"
                        "Continue with start over?\n"
                        "Yes = send to everyone again, No = cancel "
                        "and keep the saved progress."):
                    return self._send_problem(
                        "Start-over cancelled — progress kept. "
                        "Start again and choose Resume to retry "
                        "only the certain failures.", auto)
                start_over = True
        # --- mutation phase: everything validated above ---
        if legacy_key and legacy_key != key and prog is not None:
            self.store.data["campaign_progress"][key] = prog
            self.store.data["campaign_progress"].pop(legacy_key, None)
        if start_over:
            self._clear_progress(key)
            prog = None
        p = self.store.data.setdefault(
            "campaign_progress", {}).setdefault(
                key, dict(sent_emails=[], failed_emails=[],
                          list="", template=""))
        p["name"] = camp_name
        p["list"] = lst["name"]; p["template"] = tpl["name"]
        p["list_id"] = lst.get("id", "")
        p["template_id"] = tpl.get("id", "")
        p.setdefault("failed_emails", [])
        p.setdefault("uncertain_emails", [])
        p["campaign_id"] = campaign_id
        if scheduled_campaign is not None:
            # Cleared only now: validation passed, worker starting.
            scheduled_campaign["schedule_at"] = ""
            if hasattr(self, "camp_schedule"):
                self.camp_schedule.delete(0, "end")
        self.store.save()
        self._current_campaign_name = camp_name
        self._current_auto_resume = bool(options.get("auto_resume"))
        self.send_state = dict(running=True, paused=False, stop=False)
        self._update_button_states()
        _reply_to = self.camp_reply.get().strip() if hasattr(self, "camp_reply") else ""
        self.send_thread = threading.Thread(
            target=self._send_worker,
            args=(lst, tpl, delay, servers, key, resume_emails,
                  max(0, batch_size), max(0.0, batch_pause), _reply_to,
                  options, uncertain_skip),
            daemon=True)
        self.send_thread.start()
        return True

    def _pause_send(self):
        if self.send_state["running"]:
            self.send_state["paused"] = not self.send_state["paused"]
            self._say("Paused." if self.send_state["paused"] else "Resumed.")

    def _stop_send(self):
        self.send_state["stop"] = True

    def _send_worker(self, lst, tpl, delay, servers, camp_name="", resume_emails=None,
                     batch_size=0, batch_pause=0.0, reply_to="", options=None,
                     uncertain_skip=None):
        # v1.5: circuit breaker for server-level failures (auth /
        # connect): a broken server is taken out of rotation after
        # 3 consecutive server-level failures instead of failing
        # every recipient one by one. Pre-send failures (auth,
        # refused, DNS) retry the same contact on the next server —
        # nothing was accepted, so no duplicate is possible.
        options = options or {}
        # Duplicate host+username servers share one cap counter:
        # send through one of them only (v1.6 M4).
        servers = dedupe_servers(servers, self.store._counter_key)
        black = {b.lower() for b in self.store.data["blacklist"]}
        skip_black = self.store.data["settings"].get("skip_blacklist", True)
        suppression_meta = self.store.data.get("suppression", {})
        contacts, _seen = [], set()
        for _c in lst.get("contacts", []):
            _e = (_c.get("email", "") or "").strip().lower()
            if _e in _seen:
                continue
            _seen.add(_e); contacts.append(_c)
        total = len(contacts); done = sent = failed = skipped = resumed = 0
        uncertain_skipped = 0
        # v2.2 L2: deliveries that failed ambiguously this run
        # are tallied separately from plain failures.
        uncertain_failed = 0
        resume_emails = resume_emails or set()
        # v2.1 M1: delivery-uncertain recipients are NOT mailed
        # on this run unless the user explicitly confirmed
        # retrying them (auto-resume never does).
        uncertain_skip = {e.lower() for e in (uncertain_skip or [])}
        sendable, n_black, n_invalid = self._sendable_contacts(lst)
        capped_out = False
        build_aborted = False  # v1.7 M1: local build error aborts
        idx = 0
        last_send_per_server = {}
        last_send_per_domain = {}
        conns = {}
        sent_since_batch = 0
        broken = set()          # server ids out of rotation (breaker)
        server_failures = {}    # consecutive server-level failures
        self.after(0, lambda: self._say(
            f"Starting: {total} recipients ({len(sendable)} sendable, "
            f"{n_black} suppressed, {n_invalid} invalid), "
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
                self._flush_save()  # time-based flush (v1.5 A)
                done += 1
                email = contact.get("email", "")
                if email.lower() in resume_emails:
                    resumed += 1
                    self.after(0, lambda d=done: self.progress.config(
                        maximum=total, value=d))
                    continue
                if email.lower() in uncertain_skip:
                    uncertain_skipped += 1
                    self.after(0, lambda d=done: self.progress.config(
                        maximum=total, value=d))
                    continue
                if is_blocked_recipient(email, black, suppression_meta,
                                        skip_black):
                    skipped += 1
                    self._log(None, email, tpl.get("subject", ""),
                              "skipped-blacklist", "", **self._log_meta(options, tpl))
                    continue
                if not EMAIL_RE.match(email):
                    skipped += 1
                    self._log(None, email, tpl.get("subject", ""),
                              "skipped-invalid", "", **self._log_meta(options, tpl))
                    continue
                # send window (v1.5 C): wait inside the window
                while not in_send_window(options.get("window_start", ""),
                                         options.get("window_end", "")) \
                        and not self.send_state["stop"]:
                    self.after(0, lambda: self._say(
                        "Outside the send window — waiting. Stop to cancel."))
                    self._sleep_interruptible(30)
                if self.send_state["stop"]:
                    break
                variant = ""
                eff_tpl = tpl
                if options.get("ab_enabled") and options.get("subject_b"):
                    variant = ab_variant(
                        email, options.get("campaign_id") or camp_name)
                    if variant == "B":
                        eff_tpl = dict(tpl, subject=options["subject_b"])
                # per-recipient-domain throttling (v1.5 B)
                domain_delay = float(options.get("domain_delay") or 0)
                if domain_delay > 0:
                    domain = email.rsplit("@", 1)[-1].lower()
                    wait = domain_delay - (time.time()
                                           - last_send_per_domain.get(domain, 0))
                    if wait > 0:
                        self._sleep_interruptible(wait)
                        if self.send_state["stop"]:
                            break
                # Recipients in this message, de-duplicated: the To
                # plus CC/BCC (v1.7 H2 — the cap is per recipient,
                # so a server must fit the whole message).
                _all_recipients = {email.lower()}
                for _addr in list(options.get("cc") or []) + list(
                        options.get("bcc") or []):
                    _all_recipients.add(str(_addr).strip().lower())
                recipients_per_message = len(_all_recipients)
                ok = False; err = ""; attempts = 0; server = None
                exc = None
                refused = {}
                stopped = False
                build_aborted = False
                pre_send_failures = 0
                tried = set()
                while True:
                    server = None
                    for _ in range(len(servers)):
                        cand = servers[idx % len(servers)]; idx += 1
                        if cand.get("id") in broken or cand.get("id") in tried:
                            continue
                        if not cand.get("active", True):
                            continue
                        left = self.store.remaining(cand)
                        if left is None or left >= recipients_per_message:
                            server = cand; break
                    if server is None:
                        break
                    tried.add(server.get("id"))
                    pm = server.get("per_minute")
                    if pm:
                        wait = 60.0 / float(pm) - (
                            time.time()
                            - last_send_per_server.get(server["id"], 0))
                        if wait > 0:
                            self._sleep_interruptible(min(wait, 60))
                            if self.send_state["stop"]:
                                stopped = True  # H2: explicit state
                                break
                    ok, err, attempts, exc, refused = send_with_retry_ex(
                        server, contact, eff_tpl, conns,
                        stop_check=lambda: self.send_state["stop"],
                        reply_to=reply_to,
                        footer=options.get("footer", ""),
                        attachments=options.get("attachments") or [],
                        cc=options.get("cc") or [],
                        bcc=options.get("bcc") or [])
                    if isinstance(exc, LocalBuildError):
                        # The message itself is broken (bad From,
                        # missing attachment): abort the campaign,
                        # never fail contacts one by one (v1.7 M1).
                        build_aborted = True
                        self.after(0, lambda e=err: self._say(
                            f"Campaign stopped: the message could not "
                            f"be built ({e}). No contact was marked "
                            "failed; fix the template/attachments and "
                            "resume."))
                        self._log(None, email, "", "paused-local-error",
                                  err, **self._log_meta(options, tpl, variant))
                        break
                    if ok:
                        server_failures[server["id"]] = 0
                        record_server_health(server, True, "")
                        break
                    # Health records recipient-level failures too
                    # (v1.6 M4), not only server-level ones.
                    record_server_health(server, False, err)
                    # H1 auto-pause counts pre-send failures
                    # that are non-transient (auth, refused, DNS)
                    # or failed in the connect phase (timeout,
                    # refused, SSL): nothing was accepted. A
                    # transient send-phase greeting (421) does NOT
                    # count, so the 3-strike breaker can trip
                    # (v1.7 M1).
                    if exc is not None and is_pre_send_error(exc) \
                            and (isinstance(exc, ConnectPhaseError)
                                 or not _is_transient_error(exc)):
                        pre_send_failures += 1
                    if exc is not None and is_server_level_error(exc):
                        n = server_failures.get(server["id"], 0) + 1
                        server_failures[server["id"]] = n
                        # Breaker = 3 CONSECUTIVE server-level
                        # failures, as documented (v1.6 M4).
                        if n >= 3:
                            broken.add(server["id"])
                            server["active"] = False
                            server["auto_disabled"] = True
                            server["auto_disabled_reason"] = err
                            self.after(0, lambda s=server, e=err: self._say(
                                f"Server '{s.get('name','')}' taken out of "
                                f"rotation and AUTO-DISABLED "
                                f"(server-level failure: {e}). Fix it, "
                                "re-enable it in SMTP Servers, then "
                                "resume."))
                        if is_pre_send_error(exc) and len(tried) < len(servers):
                            continue  # nothing accepted: try next server
                    break
                if build_aborted:
                    break
                if stopped or (not ok and self.send_state["stop"]):
                    # H2: Stop never fabricates a failure.
                    self.after(0, lambda: self._say(
                        "Stopped by user. Progress saved - start the "
                        "same campaign again to resume."))
                    break
                if not ok and tried and pre_send_failures == len(tried):
                    # H1: every attempt failed BEFORE anything was
                    # accepted (auth/refused/DNS). The recipient is
                    # NOT failed — auto-pause like capped-out.
                    capped_out = True
                    last_send_per_domain[
                        email.rsplit("@", 1)[-1].lower()] = time.time()
                    self.after(0, lambda: self._say(
                        "All servers failed before sending (auth / "
                        "connection). Campaign auto-paused — nobody "
                        "was marked failed. Fix the server(s), "
                        "re-enable if needed, then resume."))
                    self._log(None, email, "", "paused-server-failing",
                              err, **self._log_meta(options, tpl, variant))
                    break
                if server is None and not ok and not tried:
                    self.after(0, lambda r=recipients_per_message: self._say(
                        f"No usable server: all are capped, disabled or "
                        f"failing, or no server has room for a whole "
                        f"message ({r} recipient(s) counting CC/BCC). "
                        "Campaign auto-paused - progress saved; resume "
                        "after fixing/adding a server or tomorrow."))
                    capped_out = True
                    self._log(None, email, "", "paused-all-capped",
                              "All SMTP servers capped, disabled or failing, "
                              "or none fits a whole message incl. CC/BCC",
                              **self._log_meta(options, tpl, variant))
                    break
                if ok:
                    last_send_per_server[server["id"]] = time.time()
                    last_send_per_domain[email.rsplit("@", 1)[-1].lower()] = time.time()
                    accepted = recipients_per_message - len(refused or {})
                    refused_note = ""
                    if refused:
                        refused_note = ("Refused by the server (not "
                                        "counted toward the cap): "
                                        + ", ".join(
                                            f"{a} ({v[0]})"
                                            for a, v in refused.items()
                                            if isinstance(v, (tuple, list))
                                            and v))
                    # v1.8 M2: a hard-bounced CC/BCC is auto-suppressed
                    # too — previously only the To refusal was, so a
                    # dead CC was mailed again on every campaign.
                    if refused and options.get("auto_suppress"):
                        _queued = []
                        for _addr, _entry in refused.items():
                            if str(_addr).strip().lower() == email.lower():
                                continue  # the To case is handled below
                            _code = _entry[0] if isinstance(
                                _entry, (tuple, list)) and _entry else None
                            if _code in (550, 551, 553):
                                _addr_l = str(_addr).strip().lower()
                                self._pending_suppress.append(_addr_l)
                                _queued.append(_addr_l)
                        if _queued:
                            refused_note += (" Hard-bounced CC/BCC "
                                           "queued for suppression.")
                    sent += 1
                    sent_since_batch += 1
                    self._mark_progress_sent(camp_name, email)
                    self._log(server, email,
                              personalise(eff_tpl.get("subject", ""), contact),
                              "sent", refused_note,
                              recipient_count=max(1, accepted),
                              **self._log_meta(options, tpl, variant))
                    self.after(0, lambda e=email, s=server: self._say(
                        f"Sent -> {e}  via {s.get('name','')}"))
                    if (batch_size > 0 and batch_pause > 0
                            and sent_since_batch >= batch_size
                            and done < total and not self.send_state["stop"]):
                        self.after(0, lambda: self._say(
                            f"Batch pause: {batch_pause:g}s after "
                            f"{batch_size} sends."))
                        self._flush_save(force=True)
                        self._sleep_interruptible(batch_pause)
                        sent_since_batch = 0
                else:
                    # v2.2 L2: an ambiguous failure is tallied
                    # as uncertain, not as a plain failure — the
                    # finish line and analytics say so, while the
                    # stored log row stays status "failed" (v2.1).
                    uncertain = isinstance(exc, SendPhaseDisconnectError)
                    if uncertain:
                        uncertain_failed += 1
                    else:
                        failed += 1
                    last_send_per_domain[
                        email.rsplit("@", 1)[-1].lower()] = time.time()
                    # v2.1 M1: a disconnect from send_message
                    # itself is ambiguous — the server may already
                    # have accepted the message. Mark it
                    # uncertain, not a plain failure, and say so
                    # in the log, so a resume never blindly
                    # re-mails it (v2.0 M2's duplicate, returned
                    # through the resume path).
                    self._mark_progress_failed(
                        camp_name, email, uncertain=uncertain)
                    log_err = (_uncertain_error_text(exc)
                               if uncertain else err)
                    self._log(server, email, eff_tpl.get("subject", ""),
                              "failed", log_err,
                              **self._log_meta(options, tpl, variant))
                    _refused_code = None
                    _entry = refused_for(email, refused)
                    if _entry is not None and isinstance(
                            _entry, (tuple, list)) and _entry:
                        _refused_code = _entry[0]
                    if options.get("auto_suppress") and (
                            _refused_code in (550, 551, 553)
                            or (exc is not None
                                and _smtp_code(exc) in (550, 551, 553))):
                        self._pending_suppress.append(email.lower())
                    retry_note = f" (after {attempts} attempts)" if attempts > 1 else ""
                    un_note = (" (delivery uncertain)"
                               if isinstance(exc, SendPhaseDisconnectError)
                               else "")
                    self.after(0, lambda e=email, err=err, rn=retry_note,
                               un=un_note:
                               self._say(f"FAILED -> {e}{rn}{un}: {err}"))
                if done % 20 == 0 or done >= total:
                    self.after(0, lambda d=done: (
                        self.progress.config(maximum=total, value=d),
                        self._refresh_servers(), self._refresh_dashboard()))
                else:
                    self.after(0, lambda d=done: self.progress.config(
                        maximum=total, value=d))
                if delay:
                    self._sleep_interruptible(delay)
        except Exception as e:
            self.after(0, lambda e=e: self._say(
                f"Campaign stopped by an internal error: {e} "
                f"Progress is saved; start again to resume."))
        finally:
            for conn in list(conns.values()):
                _close_conn(conn)
            conns.clear()
            completed = (not self.send_state["stop"] and not capped_out
                         and not build_aborted
                         and done >= total and failed == 0
                         # v2.1 M1: skipped-uncertain recipients are
                         # unfinished work — clearing progress here
                         # would lose the only record that their
                         # delivery is uncertain.
                         and uncertain_skipped == 0
                         # v2.2 L2: same for uncertain failures
                         # created on this run.
                         and uncertain_failed == 0)
            if completed:
                self._clear_progress(camp_name)
            self._pending_saves = getattr(self, "_pending_saves", 0) + 1
            self._flush_save(force=True)
            self.send_state["running"] = False
            self.send_state["paused"] = False
            self.after(0, lambda: (
                self._say(f"Finished. Sent: {sent}  Failed: {failed}  "
                          f"Skipped: {skipped}  Resumed (already sent): {resumed}"
                          + (f"  Uncertain (new): "
                             f"{uncertain_failed}" if uncertain_failed
                             else "")
                          + (f"  Uncertain (not retried): "
                             f"{uncertain_skipped}" if uncertain_skipped
                             else "")
                          + ("" if completed else
                             "  Progress kept — start again to resume/retry.")),
                self.refresh_all(),
                self._offer_auto_suppress(),
                self._maybe_auto_resume(capped_out)))

    def _offer_auto_suppress(self):
        pending = sorted(set(getattr(self, "_pending_suppress", [])))
        self._pending_suppress = []
        if not pending:
            return
        if messagebox.askyesno(
                APP_NAME, f"{len(pending)} address(es) hard-bounced "
                "(550/551/553). Add them to the suppression list so "
                "they are never mailed again?"):
            add_suppression(self.store.data, pending,
                            reason="hard bounce", source="auto-suppress")
            self.store.save(); self.refresh_all()

    def _maybe_auto_resume(self, capped_out):
        if capped_out and getattr(self, "_current_auto_resume", False):
            self._auto_resume_campaign = getattr(
                self, "_current_campaign_name", "")
            if self._auto_resume_campaign:
                self._say("Cap-out auto-resume armed: will resume "
                          "when capacity returns (app must stay open).")

    def _log_meta(self, options, tpl, variant=""):
        return dict(campaign=(options or {}).get("campaign_name", ""),
                    campaign_id=(options or {}).get("campaign_id", ""),
                    template=(tpl or {}).get("name", ""),
                    template_id=(tpl or {}).get("id", ""),
                    variant=variant)


    # ---------------- Settings -------------------------------------
    def _settings_tab(self):
        parent = self._scrollable(self.tab_settings)
        settings = self.store.data.get("settings", {})
        form = ttk.Frame(parent); form.pack(fill="x")
        form.columnconfigure(0, minsize=300)
        form.columnconfigure(1, weight=1)
        self._settings_entries = {}
        rows = [
            ("delay_seconds", "Default delay between emails (seconds)"),
            ("footer_text", "Default footer text"),
            ("postal_address", "Postal address (appended to footer)"),
            ("seed_emails", "Seed addresses (comma separated)"),
            ("domain_delay", "Default per-domain delay (seconds)"),
            ("log_retention_days",
             "Log retention days (0 = keep forever; pruned rows are "
             "archived to backups/ first)"),
        ]
        for row, (key, label) in enumerate(rows):
            ttk.Label(form, text=label).grid(
                row=row, column=0, sticky="w", pady=4, padx=(0, 8))
            entry = ttk.Entry(form)
            entry.insert(0, str(settings.get(key, "")))
            entry.grid(row=row, column=1, sticky="ew", pady=4)
            self._settings_entries[key] = entry
        self._settings_vars = {}
        checks = [
            ("skip_blacklist",
             "Skip legacy blacklist entries (the suppression list "
             "is ALWAYS honoured, whatever this says)"),
            ("auto_suppress",
             "Offer auto-suppress of hard bounces by default"),
            ("auto_backup",
             "Automatic rotating backups in backups/ (keep 7)"),
        ]
        row = len(rows)
        for key, label in checks:
            var = tk.BooleanVar(value=bool(settings.get(key, True)))
            self._settings_vars[key] = var
            ttk.Checkbutton(form, text=label, variable=var).grid(
                row=row, column=0, columnspan=2, sticky="w", pady=3)
            row += 1
        ttk.Label(form, text="Theme").grid(
            row=row, column=0, sticky="w", pady=4)
        self._settings_theme = ttk.Combobox(
            form, values=["Light", "Dark"], state="readonly", width=16)
        self._settings_theme.set(settings.get("theme", "Light"))
        self._settings_theme.grid(row=row, column=1, sticky="w", pady=4)
        row += 1
        bar = ttk.Frame(parent); bar.pack(fill="x", pady=10)
        ttk.Button(bar, text="Save settings", style="Primary.TButton",
                   command=self._save_settings).pack(side="left")
        ttk.Button(bar, text="Backup now", command=self._backup_data).pack(
            side="left", padx=6)
        ttk.Button(bar, text="Restore…", command=self._restore_data).pack(
            side="left")
        bar2 = ttk.Frame(parent); bar2.pack(fill="x", pady=(0, 10))
        ttk.Button(bar2, text="Export workspace (zip)…",
                   command=self._export_workspace).pack(side="left")
        ttk.Button(bar2, text="Import workspace (zip)…",
                   command=self._import_workspace).pack(
                       side="left", padx=6)
        ttk.Button(bar2, text="Attachment orphans…",
                   command=self._orphan_attachments_dialog).pack(
                       side="left")
        # Backup restore points (v1.7 B): list the rotating
        # backups/ files so an older data file can be restored
        # without hunting in the folder.
        ttk.Label(parent, text="Backup restore points",
                  style="Heading.TLabel").pack(anchor="w", pady=(8, 2))
        _bk_frame = ttk.Frame(parent); _bk_frame.pack(fill="x")
        self._backup_listbox = tk.Listbox(_bk_frame, height=5)
        _bk_ybar = ttk.Scrollbar(_bk_frame, orient="vertical",
                                 command=self._backup_listbox.yview)
        # v2.9 A: same auto-hide as the dialog listboxes —
        # rotate_backups keeps 7 restore points, so two entries
        # sat below the fold of this 5-row listbox by default.
        self._backup_listbox.configure(
            yscrollcommand=lambda f, l: _autohide_scrollbar(_bk_ybar, f, l))
        self._backup_listbox.grid(row=0, column=0, sticky="nsew")
        _bk_ybar.grid(row=0, column=1, sticky="ns")
        def _initial_bk_bar():
            if _bk_frame.winfo_exists():
                _autohide_scrollbar(
                    _bk_ybar, *self._backup_listbox.yview())
        _bk_frame.after_idle(_initial_bk_bar)
        _bk_frame.rowconfigure(0, weight=1)
        _bk_frame.columnconfigure(0, weight=1)
        _bbar = ttk.Frame(parent); _bbar.pack(fill="x", pady=(4, 10))
        ttk.Button(_bbar, text="Refresh list",
                   command=self._refresh_backups).pack(side="left")
        ttk.Button(_bbar, text="Restore selected backup…",
                   command=self._restore_backup).pack(side="left", padx=6)
        self._refresh_backups()
        self._wrap_label(parent, (
            "Keyboard shortcuts: Ctrl+1…Ctrl+9 switch tabs, F5 "
            "refreshes, Ctrl+T toggles theme, Ctrl+F focuses the "
            "search box on Contacts/Reports. Click any table "
            "heading to sort by that column."), style="Muted.TLabel").pack(
                anchor="w", fill="x", pady=8)
        self._wrap_label(parent, (
            "Privacy by design: no tracking pixels, no open/click "
            "tracking, no IMAP, and no DNS lookups (the DNS "
            "checklist only generates records for you to verify). "
            "Analytics summarise only your local send log."),
            style="Muted.TLabel").pack(
                anchor="w", fill="x")

    def _export_workspace(self):
        if not self._guard_not_sending("export the workspace"):
            return
        if not messagebox.askyesno(
                APP_NAME, "The workspace zip contains your data "
                "(including SMTP passwords) plus attachments/. "
                "Keep it private and never share or upload it."
                "\n\nExport?"):
            return
        self.store.save()
        path = filedialog.asksaveasfilename(
            defaultextension=".zip", filetypes=[("Zip", "*.zip")],
            initialfile=f"mailforge-workspace-{date.today().isoformat()}.zip")
        if not path:
            return
        try:
            count = export_workspace(self.store.data, path)
            messagebox.showinfo(
                APP_NAME, f"Workspace exported ({count} attachment "
                f"file(s)):\n{path}")
        except Exception as e:
            messagebox.showerror(APP_NAME, f"Export failed:\n{e}")

    def _import_workspace(self):
        if not self._guard_not_sending("import a workspace"):
            return
        path = filedialog.askopenfilename(
            filetypes=[("Workspace zip", "*.zip"), ("All", "*.*")])
        if not path:
            return
        if not messagebox.askyesno(
                APP_NAME, "Import this workspace? Current data is "
                "kept as a safety copy first, then replaced; "
                "attachments are extracted alongside."):
            return
        try:
            stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
            safety = DATA_FILE + f".before-restore-{stamp}"
            if os.path.exists(DATA_FILE):
                atomic_copy(DATA_FILE, safety)
            data, count = import_workspace(path, dest_base=BASE_DIR)
            tmp = DATA_FILE + ".restore.tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(data, f, indent=1, ensure_ascii=False,
                          allow_nan=False)
                f.flush(); os.fsync(f.fileno())
            os.replace(tmp, DATA_FILE)
            self._reset_store()  # v1.8 H2: drop the stale progress cache
            prune_safety_copies()  # v1.8 M6: keep only the newest 3
            self._apply_theme(); self.refresh_all()
            messagebox.showinfo(
                APP_NAME, f"Workspace imported ({count} attachment "
                f"file(s)). Safety copy: {safety}")
        except Exception as e:
            messagebox.showerror(
                APP_NAME, f"Import failed; current data kept:\n{e}")

    def _orphan_attachments_dialog(self):
        orphans = find_orphan_attachments(self.store.data)
        dlg = tk.Toplevel(self); dlg.title("Attachment orphans")
        dlg.configure(background=self._palette["bg"])
        ttk.Label(dlg, padding=8, wraplength=640, text=(
            "Files in attachments/ that no saved campaign "
            "references. Deleting them cannot break a saved "
            "campaign.")).pack(anchor="w")
        body_frame = ttk.Frame(dlg)
        body_frame.pack(fill="both", expand=True, padx=8, pady=8)
        body = tk.Text(body_frame, width=78, height=14, wrap="none")
        ybar = ttk.Scrollbar(body_frame, orient="vertical",
                             command=body.yview)
        xbar = ttk.Scrollbar(body_frame, orient="horizontal",
                             command=body.xview)
        # v2.9 A: the blacklist treatment — this body lists full
        # absolute paths, routinely past its 78-char width, and
        # the dialog asks the user to confirm deleting them, so
        # a clipped path with no scroll path was the one place
        # in the app where content was genuinely unreachable.
        body.configure(
            yscrollcommand=lambda f, l: _autohide_scrollbar(ybar, f, l),
            xscrollcommand=lambda f, l: _autohide_scrollbar(xbar, f, l))
        body.grid(row=0, column=0, sticky="nsew")
        ybar.grid(row=0, column=1, sticky="ns")
        xbar.grid(row=1, column=0, sticky="ew")
        def _initial_orphan_bars():
            if body_frame.winfo_exists():
                _autohide_scrollbar(ybar, *body.yview())
                _autohide_scrollbar(xbar, *body.xview())
        body_frame.after_idle(_initial_orphan_bars)
        body_frame.rowconfigure(0, weight=1)
        body_frame.columnconfigure(0, weight=1)
        self._register_text(body)
        body.insert("1.0", "\n".join(orphans)
                    or "No orphaned attachment files.")
        body.config(state="disabled")
        bar = ttk.Frame(dlg); bar.pack(pady=6)
        def delete_orphans():
            if not self._guard_not_sending("delete orphan attachments"):
                return
            if orphans and messagebox.askyesno(
                    APP_NAME, f"Delete {len(orphans)} orphaned "
                    "attachment file(s)?", parent=dlg):
                # v3.0 L1: a partial delete says so — the old
                # plain count hid files that stayed behind.
                # v3.1 L1: it also names the survivors, so the
                # user need not re-scan to learn which file
                # failed (basenames when unique, folder +
                # basename when two share a filename).
                n, failed, failed_paths = delete_orphan_attachments(
                    orphans)
                dlg.destroy()
                if failed:
                    messagebox.showinfo(
                        APP_NAME, f"Deleted {n} of {len(orphans)} "
                        f"orphaned file(s); {failed} could not be "
                        "deleted: "
                        + format_failed_orphan_names(failed_paths))
                else:
                    messagebox.showinfo(
                        APP_NAME, f"Deleted {n} orphaned file(s).")
        ttk.Button(bar, text="Delete orphans", style="Danger.TButton",
                   command=delete_orphans).pack(side="left")
        ttk.Button(bar, text="Close", style="Primary.TButton",
                   command=dlg.destroy).pack(side="left", padx=8)
        self._setup_dialog(dlg)

    def _save_settings(self):
        if not self._guard_not_sending("change settings"):
            return
        settings = self.store.data.setdefault("settings", {})
        try:
            settings["delay_seconds"] = parse_float_field(
                self._settings_entries["delay_seconds"].get(),
                "Default delay", minimum=0, maximum=86400)
            settings["domain_delay"] = parse_float_field(
                self._settings_entries["domain_delay"].get(),
                "Per-domain delay", allow_blank=True, minimum=0) or 0
            settings["log_retention_days"] = parse_int_field(
                self._settings_entries["log_retention_days"].get(),
                "Log retention days", allow_blank=True,
                minimum=0) or 0
        except ValueError as e:
            messagebox.showerror(APP_NAME, str(e)); return
        for key in ("footer_text", "postal_address", "seed_emails"):
            settings[key] = self._settings_entries[key].get().strip()
        for key, var in self._settings_vars.items():
            settings[key] = bool(var.get())
        settings["theme"] = self._settings_theme.get()
        self.store.save()
        self._apply_theme(); self.refresh_all()
        messagebox.showinfo(APP_NAME, "Settings saved.")

    def _typing_in_field(self):
        try:
            widget = self.focus_get()
        except Exception:
            return False
        if widget is None:
            return False
        return widget.winfo_class() in (
            "Entry", "TEntry", "Text", "TCombobox", "TSpinbox",
            "Spinbox")

    def _bind_shortcuts(self):
        tabs = [self.tab_dash, self.tab_smtp, self.tab_contacts,
                self.tab_templates, self.tab_send, self.tab_limits,
                self.tab_black, self.tab_reports, self.tab_settings]
        def guarded(fn):
            def handler(event):
                # Ctrl+T / Ctrl+1..9 / F5 must not fire while the
                # user is typing in a text field (v1.6 M13).
                if self._typing_in_field():
                    return None
                return fn(event)
            return handler
        for i, tab in enumerate(tabs):
            self.bind_all(f"<Control-Key-{i + 1}>",
                          guarded(lambda e, t=tab: self.nb.select(t)))
        self.bind_all("<F5>", guarded(lambda e: self.refresh_all()))
        self.bind_all("<Control-t>",
                      guarded(lambda e: self._toggle_theme()))
        def focus_search(_event):
            current = self.nb.select()
            if current == str(self.tab_contacts):
                self.contact_search.focus_set()
            elif current == str(self.tab_reports):
                self.log_search.focus_set()
        self.bind_all("<Control-f>", guarded(focus_search))

    # ---------------- Send Limits tab ------------------------------
    def _limits_tab(self):
        # v2.1 L1: column widths total 736 (was 1010) so the
        # table fits the 900x600 minimum window without a
        # horizontal scrollbar; Notes stretches to fill.
        frame, tree = self._make_tree(self.tab_limits, [
            ("provider", "Provider", 160, "w", True),
            ("daily", "Daily cap", 96, "e", False),
            ("minute", "Per minute", 84, "e", False),
            ("message", "Per message", 96, "e", False),
            ("notes", "Notes", 300, "w", True)])
        frame.pack(fill="both", expand=True)
        self.limits_tree = tree
        # v2.2 C: long Notes text is clipped in its cell —
        # show the full text as a hover/selection tooltip.
        # v2.3 L3: same helper, width-aware threshold.
        # v2.6 L1: column->key map, one shared tip per tree.
        self._bind_cell_tooltip(tree, {"#5": "notes"})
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
        self.log_search.bind(
            "<KeyRelease>", lambda e: self._debounce(
                "_log_search_job", self._refresh_log))
        frame, self.log_tree = self._make_tree(self.tab_reports, [
            ("time", "Time", 118, "w", False),
            ("server", "Server", 82, "w", True),
            ("email", "Email", 148, "w", True),
            ("subject", "Subject", 128, "w", True),
            ("campaign", "Campaign", 92, "w", True),
            ("variant", "Var", 36, "w", False),
            ("status", "Status", 98, "w", False),
            ("error", "Error", 148, "w", True)])
        frame.pack(fill="both", expand=True)
        # v2.4 L2: the Error column (148 px) clips long text — the
        # uncertain note alone is ~110 chars, so the amber flag's
        # reason was unreadable in-app (only via CSV export).
        # v2.5 L2: the Subject column (128 px) is narrower than
        # Error and the one read first when scanning the log —
        # a personalised subject clips at ~18 chars.
        # v2.6 L1: ONE map for both columns — two separate calls
        # used to show two overlapping tips on selection.
        # v2.6 L3: Email (most real addresses clip at ~21 chars),
        # Server and Campaign complete the sweep.
        self._bind_cell_tooltip(self.log_tree, {
            "#2": "server", "#3": "email", "#4": "subject",
            "#5": "campaign", "#8": "error"})
        self.log_empty = ttk.Label(
            self.tab_reports, style="Muted.TLabel",
            text="No emails logged yet — sent, failed and skipped "
                 "messages will appear here.")
        self.log_empty.pack(anchor="w", pady=(4, 0))
        bar = ttk.Frame(self.tab_reports); bar.pack(fill="x", pady=8)
        self.log_bar = bar
        ttk.Button(bar, text="Refresh", command=self._refresh_log).pack(side="left")
        ttk.Button(bar, text="Export report to CSV (Excel)",
                   style="Primary.TButton",
                   command=self._export_csv).pack(side="left", padx=6)
        ttk.Button(bar, text="Clear log", style="Danger.TButton",
                   command=self._clear_log).pack(side="left")
        ttk.Button(bar, text="Analytics…",
                   command=self._show_analytics).pack(side="left", padx=6)
        self.log_info = ttk.Label(self.tab_reports, text="",
                                  style="Muted.TLabel")
        self.log_info.pack(anchor="w")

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
            tag = log_row_tag(status, r.get("error", "")) or (
                "odd" if i % 2 else "even")
            self.log_tree.insert("", "end", tags=(tag,), values=(
                str(r.get("time", ""))[:16].replace("T", " "),
                r.get("server", ""), r.get("email", ""),
                r.get("subject", ""), r.get("campaign", ""),
                r.get("variant", ""), status, r.get("error", "")))
        if hasattr(self, "log_info"):
            total_rows = len(self.store.data["log"])
            shown_rows = min(len(_rows), 2000)
            self.log_info.config(text=(
                f"Showing {shown_rows} of {len(_rows)} matching "
                f"({total_rows} total)"
                + (" — newest 2,000; search to narrow"
                   if len(_rows) > 2000 else "")))
        if hasattr(self, "log_empty"):
            self.log_empty.pack(anchor="w", pady=(4, 0),
                                  before=getattr(self, "log_bar", None)) \
                if not _rows else self.log_empty.pack_forget()

    def _show_analytics(self):
        """Analytics as a table (v1.6 D): campaign (by stable id,
        current name as label) x variant cross-tab, template,
        server; inclusive date-range filter; seed/test excluded
        unless ticked."""
        dlg = tk.Toplevel(self); dlg.title("Analytics")
        dlg.configure(background=self._palette["bg"])
        ttk.Label(dlg, padding=8, wraplength=760, text=(
            "Local analytics from your send log only — no tracking "
            "pixels, no open/click tracking. Campaigns are grouped "
            "by stable ID, so renames do not split history. "
            "A/B winner judging is manual.")).pack(anchor="w")
        controls = ttk.Frame(dlg); controls.pack(fill="x", padx=8)
        ttk.Label(controls, text="From (YYYY-MM-DD):").pack(side="left")
        from_var = tk.StringVar()
        ttk.Entry(controls, textvariable=from_var, width=12).pack(
            side="left", padx=4)
        ttk.Label(controls, text="To:").pack(side="left")
        to_var = tk.StringVar()
        ttk.Entry(controls, textvariable=to_var, width=12).pack(
            side="left", padx=4)
        seed_var = tk.BooleanVar(value=False)
        ttk.Checkbutton(controls, text="Include seed/test",
                        variable=seed_var).pack(side="left", padx=8)
        frame, tree = self._make_tree(dlg, [
            ("group", "Group", 170, "w", True),
            ("name", "Name", 240, "w", True),
            ("sent", "Sent", 70, "e", False),
            ("failed", "Failed", 70, "e", False),
            ("uncertain", "Uncertain", 80, "e", False),
            ("skipped", "Skipped", 80, "e", False),
            # v2.5 L1: "Other" (paused) per group — same position
            # as the CSV export, after Skipped, before Sent %.
            # Total width 850 (was 780), still fits 900x600.
            ("other", "Other", 70, "e", False),
            ("rate", "Sent %", 70, "e", False)])
        frame.pack(fill="both", expand=True, padx=8, pady=8)
        # v2.6 L3: long campaign names clip in the 240 px Name
        # column, and the dialog had no tooltip binding at all
        # before — same one-tip-per-tree helper as the tabs.
        self._bind_cell_tooltip(tree, {"#2": "name"})
        total_label = ttk.Label(dlg, text="", style="Heading.TLabel")
        total_label.pack(anchor="w", padx=8)
        def refill():
            names = {c.get("id", ""): c.get("name", "")
                     for c in self.store.data.get("campaigns", [])}
            try:
                stats = log_analytics(
                    self.store.data["log"],
                    date_from=from_var.get().strip(),
                    date_to=to_var.get().strip(),
                    include_seed_test=bool(seed_var.get()),
                    campaign_names=names)
            except ValueError as e:
                messagebox.showerror(APP_NAME, str(e))
                return
            tree.delete(*tree.get_children())
            total = stats["total"]
            total_label.config(text=(
                f"Total (recipients, CC/BCC included): "
                f"{total['sent']} sent, {total['failed']} "
                f"failed, {total['uncertain']} uncertain, "
                f"{total['skipped']} skipped, "
                f"{total['other']} other/paused — "
                f"Sent %: {analytics_rate(total)}"))
            # v2.5 L1: rows come from analytics_dialog_rows so
            # the dialog and the CSV export cannot drift apart
            # again (the dialog used to drop the "Other" bucket).
            rows = analytics_dialog_rows(stats)
            for i, row in enumerate(rows):
                tree.insert("", "end", tags=(
                    "odd" if i % 2 else "even",), values=row)
        ttk.Button(controls, text="Apply", style="Primary.TButton",
                   command=refill).pack(side="left", padx=6)
        def export_csv():
            path = filedialog.asksaveasfilename(
                defaultextension=".csv", filetypes=[("CSV", "*.csv")],
                initialfile=f"mailforge-analytics-"
                f"{date.today().isoformat()}.csv")
            if not path:
                return
            names = {c.get("id", ""): c.get("name", "")
                     for c in self.store.data.get("campaigns", [])}
            try:
                stats = log_analytics(
                    self.store.data["log"],
                    date_from=from_var.get().strip(),
                    date_to=to_var.get().strip(),
                    include_seed_test=bool(seed_var.get()),
                    campaign_names=names)
            except ValueError as e:
                messagebox.showerror(APP_NAME, str(e))
                return
            with open(path, "w", newline="", encoding="utf-8") as f:
                w = csv.writer(f)
                # v2.4 L1: the rows carry the honest sent_pct
                # column — the export must not force a hand
                # recompute that drops uncertain again.
                w.writerows(analytics_csv_rows(stats))
            messagebox.showinfo(APP_NAME, f"Analytics saved:\n{path}")
        ttk.Button(controls, text="Export CSV…",
                   command=export_csv).pack(side="left", padx=6)
        refill()
        ttk.Button(dlg, text="Close", style="Primary.TButton",
                   command=dlg.destroy).pack(pady=6)
        self._setup_dialog(dlg)

    def _export_csv(self):
        path = filedialog.asksaveasfilename(
            defaultextension=".csv", filetypes=[("CSV", "*.csv")],
            initialfile=f"mailforge-report-{date.today().isoformat()}.csv")
        if not path:
            return
        with open(path, "w", newline="", encoding="utf-8") as f:
            w = csv.writer(f)
            w.writerow([f"MailForge Pro report - {APP_COPYRIGHT}"])
            w.writerow(["time", "server", "email", "subject", "campaign",
                        "template", "variant", "status", "error"])
            for r in self.store.data["log"]:
                w.writerow([csv_safe_cell(r.get(k, "")) for k in
                            ("time", "server", "email", "subject",
                             "campaign", "template", "variant",
                             "status", "error")])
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
        ("warmup_start_cap", "Warm-up: start cap/day (blank = off)"),
        ("warmup_daily_increase", "Warm-up: increase per day"),
        ("warmup_start", "Warm-up: start date YYYY-MM-DD (blank = today)"),
    ]
    def __init__(self, parent, server=None):
        super().__init__(parent)
        self.title("SMTP server")
        self.result = None
        # Scrollable so the dialog fits a 900x600 window (v1.5 D).
        container = parent._scrollable(self) if parent is not None \
            and hasattr(parent, "_scrollable") else self
        self._container = container
        self.entries = {}
        row = 0
        for key, label in self.FIELDS:
            ttk.Label(container, text=label).grid(row=row, column=0, sticky="w", padx=8, pady=3)
            show = "*" if key == "password" else ""
            e = ttk.Entry(container, width=46, show=show)
            e.grid(row=row, column=1, padx=8, pady=3)
            if server and server.get(key) is not None:
                val = server.get(key)
                if key == "password" and str(val).startswith("DPAPI:"):
                    val = dpapi_decrypt(val) or ""
                e.insert(0, str(val))
            self.entries[key] = e; row += 1
        # Group 3: warn about plain-text storage right where the
        # password is entered, not only in the README.
        ttk.Label(container, wraplength=520, text=(
            "On Windows, passwords are encrypted with Windows DPAPI when "
            "saved. On macOS / Linux they are stored in plain text in "
            "mailforge_data.json — keep that file private, never share it, "
            "and use an App Password, not your main password.")).grid(
                row=row, column=0, columnspan=2, padx=8, pady=4); row += 1
        ttk.Label(container, text="Security").grid(row=row, column=0, sticky="w", padx=8, pady=3)
        self.security = ttk.Combobox(container, values=["STARTTLS", "SSL", "None"],
                                     state="readonly", width=43)
        self.security.set((server or {}).get("security", "STARTTLS"))
        self.security.grid(row=row, column=1, padx=8, pady=3); row += 1
        # Group 4: explicit provider / tier picker. "Auto-detect" is
        # the default; picking a tier fills its official cap, so a
        # Google Workspace account on smtp.gmail.com can be 2,000/day
        # instead of Gmail free's 500/day.
        ttk.Label(container, text="Provider / tier (explicit)").grid(row=row, column=0, sticky="w", padx=8, pady=3)
        self.provider_var = tk.StringVar(value="Auto-detect")
        self.provider_box = ttk.Combobox(
            container, textvariable=self.provider_var,
            values=["Auto-detect"] + [p["name"] for p in PROVIDERS],
            state="readonly", width=43)
        self.provider_box.grid(row=row, column=1, padx=8, pady=3); row += 1
        self.provider_box.bind("<<ComboboxSelected>>",
                               lambda e: self._on_provider_pick())
        self._orig_active = (server or {}).get("active", True)
        self._orig_password = (server or {}).get("password", "") or ""
        self._provider_manual = False
        # A2: remember the caps the CURRENT provider auto-filled, so
        # editing host Gmail->Outlook refills 500 -> 10,000 instead
        # of keeping the stale cap as if the user had typed it.
        _cur = next((x for x in PROVIDERS
                     if x["name"] == (server or {}).get("provider")), None)
        self._auto_caps = {}
        if _cur is not None:
            self._auto_caps = {
                "daily_limit": "" if _cur["daily"] is None else str(_cur["daily"]),
                "per_minute": "" if _cur["per_minute"] is None else str(_cur["per_minute"])}
            self._monthly_limit = _cur.get("monthly")
        self._last_host = self.entries["host"].get().strip().lower()
        self._provider = (server or {}).get("provider", "Custom / Own server")
        if self._provider in [p["name"] for p in PROVIDERS]:
            self.provider_var.set(self._provider)
            # Not "manual": changing the host re-detects and refills
            # caps (T14); an explicit picker choice sets manual.
        self.provider_label = ttk.Label(container, text="")
        self.provider_label.grid(row=row, column=0, columnspan=2, padx=8, pady=4); row += 1
        self.entries["host"].bind("<FocusOut>", lambda e: self._autodetect())
        self.entries["username"].bind("<FocusOut>", lambda e: self._autodetect())
        if not server:
            self.entries["port"].insert(0, "587")
        bar = ttk.Frame(container); bar.grid(row=row, column=0, columnspan=2, pady=10)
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
        try:
            _port = parse_int_field(self.entries["port"].get(), "Port",
                                    minimum=1, maximum=65535)
            _daily = parse_int_field(self.entries["daily_limit"].get(),
                                     "Daily limit", allow_blank=True,
                                     minimum=0)
            _pm = parse_int_field(self.entries["per_minute"].get(),
                                  "Per-minute limit", allow_blank=True,
                                  minimum=0)
            _warm_cap = parse_int_field(
                self.entries["warmup_start_cap"].get(),
                "Warm-up start cap", allow_blank=True, minimum=1)
            _warm_inc = parse_int_field(
                self.entries["warmup_daily_increase"].get(),
                "Warm-up daily increase", allow_blank=True,
                minimum=0) or 0
            _warm_start = self.entries["warmup_start"].get().strip()
            if _warm_cap and not _warm_start:
                _warm_start = date.today().isoformat()
            if _warm_start:
                date.fromisoformat(_warm_start)  # validate
        except ValueError as e:
            messagebox.showerror(APP_NAME, str(e), parent=self)
            return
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
            host=host, port=_port,
            username=username,
            password=password,
            from_email=from_email,
            from_name=self.entries["from_name"].get().strip(),
            daily_limit=_daily, per_minute=_pm,
            warmup_start_cap=_warm_cap,
            warmup_daily_increase=_warm_inc,
            warmup_start=_warm_start,
            monthly_limit=getattr(self, "_monthly_limit", None),
            security=security,
            active=getattr(self, "_orig_active", True),
            allow_plain_login=allow_plain,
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
        # v2.8 A: same auto-hide as _make_tree — the default body
        # is five lines in a 16-line Text, so the dead track was
        # the normal state of the editor too.
        self.body.configure(
            yscrollcommand=lambda f, l: _autohide_scrollbar(ybar, f, l))
        self.body.grid(row=0, column=0, sticky="nsew")
        ybar.grid(row=0, column=1, sticky="ns")
        def _initial_editor_bar():
            if body_frame.winfo_exists():
                _autohide_scrollbar(ybar, *self.body.yview())
        body_frame.after_idle(_initial_editor_bar)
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
