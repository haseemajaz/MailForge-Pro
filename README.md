# MailForge Pro

**A desktop email campaign manager that sends through your own SMTP servers — and enforces each provider's official sending limits.**

MailForge Pro v1.4.0 by **Tetra Technology** is a single-file Python desktop app (Tkinter, standard library only — no pip installs). Add the SMTP servers you own, import your contact lists, personalise templates, and run campaigns with rotation, daily-cap enforcement, pause/resume, and a full send log.

> **Copyright © 2026 Tetra Technology.** Licensed under the [Apache License 2.0](LICENSE) — free to use, copy, modify, and distribute under its terms.

![MailForge Pro dashboard — daily capacity and at-a-glance stats](screenshot.png)

## Highlights

- **Your own SMTP servers, unlimited** — add as many as you own, with rotation, a connection tester, and a live test-email sender.
- **Official limits enforced** — provider auto-detection fills in the official daily cap, per-minute cap, and max recipients per message (15 provider tiers in [SEND-LIMITS.txt](SEND-LIMITS.txt)). A capped server is skipped, sending rotates to the next server, and a campaign auto-pauses when the whole pool is capped.
- **Contact lists** — TXT/CSV import, de-duplication, validation, blacklist suppression, and country / domain (TLD) filtering, with search.
- **Templates** — personalisation with `{name}`, `{email}`, `{company}`, `{city}`, `{country}`, or any CSV column; plain-text or HTML; spintax `{Hello|Hi|Hey}`; unknown-placeholder warnings so typos like `{nmae}` don't silently disappear.
- **Campaigns** — multiple saved campaigns, custom delay, batch pause, live progress, pause / resume / stop, and Reply-To + List-Unsubscribe headers on every message.
- **Reports** — searchable send log with colour-coded status and formula-safe CSV export (opens in Excel).
- **Light and dark themes** — complete palettes for both, scrollbars everywhere, empty-state guidance, and state-aware buttons.
- **Local data, backup/restore** — everything lives in `mailforge_data.json` next to the app; Dashboard buttons back it up and restore it with a safety copy first.
- **Password protection on Windows** — SMTP passwords are encrypted with Windows DPAPI on save. On macOS/Linux they are stored in plain text, so keep the data file private (see [SETTINGS.txt](SETTINGS.txt)).

## Quick start (Windows)

1. Unzip the release into its own folder, e.g. `Documents\MailForge\` — don't run the app from inside the zip.
2. Check Python: press `Win+R`, type `cmd`, run `py --version`. You need **Python 3.9+** from [python.org](https://www.python.org/downloads/) with "Add Python to PATH" ticked (not the Microsoft Store version — the python.org installer includes Tkinter).
3. Double-click `RUN.bat`, or run:

   ```bat
   py mailforge-pro.py
   ```

4. Follow the Dashboard first-run checklist: **Add a server → Test connection → Send test email to yourself.** Only then import a list and start a campaign.
5. For Gmail / Outlook, use an **App Password**, not your normal password — [README-FIRST-RUN.txt](README-FIRST-RUN.txt) walks through it step by step.

On macOS/Linux: `python3 mailforge-pro.py` (Python 3.9+ with Tkinter).

Sample files to test with: [sample-contacts.csv](sample-contacts.csv) (fictional people) and [sample-template.txt](sample-template.txt). [mailforge_data.example.json](mailforge_data.example.json) shows the shape of the data file the app creates — example only, never put a real password in a shared copy.

## Security notes

- `mailforge_data.json` holds your servers, lists, templates, campaigns, blacklist, and send log. **Never share or upload it.** On Windows its SMTP passwords are DPAPI-encrypted for your Windows user account; elsewhere they are plain text.
- Prefer App Passwords (Gmail / Outlook) over your main account password, and revoke any App Password you ever pasted into a web/simulation tool.
- Moving from the old Atlas version: put `mailforge-pro.py` next to your old `atlas_data.json` and it is loaded once and saved as `mailforge_data.json`; the old file is kept.

## Responsible use

MailForge Pro enforces provider caps, blacklist suppression, and List-Unsubscribe headers, but it cannot make an unwanted email wanted. Send only to people who agreed to hear from you, honour unsubscribes, and follow your provider's official limits and anti-spam rules — Tetra Technology is not responsible for emails you send or for a provider blocking an account that breaks its rules.

## Status and honest limits

- **Version 1.4.0** (11 Dec 2026) — see [CHANGELOG-v1.4.txt](CHANGELOG-v1.4.txt); earlier history in [CHANGELOG-v1.3.txt](CHANGELOG-v1.3.txt). 36 unit tests run in CI on Ubuntu/Windows × Python 3.9/3.12.
- Single file, 2,878 lines, Python standard library only.
- Not yet verified on a real Windows PC in this build: a live SMTP send and the DPAPI encrypt/decrypt round-trip. Test both — test connection, a test email to yourself, and check saved passwords in `mailforge_data.json` start with `DPAPI:` — before any large campaign.

## Licence

Apache License 2.0 — Copyright © 2026 Tetra Technology. See [LICENSE](LICENSE) and [NOTICE](NOTICE). Originally packaged as proprietary software; relicensed to Apache-2.0 by the owner for this public release on 11 Dec 2026.
