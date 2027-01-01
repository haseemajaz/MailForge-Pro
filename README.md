# MailForge Pro

**A desktop email campaign manager that sends through your own SMTP servers — and enforces each provider's official sending limits.**

MailForge Pro v3.2.0 by **Tetra Technology** is a single-file Python desktop app (Tkinter, standard library only — no pip installs). Add the SMTP servers you own, import your contact lists, personalise templates, and run campaigns with rotation, daily-cap enforcement, pause/resume, and a full send log.

> **Copyright © 2026 Tetra Technology.** Licensed under the [Apache License 2.0](LICENSE) — free to use, copy, modify, and distribute under its terms.

![MailForge Pro dashboard — daily capacity and at-a-glance stats](screenshot.png)

## Highlights

- **Your own SMTP servers, unlimited** — add as many as you own, with rotation, a connection tester, and a live test-email sender.
- **Official limits enforced** — provider auto-detection fills in the official daily cap, per-minute cap, and max recipients per message (15 provider tiers in [SEND-LIMITS.txt](SEND-LIMITS.txt)). A capped server is skipped, sending rotates to the next server, and a campaign auto-pauses when the whole pool is capped.
- **Contact lists** — TXT/CSV import, de-duplication, validation, contact editing with tags, tag segments, list merge/export, and country / domain (TLD) filtering, with debounced search.
- **Suppression centre** — suppress addresses or whole domains (`@example.com`, including subdomains), import/export with reason + source, optional auto-suppress offer for hard bounces (550/551/553). Suppression is **always honoured**, whatever the legacy blacklist setting says.
- **Templates** — personalisation with `{name}`, `{email}`, `{company}`, `{city}`, `{country}`, any CSV column, and fallbacks like `{name:friend}`; plain-text or HTML; spintax `{Hello|Hi|Hey}`; duplicate/import/export; preview for any contact.
- **Campaigns** — save/clone/rename, preflight checklist (advisory heuristics, no fake spam score; placeholder scan across all contacts, encoded attachment size, consent and From-alignment checks), footer/postal-address block, seed-list tests, scheduling + send window + cap-out auto-resume while the app stays open (a schedule is only consumed after successful validation/start), attachments (copied to `attachments/` under a full-hash folder with recipient-clean filenames, warn >5 MB encoded, refuse >20 MB), deterministic A/B subject split judged manually, CC/BCC counting per recipient toward caps, dry-run simulation (no SMTP connection), warm-up ramps, per-recipient-domain throttling, server enable/disable with health history and 3-strike auto-disable, pause / resume / stop, Reply-To + List-Unsubscribe on every message.
- **Deliverability checklist** — guided SPF/DKIM/DMARC records generated for your From domain with provider documentation links. The app performs **no DNS lookups**; you verify/publish the records at your DNS host.
- **Consent records** — consent source/date per contact (CSV import, edit, export), with a preflight warning when missing.
- **Reports** — searchable send log with campaign/template/variant/server attribution, local analytics as a table (campaign by stable ID × variant cross-tab, date-range filter, seed/test excluded by default), colour-coded status, formula-safe CSV export, optional log retention with atomic archive-before-prune.
- **Settings tab, sorting, shortcuts** — click table headings to sort; Ctrl+1…9 tabs, F5 refresh, Ctrl+T theme, Ctrl+F search. Automatic rotating backups in `backups/` (keep 7).
- **Light and dark themes** — complete palettes for both, scrollbars everywhere, empty-state guidance, and state-aware buttons.
- **Local data, backup/restore** — everything lives in `mailforge_data.json` next to the app; Dashboard buttons back it up and restore it with a safety copy first. Settings adds full-workspace zip export/import (data + `attachments/` together) and an attachment-orphan cleanup dialog. Backups are atomic (0600 on POSIX) and rotation only deletes files MailForge itself created.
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

- **Version 3.2.0** (2 Jan 2027) — see [CHANGELOG-v3.2.txt](CHANGELOG-v3.2.txt); earlier history in [CHANGELOG-v3.1.txt](CHANGELOG-v3.1.txt), [CHANGELOG-v3.0.txt](CHANGELOG-v3.0.txt), [CHANGELOG-v2.9.txt](CHANGELOG-v2.9.txt), [CHANGELOG-v2.8.txt](CHANGELOG-v2.8.txt), [CHANGELOG-v2.7.txt](CHANGELOG-v2.7.txt), [CHANGELOG-v2.6.txt](CHANGELOG-v2.6.txt), [CHANGELOG-v2.5.txt](CHANGELOG-v2.5.txt), [CHANGELOG-v2.4.txt](CHANGELOG-v2.4.txt), [CHANGELOG-v2.3.txt](CHANGELOG-v2.3.txt), [CHANGELOG-v2.2.txt](CHANGELOG-v2.2.txt), [CHANGELOG-v2.1.txt](CHANGELOG-v2.1.txt), [CHANGELOG-v2.0.txt](CHANGELOG-v2.0.txt), [CHANGELOG-v1.9.txt](CHANGELOG-v1.9.txt), [CHANGELOG-v1.8.txt](CHANGELOG-v1.8.txt), [CHANGELOG-v1.7.txt](CHANGELOG-v1.7.txt), [CHANGELOG-v1.6.txt](CHANGELOG-v1.6.txt), [CHANGELOG-v1.5.txt](CHANGELOG-v1.5.txt), [CHANGELOG-v1.4.txt](CHANGELOG-v1.4.txt) and [CHANGELOG-v1.3.txt](CHANGELOG-v1.3.txt). 158 unit tests plus ruff (bug-catching subsets) and GUI smoke tests with tab/dialog assertions run in CI on Ubuntu/Windows/macOS × Python 3.9/3.12/3.13/3.14, including on tag pushes. Data schema stays v3; v3.1 data loads unchanged. The feature surface is declared converged — future cycles only on user demand, provider-limit changes, or Windows-acceptance findings.
- Single file, 8,442 lines, Python standard library only. Release zips are built by one deterministic script, `tools/package_release.py` (same script the tag workflow runs).
- Not yet verified on a real Windows PC in this build: a live SMTP send and the DPAPI encrypt/decrypt round-trip. Run the one-page checklist in [WINDOWS-ACCEPTANCE.md](WINDOWS-ACCEPTANCE.md) — test connection, a test email to yourself, and check saved passwords in `mailforge_data.json` start with `DPAPI:` — before any large campaign.

## Licence

Apache License 2.0 — Copyright © 2026 Tetra Technology. See [LICENSE](LICENSE) and [NOTICE](NOTICE). Originally packaged as proprietary software; relicensed to Apache-2.0 by the owner for this public release on 11 Dec 2026.
