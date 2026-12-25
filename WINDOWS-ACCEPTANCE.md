# MailForge Pro — Windows Acceptance Checklist

One page. Run on a real Windows PC (Windows 10/11, Python 3.9+ with
Tkinter, or the release zip). Live SMTP send and DPAPI password
encryption have been "unverified" for seventeen releases — this checklist
is the highest-value remaining item. Record the result below and
keep the filled copy with the release notes.

## 1. First run
- [ ] Unzip `MailForge-Pro-v3.0.0.zip`, double-click `RUN.bat` (or
      `python mailforge-pro.py`). The window opens, 9 tabs, no errors.
- [ ] Dashboard shows the 3-step first-run guide.
- [ ] `mailforge_data.json` is created next to the app (not in the zip).

## 2. SMTP server + live send
- [ ] Add your SMTP server (Gmail App Password / Outlook / your own).
      Use an App Password, never your normal account password.
- [ ] "Test connection" succeeds.
- [ ] "Send test email" to your own mailbox arrives (check inbox +
      spam folder). Note the provider + result: _______________
- [ ] Send a 3-contact seed test from Campaigns; all 3 arrive with
      the footer + attachment intact.

## 3. DPAPI password round-trip (Windows only)
- [ ] Close the app, reopen it — the saved server password still
      works (test connection again). Passwords are DPAPI-encrypted
      on save; on macOS/Linux they are stored in plain text.

## 4. Campaign (small, real)
- [ ] Import `sample-contacts.csv` (or your own 3-address list you
      control), pick the sample template, dry-run first — the
      simulation matches what then happens.
- [ ] Send to your own addresses; check the log shows "sent",
      Reports analytics counts recipients, and resume progress
      survives closing + reopening the app mid-campaign (Stop,
      close, reopen, Resume).

## 5. Data safety
- [ ] Settings > "Backup now" creates a file in `backups/`;
      "Restore selected backup" restores it (current data is kept
      as a safety copy first).
- [ ] Export workspace (zip) then import it into a different folder
      — attachments still attach (paths are relative now).

## 6. Visual
- [ ] Light theme readable; switch to Dark (Ctrl+T) — every tab
      readable; switch back — light fully resets.
- [ ] Window fits at 1280×820 and at 900×600 (scrollbars appear,
      nothing is cut off).

## Result
- Date: _______________  Windows version: _______________
- Python version: _______________  Tester: _______________
- Pass / fail (notes): ___________________________________________
- If anything failed, paste the exact error + the steps here:
  _______________________________________________________________
