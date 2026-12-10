MailForge Pro by Tetra Technology
Copyright (c) 2026 Tetra Technology. Licensed under the Apache License, Version 2.0.

MailForge Pro for PC — First-Run Guide
================================================
File: mailforge-pro.py (Python desktop app, real SMTP sending)
This is the PC version. The earlier web version only SIMULATED sending —
do not use it for real mail, and do not paste a real password into it.

1) Put the file in its own folder first
   e.g. Documents\MailForge Pro\mailforge-pro.py
   Your servers, lists and logs save in mailforge_data.json next to it.
   Keep that file private — it stores your SMTP password in plain text.
   Never share or upload mailforge_data.json.

2) Check Python is installed (Windows)
   Press Win + R, type cmd, press Enter, then run:
       py --version
   You need Python 3.9 or newer. If you see "'py' is not recognized",
   install Python from python.org (the python.org installer, not the
   Microsoft Store one). During install, tick "Add Python to PATH".
   The python.org installer includes Tkinter, which this app needs.
   No extra installs are needed — the app uses the standard library only.

3) Run it
       py mailforge-pro.py
   or double-click the .py file once Python is installed.

4) Gmail — get an App Password FIRST (your normal password will fail)
   An App Password only exists if 2-Step Verification is ON.
   a. Google Account > Security > turn ON 2-Step Verification.
   b. Same Security page > App passwords (under 2-Step Verification).
      If you cannot see it, 2-Step Verification is not on yet, or you
      are on a work/school account or Advanced Protection.
   c. Create one (name it e.g. "MailForge Pro PC"), copy the 16-character code
      shown once, and paste it — without spaces — as the password.
   Source: https://support.google.com/mail/answer/185833

5) Add your server in the app, then test BEFORE any campaign
   SMTP Servers tab > Add server:
     Gmail: host smtp.gmail.com, port 587, security STARTTLS,
            username = your full Gmail address,
            password = the 16-character App Password.
     The app auto-detects the provider and fills the official cap
     (Gmail free: 500/day). Click "Detect provider" if it is blank.
   Then: Test connection (this really logs in now) and
   Send test email to yourself. Only then import a list and send.

6) If it fails
   - "'py' is not recognized" / nothing happens on double-click:
     Python is not installed, or not on PATH — see step 2.
   - "535" / authentication failed: wrong password — for Gmail use the
     App Password, not your normal password; check for extra spaces.
   - "Connection timed out" / cannot connect: check host/port and
     your internet/firewall; Gmail is smtp.gmail.com:587 STARTTLS.
   - App opens but a campaign sends nothing: check the Reports tab
     for the exact error, and that the server has not hit its daily cap.

7) Limits are real
   The app enforces your provider's official daily cap per server,
   rotates to the next server, and pauses when the whole pool is capped.
   Gmail free is 500/day; Outlook/Microsoft 365 is 10,000 recipients/day
   and 30 messages/minute. See the Send Limits tab in the app.

If you pasted a real Gmail/Outlook App Password into the earlier
web (simulation) version, revoke that password in your Google/Microsoft
account and create a fresh one for this PC app.
