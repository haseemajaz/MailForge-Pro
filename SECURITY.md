# Security Policy

MailForge Pro by Tetra Technology is a local desktop app: it sends
through **your own** SMTP servers and stores everything locally in
`mailforge_data.json` next to the app.

## Reporting a vulnerability

Please use GitHub's private vulnerability reporting on this
repository (Security tab → Report a vulnerability) rather than a
public issue. Do not include real SMTP passwords, App Passwords,
contact lists, or your `mailforge_data.json` in any report.

## Handling your data

- `mailforge_data.json`, backups, and workspace zip exports contain
  your SMTP servers and passwords. On Windows, passwords are
  encrypted with Windows DPAPI for your Windows user account; on
  macOS/Linux they are stored in plain text. **Never share or
  upload these files.**
- Prefer provider App Passwords over your main account password,
  and revoke any App Password you ever pasted into a web or
  simulation tool.
- Security `None` sends your password unencrypted; the app refuses
  plain login unless you explicitly confirm it per server. Use
  STARTTLS (587) or SSL (465) wherever your provider supports it.

## Supported versions

Only the latest release is supported. The app enforces providers'
official send limits and always honours the suppression list;
using it to evade provider caps or to mail people who did not
agree to hear from you is out of scope and unsupported.
