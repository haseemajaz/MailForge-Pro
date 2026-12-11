## What changed

## Why

## Checks

- [ ] `python -m unittest discover -s tests` green (mock SMTP only, no real email)
- [ ] `python -m ruff check mailforge-pro.py tests/` clean
- [ ] GUI checked at 900×600, light + dark (if UI changed)
- [ ] Previous version's data still loads (if schema/data changed)
- [ ] Changelog updated (if user-visible)
- [ ] No tracking / IMAP / DNS lookup / cap-evasion surface added
