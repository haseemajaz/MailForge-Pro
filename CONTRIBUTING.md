# Contributing to MailForge Pro

MailForge Pro by Tetra Technology is a single-file Python 3.9+
Tkinter app, standard library only — no pip installs, ever.

## Ground rules

- **Stdlib only, Python 3.9+ syntax.** No new dependencies.
- **Never send real email in tests.** Mock SMTP (`smtplib` fakes),
  as the existing tests do.
- **Safety gates stay:** provider caps are enforced, the
  suppression list is always honoured, and there is no tracking,
  no IMAP, and no DNS lookup code. Features that evade caps or
  mail non-consenting recipients will not be merged.
- Data schema changes must load the previous version's data and
  ship with a migration test.

## Running the checks

```bash
python -m py_compile mailforge-pro.py
python -m unittest discover -s tests -v
python -m ruff check mailforge-pro.py tests/   # if ruff installed
xvfb-run -a python3 tests/gui_smoke.py         # Linux GUI smoke
```

CI runs Ubuntu/Windows × Python 3.9/3.12/3.13 (+3.14 on Ubuntu),
ruff (bug-catching subsets in `pyproject.toml`), and GUI smoke on
both Ubuntu (xvfb) and Windows.

## Pull requests

Keep changes focused, add a regression test per bug fix, update
the changelog for user-visible changes, and fill in the PR
template. GUI changes should be checked at 900×600 in both light
and dark themes.
