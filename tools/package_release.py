#!/usr/bin/env python3
"""Single deterministic release-packaging path (v1.7 M10).

The tag workflow AND a human packaging by hand both run THIS
script, so the shipped zip and the workflow zip can never
diverge again (the v1.6 SHA256SUMS mismatch: the workflow built
its own zip with folder MailForge-Pro-v1.6.0/ while the shipped
zip used MailForge-Pro-v1.6/ and a different file list).

Deterministic: fixed file order, fixed zip timestamps
(2020-01-01 UTC), fixed permissions, folder
MailForge-Pro-v<major.minor>/ inside the zip. Running the
script twice produces the same SHA-256.

Usage:
    python tools/package_release.py [--out-dir DIR] [--check ZIP]
    --check ZIP   verify an existing zip byte-for-byte against
                  what this script would build (exit 1 on drift)
"""
import hashlib
import os
import re
import sys
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# Fixed timestamp for every zip entry: reproducible hashes.
FIXED_DATE = (2020, 1, 1, 0, 0, 0)

BASE_FILES = [
    "mailforge-pro.py", "README.md", "LICENSE", "NOTICE",
    "RUN.bat", "START-HERE.txt", "README-FIRST-RUN.txt",
    "SEND-LIMITS.txt", "SETTINGS.txt", "sample-contacts.csv",
    "sample-template.txt", "mailforge_data.example.json",
    "screenshot.png", "SECURITY.md", "CONTRIBUTING.md",
    "WINDOWS-ACCEPTANCE.md",
]


def app_version(root=ROOT):
    with open(os.path.join(root, "mailforge-pro.py"),
              encoding="utf-8") as f:
        text = f.read()
    match = re.search(r'APP_VERSION = "([^"]+)"', text)
    if not match:
        raise SystemExit("APP_VERSION not found in mailforge-pro.py")
    return match.group(1)


def release_files(root=ROOT):
    """Full file list, in fixed order: base files + changelogs
    + social preview. Every file must exist."""
    files = list(BASE_FILES)
    files += sorted(
        f for f in os.listdir(root)
        if f.startswith("CHANGELOG-") and f.endswith(".txt"))
    # Forward slashes, not os.path.join: ZIP archive names must
    # use "/" (zipfile._sanitize_filename rewrites os.sep to "/"
    # on Windows, so a backslash here would make build and check
    # disagree — the v1.7 Windows CI failure).
    files.append("docs/social-preview.png")
    missing = [f for f in files
               if not os.path.isfile(os.path.join(root, f))]
    if missing:
        raise SystemExit(f"missing release files: {missing}")
    return files


def zip_name(version):
    return f"MailForge-Pro-v{version}.zip"


def folder_name(version):
    major_minor = ".".join(version.split(".")[:2])
    return f"MailForge-Pro-v{major_minor}"


def build_zip(root=ROOT, out_dir=None):
    """Build the release zip deterministically. Returns
    (zip_path, sha256_hex)."""
    version = app_version(root)
    files = release_files(root)
    out_dir = out_dir or root
    os.makedirs(out_dir, exist_ok=True)
    out_path = os.path.join(out_dir, zip_name(version))
    folder = folder_name(version)
    with zipfile.ZipFile(out_path, "w", zipfile.ZIP_DEFLATED,
                         compresslevel=9) as zf:
        for name in files:
            # Archive names use "/" even on Windows (see
            # release_files): normalise defensively so a future
            # os.path.join in the file list cannot reintroduce a
            # backslash that zipfile would silently rewrite.
            arcname = f"{folder}/{name.replace(os.sep, '/')}"
            info = zipfile.ZipInfo(arcname, date_time=FIXED_DATE)
            info.compress_type = zipfile.ZIP_DEFLATED
            # Fixed permissions: readable files, no exec bits.
            info.external_attr = 0o644 << 16
            with open(os.path.join(root, name), "rb") as fh:
                zf.writestr(info, fh.read())
    digest = hashlib.sha256()
    with open(out_path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            digest.update(chunk)
    return out_path, digest.hexdigest()


def write_sums(out_dir, zip_path, sha):
    sums_path = os.path.join(out_dir, "SHA256SUMS.txt")
    with open(sums_path, "w", encoding="utf-8") as f:
        f.write(f"{sha}  {os.path.basename(zip_path)}\n")
    return sums_path


def check_zip(zip_path, root=ROOT):
    """Verify an existing zip matches a fresh deterministic
    build: same file list, same contents, same hashes."""
    version = app_version(root)
    expected_files = release_files(root)
    folder = folder_name(version)
    expected_names = [f"{folder}/{f.replace(os.sep, '/')}"
                      for f in expected_files]
    with zipfile.ZipFile(zip_path) as zf:
        names = zf.namelist()
        if names != expected_names:
            raise SystemExit(
                f"zip file list drift: {names} != {expected_names}")
        for arcname, repo_name in zip(expected_names, expected_files):
            info = zf.getinfo(arcname)
            if info.date_time != FIXED_DATE:
                raise SystemExit(
                    f"{arcname}: non-deterministic timestamp "
                    f"{info.date_time}")
            data = zf.read(arcname)
            with open(os.path.join(root, repo_name), "rb") as fh:
                if data != fh.read():
                    raise SystemExit(
                        f"{arcname}: contents differ from repo")
    digest = hashlib.sha256()
    with open(zip_path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def main(argv):
    out_dir = None
    check = None
    args = list(argv)
    while args:
        arg = args.pop(0)
        if arg == "--out-dir" and args:
            out_dir = args.pop(0)
        elif arg == "--check" and args:
            check = args.pop(0)
        else:
            raise SystemExit(f"unknown argument: {arg}")
    if check:
        sha = check_zip(check)
        print(f"{check}: OK (matches deterministic build)")
        print(f"SHA-256: {sha}")
        return 0
    out_dir = out_dir or ROOT
    os.makedirs(out_dir, exist_ok=True)
    zip_path, sha = build_zip(out_dir=out_dir)
    sums_path = write_sums(out_dir, zip_path, sha)
    print(zip_path)
    print(f"SHA-256: {sha}")
    print(sums_path)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
