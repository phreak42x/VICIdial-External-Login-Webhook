#!/usr/bin/env python3

import argparse
import hashlib
import io
from pathlib import Path
import zipfile


ROOT = Path(__file__).resolve().parent.parent
VERSION = (ROOT / "VERSION").read_text(encoding="utf-8").strip()
ARCHIVE_STEM = f"vicidial-external-login-webhook-v{VERSION}"
ARCHIVE_ROOT = f"vicidial-external-login-webhook-{VERSION}"
DIST = ROOT / "dist"
ARCHIVE_PATH = DIST / f"{ARCHIVE_STEM}.zip"
CHECKSUM_PATH = DIST / f"{ARCHIVE_STEM}.zip.sha256"

ROOT_FILES = {
    ".gitattributes",
    ".gitignore",
    "CHANGELOG.md",
    "CONTRIBUTING.md",
    "LICENSE",
    "NOTICE.md",
    "README.md",
    "SECURITY.md",
    "VERSION",
}
INCLUDED_DIRECTORIES = {".github", "docs", "examples", "patches", "scripts", "sql", "src", "tests"}
SKIPPED_PARTS = {".git", "dist", "__pycache__"}


def release_files():
    files = []
    for path in ROOT.rglob("*"):
        if not path.is_file() or path.is_symlink():
            continue
        relative = path.relative_to(ROOT)
        if any(part in SKIPPED_PARTS for part in relative.parts):
            continue
        if len(relative.parts) == 1:
            if relative.as_posix() in ROOT_FILES:
                files.append(relative)
        elif relative.parts[0] in INCLUDED_DIRECTORIES:
            files.append(relative)
    return sorted(files, key=lambda item: item.as_posix())


def zip_info(name):
    info = zipfile.ZipInfo(name, date_time=(2026, 1, 1, 0, 0, 0))
    info.compress_type = zipfile.ZIP_DEFLATED
    info.create_system = 3
    info.external_attr = 0o100644 << 16
    return info


def build_bytes():
    files = release_files()
    manifest_lines = []
    payloads = []
    for relative in files:
        data = (ROOT / relative).read_bytes()
        payloads.append((relative.as_posix(), data))
        manifest_lines.append(f"{hashlib.sha256(data).hexdigest()}  {relative.as_posix()}")
    manifest = ("\n".join(manifest_lines) + "\n").encode("utf-8")

    output = io.BytesIO()
    with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as archive:
        for relative, data in payloads:
            archive.writestr(zip_info(f"{ARCHIVE_ROOT}/{relative}"), data)
        archive.writestr(zip_info(f"{ARCHIVE_ROOT}/MANIFEST.sha256"), manifest)
    return output.getvalue(), len(files)


def main():
    parser = argparse.ArgumentParser(description="Build the deterministic public release ZIP.")
    parser.add_argument("--check", action="store_true", help="verify the existing archive is current and reproducible")
    args = parser.parse_args()

    first, file_count = build_bytes()
    second, _ = build_bytes()
    if first != second:
        raise SystemExit("FAIL: two in-memory builds differed")

    digest = hashlib.sha256(first).hexdigest()
    checksum_line = f"{digest}  {ARCHIVE_PATH.name}\n"

    if args.check:
        if not ARCHIVE_PATH.is_file() or not CHECKSUM_PATH.is_file():
            raise SystemExit("FAIL: build the release before running --check")
        if ARCHIVE_PATH.read_bytes() != first:
            raise SystemExit("FAIL: existing release archive is stale or non-deterministic")
        if CHECKSUM_PATH.read_text(encoding="utf-8") != checksum_line:
            raise SystemExit("FAIL: release checksum file is stale")
        print(f"PASS: reproducible {ARCHIVE_PATH.name} ({file_count} source files, sha256 {digest})")
        return

    DIST.mkdir(exist_ok=True)
    ARCHIVE_PATH.write_bytes(first)
    CHECKSUM_PATH.write_text(checksum_line, encoding="utf-8", newline="\n")
    print(f"BUILT: {ARCHIVE_PATH.name} ({file_count} source files, sha256 {digest})")


if __name__ == "__main__":
    main()
