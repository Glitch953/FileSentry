#!/usr/bin/env python3
"""FileSentry: check files against a SHA-256 manifest."""

import argparse
import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

VERSION = "1.0.0"
CHUNK_SIZE = 1024 * 1024


def sha256_file(path):
    """Return the SHA-256 digest of a file without loading it all into memory."""
    digest = hashlib.sha256()

    with Path(path).open("rb") as stream:
        while True:
            chunk = stream.read(CHUNK_SIZE)
            if not chunk:
                break
            digest.update(chunk)

    return digest.hexdigest()


def _relative_to(path, folder):
    """Return a path relative to folder, or None when it is outside folder."""
    try:
        return Path(path).resolve().relative_to(Path(folder).resolve())
    except ValueError:
        return None


def scan_directory(folder, excluded=()):
    """Return {relative_path: sha256} for regular files below folder."""
    folder = Path(folder).resolve()
    if not folder.is_dir():
        raise ValueError(f"Not a directory: {folder}")

    excluded_paths = {Path(item).resolve() for item in excluded}
    records = {}

    for path in sorted(folder.rglob("*")):
        if path.is_file() and path.resolve() not in excluded_paths:
            relative_name = path.relative_to(folder).as_posix()
            records[relative_name] = sha256_file(path)

    return records


def create_manifest(folder, output):
    """Scan folder and write a JSON manifest."""
    folder = Path(folder).resolve()
    output = Path(output).resolve()
    records = scan_directory(folder, excluded=(output,))

    manifest = {
        "format": 1,
        "tool": "FileSentry",
        "version": VERSION,
        "created_utc": datetime.now(timezone.utc).isoformat(),
        "algorithm": "sha256",
        "files": records,
    }

    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return records


def load_manifest(manifest_path):
    """Load and validate the manifest structure."""
    try:
        data = json.loads(Path(manifest_path).read_text(encoding="utf-8"))
    except json.JSONDecodeError as error:
        raise ValueError(f"Invalid JSON in manifest: {error}") from error

    if not isinstance(data, dict) or data.get("algorithm") != "sha256":
        raise ValueError("Unsupported or invalid manifest format")

    files = data.get("files")
    if not isinstance(files, dict):
        raise ValueError("Invalid manifest: 'files' must be an object")

    for name, digest in files.items():
        if not isinstance(name, str) or not isinstance(digest, str):
            raise ValueError("Invalid manifest: file names and hashes must be strings")
        if len(digest) != 64 or any(char not in "0123456789abcdef" for char in digest):
            raise ValueError(f"Invalid SHA-256 value for: {name}")

    return data


def verify_manifest(folder, manifest_path):
    """Compare a directory with a previously created manifest."""
    folder = Path(folder).resolve()
    manifest_path = Path(manifest_path).resolve()
    manifest = load_manifest(manifest_path)

    # Ignore the manifest itself when it is stored inside the scanned folder.
    actual = scan_directory(folder, excluded=(manifest_path,))
    expected = manifest["files"]

    expected_names = set(expected)
    actual_names = set(actual)

    changed = sorted(
        name for name in expected_names & actual_names
        if expected[name] != actual[name]
    )
    missing = sorted(expected_names - actual_names)
    added = sorted(actual_names - expected_names)

    return {
        "checked": len(expected_names),
        "found": len(actual_names),
        "changed": changed,
        "missing": missing,
        "added": added,
    }


def print_group(title, items):
    print(f"\n{title} ({len(items)})")
    if not items:
        print("  None")
        return

    for item in items:
        print(f"  {item}")


def command_hash(args):
    path = Path(args.file)
    if not path.is_file():
        raise ValueError(f"File not found: {path}")

    print(f"File:   {path}")
    print(f"SHA256: {sha256_file(path)}")
    return 0


def command_scan(args):
    records = create_manifest(args.folder, args.output)
    print(f"Scanned {len(records)} file(s).")
    print(f"Manifest: {Path(args.output).resolve()}")
    return 0


def command_verify(args):
    result = verify_manifest(args.folder, args.manifest)

    print(f"Checked: {result['checked']} file(s)")
    print(f"Found:   {result['found']} file(s)")
    print_group("Changed", result["changed"])
    print_group("Missing", result["missing"])
    print_group("Added", result["added"])

    has_changes = any(result[key] for key in ("changed", "missing", "added"))

    if args.report:
        report = {
            "checked_utc": datetime.now(timezone.utc).isoformat(),
            **result,
            "status": "changes_found" if has_changes else "clean",
        }
        report_path = Path(args.report)
        report_path.parent.mkdir(parents=True, exist_ok=True)
        report_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        print(f"\nReport: {report_path.resolve()}")

    if has_changes:
        print("\nResult: changes found.")
        return 1

    print("\nResult: no changes found.")
    return 0


def build_parser():
    parser = argparse.ArgumentParser(
        prog="filesentry",
        description="Check file integrity using SHA-256 hashes.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {VERSION}",
    )

    commands = parser.add_subparsers(dest="command", required=True)

    hash_parser = commands.add_parser("hash", help="Calculate a file's SHA-256 hash")
    hash_parser.add_argument("file", help="File to hash")
    hash_parser.set_defaults(handler=command_hash)

    scan_parser = commands.add_parser("scan", help="Create a manifest for a folder")
    scan_parser.add_argument("folder", help="Folder to scan")
    scan_parser.add_argument(
        "-o", "--output",
        default="filesentry-manifest.json",
        help="Where to save the manifest (default: filesentry-manifest.json)",
    )
    scan_parser.set_defaults(handler=command_scan)

    verify_parser = commands.add_parser("verify", help="Check a folder against a manifest")
    verify_parser.add_argument("folder", help="Folder to check")
    verify_parser.add_argument("manifest", help="Manifest JSON file")
    verify_parser.add_argument("--report", help="Optional path for a JSON report")
    verify_parser.set_defaults(handler=command_verify)

    return parser


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        return args.handler(args)
    except (OSError, ValueError) as error:
        print(f"Error: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
