# FileSentry

FileSentry checks whether files have changed by comparing their SHA-256 hashes with a saved manifest.

## Requirements

- Python 3.9+
- No external packages

## Quick start

### Windows

```powershell
run.bat scan "C:\Users\YourName\Documents"
run.bat verify "C:\Users\YourName\Documents" filesentry-manifest.json
```

### Linux / macOS

```sh
chmod +x filesentry.sh
./filesentry.sh scan ~/Documents
./filesentry.sh verify ~/Documents filesentry-manifest.json
```

The scan command creates `filesentry-manifest.json` in the current directory by default. Keep that file somewhere safe so you can use it for later checks.

## Commands

Calculate a file hash:

```sh
python filesentry.py hash path/to/file
```

Create a manifest:

```sh
python filesentry.py scan path/to/folder
```

Choose where the manifest is saved:

```sh
python filesentry.py scan path/to/folder --output backup.json
```

Check for changes:

```sh
python filesentry.py verify path/to/folder backup.json
```

Write a JSON report:

```sh
python filesentry.py verify path/to/folder backup.json --report result.json
```

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | No changes found, or command completed |
| `1` | Files were added, changed, or are missing |
| `2` | An error occurred |

## What it checks

- Files whose contents changed
- Files that were removed
- Files that were added

FileSentry does not modify the files it scans. It only reads them and compares their hashes.

**Note:** Store the manifest separately from the files being checked when possible. If someone can edit both the files and the manifest, they can also alter the comparison.

## License

MIT
