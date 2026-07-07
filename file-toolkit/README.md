# CYBR 352 Project — File Manager Toolkit

## 1. Overview

`file_toolkit.sh` is a Bash tool with three independent file-management
modules, dispatched from one entry point:

- **Organize** — sorts a messy directory (e.g. `~/Downloads`) into
  type-based subfolders (`Images/`, `Documents/`, `Videos/`, `Archives/`,
  `Scripts/`, `Other/`), optionally nested further by date.
- **Rename** — batch-renames files using a `sed`-style regex pattern
  and/or common transforms (lowercase, strip spaces, prefix/suffix,
  sequential numbering), with a preview and confirmation step before
  anything is changed.
- **Dedupe** — recursively finds duplicate files by content hash
  (SHA-256, not filename), and can optionally remove duplicates
  automatically or interactively.

Every module is entirely local — no network, no second machine, no VM —
so every feature can be tested immediately and reliably against real
files on your own system.

## 2. Project Structure

```
file-toolkit/
├── file_toolkit.sh       # main menu/dispatcher
├── lib/
│   ├── organizer.sh
│   ├── renamer.sh
│   └── dedupe.sh
├── logs/
│   └── toolkit.log
└── README.md
```

## 3. Dependencies

Standard on any Linux distro (Kali, Ubuntu, Debian, etc.):
```bash
sudo apt update
sudo apt install coreutils findutils sed gawk shellcheck
```
- `find`, `stat`, `sha256sum`, `sed`, `awk` — all part of `coreutils`/`findutils`/GNU `sed`/`gawk`
- `shellcheck` — static analysis (dev-time only)

No root privileges are required for any module — file operations only
need normal read/write permission on the target directory.

## 4. Usage

```bash
chmod +x file_toolkit.sh
./file_toolkit.sh --help
```

### Organize
```bash
./file_toolkit.sh organize ~/Downloads --dry-run
./file_toolkit.sh organize ~/Downloads --by-date
```
Files directly inside the target directory are classified by extension
and moved into `Images/`, `Documents/`, `Videos/`, `Archives/`,
`Scripts/`, or `Other/`. Name collisions are resolved by appending `_1`,
`_2`, etc. Safe to re-run repeatedly — already-sorted files (now nested
inside a subfolder) are never re-processed.

### Rename
```bash
./file_toolkit.sh rename ./photos 's/IMG/vacation/' --lowercase
./file_toolkit.sh rename ./photos --filter=jpg --sequence=trip --force
```
Shows a preview of every `old_name -> new_name` change and asks for
confirmation before applying, unless `--force` is passed. Handles name
collisions the same way as Organize.

### Dedupe
```bash
./file_toolkit.sh dedupe ~/Documents
./file_toolkit.sh dedupe ~/Documents --delete --auto=oldest
```
Without `--delete`, only reports duplicate groups (no files touched).
With `--delete` and no `--auto`, prompts interactively per group asking
which copy to keep. Zero-byte files are always skipped, and files are
only hashed if their size collides with another file's size, so large
directories aren't hashed unnecessarily.

## 5. Example Output

**Organize (dry-run):**
```
[INFO]  2026-07-07 23:18:35 Organizing '/tmp/toolkit_test' (by-date: false, dry-run: true)
[INFO]  2026-07-07 23:18:35 [DRY-RUN] Would move: photo.JPG -> Images/photo.JPG
[INFO]  2026-07-07 23:18:35 [DRY-RUN] Would move: report.pdf -> Documents/report.pdf
[INFO]  2026-07-07 23:18:36 Organizer finished. Files processed: 7
```

**Rename:**
```
[INFO]  ... Preview of renames:
  IMG_001.jpg  ->  photo_001.jpg
  My Vacation Photo.png  ->  my_vacation_photo.png
Apply these renames? [y/N]: y
[INFO]  ... Renamer finished. Files renamed: 3
```

**Dedupe:**
```
[INFO]  ... Duplicate group (a948904f...):
[INFO]  ...    - a.txt (12 bytes)
[INFO]  ...    - b.txt (12 bytes)
[INFO]  ...    - sub/c.txt (12 bytes)
[INFO]  ... Deleted duplicate: b.txt (kept: a.txt)
[INFO]  ... Deleted duplicate: sub/c.txt (kept: a.txt)
[INFO]  ... Dedupe finished. Duplicate groups found: 1, files deleted: 2
```

**Error case (bad directory):**
```
$ ./file_toolkit.sh organize /nonexistent/path
[ERROR] ... Directory does not exist: /nonexistent/path
```

## 6. Functions

| Function | Module | Purpose |
|---|---|---|
| `log_info` / `log_warn` / `log_error` | shared | Consistent, timestamped logging to `logs/toolkit.log` |
| `require_dir` | shared | Validates a directory exists and is readable before use |
| `organizer_classify` | organize | Maps a filename's extension to a category folder |
| `organizer_unique_dest` | organize | Resolves filename collisions by appending `_1`, `_2`, ... |
| `organizer_main` | organize | Entry point: parses options, scans, moves files |
| `renamer_unique_dest` | rename | Same collision-handling logic as organizer, for renames |
| `renamer_main` | rename | Entry point: parses pattern/options, previews, confirms, applies |
| `dedupe_main` | dedupe | Entry point: size-groups, hashes, reports, optionally deletes duplicates |

## 7. Testing Notes

Every module was tested against real files, not just syntax-checked:
- **Organize**: verified correct classification (including case-insensitive
  extensions and no-extension files), verified dry-run prints without
  moving anything, and verified re-running after a successful sort
  processes zero files (idempotent).
- **Rename**: verified `sed` pattern substitution, `--lowercase`,
  `--strip-spaces`, `--filter`, and `--sequence` all work correctly and
  in combination; verified unchanged filenames are correctly skipped.
- **Dedupe**: verified recursive scanning finds duplicates nested in
  subfolders, verified zero-byte and unique-content files are correctly
  excluded, and verified `--delete --auto=oldest` keeps the correct file
  and removes the rest.
- **Error handling**: verified missing/invalid directories exit with a
  clear `[ERROR]` message and non-zero exit code, and verified `--help`
  works correctly for the top-level dispatcher and all three modules.

Run `shellcheck file_toolkit.sh lib/*.sh` before submitting to catch any
remaining style/portability issues.

## 8. Ethical / Safety Note

`organize` and `rename` move/rename files, and `dedupe --delete`
permanently removes files. Always test against a throwaway copy of a
directory first (or use `--dry-run` / omit `--delete`) before running
against real, important data.
