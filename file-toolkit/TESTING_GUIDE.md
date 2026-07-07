# Testing Guide — `file_toolkit.sh`

Step-by-step tutorial for validating all three modules against real files.
Everything here runs on a single machine — no VM, no network, no second
device required — so every test is fast and 100% reproducible.

**Safety note**: `organize`/`rename` move and rename real files, and
`dedupe --delete` permanently deletes files. Every test below uses a
throwaway directory under `/tmp` so nothing on your real system is ever at
risk. Never run `--delete` (without first testing report-only mode) against
directories you actually care about.

---

## 1. Prerequisites

```bash
chmod +x file_toolkit.sh
./file_toolkit.sh --help
```
You should see the top-level usage text. If you get a "permission denied"
or "command not found," re-check the `chmod +x` step and that you're
running it as `./file_toolkit.sh` (not just `file_toolkit.sh`).

---

## 2. Test A — Organizer Module

```mermaid
flowchart TD
    A[Create messy test dir with mixed file types] --> B[Run --dry-run]
    B --> C{Preview looks correct?}
    C -- No --> A
    C -- Yes --> D[Run for real]
    D --> E[Verify files moved into correct subfolders]
    E --> F[Re-run --dry-run again]
    F --> G{0 files processed?}
    G -- Yes --> H[Idempotency confirmed]
```

**Steps:**

1. Create a throwaway messy directory:
   ```bash
   rm -rf /tmp/toolkit_test && mkdir -p /tmp/toolkit_test && cd /tmp/toolkit_test
   touch photo.JPG report.pdf video.mp4 archive.zip script.sh notes.txt "weird file"
   ```
2. Preview first, change nothing yet:
   ```bash
   /path/to/file_toolkit.sh organize /tmp/toolkit_test --dry-run
   ```
   **Expected:** one `[DRY-RUN] Would move: ...` line per file, correctly
   classified (`photo.JPG` → `Images/`, `report.pdf` → `Documents/`,
   `video.mp4` → `Videos/`, `archive.zip` → `Archives/`, `script.sh` →
   `Scripts/`, `notes.txt` → `Documents/`, `weird file` → `Other/`), and
   **no files actually moved** (`ls /tmp/toolkit_test` should be unchanged).
3. Run it for real:
   ```bash
   /path/to/file_toolkit.sh organize /tmp/toolkit_test
   ```
4. Verify the result:
   ```bash
   find /tmp/toolkit_test -type f | sort
   ```
   **Expected:** every file now nested under its category subfolder.
5. **Idempotency check** — re-run the dry-run again:
   ```bash
   /path/to/file_toolkit.sh organize /tmp/toolkit_test --dry-run
   ```
   **Expected:** `Organizer finished. Files processed: 0` — already-sorted
   files (now nested inside subfolders) are correctly left alone.
6. **Collision handling** — create a same-named file and re-run:
   ```bash
   touch /tmp/toolkit_test/photo.JPG
   /path/to/file_toolkit.sh organize /tmp/toolkit_test
   ls /tmp/toolkit_test/Images/
   ```
   **Expected:** `photo.JPG` and `photo_1.JPG` both present — no file was
   silently overwritten.
7. **`--by-date` variant:**
   ```bash
   touch /tmp/toolkit_test/new_report.pdf
   /path/to/file_toolkit.sh organize /tmp/toolkit_test --by-date
   find /tmp/toolkit_test/Documents -type f
   ```
   **Expected:** the file is nested one level deeper under a `YYYY-MM/`
   folder matching today's date.

---

## 3. Test B — Renamer Module

```mermaid
sequenceDiagram
    participant You
    participant Tool as file_toolkit.sh rename

    You->>Tool: rename <dir> 's/IMG/photo/' --lowercase --strip-spaces
    Tool-->>You: Preview: old_name -> new_name (per file)
    Tool->>You: Apply these renames? [y/N]
    You->>Tool: y
    Tool-->>You: Renamed: ... (per file)
```

**Steps:**

1. Create test files:
   ```bash
   rm -rf /tmp/rename_test && mkdir -p /tmp/rename_test && cd /tmp/rename_test
   touch "IMG_001.jpg" "IMG_002.jpg" "My Vacation Photo.png" "report_final.txt"
   ```
2. Run a combined pattern + transform rename:
   ```bash
   /path/to/file_toolkit.sh rename /tmp/rename_test 's/IMG/photo/' --lowercase --strip-spaces
   ```
   **Expected:** a preview showing:
   ```
     IMG_001.jpg  ->  photo_001.jpg
     IMG_002.jpg  ->  photo_002.jpg
     My Vacation Photo.png  ->  my_vacation_photo.png
   ```
   (`report_final.txt` should **not** appear — none of the transforms
   change it, so it's correctly excluded from the preview.)
3. Confirm with `y` when prompted. Verify:
   ```bash
   ls /tmp/rename_test
   ```
4. **Test `--force`** (skip the confirmation prompt):
   ```bash
   touch /tmp/rename_test/TEST_FILE.txt
   /path/to/file_toolkit.sh rename /tmp/rename_test 's/TEST/demo/' --force
   ```
   **Expected:** renames immediately, no `y/N` prompt shown.
5. **Test `--filter` + `--sequence`:**
   ```bash
   /path/to/file_toolkit.sh rename /tmp/rename_test --filter=jpg --sequence=vacation --force
   ls /tmp/rename_test
   ```
   **Expected:** only the `.jpg` files become `vacation_001.jpg`,
   `vacation_002.jpg` — the `.png` and `.txt` files are untouched.
6. **Test cancellation** — answer `n` at the confirmation prompt on some
   change and confirm no files were touched:
   ```bash
   touch /tmp/rename_test/cancel_me.txt
   /path/to/file_toolkit.sh rename /tmp/rename_test --prefix=new_
   # answer n
   ls /tmp/rename_test | grep cancel_me
   ```
   **Expected:** `cancel_me.txt` still exists under its original name.

---

## 4. Test C — Dedupe Module

```mermaid
flowchart TD
    A[Create files: 2 identical top-level + 1 identical in subfolder<br/>+ 1 unique + 1 zero-byte] --> B[Run report-only: dedupe dir]
    B --> C{Correct group found?<br/>3 files, right hashes}
    C -- Yes --> D[Run --delete --auto=oldest]
    D --> E[Verify oldest kept, others deleted]
    E --> F[Verify unique + zero-byte files untouched]
```

**Steps:**

1. Create test files, including a duplicate nested in a subfolder:
   ```bash
   rm -rf /tmp/dedupe_test && mkdir -p /tmp/dedupe_test/sub && cd /tmp/dedupe_test
   echo "hello world" > a.txt
   echo "hello world" > b.txt
   cp b.txt sub/c.txt
   echo "different content" > unique.txt
   touch empty.txt
   ```
2. Report-only scan first:
   ```bash
   /path/to/file_toolkit.sh dedupe /tmp/dedupe_test
   ```
   **Expected:**
   ```
   [INFO]  ... Hashed 3 candidate file(s) (size-matched).
   [INFO]  ... Duplicate group (<hash>):
   [INFO]  ...    - /tmp/dedupe_test/a.txt (12 bytes)
   [INFO]  ...    - /tmp/dedupe_test/b.txt (12 bytes)
   [INFO]  ...    - /tmp/dedupe_test/sub/c.txt (12 bytes)
   [INFO]  ... Dedupe finished. Duplicate groups found: 1, files deleted: 0
   ```
   Confirm `unique.txt` and `empty.txt` are **not** mentioned anywhere —
   proves unique content and zero-byte files are correctly excluded.
3. **Auto-delete, keep oldest:**
   ```bash
   /path/to/file_toolkit.sh dedupe /tmp/dedupe_test --delete --auto=oldest
   find /tmp/dedupe_test -type f | sort
   ```
   **Expected:** only `a.txt` (the oldest of the three duplicates),
   `unique.txt`, and `empty.txt` remain — `b.txt` and `sub/c.txt` are gone.
4. **Interactive mode** (recreate duplicates first, then choose manually):
   ```bash
   cp /tmp/dedupe_test/a.txt /tmp/dedupe_test/d.txt
   /path/to/file_toolkit.sh dedupe /tmp/dedupe_test --delete
   ```
   **Expected:** prompted with a numbered list of the duplicate group,
   asked "Which copy do you want to KEEP?" — verify the one you pick by
   number survives and the other is deleted.

---

## 5. Error-Handling Test Cases

| Test | Command | Expected behavior |
|---|---|---|
| No command | `./file_toolkit.sh` | Prints top-level usage, exit 0 |
| Unknown command | `./file_toolkit.sh foobar` | `[ERROR] Unknown command: foobar`, usage printed, exit 1 |
| Nonexistent directory | `./file_toolkit.sh organize /nonexistent/path` | `[ERROR] Directory does not exist: /nonexistent/path`, exit 1 |
| Unreadable directory | `chmod 000 /tmp/toolkit_test && ./file_toolkit.sh organize /tmp/toolkit_test` | `[ERROR] Directory is not readable: ...` (restore with `chmod 755` after) |
| Module help | `./file_toolkit.sh rename --help` / `dedupe --help` / `organize --help` | Module-specific usage text, no directory error |
| No dedupe target given | `./file_toolkit.sh dedupe` | Usage text printed, no crash |

---

## 6. Full Test Checklist

```mermaid
flowchart TD
    A[chmod +x file_toolkit.sh] --> B[Test A: organizer -- dry-run, real run, idempotency, collisions, --by-date]
    B --> C[Test B: renamer -- pattern+transforms, --force, --filter+--sequence, cancellation]
    C --> D[Test C: dedupe -- report-only, --auto=oldest, interactive mode]
    D --> E[Run error-handling test cases]
    E --> F[shellcheck file_toolkit.sh lib/*.sh -> fix any warnings]
    F --> G[Clean up /tmp test directories]
    G --> H[Done: ready to submit]
```

Work through this top-to-bottom, capturing terminal output/screenshots at
each expected-result step for your report. Clean up afterward:
```bash
rm -rf /tmp/toolkit_test /tmp/rename_test /tmp/dedupe_test
rm -f logs/toolkit.log   # start submission with a clean log
```
