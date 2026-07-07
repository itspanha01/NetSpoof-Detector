#!/bin/bash
# ── Module 3: Duplicate File Finder ──────────────────────────────────────────
# Finds (and optionally removes) duplicate files based on content hash.
#
# Efficiency note: files are first grouped by size. Only files whose size
# collides with at least one other file are actually hashed -- a file with a
# unique size in the whole scan can't possibly have a duplicate, so hashing
# it would be wasted work on a large directory.

dedupe_usage() {
    cat <<'EOF'
Usage: file_toolkit.sh dedupe <directory> [options]

Recursively scans <directory> for duplicate files based on SHA-256 content
hash (not filename). Zero-byte files are skipped.

Options:
  --delete          Actually delete duplicates (keeping one copy per group)
  --auto=oldest     When deleting, automatically keep the oldest file in each group
  --auto=newest     When deleting, automatically keep the newest file in each group
                    (without --auto, --delete prompts interactively per group)
  -h, --help        Show this help
EOF
}

dedupe_main() {
    local target="" delete=false auto=""

    if [[ $# -eq 0 || "$1" == "-h" || "$1" == "--help" ]]; then
        dedupe_usage
        return 0
    fi
    target="$1"; shift

    while [[ $# -gt 0 ]]; do
        case "$1" in
            --delete)  delete=true ;;
            --auto=*)  auto="${1#*=}" ;;
            -h|--help) dedupe_usage; return 0 ;;
            *) log_error "Unknown option: $1"; dedupe_usage; exit 1 ;;
        esac
        shift
    done

    require_dir "$target"
    log_info "Scanning '$target' for duplicate files ..."

    # Step 1: record every file's size, skipping zero-byte files entirely.
    local -A size_count=()
    local -a all_files=()
    local f size

    while IFS= read -r -d '' f; do
        size="$(stat -c%s "$f" 2>/dev/null || echo 0)"
        [[ "$size" -eq 0 ]] && continue
        all_files+=("$f")
        size_count["$size"]=$(( ${size_count["$size"]:-0} + 1 ))
    done < <(find "$target" -type f -print0)

    # Step 2: hash only files whose size collides with another file's size.
    local -A hash_to_files=()
    local hashed_count=0 hash

    for f in "${all_files[@]}"; do
        size="$(stat -c%s "$f" 2>/dev/null || echo 0)"
        [[ "${size_count[$size]:-0}" -lt 2 ]] && continue

        hash="$(sha256sum -- "$f" | awk '{print $1}')"
        hash_to_files["$hash"]="${hash_to_files[$hash]:-}"$'\n'"$f"
        hashed_count=$((hashed_count + 1))
    done

    log_info "Hashed $hashed_count candidate file(s) (size-matched)."

    # Step 3: report + act on groups where 2+ files share an identical hash.
    local group_count=0
    local deleted_count=0

    for hash in "${!hash_to_files[@]}"; do
        local -a group=()
        local line
        while IFS= read -r line; do
            [[ -n "$line" ]] && group+=("$line")
        done <<< "${hash_to_files[$hash]}"

        [[ "${#group[@]}" -lt 2 ]] && continue
        group_count=$((group_count + 1))

        log_info "Duplicate group ($hash):"
        for f in "${group[@]}"; do
            size="$(stat -c%s "$f")"
            log_info "   - $f (${size} bytes)"
        done

        $delete || continue

        local keep=""
        if [[ "$auto" == "oldest" || "$auto" == "newest" ]]; then
            local best="" best_time="" mtime
            for f in "${group[@]}"; do
                mtime="$(stat -c%Y "$f")"
                if [[ -z "$best_time" ]]; then
                    best="$f"; best_time="$mtime"
                elif [[ "$auto" == "oldest" && "$mtime" -lt "$best_time" ]]; then
                    best="$f"; best_time="$mtime"
                elif [[ "$auto" == "newest" && "$mtime" -gt "$best_time" ]]; then
                    best="$f"; best_time="$mtime"
                fi
            done
            keep="$best"
        else
            echo "  Which copy do you want to KEEP?"
            local i=1
            for f in "${group[@]}"; do
                echo "    [$i] $f"
                i=$((i + 1))
            done
            local choice
            read -rp "  Enter number to keep (default 1): " choice
            choice="${choice:-1}"
            keep="${group[$((choice - 1))]}"
        fi

        for f in "${group[@]}"; do
            if [[ "$f" != "$keep" ]]; then
                rm -f -- "$f"
                log_info "Deleted duplicate: $f (kept: $keep)"
                deleted_count=$((deleted_count + 1))
            fi
        done
    done

    log_info "Dedupe finished. Duplicate groups found: $group_count, files deleted: $deleted_count"
}
