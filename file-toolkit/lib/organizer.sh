#!/bin/bash
# ── Module 1: File Organizer ─────────────────────────────────────────────────
# Sorts a messy directory into type (and optionally date) subfolders.
#
# Design note: only files directly inside the target directory are considered
# (find -maxdepth 1), so files already sorted into e.g. Images/ on a previous
# run are never re-processed -- the tool is safe to re-run repeatedly.

declare -A ORGANIZER_EXT_MAP=(
    [jpg]=Images [jpeg]=Images [png]=Images [gif]=Images [bmp]=Images [svg]=Images [webp]=Images
    [pdf]=Documents [doc]=Documents [docx]=Documents [txt]=Documents [md]=Documents [odt]=Documents [xlsx]=Documents [pptx]=Documents
    [mp4]=Videos [mkv]=Videos [avi]=Videos [mov]=Videos [webm]=Videos
    [zip]=Archives [tar]=Archives [gz]=Archives [rar]=Archives ["7z"]=Archives
    [sh]=Scripts [py]=Scripts [js]=Scripts [rb]=Scripts [pl]=Scripts
)

organizer_usage() {
    cat <<'EOF'
Usage: file_toolkit.sh organize [directory] [--by-date] [--dry-run]

Sorts files in [directory] (default: ~/Downloads) into subfolders:
  Images/ Documents/ Videos/ Archives/ Scripts/ Other/

  --by-date   Nest further into YYYY-MM/ subfolders based on modification date
  --dry-run   Print planned moves without actually moving anything
EOF
}

# Prints the category folder name for a given filename, based on extension.
organizer_classify() {
    local filename="$1"
    local ext="${filename##*.}"
    ext="$(echo "$ext" | tr '[:upper:]' '[:lower:]')"

    if [[ "$filename" == "$ext" ]]; then
        echo "Other"   # no extension at all
        return
    fi

    if [[ -n "${ORGANIZER_EXT_MAP[$ext]:-}" ]]; then
        echo "${ORGANIZER_EXT_MAP[$ext]}"
    else
        echo "Other"
    fi
}

# Given a desired destination path, returns a collision-free version by
# appending _1, _2, ... before the extension if the path already exists.
organizer_unique_dest() {
    local dest="$1"
    if [[ ! -e "$dest" ]]; then
        echo "$dest"
        return
    fi

    local dir base stem ext n
    dir="$(dirname "$dest")"
    base="$(basename "$dest")"
    if [[ "$base" == *.* ]]; then
        stem="${base%.*}"
        ext=".${base##*.}"
    else
        stem="$base"
        ext=""
    fi

    n=1
    while [[ -e "${dir}/${stem}_${n}${ext}" ]]; do
        n=$((n + 1))
    done
    echo "${dir}/${stem}_${n}${ext}"
}

organizer_main() {
    local target="${HOME}/Downloads"
    local by_date=false
    local dry_run=false

    while [[ $# -gt 0 ]]; do
        case "$1" in
            --by-date) by_date=true; shift ;;
            --dry-run) dry_run=true; shift ;;
            -h|--help) organizer_usage; return 0 ;;
            -*) log_error "Unknown option: $1"; organizer_usage; exit 1 ;;
            *) target="$1"; shift ;;
        esac
    done

    require_dir "$target"
    log_info "Organizing '$target' (by-date: $by_date, dry-run: $dry_run)"

    local moved_count=0
    while IFS= read -r -d '' file; do
        local filename category dest_dir dest_path
        filename="$(basename "$file")"
        category="$(organizer_classify "$filename")"

        dest_dir="${target}/${category}"
        if $by_date; then
            local ym
            ym="$(date -r "$file" '+%Y-%m' 2>/dev/null || date '+%Y-%m')"
            dest_dir="${dest_dir}/${ym}"
        fi

        dest_path="$(organizer_unique_dest "${dest_dir}/${filename}")"

        if $dry_run; then
            log_info "[DRY-RUN] Would move: $file -> $dest_path"
        else
            mkdir -p "$dest_dir"
            mv -- "$file" "$dest_path"
            log_info "Moved: $file -> $dest_path"
        fi
        moved_count=$((moved_count + 1))
    done < <(find "$target" -maxdepth 1 -type f -print0)

    log_info "Organizer finished. Files processed: $moved_count"
}
