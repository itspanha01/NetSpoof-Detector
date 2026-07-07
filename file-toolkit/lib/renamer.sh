#!/bin/bash
# ── Module 2: Batch Renamer ──────────────────────────────────────────────────
# Renames multiple files using a sed-style pattern and/or common transforms.

renamer_usage() {
    cat <<'EOF'
Usage: file_toolkit.sh rename <directory> [pattern] [options]

  pattern           A sed-style substitution, e.g. 's/IMG/photo/'
                    Applied to each filename (not the full path).

Options:
  --filter=EXT      Only rename files with this extension (e.g. --filter=jpg)
  --lowercase       Lowercase the whole filename
  --strip-spaces    Replace spaces with underscores
  --prefix=STR      Prepend STR to each filename
  --suffix=STR      Insert STR before the file extension
  --sequence=NAME   Ignore other transforms; rename to NAME_001.ext, NAME_002.ext, ...
                    (sequential order, based on current filename sort order)
  --force           Skip the confirmation prompt and apply immediately
  -h, --help        Show this help
EOF
}

renamer_unique_dest() {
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

renamer_main() {
    local target="" pattern="" filter="" prefix="" suffix="" sequence=""
    local lowercase=false strip_spaces=false force=false

    if [[ $# -eq 0 || "$1" == "-h" || "$1" == "--help" ]]; then
        renamer_usage
        return 0
    fi
    target="$1"; shift

    # An optional positional sed pattern comes right after the directory,
    # before any --flag options.
    if [[ $# -gt 0 && "$1" != --* && "$1" != "-h" ]]; then
        pattern="$1"
        shift
    fi

    while [[ $# -gt 0 ]]; do
        case "$1" in
            --filter=*)     filter="${1#*=}" ;;
            --prefix=*)     prefix="${1#*=}" ;;
            --suffix=*)     suffix="${1#*=}" ;;
            --sequence=*)   sequence="${1#*=}" ;;
            --lowercase)    lowercase=true ;;
            --strip-spaces) strip_spaces=true ;;
            --force)        force=true ;;
            -h|--help)      renamer_usage; return 0 ;;
            *) log_error "Unknown option: $1"; renamer_usage; exit 1 ;;
        esac
        shift
    done

    require_dir "$target"
    log_info "Renaming files in '$target' (pattern: '${pattern:-none}', filter: '${filter:-any}')"

    local -a files=()
    while IFS= read -r -d '' f; do
        files+=("$f")
    done < <(find "$target" -maxdepth 1 -type f -print0 | sort -z)

    if [[ -n "$filter" ]]; then
        local -a filtered=()
        local f base ext
        for f in "${files[@]}"; do
            base="$(basename "$f")"
            ext="${base##*.}"
            [[ "$ext" == "$filter" ]] && filtered+=("$f")
        done
        files=("${filtered[@]}")
    fi

    if [[ "${#files[@]}" -eq 0 ]]; then
        log_info "No matching files found. Nothing to do."
        return 0
    fi

    local -a old_paths=() new_names=()
    local seq_counter=1

    local f base new
    for f in "${files[@]}"; do
        base="$(basename "$f")"
        new="$base"

        if [[ -n "$sequence" ]]; then
            local ext=""
            [[ "$base" == *.* ]] && ext=".${base##*.}"
            new="$(printf '%s_%03d%s' "$sequence" "$seq_counter" "$ext")"
            seq_counter=$((seq_counter + 1))
        else
            [[ -n "$pattern" ]] && new="$(echo "$new" | sed -e "$pattern")"
            $lowercase && new="$(echo "$new" | tr '[:upper:]' '[:lower:]')"
            $strip_spaces && new="${new// /_}"
            [[ -n "$prefix" ]] && new="${prefix}${new}"
            if [[ -n "$suffix" ]]; then
                if [[ "$new" == *.* ]]; then
                    local stem="${new%.*}" nx=".${new##*.}"
                    new="${stem}${suffix}${nx}"
                else
                    new="${new}${suffix}"
                fi
            fi
        fi

        old_paths+=("$f")
        new_names+=("$new")
    done

    local any_changes=false
    log_info "Preview of renames:"
    local i old_base
    for i in "${!old_paths[@]}"; do
        old_base="$(basename "${old_paths[$i]}")"
        if [[ "$old_base" != "${new_names[$i]}" ]]; then
            any_changes=true
            echo "  ${old_base}  ->  ${new_names[$i]}"
        fi
    done

    if ! $any_changes; then
        log_info "No filenames would change. Nothing to do."
        return 0
    fi

    if ! $force; then
        local confirm
        read -rp "Apply these renames? [y/N]: " confirm
        case "$confirm" in
            y|Y|yes|YES) ;;
            *) log_info "Rename cancelled by user."; return 0 ;;
        esac
    fi

    local renamed_count=0 dir dest
    for i in "${!old_paths[@]}"; do
        old_base="$(basename "${old_paths[$i]}")"
        [[ "$old_base" == "${new_names[$i]}" ]] && continue

        dir="$(dirname "${old_paths[$i]}")"
        dest="$(renamer_unique_dest "${dir}/${new_names[$i]}")"
        mv -- "${old_paths[$i]}" "$dest"
        log_info "Renamed: $old_base -> $(basename "$dest")"
        renamed_count=$((renamed_count + 1))
    done

    log_info "Renamer finished. Files renamed: $renamed_count"
}
