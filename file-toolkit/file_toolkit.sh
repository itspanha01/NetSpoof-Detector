#!/bin/bash
# ==============================================================================
# file_toolkit.sh — File Manager Toolkit
# CYBR 352 Project
#
# One entry point, three independent file-management modules:
#   organize  — sort a messy directory into type/date subfolders
#   rename    — batch-rename files with a regex pattern or common transforms
#   dedupe    — find (and optionally remove) duplicate files by content hash
#
# Every module is entirely local -- no network, no second machine required --
# so every feature can be tested by just running it against real files.
# ==============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LOG_DIR="${SCRIPT_DIR}/logs"
LOG_FILE="${LOG_DIR}/toolkit.log"
mkdir -p "$LOG_DIR"

# ── Shared Logging ───────────────────────────────────────────────────────────
# Used by every module so all activity lands in one consistent log file.
log_info()  { echo "[INFO]  $(date '+%F %T') $*" | tee -a "$LOG_FILE"; }
log_warn()  { echo "[WARN]  $(date '+%F %T') $*" | tee -a "$LOG_FILE" >&2; }
log_error() { echo "[ERROR] $(date '+%F %T') $*" | tee -a "$LOG_FILE" >&2; }

# ── Shared Validation ────────────────────────────────────────────────────────
require_dir() {
    local dir="$1"
    if [[ ! -d "$dir" ]]; then
        log_error "Directory does not exist: $dir"
        exit 1
    fi
    if [[ ! -r "$dir" ]]; then
        log_error "Directory is not readable: $dir"
        exit 1
    fi
}

# ── Load Modules ─────────────────────────────────────────────────────────────
# shellcheck source=lib/organizer.sh
source "${SCRIPT_DIR}/lib/organizer.sh"
# shellcheck source=lib/renamer.sh
source "${SCRIPT_DIR}/lib/renamer.sh"
# shellcheck source=lib/dedupe.sh
source "${SCRIPT_DIR}/lib/dedupe.sh"

usage() {
    cat <<'EOF'
File Manager Toolkit — usage:

  file_toolkit.sh organize [directory] [--by-date] [--dry-run]
  file_toolkit.sh rename   <directory> [pattern] [options]
  file_toolkit.sh dedupe   <directory> [--delete] [--auto=oldest|newest]
  file_toolkit.sh --help

Run 'file_toolkit.sh <module> --help' for module-specific options.
EOF
}

case "${1:-}" in
    organize) shift; organizer_main "$@" ;;
    rename)   shift; renamer_main "$@" ;;
    dedupe)   shift; dedupe_main "$@" ;;
    -h|--help|"") usage ;;
    *)
        log_error "Unknown command: $1"
        usage
        exit 1
        ;;
esac
