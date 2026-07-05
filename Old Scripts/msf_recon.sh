#!/usr/bin/env bash
# ═══════════════════════════════════════════════════════════════════════════════
#  msf_recon.sh — Metasploit Recon & Vulnerability Scanner v1.0
#  Defensive / educational use. Run only against systems you own or have
#  explicit written permission to test.
# ═══════════════════════════════════════════════════════════════════════════════

set -euo pipefail
IFS=$'\n\t'

readonly PROG="$(basename "$0")"
readonly VERSION="1.0.0"
readonly TS="$(date +%Y%m%d_%H%M%S)"

# ── Defaults ──────────────────────────────────────────────────────────────────
TARGET=""
OUTPUT_DIR="./msf_recon_${TS}"
WORKSPACE="recon_${TS}"
THREADS=10
TIMEOUT=30          # per-module timeout (seconds)
NMAP_TIMING=4       # nmap -T flag (0-5)
VERBOSE=false
SKIP_DB=false       # skip msfdb init if already running
REPORT_ONLY=false   # re-generate report from existing workspace

# ── ANSI ──────────────────────────────────────────────────────────────────────
if [[ -t 1 ]]; then
    RED='\033[0;31m' LRED='\033[1;31m' YEL='\033[1;33m'
    GRN='\033[0;32m' LGRN='\033[1;32m' CYN='\033[1;36m'
    BLD='\033[1m'    RST='\033[0m'
else
    RED='' LRED='' YEL='' GRN='' LGRN='' CYN='' BLD='' RST=''
fi

# ── Discovered ports (populated after nmap) ───────────────────────────────────
declare -a OPEN_PORTS=()
declare -A PORT_SERVICE=()   # port → service name

# ═══════════════════════════════════════════════════════════════════════════════
#  USAGE
# ═══════════════════════════════════════════════════════════════════════════════
usage() {
    cat <<EOF
${BLD}MSF Recon Scanner v${VERSION}${RST}
Automates Metasploit auxiliary recon against a target IP or range.
Run only against systems you own or have written permission to test.

${BLD}Usage:${RST}
  sudo $PROG [OPTIONS] <target>

${BLD}Arguments:${RST}
  <target>    IP address, range (192.168.1.0/24), or hostname

${BLD}Options:${RST}
  -o DIR      Output directory  (default: ./msf_recon_TIMESTAMP)
  -w NAME     MSF workspace name (default: recon_TIMESTAMP)
  -T 0-5      Nmap timing template (default: $NMAP_TIMING — aggressive)
  -t SECS     Per-module timeout (default: $TIMEOUT)
  -j NUM      Thread count for MSF modules (default: $THREADS)
  -s          Skip msfdb initialization (if already running)
  -v          Verbose output
  -h          Show this help

${BLD}Requirements:${RST}
  metasploit-framework, nmap, postgresql

${BLD}Examples:${RST}
  sudo $PROG 192.168.1.10
  sudo $PROG -o /tmp/scan -T 3 192.168.1.0/24
  sudo $PROG -w lab_scan -j 5 10.0.0.5
EOF
    exit 0
}

# ═══════════════════════════════════════════════════════════════════════════════
#  UTILITIES
# ═══════════════════════════════════════════════════════════════════════════════
die()  { echo -e "${LRED}[FATAL] $*${RST}" >&2; exit 1; }
info() { echo -e "${CYN}[*] $*${RST}"; }
ok()   { echo -e "${LGRN}[+] $*${RST}"; }
warn() { echo -e "${YEL}[!] $*${RST}"; }
dbg()  { $VERBOSE && echo -e "${RST}[D] $*${RST}" || true; }

banner() {
    printf "\n${CYN}${BLD}"
    printf "╔═════════════════════════════════════════════════╗\n"
    printf "║   🔍  MSF Recon Scanner v%-24s║\n" "${VERSION}  "
    printf "╚═════════════════════════════════════════════════╝${RST}\n"
    printf "  Target    : ${BLD}%s${RST}\n"  "$TARGET"
    printf "  Workspace : %s\n"  "$WORKSPACE"
    printf "  Output    : %s\n"  "$OUTPUT_DIR"
    printf "  Threads   : %s  |  Timeout: %ss\n\n" "$THREADS" "$TIMEOUT"
}

check_deps() {
    local missing=()
    for cmd in msfconsole msfdb nmap searchsploit xmllint; do
        command -v "$cmd" &>/dev/null || missing+=("$cmd")
    done
    if [[ ${#missing[@]} -gt 0 ]]; then
        warn "Missing tools: ${missing[*]}"
        [[ " ${missing[*]} " == *" msfconsole "* ]] && \
            echo "  Install MSF: sudo apt install metasploit-framework"
        [[ " ${missing[*]} " == *" nmap "* ]] && \
            echo "  Install nmap: sudo apt install nmap"
        [[ " ${missing[*]} " == *" searchsploit "* ]] && \
            echo "  Install searchsploit: sudo apt install exploitdb"
        [[ " ${missing[*]} " == *" xmllint "* ]] && \
            echo "  Install xmllint: sudo apt install libxml2-utils"
        die "Install missing dependencies and retry."
    fi
}

# ── Input validation ──────────────────────────────────────────────────────────
validate_target() {
    # Accept: IPv4, IPv4 CIDR, or hostname
    local ip_re='^([0-9]{1,3}\.){3}[0-9]{1,3}(/([0-9]|[1-2][0-9]|3[0-2]))?$'
    local host_re='^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z]{2,})*$'

    if [[ ! "$TARGET" =~ $ip_re && ! "$TARGET" =~ $host_re ]]; then
        die "Invalid target: '$TARGET'. Expected IP, CIDR (e.g. 192.168.1.0/24), or hostname."
    fi

    # Validate CIDR octet ranges if given
    if [[ "$TARGET" =~ ^([0-9]+)\.([0-9]+)\.([0-9]+)\.([0-9]+) ]]; then
        for octet in "${BASH_REMATCH[@]:1}"; do
            (( octet > 255 )) && die "Invalid IP address in target: $TARGET"
        done
    fi

    # Warn if host is unreachable (ICMP may be filtered — don't abort)
    if ! ping -c 1 -W 2 "${TARGET%%/*}" &>/dev/null; then
        warn "Host ${TARGET%%/*} did not respond to ping (may still be up — ICMP could be blocked)"
    else
        ok "Host ${TARGET%%/*} is reachable"
    fi
}

# ═══════════════════════════════════════════════════════════════════════════════
#  DATABASE SETUP
# ═══════════════════════════════════════════════════════════════════════════════
init_db() {
    if [[ "$SKIP_DB" == true ]]; then
        info "Skipping msfdb init (-s flag set)"
        return
    fi

    info "Initializing Metasploit database..."
    if ! msfdb status 2>/dev/null | grep -q "connected"; then
        msfdb init 2>/dev/null || msfdb start 2>/dev/null || \
            warn "msfdb init failed — MSF may still work without the DB"
    else
        ok "Database already running"
    fi
}

# ═══════════════════════════════════════════════════════════════════════════════
#  PHASE 1 — SERVICE DISCOVERY (nmap)
#  We run nmap ourselves first so we can parse open ports and only load
#  MSF modules relevant to what's actually listening on the target.
# ═══════════════════════════════════════════════════════════════════════════════
run_nmap() {
    local nmap_xml="$OUTPUT_DIR/nmap_discovery.xml"
    local nmap_txt="$OUTPUT_DIR/nmap_discovery.txt"

    info "Phase 1 — Service discovery (nmap -sV -sC -O -T${NMAP_TIMING})..."
    echo "  This may take a few minutes depending on the target range."

    nmap -sV -sC -O -A \
        -T"${NMAP_TIMING}" \
        -p- \
        --open \
        --min-rate 500 \
        -oX "$nmap_xml" \
        -oN "$nmap_txt" \
        "$TARGET" 2>/dev/null

    ok "Nmap complete → $nmap_txt"
}

parse_nmap_results() {
    local nmap_xml="$OUTPUT_DIR/nmap_discovery.xml"
    [[ -f "$nmap_xml" ]] || die "Nmap XML not found: $nmap_xml"

    info "Parsing open ports..."

    # Extract open ports and service names from nmap XML
    while IFS= read -r line; do
        local port service
        port=$(echo "$line"   | grep -oP 'portid="\K[0-9]+')
        service=$(echo "$line" | grep -oP 'name="\K[^"]+' | head -1)
        if [[ -n "$port" ]]; then
            OPEN_PORTS+=("$port")
            PORT_SERVICE["$port"]="${service:-unknown}"
            dbg "Found port $port ($service)"
        fi
    done < <(xmllint --xpath '//port[@protocol="tcp"][state/@state="open"]' "$nmap_xml" 2>/dev/null \
        | grep -oP '<port[^>]+>.*?</port>' || true)

    if [[ ${#OPEN_PORTS[@]} -eq 0 ]]; then
        warn "No open ports found on $TARGET. The host may be down or firewalled."
        exit 0
    fi

    ok "Found ${#OPEN_PORTS[@]} open port(s): ${OPEN_PORTS[*]}"
}

# ═══════════════════════════════════════════════════════════════════════════════
#  PHASE 2 — SEARCHSPLOIT CVE MATCHING
#  Passes the nmap XML directly to searchsploit --nmap so every detected
#  service version is cross-referenced against Exploit-DB automatically.
# ═══════════════════════════════════════════════════════════════════════════════
run_searchsploit() {
    local nmap_xml="$OUTPUT_DIR/nmap_discovery.xml"
    local ss_txt="$OUTPUT_DIR/searchsploit_results.txt"
    local ss_json="$OUTPUT_DIR/searchsploit_results.json"

    info "Phase 2 — SearchSploit CVE matching (searchsploit --nmap)..."
    [[ -f "$nmap_xml" ]] || die "Nmap XML not found: $nmap_xml — did Phase 1 succeed?"

    # Plain text output for display and report
    if ! searchsploit --nmap "$nmap_xml" --colour 2>/dev/null | tee "$ss_txt"; then
        warn "searchsploit returned a non-zero exit code — results may be incomplete"
    fi

    # JSON output for reliable machine-readable parsing
    searchsploit --nmap "$nmap_xml" -j 2>/dev/null > "$ss_json" || true

    # Count result lines (header + separator excluded)
    local count
    count=$(grep -cE '^\s+[^-].*\|' "$ss_txt" 2>/dev/null || echo 0)

    if [[ "$count" -eq 0 ]]; then
        warn "No matching exploits found in Exploit-DB for the detected service versions."
        warn "  Ensure searchsploit is up to date: sudo searchsploit -u"
    else
        ok "SearchSploit: $count potential exploit(s) found → $ss_txt"
    fi
}

# ═══════════════════════════════════════════════════════════════════════════════
#  PHASE 3 — AUTO-LOAD MATCHING EXPLOITS IN METASPLOIT
#  Extracts MSF module paths from searchsploit output and runs `check` on each
#  — which tests whether the target is vulnerable WITHOUT exploiting it.
# ═══════════════════════════════════════════════════════════════════════════════
autoload_exploits() {
    local ss_txt="$OUTPUT_DIR/searchsploit_results.txt"
    local exploit_rc="$OUTPUT_DIR/exploits_check.rc"
    local exploit_log="$OUTPUT_DIR/exploits_check.log"

    [[ -f "$ss_txt" ]] || { warn "No searchsploit results file — skipping exploit loader."; return; }

    info "Phase 3 — Auto-loading Metasploit modules from SearchSploit results..."

    # Extract MSF-compatible module paths from searchsploit output.
    # SearchSploit lists paths like:  exploit/unix/ftp/vsftpd_234_backdoor
    # We match any token that looks like a valid MSF module path.
    local -a msf_modules=()
    while IFS= read -r line; do
        local path
        path=$(echo "$line" | grep -oE '(exploit|auxiliary|post)/[a-z0-9/_-]+' | head -1)
        [[ -n "$path" ]] && msf_modules+=("$path")
    done < "$ss_txt"

    if [[ ${#msf_modules[@]} -eq 0 ]]; then
        warn "No direct MSF module paths found in searchsploit output."
        warn "  Non-MSF exploits (Python/C scripts) are listed in $ss_txt for manual review."
        return
    fi

    # Deduplicate
    local -a unique_modules=()
    local seen=""
    for mod in "${msf_modules[@]}"; do
        [[ "$seen" == *"|${mod}|"* ]] && continue
        unique_modules+=("$mod")
        seen+="|${mod}|"
    done

    ok "${#unique_modules[@]} MSF module(s) to check:"
    for m in "${unique_modules[@]}"; do echo "    $m"; done

    # Build RC file: use each module, set target, run 'check' (safe — no payload)
    {
        echo "# Auto-generated exploit check resource file"
        echo "# Target : $TARGET"
        echo "# Date   : $(date)"
        echo "# NOTE   : 'check' only — no exploitation is performed"
        echo ""
        echo "workspace $WORKSPACE"
        echo ""
        for mod in "${unique_modules[@]}"; do
            echo "use $mod"
            echo "set RHOSTS $TARGET"
            echo "set THREADS $THREADS"
            # Some exploits need a payload for check to work, use a safe generic one
            echo "set PAYLOAD generic/shell_reverse_tcp"
            echo "set LHOST 127.0.0.1"
            echo "check"
            echo ""
        done
        echo "vulns"
        echo "exit"
    } > "$exploit_rc"

    ok "Exploit check RC → $exploit_rc"
    info "  Running vulnerability checks (no exploitation)..."

    msfconsole -q -r "$exploit_rc" 2>&1 | tee "$exploit_log"

    # Summarise check results
    local vuln_count
    vuln_count=$(grep -ciE "is vulnerable|The target appears" "$exploit_log" 2>/dev/null || echo 0)
    ok "Exploit checks done — $vuln_count confirmed vulnerable module(s) → $exploit_log"
}

# ═══════════════════════════════════════════════════════════════════════════════
#  PHASE 4 — DYNAMIC RESOURCE FILE GENERATION (MSF AUXILIARY SCANNERS)
#  Only load modules for services that are actually open.
# ═══════════════════════════════════════════════════════════════════════════════

# Helper: check if any of the given ports is in OPEN_PORTS
has_port() {
    for p in "$@"; do
        for op in "${OPEN_PORTS[@]}"; do
            [[ "$op" == "$p" ]] && return 0
        done
    done
    return 1
}

# Write a single MSF module block to the resource file
add_module() {
    local rc_file="$1" mod="$2"
    shift 2
    # Remaining args are "key value" pairs for set commands
    {
        echo "use $mod"
        echo "set RHOSTS $TARGET"
        echo "set THREADS $THREADS"
        while [[ $# -ge 2 ]]; do
            echo "set $1 $2"
            shift 2
        done
        echo "set VERBOSE false"
        echo "run -j"
        echo "sleep $TIMEOUT"
        echo ""
    } >> "$rc_file"
}

generate_rc_file() {
    local rc_file="$OUTPUT_DIR/recon.rc"

    info "Phase 4 — Building MSF auxiliary scanner resource file based on open ports..."

    cat > "$rc_file" <<RC
# Auto-generated by msf_recon.sh v${VERSION}
# Target: ${TARGET}  |  Generated: $(date)
# ─────────────────────────────────────────────────────────

workspace -a ${WORKSPACE}
db_nmap -sV --open -T${NMAP_TIMING} ${TARGET}

RC

    # ── FTP (21) ──────────────────────────────────────────────────────────────
    if has_port 21; then
        info "  → Adding FTP scanners (port 21)"
        add_module "$rc_file" auxiliary/scanner/ftp/ftp_version
        add_module "$rc_file" auxiliary/scanner/ftp/anonymous
        add_module "$rc_file" auxiliary/scanner/ftp/ftp_login \
            BLANK_PASSWORDS true STOP_ON_SUCCESS false
    fi

    # ── SSH (22) ──────────────────────────────────────────────────────────────
    if has_port 22; then
        info "  → Adding SSH scanners (port 22)"
        add_module "$rc_file" auxiliary/scanner/ssh/ssh_version
        add_module "$rc_file" auxiliary/scanner/ssh/ssh_enumusers \
            USER_FILE /usr/share/metasploit-framework/data/wordlists/unix_users.txt
        add_module "$rc_file" auxiliary/scanner/ssh/ssh_identify_pubkeys
    fi

    # ── Telnet (23) ───────────────────────────────────────────────────────────
    if has_port 23; then
        info "  → Adding Telnet scanner (port 23)"
        add_module "$rc_file" auxiliary/scanner/telnet/telnet_version
        add_module "$rc_file" auxiliary/scanner/telnet/telnet_login \
            BLANK_PASSWORDS true STOP_ON_SUCCESS false
    fi

    # ── SMTP (25, 587, 465) ───────────────────────────────────────────────────
    if has_port 25 587 465; then
        info "  → Adding SMTP scanners"
        add_module "$rc_file" auxiliary/scanner/smtp/smtp_version
        add_module "$rc_file" auxiliary/scanner/smtp/smtp_enum \
            USER_FILE /usr/share/metasploit-framework/data/wordlists/unix_users.txt
    fi

    # ── DNS (53) ──────────────────────────────────────────────────────────────
    if has_port 53; then
        info "  → Adding DNS scanners (port 53)"
        add_module "$rc_file" auxiliary/scanner/dns/dns_amp
        add_module "$rc_file" auxiliary/gather/dns_info \
            DOMAIN "$TARGET"
    fi

    # ── HTTP / HTTPS (80, 443, 8080, 8443, 8888) ─────────────────────────────
    if has_port 80 443 8080 8443 8888; then
        info "  → Adding HTTP scanners"
        add_module "$rc_file" auxiliary/scanner/http/http_version
        add_module "$rc_file" auxiliary/scanner/http/http_header
        add_module "$rc_file" auxiliary/scanner/http/robots_txt
        add_module "$rc_file" auxiliary/scanner/http/dir_listing
        add_module "$rc_file" auxiliary/scanner/http/options
        add_module "$rc_file" auxiliary/scanner/http/http_put \
            PATH /test_msf_write_check
        add_module "$rc_file" auxiliary/scanner/http/ssl_version
        # Check for common web CVEs
        add_module "$rc_file" auxiliary/scanner/http/shellshock

        # HTTPS-specific
        if has_port 443 8443; then
            add_module "$rc_file" auxiliary/scanner/ssl/openssl_heartbleed \
                RESPONSE_TIMEOUT 10
        fi
    fi

    # ── SMB (139, 445) ────────────────────────────────────────────────────────
    if has_port 139 445; then
        info "  → Adding SMB scanners (ports 139/445)"
        add_module "$rc_file" auxiliary/scanner/smb/smb_version
        add_module "$rc_file" auxiliary/scanner/smb/smb_ms17_010   # EternalBlue
        add_module "$rc_file" auxiliary/scanner/smb/smb_enumshares \
            SpiderShares false
        add_module "$rc_file" auxiliary/scanner/smb/smb_enumusers
        add_module "$rc_file" auxiliary/scanner/smb/smb_login \
            BLANK_PASSWORDS true STOP_ON_SUCCESS false
        add_module "$rc_file" auxiliary/scanner/smb/smb2
        add_module "$rc_file" auxiliary/scanner/smb/pipe_auditor
    fi

    # ── SNMP (161 UDP) ────────────────────────────────────────────────────────
    if has_port 161; then
        info "  → Adding SNMP scanners (port 161)"
        add_module "$rc_file" auxiliary/scanner/snmp/snmp_login \
            VERSION 2c
        add_module "$rc_file" auxiliary/scanner/snmp/snmp_enumusers
        add_module "$rc_file" auxiliary/scanner/snmp/snmp_enum
        add_module "$rc_file" auxiliary/scanner/snmp/snmp_enumshares
    fi

    # ── IMAP / POP3 (110, 143, 993, 995) ─────────────────────────────────────
    if has_port 110 143 993 995; then
        info "  → Adding mail service scanners"
        add_module "$rc_file" auxiliary/scanner/imap/imap_version
        add_module "$rc_file" auxiliary/scanner/pop3/pop3_version
        add_module "$rc_file" auxiliary/scanner/pop3/pop3_login \
            BLANK_PASSWORDS true
    fi

    # ── MySQL (3306) ──────────────────────────────────────────────────────────
    if has_port 3306; then
        info "  → Adding MySQL scanners (port 3306)"
        add_module "$rc_file" auxiliary/scanner/mysql/mysql_version
        add_module "$rc_file" auxiliary/scanner/mysql/mysql_login \
            BLANK_PASSWORDS true USERNAME root STOP_ON_SUCCESS false
        add_module "$rc_file" auxiliary/scanner/mysql/mysql_authbypass_hashdump
        add_module "$rc_file" auxiliary/admin/mysql/mysql_enum
    fi

    # ── PostgreSQL (5432) ─────────────────────────────────────────────────────
    if has_port 5432; then
        info "  → Adding PostgreSQL scanners (port 5432)"
        add_module "$rc_file" auxiliary/scanner/postgres/postgres_version
        add_module "$rc_file" auxiliary/scanner/postgres/postgres_login \
            BLANK_PASSWORDS true STOP_ON_SUCCESS false
    fi

    # ── MSSQL (1433) ──────────────────────────────────────────────────────────
    if has_port 1433; then
        info "  → Adding MSSQL scanners (port 1433)"
        add_module "$rc_file" auxiliary/scanner/mssql/mssql_ping
        add_module "$rc_file" auxiliary/scanner/mssql/mssql_login \
            BLANK_PASSWORDS true STOP_ON_SUCCESS false
        add_module "$rc_file" auxiliary/admin/mssql/mssql_enum
    fi

    # ── Oracle (1521) ─────────────────────────────────────────────────────────
    if has_port 1521; then
        info "  → Adding Oracle DB scanners (port 1521)"
        add_module "$rc_file" auxiliary/scanner/oracle/tnslsnr_version
        add_module "$rc_file" auxiliary/scanner/oracle/oracle_login \
            BLANK_PASSWORDS true
    fi

    # ── RDP (3389) ────────────────────────────────────────────────────────────
    if has_port 3389; then
        info "  → Adding RDP scanners (port 3389)"
        add_module "$rc_file" auxiliary/scanner/rdp/rdp_scanner
        add_module "$rc_file" auxiliary/scanner/rdp/ms12_020_check  # DoS-check (no DoS)
        add_module "$rc_file" auxiliary/scanner/rdp/cve_2019_0708_bluekeep_rce \
            CHECK_ARCH false CHECK_DOS false               # detection only
    fi

    # ── VNC (5900-5910) ───────────────────────────────────────────────────────
    if has_port 5900 5901 5902 5903; then
        info "  → Adding VNC scanners"
        add_module "$rc_file" auxiliary/scanner/vnc/vnc_none_auth
        add_module "$rc_file" auxiliary/scanner/vnc/vnc_login \
            BLANK_PASSWORDS true STOP_ON_SUCCESS false
    fi

    # ── Redis (6379) ──────────────────────────────────────────────────────────
    if has_port 6379; then
        info "  → Adding Redis scanner (port 6379)"
        add_module "$rc_file" auxiliary/scanner/redis/redis_server
    fi

    # ── MongoDB (27017) ───────────────────────────────────────────────────────
    if has_port 27017; then
        info "  → Adding MongoDB scanner (port 27017)"
        add_module "$rc_file" auxiliary/scanner/mongodb/mongodb_login \
            BLANK_PASSWORDS true
    fi

    # ── NFS (2049) ────────────────────────────────────────────────────────────
    if has_port 2049; then
        info "  → Adding NFS scanner (port 2049)"
        add_module "$rc_file" auxiliary/scanner/nfs/nfsmount
    fi

    # ── LDAP (389, 636) ───────────────────────────────────────────────────────
    if has_port 389 636; then
        info "  → Adding LDAP scanners"
        add_module "$rc_file" auxiliary/scanner/ldap/ldap_login \
            BLANK_PASSWORDS true
    fi

    # ── Elasticsearch (9200) ──────────────────────────────────────────────────
    if has_port 9200; then
        info "  → Adding Elasticsearch scanner (port 9200)"
        add_module "$rc_file" auxiliary/scanner/elasticsearch/indices_enum
    fi

    # ── Memcached (11211) ─────────────────────────────────────────────────────
    if has_port 11211; then
        info "  → Adding Memcached scanner (port 11211)"
        add_module "$rc_file" auxiliary/gather/memcached_extractor
    fi

    # ── Docker (2375) ─────────────────────────────────────────────────────────
    if has_port 2375; then
        info "  → Adding Docker API scanner (port 2375 — unauthenticated)"
        add_module "$rc_file" auxiliary/scanner/http/docker_version
    fi

    # ── Finalise: export results ───────────────────────────────────────────────
    cat >> "$rc_file" <<RC

# Wait for background jobs to finish
jobs -K
sleep 5

# Export findings
db_export -f xml -a ${OUTPUT_DIR}/msf_findings.xml
db_export -f csv -a ${OUTPUT_DIR}/msf_findings.csv

vulns
hosts
services
creds

exit
RC

    ok "Resource file → $rc_file"
    local module_count; module_count=$(grep -c '^use ' "$rc_file" || true)
    info "  $module_count module(s) selected for target"
}

# ═══════════════════════════════════════════════════════════════════════════════
#  PHASE 5 — RUN MSFCONSOLE (AUXILIARY SCANNERS)
# ═══════════════════════════════════════════════════════════════════════════════
run_msf() {
    local rc_file="$OUTPUT_DIR/recon.rc"
    local msf_log="$OUTPUT_DIR/msfconsole.log"

    info "Phase 5 — Running Metasploit auxiliary scanners (output → $msf_log)..."
    echo "  This may take several minutes. Progress is logged to the file above."

    msfconsole -q -r "$rc_file" 2>&1 | tee "$msf_log"

    ok "Metasploit run complete"
}

# ═══════════════════════════════════════════════════════════════════════════════
#  PHASE 6 — REPORT
#  Consolidates findings from all phases into a single readable file.
# ═══════════════════════════════════════════════════════════════════════════════
generate_report() {
    local report="$OUTPUT_DIR/report.txt"
    local msf_log="$OUTPUT_DIR/msfconsole.log"
    local ss_txt="$OUTPUT_DIR/searchsploit_results.txt"
    local ex_log="$OUTPUT_DIR/exploits_check.log"

    info "Phase 6 — Generating consolidated report..."

    {
        echo "════════════════════════════════════════════════════════════"
        echo "  CYBR 352 — Network Recon & Exploitation Automation Report"
        echo "  Target    : $TARGET"
        echo "  Workspace : $WORKSPACE"
        echo "  Date      : $(date)"
        echo "════════════════════════════════════════════════════════════"
        echo ""

        echo "── PHASE 1: OPEN PORTS & SERVICES (nmap) ───────────────────"
        if [[ -f "$OUTPUT_DIR/nmap_discovery.txt" ]]; then
            grep -E "^[0-9]+/tcp.*open" "$OUTPUT_DIR/nmap_discovery.txt" \
                || echo "  (no open ports found)"
        fi
        echo ""

        echo "── PHASE 2: EXPLOIT-DB MATCHES (searchsploit) ──────────────"
        if [[ -f "$ss_txt" ]]; then
            # Print only result lines (skip header/separator)
            grep -E '^\s+[^-].*\|' "$ss_txt" | sort -u || echo "  (no matches found)"
        else
            echo "  (searchsploit output not available)"
        fi
        echo ""

        echo "── PHASE 3: VULNERABILITY CHECKS (msf check) ───────────────"
        if [[ -f "$ex_log" ]]; then
            grep -iE "is vulnerable|appears vulnerable|The target|not vulnerable|check failed" \
                "$ex_log" 2>/dev/null | sort -u || echo "  (no check results)"
        else
            echo "  (exploit check log not available)"
        fi
        echo ""

        echo "── PHASE 4+5: AUXILIARY SCANNER FINDINGS (msfconsole) ──────"
        if [[ -f "$msf_log" ]]; then
            grep -E "^\[\+\]|VULNERABLE|is running|version:|Banner:|open|Anonymous" \
                "$msf_log" 2>/dev/null | sort -u | head -200 \
                || echo "  (no findings extracted)"
        fi
        echo ""

        echo "── CREDENTIALS FOUND ────────────────────────────────────────"
        for logfile in "$msf_log" "$ex_log"; do
            [[ -f "$logfile" ]] && \
                grep -iE "login success|credential|password found|cracked" \
                    "$logfile" 2>/dev/null | sort -u || true
        done
        echo ""

        echo "── ALL CVEs / MSBS REFERENCED ───────────────────────────────"
        for logfile in "$msf_log" "$ex_log" "$ss_txt"; do
            [[ -f "$logfile" ]] && \
                grep -oE "CVE-[0-9]+-[0-9]+|MS[0-9]+-[0-9]+" \
                    "$logfile" 2>/dev/null || true
        done | sort -u

        echo ""
        echo "── OUTPUT FILES ─────────────────────────────────────────────"
        ls -lh "$OUTPUT_DIR"/ 2>/dev/null
        echo ""
        echo "════════════════════════════════════════════════════════════"
    } | tee "$report"

    ok "Report saved → $report"
}

# ═══════════════════════════════════════════════════════════════════════════════
#  ARGUMENT PARSING
# ═══════════════════════════════════════════════════════════════════════════════
parse_args() {
    while getopts ":o:w:T:t:j:svh" opt; do
        case "$opt" in
            o) OUTPUT_DIR="$OPTARG"    ;;
            w) WORKSPACE="$OPTARG"     ;;
            T) NMAP_TIMING="$OPTARG"   ;;
            t) TIMEOUT="$OPTARG"       ;;
            j) THREADS="$OPTARG"       ;;
            s) SKIP_DB=true            ;;
            v) VERBOSE=true            ;;
            h) usage                   ;;
            :) die "Option -$OPTARG requires an argument." ;;
           \?) die "Unknown option: -$OPTARG. Use -h for help." ;;
        esac
    done
    shift $(( OPTIND - 1 ))

    [[ $# -eq 0 ]] && { warn "No target specified."; usage; }
    TARGET="$1"
}

# ═══════════════════════════════════════════════════════════════════════════════
#  CLEANUP
# ═══════════════════════════════════════════════════════════════════════════════
cleanup() {
    local rc=$?
    if [[ $rc -ne 0 ]]; then
        warn "Script exited with code $rc. Check logs in $OUTPUT_DIR/"
    fi
}
trap cleanup EXIT

# ═══════════════════════════════════════════════════════════════════════════════
#  MAIN
# ═══════════════════════════════════════════════════════════════════════════════
main() {
    parse_args "$@"

    [[ $EUID -ne 0 ]] && die "Must be run as root:  sudo $PROG $*"

    mkdir -p "$OUTPUT_DIR"

    banner
    check_deps
    validate_target
    init_db

    # Phase 1 — nmap: service discovery, save XML + text
    run_nmap
    parse_nmap_results

    # Phase 2 — searchsploit: cross-reference service versions against Exploit-DB
    run_searchsploit

    # Phase 3 — auto-load matching MSF exploits and run safe 'check' (no exploitation)
    autoload_exploits

    # Phase 4+5 — MSF auxiliary scanners: targeted by open ports
    generate_rc_file
    run_msf

    # Phase 6 — consolidated report
    generate_report

    echo ""
    ok "Done. All results in: $OUTPUT_DIR/"
    echo ""
    printf "  ${BLD}%-24s${RST} %s\n" "Nmap scan:"           "$OUTPUT_DIR/nmap_discovery.txt"
    printf "  ${BLD}%-24s${RST} %s\n" "SearchSploit results:" "$OUTPUT_DIR/searchsploit_results.txt"
    printf "  ${BLD}%-24s${RST} %s\n" "Exploit check RC:"     "$OUTPUT_DIR/exploits_check.rc"
    printf "  ${BLD}%-24s${RST} %s\n" "Exploit check log:"    "$OUTPUT_DIR/exploits_check.log"
    printf "  ${BLD}%-24s${RST} %s\n" "MSF auxiliary RC:"     "$OUTPUT_DIR/recon.rc"
    printf "  ${BLD}%-24s${RST} %s\n" "MSF auxiliary log:"    "$OUTPUT_DIR/msfconsole.log"
    printf "  ${BLD}%-24s${RST} %s\n" "Findings XML:"         "$OUTPUT_DIR/msf_findings.xml"
    printf "  ${BLD}%-24s${RST} %s\n" "Final report:"         "$OUTPUT_DIR/report.txt"
    echo ""
}

main "$@"
