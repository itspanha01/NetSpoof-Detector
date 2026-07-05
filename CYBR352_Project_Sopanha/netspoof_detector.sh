#!/bin/bash
# ==============================================================================
# netspoof_detector.sh — ARP / DHCP / DNS Spoofing Detector
# CYBR 352 Project
#
# Captures network traffic for a fixed time window, then looks for the
# signatures of three common spoofing attacks:
#   1) ARP Spoofing   — an IP address's MAC address changes
#   2) Rogue DHCP     — more than one DHCP server answers on the segment
#   3) DNS Spoofing   — two different answers arrive for the same DNS query
#
# Design note: to keep the logic easy to follow, each monitor works in two
# simple steps instead of parsing packets live:
#   Step 1: run tcpdump for N seconds and save everything to a temp file.
#   Step 2: read that file with plain grep/awk/sort/uniq and decide what
#           to alert on.
# This trades a little bit of "real-time" responsiveness for code that only
# uses beginner-level Bash tools (no regex capture groups, no associative
# arrays).
#
# Must be run as root (raw packet capture requires it).
# ==============================================================================

set -euo pipefail

# ── Global Configuration ─────────────────────────────────────────────────────
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LOG_DIR="${SCRIPT_DIR}/logs"
ARP_DB="${LOG_DIR}/arp_bindings.db"
REPORT="${LOG_DIR}/report_$(date +%F_%H%M%S).log"
TRUSTED_DNS="1.1.1.1"          # known-good resolver used for cross-checks
DEFAULT_DURATION=30            # seconds, used when user doesn't override

mkdir -p "$LOG_DIR"
touch "$ARP_DB"

# ── Logging Helpers ──────────────────────────────────────────────────────────
# Informational messages go to stdout; alerts/errors also go to stderr so
# they never get lost if the script's normal output is redirected/piped.
log_info()  { echo "[INFO]  $(date '+%T') $*" | tee -a "$REPORT"; }
log_alert() { echo "[ALERT] $(date '+%T') $*" | tee -a "$REPORT" >&2; }
log_error() { echo "[ERROR] $(date '+%T') $*" >&2; }

# ── Dependency Checker ───────────────────────────────────────────────────────
# Usage: check_deps tcpdump dig ip awk grep timeout
check_deps() {
    local missing=""
    for cmd in "$@"; do
        if ! command -v "$cmd" >/dev/null 2>&1; then
            missing="$missing $cmd"
        fi
    done
    if [[ -n "$missing" ]]; then
        log_error "Missing required tool(s):$missing"
        log_error "Install with: sudo apt install tcpdump dnsutils iproute2"
        exit 1
    fi
}

# ── Root Check ───────────────────────────────────────────────────────────────
require_root() {
    if [[ $EUID -ne 0 ]]; then
        log_error "This mode requires root (raw packet capture). Re-run with sudo."
        exit 1
    fi
}

# ── Interface Detection / Validation ────────────────────────────────────────
detect_iface() {
    local iface
    iface="$(ip route show default 2>/dev/null | awk '/default/ {print $5; exit}')"
    if [[ -z "$iface" ]]; then
        log_error "Could not auto-detect a default network interface."
        exit 1
    fi
    echo "$iface"
}

validate_iface() {
    local iface="$1"
    if ! ip link show "$iface" >/dev/null 2>&1; then
        log_error "Interface '$iface' does not exist."
        exit 1
    fi
}

# ── Input Validation ─────────────────────────────────────────────────────────
# Uses simple "case" pattern matching instead of regex, so it's easy to read
# for anyone who knows basic glob patterns (*, ?, [...]).
validate_duration() {
    local d="$1"
    case "$d" in
        ''|*[!0-9]*)
            log_error "Duration must be a whole number of seconds. Got: '$d'"
            exit 1
            ;;
    esac
    if [[ "$d" -lt 5 ]]; then
        log_error "Duration must be at least 5 seconds. Got: '$d'"
        exit 1
    fi
}

validate_domain() {
    local d="$1"
    case "$d" in
        *.*[a-zA-Z]*)
            : # contains a dot and at least one letter -- good enough
            ;;
        *)
            log_error "'$d' does not look like a valid domain name."
            exit 1
            ;;
    esac
}

# ── Module 1: ARP Spoof Monitor ──────────────────────────────────────────────
# Detects IP->MAC binding changes (classic ARP cache poisoning signature).
# Persists known bindings in $ARP_DB so it also catches attacks that started
# before this run (compares against a baseline captured earlier).
arp_monitor() {
    local iface="$1" duration="$2"
    require_root
    check_deps tcpdump awk grep sort timeout

    log_info "ARP monitor started on '$iface' for ${duration}s (baseline: $(wc -l < "$ARP_DB") known bindings)"

    local tmp_capture tmp_pairs tmp_unique
    tmp_capture="$(mktemp)"
    tmp_pairs="$(mktemp)"
    tmp_unique="$(mktemp)"

    # Step 1: capture ARP traffic for a fixed window.
    timeout "$duration" tcpdump -l -n -i "$iface" arp > "$tmp_capture" 2>/dev/null

    # Step 2: pull "IP MAC" out of every reply line, e.g.:
    #   "14:22:10.123456 ARP, Reply 192.168.56.10 is-at 08:00:27:aa:bb:cc, length 46"
    # Field 4 is the IP, field 6 is the MAC (with a trailing comma removed).
    grep "Reply" "$tmp_capture" \
        | awk '{gsub(",", "", $6); print $4, $6}' > "$tmp_pairs"

    local new_binding_count=0
    local flap_alert_count=0

    while read -r ip mac; do
        [[ -z "$ip" ]] && continue
        local known
        known="$(grep "^${ip} " "$ARP_DB" | awk '{print $2}')"

        if [[ -z "$known" ]]; then
            echo "$ip $mac" >> "$ARP_DB"
            new_binding_count=$((new_binding_count + 1))
            log_info "New binding learned: $ip -> $mac"
        elif [[ "$known" != "$mac" ]]; then
            flap_alert_count=$((flap_alert_count + 1))
            log_alert "ARP SPOOF SUSPECTED: $ip was $known, now claimed by $mac"
            sed -i "s/^${ip} .*/${ip} ${mac}/" "$ARP_DB"
        fi
    done < "$tmp_pairs"

    # An IP claimed by more than one distinct MAC during this single window
    # ("flapping") is a stronger real-time signal than the baseline check
    # above, since it doesn't need a prior run to compare against.
    sort -u "$tmp_pairs" > "$tmp_unique"
    awk '{print $1}' "$tmp_unique" | sort | uniq -c | while read -r count ip; do
        if [[ "$count" -gt 1 ]]; then
            log_alert "MAC FLAPPING for $ip: $count different MACs seen in ${duration}s"
        fi
    done

    rm -f "$tmp_capture" "$tmp_pairs" "$tmp_unique"
    log_info "ARP monitor finished. New bindings: $new_binding_count, Flap alerts: $flap_alert_count"
}

# ── Module 2: Rogue DHCP Server Monitor ─────────────────────────────────────
# Sniffs DHCP server->client traffic (UDP src port 67). If more than one
# distinct server IP replies during the window, flags a rogue DHCP server.
dhcp_monitor() {
    local iface="$1" duration="$2"
    require_root
    check_deps tcpdump awk grep sort timeout

    log_info "DHCP monitor started on '$iface' for ${duration}s"

    local tmp_capture="$(mktemp)"
    local tmp_servers="$(mktemp)"

    # Step 1: capture DHCP traffic for a fixed window.
    timeout "$duration" tcpdump -l -n -i "$iface" udp and \(port 67 or port 68\) \
        > "$tmp_capture" 2>/dev/null

    # Step 2: keep only server replies, e.g.:
    #   "IP 192.168.56.1.67 > 192.168.56.255.68: BOOTP/DHCP, Reply, length 300"
    # Field 2 is "<server_ip>.67" -- strip the ".67" to get just the IP.
    grep -E "\.67 > .*BOOTP/DHCP, Reply" "$tmp_capture" \
        | awk '{sub(/\.67$/, "", $2); print $2}' > "$tmp_servers"

    local unique_servers count
    unique_servers="$(sort -u "$tmp_servers")"
    count=$(echo "$unique_servers" | grep -c .)

    if [[ "$count" -eq 0 ]]; then
        log_info "No DHCP server traffic observed in this window."
    elif [[ "$count" -eq 1 ]]; then
        log_info "Single DHCP server observed: $unique_servers (normal)"
    else
        log_alert "ROGUE DHCP SUSPECTED: ${count} distinct DHCP servers responded:"
        echo "$unique_servers" | while read -r s; do log_alert "   - $s"; done
    fi

    rm -f "$tmp_capture" "$tmp_servers"
}

# ── Module 3: DNS Spoof Monitor ─────────────────────────────────────────────
# (a) Passive: watches for two different answers to the same DNS
#     transaction ID (classic race-condition spoof signature used by tools
#     like dnsspoof/ettercap).
# (b) Active: cross-checks a resolved domain against a trusted resolver.
dns_monitor() {
    local iface="$1" duration="$2"
    require_root
    check_deps tcpdump awk grep sort cut timeout

    log_info "DNS monitor started on '$iface' for ${duration}s (passive mode)"

    local tmp_capture tmp_fields tmp_pairs tmp_conflicts
    tmp_capture="$(mktemp)"
    tmp_fields="$(mktemp)"
    tmp_pairs="$(mktemp)"
    tmp_conflicts="$(mktemp)"

    # Step 1: capture DNS traffic for a fixed window.
    timeout "$duration" tcpdump -l -n -i "$iface" udp port 53 > "$tmp_capture" 2>/dev/null

    # Step 2: keep only DNS responses with an A-record answer, e.g.:
    #   "IP 192.168.56.1.53 > 192.168.56.10.54321: 51234 1/0/0 example.com. A 93.184.216.34 (60)"
    # Fields: $3=server.53  $6=txn-id  $8=domain  $10=answer-ip
    grep -E "\.53 > " "$tmp_capture" | grep " A " \
        | awk '{sub(/\.53$/, "", $3); print $6, $3, $10, $8}' > "$tmp_fields"

    # One line per (transaction-id, server:answer) combination, de-duplicated.
    awk '{print $1, $2":"$3}' "$tmp_fields" | sort -u > "$tmp_pairs"

    # If the same transaction id shows up more than once here, it means two
    # DIFFERENT answers arrived for the same query -- the DNS-spoofing
    # race-condition signature.
    cut -d' ' -f1 "$tmp_pairs" | sort | uniq -c \
        | awk '$1 > 1 {print $2}' > "$tmp_conflicts"

    while read -r txn; do
        local domain
        domain="$(awk -v t="$txn" '$1 == t {print $4; exit}' "$tmp_fields")"
        log_alert "DNS SPOOF SUSPECTED: conflicting answers for txn-id $txn ($domain)"
        grep "^${txn} " "$tmp_pairs" | while read -r _ answer; do
            log_alert "   seen: $answer"
        done
    done < "$tmp_conflicts"

    rm -f "$tmp_capture" "$tmp_fields" "$tmp_pairs" "$tmp_conflicts"
    log_info "DNS passive monitor finished."
}

dns_crosscheck() {
    local domain="$1"
    check_deps dig
    validate_domain "$domain"

    log_info "Cross-checking '$domain' against system resolver vs. trusted resolver ($TRUSTED_DNS)"

    local local_answer trusted_answer
    local_answer="$(dig +short +time=3 +tries=1 "$domain" A | sort -u | tr '\n' ',')"
    trusted_answer="$(dig +short +time=3 +tries=1 "@${TRUSTED_DNS}" "$domain" A | sort -u | tr '\n' ',')"

    if [[ -z "$local_answer" || -z "$trusted_answer" ]]; then
        log_error "Could not resolve '$domain' via one or both resolvers."
        return 1
    fi

    log_info "System resolver  -> $local_answer"
    log_info "Trusted resolver -> $trusted_answer"

    if [[ "$local_answer" != "$trusted_answer" ]]; then
        log_alert "DNS MISMATCH for '$domain': system resolver disagrees with trusted resolver."
    else
        log_info "No mismatch. '$domain' resolves consistently."
    fi
}

# ── Module 4: Run all monitors one after another ────────────────────────────
# (Kept sequential instead of backgrounded/parallel jobs, so the control
# flow is a plain series of function calls -- easier to trace than
# background processes + wait.)
run_all() {
    local iface="$1" duration="$2"
    require_root
    log_info "Running ARP, then DHCP, then DNS monitor, ${duration}s each ..."

    arp_monitor "$iface" "$duration"
    dhcp_monitor "$iface" "$duration"
    dns_monitor "$iface" "$duration"

    log_info "All monitors finished. Full report: $REPORT"
}

# ── Menu ─────────────────────────────────────────────────────────────────────
show_menu() {
    echo "================================================"
    echo " Network Spoofing Detector"
    echo "================================================"
    echo " [1] Start ARP Spoof Monitor"
    echo " [2] Start DHCP Spoof Monitor"
    echo " [3] Start DNS Spoof Monitor (passive)"
    echo " [4] DNS Cross-Check a Domain (active)"
    echo " [5] Run ALL monitors, one after another"
    echo " [0] Exit"
    echo "================================================"
}

prompt_duration() {
    local d
    read -rp "Monitoring duration in seconds [default ${DEFAULT_DURATION}]: " d
    d="${d:-$DEFAULT_DURATION}"
    validate_duration "$d"
    echo "$d"
}

main() {
    check_deps tcpdump dig ip awk grep sort cut timeout

    local iface
    iface="$(detect_iface)"
    read -rp "Network interface to monitor [default ${iface}]: " user_iface
    iface="${user_iface:-$iface}"
    validate_iface "$iface"

    while true; do
        show_menu
        read -rp "Choose an option: " choice
        case "$choice" in
            1)
                dur="$(prompt_duration)"
                arp_monitor "$iface" "$dur"
                ;;
            2)
                dur="$(prompt_duration)"
                dhcp_monitor "$iface" "$dur"
                ;;
            3)
                dur="$(prompt_duration)"
                dns_monitor "$iface" "$dur"
                ;;
            4)
                read -rp "Domain to check (e.g. example.com): " domain
                dns_crosscheck "$domain" || true
                ;;
            5)
                dur="$(prompt_duration)"
                run_all "$iface" "$dur"
                ;;
            0)
                log_info "Exiting. Report saved to $REPORT"
                exit 0
                ;;
            *)
                log_error "Invalid option: $choice"
                ;;
        esac
    done
}

main "$@"
