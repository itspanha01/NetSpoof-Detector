#!/bin/bash
# ==============================================================================
# netspoof_detector.sh — ARP / DHCP / DNS Spoofing Detector
# CYBR 352 Project
#
# Passively monitors a local network segment for the three most common
# link-layer / L3 spoofing attacks:
#   1) ARP Spoofing   — IP-to-MAC binding changes ("MAC flapping")
#   2) Rogue DHCP     — more than one DHCP server answering on the segment
#   3) DNS Spoofing   — conflicting DNS answers for the same query, or a
#                        mismatch against a trusted resolver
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
log_info()  { echo "[INFO]  $(date '+%T') $*" | tee -a "$REPORT"; }
log_alert() { echo "[ALERT] $(date '+%T') $*" | tee -a "$REPORT" >&2; }
log_error() { echo "[ERROR] $(date '+%T') $*" >&2; }

# ── Dependency Checker ───────────────────────────────────────────────────────
# Usage: check_deps tcpdump dig ip awk grep timeout
check_deps() {
    local missing=()
    for cmd in "$@"; do
        command -v "$cmd" >/dev/null 2>&1 || missing+=("$cmd")
    done
    if (( ${#missing[@]} > 0 )); then
        log_error "Missing required tool(s): ${missing[*]}"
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
validate_duration() {
    local d="$1"
    if ! [[ "$d" =~ ^[0-9]+$ ]] || (( d < 5 )); then
        log_error "Duration must be a whole number of seconds, >= 5. Got: '$d'"
        exit 1
    fi
}

validate_domain() {
    local d="$1"
    if ! [[ "$d" =~ ^([a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$ ]]; then
        log_error "'$d' does not look like a valid domain name."
        exit 1
    fi
}

# ── Module 1: ARP Spoof Monitor ──────────────────────────────────────────────
# Detects IP->MAC binding changes (classic ARP cache poisoning signature).
# Persists known bindings in $ARP_DB so it also catches attacks that started
# before this run (e.g. compare against a baseline captured earlier).
arp_monitor() {
    local iface="$1" duration="$2"
    require_root
    check_deps tcpdump awk grep timeout

    log_info "ARP monitor started on '$iface' for ${duration}s (baseline: $(wc -l < "$ARP_DB") known bindings)"

    declare -A seen_macs_per_ip
    local flap_count=0 new_binding_count=0

    while IFS= read -r line; do
        # Example line: "Reply 192.168.56.10 is-at 08:00:27:aa:bb:cc, length 46"
        if [[ "$line" =~ Reply\ ([0-9]{1,3}(\.[0-9]{1,3}){3})\ is-at\ ([0-9a-fA-F]{2}(:[0-9a-fA-F]{2}){5}) ]]; then
            local ip="${BASH_REMATCH[1]}" mac="${BASH_REMATCH[3]}"
            local known
            known="$(grep -m1 "^${ip} " "$ARP_DB" 2>/dev/null | awk '{print $2}' || true)"

            if [[ -z "$known" ]]; then
                echo "$ip $mac" >> "$ARP_DB"
                new_binding_count=$((new_binding_count + 1))
                log_info "New binding learned: $ip -> $mac"
            elif [[ "$known" != "$mac" ]]; then
                flap_count=$((flap_count + 1))
                log_alert "ARP SPOOF SUSPECTED: $ip was $known, now claimed by $mac"
                sed -i "s/^${ip} .*/${ip} ${mac}/" "$ARP_DB"
            fi

            # Track how many distinct MACs claim this IP during THIS run only
            seen_macs_per_ip["$ip"]="${seen_macs_per_ip[$ip]:-}${mac} "
        fi
    done < <(timeout "$duration" tcpdump -l -n -i "$iface" arp 2>/dev/null)

    for ip in "${!seen_macs_per_ip[@]}"; do
        local unique_count
        unique_count=$(echo "${seen_macs_per_ip[$ip]}" | tr ' ' '\n' | sort -u | grep -c .)
        if (( unique_count > 1 )); then
            log_alert "MAC FLAPPING for $ip: ${unique_count} different MACs seen in ${duration}s"
        fi
    done

    log_info "ARP monitor finished. New bindings: $new_binding_count, Flap alerts: $flap_count"
}

# ── Module 2: Rogue DHCP Server Monitor ─────────────────────────────────────
# Sniffs DHCP server->client traffic (UDP src port 67). If more than one
# distinct server IP replies during the window, flags a rogue DHCP server.
dhcp_monitor() {
    local iface="$1" duration="$2"
    require_root
    check_deps tcpdump awk sort timeout

    log_info "DHCP monitor started on '$iface' for ${duration}s"

    local tmp_servers
    tmp_servers="$(mktemp)"
    trap 'rm -f "$tmp_servers"' RETURN

    while IFS= read -r line; do
        # Example: "IP 192.168.56.1.67 > 192.168.56.255.68: BOOTP/DHCP, Reply, length 300"
        if [[ "$line" =~ IP\ ([0-9]{1,3}(\.[0-9]{1,3}){3})\.67\ \>.*BOOTP/DHCP,\ Reply ]]; then
            echo "${BASH_REMATCH[1]}" >> "$tmp_servers"
        fi
    done < <(timeout "$duration" tcpdump -l -n -i "$iface" udp and \(port 67 or port 68\) 2>/dev/null)

    local unique_servers
    unique_servers="$(sort -u "$tmp_servers" 2>/dev/null || true)"
    local count
    count=$(echo "$unique_servers" | grep -c . || true)

    if (( count == 0 )); then
        log_info "No DHCP server traffic observed in this window."
    elif (( count == 1 )); then
        log_info "Single DHCP server observed: $unique_servers (normal)"
    else
        log_alert "ROGUE DHCP SUSPECTED: ${count} distinct DHCP servers responded:"
        while IFS= read -r s; do log_alert "   - $s"; done <<< "$unique_servers"
    fi
}

# ── Module 3: DNS Spoof Monitor ─────────────────────────────────────────────
# (a) Passive: watches for two different answers to the same DNS
#     transaction ID (classic race-condition spoof signature used by tools
#     like dnsspoof/ettercap).
# (b) Active: cross-checks a resolved domain against a trusted resolver.
dns_monitor() {
    local iface="$1" duration="$2"
    require_root
    check_deps tcpdump awk timeout

    log_info "DNS monitor started on '$iface' for ${duration}s (passive mode)"

    declare -A txn_answer

    while IFS= read -r line; do
        # Example: "IP 192.168.56.1.53 > 192.168.56.10.54321: 51234 1/0/0 example.com. A 93.184.216.34 (60)"
        if [[ "$line" =~ IP\ ([0-9.]+)\.53\ \>\ [0-9.]+\.[0-9]+:\ ([0-9]+)\ [^[:space:]]+\ ([^[:space:]]+)\ A\ ([0-9.]+) ]]; then
            local server="${BASH_REMATCH[1]}" txn="${BASH_REMATCH[2]}"
            local domain="${BASH_REMATCH[3]}" answer="${BASH_REMATCH[4]}"
            local key="${server}:${answer}"

            if [[ -z "${txn_answer[$txn]:-}" ]]; then
                txn_answer["$txn"]="$key"
            elif [[ "${txn_answer[$txn]}" != "$key" ]]; then
                log_alert "DNS SPOOF SUSPECTED: conflicting answers for txn-id $txn ($domain)"
                log_alert "   first:  ${txn_answer[$txn]}"
                log_alert "   second: $key"
            fi
        fi
    done < <(timeout "$duration" tcpdump -l -n -i "$iface" udp port 53 2>/dev/null)

    log_info "DNS passive monitor finished."
}

dns_crosscheck() {
    local domain="$1"
    check_deps dig
    validate_domain "$domain"

    log_info "Cross-checking '$domain' against system resolver vs. trusted resolver ($TRUSTED_DNS)"

    local local_answer trusted_answer
    local_answer="$(dig +short +time=3 +tries=1 "$domain" A | sort -u | tr '\n' ',' || true)"
    trusted_answer="$(dig +short +time=3 +tries=1 "@${TRUSTED_DNS}" "$domain" A | sort -u | tr '\n' ',' || true)"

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

# ── Module 4: Run all monitors concurrently ─────────────────────────────────
run_all() {
    local iface="$1" duration="$2"
    require_root
    log_info "Running ARP + DHCP + DNS monitors in parallel for ${duration}s ..."

    arp_monitor "$iface" "$duration" &
    local pid_arp=$!
    dhcp_monitor "$iface" "$duration" &
    local pid_dhcp=$!
    dns_monitor "$iface" "$duration" &
    local pid_dns=$!

    trap 'kill "$pid_arp" "$pid_dhcp" "$pid_dns" 2>/dev/null || true' INT TERM

    wait "$pid_arp" "$pid_dhcp" "$pid_dns"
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
    echo " [5] Run ALL monitors together"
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
    check_deps tcpdump dig ip awk grep sort timeout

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
