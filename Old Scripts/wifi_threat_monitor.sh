#!/usr/bin/env bash
# ═══════════════════════════════════════════════════════════════════════════════
#  wifi_threat_monitor.sh — Public WiFi Threat Monitor v2.0
#  Passive, defensive network security tool. Run as root on Linux.
#  License: MIT — Defensive / educational use only.
# ═══════════════════════════════════════════════════════════════════════════════

set -euo pipefail
IFS=$'\n\t'

# ── Identity ──────────────────────────────────────────────────────────────────
readonly PROG="$(basename "$0")"
readonly VERSION="2.0.0"

# ── Runtime state directory (PID-scoped, cleaned up on exit) ──────────────────
readonly RUN_DIR="/tmp/wifi_monitor_$$"
readonly PID_LOCK="/tmp/wifi_monitor.pid"
readonly BASELINE_FILE="$RUN_DIR/baseline"
readonly WHITELIST_FILE="$RUN_DIR/whitelist"
readonly ALERT_DIR="$RUN_DIR/alerts"
readonly MAC_PREV_FILE="$RUN_DIR/mac_prev"
readonly MAC_CURR_FILE="$RUN_DIR/mac_curr"

# ── Defaults (all overridable via CLI) ────────────────────────────────────────
SCAN_INTERVAL=30
ALERT_COOLDOWN=300        # seconds before the same alert fires again
MAC_FLOOD_THRESHOLD=20    # new MACs per cycle to trigger flood alert
INTERFACE=""
LOG_FILE="wifi_monitor_$(date +%F).log"
VERBOSE=false
QUIET=false
ONCE=false
NOTIFY=false

# ── Fixed-IP DNS targets — immune to CDN/GeoDNS false positives ──────────────
# These hostnames are guaranteed to always resolve to exactly one IP.
# A mismatch means the resolver is lying, not just returning a different edge node.
readonly -a DNS_PROBE_HOSTS=( "one.one.one.one" "dns.google" "resolver1.opendns.com" )
readonly -a DNS_PROBE_EXPECT=( "1.1.1.1"         "8.8.8.8"   "208.67.222.222"        )

# ── ANSI colors — disabled automatically when stdout is not a terminal ─────────
if [[ -t 1 ]]; then
    RED='\033[0;31m'  LRED='\033[1;31m'
    YEL='\033[0;33m'  LYEL='\033[1;33m'
    GRN='\033[0;32m'  LGRN='\033[1;32m'
    CYN='\033[0;36m'  LCYN='\033[1;36m'
    BLD='\033[1m'     RST='\033[0m'
else
    RED='' LRED='' YEL='' LYEL='' GRN='' LGRN='' CYN='' LCYN='' BLD='' RST=''
fi

# ── Per-scan status strings (reset each cycle) ────────────────────────────────
ST_ARP=""  ST_DNS=""  ST_DHCP=""  ST_TWIN=""
ST_SSL=""  ST_FLOOD="" ST_DEV=""  ST_PROMISC=""
THREAT_LEVEL="LOW"

# ── Live network values (updated each cycle) ──────────────────────────────────
INTERFACE_IP=""  GATEWAY_IP=""  GATEWAY_MAC=""  SSID=""

# ═══════════════════════════════════════════════════════════════════════════════
#  USAGE
# ═══════════════════════════════════════════════════════════════════════════════
usage() {
    cat <<EOF
${BLD}WiFi Threat Monitor v${VERSION}${RST}
Passive, defensive network threat monitor for public WiFi.

${BLD}Usage:${RST}
  sudo $PROG [OPTIONS]

${BLD}Options:${RST}
  -i IFACE   Interface to monitor (default: auto-detect wireless)
  -l FILE    Log file path        (default: wifi_monitor_DATE.log)
  -s SECS    Scan interval        (default: $SCAN_INTERVAL)
  -c SECS    Alert cooldown       (default: $ALERT_COOLDOWN — suppresses duplicate alerts)
  -t COUNT   MAC flood threshold  (default: $MAC_FLOOD_THRESHOLD new MACs/cycle)
  -n         Desktop notifications via notify-send
  -q         Quiet mode — no live dashboard, warnings to stderr only
  -1         Single scan then exit
  -v         Verbose / debug output
  -h         Show this help

${BLD}Install dependencies:${RST}
  sudo apt install arp-scan tcpdump net-tools network-manager iw wireless-tools dnsutils curl

${BLD}Examples:${RST}
  sudo $PROG                        # auto-detect interface, 30s interval
  sudo $PROG -i wlan0 -s 60 -n      # custom interface, 60s, desktop alerts
  sudo $PROG -1 -v                  # single verbose scan
  sudo $PROG -q -l /var/log/wifi.log  # headless / syslog-style
EOF
    exit 0
}

# ═══════════════════════════════════════════════════════════════════════════════
#  CORE UTILITIES
# ═══════════════════════════════════════════════════════════════════════════════
die() { echo -e "${LRED}[FATAL] $*${RST}" >&2; exit 1; }

log() {
    local level="$1"; shift
    local msg="$*"
    local ts; ts="$(date '+%Y-%m-%d %H:%M:%S')"
    local line="[$ts] [$level] $msg"

    echo "$line" >> "$LOG_FILE"

    if [[ "$QUIET" == true ]]; then
        # Quiet mode: only WARNING/CRITICAL go to stderr
        case "$level" in WARNING|CRITICAL) echo "$line" >&2 ;; esac
        return
    fi

    case "$level" in
        CRITICAL) echo -e "${LRED}${line}${RST}" ;;
        WARNING)  echo -e "${LYEL}${line}${RST}" ;;
        INFO)     $VERBOSE && echo -e "${CYN}${line}${RST}" || true ;;
        DEBUG)    $VERBOSE && echo -e "${RST}${line}${RST}" || true ;;
    esac
}

# Returns 0 if the alert should fire, 1 if still within cooldown.
# Deduplication prevents the same alert spamming every scan cycle.
should_alert() {
    local key="${1//[^a-zA-Z0-9_]/_}"
    local stamp="$ALERT_DIR/$key"
    local now; now="$(date +%s)"

    if [[ -f "$stamp" ]]; then
        local last; last="$(cat "$stamp")"
        (( now - last < ALERT_COOLDOWN )) && return 1
    fi

    echo "$now" > "$stamp"
    return 0
}

send_notify() {
    local urgency="$1" title="$2" body="$3"
    [[ "$NOTIFY" == true ]] || return 0
    command -v notify-send &>/dev/null && \
        notify-send -u "$urgency" "$title" "$body" 2>/dev/null || true
}

escalate() {
    local level="$1"   # HIGH or MEDIUM
    case "$level" in
        HIGH)   THREAT_LEVEL="HIGH" ;;
        MEDIUM) [[ "$THREAT_LEVEL" != "HIGH" ]] && THREAT_LEVEL="MEDIUM" ;;
    esac
}

# ── Dependency check ──────────────────────────────────────────────────────────
check_deps() {
    local missing=()
    for cmd in arp-scan tcpdump arp nmcli iw dig curl ip; do
        command -v "$cmd" &>/dev/null || missing+=("$cmd")
    done
    if [[ ${#missing[@]} -gt 0 ]]; then
        echo -e "${YEL}[!] Missing tools: ${missing[*]}${RST}"
        echo "    sudo apt install arp-scan tcpdump net-tools network-manager iw wireless-tools dnsutils curl"
        die "Install missing dependencies and retry."
    fi
}

# ── PID lock — prevent duplicate instances ────────────────────────────────────
acquire_lock() {
    if [[ -f "$PID_LOCK" ]]; then
        local old_pid; old_pid="$(cat "$PID_LOCK")"
        if kill -0 "$old_pid" 2>/dev/null; then
            die "Another instance is running (PID $old_pid). Stop it first or delete $PID_LOCK."
        fi
    fi
    echo $$ > "$PID_LOCK"
}

# ── Network info ──────────────────────────────────────────────────────────────
detect_interface() {
    [[ -n "$INTERFACE" ]] && { ip link show "$INTERFACE" &>/dev/null || die "Interface $INTERFACE not found."; return; }

    # Prefer wireless (iw), fall back to default route interface
    INTERFACE=$(iw dev 2>/dev/null | awk '/Interface/ {print $2; exit}')
    [[ -z "$INTERFACE" ]] && INTERFACE=$(ip route 2>/dev/null | awk '/default/ {print $5; exit}')
    [[ -z "$INTERFACE" ]] && die "Cannot detect a network interface. Specify one with -i IFACE."
}

gather_network_info() {
    GATEWAY_IP=$(ip route 2>/dev/null | awk '/default/ {print $3; exit}')
    INTERFACE_IP=$(ip -4 addr show "$INTERFACE" 2>/dev/null | awk '/inet / {gsub(/\/.*/, "", $2); print $2; exit}')
    GATEWAY_MAC=$(arp -n "$GATEWAY_IP" 2>/dev/null | awk '/ether/ {print $3; exit}')
    SSID=$(nmcli -t -f active,ssid dev wifi 2>/dev/null | awk -F: '/^yes:/ {print $2; exit}')
    SSID="${SSID:-[wired / no SSID]}"
}

# ═══════════════════════════════════════════════════════════════════════════════
#  MODULE 1 — BASELINE SNAPSHOT
# ═══════════════════════════════════════════════════════════════════════════════
build_baseline() {
    log INFO "Scanning network for baseline on interface $INTERFACE..."
    arp-scan --interface="$INTERFACE" --localnet 2>/dev/null \
        | awk '/^[0-9]/ {print $1, $2}' > "$BASELINE_FILE"

    # Whitelist = every device present at startup (user can edit between runs)
    cp "$BASELINE_FILE" "$WHITELIST_FILE"

    # Persist gateway identity for ARP spoof comparison
    echo "__GW_IP=$GATEWAY_IP"   >> "$BASELINE_FILE"
    echo "__GW_MAC=$GATEWAY_MAC" >> "$BASELINE_FILE"

    local count; count=$(grep -c '^[0-9]' "$BASELINE_FILE" 2>/dev/null || echo 0)
    echo "$count" > "$MAC_PREV_FILE"

    log INFO "Baseline: $count device(s). Gateway $GATEWAY_IP → ${GATEWAY_MAC:-unknown}"
}

# ═══════════════════════════════════════════════════════════════════════════════
#  MODULE 2 — ARP SPOOFING
#  Detects: gateway MAC change, duplicate IPs, any MAC change since baseline.
# ═══════════════════════════════════════════════════════════════════════════════
detect_arp_spoof() {
    local saved_mac; saved_mac=$(awk -F= '/^__GW_MAC=/ {print $2}' "$BASELINE_FILE")
    local current_mac; current_mac=$(arp -n "$GATEWAY_IP" 2>/dev/null | awk '/ether/ {print $3; exit}')

    # Gateway MAC disappeared from ARP cache (aggressive spoofing / cache flush)
    if [[ -z "$current_mac" ]]; then
        ST_ARP="⚠️  NO ARP ENTRY"
        escalate MEDIUM
        return
    fi

    # Gateway MAC changed — clearest sign of ARP poisoning
    if [[ -n "$saved_mac" && "$current_mac" != "$saved_mac" ]]; then
        ST_ARP="🚨 SPOOFED (was $saved_mac)"
        escalate HIGH
        if should_alert "arp_gw_mac"; then
            log CRITICAL "ARP SPOOFING: Gateway $GATEWAY_IP MAC changed $saved_mac → $current_mac"
            send_notify critical "ARP Spoofing Detected" \
                "Gateway MAC changed from $saved_mac to $current_mac — possible MITM. Disconnect now."
        fi
        return
    fi

    # Two different MACs claiming the same IP — classic ARP cache poisoning
    local dup_ips
    dup_ips=$(arp -n 2>/dev/null | awk '/ether/ {print $1}' | sort | uniq -d | tr '\n' ' ')
    if [[ -n "$dup_ips" ]]; then
        ST_ARP="🚨 DUPLICATE IP(S): $dup_ips"
        escalate HIGH
        if should_alert "arp_dup_ip"; then
            log CRITICAL "ARP POISONING: Duplicate IPs with conflicting MACs: $dup_ips"
            send_notify critical "ARP Cache Poisoning" "Duplicate IPs detected: $dup_ips"
        fi
        return
    fi

    # Secondary check: any non-gateway device whose MAC changed since baseline
    local changed=0
    while read -r ip mac; do
        local base_mac; base_mac=$(awk -v i="$ip" '$1==i {print $2}' "$BASELINE_FILE" 2>/dev/null)
        if [[ -n "$base_mac" && "$mac" != "$base_mac" ]]; then
            (( ++changed ))
            if should_alert "arp_mac_${ip//\./_}"; then
                log WARNING "ARP: $ip MAC changed $base_mac → $mac"
            fi
        fi
    done < <(arp -n 2>/dev/null | awk '/ether/ {print $1, $3}')

    if (( changed > 0 )); then
        ST_ARP="⚠️  $changed device MAC(s) changed"
        escalate MEDIUM
    else
        ST_ARP="✅ CLEAN"
    fi
}

# ═══════════════════════════════════════════════════════════════════════════════
#  MODULE 3 — ROGUE DEVICE MONITOR
#  Any MAC not seen at startup is flagged as unknown.
# ═══════════════════════════════════════════════════════════════════════════════
detect_rogue_devices() {
    local scan_out total=0 unknown=0
    scan_out=$(arp-scan --interface="$INTERFACE" --localnet 2>/dev/null | awk '/^[0-9]/ {print $1, $2}')

    while read -r ip mac; do
        (( ++total ))
        if ! grep -qi "^$mac$\|[[:space:]]$mac" "$WHITELIST_FILE" 2>/dev/null; then
            (( ++unknown ))
            if should_alert "rogue_${mac//:/}"; then
                log WARNING "UNKNOWN DEVICE: $ip  MAC:$mac"
                send_notify normal "Unknown Device on Network" "$ip  ($mac)"
            fi
        fi
    done <<< "$scan_out"

    # Persist count for MAC flood module (avoids running arp-scan twice)
    echo "$total" > "$MAC_CURR_FILE"

    if (( unknown > 0 )); then
        ST_DEV="$total device(s), $unknown unknown ⚠️"
        escalate MEDIUM
    else
        ST_DEV="$total device(s), all known ✅"
    fi
}

# ═══════════════════════════════════════════════════════════════════════════════
#  MODULE 4 — DNS SPOOFING
#  Resolves fixed-IP hostnames via gateway DNS and compares to known values.
#  Uses fixed-IP targets (one.one.one.one etc.) not CDN domains like google.com,
#  which legitimately return different IPs per resolver (GeoDNS).
# ═══════════════════════════════════════════════════════════════════════════════
detect_dns_spoof() {
    local spoofed=0 unavailable=0

    for (( i=0; i<${#DNS_PROBE_HOSTS[@]}; i++ )); do
        local host="${DNS_PROBE_HOSTS[$i]}"
        local expected="${DNS_PROBE_EXPECT[$i]}"
        local resolved

        resolved=$(dig +short +time=3 +tries=1 "$host" "@$GATEWAY_IP" 2>/dev/null \
            | grep -E '^[0-9]+\.' | head -1)

        # Empty response: gateway may block outbound DNS port 53 (common on restricted nets).
        # Treat as inconclusive, not as an attack.
        if [[ -z "$resolved" ]]; then
            (( ++unavailable ))
            log DEBUG "DNS: $host unreachable via $GATEWAY_IP (gateway may block port 53)"
            continue
        fi

        if [[ "$resolved" != "$expected" ]]; then
            (( ++spoofed ))
            if should_alert "dns_${host//\./_}"; then
                log WARNING "DNS SPOOFING: $host expected $expected but got $resolved via $GATEWAY_IP"
                send_notify critical "DNS Spoofing Detected" \
                    "$host resolved to $resolved (expected $expected)"
            fi
        fi
    done

    if (( spoofed > 0 )); then
        ST_DNS="⚠️  SPOOFED ($spoofed/$((${#DNS_PROBE_HOSTS[@]} - unavailable)) checks)"
        escalate MEDIUM
    elif (( unavailable == ${#DNS_PROBE_HOSTS[@]} )); then
        ST_DNS="⚠️  DNS BLOCKED BY GATEWAY"
    else
        ST_DNS="✅ NORMAL"
    fi
}

# ═══════════════════════════════════════════════════════════════════════════════
#  MODULE 5 — DHCP SPOOFING
#  Reads the active DHCP server from nmcli or the lease file — no live packet
#  capture needed, so no 5-second blocking wait per cycle.
# ═══════════════════════════════════════════════════════════════════════════════
detect_dhcp_spoof() {
    local dhcp_server=""

    # nmcli is authoritative on modern NetworkManager systems
    dhcp_server=$(nmcli -t -f dhcp4 dev show "$INTERFACE" 2>/dev/null \
        | grep "DHCP4.OPTION.*dhcp_server_identifier" \
        | grep -oE '([0-9]{1,3}\.){3}[0-9]{1,3}' | head -1)

    # Fall back to dhclient lease file
    if [[ -z "$dhcp_server" ]]; then
        for lease in /var/lib/dhcp/dhclient*.leases /run/systemd/netif/leases/* 2>/dev/null; do
            [[ -f "$lease" ]] || continue
            dhcp_server=$(awk '/dhcp-server-identifier/ {gsub(/;/, ""); print $3; exit}' "$lease")
            [[ -n "$dhcp_server" ]] && break
        done
    fi

    if [[ -z "$dhcp_server" ]]; then
        ST_DHCP="⚠️  CANNOT DETERMINE"
        return
    fi

    if [[ "$dhcp_server" != "$GATEWAY_IP" ]]; then
        ST_DHCP="🚨 ROGUE SERVER: $dhcp_server"
        escalate HIGH
        if should_alert "dhcp_rogue"; then
            log CRITICAL "ROGUE DHCP SERVER: $dhcp_server (expected $GATEWAY_IP)"
            send_notify critical "Rogue DHCP Server" \
                "DHCP served by $dhcp_server — not your router ($GATEWAY_IP). Possible MITM."
        fi
    else
        ST_DHCP="✅ LEGITIMATE ($dhcp_server)"
    fi
}

# ═══════════════════════════════════════════════════════════════════════════════
#  MODULE 6 — EVIL TWIN AP DETECTION
#  Uses `iw` (modern) instead of deprecated `iwlist`. Scans for other APs
#  broadcasting the same SSID with a different BSSID.
# ═══════════════════════════════════════════════════════════════════════════════
detect_evil_twin() {
    if [[ "$SSID" == "[wired / no SSID]" ]]; then
        ST_TWIN="N/A (wired)"
        return
    fi

    local our_bssid
    our_bssid=$(iw dev "$INTERFACE" link 2>/dev/null | awk '/Connected to/ {print tolower($3)}')

    if [[ -z "$our_bssid" ]]; then
        ST_TWIN="⚠️  NOT ASSOCIATED"
        return
    fi

    # Parse iw scan: group BSSID and SSID lines; flag same SSID, different BSSID
    local twins=0 twin_bssids=""
    while read -r bssid; do
        [[ -z "$bssid" ]] && continue
        if [[ "${bssid,,}" != "$our_bssid" ]]; then
            (( ++twins ))
            twin_bssids+=" $bssid"
        fi
    done < <(iw dev "$INTERFACE" scan 2>/dev/null \
        | awk -v ssid="$SSID" '
            /^BSS /           { cur_bssid = $2; sub(/\(.*/, "", cur_bssid) }
            /^\s+SSID: /      { sub(/^\s+SSID: /, ""); if ($0 == ssid) print cur_bssid }
        ')

    if (( twins > 0 )); then
        ST_TWIN="🚨 EVIL TWIN ($twins AP)"
        escalate HIGH
        if should_alert "evil_twin"; then
            log CRITICAL "EVIL TWIN: $twins rogue AP(s) sharing SSID '$SSID' (BSSID:$twin_bssids)"
            send_notify critical "Evil Twin AP Detected" \
                "$twins fake AP(s) broadcasting '$SSID'. Do not connect."
        fi
    else
        ST_TWIN="✅ NOT DETECTED"
    fi
}

# ═══════════════════════════════════════════════════════════════════════════════
#  MODULE 7 — SSL STRIPPING / TLS DOWNGRADE
#  Checks HTTPS connections are not silently degraded to HTTP and that
#  TLS certificates validate correctly.
# ═══════════════════════════════════════════════════════════════════════════════
detect_ssl_strip() {
    local probe_urls=( "https://one.one.one.one" "https://dns.google" )
    local stripped=0 cert_errors=0

    for url in "${probe_urls[@]}"; do
        local result http_code effective_url ssl_result
        result=$(curl -sI --max-time 6 \
            --write-out $'\n%{http_code}\n%{url_effective}\n%{ssl_verify_result}' \
            -o /dev/null "$url" 2>/dev/null || true)

        http_code=$(echo    "$result" | awk 'NR==1')
        effective_url=$(echo "$result" | awk 'NR==2')
        ssl_result=$(echo   "$result" | awk 'NR==3')

        if [[ "$effective_url" == http://* ]]; then
            (( ++stripped ))
            if should_alert "ssl_strip_${url//[^a-z0-9]/_}"; then
                log WARNING "SSL STRIPPING: $url was downgraded to HTTP ($effective_url)"
            fi
        elif [[ "${ssl_result:-0}" != "0" ]]; then
            (( ++cert_errors ))
            if should_alert "ssl_cert_${url//[^a-z0-9]/_}"; then
                log WARNING "TLS CERT ERROR (code $ssl_result): $url certificate invalid"
            fi
        fi
    done

    if (( stripped > 0 )); then
        ST_SSL="⚠️  HTTP DOWNGRADE ($stripped site(s))"
        escalate MEDIUM
        send_notify critical "SSL Stripping Detected" \
            "$stripped HTTPS connection(s) were silently downgraded to HTTP."
    elif (( cert_errors > 0 )); then
        ST_SSL="⚠️  CERT ERRORS ($cert_errors)"
        escalate MEDIUM
    else
        ST_SSL="✅ HTTPS INTACT"
    fi
}

# ═══════════════════════════════════════════════════════════════════════════════
#  MODULE 8 — MAC FLOODING
#  Reuses the device count from Module 3 (no extra arp-scan).
#  Tracks delta between cycles; a spike of ≥ threshold signals a flood.
# ═══════════════════════════════════════════════════════════════════════════════
detect_mac_flood() {
    local current; current=$(cat "$MAC_CURR_FILE" 2>/dev/null || echo 0)
    local previous; previous=$(cat "$MAC_PREV_FILE" 2>/dev/null || echo "$current")
    local delta=$(( current - previous ))

    # Roll current → previous for next cycle
    cp "$MAC_CURR_FILE" "$MAC_PREV_FILE" 2>/dev/null || true

    if (( delta >= MAC_FLOOD_THRESHOLD )); then
        ST_FLOOD="⚠️  SPIKE +$delta MACs (now $current)"
        escalate MEDIUM
        if should_alert "mac_flood"; then
            log WARNING "MAC FLOODING: $delta new MAC(s) appeared in one scan cycle ($previous → $current)"
            send_notify normal "MAC Flood Warning" \
                "$delta new devices appeared on the network in one scan cycle."
        fi
    else
        ST_FLOOD="✅ NORMAL ($current device(s))"
    fi
}

# ═══════════════════════════════════════════════════════════════════════════════
#  MODULE 9 — PROMISCUOUS MODE SNIFFER DETECTION
#  Two checks:
#  1. Kernel flag: reads /sys/class/net/<iface>/flags; PROMISC = bit 0x100.
#  2. Passive: checks all interfaces on the host for PROMISC via ip link.
# ═══════════════════════════════════════════════════════════════════════════════
detect_promisc() {
    local issues=0 promisc_ifaces=""

    # Check every interface on this host (tools like Wireshark set PROMISC locally)
    while read -r iface flags_hex; do
        local flags_dec
        flags_dec=$(( 16#${flags_hex#0x} ))
        if (( flags_dec & 0x100 )); then  # 0x100 = IFF_PROMISC
            (( ++issues ))
            promisc_ifaces+=" $iface"
            if should_alert "promisc_local_$iface"; then
                log WARNING "PROMISC: Interface $iface is in promiscuous mode on this host"
            fi
        fi
    done < <(find /sys/class/net -name flags -exec sh -c \
        'echo "$(basename "$(dirname "$1")") $(cat "$1")"' _ {} \; 2>/dev/null)

    # Remote detection: look for PROMISC flag in ip link output for all hosts
    # (only applies to the local machine — remote sniffers are not detectable in
    #  pure bash without raw socket access; we document that limitation clearly)
    if (( issues > 0 )); then
        ST_PROMISC="⚠️  PROMISC DETECTED:$promisc_ifaces"
        escalate MEDIUM
        if should_alert "promisc_any"; then
            log WARNING "PROMISCUOUS MODE active on:$promisc_ifaces — packet capture tool may be running"
        fi
    else
        ST_PROMISC="✅ NONE DETECTED (local)"
    fi
}

# ═══════════════════════════════════════════════════════════════════════════════
#  DASHBOARD
# ═══════════════════════════════════════════════════════════════════════════════
draw_dashboard() {
    local ts; ts="$(date '+%H:%M:%S')"
    local color_lvl

    case "$THREAT_LEVEL" in
        HIGH)   color_lvl="$LRED" ;;
        MEDIUM) color_lvl="$LYEL" ;;
        *)      color_lvl="$LGRN" ;;
    esac

    clear
    printf "${LCYN}${BLD}╔═══════════════════════════════════════════════════╗${RST}\n"
    printf "${LCYN}${BLD}║     📡  WiFi Threat Monitor v%-21s║${RST}\n" "${VERSION}  "
    printf "${LCYN}${BLD}╚═══════════════════════════════════════════════════╝${RST}\n\n"
    printf "  ${BLD}Network   :${RST} %s\n"  "$SSID"
    printf "  ${BLD}Interface :${RST} %s\n"  "$INTERFACE"
    printf "  ${BLD}My IP     :${RST} %s\n"  "$INTERFACE_IP"
    printf "  ${BLD}Gateway   :${RST} %s (%s)\n" "$GATEWAY_IP" "${GATEWAY_MAC:-unknown}"
    printf "  ${BLD}Last Scan :${RST} %s\n\n" "$ts"
    printf "  ─────────────────────────────────────────────────\n"
    printf "  ${BLD}ARP Spoof     :${RST} %s\n" "$ST_ARP"
    printf "  ${BLD}DNS Integrity :${RST} %s\n" "$ST_DNS"
    printf "  ${BLD}DHCP Server   :${RST} %s\n" "$ST_DHCP"
    printf "  ${BLD}Evil Twin AP  :${RST} %s\n" "$ST_TWIN"
    printf "  ${BLD}SSL / TLS     :${RST} %s\n" "$ST_SSL"
    printf "  ${BLD}MAC Flood     :${RST} %s\n" "$ST_FLOOD"
    printf "  ${BLD}Devices       :${RST} %s\n" "$ST_DEV"
    printf "  ${BLD}Sniffers      :${RST} %s\n" "$ST_PROMISC"
    printf "  ─────────────────────────────────────────────────\n\n"
    printf "  ${BLD}THREAT LEVEL  : ${color_lvl}${BLD}%s${RST}\n\n" "$THREAT_LEVEL"

    case "$THREAT_LEVEL" in
        HIGH)   printf "  ${LRED}${BLD}ACTION: Disconnect from this network immediately.${RST}\n" ;;
        MEDIUM) printf "  ${LYEL}${BLD}ACTION: Stay alert — avoid sensitive logins.${RST}\n" ;;
        LOW)    printf "  ${LGRN}ACTION: Network appears clean.${RST}\n" ;;
    esac

    printf "\n  📄 Log  : %s\n" "$LOG_FILE"
    [[ "$ONCE" == false ]] && \
        printf "  🔄 Next : %ss  |  Ctrl+C to stop\n" "$SCAN_INTERVAL"
    printf "${LCYN}${BLD}═══════════════════════════════════════════════════${RST}\n"
}

# ═══════════════════════════════════════════════════════════════════════════════
#  SCAN CYCLE
# ═══════════════════════════════════════════════════════════════════════════════
run_scan() {
    # Reset per-cycle state
    THREAT_LEVEL="LOW"
    ST_ARP="" ST_DNS="" ST_DHCP="" ST_TWIN=""
    ST_SSL="" ST_FLOOD="" ST_DEV="" ST_PROMISC=""

    gather_network_info

    # Modules 3 (rogue) and 8 (flood) share one arp-scan; run 3 first, 8 uses its output.
    detect_arp_spoof
    detect_rogue_devices    # writes $MAC_CURR_FILE
    detect_dns_spoof
    detect_dhcp_spoof
    detect_evil_twin
    detect_ssl_strip
    detect_mac_flood        # reads $MAC_CURR_FILE written by detect_rogue_devices
    detect_promisc

    log INFO "Scan complete | Threat: $THREAT_LEVEL | $SSID | GW: $GATEWAY_IP"
    [[ "$QUIET" == false ]] && draw_dashboard
}

# ═══════════════════════════════════════════════════════════════════════════════
#  CLEANUP & SIGNALS
# ═══════════════════════════════════════════════════════════════════════════════
cleanup() {
    rm -rf "$RUN_DIR"
    rm -f  "$PID_LOCK"
    [[ "$QUIET" == false ]] && printf "\n${CYN}[*] Stopped. Log: %s${RST}\n" "$LOG_FILE"
}

trap cleanup EXIT
trap 'exit 0' SIGINT SIGTERM  # EXIT trap handles cleanup

# ═══════════════════════════════════════════════════════════════════════════════
#  ARGUMENT PARSING
# ═══════════════════════════════════════════════════════════════════════════════
parse_args() {
    while getopts ":i:l:s:c:t:nq1vh" opt; do
        case "$opt" in
            i) INTERFACE="$OPTARG"           ;;
            l) LOG_FILE="$OPTARG"            ;;
            s) SCAN_INTERVAL="$OPTARG"       ;;
            c) ALERT_COOLDOWN="$OPTARG"      ;;
            t) MAC_FLOOD_THRESHOLD="$OPTARG" ;;
            n) NOTIFY=true                   ;;
            q) QUIET=true                    ;;
            1) ONCE=true                     ;;
            v) VERBOSE=true                  ;;
            h) usage                         ;;
            :) die "Option -$OPTARG requires an argument." ;;
           \?) die "Unknown option: -$OPTARG. Use -h for help." ;;
        esac
    done
}

# ═══════════════════════════════════════════════════════════════════════════════
#  MAIN
# ═══════════════════════════════════════════════════════════════════════════════
main() {
    parse_args "$@"

    [[ $EUID -ne 0 ]] && die "Must be run as root:  sudo $PROG $*"

    check_deps
    acquire_lock
    detect_interface
    gather_network_info

    mkdir -p "$RUN_DIR" "$ALERT_DIR"

    log INFO "════════════════════════════════════════"
    log INFO "WiFi Threat Monitor v$VERSION started"
    log INFO "Interface : $INTERFACE  |  SSID: $SSID"
    log INFO "Gateway   : $GATEWAY_IP  (${GATEWAY_MAC:-unknown MAC})"
    log INFO "Interval  : ${SCAN_INTERVAL}s  |  Alert cooldown: ${ALERT_COOLDOWN}s"
    log INFO "════════════════════════════════════════"

    build_baseline

    if [[ "$ONCE" == true ]]; then
        run_scan
        exit 0
    fi

    while true; do
        run_scan
        sleep "$SCAN_INTERVAL"
    done
}

main "$@"
