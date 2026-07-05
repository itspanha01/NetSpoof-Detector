# Code Walkthrough — `netspoof_detector.sh`

Line-by-line/block-by-block explanation of the script, written for someone
who knows basic Bash (variables, `if`, `for`/`while`, functions, pipes) but
hasn't necessarily seen every idiom used here yet.

---

## High-Level Architecture

```mermaid
flowchart TD
    Start([Script starts]) --> Header["set -euo pipefail<br/>(safety net)"]
    Header --> Config["Global config + logging helpers"]
    Config --> Main["main()"]
    Main --> DepsCheck{"check_deps:<br/>all tools present?"}
    DepsCheck -- No --> ExitDep["exit 1"]
    DepsCheck -- Yes --> IfaceDetect["detect_iface + validate_iface"]
    IfaceDetect --> Menu["show_menu / read choice"]

    Menu -->|1| ARP["arp_monitor()"]
    Menu -->|2| DHCP["dhcp_monitor()"]
    Menu -->|3| DNS["dns_monitor()"]
    Menu -->|4| Cross["dns_crosscheck()"]
    Menu -->|5| All["run_all()<br/>(ARP, then DHCP, then DNS)"]
    Menu -->|0| Exit([Exit 0])

    ARP --> Menu
    DHCP --> Menu
    DNS --> Menu
    Cross --> Menu
    All --> Menu
```

**Every monitor function follows the same two-step shape**, which is the
key idea to hold onto while reading the rest of this doc:

```mermaid
flowchart LR
    A["Step 1: Capture<br/>tcpdump runs for N seconds,<br/>output saved to a temp file"] --> B["Step 2: Analyze<br/>grep/awk/sort/uniq pull out<br/>the fields we care about,<br/>then plain if/case logic decides<br/>whether to alert"]
```

Instead of trying to react to packets *as they arrive* (which needs more
advanced Bash — live streaming, regex capture groups, associative arrays),
this script simply **records traffic for a fixed window, then reads the
recording back like a normal text file** with tools you'd use on any log
file: `grep`, `awk`, `sort`, `uniq`, `cut`. That trade-off costs a small
delay (you see results only after the window ends, not instantly), but it
keeps every module readable with beginner-level tools.

---

## Header & Safety Net

```bash
#!/bin/bash
```
Shebang — tells the OS to run this file with `bash`.

```bash
set -euo pipefail
```
Three safety flags required by the assignment:
- `-e` — exit immediately if any command fails, instead of plowing ahead.
- `-u` — using an unset variable (e.g. a typo'd `$IFACE` instead of
  `$iface`) is treated as an error rather than silently becoming an empty
  string.
- `pipefail` — in `a | b`, the exit status reflects a failure in **either**
  stage, not just `b`. Without this, `tcpdump | grep` would report success
  even if `tcpdump` itself crashed.

---

## Global Configuration

```bash
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LOG_DIR="${SCRIPT_DIR}/logs"
ARP_DB="${LOG_DIR}/arp_bindings.db"
REPORT="${LOG_DIR}/report_$(date +%F_%H%M%S).log"
TRUSTED_DNS="1.1.1.1"
DEFAULT_DURATION=30

mkdir -p "$LOG_DIR"
touch "$ARP_DB"
```
- `${BASH_SOURCE[0]}` is this script's own path; wrapping it in
  `dirname ... | cd ... | pwd` turns it into an absolute folder path no
  matter where the user runs the script from. This is why nothing later in
  the script hardcodes a path — everything is built from `SCRIPT_DIR`
  (a rubric requirement: "no hardcoded paths").
- `REPORT` bakes in a timestamp (`date +%F_%H%M%S` → e.g.
  `2026-07-05_143210`) so every run gets its own log file instead of
  overwriting the last one.
- `ARP_DB` is a plain text file used as a tiny "known good" table of
  `IP MAC` pairs — more on this in Module 1.
- `mkdir -p` creates the logs folder only if it doesn't already exist;
  `touch` creates an empty ARP database file the first time the script
  runs, so later `grep`/`cat` calls against it never fail with "no such
  file."

---

## Logging Helpers

```bash
log_info()  { echo "[INFO]  $(date '+%T') $*" | tee -a "$REPORT"; }
log_alert() { echo "[ALERT] $(date '+%T') $*" | tee -a "$REPORT" >&2; }
log_error() { echo "[ERROR] $(date '+%T') $*" >&2; }
```
Three tiny functions instead of repeating the same `echo` everywhere:
- `$*` — every argument the function was called with, joined into one
  string.
- `tee -a "$REPORT"` — prints to the screen **and** appends it to the
  report file at the same time (`-a` = append, don't overwrite).
- `log_alert`/`log_error` redirect to **stderr** (`>&2`), which the
  assignment requires for anything error/alert-worthy, so it can never get
  silently swallowed if someone pipes the script's normal output elsewhere.

---

## Dependency Checker

```bash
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
```
- `"$@"` — every argument passed in, e.g. `check_deps tcpdump dig ip`, kept
  as separate words.
- `local missing=""` — an ordinary empty **string**, not an array; each
  missing tool just gets appended onto it separated by a space. This is
  the simplification from the original version (which used a Bash array)
  — a plain string is easier to reason about if you're not yet comfortable
  with `arr+=(...)` / `${#arr[@]}` syntax.
- `command -v "$cmd"` — the standard way to check whether a command exists
  on `$PATH` (more portable than `which`). Its actual output is thrown away
  (`>/dev/null 2>&1`); only the exit code matters.
- `[[ -n "$missing" ]]` — `-n` tests "is this string non-empty." If
  anything was missing, print a clear error with an install hint and
  `exit 1`.

---

## Root Check

```bash
require_root() {
    if [[ $EUID -ne 0 ]]; then
        log_error "This mode requires root (raw packet capture). Re-run with sudo."
        exit 1
    fi
}
```
`$EUID` is the *effective* user ID; root is always `0`. Every monitor that
needs to run `tcpdump` calls this first, so the user gets a clear message
instead of a cryptic "permission denied" from `tcpdump` itself.

---

## Interface Detection / Validation

```bash
detect_iface() {
    local iface
    iface="$(ip route show default 2>/dev/null | awk '/default/ {print $5; exit}')"
    if [[ -z "$iface" ]]; then
        log_error "Could not auto-detect a default network interface."
        exit 1
    fi
    echo "$iface"
}
```
`ip route show default` prints something like:
```
default via 192.168.56.1 dev eth0 proto dhcp metric 100
```
`awk '/default/ {print $5; exit}'` — only look at lines containing
"default," print the 5th space-separated field (`eth0`), then stop after
the first match. `-z` checks for an empty string (auto-detection failed).
The function "returns" its answer simply by printing it — the standard
Bash pattern is that whoever calls this function captures that printed
text: `iface="$(detect_iface)"`.

```bash
validate_iface() {
    local iface="$1"
    if ! ip link show "$iface" >/dev/null 2>&1; then
        log_error "Interface '$iface' does not exist."
        exit 1
    fi
}
```
`ip link show <iface>` only succeeds if that interface really exists;
`!` flips the condition so the error path runs when it's invalid. This
protects against a typo'd interface name blowing up `tcpdump` later,
deeper in the script, with a less helpful error.

---

## Input Validation (uses `case`, not regex)

```bash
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
```
This uses `case`/glob patterns instead of a regex:
- `''` — matches if the string is completely empty.
- `*[!0-9]*` — matches if the string contains *any* character that is
  **not** a digit (`!` inside `[...]` means "not"). If either pattern
  matches, it's not a plain whole number, so error out.
- Once we know it's all digits, a normal numeric comparison
  (`[[ "$d" -lt 5 ]]`) checks it's not unreasonably short.

```bash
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
```
Same idea: `*.*[a-zA-Z]*` matches any string that has a dot somewhere
*and* at least one letter somewhere — a loose but simple sanity check
before handing the value to `dig`. The `:` is Bash's "do nothing" no-op
command, used here because the matching `case` branch has nothing to do
except *not* error out.

---

## Module 1: ARP Spoof Monitor

```mermaid
flowchart TD
    A["Step 1: timeout duration tcpdump -i iface arp<br/>-> saved to tmp_capture"] --> B["Step 2: grep 'Reply' lines,<br/>awk pulls out IP and MAC<br/>-> tmp_pairs (one 'IP MAC' per line)"]
    B --> C["Read tmp_pairs line by line"]
    C --> D{"IP already in<br/>arp_bindings.db?"}
    D -- No --> E["Record IP -> MAC in db<br/>log_info New binding learned"]
    D -- "Yes, same MAC" --> F["No action"]
    D -- "Yes, different MAC" --> G["log_alert ARP SPOOF SUSPECTED<br/>update db with the new MAC"]
    E --> H{More lines?}
    F --> H
    G --> H
    H -- Yes --> C
    H -- No --> I["sort -u tmp_pairs -> tmp_unique<br/>count distinct MACs per IP"]
    I --> J{"Any IP with<br/>>1 distinct MAC?"}
    J -- Yes --> K["log_alert MAC FLAPPING"]
    J -- No --> L["No action"]
    K --> M["Print summary, clean up temp files"]
    L --> M
```

```bash
arp_monitor() {
    local iface="$1" duration="$2"
    require_root
    check_deps tcpdump awk grep sort timeout
```
Takes the interface and duration as arguments, then guards: must be root,
and every tool this function calls must actually exist.

```bash
    log_info "ARP monitor started on '$iface' for ${duration}s (baseline: $(wc -l < "$ARP_DB") known bindings)"

    local tmp_capture tmp_pairs tmp_unique
    tmp_capture="$(mktemp)"
    tmp_pairs="$(mktemp)"
    tmp_unique="$(mktemp)"
```
`wc -l < "$ARP_DB"` counts lines in the persisted binding file — tells the
user how many IP→MAC pairs are already "known good" from previous runs.
`mktemp` safely creates a uniquely-named, empty temp file (no risk of
colliding with another file or another run of the script).

```bash
    timeout "$duration" tcpdump -l -n -i "$iface" arp > "$tmp_capture" 2>/dev/null
```
This is **Step 1 (Capture)**:
- `tcpdump -l -n -i "$iface" arp` — capture only ARP packets on the given
  interface. `-l` flushes output line-by-line instead of waiting for a
  large buffer to fill; `-n` turns off DNS lookups of addresses (faster,
  and avoids generating *more* DNS traffic while we're trying to observe
  the network).
- `timeout "$duration" ...` — automatically kills `tcpdump` after N
  seconds. This is what makes the monitor stop on its own instead of
  running forever — required so the script needs no user intervention
  once started.
- `> "$tmp_capture" 2>/dev/null` — save all the captured lines to our temp
  file; throw away tcpdump's own startup/summary messages.

```bash
    grep "Reply" "$tmp_capture" \
        | awk '{gsub(",", "", $6); print $4, $6}' > "$tmp_pairs"
```
This is **Step 2, part 1 (Extract)**. A captured ARP reply line looks
like:
```
14:22:10.123456 ARP, Reply 192.168.56.10 is-at 08:00:27:aa:bb:cc, length 46
```
Splitting on spaces, that line's fields are:
`$1`=time `$2`="ARP," `$3`="Reply" `$4`=IP `$5`="is-at" `$6`="MAC,"
`$7`="length" `$8`=46

- `grep "Reply"` keeps only lines that are actual replies (as opposed to
  ARP *requests*, which we don't need for this check).
- `awk '{gsub(",", "", $6); print $4, $6}'` — `gsub(",", "", $6)` removes
  the trailing comma stuck to the MAC address in field 6, then prints
  field 4 (the IP) and the cleaned-up field 6 (the MAC), giving a simple
  `"IP MAC"` line in `$tmp_pairs` for every reply seen.

```bash
    local new_binding_count=0
    local flap_alert_count=0

    while read -r ip mac; do
        [[ -z "$ip" ]] && continue
        local known
        known="$(grep "^${ip} " "$ARP_DB" | awk '{print $2}')"
```
`while read -r ip mac; do ... done < "$tmp_pairs"` reads the extracted
pairs file one line at a time, splitting each line on whitespace straight
into the two variables `ip` and `mac` (this is a very common, beginner-safe
way to process a "column-based" text file in Bash — no regex needed).
`grep "^${ip} " "$ARP_DB"` looks for a line in our database that starts
with this exact IP followed by a space (the `^` anchors it to the start of
the line, so `192.168.1.1` won't accidentally match `192.168.1.10`); piping
into `awk '{print $2}'` pulls out just the MAC part of that line, if found.

```bash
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
```
The actual detection logic:
- **No prior binding found** → this is the first time we've seen this IP;
  record it as the new baseline.
- **A binding exists, but the MAC is different** → this exact IP is now
  being claimed by a *different* MAC than before. That's the textbook
  ARP-cache-poisoning signature (an attacker sending forged replies
  claiming to *be* the gateway or another host) → `ALERT`, then update the
  database (`sed -i` rewrites that one line) so we track the new current
  claimant instead of re-alerting on every single following packet.

```bash
    sort -u "$tmp_pairs" > "$tmp_unique"
    awk '{print $1}' "$tmp_unique" | sort | uniq -c | while read -r count ip; do
        if [[ "$count" -gt 1 ]]; then
            log_alert "MAC FLAPPING for $ip: $count different MACs seen in ${duration}s"
        fi
    done
```
This is **Step 2, part 2 (Flapping check)** — a second pass over the same
capture, done after the main loop, to catch a stronger real-time signal:
- `sort -u "$tmp_pairs"` — de-duplicates identical "IP MAC" lines (so if
  the same legitimate pair was seen 50 times, it only counts once).
- `awk '{print $1}'` — from those unique pairs, print just the IP column.
- `sort | uniq -c` — a classic Bash combo: sorting first groups identical
  values next to each other, then `uniq -c` collapses each run of
  duplicates into one line prefixed with a count. So if `192.168.56.1`
  appears twice here (because it had two *different* MACs during this
  run), `uniq -c` outputs `2 192.168.56.1`.
- The `while read -r count ip` loop checks: if any IP's count is greater
  than 1, more than one MAC claimed that IP *within this single capture
  window* — flag it, even if this is the very first run and there was no
  prior baseline to compare against.

```bash
    rm -f "$tmp_capture" "$tmp_pairs" "$tmp_unique"
    log_info "ARP monitor finished. New bindings: $new_binding_count, Flap alerts: $flap_alert_count"
}
```
Delete the temp files (they're no longer needed) and print a one-line
summary so the user doesn't have to scroll back through the whole log.

---

## Module 2: Rogue DHCP Server Monitor

```mermaid
flowchart TD
    A["Step 1: timeout duration tcpdump<br/>udp and (port 67 or port 68)<br/>-> tmp_capture"] --> B["Step 2: grep server-reply lines,<br/>awk strips '.67' -> tmp_servers<br/>(one server IP per line seen)"]
    B --> C["sort -u tmp_servers -> distinct server IP count"]
    C --> D{count}
    D -- "0" --> E["log_info No DHCP traffic observed"]
    D -- "1" --> F["log_info Single DHCP server (normal)"]
    D -- ">1" --> G["log_alert ROGUE DHCP SUSPECTED<br/>list every distinct server IP"]
```

```bash
dhcp_monitor() {
    local iface="$1" duration="$2"
    require_root
    check_deps tcpdump awk grep sort timeout

    log_info "DHCP monitor started on '$iface' for ${duration}s"

    local tmp_capture tmp_servers
    tmp_capture="$(mktemp)"
    tmp_servers="$(mktemp)"

    timeout "$duration" tcpdump -l -n -i "$iface" udp and \(port 67 or port 68\) \
        > "$tmp_capture" 2>/dev/null
```
Same capture pattern as Module 1, but the filter is
`udp and (port 67 or port 68)` — DHCP's client/server ports. The
parentheses are escaped (`\(` `\)`) so Bash doesn't try to treat them as
its own shell-grouping syntax; they get passed through literally to
`tcpdump`, which understands them as a filter-expression grouping.

```bash
    grep -E "\.67 > .*BOOTP/DHCP, Reply" "$tmp_capture" \
        | awk '{sub(/\.67$/, "", $2); print $2}' > "$tmp_servers"
```
A DHCP server reply line looks like:
```
IP 192.168.56.1.67 > 192.168.56.255.68: BOOTP/DHCP, Reply, length 300
```
- `grep -E "\.67 > .*BOOTP/DHCP, Reply"` — `-E` turns on "extended" grep
  patterns; this keeps only lines where a `.67` (DHCP server) port is
  sending to some destination, and the packet is a `BOOTP/DHCP, Reply`.
  (Requests from clients use port 68 as their source and would be
  filtered out here — we only want to know who's acting as a *server*.)
- `awk '{sub(/\.67$/, "", $2); print $2}'` — field 2 of that line is
  `"192.168.56.1.67"` (the server's IP with its port number stuck on the
  end). `sub(/\.67$/, "", $2)` finds the literal text `.67` at the *end*
  (`$` anchors it) of field 2 and removes it, leaving just the IP, which
  is then printed — one server IP per matching line, into `$tmp_servers`.

```bash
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
```
`sort -u` collapses the (possibly repeated) recorded server IPs down to
the distinct set; `grep -c .` counts how many non-empty lines that is —
i.e., how many *different* DHCP servers answered. The decision itself is
straightforward: a healthy network has exactly one authoritative DHCP
server, so **zero is just quiet**, **one is normal**, and **more than one
answering on the same segment is the rogue-DHCP signature** — either a
misconfiguration or an attacker running a fake server to hand out a
malicious gateway/DNS address. The final loop just prints each offending
server IP on its own alert line.

---

## Module 3: DNS Spoof Monitor

```mermaid
flowchart TD
    subgraph Passive["dns_monitor() -- passive"]
        A["Step 1: timeout duration tcpdump<br/>udp port 53 -> tmp_capture"] --> B["Step 2: grep DNS response + A-record lines,<br/>awk extracts txn-id, server, answer, domain<br/>-> tmp_fields"]
        B --> C["awk builds 'txn server:answer' pairs,<br/>sort -u -> tmp_pairs"]
        C --> D["cut+sort+uniq -c: count how many<br/>distinct server:answer combos<br/>each txn-id has"]
        D --> E{"Any txn-id with<br/>>1 combo?"}
        E -- Yes --> F["log_alert DNS SPOOF SUSPECTED<br/>show every combo seen for that txn-id"]
        E -- No --> G["No action"]
    end

    subgraph Active["dns_crosscheck(domain) -- active"]
        X["dig domain via system resolver"] --> Z{"Both<br/>resolved?"}
        Y["dig domain via TRUSTED_DNS (1.1.1.1)"] --> Z
        Z -- No --> ZE["log_error could not resolve"]
        Z -- Yes --> ZC{"Answers match?"}
        ZC -- Yes --> ZOK["log_info No mismatch"]
        ZC -- No --> ZAlert["log_alert DNS MISMATCH"]
    end
```

```bash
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

    timeout "$duration" tcpdump -l -n -i "$iface" udp port 53 > "$tmp_capture" 2>/dev/null
```
Same capture pattern again, this time for all UDP port 53 (DNS) traffic —
both queries and responses.

```bash
    grep -E "\.53 > " "$tmp_capture" | grep " A " \
        | awk '{sub(/\.53$/, "", $3); print $6, $3, $10, $8}' > "$tmp_fields"
```
A DNS response line looks like:
```
IP 192.168.56.1.53 > 192.168.56.10.54321: 51234 1/0/0 example.com. A 93.184.216.34 (60)
```
Splitting on spaces:
`$1`="IP" `$2`=timestamp-ish/IP-part... actually here `$1`="IP"
`$2`="192.168.56.1.53" `$3`... — to keep this simple: the two `grep`
filters first narrow it down to actual DNS *responses* (`.53 >` means the
packet's *source* port is 53, i.e. a server answering) that contain an
`A` record answer. Then `awk` pulls out four specific fields by position:
- `$3` — the responding server's address+port (`sub` strips the trailing
  `.53` off, leaving just the server IP).
- `$6` — the DNS transaction ID (e.g. `51234`) — the number a DNS client
  uses to match a response back to its original question.
- `$10` — the resolved IP address (the actual answer).
- `$8` — the domain name that was queried.

The result, one line per DNS response, is
`"<txn-id> <server-ip> <answer-ip> <domain>"` saved into `$tmp_fields`.

```bash
    awk '{print $1, $2":"$3}' "$tmp_fields" | sort -u > "$tmp_pairs"
```
Reduces each line down to just `"<txn-id> <server-ip>:<answer-ip>"`, then
`sort -u` removes exact duplicates. What's left is: for every transaction
ID, every *distinct* (server, answer) combination that responded to it.

```bash
    cut -d' ' -f1 "$tmp_pairs" | sort | uniq -c \
        | awk '$1 > 1 {print $2}' > "$tmp_conflicts"
```
The same "sort, then count duplicates" trick as the ARP flapping check:
- `cut -d' ' -f1` — keep only the first field (the transaction ID) from
  each line.
- `sort | uniq -c` — count how many times each transaction ID appears.
- `awk '$1 > 1 {print $2}'` — if a transaction ID's count is more than 1,
  that means **more than one distinct (server, answer) combination**
  responded to the exact same query — i.e., two different DNS servers (or
  one real, one forged) both answered, and they disagreed. Print just that
  transaction ID into `$tmp_conflicts`. This is the DNS-spoofing
  race-condition signature: a legitimate answer and an attacker's forged
  answer both racing to reach the victim first (how tools like `dnsspoof`
  work).

```bash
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
```
For each conflicting transaction ID: look back into `$tmp_fields` for the
domain name that was queried (`awk -v t="$txn" '$1 == t {print $4; exit}'`
— `-v t="$txn"` passes the Bash variable into awk as `t`, then it finds the
first matching row and prints the domain field), then print an alert
listing every distinct `server:answer` combination that was seen for that
transaction ID, using `grep "^${txn} " "$tmp_pairs"` to find them and a
`while read -r _ answer` loop to print just the combo part (the `_` is a
throwaway variable name for the transaction-id column we don't need again
here).

```bash
dns_crosscheck() {
    local domain="$1"
    check_deps dig
    validate_domain "$domain"

    log_info "Cross-checking '$domain' against system resolver vs. trusted resolver ($TRUSTED_DNS)"

    local local_answer trusted_answer
    local_answer="$(dig +short +time=3 +tries=1 "$domain" A | sort -u | tr '\n' ',')"
    trusted_answer="$(dig +short +time=3 +tries=1 "@${TRUSTED_DNS}" "$domain" A | sort -u | tr '\n' ',')"
```
A completely different (active, not sniffing) technique: resolve the
domain twice — once via whatever resolver the system is currently
configured to use (which could be poisoned/hijacked), and once explicitly
against `1.1.1.1` (Cloudflare, assumed trustworthy). `+short` gives just
the IP addresses; `+time=3 +tries=1` caps how long a hung/dead resolver
can block the script; `sort -u | tr '\n' ','` turns possibly-multiple
answers into one comparable, order-independent string.

```bash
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
```
If either lookup came back empty, report the error and `return 1` (not
`exit` — this is a menu option, so a bad lookup shouldn't kill the whole
program, just this one action). Otherwise, a plain string comparison: if
your system's answer disagrees with the trusted resolver's answer, that's
a red flag for DNS cache poisoning or a hijacked local resolver.

---

## Module 4: Run All Monitors, One After Another

```mermaid
sequenceDiagram
    participant Main as run_all()
    participant ARP as arp_monitor()
    participant DHCP as dhcp_monitor()
    participant DNS as dns_monitor()

    Main->>ARP: call, wait for it to finish (duration seconds)
    ARP-->>Main: returns
    Main->>DHCP: call, wait for it to finish (duration seconds)
    DHCP-->>Main: returns
    Main->>DNS: call, wait for it to finish (duration seconds)
    DNS-->>Main: returns
    Main-->>Main: log_info "All monitors finished"
```

```bash
run_all() {
    local iface="$1" duration="$2"
    require_root
    log_info "Running ARP, then DHCP, then DNS monitor, ${duration}s each ..."

    arp_monitor "$iface" "$duration"
    dhcp_monitor "$iface" "$duration"
    dns_monitor "$iface" "$duration"

    log_info "All monitors finished. Full report: $REPORT"
}
```
This is just three ordinary function calls, one after the other — no
background jobs, no `&`, no `wait`. Each call blocks until that monitor's
own `timeout $duration` window ends before moving to the next one, so a
"run everything" pass takes roughly `3 × duration` seconds total. This is
simpler to trace through than running all three in parallel (which would
need background processes and signal handling), at the cost of taking
three times as long.

---

## Menu & Main Loop

```bash
show_menu() { echo "..." ; }
```
Pure display function — just prints the menu text, no logic.

```bash
prompt_duration() {
    local d
    read -rp "Monitoring duration in seconds [default ${DEFAULT_DURATION}]: " d
    d="${d:-$DEFAULT_DURATION}"
    validate_duration "$d"
    echo "$d"
}
```
`read -rp "prompt" d` shows a prompt and reads the user's typed input into
`$d`. `${d:-$DEFAULT_DURATION}` is parameter expansion meaning "use `$d`,
but if it's empty (the user just hit Enter), use `$DEFAULT_DURATION`
instead." Then validate it, and `echo` it back out so the caller can
capture the result: `dur="$(prompt_duration)"`.

```bash
main() {
    check_deps tcpdump dig ip awk grep sort cut timeout

    local iface
    iface="$(detect_iface)"
    read -rp "Network interface to monitor [default ${iface}]: " user_iface
    iface="${user_iface:-$iface}"
    validate_iface "$iface"
```
Entry point: check every tool the *whole script* might need, up front
(fail fast before prompting for anything), auto-detect a sensible default
interface, let the user override it, and validate whatever they typed
before trusting it anywhere else.

```bash
    while true; do
        show_menu
        read -rp "Choose an option: " choice
        case "$choice" in
            1) dur="$(prompt_duration)"; arp_monitor "$iface" "$dur" ;;
            2) dur="$(prompt_duration)"; dhcp_monitor "$iface" "$dur" ;;
            3) dur="$(prompt_duration)"; dns_monitor "$iface" "$dur" ;;
            4) read -rp "..." domain; dns_crosscheck "$domain" || true ;;
            5) dur="$(prompt_duration)"; run_all "$iface" "$dur" ;;
            0) log_info "Exiting. Report saved to $REPORT"; exit 0 ;;
            *) log_error "Invalid option: $choice" ;;
        esac
    done
}

main "$@"
```
An infinite loop (`while true`) re-shows the menu after every action, so
you can run multiple monitors in one session without restarting the
script. `case`/`esac` is the required case-statement construct, dispatching
on the user's numeric choice. Option `4` has `|| true` after it, so a
failed DNS lookup (which makes `dns_crosscheck` `return 1`) doesn't trip
`set -e` and kill the whole menu loop — every other option is allowed to
propagate errors normally, since those functions already handle their own
`exit` internally via `require_root`/`check_deps`. `0` is the only way out,
logging where the report was saved before a clean `exit 0`.

Finally, `main "$@"` kicks everything off, forwarding any command-line
arguments the script was invoked with (unused today, but standard practice
so the script would still behave correctly if flags were added later).
