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
    Menu -->|2| ICMP["icmp_redirect_monitor()"]
    Menu -->|3| Cross["dns_crosscheck()"]
    Menu -->|4| All["run_all()<br/>(ARP, then ICMP Redirect, then DNS cross-check)"]
    Menu -->|0| Exit([Exit 0])

    ARP --> Menu
    ICMP --> Menu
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

## Module 2: ICMP Redirect Monitor

```mermaid
flowchart TD
    A["Step 1: timeout duration tcpdump<br/>icmp -> tmp_capture"] --> B["Step 2: grep 'ICMP redirect' lines<br/>-> tmp_redirects"]
    B --> C["wc -l tmp_redirects -> count"]
    C --> D{count}
    D -- "0" --> E["log_info No ICMP redirect traffic observed"]
    D -- ">0" --> F["log_alert ICMP REDIRECT SPOOF SUSPECTED<br/>print every redirect line seen"]
```

```bash
icmp_redirect_monitor() {
    local iface="$1" duration="$2"
    require_root
    check_deps tcpdump awk grep sort timeout

    log_info "ICMP Redirect monitor started on '$iface' for ${duration}s"

    local tmp_capture tmp_redirects
    tmp_capture="$(mktemp)"
    tmp_redirects="$(mktemp)"

    timeout "$duration" tcpdump -l -n -i "$iface" icmp \
        > "$tmp_capture" 2>/dev/null
```
Same capture pattern as Module 1, but the filter is simply `icmp` — every
ICMP packet on the interface (echo requests/replies, unreachable messages,
redirects, etc.) gets captured; filtering down to just redirects happens
in the next step.

```bash
    grep "ICMP redirect" "$tmp_capture" > "$tmp_redirects"
```
A forged ICMP Redirect line from `tcpdump` looks like:
```
IP 192.168.56.1 > 192.168.56.10: ICMP redirect 192.168.56.10 to host 192.168.56.99, length 36
```
Unlike the ARP/DHCP modules, this doesn't need `awk` field-extraction —
the string `"ICMP redirect"` only ever appears in `tcpdump`'s output for
ICMP type 5 (Redirect) packets, so a plain `grep` is enough to isolate
them.

```bash
    local count
    count=$(wc -l < "$tmp_redirects")

    if [[ "$count" -eq 0 ]]; then
        log_info "No ICMP redirect traffic observed in this window."
    else
        log_alert "ICMP REDIRECT SPOOF SUSPECTED: ${count} redirect message(s) seen:"
        while read -r line; do log_alert "   - $line"; done < "$tmp_redirects"
    fi

    rm -f "$tmp_capture" "$tmp_redirects"
}
```
`wc -l` just counts how many redirect lines were captured. The decision
here is simpler than the DHCP-count logic it replaced: on a small flat lab
network, a legitimate host has no reason to ever receive an ICMP Redirect
(there's only one gateway and no alternate routes to suggest), so **zero is
normal** and **any redirect at all is treated as suspicious** — no need to
count distinct sources or compare against a baseline. The final loop just
prints each captured redirect line as its own alert.

---

## Module 3: DNS Spoof Detector (Active Cross-Check)

```mermaid
flowchart TD
    subgraph Active["dns_crosscheck(domain)"]
        X["dig domain via system resolver"] --> Z{"Both<br/>resolved?"}
        Y["dig domain via TRUSTED_DNS (1.1.1.1)"] --> Z
        Z -- No --> ZE["log_error could not resolve"]
        Z -- Yes --> ZC{"Answers match?"}
        ZC -- Yes --> ZOK["log_info No mismatch"]
        ZC -- No --> ZAlert["log_alert DNS MISMATCH"]
    end
```

Unlike the ARP and ICMP Redirect modules, this one doesn't sniff live
traffic with `tcpdump` at all — it's an **active** check rather than a
**passive** one. An earlier version of this module tried to passively
detect DNS spoofing by watching for two conflicting answers to the same
transaction ID (the classic `dnsspoof`/race-condition signature), but that
requires the attacker to be fully positioned as a bidirectional
man-in-the-middle so both the real and forged replies actually transit the
monitored interface. In practice that depends on ARP-spoofing the network's
gateway, which — especially against a virtual/NAT gateway in a VM lab
rather than a real router — may simply not cooperate. This module sidesteps
that requirement entirely by not needing to observe an attack in progress
at all.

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
    participant ICMP as icmp_redirect_monitor()
    participant DNS as dns_crosscheck()

    Main->>ARP: call, wait for it to finish (duration seconds)
    ARP-->>Main: returns
    Main->>ICMP: call, wait for it to finish (duration seconds)
    ICMP-->>Main: returns
    Main->>DNS: call with domain (no duration -- it's a one-shot lookup)
    DNS-->>Main: returns
    Main-->>Main: log_info "All monitors finished"
```

```bash
run_all() {
    local iface="$1" duration="$2" domain="$3"
    require_root
    log_info "Running ARP, then ICMP Redirect, then DNS cross-check ..."

    arp_monitor "$iface" "$duration"
    icmp_redirect_monitor "$iface" "$duration"
    dns_crosscheck "$domain" || true

    log_info "All monitors finished. Full report: $REPORT"
}
```
Three ordinary function calls, one after the other — no background jobs,
no `&`, no `wait`. The first two block for the full `timeout $duration`
capture window each; `dns_crosscheck` is different — it's a one-shot
active lookup (no capture window), so it returns almost immediately. Its
`|| true` guard means a failed lookup (`return 1`) doesn't trip `set -e`
and abort the rest of `run_all`.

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
    check_deps tcpdump dig ip awk grep sort timeout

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
            2) dur="$(prompt_duration)"; icmp_redirect_monitor "$iface" "$dur" ;;
            3) read -rp "..." domain; dns_crosscheck "$domain" || true ;;
            4) dur="$(prompt_duration)"; read -rp "..." domain; run_all "$iface" "$dur" "$domain" ;;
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
on the user's numeric choice. Option `3` has `|| true` after it, so a
failed DNS lookup (which makes `dns_crosscheck` `return 1`) doesn't trip
`set -e` and kill the whole menu loop — every other option is allowed to
propagate errors normally, since those functions already handle their own
`exit` internally via `require_root`/`check_deps`. `0` is the only way out,
logging where the report was saved before a clean `exit 0`.

Finally, `main "$@"` kicks everything off, forwarding any command-line
arguments the script was invoked with (unused today, but standard practice
so the script would still behave correctly if flags were added later).
