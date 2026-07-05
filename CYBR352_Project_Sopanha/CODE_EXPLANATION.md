# Code Walkthrough — `netspoof_detector.sh`

Line-by-line/block-by-block explanation of the script. Line numbers refer to
the current version of `netspoof_detector.sh`.

---

## High-Level Architecture

```mermaid
flowchart TD
    Start([Script starts]) --> Header["set -euo pipefail<br/>(lines 1-16)"]
    Header --> Config["Global config + logging helpers<br/>(lines 18-32)"]
    Config --> Main["main()<br/>(line 276)"]
    Main --> DepsCheck{"check_deps<br/>all tools present?"}
    DepsCheck -- No --> ExitDep["exit 1"]
    DepsCheck -- Yes --> IfaceDetect["detect_iface + validate_iface"]
    IfaceDetect --> Menu["show_menu / read choice"]

    Menu -->|1| ARP["arp_monitor()"]
    Menu -->|2| DHCP["dhcp_monitor()"]
    Menu -->|3| DNS["dns_monitor()"]
    Menu -->|4| Cross["dns_crosscheck()"]
    Menu -->|5| All["run_all()<br/>(ARP + DHCP + DNS in parallel)"]
    Menu -->|0| Exit([Exit 0])

    ARP --> Menu
    DHCP --> Menu
    DNS --> Menu
    Cross --> Menu
    All --> Menu
```

Every monitor function follows the same shape: `require_root` →
`check_deps` → run `tcpdump` for a bounded `timeout` → parse each line with
a regex → update state → alert or log info → print a summary. Once you
understand that shape for the ARP module, the DHCP and DNS modules are the
same pattern applied to a different packet filter and a different alert
condition.

---

## Header & Safety Net (lines 1–16)

```bash
1   #!/bin/bash
```
Shebang — tells the OS to run this file with `bash`, regardless of the
user's default shell.

```bash
2-14  # comment block
```
File-level documentation: what the script does and the fact it needs root.
Not executed, just for readers.

```bash
16  set -euo pipefail
```
The three safety flags required by the assignment:
- `-e` — exit immediately if any command returns non-zero (so a failed
  `tcpdump` or `dig` doesn't get silently ignored).
- `-u` — treat any reference to an unset variable as an error, instead of
  silently expanding to an empty string (catches typos like `$IFACE` vs
  `$iface`).
- `pipefail` — in a pipeline (`a | b`), the exit code is the *last* non-zero
  status of any stage, not just `b`'s. Without this, `tcpdump ... | grep`
  would report success even if `tcpdump` itself crashed.

---

## Global Configuration (lines 18–27)

```bash
19  SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
```
Computes the **absolute** directory the script lives in, regardless of
where the user runs it from. `${BASH_SOURCE[0]}` is the script's own path;
`dirname` strips the filename; `cd ... && pwd` resolves it to an absolute,
symlink-free path. This is how the script avoids hardcoded paths (a rubric
requirement).

```bash
20  LOG_DIR="${SCRIPT_DIR}/logs"
21  ARP_DB="${LOG_DIR}/arp_bindings.db"
22  REPORT="${LOG_DIR}/report_$(date +%F_%H%M%S).log"
```
All derived from `SCRIPT_DIR` so the script works no matter the working
directory. `REPORT` gets a fresh, timestamped filename every run
(`date +%F_%H%M%S` → e.g. `2026-07-05_143210`), so old reports are never
overwritten.

```bash
23  TRUSTED_DNS="1.1.1.1"
24  DEFAULT_DURATION=30
```
Two tunables: the "known-good" resolver used for DNS cross-checks, and the
default monitor duration if the user just hits Enter.

```bash
26  mkdir -p "$LOG_DIR"
27  touch "$ARP_DB"
```
Ensures the log directory and the ARP baseline file exist before anything
tries to write to them. `mkdir -p` is idempotent (no error if it already
exists); `touch` creates an empty file only if missing.

---

## Logging Helpers (lines 29–32)

```bash
30  log_info()  { echo "[INFO]  $(date '+%T') $*" | tee -a "$REPORT"; }
31  log_alert() { echo "[ALERT] $(date '+%T') $*" | tee -a "$REPORT" >&2; }
32  log_error() { echo "[ERROR] $(date '+%T') $*" >&2; }
```
Three tiny wrapper functions instead of repeating `echo` everywhere:
- `$*` — all arguments passed to the function, joined as one string
  (so `log_info "a" "b"` prints `a b`).
- `date '+%T'` — current time as `HH:MM:SS`, stamped on every line.
- `tee -a "$REPORT"` — prints to the terminal **and** appends to the report
  file simultaneously (`-a` = append, don't overwrite).
- `log_alert` and `log_error` redirect to **stderr** (`>&2`) as required by
  the assignment ("error messages to stderr so they don't corrupt piped
  output"); `log_info` goes to stdout since it's routine status, not an error.

---

## Dependency Checker (lines 34–46)

```bash
36  check_deps() {
37      local missing=()
38      for cmd in "$@"; do
39          command -v "$cmd" >/dev/null 2>&1 || missing+=("$cmd")
40      done
41      if (( ${#missing[@]} > 0 )); then
42          log_error "Missing required tool(s): ${missing[*]}"
43          log_error "Install with: sudo apt install tcpdump dnsutils iproute2"
44          exit 1
45      fi
46  }
```
- `"$@"` — every argument passed to `check_deps` (e.g.
  `check_deps tcpdump dig ip`), each kept as a separate word.
- `local missing=()` — an empty array, scoped to this function only (won't
  leak into global namespace).
- `command -v "$cmd"` — the POSIX-correct way to check if a command exists
  on `$PATH` (better than `which`, which isn't guaranteed to exist).
  Output is thrown away (`>/dev/null 2>&1`); only the exit code matters.
- `|| missing+=("$cmd")` — if the command is **not** found (`command -v`
  fails), append it to the `missing` array.
- `${#missing[@]}` — the *number of elements* in the array. If anything is
  missing, print a clear stderr message with install instructions and
  `exit 1` (general error, per the assignment's exit-code convention).

---

## Root Check (lines 48–54)

```bash
49  require_root() {
50      if [[ $EUID -ne 0 ]]; then
51          log_error "This mode requires root (raw packet capture). Re-run with sudo."
52          exit 1
53      fi
54  }
```
`$EUID` is the *effective* user ID; root is always `0`. Any monitor that
needs raw packet capture calls this first and bails out with a clear
message instead of letting `tcpdump` fail with a cryptic permission error.

---

## Interface Detection / Validation (lines 56–73)

```bash
58  local iface
59  iface="$(ip route show default 2>/dev/null | awk '/default/ {print $5; exit}')"
```
`ip route show default` prints the default route, e.g.:
```
default via 192.168.56.1 dev eth0 proto dhcp metric 100
```
`awk '/default/ {print $5; exit}'` — filters to lines containing "default"
and prints the 5th whitespace-separated field (`eth0` here), then exits
immediately after the first match (in case there are multiple default
routes).

```bash
60  if [[ -z "$iface" ]]; then
61      log_error "Could not auto-detect a default network interface."
62      exit 1
63  fi
64  echo "$iface"
```
`-z` tests for an empty string. If auto-detection failed, error out rather
than silently proceeding with a blank interface name. Otherwise, the
function "returns" its result by printing it to stdout — this is the
standard Bash pattern for functions that need to hand back a value:
`iface="$(detect_iface)"` captures whatever this function echoes.

```bash
68  validate_iface() {
69      local iface="$1"
70      if ! ip link show "$iface" >/dev/null 2>&1; then
71          log_error "Interface '$iface' does not exist."
72          exit 1
73      fi
74  }
```
`$1` is the first argument passed in. `ip link show <iface>` succeeds only
if that interface actually exists on the system; `!` negates it, so the
block runs when the interface is invalid. This is the input-validation step
protecting against a typo'd interface name later crashing `tcpdump` deep
into the script.

---

## Input Validation (lines 75–90)

```bash
76  validate_duration() {
77      local d="$1"
78      if ! [[ "$d" =~ ^[0-9]+$ ]] || (( d < 5 )); then
79          log_error "Duration must be a whole number of seconds, >= 5. Got: '$d'"
80          exit 1
81      fi
82  }
```
`=~` is Bash's regex-match operator. `^[0-9]+$` means "the *entire* string
is one or more digits" (anchored start/end so `"30abc"` is rejected, not
just the leading `"30"` accepted). `(( d < 5 ))` is arithmetic comparison —
rejects nonsensically short capture windows. Either condition failing
triggers the error.

```bash
84  validate_domain() {
85      local d="$1"
86      if ! [[ "$d" =~ ^([a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$ ]]; then
87          log_error "'$d' does not look like a valid domain name."
88          exit 1
89      fi
90  }
```
A standard domain-name pattern: one or more `label.` groups (each label
starts/ends with alphanumeric, up to 63 chars total, hyphens allowed in the
middle), followed by a final TLD of at least 2 letters. Rejects garbage
input before it's ever handed to `dig`.

---

## Module 1: ARP Spoof Monitor (lines 92–137)

```mermaid
flowchart TD
    A["tcpdump -l -n -i iface arp<br/>(bounded by timeout)"] --> B["Read one line"]
    B --> C{"Line matches<br/>'Reply IP is-at MAC'?"}
    C -- No --> B
    C -- Yes --> D{"IP already in<br/>arp_bindings.db?"}
    D -- No --> E["Record IP -> MAC<br/>log_info New binding learned"]
    D -- "Yes, same MAC" --> F["No action"]
    D -- "Yes, different MAC" --> G["log_alert ARP SPOOF SUSPECTED<br/>update db with new MAC"]
    E --> H["Track MAC in seen_macs_per_ip[IP]"]
    F --> H
    G --> H
    H --> B
    B -- "timeout expires" --> I["For each IP: count distinct MACs<br/>seen during this run"]
    I --> J{"More than 1<br/>distinct MAC?"}
    J -- Yes --> K["log_alert MAC FLAPPING"]
    J -- No --> L["No action"]
    K --> M["Print summary: new bindings, flap alerts"]
    L --> M
```

```bash
96  arp_monitor() {
97      local iface="$1" duration="$2"
98      require_root
99      check_deps tcpdump awk grep timeout
```
Takes interface and duration as positional args, then guards: must be
root, and all tools this function uses must exist.

```bash
101 log_info "ARP monitor started on '$iface' for ${duration}s (baseline: $(wc -l < "$ARP_DB") known bindings)"
```
`wc -l < "$ARP_DB"` counts lines in the persisted binding file — tells the
user how many IP→MAC pairs are already "known good" from previous runs.

```bash
103 declare -A seen_macs_per_ip
104 local flap_count=0 new_binding_count=0
```
`declare -A` creates an **associative array** (a hash map: string keys →
string values) — used here to record, per IP, every MAC that claimed it
*during this run* (for flap detection). Declaring it inside a function
without `-g` makes it function-local automatically. Two counters track
totals for the summary line at the end.

```bash
106 while IFS= read -r line; do
```
Reads `tcpdump`'s output one line at a time.
- `IFS=` (empty) prevents leading/trailing whitespace from being stripped.
- `-r` prevents backslashes from being interpreted as escape characters —
  both are the standard "read a line literally" idiom in Bash.

```bash
108 if [[ "$line" =~ Reply\ ([0-9]{1,3}(\.[0-9]{1,3}){3})\ is-at\ ([0-9a-fA-F]{2}(:[0-9a-fA-F]{2}){5}) ]]; then
```
Matches tcpdump's ARP-reply line format, e.g.:
```
Reply 192.168.56.10 is-at 08:00:27:aa:bb:cc, length 46
```
Spaces in the pattern are escaped (`\ `) because inside `[[ ... =~ ... ]]`
an *unescaped, unquoted* space would otherwise be treated as a token
separator by the shell parser, not as a literal space in the regex.
- Group 1 `([0-9]{1,3}(\.[0-9]{1,3}){3})` — an IPv4 address (1–3 digits,
  dot, repeated 3 more times).
- Group 3 `([0-9a-fA-F]{2}(:[0-9a-fA-F]{2}){5})` — a MAC address (6 hex
  byte-pairs separated by colons). Group 2 and 4 are the inner repeated
  sub-groups Bash's ERE engine creates automatically; they're not used
  directly, which is why the code reads `BASH_REMATCH[1]` and `[3]`
  (skipping the nested groups 2 and 4).

```bash
109 local ip="${BASH_REMATCH[1]}" mac="${BASH_REMATCH[3]}"
```
`BASH_REMATCH` is a special array Bash populates after a successful `=~`
match: index 0 is the whole match, 1..n are the capture groups in order.

```bash
110 local known
111 known="$(grep -m1 "^${ip} " "$ARP_DB" 2>/dev/null | awk '{print $2}' || true)"
```
Looks up whether this IP already has a recorded binding.
- `grep -m1 "^${ip} " "$ARP_DB"` — find the first (`-m1`) line starting
  with this exact IP followed by a space (anchored with `^` so `192.168.1.1`
  doesn't accidentally match a line for `192.168.1.10`).
- `| awk '{print $2}'` — of that line (`"<ip> <mac>"`), print the second
  field (the MAC).
- `|| true` — if `grep` finds nothing (exit code 1, which under `set -e`
  would normally kill the script), swallow that failure so an empty
  `$known` just means "no prior binding," not a crash.

```bash
113 if [[ -z "$known" ]]; then
114     echo "$ip $mac" >> "$ARP_DB"
115     new_binding_count=$((new_binding_count + 1))
116     log_info "New binding learned: $ip -> $mac"
117 elif [[ "$known" != "$mac" ]]; then
118     flap_count=$((flap_count + 1))
119     log_alert "ARP SPOOF SUSPECTED: $ip was $known, now claimed by $mac"
120     sed -i "s/^${ip} .*/${ip} ${mac}/" "$ARP_DB"
121 fi
```
The core detection logic:
- **No prior binding** → this is the first time we've seen this IP; record
  it as the new baseline.
- **Binding exists but the MAC differs** → the IP is now being claimed by a
  *different* MAC than before. That's the textbook ARP-cache-poisoning
  signature (an attacker sending forged replies claiming to *be* the
  gateway or another host) → raise an `ALERT`, and update the database
  (`sed -i` replaces that line in place) so we track the *new* current
  claimant going forward instead of alerting on every single subsequent
  packet.

```bash
124 seen_macs_per_ip["$ip"]="${seen_macs_per_ip[$ip]:-}${mac} "
```
Appends this MAC (space-separated) onto whatever string is already stored
for this IP in the associative array. `${seen_macs_per_ip[$ip]:-}` means
"use the existing value, or empty string if unset" — this avoids an
"unset variable" error under `set -u` the first time an IP is seen.

```bash
126 done < <(timeout "$duration" tcpdump -l -n -i "$iface" arp 2>/dev/null)
```
This is the actual packet source for the `while` loop:
- `tcpdump -l -n -i "$iface" arp` — capture only ARP packets on the given
  interface. `-l` line-buffers output (so lines appear immediately instead
  of being block-buffered, which matters since we're reading it live).
  `-n` disables DNS/name resolution of addresses (faster, and avoids
  triggering *more* DNS traffic while we're trying to monitor the network).
- `timeout "$duration" ...` — kills `tcpdump` automatically after N
  seconds, which is what makes the monitor stop on its own instead of
  running forever (required: "no user intervention" once started).
- `2>/dev/null` — suppresses tcpdump's own startup/summary messages on
  stderr so they don't pollute the parsed line stream.
- `< <(...)` — **process substitution**: runs the command in a subshell
  and feeds its output as if it were a file being read by `while`. This
  (rather than piping `tcpdump | while read`) is deliberately used so that
  variables modified *inside* the loop (like `flap_count`,
  `seen_macs_per_ip`) are still visible *after* the loop ends — piping into
  a `while` would run the loop in a subshell, silently discarding those
  updates.

```bash
128 for ip in "${!seen_macs_per_ip[@]}"; do
129     local unique_count
130     unique_count=$(echo "${seen_macs_per_ip[$ip]}" | tr ' ' '\n' | sort -u | grep -c .)
131     if (( unique_count > 1 )); then
132         log_alert "MAC FLAPPING for $ip: ${unique_count} different MACs seen in ${duration}s"
133     fi
134 done
```
After the capture window ends, post-process the per-IP MAC history:
- `"${!seen_macs_per_ip[@]}"` — the `!` prefix on an array expansion gives
  its **keys** (the IPs), not values.
- `tr ' ' '\n'` turns the space-separated MAC list into one-per-line.
- `sort -u` de-duplicates.
- `grep -c .` counts non-empty lines (i.e., distinct MACs).
- If more than one distinct MAC claimed the same IP within this single
  window, that's "flapping" — a stronger real-time signal than the
  baseline-diff check above, since it catches the attack even on the very
  first run (no prior `$ARP_DB` entry needed).

```bash
136 log_info "ARP monitor finished. New bindings: $new_binding_count, Flap alerts: $flap_count"
```
Summary line so the user doesn't have to scroll back through the whole log.

---

## Module 2: Rogue DHCP Server Monitor (lines 139–173)

```mermaid
flowchart TD
    A["tcpdump -l -n -i iface<br/>udp and (port 67 or port 68)<br/>(bounded by timeout)"] --> B["Read one line"]
    B --> C{"Line matches<br/>'<IP>.67 > ... BOOTP/DHCP, Reply'?"}
    C -- No --> B
    C -- Yes --> D["Append server IP<br/>to tmp_servers file"]
    D --> B
    B -- "timeout expires" --> E["sort -u tmp_servers<br/>-> distinct server IP count"]
    E --> F{count}
    F -- "0" --> G["log_info No DHCP traffic observed"]
    F -- "1" --> H["log_info Single DHCP server (normal)"]
    F -- ">1" --> I["log_alert ROGUE DHCP SUSPECTED<br/>list every distinct server IP"]
```

```bash
149 local tmp_servers
150 tmp_servers="$(mktemp)"
151 trap 'rm -f "$tmp_servers"' RETURN
```
`mktemp` creates a uniquely-named temporary file safely (no collision risk,
unlike hand-rolling a filename). `trap ... RETURN` registers a cleanup
command that runs automatically when this function returns — regardless of
*how* it returns (normal completion or early `exit`/error) — guaranteeing
the temp file is deleted and doesn't accumulate across runs.

```bash
155 if [[ "$line" =~ IP\ ([0-9]{1,3}(\.[0-9]{1,3}){3})\.67\ \>.*BOOTP/DHCP,\ Reply ]]; then
156     echo "${BASH_REMATCH[1]}" >> "$tmp_servers"
157 fi
```
Matches lines like:
```
IP 192.168.56.1.67 > 192.168.56.255.68: BOOTP/DHCP, Reply, length 300
```
i.e. a UDP packet whose **source port is 67** (the DHCP server port) that
is a `BOOTP/DHCP Reply`. Group 1 captures the sending IP (the DHCP
server's address); every time such a packet is seen, that server IP is
appended to the temp file — one server IP could appear many times if it
answers multiple clients, which is why de-duplication happens later.

```bash
158 done < <(timeout "$duration" tcpdump -l -n -i "$iface" udp and \(port 67 or port 68\) 2>/dev/null)
```
Same pattern as the ARP monitor, but the capture filter is
`udp and (port 67 or port 68)` — DHCP's client/server ports. The
parentheses are escaped (`\(` `\)`) so Bash doesn't try to interpret them
as shell grouping syntax; they're passed through literally to tcpdump's own
filter-expression parser, which understands them as logical grouping.

```bash
160 local unique_servers
161 unique_servers="$(sort -u "$tmp_servers" 2>/dev/null || true)"
162 local count
163 count=$(echo "$unique_servers" | grep -c . || true)
```
`sort -u` collapses the (possibly many, possibly duplicated) recorded
server IPs down to the distinct set. `grep -c .` counts how many
distinct server IPs there are (each non-empty line = one server).

```bash
165 if (( count == 0 )); then
166     log_info "No DHCP server traffic observed in this window."
167 elif (( count == 1 )); then
168     log_info "Single DHCP server observed: $unique_servers (normal)"
169 else
170     log_alert "ROGUE DHCP SUSPECTED: ${count} distinct DHCP servers responded:"
171     while IFS= read -r s; do log_alert "   - $s"; done <<< "$unique_servers"
172 fi
```
The actual decision: zero servers seen is just "nothing happened" (not
suspicious, just uninformative); exactly one is the healthy/expected case;
**more than one distinct server answering on the same segment is the
rogue-DHCP signature** — a real DHCP network has exactly one authoritative
server, so a second one responding means either misconfiguration or an
active attacker running a fake DHCP server to hand out a malicious gateway/
DNS server. `<<< "$unique_servers"` ("here-string") feeds that variable's
content into the loop as if it were a file, printing each offending server
IP on its own alert line.

---

## Module 3: DNS Spoof Monitor (lines 175–233)

```mermaid
flowchart TD
    subgraph Passive["dns_monitor() — passive sniffing"]
        A["tcpdump -l -n -i iface<br/>udp port 53<br/>(bounded by timeout)"] --> B["Read one line"]
        B --> C{"Line matches DNS<br/>response format?"}
        C -- No --> B
        C -- Yes --> D["Extract server, txn id,<br/>domain, answer IP"]
        D --> E{"txn id seen<br/>before?"}
        E -- No --> F["Record txn_answer[id] = server:answer"]
        E -- "Yes, same server:answer" --> G["No action (duplicate/retransmit)"]
        E -- "Yes, different server:answer" --> H["log_alert DNS SPOOF SUSPECTED<br/>show first vs second answer"]
        F --> B
        G --> B
        H --> B
    end

    subgraph Active["dns_crosscheck(domain) — active lookup"]
        X["dig domain via system resolver"] --> Z{"Both<br/>resolved?"}
        Y["dig domain via TRUSTED_DNS (1.1.1.1)"] --> Z
        Z -- No --> ZE["log_error could not resolve"]
        Z -- Yes --> ZC{"Answers match?"}
        ZC -- Yes --> ZOK["log_info No mismatch"]
        ZC -- No --> ZAlert["log_alert DNS MISMATCH"]
    end
```

```bash
187 declare -A txn_answer
```
Another associative array: maps a DNS **transaction ID** to the
`server_ip:answer_ip` that first answered it.

```bash
191 if [[ "$line" =~ IP\ ([0-9.]+)\.53\ \>\ [0-9.]+\.[0-9]+:\ ([0-9]+)\ [^[:space:]]+\ ([^[:space:]]+)\ A\ ([0-9.]+) ]]; then
```
Matches a DNS response line, e.g.:
```
IP 192.168.56.1.53 > 192.168.56.10.54321: 51234 1/0/0 example.com. A 93.184.216.34 (60)
```
- Group 1: the responding server's IP (source port `.53` = DNS).
- Group 2: the DNS transaction ID (`51234`) — the number the client uses
  to match a response to its original query.
- `[^[:space:]]+` (uncaptured): skips over the answer-count field
  (`1/0/0`).
- Group 3: the queried domain name.
- Group 4: the resolved IP address (the `A` record answer).

```bash
192 local server="${BASH_REMATCH[1]}" txn="${BASH_REMATCH[2]}"
193 local domain="${BASH_REMATCH[3]}" answer="${BASH_REMATCH[4]}"
194 local key="${server}:${answer}"
196 if [[ -z "${txn_answer[$txn]:-}" ]]; then
197     txn_answer["$txn"]="$key"
198 elif [[ "${txn_answer[$txn]}" != "$key" ]]; then
199     log_alert "DNS SPOOF SUSPECTED: conflicting answers for txn-id $txn ($domain)"
200     log_alert "   first:  ${txn_answer[$txn]}"
201     log_alert "   second: $key"
202 fi
```
First response for a given transaction ID becomes the recorded baseline.
If a **second** response arrives claiming the *same* transaction ID but
with a different server or a different resolved IP, that's the DNS-spoofing
race-condition signature: a legitimate DNS server and an attacker's forged
response are both racing to answer the same query, and the client will
accept whichever arrives first — this is exactly how tools like `dnsspoof`
work.

```bash
209 dns_crosscheck() {
210     local domain="$1"
211     check_deps dig
212     validate_domain "$domain"
217     local_answer="$(dig +short +time=3 +tries=1 "$domain" A | sort -u | tr '\n' ',' || true)"
218     trusted_answer="$(dig +short +time=3 +tries=1 "@${TRUSTED_DNS}" "$domain" A | sort -u | tr '\n' ',' || true)"
```
A completely different (active, not sniffing) technique: actually resolve
the domain twice — once via whatever resolver the system is currently
configured to use (which is exactly what could be poisoned/hijacked), and
once explicitly against `1.1.1.1` (Cloudflare, assumed trustworthy).
`+short` gives just the IPs; `+time=3 +tries=1` caps how long a hung/dead
resolver can block the script; `sort -u | tr '\n' ','` normalizes multiple
answers into one comparable comma-separated string regardless of order.

```bash
220 if [[ -z "$local_answer" || -z "$trusted_answer" ]]; then
221     log_error "Could not resolve '$domain' via one or both resolvers."
222     return 1
223 fi
228 if [[ "$local_answer" != "$trusted_answer" ]]; then
229     log_alert "DNS MISMATCH for '$domain': system resolver disagrees with trusted resolver."
230 else
231     log_info "No mismatch. '$domain' resolves consistently."
232 fi
```
If either lookup failed outright, report the error and bail (`return 1`,
not `exit`, since this is a menu option — a bad lookup shouldn't kill the
whole program). Otherwise, a straight string comparison: if your system's
answer disagrees with the trusted resolver's answer, that's a red flag for
either DNS cache poisoning or a hijacked/malicious local resolver.

---

## Module 4: Run All Monitors Concurrently (lines 235–252)

```mermaid
sequenceDiagram
    participant Main as run_all()
    participant ARP as arp_monitor() &
    participant DHCP as dhcp_monitor() &
    participant DNS as dns_monitor() &

    Main->>ARP: launch in background, capture $!
    Main->>DHCP: launch in background, capture $!
    Main->>DNS: launch in background, capture $!
    Main->>Main: trap INT/TERM -> kill all 3 PIDs
    par All three run simultaneously for `duration` seconds
        ARP->>ARP: sniff arp, alert on change/flap
        DHCP->>DHCP: sniff DHCP, alert on >1 server
        DNS->>DNS: sniff DNS, alert on conflicting answers
    end
    Main->>Main: wait pid_arp pid_dhcp pid_dns
    Note over Main: blocks until all three finish<br/>(their own internal timeout expires)
    Main-->>Main: log_info "All monitors finished"
```

```bash
241 arp_monitor "$iface" "$duration" &
242 local pid_arp=$!
243 dhcp_monitor "$iface" "$duration" &
244 local pid_dhcp=$!
245 dns_monitor "$iface" "$duration" &
246 local pid_dns=$!
```
`&` backgrounds each function call as its own subshell job; `$!` captures
the PID of whatever was just backgrounded. Running all three
simultaneously (rather than sequentially) means a single N-second window
covers ARP, DHCP, and DNS at once instead of 3×N seconds total.

```bash
248 trap 'kill "$pid_arp" "$pid_dhcp" "$pid_dns" 2>/dev/null || true' INT TERM
```
If the user hits Ctrl+C (`INT`) or the process is asked to terminate
(`TERM`) while all three are running, this ensures all three background
jobs are killed together instead of orphaning `tcpdump` processes that
would otherwise keep running invisibly in the background.

```bash
250 wait "$pid_arp" "$pid_dhcp" "$pid_dns"
251 log_info "All monitors finished. Full report: $REPORT"
```
`wait` blocks until all three background jobs finish (which happens
naturally once their own internal `timeout "$duration"` expires), then
prints a final summary.

---

## Menu & Main Loop (lines 254–320)

```bash
255 show_menu() { echo "..." ; }
```
Pure display function — just prints the menu text, no logic.

```bash
268 prompt_duration() {
269     local d
270     read -rp "Monitoring duration in seconds [default ${DEFAULT_DURATION}]: " d
271     d="${d:-$DEFAULT_DURATION}"
272     validate_duration "$d"
273     echo "$d"
274 }
```
`read -rp "prompt" d` shows a prompt and reads user input into `$d`.
`${d:-$DEFAULT_DURATION}` — parameter expansion: if `$d` is empty (user
just hit Enter), substitute the default instead. Then validate it and
`echo` it back out so the caller can capture it (`dur="$(prompt_duration)"`).

```bash
276 main() {
277     check_deps tcpdump dig ip awk grep sort timeout
279     local iface
280     iface="$(detect_iface)"
281     read -rp "Network interface to monitor [default ${iface}]: " user_iface
282     iface="${user_iface:-$iface}"
283     validate_iface "$iface"
```
Entry point: check every tool the *whole script* might need up front (fail
fast before prompting for anything), auto-detect a sensible default
interface, let the user override it, then validate whatever they typed
before trusting it anywhere else.

```bash
285 while true; do
286     show_menu
287     read -rp "Choose an option: " choice
288     case "$choice" in
289         1) dur="$(prompt_duration)"; arp_monitor "$iface" "$dur" ;;
290         2) dur="$(prompt_duration)"; dhcp_monitor "$iface" "$dur" ;;
291         3) dur="$(prompt_duration)"; dns_monitor "$iface" "$dur" ;;
292         4) read -rp "..." domain; dns_crosscheck "$domain" || true ;;
293         5) dur="$(prompt_duration)"; run_all "$iface" "$dur" ;;
294         0) log_info "Exiting. Report saved to $REPORT"; exit 0 ;;
295         *) log_error "Invalid option: $choice" ;;
296     esac
297 done
```
An infinite loop (`while true`) that re-shows the menu after every action,
so the user can run multiple monitors in one session without restarting
the script. `case`/`esac` is the required case-statement construct,
dispatching on the user's numeric choice. `4) ... || true` prevents a
failed DNS lookup (`dns_crosscheck` returning 1) from tripping `set -e` and
killing the whole menu loop — every other branch is allowed to propagate
errors normally since those functions handle their own `exit` internally
via `require_root`/`check_deps`. `0)` is the only way out, cleanly logging
where the report was saved before exiting with status `0` (success).

```bash
320 main "$@"
```
Kicks everything off, forwarding any command-line arguments the script was
invoked with (currently unused, but this is standard practice so the
script would still work correctly if flags were added later).
