# Scenario Walkthroughs — Every Menu Option Explained

A plain-language "what is this, why does it matter, and what do I say to
my professor" explainer for every option in `netspoof_detector.sh`'s
menu. Written so you can confidently talk through any single option on
the spot, without needing to reference the code.

---

## Option 1 — ARP Spoof Monitor

### What it's actually checking

Every device on a network keeps a table matching IP addresses to MAC
(hardware) addresses — think of it like a phonebook: "this IP number
belongs to this specific network card." The protocol that builds this
table, ARP, has **no authentication built in at all** — any device can
announce "this IP belongs to me" and everyone just believes it.

**ARP spoofing** abuses this directly: an attacker broadcasts a fake
claim, usually pretending to be the network's gateway. Victims update
their table to point the gateway's IP at the attacker's MAC instead — now
all their gateway-bound traffic actually goes to the attacker first. This
is the foundation of most classic man-in-the-middle attacks.

### Scenario A — Healthy network (no attack)
```
[INFO]  ARP monitor started on 'eth0' for 30s (baseline: 2 known bindings)
[INFO]  ARP monitor finished. New bindings: 0, Flap alerts: 0
```
**Say to your professor:** "No IP claimed a new MAC address during this
window — the network's ARP table is stable and consistent with what was
learned in previous runs."

### Scenario B — Real attack (tested and confirmed working)
Attack simulated with `arpspoof -i eth0 -t <metasploitable_ip> <gateway_ip>`:
```
[ALERT] ARP SPOOF SUSPECTED: 192.168.56.1 was 08:00:27:11:22:33, now claimed by 08:00:27:de:ad:be
[ALERT] MAC FLAPPING for 192.168.56.1: 2 different MACs seen in 30s
```
**Say to your professor:** "The gateway's IP was previously known to
belong to one MAC address; during this window a second, different MAC
claimed the same IP — and within the same 30-second window, that IP was
claimed by two different MACs, which is the real-time 'flapping' signature
of active ARP spoofing, not just a one-off configuration change."

---

## Option 2 — ICMP Redirect Monitor

### What it's actually checking

ICMP Redirect is a legitimate network message — normally sent only by a
**router**, to tell a host "there's a more efficient path to this
destination through a different gateway, use that instead." It exists to
optimize routing on networks with multiple possible paths.

An attacker can forge this same message, pretending to be the real
gateway, telling a victim to route traffic through the *attacker's*
machine instead. On a small, flat lab network with only one gateway and
no alternate routes, there is **no legitimate reason** for this message
to ever appear — so the detector's rule is simple: if it shows up at all,
that's the anomaly.

### Scenario A — Healthy network (no attack)
```
[INFO]  ICMP Redirect monitor started on 'eth0' for 30s
[INFO]  No ICMP redirect traffic observed in this window.
```
**Say to your professor:** "Zero redirect messages were seen, which is
exactly what's expected on a normal flat network — there's no legitimate
reason for one to occur here at all."

### Scenario B — Real attack (tested and confirmed working)
Attack simulated with:
```
sudo hping3 --icmp --icmptype 5 -a <gateway_ip> -d 56 <metasploitable_ip> -c 1
```
```
[ALERT] ICMP REDIRECT SPOOF SUSPECTED: 1 redirect message(s) seen:
[ALERT]    - 192.168.56.1 > 192.168.56.10: ICMP redirect 192.168.56.10 to host 192.168.56.99, length 36
```
**Say to your professor:** "A forged redirect message was captured,
spoofed to look like it came from the real gateway, telling the victim to
route through a different (attacker-controlled) host instead — this is a
routing-layer man-in-the-middle technique, distinct from ARP spoofing
since it doesn't touch MAC addresses at all, it attacks the victim's
routing decision directly."

---

## Option 3 — DNS Cross-Check a Domain

### What it's actually checking

See `DNS_RESOLVER_EXPLAINED.md` for the full explainer on what a resolver
is. Short version: this module resolves a domain via your system's
current DNS resolver *and* via a fixed, trusted external resolver
(`1.1.1.1`), then checks if they agree.

### Scenario A — Healthy network (no attack)
```
[INFO]  System resolver  -> 93.184.216.34,
[INFO]  Trusted resolver -> 93.184.216.34,
[INFO]  No mismatch. 'example.com' resolves consistently.
```
**Say to your professor:** "Both resolvers gave the identical answer,
which is what should happen when nothing is tampering with DNS."

### Scenario B — Simulated DNS hijacking (tested and confirmed working)
A rogue local `dnsmasq` server was configured to lie specifically about
`example.com`, and the system's own resolver was pointed at it:
```
[INFO]  System resolver  -> 6.6.6.6,
[INFO]  Trusted resolver -> 104.20.23.154,172.66.147.243,
[ALERT] DNS MISMATCH for 'example.com': system resolver disagrees with trusted resolver.
```
**Say to your professor:** "I simulated a compromised local resolver —
similar to what a hijacked router or malicious DHCP config would produce
— and the tool correctly flagged the disagreement between the forged
answer and the real one from a trusted source."

### Scenario C — Known false positive (an honest limitation)
```
Domain to check: google.com
```
```
[ALERT] DNS MISMATCH for 'google.com': system resolver disagrees with trusted resolver.
```
**Say to your professor:** "This one isn't actually an attack — Google
uses CDN load-balancing and legitimately returns different, equally valid
IPs to different resolvers depending on geographic routing. I found and
documented this limitation myself: the technique is reliable against
domains with a single stable IP, like `example.com`, but needs refinement
— such as checking for IP overlap instead of an exact match — to handle
arbitrary CDN-backed domains without false alarms."

---

## Option 4 — Run ALL Monitors Together

### What it's actually doing

Not a separate detection technique — it's a convenience mode that runs
options 1, 2, and 3 back-to-back automatically (ARP for the chosen
duration, then ICMP Redirect for the same duration, then the DNS
cross-check), and produces one consolidated log instead of three separate
ones.

### Scenario — Combined run, nothing malicious happening
```
[INFO]  Running ARP, then ICMP Redirect, then DNS cross-check ...
[INFO]  ARP monitor finished. New bindings: 0, Flap alerts: 0
[INFO]  No ICMP redirect traffic observed in this window.
[INFO]  No mismatch. 'example.com' resolves consistently.
[INFO]  All monitors finished. Full report: logs/report_2026-07-08_150000.log
```
**Say to your professor:** "This mode demonstrates that all three
independent detection techniques can run together in a single pass and
still each report correctly and independently — useful for a full network
health check rather than running each check manually one at a time."

---

## Option 0 — Exit

### What it's actually doing

Cleanly ends the program and tells you exactly where the full session's
combined log file was saved, so nothing is lost when you close the
terminal.

```
[INFO]  Exiting. Report saved to logs/report_2026-07-08_143001.log
```
**Say to your professor:** "Every session's full activity — every
`[INFO]` and `[ALERT]` line from every module run during that session —
is preserved in a timestamped log file on disk, which is what I'd hand
over as evidence in a real incident-response scenario."

---

## Quick-Reference Table

| Option | Detects | Style | Real test performed? |
|---|---|---|---|
| 1 — ARP Spoof Monitor | IP claimed by a new/different MAC | Passive (sniffs live traffic) | ✅ `arpspoof` |
| 2 — ICMP Redirect Monitor | Any forged router-redirect message | Passive (sniffs live traffic) | ✅ `hping3` |
| 3 — DNS Cross-Check | System resolver disagreeing with a trusted one | Active (makes its own queries) | ✅ rogue `dnsmasq` |
| 4 — Run ALL | Combines 1 + 2 + 3 in one pass | Both | ✅ (runs the same tested modules) |
| 0 — Exit | N/A — clean shutdown + log location | N/A | N/A |
