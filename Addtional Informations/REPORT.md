# CYBR 352 Project Report — Network Spoofing Detector

## 1. What This Project Does

`netspoof_detector.sh` is a Bash tool that watches a local network for
three of the most common spoofing/man-in-the-middle attacks:

1. **ARP Spoofing**
2. **ICMP Redirect Spoofing**
3. **DNS Spoofing**

Each one is a different technique attackers use to trick a network into
sending traffic somewhere it shouldn't go — usually so the attacker can
read, modify, or block that traffic. The three modules below don't just
detect "network weirdness" in general; each one is built around the exact,
specific fingerprint that its corresponding attack leaves behind.

All results are written to a timestamped log file in `logs/`, with two
severities: `[INFO]` for normal activity, and `[ALERT]` for anything the
tool considers evidence of an attack.

### How the three modules fit together

```mermaid
flowchart TD
    Start([netspoof_detector.sh]) --> Menu{Choose module}

    Menu -->|1| ARP[ARP Spoofing Monitor]
    Menu -->|2| ICMP[ICMP Redirect Monitor]
    Menu -->|3| DNS[DNS Cross-Check]

    subgraph ARPFlow["Passive -- sniffs live traffic"]
        ARP --> ARPCap["tcpdump captures ARP traffic<br/>for a fixed window"]
        ARPCap --> ARPCheck{"Same IP claimed by<br/>a different MAC than before?"}
        ARPCheck -- Yes --> ARPAlert["ALERT: ARP SPOOF SUSPECTED"]
        ARPCheck -- No --> ARPOk["INFO: binding normal / learned"]
    end

    subgraph ICMPFlow["Passive -- sniffs live traffic"]
        ICMP --> ICMPCap["tcpdump captures ICMP traffic<br/>for a fixed window"]
        ICMPCap --> ICMPCheck{"Any ICMP Redirect<br/>message seen at all?"}
        ICMPCheck -- Yes --> ICMPAlert["ALERT: ICMP REDIRECT SPOOF SUSPECTED"]
        ICMPCheck -- No --> ICMPOk["INFO: no redirect traffic"]
    end

    subgraph DNSFlow["Active -- makes its own queries, no sniffing"]
        DNS --> DNSQuery1["dig domain via system resolver"]
        DNS --> DNSQuery2["dig domain via trusted resolver (1.1.1.1)"]
        DNSQuery1 --> DNSCheck{"Do both<br/>answers match?"}
        DNSQuery2 --> DNSCheck
        DNSCheck -- No --> DNSAlert["ALERT: DNS MISMATCH"]
        DNSCheck -- Yes --> DNSOk["INFO: no mismatch"]
    end

    ARPAlert --> Log[(logs/report_*.log)]
    ARPOk --> Log
    ICMPAlert --> Log
    ICMPOk --> Log
    DNSAlert --> Log
    DNSOk --> Log
```

The key thing this diagram shows: modules 1 and 2 are **passive** — they
sit quietly and watch traffic that's already flowing, waiting for a
specific fingerprint to appear. Module 3 is **active** — it doesn't wait
for anything, it goes out and makes its own two queries, on demand, and
compares the answers. That's a deliberate design difference explained in
Module 3's section below, not an inconsistency.

---

## 2. Module 1 — ARP Spoofing Detection

### The problem it's watching for

Every device on a local network keeps a table matching IP addresses to
MAC (hardware) addresses, called an ARP table — "192.168.1.1 belongs to
this specific network card." The protocol that builds this table (ARP)
was designed in the 1980s with **zero authentication**: any device can
announce "this IP address belongs to me" and everyone else on the network
just believes it, no questions asked.

**ARP spoofing** abuses this directly. An attacker broadcasts a forged ARP
message claiming to own an IP address that isn't theirs — usually the
network's gateway. Victims update their ARP table to point that IP at the
attacker's MAC address instead. From then on, traffic meant for the real
gateway gets delivered to the attacker's machine instead — the classic
setup for a man-in-the-middle attack.

### How the detector catches it

```mermaid
sequenceDiagram
    participant Attacker
    participant Victim
    participant Detector as arp_monitor()

    Note over Detector: Baseline: gateway_ip -> real_mac (learned earlier)
    Attacker->>Victim: forged ARP reply: "gateway_ip is-at attacker_mac"
    Detector->>Detector: captures ARP reply during window
    Detector->>Detector: compare against baseline (arp_bindings.db)
    alt MAC changed from baseline
        Detector-->>Detector: ALERT: ARP SPOOF SUSPECTED
    else same as baseline
        Detector-->>Detector: INFO: binding normal
    end
```

`arp_monitor()` captures ARP traffic for a fixed window (e.g. 30 seconds)
using `tcpdump`, then extracts every `(IP, MAC)` pair it saw. It compares
each one against a baseline file (`logs/arp_bindings.db`) that remembers
what MAC address every IP has previously claimed:

- **First time seeing an IP?** Record it as a new baseline entry.
- **Same IP, same MAC as before?** Normal, no action.
- **Same IP, but a *different* MAC than last time?** That's the
  signature of ARP spoofing — someone is now claiming to be a device they
  aren't. This triggers `[ALERT] ARP SPOOF SUSPECTED`.

It also checks for **MAC flapping** *within a single capture window* — if
one IP address is claimed by two or more different MAC addresses in the
same 30-second window, that's an even stronger, real-time signal, since it
doesn't need a prior baseline to compare against.

### Real test performed

Using `arpspoof` (from the `dsniff` toolkit) on Kali, targeting
Metasploitable2 and the network gateway:
```
sudo arpspoof -i eth0 -t <metasploitable_ip> <gateway_ip>
```
**Result — confirmed working:**
```
[ALERT] ... ARP SPOOF SUSPECTED: <gateway_ip> was <real_mac>, now claimed by <kali_mac>
[ALERT] ... MAC FLAPPING for <gateway_ip>: 2 different MACs seen in 40s
```

---

## 3. Module 2 — ICMP Redirect Spoofing Detection

### The problem it's watching for

ICMP Redirect is a legitimate network control message. Normally, only a
**router** sends one, to tell a host: "there's a more efficient path to
this destination through a different gateway — use that one instead."
It's meant to optimize routing on networks with multiple possible paths.

An attacker can forge this same message, pretending to be the legitimate
gateway, and tell a victim to route its traffic through the *attacker's*
machine instead. If the victim's OS accepts it (many do, by default), the
attacker now sits in the traffic path — another route to a
man-in-the-middle position, but at the IP/routing layer instead of ARP's
link layer.

On a small, flat lab network with a single gateway and no alternate
routes, there is **no legitimate reason** for a redirect message to ever
appear. Its mere existence is the anomaly.

### How the detector catches it

```mermaid
sequenceDiagram
    participant Attacker
    participant Victim
    participant Detector as icmp_redirect_monitor()

    Attacker->>Victim: forged ICMP Redirect (type 5)<br/>"use me instead of the real gateway"
    Detector->>Detector: captures ICMP traffic during window
    Detector->>Detector: filter for "ICMP redirect" lines
    alt any redirect found
        Detector-->>Detector: ALERT: ICMP REDIRECT SPOOF SUSPECTED
    else none found
        Detector-->>Detector: INFO: no redirect traffic
    end
```

`icmp_redirect_monitor()` captures all ICMP traffic for a fixed window and
filters specifically for lines containing `"ICMP redirect"` (`tcpdump`'s
label for a type-5 ICMP message). Unlike the ARP module, there's no
baseline or count-of-distinct-sources logic needed — the detector's rule
is simply:

- **Zero redirects seen?** Normal.
- **One or more redirects seen?** `[ALERT] ICMP REDIRECT SPOOF SUSPECTED`,
  listing every redirect message captured.

### Real test performed

Using `hping3` to forge a single redirect packet, spoofed as if it came
from the real gateway:
```
sudo hping3 --icmp --icmptype 5 -a <gateway_ip> -d 56 <metasploitable_ip> -c 1
```
**Result — confirmed working:**
```
[ALERT] ... ICMP REDIRECT SPOOF SUSPECTED: 1 redirect message(s) seen:
[ALERT] ...    - <gateway_ip> > <metasploitable_ip>: ICMP redirect ...
```

---

## 4. Module 3 — DNS Spoofing Detection (Active Cross-Check)

### The problem it's watching for

DNS translates domain names (`example.com`) into IP addresses. If an
attacker can control or influence what DNS server a victim uses — through
a compromised router, a malicious DHCP-assigned DNS server, or malware
that rewrites DNS settings — they can make the victim's machine resolve
any domain to an IP address of the attacker's choosing. This is DNS
spoofing/hijacking: instead of attacking the *network path*, the attacker
attacks *what the victim believes is the truth*.

### How the detector catches it — and why it works this way

This module is deliberately different from the other two: it's **active**
(it makes its own queries) rather than **passive** (sniffing existing
traffic). An earlier design tried to passively watch for two conflicting
DNS answers to the same query on the wire — but that requires the attacker
to be fully positioned as a man-in-the-middle in *both* directions, which
in testing proved unreliable against a virtualized/NAT lab gateway. The
active approach avoids that dependency entirely.

```mermaid
sequenceDiagram
    participant You
    participant Detector as dns_crosscheck(domain)
    participant Local as System Resolver<br/>(could be compromised)
    participant Trusted as Trusted Resolver<br/>(1.1.1.1)

    You->>Detector: option 3, domain: example.com
    Detector->>Local: dig example.com
    Local-->>Detector: answer A
    Detector->>Trusted: dig @1.1.1.1 example.com
    Trusted-->>Detector: answer B
    Detector->>Detector: compare A vs B
    alt A != B
        Detector-->>You: ALERT: DNS MISMATCH
    else A == B
        Detector-->>You: INFO: no mismatch
    end
```

`dns_crosscheck(domain)` resolves the same domain **twice**:
1. Once using whatever DNS server the local system is currently
   configured to use (`dig domain`) — this is the resolver that could be
   compromised or lied to.
2. Once by explicitly querying a known, trustworthy external resolver,
   Cloudflare's `1.1.1.1` (`dig @1.1.1.1 domain`) — assumed to always tell
   the truth.

It then compares the two answers as plain strings:
- **They match?** `[INFO] No mismatch` — the local resolver is answering
  honestly.
- **They differ?** `[ALERT] DNS MISMATCH` — the local resolver is telling
  you something different from a trusted outside source, which is
  evidence it has been tampered with.

### A real limitation discovered during testing

Testing this against a real-world domain like `google.com` produces a
**false positive**: Google's infrastructure uses CDN/anycast routing,
which legitimately returns *different, equally valid* IP addresses
depending on which resolver you ask and where it routes you
geographically. Both answers are real Google servers — neither is
spoofed. This is an important, honestly-documented limitation: the
technique is reliable against domains with a single stable answer, but
needs refinement (e.g. checking for *any overlap* between multiple
returned IPs, rather than an exact string match) to be robust against
arbitrary CDN-backed domains.

### Real test performed (a genuine, controlled attack simulation)

Rather than relying on a coincidental CDN disagreement, a real forged DNS
response was constructed on Kali using `dnsmasq` configured as a rogue,
local-only DNS server:

1. `dnsmasq` was configured with `address=/example.com/6.6.6.6` — a forged
   DNS record that answers any query for `example.com` with the bogus IP
   `6.6.6.6`, while still forwarding every other domain to the real
   upstream DNS server (`server=192.168.134.2`, hardcoded via `no-resolv`
   so it never depends on the system's own resolver file).
2. Kali's own `/etc/resolv.conf` was pointed at this rogue server
   (`nameserver 127.0.0.1`) and locked with `chattr +i` — simulating what
   happens when a device's DNS configuration is hijacked (e.g. by a
   compromised router or malicious DHCP option).
3. The detector was run against the forged domain:

```
sudo ./netspoof_detector.sh
# option 3, domain: example.com
```

**Result — confirmed working:**
```
[INFO]  ... System resolver  -> 6.6.6.6,
[INFO]  ... Trusted resolver -> 104.20.23.154,172.66.147.243,
[ALERT] ... DNS MISMATCH for 'example.com': system resolver disagrees with trusted resolver.
```

This is a genuine simulated DNS-hijacking scenario: `6.6.6.6` is the
attacker-forged answer, while `104.20.23.154`/`172.66.147.243` are the real
Cloudflare-hosted IPs for `example.com`. The mismatch is real evidence of
tampering, not a coincidence — proving the detection logic correctly
distinguishes a forged local resolver from a trustworthy one.

---

## 5. Summary Table

| Technique | Layer Attacked | Detection Style | Trigger Condition | Confirmed Working |
|---|---|---|---|---|
| ARP Spoofing | Link layer (MAC↔IP binding) | Passive (sniff + baseline) | An IP's MAC changes, or one IP claimed by 2+ MACs in one window | ✅ |
| ICMP Redirect | Network/routing layer | Passive (sniff, no baseline needed) | Any ICMP Redirect message observed at all | ✅ |
| DNS Spoofing | Application layer (name resolution) | Active (dual-query comparison) | System resolver's answer disagrees with a trusted resolver's answer | ✅ |

Each technique targets a genuinely different layer and trust assumption,
so together they cover a meaningfully broad slice of common spoofing
attacks rather than three variations on the same idea.
