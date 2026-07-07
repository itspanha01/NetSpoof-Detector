# Testing Guide — `netspoof_detector.sh`

Step-by-step tutorial for validating all three detection modules against
real, self-generated attack traffic in your Kali + Metasploitable2 lab.

**Ethical use only**: every test below targets machines you own in an
isolated lab network. Never point these attack tools at a network you
don't have explicit permission to test.

---

## 1. Lab Topology

```mermaid
graph LR
    subgraph "VirtualBox/VMware — Host-Only or Internal Network"
        KALI["Kali Linux<br/>(runs netspoof_detector.sh<br/>+ attack tools)"]
        META["Metasploitable2<br/>(victim)"]
        GW["Network Gateway<br/>(virtual router / host adapter)"]
    end

    KALI <-- "ARP / ICMP / DNS traffic" --> GW
    META <-- "ARP / ICMP / DNS traffic" --> GW
    KALI == "attack traffic\n(arpspoof / hping3 / dnsspoof)" ==> META
```

Both VMs must be on the **same virtual network segment** — a VirtualBox
Host-Only Network or a VMware Host-Only/Internal network (or the same
VMnet8/NAT segment). Broadcast-based attacks (ARP) don't cross routed/NAT
boundaries, so this step matters more than anything else.

---

## 2. Prerequisites

```bash
# On Kali:
sudo apt update
sudo apt install tcpdump dnsutils dsniff ettercap-text-only hping3 iproute2
chmod +x netspoof_detector.sh

# Confirm connectivity and note your values:
ip a                          # your interface name, e.g. eth0, and your IP
ip route show default         # your gateway IP
ping -c 3 <metasploitable_ip> # confirm you can reach Metasploitable2
```

Keep three things written down before you start: your **interface name**,
your **gateway IP**, and the **Metasploitable2 IP**.

---

## 3. Sanity Check — No Attack Running

Confirm the script runs cleanly and logs normal traffic before introducing
any attack. This isolates "the script is broken" from "the attack isn't
being detected."

```mermaid
sequenceDiagram
    participant You as You (Terminal A)
    participant Script as netspoof_detector.sh
    participant Net as Network

    You->>Script: sudo ./netspoof_detector.sh
    Script->>Script: check_deps / detect_iface
    You->>Script: choose interface, option [1] ARP, 20s
    Script->>Net: tcpdump -i eth0 arp (20s window)
    You->>Net: ping <metasploitable_ip> (separate terminal)
    Net-->>Script: ARP reply packets
    Script-->>You: [INFO] New binding learned: ip -> mac
    Script-->>You: ARP monitor finished. New bindings: N, Flap alerts: 0
```

Run it:
```bash
sudo ./netspoof_detector.sh
```
Pick your interface → option `1` → duration `20`. In a second terminal:
```bash
ping -c 5 <metasploitable_ip>
```
**Expected result:** `[INFO] New binding learned: ...` lines, **zero**
`[ALERT]` lines. If you see this, the ARP module's parsing works correctly
against your tcpdump version.

---

## 4. Test A — ARP Spoofing Detection

```mermaid
sequenceDiagram
    participant Detector as Kali Terminal A<br/>(detector)
    participant Attacker as Kali Terminal B<br/>(arpspoof)
    participant GW as Gateway
    participant Victim as Metasploitable2

    Detector->>Detector: sudo ./netspoof_detector.sh -> option 1, 40s
    Note over Detector: learns GW_IP -> GW_MAC (baseline)
    Attacker->>Victim: forged ARP reply: "GW_IP is-at KALI_MAC"
    Attacker->>GW: forged ARP reply: "VICTIM_IP is-at KALI_MAC"
    Victim--)Attacker: traffic meant for GW now flows through Kali
    Detector->>Detector: sees GW_IP now claimed by KALI_MAC
    Detector-->>Detector: [ALERT] ARP SPOOF SUSPECTED
    Detector-->>Detector: [ALERT] MAC FLAPPING for GW_IP
```

**Steps:**

1. Terminal A (detector):
   ```bash
   sudo ./netspoof_detector.sh
   # select interface, option 1, duration 40
   ```
2. Terminal B (attack), while Terminal A is still counting down:
   ```bash
   sudo arpspoof -i eth0 -t <metasploitable_ip> <gateway_ip>
   ```
   Let it send forged packets for ~10–15 seconds, then `Ctrl+C` it.
3. Watch Terminal A. **Expected result:**
   ```
   [ALERT] ... ARP SPOOF SUSPECTED: <gateway_ip> was <real_mac>, now claimed by <kali_mac>
   [ALERT] ... MAC FLAPPING for <gateway_ip>: 2 different MACs seen in 40s
   ```
4. Stop the attack (`Ctrl+C` on `arpspoof`) before the window ends so you
   also see the script return to a clean/no-alert state on a follow-up run —
   good evidence for your report that it's detecting the *attack*, not just
   erroring generically.

**Bidirectional variant (full MITM):** run `arpspoof` twice — once
`-t <metasploitable_ip> <gateway_ip>` and once
`-t <gateway_ip> <metasploitable_ip>` (two terminals) — to poison both
sides simultaneously, which is what a real MITM attack does. The detector
should then flag flapping on **both** IPs.

---

## 5. Test B — ICMP Redirect Spoofing Detection

**What's actually going on:** ICMP Redirects are a legitimate control
message a *router* can send a host to say "there's a more direct route to
this destination through a different gateway — use that one instead."
Ordinary hosts never send them, and a small flat lab network essentially
never generates one legitimately, since there's usually only a single
gateway and no alternate routes to suggest. An attacker on the same segment
can forge a redirect claiming to be the real gateway, telling a victim to
send its traffic through the attacker's machine instead — a man-in-the-middle
technique that works at the IP/routing layer rather than ARP's link layer.
The detector doesn't try to validate whether a redirect is "legitimate" —
on this kind of network, any redirect at all during the capture window is
inherently suspicious, so it just flags every one it sees.

```mermaid
sequenceDiagram
    participant Attacker as Kali Terminal B<br/>(hping3, forging redirect)
    participant Victim as Metasploitable2
    participant Detector as netspoof_detector.sh<br/>(option 2, sniffing the segment)

    Attacker->>Victim: forged ICMP Redirect (type 5)<br/>"use me instead of the real gateway"
    Note over Victim: Some hosts accept this and<br/>reroute traffic through the attacker
    Detector->>Detector: captured the redirect during the window
    Detector-->>Detector: [ALERT] ICMP REDIRECT SPOOF SUSPECTED
```

**Steps:**

1. Terminal A on Kali (detector):
   ```bash
   sudo ./netspoof_detector.sh
   # select interface, option 2, duration 30
   ```
2. Terminal B on Kali (attack), while Terminal A is still counting down —
   forge a redirect that appears to come from the real gateway, aimed at
   Metasploitable2:
   ```bash
   sudo hping3 --icmp --icmptype 5 -a <gateway_ip> -d 56 <metasploitable_ip>
   ```
3. **Expected result** in Terminal A:
   ```
   [ALERT] ... ICMP REDIRECT SPOOF SUSPECTED: 1 redirect message(s) seen:
   [ALERT] ...    - <gateway_ip> > <metasploitable_ip>: ICMP redirect ...
   ```
4. Stop `hping3` (`Ctrl+C`) once you've confirmed the alert — no cleanup
   needed since no server/daemon was left running, unlike a rogue DHCP setup.

---

## 6. Test C — DNS Spoofing Detection (Active Cross-Check)

**What's actually going on:** rather than trying to intercept and forge a
live DNS reply (which needs full bidirectional MITM positioning — often
unreliable against a virtual/NAT gateway that may not respond to ARP
spoofing the way a real router would), this module verifies DNS answers a
different way: it resolves the same domain through **two** resolvers — your
system's configured resolver, and a known-trusted external one
(`1.1.1.1`) — and compares the results. If they disagree, that's treated as
evidence something on the path (a compromised resolver, a poisoned cache, a
malicious DNS server) is tampering with answers. No attack tooling or
victim machine is required at all — it can be run standalone on Kali.

```mermaid
sequenceDiagram
    participant You as You (Kali)
    participant Detector as netspoof_detector.sh<br/>(option 3, dns_crosscheck)
    participant Local as System Resolver
    participant Trusted as Trusted Resolver (1.1.1.1)

    You->>Detector: sudo ./netspoof_detector.sh -> option 3, domain: example.com
    Detector->>Local: dig example.com
    Local-->>Detector: answer A
    Detector->>Trusted: dig @1.1.1.1 example.com
    Trusted-->>Detector: answer B
    Detector->>Detector: compare A vs B
    alt A != B
        Detector-->>Detector: [ALERT] DNS MISMATCH
    else A == B
        Detector-->>Detector: [INFO] No mismatch
    end
```

**Steps:**

1. On Kali:
   ```bash
   sudo ./netspoof_detector.sh
   # select interface, option 3, domain: example.com
   ```
2. **Expected result on a healthy network:**
   ```
   [INFO]  ... System resolver  -> 93.184.216.34,
   [INFO]  ... Trusted resolver -> 93.184.216.34,
   [INFO]  ... No mismatch. 'example.com' resolves consistently.
   ```
3. **To demonstrate an actual mismatch being caught**, temporarily point
   Kali's own resolver at something that answers differently than
   `1.1.1.1` for a given domain (e.g. a captive-portal/ad-blocking DNS, or
   any resolver you control that returns a different IP for a test
   domain), then re-run the same command:
   ```bash
   [ALERT] ... DNS MISMATCH for 'example.com': system resolver disagrees with trusted resolver.
   ```
4. Restore your normal resolver config afterward
   (`/etc/resolv.conf` or however your system manages it) so Kali's DNS
   goes back to resolving correctly for future tests.

---

## 7. Error-Handling Test Cases

The rubric explicitly requires demonstrating graceful failure, not just the
happy path. Capture these for your README's "Example Output" section:

| Test | Command | Expected behavior |
|---|---|---|
| Run without root | `./netspoof_detector.sh` then pick option 1 | `[ERROR] This mode requires root...` and exit 1 |
| Invalid interface | Enter `wlan9` (nonexistent) at the prompt | `[ERROR] Interface 'wlan9' does not exist.` and exit 1 |
| Invalid duration | Enter `abc` or `2` at the duration prompt | `[ERROR] Duration must be a whole number of seconds, >= 5...` |
| Invalid domain | Option 3, enter `not a domain` | `[ERROR] 'not a domain' does not look like a valid domain name.` |
| Missing dependency | `sudo mv /usr/bin/tcpdump /usr/bin/tcpdump.bak` then run the script | `[ERROR] Missing required tool(s): tcpdump` with an install hint (restore with `sudo mv /usr/bin/tcpdump.bak /usr/bin/tcpdump` after) |

---

## 8. Full Test Checklist

```mermaid
flowchart TD
    A[Install deps + confirm Kali/Metasploitable2 connectivity] --> B[Sanity check: no-attack baseline run]
    B --> C{Baseline clean?<br/>No unexpected alerts}
    C -- No, investigate regex/tcpdump version --> B
    C -- Yes --> D[Test A: arpspoof -> expect ARP SPOOF alert]
    D --> E[Test B: hping3 forged redirect -> expect ICMP REDIRECT alert]
    E --> F[Test C: DNS cross-check -> expect mismatch alert with a bad resolver]
    F --> G[Run error-handling test cases]
    G --> H[Capture logs/screenshots for README Example Output]
    H --> I[shellcheck netspoof_detector.sh -> fix any warnings]
    I --> J[Done: ready to submit]
```

Work through this top-to-bottom. Don't skip the sanity check — most
"detection isn't working" problems turn out to be a tcpdump output-format
mismatch on your specific Kali version, which is much easier to debug
against clean traffic than while an attack is also running.

If any regex fails to match your actual `tcpdump` output, run the
capture manually first to see the exact line format:
```bash
sudo tcpdump -l -n -i eth0 arp
sudo tcpdump -l -n -i eth0 icmp
```
Paste a sample line back for a regex fix if it doesn't match what's
documented in `CODE_EXPLANATION.md`.
