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
        ROGUE["Optional 3rd VM<br/>(rogue DHCP server)"]
    end

    KALI <-- "ARP / DHCP / DNS traffic" --> GW
    META <-- "ARP / DHCP / DNS traffic" --> GW
    ROGUE -. "unauthorized DHCP offers" .-> META
    KALI == "attack traffic\n(arpspoof / dnsspoof)" ==> META
```

Both VMs (and the optional rogue-DHCP VM) must be on the **same virtual
network segment** — a VirtualBox Host-Only Network or a VMware
Host-Only/Internal network. Broadcast-based attacks (ARP, DHCP) don't cross
routed/NAT boundaries, so this step matters more than anything else.

---

## 2. Prerequisites

```bash
# On Kali:
sudo apt update
sudo apt install tcpdump dnsutils dsniff ettercap-text-only iproute2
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

## 5. Test B — Rogue DHCP Server Detection

```mermaid
sequenceDiagram
    participant Detector as Kali Terminal A<br/>(detector)
    participant RealDHCP as Real DHCP Server<br/>(gateway/router)
    participant Rogue as 3rd VM<br/>(dnsmasq, unauthorized)
    participant Client as Metasploitable2

    Detector->>Detector: sudo ./netspoof_detector.sh -> option 2, 30s
    Client->>RealDHCP: DHCPDISCOVER (broadcast)
    Client->>Rogue: DHCPDISCOVER (broadcast, same segment)
    RealDHCP-->>Client: DHCPOFFER (legit gateway/DNS)
    Rogue-->>Client: DHCPOFFER (malicious gateway/DNS)
    Detector->>Detector: sees 2 distinct server IPs replying
    Detector-->>Detector: [ALERT] ROGUE DHCP SUSPECTED
```

**Steps:**

1. Stand up a rogue DHCP server on a spare VM on the **same segment**:
   ```bash
   sudo apt install dnsmasq
   sudo systemctl stop dnsmasq   # stop it running as a system service first
   sudo dnsmasq -i eth0 --dhcp-range=192.168.56.150,192.168.56.180,12h \
        --no-daemon --port=0
   ```
   Adjust the range to your lab's subnet, and to **not** overlap the real
   DHCP server's pool.
2. Terminal A (detector):
   ```bash
   sudo ./netspoof_detector.sh
   # select interface, option 2, duration 30
   ```
3. Trigger a DHCP request from Metasploitable2 (or any client) during the
   window:
   ```bash
   sudo dhclient -r eth0 && sudo dhclient eth0
   ```
4. **Expected result:**
   ```
   [ALERT] ... ROGUE DHCP SUSPECTED: 2 distinct DHCP servers responded:
   [ALERT] ...    - <real_dhcp_ip>
   [ALERT] ...    - <rogue_dhcp_ip>
   ```
5. Stop the rogue `dnsmasq` (`Ctrl+C`) once done — leaving a rogue DHCP
   server running on a shared lab network, even briefly, can disrupt other
   VMs, so only run it for the duration of the test.

---

## 6. Test C — DNS Spoofing Detection

DNS spoofing normally requires the attacker to be positioned as a
man-in-the-middle first (via ARP spoofing) so the victim's DNS queries
actually transit the attacker's machine, where they can be intercepted and
answered with a forged reply.

```mermaid
sequenceDiagram
    participant Detector as Kali Terminal A<br/>(detector, dns_monitor)
    participant Kali as Kali Terminal B<br/>(arpspoof + dnsspoof)
    participant Victim as Metasploitable2
    participant RealDNS as Real DNS Server

    Kali->>Victim: ARP poison (traffic now routes through Kali)
    Detector->>Detector: sudo ./netspoof_detector.sh -> option 3, 40s
    Victim->>RealDNS: DNS query "example.com" (txn id 51234), via Kali
    RealDNS-->>Victim: legit answer (via Kali, relayed)
    Kali->>Victim: forged answer, SAME txn id 51234, different IP
    Detector->>Detector: sees 2 different answers for txn id 51234
    Detector-->>Detector: [ALERT] DNS SPOOF SUSPECTED
```

**Steps:**

1. Terminal A (detector):
   ```bash
   sudo ./netspoof_detector.sh
   # select interface, option 3, duration 40
   ```
2. Terminal B — position yourself as MITM, then spoof DNS:
   ```bash
   sudo arpspoof -i eth0 -t <metasploitable_ip> <gateway_ip> &
   sudo dnsspoof -i eth0
   ```
3. On Metasploitable2, trigger a DNS lookup during the window:
   ```bash
   nslookup example.com
   ```
4. **Expected result** in Terminal A:
   ```
   [ALERT] ... DNS SPOOF SUSPECTED: conflicting answers for txn-id 51234 (example.com.)
   [ALERT] ...    first:  <real_dns_ip>:<real_resolved_ip>
   [ALERT] ...    second: <kali_ip>:<forged_ip>
   ```
5. Clean up: `Ctrl+C` both `dnsspoof` and `arpspoof`, then flush ARP
   caches on both VMs (`ip -s -s neigh flush all`) so the lab network
   returns to a clean state.

**Simpler standalone check (no MITM needed):** option `4` (DNS
cross-check) just needs a domain name and demonstrates the *other*
detection technique — comparing your system resolver's answer against a
trusted external one:
```bash
sudo ./netspoof_detector.sh   # option 4, domain: example.com
```

---

## 7. Error-Handling Test Cases

The rubric explicitly requires demonstrating graceful failure, not just the
happy path. Capture these for your README's "Example Output" section:

| Test | Command | Expected behavior |
|---|---|---|
| Run without root | `./netspoof_detector.sh` then pick option 1 | `[ERROR] This mode requires root...` and exit 1 |
| Invalid interface | Enter `wlan9` (nonexistent) at the prompt | `[ERROR] Interface 'wlan9' does not exist.` and exit 1 |
| Invalid duration | Enter `abc` or `2` at the duration prompt | `[ERROR] Duration must be a whole number of seconds, >= 5...` |
| Invalid domain | Option 4, enter `not a domain` | `[ERROR] 'not a domain' does not look like a valid domain name.` |
| Missing dependency | `sudo mv /usr/bin/tcpdump /usr/bin/tcpdump.bak` then run the script | `[ERROR] Missing required tool(s): tcpdump` with an install hint (restore with `sudo mv /usr/bin/tcpdump.bak /usr/bin/tcpdump` after) |

---

## 8. Full Test Checklist

```mermaid
flowchart TD
    A[Install deps + confirm Kali/Metasploitable2 connectivity] --> B[Sanity check: no-attack baseline run]
    B --> C{Baseline clean?<br/>No unexpected alerts}
    C -- No, investigate regex/tcpdump version --> B
    C -- Yes --> D[Test A: arpspoof -> expect ARP SPOOF alert]
    D --> E[Test B: rogue dnsmasq -> expect ROGUE DHCP alert]
    E --> F[Test C: arpspoof + dnsspoof -> expect DNS SPOOF alert]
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
sudo tcpdump -l -n -i eth0 udp and \(port 67 or port 68\)
sudo tcpdump -l -n -i eth0 udp port 53
```
Paste a sample line back for a regex fix if it doesn't match what's
documented in `CODE_EXPLANATION.md`.
