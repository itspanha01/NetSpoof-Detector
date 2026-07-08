# CYBR 352 - Final Project

## Team Memebers: 
- Thai Sopanha
- Tith Thearaseth
-  Hor Thailong

## 1. Overview

`netspoof_detector.sh` is a Bash tool that passively monitors a local network
segment for the three most common spoofing/MITM attacks:

- **ARP Spoofing**: detects when an IP address's MAC binding changes (MAC flapping).
- **ICMP Redirect Spoofing**: detects forged ICMP Redirect messages, which
  legitimate flat lab networks essentially never generate, and which an
  attacker can use to reroute a victim's traffic through a machine they
  control.
- **DNS Spoofing**: actively cross-checks a resolved domain against a
  trusted external resolver and flags a mismatch.

### Architecture / Flow Diagram

```mermaid
flowchart TD
    Start([Start script]) --> Root{Running as root?}
    Root -- No --> ErrRoot[ERROR: re-run with sudo] --> Exit1([Exit 1])
    Root -- Yes --> Deps{Deps installed?<br/>tcpdump, dig, ip, awk, grep, sort, timeout}
    Deps -- Missing --> ErrDeps[ERROR: install missing tools] --> Exit1
    Deps -- OK --> Iface[Detect / confirm network interface]
    Iface --> Menu[[Show Menu]]

    Menu --> Opt1[1. ARP Spoof Monitor]
    Menu --> Opt2[2. ICMP Redirect Monitor]
    Menu --> Opt3[3. DNS Cross-Check]
    Menu --> Opt4[4. Run ALL monitors]
    Menu --> Opt0[0. Exit]

    Opt1 --> ARPCap[tcpdump captures ARP traffic for N seconds]
    ARPCap --> ARPParse[Parse IP -> MAC pairs]
    ARPParse --> ARPCompare{Binding changed vs.<br/>logs/arp_bindings.db?}
    ARPCompare -- Yes --> ARPAlert[ALERT: ARP spoof / MAC flapping]
    ARPCompare -- No --> ARPInfo[INFO: binding learned / unchanged]
    ARPAlert --> Menu
    ARPInfo --> Menu

    Opt2 --> ICMPCap[tcpdump captures ICMP traffic for N seconds]
    ICMPCap --> ICMPCheck{ICMP Redirect<br/>type 5 seen?}
    ICMPCheck -- Yes --> ICMPAlert[ALERT: ICMP redirect spoof suspected]
    ICMPCheck -- No --> ICMPInfo[INFO: no redirect traffic]
    ICMPAlert --> Menu
    ICMPInfo --> Menu

    Opt3 --> DNSQuery[Resolve domain via system resolver<br/>AND via trusted resolver 1.1.1.1]
    DNSQuery --> DNSCompare{Answers match?}
    DNSCompare -- No --> DNSAlert[ALERT: DNS mismatch]
    DNSCompare -- Yes --> DNSInfo[INFO: resolves consistently]
    DNSAlert --> Menu
    DNSInfo --> Menu

    Opt4 --> ARPCap
    Opt4 -.-> ICMPCap
    Opt4 -.-> DNSQuery
    Opt4 --> Report[Consolidated report written to logs/report_*.log]
    Report --> Menu

    Opt0 --> SaveLog[Print path to saved report log]
    SaveLog --> Exit0([Exit 0])
```

Every `[ALERT]`/`[INFO]` line shown above is written both to the terminal
and to the timestamped `logs/report_<timestamp>.log` file.

## 2. Dependencies

Run on **Kali Linux** (or any Debian-based distro). Install:

```bash
sudo apt update
sudo apt install tcpdump dnsutils iproute2 shellcheck
```

- `tcpdump`: raw packet capture (ARP/ICMP/DNS monitors)
- `dig`: active DNS cross-check
- `ip`: interface auto-detection/validation
- `shellcheck`: static analysis (dev-time only)

Packet capture requires **root**, so the monitoring modes must be run with `sudo`.

## 3. Step-by-Step Usage Tutorial

This walks through actually running the tool for the first time, from a
clean checkout to reading your first results.

### Step 1: Make it executable

```bash
chmod +x netspoof_detector.sh
```
This only needs to be done once. If you skip it, you'll get a
"Permission denied" error when trying to run it.

### Step 2: Launch it with `sudo`

```bash
sudo ./netspoof_detector.sh
```
`sudo` is required because raw packet capture (via `tcpdump`) needs root
privileges. If you forget `sudo`, the tool will detect this itself and
print a clear error rather than failing silently:
```
[ERROR] ... This mode requires root (raw packet capture). Re-run with sudo.
```

### Step 3: Confirm your network interface

On startup, it auto-detects your default network interface and shows it
as a suggestion:
```
Network interface to monitor [default eth0]: 
```
Just press **Enter** to accept the default, or type a different interface
name (e.g. `wlan0`) if you want to monitor a different one. If you type an
interface that doesn't exist, it'll tell you immediately:
```
[ERROR] ... Interface 'wlan9' does not exist.
```

### Step 4: Read the menu and pick a module

```
================================================
 CYBR 352 — Network Spoofing Detector
================================================
 [1] Start ARP Spoof Monitor
 [2] Start ICMP Redirect Monitor
 [3] DNS Cross-Check a Domain
 [4] Run ALL monitors together
 [0] Exit
================================================
Choose an option:
```
Type the number of what you want to run and press Enter. A full worked
example follows for each option below.

---

#### Option 1 

**Start ARP Spoof Monitor**
```
Choose an option: 1
Monitoring duration in seconds [default 30]: 30
```
(Press Enter alone to accept the default 30 seconds, or type your own number minimum 5 seconds.)

**What happens:** the tool silently captures ARP traffic on your chosen
interface for 30 seconds. Every IP→MAC pairing it observes gets checked
against `logs/arp_bindings.db` (a running baseline from all previous
runs).

**What you'll see (nothing suspicious happening):**
```
[INFO]  14:20:01 ARP monitor started on 'eth0' for 30s (baseline: 0 known bindings)
[INFO]  14:20:03 New binding learned: 192.168.56.1 -> 08:00:27:11:22:33
[INFO]  14:20:04 New binding learned: 192.168.56.10 -> 08:00:27:aa:bb:cc
[INFO]  14:20:31 ARP monitor finished. New bindings: 2, Flap alerts: 0
```
**What you'll see if a binding changes mid-run (spoofing signature):**
```
[ALERT] 14:25:09 ARP SPOOF SUSPECTED: 192.168.56.1 was 08:00:27:11:22:33, now claimed by 08:00:27:de:ad:be
[ALERT] 14:25:33 MAC FLAPPING for 192.168.56.1: 2 different MACs seen in 30s
```
When the timer ends, you're returned to the main menu automatically.

---

#### Option 2

**Start ICMP Redirect Monitor**
```
Choose an option: 2
Monitoring duration in seconds [default 30]: 30
```
Same duration prompt as option 1.

**What happens:** captures all ICMP traffic on your interface for the
chosen window and checks every packet for an ICMP Redirect message (type
5). A message type that should essentially never appear on a normal flat
network.

**Nothing suspicious happening:**
```
[INFO]  14:30:01 ICMP Redirect monitor started on 'eth0' for 30s
[INFO]  14:30:31 No ICMP redirect traffic observed in this window.
```
**What you'll see if a redirect is captured:**
```
[ALERT] 14:32:10 ICMP REDIRECT SPOOF SUSPECTED: 1 redirect message(s) seen:
[ALERT] 14:32:10    - 192.168.56.1 > 192.168.56.10: ICMP redirect 192.168.56.10 to host 192.168.56.99, length 36
```
When the timer ends, you're returned to the main menu automatically.

---

#### Option 3

**DNS Cross-Check a Domain**
```
Choose an option: 3
Domain to check (e.g. example.com): example.com
```
Ther are now waiting window this because this one runs instantly.

**What happens:** the tool resolves your domain twice. Once using
whatever DNS server your system is currently configured to use, and once
by explicitly querying a trusted external resolver (`1.1.1.1`). Afterwards, it compares the two answers.

**What you'll see (resolver is trustworthy, answers agree):**
```
[INFO]  11:11:10 Cross-checking 'example.com' against system resolver vs. trusted resolver (1.1.1.1)
[INFO]  11:11:11 System resolver  -> 93.184.216.34,
[INFO]  11:11:11 Trusted resolver -> 93.184.216.34,
[INFO]  11:11:11 No mismatch. 'example.com' resolves consistently.
```
**What you'll see if the answers disagree (possible DNS tampering):**
```
[ALERT] 11:49:49 DNS MISMATCH for 'example.com': system resolver disagrees with trusted resolver.
```
**Note:**

some real-world domains (Google, Cloudflare, etc.) legitimately
return different IPs to different resolvers due to CDN load-balancing. This module
is most reliable against domains with a single stable IP.

---

#### Option 4

**Run ALL monitors, one after another**
```
Choose an option: 4
Monitoring duration in seconds [default 30]: 30
Domain to check (e.g. example.com): example.com
```
It asks for both a duration (used for the ARP and ICMP modules) and a
domain (used for the DNS cross-check at the end).

**What happens:** runs ARP monitor for the full duration, then ICMP
Redirect monitor for the full duration, then the DNS cross-check. This all will happen automatically, one after another, with a single combined summary at the
end. This takes roughly `2 × duration` seconds plus a moment for the DNS check.

**What really happens:**
```
[INFO]  15:00:00 Running ARP, then ICMP Redirect, then DNS cross-check ...
[INFO]  15:00:00 ARP monitor started on 'eth0' for 30s (baseline: 2 known bindings)
[INFO]  15:00:30 ARP monitor finished. New bindings: 0, Flap alerts: 0
[INFO]  15:00:30 ICMP Redirect monitor started on 'eth0' for 30s
[INFO]  15:01:00 No ICMP redirect traffic observed in this window.
[INFO]  15:01:00 Cross-checking 'example.com' against system resolver vs. trusted resolver (1.1.1.1)
[INFO]  15:01:01 System resolver  -> 93.184.216.34,
[INFO]  15:01:01 Trusted resolver -> 93.184.216.34,
[INFO]  15:01:01 No mismatch. 'example.com' resolves consistently.
[INFO]  15:01:01 All monitors finished. Full report: logs/report_2026-07-08_150000.log
```
Any `[ALERT]` line from any of the three modules would appear inline, in
the same combined run.

---

#### Option 0

**Exit**
```
Choose an option: 0
```
**What happens:**
```
[INFO]  15:05:00 Exiting. Report saved to logs/report_2026-07-08_143001.log
```
Cleanly exits and tells you exactly where your full session's log file
was saved, so you know what to open/attach afterward.

### Step 5: Read the results

Every module prints results directly to your terminal as it runs, using
two prefixes:
- `[INFO]` — normal activity, nothing suspicious.
- `[ALERT]` — something matched an attack signature.

Everything is also saved (in plain text, colors stripped) to a timestamped
file:
```
logs/report_<timestamp>.log
```
so you can review it later or attach it to a report.

### Step 6: Run it again

After any module finishes, you're returned to the menu automatically. You can run another module, or the same one again, without restarting the
script. Only choosing `[0]` or pressing `Ctrl+C` will actually exit.


## 4. Example Output

**Normal run (no attack):**
```
[INFO]  14:20:01 ARP monitor started on 'eth0' for 30s (baseline: 0 known bindings)
[INFO]  14:20:03 New binding learned: 192.168.56.1 -> 08:00:27:11:22:33
[INFO]  14:20:04 New binding learned: 192.168.56.10 -> 08:00:27:aa:bb:cc
[INFO]  14:20:31 ARP monitor finished. New bindings: 2, Flap alerts: 0
```

**Under attack (`arpspoof -i eth0 -t 192.168.56.10 192.168.56.1` run from Kali
against Metasploitable2 in the same host-only network):**
```
[INFO]  14:25:03 New binding learned: 192.168.56.1 -> 08:00:27:11:22:33
[ALERT] 14:25:09 ARP SPOOF SUSPECTED: 192.168.56.1 was 08:00:27:11:22:33, now claimed by 08:00:27:de:ad:be
[ALERT] 14:25:33 MAC FLAPPING for 192.168.56.1: 2 different MACs seen in 30s
```

**Error case (bad interface):**
```
$ sudo ./netspoof_detector.sh
Network interface to monitor [default eth0]: wlan9
[ERROR] 14:30:00 Interface 'wlan9' does not exist.
```

## 5. Functions

| Function | Purpose | Input | Output |
|---|---|---|---|
| `check_deps` | Verifies required tools are installed | list of command names | exits 1 with message if any missing |
| `require_root` | Ensures script has raw-capture privileges | none | exits 1 if not root |
| `detect_iface` / `validate_iface` | Finds/validates the network interface | interface name (validate) | interface name / exit 1 on invalid |
| `validate_duration` / `validate_domain` | Input validation for user-supplied values | raw string | exits 1 on invalid input |
| `arp_monitor` | Sniffs ARP replies, tracks IP→MAC bindings, alerts on change/flapping | interface, duration | alerts to `logs/report_*.log` |
| `icmp_redirect_monitor` | Sniffs ICMP traffic, alerts on any redirect message seen | interface, duration | alerts to log |
| `dns_crosscheck` | Actively resolves a domain via system + trusted resolver and compares | domain name | alert on mismatch |
| `run_all` | Runs ARP, then ICMP Redirect (each for the given duration), then DNS cross-check | interface, duration, domain | consolidated log |

## 6. Testing Setup (Kali + Metasploitable2 lab)

1. Put Kali and Metasploitable2 on the same VirtualBox/VMware **host-only** or
   **internal** network (never expose this to a real/production network).
2. On Kali, find your interface/IP: `ip a`.
3. Run the detector: `sudo ./netspoof_detector.sh`, pick option 1 (ARP), 30s window.
4. In a second Kali terminal, generate a real ARP-spoof attack against your
   own lab gateway/Metasploitable2 (dsniff package: `sudo apt install dsniff`):

   ```bash
   sudo arpspoof -i eth0 -t <metasploitable_ip> <gateway_ip>
   ```
5. Observe the detector log an `ALERT` for the changed MAC binding.
6. For ICMP Redirect: forge a redirect message with `hping3` (spoofed as
   coming from the real gateway, aimed at Metasploitable2) while running
   option 2 on Kali:
   ```bash
   sudo hping3 --icmp --icmptype 5 -a <gateway_ip> -d 56 <metasploitable_ip> -c 1
   ```
   The detector should flag the redirect message.
7. For DNS: run option 3 (DNS Cross-Check) on Kali against any domain — it
   compares the system resolver's answer to a trusted external resolver
   (`1.1.1.1`) with no attack setup required.

**Ethical use only**: only run these attacks against systems/networks you own
or are explicitly authorized to test (your own lab VMs).

### 6.1 Triggering a real DNS Spoofing `[ALERT]` (Option 3)

By default, option 3 usually shows `No mismatch` because your resolver isn't
being tampered with. To actually see the `[ALERT] DNS MISMATCH` line for a
demo/screenshot, make your own system resolver lie about one test domain
using `dnsmasq`, while the trusted resolver (`1.1.1.1`) still returns the
real answer.

**Step 1: Install dnsmasq:**
```bash
sudo apt update
sudo apt install dnsmasq
```

**Step 2: Create a fake DNS rule for a test domain:**
```bash
echo "address=/example.com/6.6.6.6" | sudo tee /etc/dnsmasq.d/spoof-test.conf
```
This tells dnsmasq to answer `6.6.6.6` (a fake IP) for `example.com`. Paste
the whole line as-is — don't type `dnsmasq` before it, or you'll get a
"junk found in command line" error and the file won't be created.

**Step 3: Restart dnsmasq to load the rule:**
```bash
sudo systemctl restart dnsmasq
```

**Step 4: Verify the fake answer is being served:**
```bash
dig example.com @127.0.0.1
```
Confirm `6.6.6.6` appears in the `ANSWER SECTION` before continuing.

**Step 5: Point your system resolver at dnsmasq (localhost).** 

First save
what's currently in `/etc/resolv.conf` so you can restore it later:
```bash
cat /etc/resolv.conf
```
Then overwrite it:
```bash
sudo bash -c 'echo "nameserver 127.0.0.1" > /etc/resolv.conf'
```

**Step 6: Run the detector and choose option 3:**
```bash
sudo ./netspoof_detector.sh
```
```
Choose an option: 3
Domain to check (e.g. example.com): example.com
```
You should now see:
```
[INFO]  System resolver  -> 6.6.6.6,
[INFO]  Trusted resolver -> 93.184.216.34,
[ALERT] DNS MISMATCH for 'example.com': system resolver disagrees with trusted resolver.
```
Exit with option `0` and `cat` the saved `logs/report_<timestamp>.log` file
as evidence for your demo/report.

**Step 7: Clean up afterward** 

Make sure to clean up so the VM's DNS goes back to normal:
```bash
sudo rm /etc/dnsmasq.d/spoof-test.conf
sudo systemctl restart dnsmasq
sudo systemctl stop dnsmasq
sudo systemctl disable dnsmasq
sudo systemctl restart NetworkManager
```
Verify DNS is back to normal:
```bash
dig example.com
cat /etc/resolv.conf
```

## Example

## Running ARP Spoof Monitor

![](./Output%20Images/ARP_Spoof.png)

### Running ICMP Redirect Monitor

![](./Output%20Images/ICMP_Redirect.png)

### Running DNS Cross-check
![alt text](./Output%20Images/image-1.png)

### Running Option 4
![alt text](./Output%20Images/image.png)


## References

- `man tcpdump`, `man dig`, `man arpspoof`
- OWASP: [ARP Spoofing](https://owasp.org/www-community/attacks/ARP_Spoofing)
- Nmap/Security tooling docs: nmap.org/book
- dsniff/arpspoof/dnsspoof: https://www.monkey.org/~dugsong/dsniff/
- Ettercap documentation: https://www.ettercap-project.org/
- Claude by Antropic AI (Debugging and testing)
