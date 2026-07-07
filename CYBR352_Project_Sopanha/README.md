# CYBR 352 — Network Spoofing Detector

## 1. Overview

`netspoof_detector.sh` is a Bash tool that passively monitors a local network
segment for the three most common spoofing/MITM attacks:

- **ARP Spoofing** — detects when an IP address's MAC binding changes
  ("MAC flapping"), the classic signature of tools like `arpspoof`/`ettercap`.
- **ICMP Redirect Spoofing** — detects forged ICMP Redirect messages, which
  legitimate flat lab networks essentially never generate, and which an
  attacker can use to reroute a victim's traffic through a machine they
  control.
- **DNS Spoofing** — actively cross-checks a resolved domain against a
  trusted external resolver and flags a mismatch.

Team: _\<your name(s) / student ID(s) here>_
Topic: Cybersecurity-related task — Network Spoofing Detection (custom topic,
not from the example list).

This project also includes a full offensive attack-chain narrative —
reconnaissance, Metasploit exploitation of Metasploitable2, post-exploitation,
then a network-layer MITM pivot that this detector catches — documented in
[`EXPLOITATION_GUIDE.md`](./EXPLOITATION_GUIDE.md).

## 2. Dependencies

Run on **Kali Linux** (or any Debian-based distro). Install:

```bash
sudo apt update
sudo apt install tcpdump dnsutils iproute2 shellcheck
```

- `tcpdump` — raw packet capture (ARP/ICMP/DNS monitors)
- `dig` (from `dnsutils`) — active DNS cross-check
- `ip` (from `iproute2`) — interface auto-detection/validation
- `shellcheck` — static analysis (dev-time only)

Packet capture requires **root**, so the monitoring modes must be run with `sudo`.

## 3. Usage

```bash
chmod +x netspoof_detector.sh
sudo ./netspoof_detector.sh
```

You'll be prompted for a network interface (auto-detected default shown),
then presented with a menu:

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
```

Each monitor mode asks for a duration in seconds (default 30). All output is
logged to `logs/report_<timestamp>.log`; the ARP module additionally persists
learned IP→MAC bindings in `logs/arp_bindings.db` between runs so it can
detect changes against a previously-seen baseline.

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

## References

- `man tcpdump`, `man dig`, `man arpspoof`
- OWASP: [ARP Spoofing](https://owasp.org/www-community/attacks/ARP_Spoofing)
- Nmap/Security tooling docs: nmap.org/book
- dsniff/arpspoof/dnsspoof: https://www.monkey.org/~dugsong/dsniff/
- Ettercap documentation: https://www.ettercap-project.org/
