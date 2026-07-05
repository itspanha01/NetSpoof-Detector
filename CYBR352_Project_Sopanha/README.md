# CYBR 352 — Network Spoofing Detector

## 1. Overview

`netspoof_detector.sh` is a Bash tool that passively monitors a local network
segment for the three most common spoofing/MITM attacks:

- **ARP Spoofing** — detects when an IP address's MAC binding changes
  ("MAC flapping"), the classic signature of tools like `arpspoof`/`ettercap`.
- **Rogue DHCP** — detects more than one DHCP server answering client
  requests on the same segment.
- **DNS Spoofing** — detects conflicting DNS answers for the same query
  (race-condition spoof signature) and cross-checks resolved domains against
  a trusted external resolver.

Team: _\<your name(s) / student ID(s) here>_
Topic: Cybersecurity-related task — Network Spoofing Detection (custom topic,
not from the example list).

## 2. Dependencies

Run on **Kali Linux** (or any Debian-based distro). Install:

```bash
sudo apt update
sudo apt install tcpdump dnsutils iproute2 shellcheck
```

- `tcpdump` — raw packet capture (ARP/DHCP/DNS monitors)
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
 [2] Start DHCP Spoof Monitor
 [3] Start DNS Spoof Monitor (passive)
 [4] DNS Cross-Check a Domain (active)
 [5] Run ALL monitors together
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
| `dhcp_monitor` | Sniffs DHCP server replies, alerts if >1 distinct server IP | interface, duration | alerts to log |
| `dns_monitor` | Sniffs DNS responses, alerts on conflicting answers per transaction ID | interface, duration | alerts to log |
| `dns_crosscheck` | Actively resolves a domain via system + trusted resolver and compares | domain name | alert on mismatch |
| `run_all` | Runs ARP, then DHCP, then DNS monitor in sequence (each for the given duration) | interface, duration | consolidated log |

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
6. For DHCP: stand up a second, unauthorized DHCP server (e.g. `dnsmasq` on a
   third VM) on the same segment and run option 2 — the detector should flag
   >1 distinct server IP.
7. For DNS: use `dnsspoof` (dsniff) or Ettercap's `dns_spoof` plugin against a
   query originating from Metasploitable2, while running option 3 on Kali.

**Ethical use only**: only run these attacks against systems/networks you own
or are explicitly authorized to test (your own lab VMs).

## References

- `man tcpdump`, `man dig`, `man arpspoof`
- OWASP: [ARP Spoofing](https://owasp.org/www-community/attacks/ARP_Spoofing)
- Nmap/Security tooling docs: nmap.org/book
- dsniff/arpspoof/dnsspoof: https://www.monkey.org/~dugsong/dsniff/
- Ettercap documentation: https://www.ettercap-project.org/
