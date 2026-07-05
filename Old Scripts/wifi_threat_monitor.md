# 📡 Public WiFi Threat Monitor
### A Defensive Network Security Tool for Cybersecurity Education

---

## 📖 Overview

When you connect to public WiFi at a café, airport, or university, your device is exposed to a range of silent attacks that most people never detect. This tool monitors your network in real-time and alerts you to threats before damage is done.

> **Purpose:** Entirely passive and defensive — the script only listens and analyzes. It never attacks, injects, or interferes with any device.

---

## 🎯 Real-Life Scenario

You open your laptop at a café. An attacker on the same WiFi is quietly intercepting your traffic. They can:
- Read your unencrypted data
- Redirect you to fake websites
- Steal your login sessions
- Downgrade your HTTPS to HTTP

**Most people have no idea it's happening. This tool catches it.**

---

## ⚙️ Requirements

### Dependencies
| Tool | Purpose | Install |
|------|---------|---------|
| `arp-scan` | Discover devices on network | `sudo apt install arp-scan` |
| `tcpdump` | Passive traffic capture | `sudo apt install tcpdump` |
| `net-tools` | ARP table reading (`arp`) | `sudo apt install net-tools` |
| `network-manager` | WiFi name detection (`nmcli`) | `sudo apt install network-manager` |
| `iw` / `iwlist` | WiFi AP scanning | `sudo apt install iw wireless-tools` |

### Setup
```bash
# Install all dependencies at once
sudo apt install arp-scan tcpdump net-tools network-manager iw wireless-tools

# Make script executable
chmod +x wifi_threat_monitor.sh

# Run with root (required for raw packet capture)
sudo ./wifi_threat_monitor.sh
```

---

## 🧩 Modules — How Each Attack is Detected

---

### 🔵 Module 1 — Network Snapshot & Baseline

**What it does:**
When you first run the tool, it scans the entire local network using `arp-scan` and records every device's IP and MAC address as your **trusted baseline**.

**Why it matters:**
MAC addresses are hardware-burned identifiers — they should never change for the same device. This baseline becomes your "ground truth" for all future comparisons.

**Commands used:**
```bash
ip route                          # Find your gateway IP
arp-scan --interface=wlan0 --localnet   # Discover all devices
```

**Output saved to:** `/tmp/wifi_baseline.txt`

---

### 🔴 Module 2 — ARP Spoofing Detector

**The Attack:**
ARP (Address Resolution Protocol) is how devices find each other on a local network. It has a critical flaw — it **blindly trusts replies**. An attacker can broadcast fake ARP replies claiming their MAC address is the router's, redirecting all your traffic through their machine.

**How the script detects it:**
- Reads the live ARP table every 30 seconds using `arp -n`
- Compares the gateway's current MAC against the saved baseline
- Checks for duplicate IPs with different MACs (two devices claiming the same IP)

**Detection logic:**
```
Saved baseline:  192.168.1.1  →  aa:bb:cc:dd:ee:ff  ✅
Current ARP:     192.168.1.1  →  11:22:33:44:55:66  🚨 MISMATCH!
```

**Alert level:** 🚨 **CRITICAL — Disconnect immediately**

---

### 🔴 Module 3 — Rogue Device Monitor

**The Attack:**
An attacker sits down at the café and joins the same WiFi. Their device appears on the network. If undetected, they begin passive sniffing or active attacking.

**How the script detects it:**
- Runs `arp-scan` every 30 seconds
- Compares current device list against your saved whitelist
- Any new MAC address not in the whitelist triggers an alert
- Logs the time the unknown device joined and left

**Alert level:** ⚠️ **WARNING — Unknown device on network**

---

### 🔴 Module 4 — DNS Spoofing Detector

**The Attack:**
The attacker intercepts your DNS queries and returns fake IP addresses. You type `paypal.com`, you land on their phishing page — and the URL bar still shows the right domain.

**How the script detects it:**
- Resolves known domains (`google.com`, `cloudflare.com`) through your router's DNS
- Re-resolves the same domains through a trusted external DNS (`1.1.1.1`)
- If results differ → DNS is being tampered with

**Detection logic:**
```bash
dig google.com @192.168.1.1    # via your router
dig google.com @1.1.1.1        # via Cloudflare

# If IPs don't match → DNS SPOOFING DETECTED
```

**Alert level:** ⚠️ **WARNING — DNS results inconsistent**

---

### 🔴 Module 5 — DHCP Spoofing Detector

**The Attack:**
When you join a network, your device broadcasts "who's the DHCP server?" — normally your router answers. An attacker can answer first and assign you:
- A fake gateway (routing all traffic through them)
- A fake DNS server (controlling what sites you resolve to)

**How the script detects it:**
- Captures DHCP offer packets using `tcpdump` on ports 67/68
- Checks if the responding DHCP server IP matches the known router IP
- If a second DHCP server appears → immediate alert

**Detection logic:**
```bash
tcpdump -i wlan0 port 67 or port 68 -n
# Looks for DHCP OFFER packets from unexpected IPs
```

**Alert level:** 🚨 **CRITICAL — Rogue DHCP server detected**

---

### 🔴 Module 6 — Evil Twin Attack Detector

**The Attack:**
The attacker sets up a fake WiFi hotspot with the exact same name (`CafeABC_WiFi`) as the real one. Your device or nearby users auto-connect to theirs. They control all traffic.

**How the script detects it:**
- Scans for all WiFi access points broadcasting nearby using `iwlist scan`
- Filters for APs with the same SSID as your current network
- Compares their BSSID (router MAC address)
- If two APs share the same name but different BSSIDs → Evil Twin detected

**Detection logic:**
```
Real AP:   CafeABC_WiFi  →  BSSID: aa:bb:cc:dd:ee:ff  ✅
Fake AP:   CafeABC_WiFi  →  BSSID: 11:22:33:44:55:66  🚨 EVIL TWIN!
```

**Alert level:** 🚨 **CRITICAL — Evil twin access point detected**

---

### 🔴 Module 7 — SSL Stripping Detector

**The Attack:**
The attacker sits between you and the internet (after a successful ARP spoof). They silently downgrade your HTTPS connections to plain HTTP. You think you're on a secure page — you're not.

**How the script detects it:**
- Uses `curl` to request known HTTPS sites
- Checks if the connection was silently redirected to HTTP
- Verifies SSL certificate validity

**Detection logic:**
```bash
curl -I --max-time 5 https://google.com
# Checks: did we stay on HTTPS? Is the cert valid?
```

**Alert level:** ⚠️ **WARNING — Possible SSL downgrade**

---

### 🔴 Module 8 — MAC Flooding Detector

**The Attack:**
The attacker floods the network switch with thousands of fake MAC addresses. When the switch's MAC table overflows, it enters "hub mode" — broadcasting all traffic to every port. Now the attacker can see everyone's packets.

**How the script detects it:**
- Counts unique MAC addresses on the network per scan cycle
- Tracks the rate of new MAC appearances
- If the count spikes by 20+ devices in one cycle → MAC flooding alert

**Alert level:** ⚠️ **WARNING — Abnormal MAC count spike**

---

### 🔴 Module 9 — Promiscuous Mode Sniffer Detector

**The Attack:**
A device in promiscuous mode captures all network traffic, not just packets addressed to it. This is how passive sniffers operate — silently listening to everything.

**How the script detects it:**
- Sends a crafted ping with a fake source MAC address but a real IP
- A normal device ignores it (wrong MAC)
- A device in promiscuous mode processes it and may respond — exposing itself

**Alert level:** ⚠️ **WARNING — Possible sniffer detected**

---

## 🖥️ Live Dashboard

The terminal dashboard updates every 30 seconds:

```
╔══════════════════════════════════════════════╗
║     📡 PUBLIC WIFI THREAT MONITOR v1.0       ║
╚══════════════════════════════════════════════╝

  Network   : CafeABC_WiFi
  Interface : wlan0
  My IP     : 192.168.1.45
  Gateway   : 192.168.1.1 (aa:bb:cc:dd:ee:ff)
  Last Check: 14:32:05

──────────────────────────────────────────────
  ARP Spoof   : ✅ CLEAN
  DNS Status  : ✅ NORMAL
  DHCP Server : ✅ LEGITIMATE
  Evil Twin   : ✅ NOT DETECTED
  SSL Status  : ✅ HTTPS INTACT
  MAC Flood   : ✅ NORMAL
  Devices     : 12 on network (1 unknown) ⚠️
──────────────────────────────────────────────

  ⚠️  THREAT LEVEL: MEDIUM — Stay alert

  📄 Log: wifi_monitor_2026-06-24.log
  🔄 Next scan in 30s  |  Ctrl+C to stop
══════════════════════════════════════════════
```

---

## 📊 Threat Level Summary

| Threat Level | Condition | Action |
|-------------|-----------|--------|
| ✅ LOW | All checks clean | Safe to use |
| ⚠️ MEDIUM | Unknown devices / minor anomalies | Stay alert, avoid sensitive logins |
| 🚨 HIGH | ARP spoof / DHCP rogue / Evil twin | **Disconnect immediately** |

---

## 📄 Log File

Every event is saved with a timestamp to a daily log file:

```
[2026-06-24 14:32:05] [INFO]     Monitor started on CafeABC_WiFi (wlan0)
[2026-06-24 14:32:35] [WARNING]  Unknown device detected: 192.168.1.87 MAC:11:22:33:44:55:66
[2026-06-24 14:33:05] [CRITICAL] ARP SPOOFING DETECTED! Gateway MAC changed!
[2026-06-24 14:33:05] [CRITICAL] HIGH THREAT LEVEL — User advised to disconnect
```

---

## 🛠️ Full Tool Stack

| Tool | Module | Purpose |
|------|--------|---------|
| `ip route` | 1 | Detect gateway IP |
| `arp-scan` | 1, 3 | Discover network devices |
| `arp -n` | 2 | Read ARP table |
| `tcpdump` | 4, 5 | Passive packet capture |
| `dig` | 4 | DNS resolution comparison |
| `iwlist` / `nmcli` | 6 | WiFi AP scanning |
| `curl` | 7 | SSL/HTTPS verification |
| `ping` | 9 | Promiscuous mode probing |
| `date` | All | Timestamps for logging |
| `tput` / ANSI | 5 | Terminal color formatting |

---

## ⚖️ Legal & Ethical Notice

This tool is designed for **defensive, educational use only**.

- ✅ Monitor your own network traffic
- ✅ Use in a lab or classroom environment
- ✅ Use to protect yourself on public WiFi
- ❌ Do not use to attack, intercept, or interfere with others
- ❌ Do not use on networks you do not own or have permission to monitor

---

## 📚 References

- ARP Protocol — RFC 826
- DHCP Protocol — RFC 2131
- IEEE 802.11 (WiFi Standards)
- OWASP Network Security Testing Guide
- Kali Linux Network Tools Documentation
