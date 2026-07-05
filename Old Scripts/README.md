# CYBR 352 — Network Recon & Exploitation Automation
**Topic 01 — `nmap_msf.sh` (implemented as `msf_recon.sh`)**

---

## 1. Overview

`msf_recon.sh` is a fully automated Bash pipeline that performs network reconnaissance and vulnerability identification against a target IP or range. It combines four real security tools into a single end-to-end workflow:

| Phase | Tool | Purpose |
|-------|------|---------|
| 1 | `nmap` | Service discovery — scans all TCP ports, detects versions and OS |
| 2 | `searchsploit` | CVE matching — cross-references detected services against Exploit-DB |
| 3 | `msfconsole` | Exploit checking — auto-loads matching MSF modules and runs `check` (no exploitation) |
| 4–5 | `msfconsole` | Auxiliary scanners — runs targeted recon modules per open service |
| 6 | Bash | Report generation — consolidates all findings into `report.txt` |

**Ethical Use:** Run only on systems you own or have explicit written permission to test (local lab / Metasploitable VM).

---

## 2. Dependencies

| Tool | Package | Install |
|------|---------|---------|
| `nmap` | nmap | `sudo apt install nmap` |
| `searchsploit` | exploitdb | `sudo apt install exploitdb` |
| `msfconsole` | metasploit-framework | `sudo apt install metasploit-framework` |
| `msfdb` | metasploit-framework | included with metasploit-framework |
| `xmllint` | libxml2-utils | `sudo apt install libxml2-utils` |
| `postgresql` | postgresql | `sudo apt install postgresql` |

**Install all at once:**
```bash
sudo apt update && sudo apt install -y nmap exploitdb metasploit-framework libxml2-utils postgresql
```

**Update SearchSploit database before running:**
```bash
sudo searchsploit -u
```

---

## 3. Usage

```
sudo ./msf_recon.sh [OPTIONS] <target>
```

**Arguments:**

| Argument | Description |
|----------|-------------|
| `<target>` | IPv4 address, CIDR range, or hostname |

**Options:**

| Flag | Default | Description |
|------|---------|-------------|
| `-o DIR` | `./msf_recon_TIMESTAMP` | Output directory for all results |
| `-w NAME` | `recon_TIMESTAMP` | Metasploit workspace name |
| `-T 0-5` | `4` | Nmap timing template (0=paranoid, 5=insane) |
| `-t SECS` | `30` | Per-module timeout in seconds |
| `-j NUM` | `10` | Thread count for MSF auxiliary modules |
| `-s` | off | Skip `msfdb init` (if PostgreSQL is already running) |
| `-v` | off | Verbose / debug output |
| `-h` | — | Show help and exit |

**Examples:**
```bash
# Scan a single host (auto-detect everything)
sudo ./msf_recon.sh 192.168.56.101

# Scan a subnet with gentler timing and a custom output folder
sudo ./msf_recon.sh -o /tmp/lab_scan -T 3 192.168.56.0/24

# Named workspace, 5 threads, verbose output
sudo ./msf_recon.sh -w metasploitable_lab -j 5 -v 192.168.56.101

# Skip msfdb init if already started
sudo ./msf_recon.sh -s 192.168.56.101
```

---

## 4. Example Output

### Normal run (against Metasploitable 2 at 192.168.56.101)

```
╔═════════════════════════════════════════════════╗
║   🔍  MSF Recon Scanner v1.0.0                  ║
╚═════════════════════════════════════════════════╝
  Target    : 192.168.56.101
  Workspace : recon_20260625_143200
  Output    : ./msf_recon_20260625_143200
  Threads   : 10  |  Timeout: 30s

[*] Host 192.168.56.101 is reachable
[*] Initializing Metasploit database...
[+] Database already running
[*] Phase 1 — Service discovery (nmap -sV -sC -O -T4)...
[+] Nmap complete → ./msf_recon_.../nmap_discovery.txt
[+] Found 23 open port(s): 21 22 23 25 53 80 111 139 445 512 513 514 ...
[*] Phase 2 — SearchSploit CVE matching (searchsploit --nmap)...

 Exploit Title                                     | Path
 --------------------------------------------------|----------------------------
 vsftpd 2.3.4 - Backdoor Command Execution         | unix/remote/17491.rb
 OpenSSH 4.7p1 - Forced Command Execution          | linux/remote/8023.py
 Samba 3.x - Remote Code Execution (MS-17-010)     | linux/remote/42315.py
 ...

[+] SearchSploit: 14 potential exploit(s) found
[*] Phase 3 — Auto-loading Metasploit modules from SearchSploit results...
[+] 3 MSF module(s) to check:
    exploit/unix/ftp/vsftpd_234_backdoor
    exploit/multi/samba/usermap_script
    auxiliary/scanner/smb/smb_ms17_010
[*] Running vulnerability checks (no exploitation)...
[+] exploit/unix/ftp/vsftpd_234_backdoor: The target appears VULNERABLE.
[+] exploit/multi/samba/usermap_script: The target appears VULNERABLE.
[*] Phase 4 — Building MSF auxiliary scanner resource file based on open ports...
  → Adding FTP scanners (port 21)
  → Adding SSH scanners (port 22)
  → Adding Telnet scanner (port 23)
  → Adding SMB scanners (ports 139/445)
  → Adding MySQL scanners (port 3306)
  → Adding PostgreSQL scanners (port 5432)
  → Adding VNC scanners
[+] Resource file → ./msf_recon_.../recon.rc
[+] Exploit checks done — 2 confirmed vulnerable module(s)
[+] Report saved → ./msf_recon_.../report.txt
[+] Done. All results in: ./msf_recon_20260625_143200/
```

### Error cases

```bash
# Invalid target
sudo ./msf_recon.sh 999.168.1.1
[FATAL] Invalid IP address in target: 999.168.1.1

# Missing dependencies
sudo ./msf_recon.sh 192.168.56.101
[!] Missing tools: searchsploit
    Install searchsploit: sudo apt install exploitdb
[FATAL] Install missing dependencies and retry.

# Host unreachable (warning only — scan continues)
[!] Host 10.0.0.99 did not respond to ping (may still be up — ICMP could be blocked)
```

---

## 5. Functions

| Function | Inputs | Outputs | Description |
|----------|--------|---------|-------------|
| `usage()` | — | stdout | Prints help text and exits |
| `die()` | message | stderr + exit 1 | Fatal error handler |
| `check_deps()` | — | warnings/exit | Verifies all required tools are installed |
| `validate_target()` | `$TARGET` | warning/exit | Validates IP/CIDR/hostname format and pings host |
| `init_db()` | — | — | Initializes/starts Metasploit PostgreSQL database |
| `run_nmap()` | `$TARGET` | XML + TXT files | Full port scan with version/OS detection |
| `parse_nmap_results()` | nmap XML | `$OPEN_PORTS[]` | Extracts open ports into array for later use |
| `run_searchsploit()` | nmap XML | TXT + JSON files | Matches service versions against Exploit-DB |
| `autoload_exploits()` | searchsploit TXT | RC file + log | Extracts MSF paths, runs `check` per module |
| `has_port()` | port numbers | return 0/1 | Tests if a port is in the discovered set |
| `add_module()` | RC file, module, options | appends to RC | Writes a module block into the resource file |
| `generate_rc_file()` | `$OPEN_PORTS[]` | `recon.rc` | Builds port-targeted MSF auxiliary scanner script |
| `run_msf()` | `recon.rc` | `msfconsole.log` | Executes auxiliary scanner RC via msfconsole |
| `generate_report()` | all log files | `report.txt` | Consolidates all phase findings into one file |
| `cleanup()` | exit code | — | Warns on non-zero exit; registered with `trap` |

---
# Metasploitable

Download **Metasploitable 2** from SourceForge, import the .vmdk into VirtualBox. Default credentials are msfadmin:msfadmin — it has ~20 vulnerable services pre-installed, which is
exactly what your scanner will find.

---

## 6. References

- **Bash Manual** — https://www.gnu.org/software/bash/manual/bash.html
- **Nmap Reference Guide** — https://nmap.org/book/man.html
- **Exploit-DB / SearchSploit** — https://www.exploit-db.com / `man searchsploit`
- **Metasploit Documentation** — https://docs.metasploit.com
- **Metasploitable 2** (target VM) — https://sourceforge.net/projects/metasploitable/
- **OWASP Testing Guide** — https://owasp.org/www-project-web-security-testing-guide/
- **CVE Database** — https://cve.mitre.org
- **ShellCheck** (static analysis) — https://www.shellcheck.net
- `man nmap`, `man searchsploit`, `man bash`
