<div align="center">

# 🛡️ LynxCheck

**Lightweight, modular Bash-based Linux security auditing tool**

[![Version](https://img.shields.io/badge/version-v1.1-blue?style=for-the-badge)](https://github.com/subrat243/LynxCheck)
[![Platform](https://img.shields.io/badge/platform-Linux-orange?style=for-the-badge&logo=linux&logoColor=white)](https://github.com/subrat243/LynxCheck)
[![Shell](https://img.shields.io/badge/shell-Bash-4EAA25?style=for-the-badge&logo=gnu-bash&logoColor=white)](https://github.com/subrat243/LynxCheck)
[![Checks](https://img.shields.io/badge/audit%20modules-11-teal?style=for-the-badge)](#audit-modules)
[![Read--Only](https://img.shields.io/badge/mode-read--only-success?style=for-the-badge)](#development-goals)

</div>

---

## 📖 Overview

**LynxCheck** (`LinAudit v1.1`) is a lightweight, zero-dependency Bash security auditing script for Linux systems. It inspects core system configurations—users, OpenSSH, file permissions, SUID/SGID binaries, services, firewalls, networking, kernel hardening, password policies, and logging—and summarizes findings with clear, color-coded status indicators without modifying your system.

---

## ⚡ Quick Start

```bash
git clone https://github.com/subrat243/LynxCheck.git
cd LynxCheck
chmod +x lynxcheck.sh
sudo ./lynxcheck.sh
```

> [!TIP]
> Run with `sudo` or as `root` so privileged checks (`/etc/shadow`, `sshd -T`, and firewall rulesets) can complete accurately.

---

## 🔍 Audit Modules

| Module | What It Checks |
| :--- | :--- |
| **System Information** | Hostname, OS (`PRETTY_NAME`), kernel version, architecture, and uptime |
| **User Audit** | UID `0` accounts, empty password fields in `/etc/shadow`, and accounts with interactive login shells |
| **SSH Audit** | Evaluates effective config via `sshd -T` (resolving `Include` directives) or static fallback across `/etc/ssh/sshd_config` & `sshd_config.d/*.conf`, plus `Match` block warnings |
| **File Permission Audit** | Permissions on `/etc/passwd` (`644`) and `/etc/shadow` (`640`/`600`), plus world-writable files in `/etc`, `/usr/bin`, `/usr/sbin` |
| **SUID / SGID Audit** | Scans standard binary directories and classifies binaries into **high-risk (GTFOBins)**, **unexpected**, and **standard baseline** |
| **Service Audit** | Detects failed `systemd` units and lists listening sockets via `ss` |
| **Firewall Audit** | Verifies active enforcement rules and default policies across `ufw`, `firewalld`, `nftables`, and `iptables` |
| **Network Audit** | Displays interfaces, listening TCP/UDP ports, routing table, and flags legacy unencrypted ports (`21`, `23`, `512`–`514`) |
| **Kernel Security** | Evaluates ASLR (`/proc/sys/kernel/randomize_va_space`) and Yama `ptrace_scope` (`/proc/sys/kernel/yama/ptrace_scope`) |
| **Password Policy** | Inspects `/etc/login.defs` aging (`PASS_MAX_DAYS`, `PASS_MIN_DAYS`, `PASS_WARN_AGE`) and effective PAM policy (`pam_pwquality`/`pam_cracklib`, `minlen`, `pam_faillock`) |
| **Logging Audit** | Checks `systemd-journald` status and presence of `/var/log/auth.log` or `/var/log/secure` |

---

## 🚀 Usage

| Command | Description |
| :--- | :--- |
| `sudo ./lynxcheck.sh` | Run the full security audit with root privileges |
| `./lynxcheck.sh` | Run non-privileged checks (prints a warning for skipped root-only checks) |
| `./lynxcheck.sh --require-root` | Enforce root privileges (exits with status `1` if not root) |
| `./lynxcheck.sh --help` | Display usage information |

---

## 🎨 Output Indicators

| Indicator | Meaning |
| :--- | :--- |
| `[PASS]` | Configuration meets baseline security check |
| `[WARN]` | Potential security concern or incomplete check (e.g., non-root run) |
| `[FAIL]` | High-risk security issue detected |
| `[INFO]` | Informational system details |

### Sample Summary

```text
[AUDIT SUMMARY]
----------------------------------------------
PASS : 14
WARN : 3
FAIL : 0
INFO : 19
TOTAL CHECKS : 17

Audit completed.
```

---

## 🗺️ Planned Features

- [ ] Cron job and scheduled task auditing
- [ ] Actionable remediation recommendations
- [ ] Exportable audit reports (JSON / Markdown / HTML)

---

## 📋 Requirements

- **OS:** Linux
- **Shell:** Bash (`4.0+`)
- **Standard utilities:** `awk`, `grep`, `find`, `stat`, `ss`, `ip`, `hostname`, `uname`, `uptime`

---

## 📁 Project Structure

```text
LynxCheck/
├── lynxcheck.sh   # Main security audit script
└── README.md      # Project documentation
```

---

## 🎯 Development Goals

- Keep the tool lightweight, portable, and dependency-free.
- Organize every audit area into modular, readable functions.
- Never modify system configurations during an audit.
- Avoid false passes when privileged files or commands are inaccessible.

---

## ⚠️ Disclaimer

LynxCheck is an educational cybersecurity project intended for authorized security auditing and system assessment. Its output represents preliminary findings and should be reviewed manually before applying production changes.
