# LynxCheck

**LynxCheck** is a lightweight Bash-based Linux security auditing tool designed to inspect system configurations and identify common security issues.

The project aims to simplify basic Linux security assessments by checking user accounts, system configurations, permissions, and other security-related settings.

> **Current Version:** `v1.1`

## Overview

LynxCheck is being developed as a command-line security auditing tool for Linux systems. It performs basic security checks and displays findings using color-coded status indicators.

The goal is to build a simple, modular, and extensible tool that helps users understand their Linux system's security posture.

## Current Features

The following features are currently implemented:

- **System Information**
  - Hostname
  - Operating system
  - Kernel version
  - System architecture
  - System uptime

- **User Security Audit**
  - Identify accounts with UID 0
  - Detect accounts with empty password fields (when `/etc/shadow` is readable)
  - List accounts with interactive login shells

- **SSH Configuration Audit**
  - Evaluate effective OpenSSH configuration via `sshd -T` (resolving `Include` directives and defaults) when run as root
  - Fall back to scanning `/etc/ssh/sshd_config` and `/etc/ssh/sshd_config.d/*.conf` when `sshd -T` is unavailable
  - Check `PermitRootLogin`, `PasswordAuthentication`, listening `Port`, and warn on conditional `Match` blocks

- **File Permission Audit**
  - Verify permissions on `/etc/passwd` and `/etc/shadow`
  - Scan `/etc`, `/usr/bin`, and `/usr/sbin` for world-writable files

- **SUID / SGID Binary Audit**
  - Scan standard binary directories for SUID and SGID files
  - Classify findings into high-risk (GTFOBins), unexpected/non-standard, and standard baseline binaries

- **Service Audit**
  - Check for failed `systemd` services
  - List listening sockets via `ss`

- **Firewall Audit**
  - Verify active enforcement rules and default policies across `ufw`, `firewalld`, `nftables`, and `iptables`

- **Network Audit**
  - Display network interfaces, listening TCP/UDP ports, and routing table
  - Flag legacy unencrypted listening ports (`21`, `23`, `512`–`514`)

- **Kernel Security**
  - Check ASLR (`/proc/sys/kernel/randomize_va_space`)
  - Check Yama `ptrace_scope` (`/proc/sys/kernel/yama/ptrace_scope`)

- **Password Policy**
  - Inspect `/etc/login.defs` aging settings (`PASS_MAX_DAYS`, `PASS_MIN_DAYS`, `PASS_WARN_AGE`)
  - Check effective PAM password quality (`pam_pwquality` / `pam_cracklib`, `minlen`) and account lockout (`pam_faillock`)

- **Logging Audit**
  - Verify `systemd-journald` status
  - Check for `/var/log/auth.log` or `/var/log/secure`

- **Audit Summary**
  - Report `PASS`, `WARN`, `FAIL`, `INFO`, and `TOTAL CHECKS` counters, plus a notice if run without root privileges

## Planned Features

The following modules are planned for future development:

- [ ] Cron job auditing
- [ ] Security recommendations
- [ ] Audit report generation

## Requirements

- Linux operating system
- Bash
- Standard Linux utilities:
  - `awk`
  - `grep`
  - `hostname`
  - `uname`
  - `uptime`

Root privileges are recommended for accessing restricted system information and obtaining more complete audit results.

## Installation

Clone the repository:

```bash
git clone https://github.com/USERNAME/LynxCheck.git
```

Navigate to the project directory:

```bash
cd LynxCheck
```

Make the script executable:

```bash
chmod +x lynxcheck.sh
```

## Usage

Run the script with root privileges for complete results:

```bash
sudo ./lynxcheck.sh
```

To enforce root execution (exit with status `1` if not running as root):

```bash
./lynxcheck.sh --require-root
```

View usage options:

```bash
./lynxcheck.sh --help
```

## Output Indicators

LynxCheck uses color-coded indicators to categorize audit findings.

| Indicator | Meaning |
|---|---|
| PASS | Check passed |
| WARN | Potential security concern |
| FAIL | Security issue detected |
| INFO | Informational system details |

These indicators represent preliminary audit findings and should not be treated as definitive vulnerability assessments.

## Project Structure

```text
LynxCheck/
├── lynxcheck.sh
└── README.md
```

The project structure may expand as additional audit modules are developed.

## Development Goals

- Keep the tool lightweight and easy to use.
- Use native Linux utilities wherever possible.
- Organize checks into independent functions.
- Provide clear and readable audit results.
- Avoid modifying system configurations during audits.
- Gradually expand security checks and reporting capabilities.

## Disclaimer

LynxCheck is an educational cybersecurity project currently under development.

It is intended for authorized security auditing and system assessment. The tool does not currently perform a comprehensive security assessment and may produce incomplete findings.

Always review audit results manually before making security-related changes.
