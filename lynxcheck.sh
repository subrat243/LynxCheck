#!/bin/bash

# LinAudit - Linux Security Audit Tool
# A simple Bash-based security auditing script.

VERSION="1.0"

# Colors
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m'

PASS=0
WARN=0
FAIL=0
INFO=0
IS_ROOT=0
REQUIRE_ROOT=0

if [[ $EUID -eq 0 ]]; then
    IS_ROOT=1
fi

print_header() {
    echo
    echo "=============================================="
    echo "              LinAudit v$VERSION"
    echo "        Linux Security Audit Tool"
    echo "=============================================="
    echo
}

section() {
    echo
    echo -e "${BLUE}[$1]${NC}"
    echo "----------------------------------------------"
}

pass() {
    echo -e "${GREEN}[PASS]${NC} $1"
    ((PASS++))
}

warn() {
    echo -e "${YELLOW}[WARN]${NC} $1"
    ((WARN++))
}

fail() {
    echo -e "${RED}[FAIL]${NC} $1"
    ((FAIL++))
}

info() {
    echo -e "[INFO] $1"
    ((INFO++))
}

check_root() {
    if [[ $IS_ROOT -ne 1 ]]; then
        warn "Not running as root (EUID=$EUID). Privileged checks (/etc/shadow, sshd -T, firewall rules) may be incomplete."
        if [[ $REQUIRE_ROOT -eq 1 ]]; then
            fail "Exiting because --require-root was specified."
            exit 1
        fi
        echo
    fi
}

# --------------------------------------------------
# System Information
# --------------------------------------------------

system_info() {
    section "SYSTEM INFORMATION"

    info "Hostname : $(hostname)"
    info "OS       : $(grep '^PRETTY_NAME=' /etc/os-release | cut -d= -f2- | tr -d '"')"
    info "Kernel   : $(uname -r)"
    info "Arch     : $(uname -m)"
    info "Uptime   : $(uptime -p)"
}

# --------------------------------------------------
# User Audit
# --------------------------------------------------

user_audit() {
    section "USER AUDIT"

    local uid0_users
    uid0_users=$(awk -F: '$3 == 0 {print $1}' /etc/passwd)

    if [[ "$uid0_users" == "root" ]]; then
        pass "Only root has UID 0."
    else
        fail "Additional UID 0 accounts found:"
        echo "$uid0_users"
    fi

    if [[ -r /etc/shadow ]]; then
        local empty_passwords
        empty_passwords=$(awk -F: '$2 == "" {print $1}' /etc/shadow 2>/dev/null)

        if [[ -z "$empty_passwords" ]]; then
            pass "No accounts with empty passwords detected."
        else
            fail "Accounts with empty passwords:"
            echo "$empty_passwords"
        fi
    else
        warn "Cannot read /etc/shadow (root privileges required); empty password check skipped."
    fi

    local login_users
    login_users=$(awk -F: '$7 !~ /(nologin|false)$/ {print $1}' /etc/passwd)

    info "Accounts with interactive shells:"
    echo "$login_users"
}

# --------------------------------------------------
# SSH Audit
# --------------------------------------------------

ssh_audit() {
    section "SSH AUDIT"

    if [[ ! -f /etc/ssh/sshd_config ]]; then
        info "OpenSSH server configuration not found."
        return
    fi

    local permit_root
    permit_root=$(grep -Ei '^[[:space:]]*PermitRootLogin' /etc/ssh/sshd_config | tail -1)

    if echo "$permit_root" | grep -qiE 'yes|without-password'; then
        warn "SSH root login may be permitted."
    else
        pass "SSH root login is not explicitly enabled."
    fi

    local password_auth
    password_auth=$(grep -Ei '^[[:space:]]*PasswordAuthentication' /etc/ssh/sshd_config | tail -1)

    if echo "$password_auth" | grep -qi 'yes'; then
        warn "SSH password authentication is enabled."
    else
        pass "SSH password authentication is not explicitly enabled."
    fi

    local ssh_port
    ssh_port=$(grep -Ei '^[[:space:]]*Port ' /etc/ssh/sshd_config | tail -1)

    if [[ -n "$ssh_port" ]]; then
        info "$ssh_port"
    else
        info "SSH is using the default port unless changed elsewhere."
    fi
}

# --------------------------------------------------
# File Permission Audit
# --------------------------------------------------

permission_audit() {
    section "FILE PERMISSION AUDIT"

    if [[ -f /etc/passwd ]]; then
        local passwd_perm
        passwd_perm=$(stat -c "%a" /etc/passwd)

        if [[ "$passwd_perm" == "644" ]]; then
            pass "/etc/passwd permissions are 644."
        else
            warn "/etc/passwd permissions are $passwd_perm."
        fi
    fi

    if [[ -f /etc/shadow ]]; then
        local shadow_perm
        shadow_perm=$(stat -c "%a" /etc/shadow)

        if [[ "$shadow_perm" == "640" || "$shadow_perm" == "600" ]]; then
            pass "/etc/shadow has restrictive permissions ($shadow_perm)."
        else
            warn "/etc/shadow permissions are $shadow_perm."
        fi
    fi

    info "Searching for world-writable files..."

    local writable
    writable=$(find /etc /usr/bin /usr/sbin \
        -xdev -type f -perm -0002 2>/dev/null | head -20)

    if [[ -z "$writable" ]]; then
        pass "No world-writable files found in common system directories."
    else
        warn "World-writable files found:"
        echo "$writable"
    fi
}

# --------------------------------------------------
# SUID / SGID Audit
# --------------------------------------------------

suid_audit() {
    section "SUID / SGID AUDIT"

    info "SUID files:"

    find /usr/bin /usr/sbin /bin /sbin \
        -xdev -type f -perm -4000 2>/dev/null | sort

    echo

    info "SGID files:"

    find /usr/bin /usr/sbin /bin /sbin \
        -xdev -type f -perm -2000 2>/dev/null | sort
}

# --------------------------------------------------
# Service Audit
# --------------------------------------------------

service_audit() {
    section "SERVICE AUDIT"

    if command -v systemctl >/dev/null 2>&1; then

        local failed_services
        failed_services=$(systemctl --failed --no-legend 2>/dev/null)

        if [[ -z "$failed_services" ]]; then
            pass "No failed systemd services."
        else
            warn "Failed systemd services:"
            echo "$failed_services"
        fi

        echo
        info "Listening services:"
        ss -tuln 2>/dev/null
    else
        info "systemd not detected."
    fi
}

# --------------------------------------------------
# Firewall Audit
# --------------------------------------------------

firewall_audit() {
    section "FIREWALL AUDIT"

    if command -v ufw >/dev/null 2>&1; then

        local ufw_status
        ufw_status=$(ufw status 2>/dev/null)

        if echo "$ufw_status" | grep -q "Status: active"; then
            pass "UFW firewall is active."
        else
            warn "UFW firewall is not active."
        fi

    elif command -v firewall-cmd >/dev/null 2>&1; then

        if firewall-cmd --state 2>/dev/null | grep -q "running"; then
            pass "firewalld is running."
        else
            warn "firewalld is not running."
        fi

    elif command -v nft >/dev/null 2>&1; then

        local rules
        rules=$(nft list ruleset 2>/dev/null)

        if [[ -n "$rules" ]]; then
            pass "nftables ruleset detected."
        else
            warn "No nftables rules detected."
        fi

    else
        warn "No supported firewall management tool detected."
    fi
}

# --------------------------------------------------
# Network Audit
# --------------------------------------------------

network_audit() {
    section "NETWORK AUDIT"

    info "Network interfaces:"
    ip -brief address 2>/dev/null

    echo

    info "Listening TCP/UDP ports:"
    ss -tuln 2>/dev/null

    echo

    info "Routing table:"
    ip route 2>/dev/null
}

# --------------------------------------------------
# Kernel Security
# --------------------------------------------------

kernel_audit() {
    section "KERNEL SECURITY"

    local aslr
    aslr=$(cat /proc/sys/kernel/randomize_va_space 2>/dev/null)

    case "$aslr" in
        2)
            pass "ASLR is fully enabled."
            ;;
        1)
            warn "ASLR is partially enabled."
            ;;
        0)
            fail "ASLR is disabled."
            ;;
        *)
            info "Unable to determine ASLR status."
            ;;
    esac

    local ptrace
    ptrace=$(cat /proc/sys/kernel/yama/ptrace_scope 2>/dev/null)

    if [[ -n "$ptrace" ]]; then
        info "ptrace_scope: $ptrace"
    fi
}

# --------------------------------------------------
# Password Policy
# --------------------------------------------------

password_policy() {
    section "PASSWORD POLICY"

    if [[ -f /etc/login.defs ]]; then

        local max_days
        max_days=$(grep -E '^[[:space:]]*PASS_MAX_DAYS' /etc/login.defs | awk '{print $2}')

        local min_days
        min_days=$(grep -E '^[[:space:]]*PASS_MIN_DAYS' /etc/login.defs | awk '{print $2}')

        local warn_days
        warn_days=$(grep -E '^[[:space:]]*PASS_WARN_AGE' /etc/login.defs | awk '{print $2}')

        info "Maximum password age : ${max_days:-Not configured}"
        info "Minimum password age : ${min_days:-Not configured}"
        info "Password warning age : ${warn_days:-Not configured}"
    fi
}

# --------------------------------------------------
# Logging Audit
# --------------------------------------------------

logging_audit() {
    section "LOGGING AUDIT"

    if systemctl is-active --quiet systemd-journald 2>/dev/null; then
        pass "systemd-journald is running."
    else
        warn "systemd-journald is not running."
    fi

    if [[ -f /var/log/auth.log ]]; then
        pass "Authentication log found: /var/log/auth.log"
    elif [[ -f /var/log/secure ]]; then
        pass "Authentication log found: /var/log/secure"
    else
        warn "Common authentication log file not found."
    fi
}

# --------------------------------------------------
# Summary
# --------------------------------------------------

summary() {
    section "AUDIT SUMMARY"

    echo -e "${GREEN}PASS : $PASS${NC}"
    echo -e "${YELLOW}WARN : $WARN${NC}"
    echo -e "${RED}FAIL : $FAIL${NC}"

    echo
    echo "Audit completed."
}

# --------------------------------------------------
# Main
# --------------------------------------------------

main() {
    for arg in "$@"; do
        case "$arg" in
            --require-root)
                REQUIRE_ROOT=1
                ;;
            -h|--help)
                echo "Usage: $0 [--require-root]"
                exit 0
                ;;
        esac
    done

    clear

    print_header
    check_root

    system_info
    user_audit
    ssh_audit
    permission_audit
    suid_audit
    service_audit
    firewall_audit
    network_audit
    kernel_audit
    password_policy
    logging_audit

    summary
}

main "$@"