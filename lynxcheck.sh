#!/bin/bash

# LinAudit - Linux Security Audit Tool
# A simple Bash-based security auditing script.

VERSION="1.1"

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

    local ssh_files=("/etc/ssh/sshd_config")
    if [[ -d /etc/ssh/sshd_config.d ]]; then
        while IFS= read -r -d '' conf; do
            ssh_files+=("$conf")
        done < <(find /etc/ssh/sshd_config.d -maxdepth 1 -type f -name '*.conf' -print0 2>/dev/null | sort -z)
    fi

    local has_match=0
    if grep -qiE '^[[:space:]]*Match[[:space:]]+' "${ssh_files[@]}" 2>/dev/null; then
        has_match=1
    fi

    local permit_root=""
    local password_auth=""
    local ssh_port=""
    local used_sshd_t=0

    if [[ $IS_ROOT -eq 1 ]] && command -v sshd >/dev/null 2>&1; then
        local sshd_effective
        if sshd_effective=$(sshd -T 2>/dev/null); then
            used_sshd_t=1
            permit_root=$(echo "$sshd_effective" | awk '/^permitrootlogin / {print $2; exit}')
            password_auth=$(echo "$sshd_effective" | awk '/^passwordauthentication / {print $2; exit}')
            ssh_port=$(echo "$sshd_effective" | awk '/^port / {print $2; exit}')
        fi
    fi

    if [[ $used_sshd_t -eq 1 ]]; then
        info "Evaluated effective OpenSSH configuration via 'sshd -T'."
        case "$permit_root" in
            yes|without-password|prohibit-password)
                if [[ "$permit_root" == "yes" ]]; then
                    fail "SSH root login is permitted (PermitRootLogin yes)."
                else
                    warn "SSH root login is permitted with key/forced-command (PermitRootLogin $permit_root)."
                fi
                ;;
            no)
                pass "SSH root login is disabled (PermitRootLogin no)."
                ;;
            *)
                warn "SSH PermitRootLogin has unexpected value: ${permit_root:-unset}."
                ;;
        esac

        if [[ "$password_auth" == "yes" ]]; then
            warn "SSH password authentication is enabled."
        elif [[ "$password_auth" == "no" ]]; then
            pass "SSH password authentication is disabled."
        else
            warn "SSH PasswordAuthentication has unexpected value: ${password_auth:-unset}."
        fi

        info "Effective SSH port: ${ssh_port:-22}"
    else
        warn "Could not run 'sshd -T' (requires root and sshd); falling back to static config scan."
        if grep -qiE '^[[:space:]]*Include[[:space:]]+' "${ssh_files[@]}" 2>/dev/null; then
            info "Include directives detected; scanned /etc/ssh/sshd_config and /etc/ssh/sshd_config.d/*.conf."
        fi

        permit_root=$(grep -hEi '^[[:space:]]*PermitRootLogin[[:space:]]+' "${ssh_files[@]}" 2>/dev/null | tail -1 | awk '{print $2}')
        if [[ -z "$permit_root" ]]; then
            warn "PermitRootLogin not explicitly set in scanned files (OpenSSH default may allow prohibit-password)."
        elif echo "$permit_root" | grep -qiE '^(yes|without-password|prohibit-password)$'; then
            warn "SSH root login may be permitted (PermitRootLogin $permit_root)."
        else
            pass "SSH root login is disabled (PermitRootLogin $permit_root)."
        fi

        password_auth=$(grep -hEi '^[[:space:]]*PasswordAuthentication[[:space:]]+' "${ssh_files[@]}" 2>/dev/null | tail -1 | awk '{print $2}')
        if [[ -z "$password_auth" ]]; then
            warn "PasswordAuthentication not explicitly set in scanned files (OpenSSH default is yes)."
        elif echo "$password_auth" | grep -qi '^yes$'; then
            warn "SSH password authentication is enabled."
        else
            pass "SSH password authentication is disabled."
        fi

        ssh_port=$(grep -hEi '^[[:space:]]*Port[[:space:]]+' "${ssh_files[@]}" 2>/dev/null | tail -1 | awk '{print $2}')
        info "Configured SSH port: ${ssh_port:-22 (default)}"
    fi

    if [[ $has_match -eq 1 ]]; then
        warn "Match blocks detected in OpenSSH config; conditional per-user/host overrides may alter effective settings."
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

    local suid_files sgid_files
    suid_files=$(find /usr/bin /usr/sbin /bin /sbin -xdev -type f -perm -4000 2>/dev/null | sort)
    sgid_files=$(find /usr/bin /usr/sbin /bin /sbin -xdev -type f -perm -2000 2>/dev/null | sort)

    local risky_bins="^(bash|sh|dash|zsh|ksh|csh|tcsh|python|python2|python3|perl|ruby|php|node|awk|gawk|mawk|nawk|vim|vi|nano|emacs|ed|find|locate|less|more|cat|head|tail|cp|mv|dd|tar|zip|unzip|gzip|bzip2|xz|env|strace|ltrace|gdb|nmap|tcpdump|curl|wget|nc|ncat|netcat|socat|docker|podman|kubectl|chmod|chown|tee|xargs|ionice|nice|nohup|setarch|taskset|time|watch|expect|openssl)$"
    local standard_bins="^(su|sudo|passwd|chsh|chfn|newgrp|gpasswd|mount|umount|ping|ping6|fusermount|fusermount3|pkexec|unix_chkpwd|chage|expiry|wall|write|bsd-write|crontab|ssh-agent|ssh-keysign|dotlockfile|lockfile|pam_extrausers_chkpwd|at|ksu|pppd|mount\.nfs|umount\.nfs|utempter|pt_chown|pam_timestamp_check)$"

    local risky_found=()
    local unexpected_found=()
    local standard_found=()

    local f base
    while IFS= read -r f; do
        [[ -z "$f" ]] && continue
        base=$(basename "$f")
        if [[ "$base" =~ $risky_bins ]]; then
            risky_found+=("$f")
        elif [[ "$base" =~ $standard_bins ]]; then
            standard_found+=("$f")
        else
            unexpected_found+=("$f")
        fi
    done < <(printf "%s\n%s\n" "$suid_files" "$sgid_files" | sort -u)

    info "Total SUID/SGID binaries scanned: $((${#risky_found[@]} + ${#unexpected_found[@]} + ${#standard_found[@]}))"

    if [[ ${#risky_found[@]} -gt 0 ]]; then
        fail "High-risk SUID/SGID binaries detected (potential privilege escalation):"
        printf "  %s\n" "${risky_found[@]}"
    fi

    if [[ ${#unexpected_found[@]} -gt 0 ]]; then
        warn "Unexpected/non-standard SUID/SGID binaries detected (review manually):"
        printf "  %s\n" "${unexpected_found[@]}"
    fi

    if [[ ${#risky_found[@]} -eq 0 && ${#unexpected_found[@]} -eq 0 ]]; then
        pass "Only standard/expected SUID/SGID binaries found."
    fi

    if [[ ${#standard_found[@]} -gt 0 ]]; then
        info "Standard SUID/SGID binaries (${#standard_found[@]}):"
        printf "  %s\n" "${standard_found[@]}"
    fi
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

    if [[ $IS_ROOT -ne 1 ]]; then
        warn "Firewall rule inspection requires root privileges; results may be incomplete."
    fi

    if command -v ufw >/dev/null 2>&1; then

        local ufw_status
        ufw_status=$(ufw status verbose 2>/dev/null)

        if echo "$ufw_status" | grep -q "Status: active"; then
            if echo "$ufw_status" | grep -qiE "Default: (deny|reject) \(incoming\)"; then
                pass "UFW firewall is active with a restrictive default incoming policy."
            elif echo "$ufw_status" | grep -qE "^[0-9]+|ALLOW|DENY|REJECT|LIMIT"; then
                warn "UFW is active with rules, but default incoming policy is not deny/reject."
            else
                warn "UFW is active, but no restrictive default policy or rules were detected."
            fi
        else
            warn "UFW firewall is not active."
        fi

    elif command -v firewall-cmd >/dev/null 2>&1; then

        if firewall-cmd --state 2>/dev/null | grep -q "running"; then
            local active_zones
            active_zones=$(firewall-cmd --get-active-zones 2>/dev/null)
            local default_target
            default_target=$(firewall-cmd --get-default-zone 2>/dev/null | xargs -I{} firewall-cmd --zone={} --get-target 2>/dev/null)
            if [[ -n "$active_zones" ]] && [[ "$default_target" != "ACCEPT" ]]; then
                pass "firewalld is running with active zone(s) and non-ACCEPT default target (${default_target:-default})."
            else
                warn "firewalld is running, but active zones or restrictive target could not be verified."
            fi
        else
            warn "firewalld is not running."
        fi

    elif command -v nft >/dev/null 2>&1; then

        local rules
        rules=$(nft list ruleset 2>/dev/null)

        if [[ -n "$rules" ]] && echo "$rules" | grep -qiE "hook (input|forward)"; then
            if echo "$rules" | grep -qiE "policy (drop|reject)|drop|reject"; then
                pass "nftables is enforcing filtering rules on input/forward hooks."
            else
                warn "nftables has input/forward chains, but no drop/reject policy or rules detected."
            fi
        else
            warn "No active nftables input/forward ruleset detected."
        fi

    elif command -v iptables >/dev/null 2>&1; then

        local ipt_rules
        ipt_rules=$(iptables -S 2>/dev/null)

        if [[ -n "$ipt_rules" ]] && echo "$ipt_rules" | grep -qiE "^-P (INPUT|FORWARD) (DROP|REJECT)|^-A (INPUT|FORWARD) .*-j (DROP|REJECT)"; then
            pass "iptables has enforcing DROP/REJECT policy or filtering rules."
        else
            warn "iptables is installed, but no enforcing DROP/REJECT rules were detected."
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
    local listening_ports
    listening_ports=$(ss -tuln 2>/dev/null)
    echo "$listening_ports"

    if echo "$listening_ports" | grep -qE ':(21|23|512|513|514)[[:space:]]'; then
        warn "Potentially insecure legacy unencrypted service port(s) listening (21/23/512-514)."
    else
        pass "No legacy unencrypted ports (21, 23, 512-514) detected listening."
    fi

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
        if [[ "$ptrace" -ge 1 ]] 2>/dev/null; then
            pass "Yama ptrace_scope is restricted ($ptrace)."
        else
            warn "Yama ptrace_scope is unrestricted ($ptrace)."
        fi
    else
        info "Yama ptrace_scope not available."
    fi
}

# --------------------------------------------------
# Password Policy
# --------------------------------------------------

password_policy() {
    section "PASSWORD POLICY"

    if [[ -f /etc/login.defs ]]; then
        local max_days min_days warn_days
        max_days=$(grep -E '^[[:space:]]*PASS_MAX_DAYS' /etc/login.defs | awk '{print $2}')
        min_days=$(grep -E '^[[:space:]]*PASS_MIN_DAYS' /etc/login.defs | awk '{print $2}')
        warn_days=$(grep -E '^[[:space:]]*PASS_WARN_AGE' /etc/login.defs | awk '{print $2}')

        info "login.defs PASS_MAX_DAYS : ${max_days:-Not configured}"
        info "login.defs PASS_MIN_DAYS : ${min_days:-Not configured}"
        info "login.defs PASS_WARN_AGE : ${warn_days:-Not configured}"

        if [[ -n "$max_days" && "$max_days" =~ ^[0-9]+$ && "$max_days" -le 365 ]]; then
            pass "Maximum password age in /etc/login.defs is $max_days days."
        else
            warn "Maximum password age in /etc/login.defs is unset or > 365 days (${max_days:-unset})."
        fi
    else
        warn "/etc/login.defs not found."
    fi

    # Effective PAM password complexity & quality checks
    local pam_files=()
    for pf in /etc/pam.d/common-password /etc/pam.d/system-auth /etc/pam.d/password-auth; do
        [[ -f "$pf" ]] && pam_files+=("$pf")
    done

    if [[ ${#pam_files[@]} -gt 0 ]]; then
        info "Checking effective PAM policy in: ${pam_files[*]}"
        local quality_line
        quality_line=$(grep -hE '^[[:space:]]*password[[:space:]]+.*(pam_pwquality\.so|pam_cracklib\.so)' "${pam_files[@]}" 2>/dev/null | head -1)

        if [[ -n "$quality_line" ]]; then
            local minlen=""
            if echo "$quality_line" | grep -qE 'minlen=[0-9]+'; then
                minlen=$(echo "$quality_line" | grep -oE 'minlen=[0-9]+' | cut -d= -f2)
            elif [[ -f /etc/security/pwquality.conf ]]; then
                minlen=$(grep -E '^[[:space:]]*minlen[[:space:]]*=' /etc/security/pwquality.conf | tail -1 | awk -F= '{gsub(/[[:space:]]/, "", $2); print $2}')
            fi

            if [[ -n "$minlen" && "$minlen" =~ ^[0-9]+$ && "$minlen" -ge 12 ]]; then
                pass "PAM password quality module enabled with minlen=$minlen."
            elif [[ -n "$minlen" && "$minlen" =~ ^[0-9]+$ && "$minlen" -ge 8 ]]; then
                warn "PAM password quality module enabled with minlen=$minlen (consider >= 12)."
            else
                warn "PAM password quality module enabled, but minlen is weak or unset (${minlen:-unset})."
            fi
        else
            warn "No PAM password quality module (pam_pwquality/pam_cracklib) found in PAM config."
        fi

        if grep -hqE '^[[:space:]]*(auth|account)[[:space:]]+.*pam_faillock\.so' "${pam_files[@]}" /etc/pam.d/common-auth 2>/dev/null; then
            pass "PAM account lockout (pam_faillock) is configured."
        else
            warn "PAM account lockout (pam_faillock) not detected."
        fi
    else
        warn "No standard PAM password configuration files found."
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

    local total_checks=$((PASS + WARN + FAIL))
    echo -e "${GREEN}PASS : $PASS${NC}"
    echo -e "${YELLOW}WARN : $WARN${NC}"
    echo -e "${RED}FAIL : $FAIL${NC}"
    echo "INFO : $INFO"
    echo "TOTAL CHECKS : $total_checks"

    if [[ $IS_ROOT -ne 1 ]]; then
        echo -e "${YELLOW}[!] Audit ran without root privileges; some checks were skipped or incomplete.${NC}"
    fi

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