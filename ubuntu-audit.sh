#!/usr/bin/env bash
#
# ubuntu-audit.sh - a small security audit for Ubuntu systems
#
# Checks a machine for common security misconfigurations and prints
# a short PASS / WARN / FAIL report. It only READS the system; it
# never changes anything.
#
# Usage:
#   sudo ./ubuntu-audit.sh     # full audit (recommended)
#   ./ubuntu-audit.sh          # partial audit; root-only checks are skipped
#

set -u  # treat unset variables as errors

# ---------- output helpers ----------------------------------------------

if [ -t 1 ]; then
    GREEN=$'\e[32m'; YELLOW=$'\e[33m'; RED=$'\e[31m'; BLUE=$'\e[34m'; BOLD=$'\e[1m'; RESET=$'\e[0m'
else
    GREEN=""; YELLOW=""; RED=""; BLUE=""; BOLD=""; RESET=""
fi

PASS_COUNT=0; WARN_COUNT=0; FAIL_COUNT=0; SKIP_COUNT=0

pass() { echo "  ${GREEN}[PASS]${RESET} $1"; PASS_COUNT=$((PASS_COUNT + 1)); }
warn() { echo "  ${YELLOW}[WARN]${RESET} $1"; WARN_COUNT=$((WARN_COUNT + 1)); }
fail() { echo "  ${RED}[FAIL]${RESET} $1"; FAIL_COUNT=$((FAIL_COUNT + 1)); }
skip() { echo "  ${BLUE}[SKIP]${RESET} $1"; SKIP_COUNT=$((SKIP_COUNT + 1)); }
info() { echo "         $1"; }
section() { echo; echo "${BOLD}== $1 ==${RESET}"; }

is_root() { [ "$(id -u)" -eq 0 ]; }
have() { command -v "$1" >/dev/null 2>&1; }

# ---------- 1. AppArmor -------------------------------------------------
# AppArmor limits what each program may do (files, network, capabilities).
# Programs in "enforce" mode are blocked when they break their profile;
# "complain" mode only logs, so it gives no real protection.

check_apparmor() {
    section "AppArmor"

    if [ "$(cat /sys/module/apparmor/parameters/enabled 2>/dev/null)" = "Y" ]; then
        pass "AppArmor is enabled in the kernel"
    else
        fail "AppArmor is NOT enabled"
        return
    fi

    if ! is_root; then
        skip "Profile modes need root (run with sudo)"
        return
    fi

    if have aa-status; then
        local enforced complaining
        enforced=$(aa-status --enforced 2>/dev/null || echo 0)
        complaining=$(aa-status --complaining 2>/dev/null || echo 0)
        info "Profiles in enforce mode:  $enforced"
        info "Profiles in complain mode: $complaining"
        if [ "${complaining:-0}" -gt 0 ]; then
            warn "$complaining profile(s) only log violations instead of blocking them"
        else
            pass "No profiles in complain mode"
        fi
    else
        skip "aa-status not installed (package: apparmor-utils)"
    fi
}

# ---------- 2. Firewall -------------------------------------------------
# ufw ("uncomplicated firewall") is Ubuntu's default firewall front-end.
# It is installed but OFF by default on Ubuntu desktop.

check_firewall() {
    section "Firewall"

    if ! have ufw; then
        warn "ufw is not installed"
        return
    fi
    if ! is_root; then
        skip "Firewall status needs root (run with sudo)"
        return
    fi

    if ufw status 2>/dev/null | grep -q "Status: active"; then
        pass "ufw firewall is active"
    else
        warn "ufw firewall is inactive (enable with: sudo ufw enable)"
    fi
}

# ---------- 3. Security updates -----------------------------------------
# Unpatched packages are the most common way systems get compromised.

check_updates() {
    section "Security updates"

    if dpkg -s unattended-upgrades >/dev/null 2>&1 &&
       grep -qs 'Unattended-Upgrade "1"' /etc/apt/apt.conf.d/20auto-upgrades; then
        pass "Automatic security updates are enabled"
    else
        warn "Automatic security updates are not enabled (package: unattended-upgrades)"
    fi

    # Count upgradable packages coming from a -security pocket.
    # Uses the local package lists; run 'sudo apt update' first for fresh data.
    local pending
    pending=$(apt list --upgradable 2>/dev/null | grep -c -- "-security" || true)
    if [ "$pending" -eq 0 ]; then
        pass "No pending security updates (based on last 'apt update')"
    else
        fail "$pending package(s) have pending security updates (run: sudo apt upgrade)"
    fi
}

# ---------- 4. SSH server -----------------------------------------------
# A badly configured SSH server is a common entry point for attackers.

check_ssh() {
    section "SSH server"

    if ! have sshd && [ ! -x /usr/sbin/sshd ]; then
        pass "OpenSSH server is not installed (nothing exposed)"
        return
    fi
    if ! is_root; then
        skip "SSH configuration check needs root (run with sudo)"
        return
    fi

    # 'sshd -T' prints the EFFECTIVE configuration, including defaults and
    # included files, which is more reliable than reading sshd_config directly.
    local cfg root_login pw_auth
    cfg=$(/usr/sbin/sshd -T 2>/dev/null)
    if [ -z "$cfg" ]; then
        skip "Could not read SSH configuration"
        return
    fi
    root_login=$(echo "$cfg" | awk '$1=="permitrootlogin"{print $2}')
    pw_auth=$(echo "$cfg" | awk '$1=="passwordauthentication"{print $2}')

    case "$root_login" in
        no|prohibit-password|without-password) pass "Root cannot log in with a password (PermitRootLogin $root_login)" ;;
        *) fail "Root can log in over SSH with a password (PermitRootLogin $root_login)" ;;
    esac

    if [ "$pw_auth" = "no" ]; then
        pass "Password authentication is disabled (keys only)"
    else
        warn "Password authentication is enabled (brute-force risk; prefer SSH keys)"
    fi
}

# ---------- 5. User accounts --------------------------------------------
# Only root should have UID 0, and no account should have an empty password.

check_users() {
    section "User accounts"

    local uid0
    uid0=$(awk -F: '$3 == 0 && $1 != "root" {print $1}' /etc/passwd)
    if [ -z "$uid0" ]; then
        pass "Only root has UID 0"
    else
        fail "Other accounts have UID 0 (root powers): $uid0"
    fi

    if ! is_root; then
        skip "Empty password check needs root (run with sudo)"
        return
    fi
    local empty
    empty=$(awk -F: '$2 == "" {print $1}' /etc/shadow)
    if [ -z "$empty" ]; then
        pass "No accounts with empty passwords"
    else
        fail "Accounts with EMPTY passwords: $empty"
    fi
}

# ---------- 6. SUID binaries --------------------------------------------
# SUID programs run with their owner's rights (often root). Unexpected ones
# can be used for privilege escalation. Standard locations are expected;
# anything elsewhere deserves a look.

check_suid() {
    section "SUID binaries"

    if ! is_root; then
        skip "Full filesystem scan needs root (run with sudo)"
        return
    fi

    local unusual
    unusual=$(find / -xdev -type f -perm -4000 2>/dev/null \
        | grep -vE '^/(usr/)?(s?bin|lib|libexec)/|^/snap/' || true)

    if [ -z "$unusual" ]; then
        pass "No SUID binaries outside standard system locations"
    else
        warn "SUID binaries in unusual locations:"
        echo "$unusual" | head -n 10 | while read -r f; do info "$f"; done
    fi
}

# ---------- 7. World-writable files -------------------------------------
# Files anyone can modify may let a normal user change what other users
# (or root) run or read. /tmp-like directories are excluded on purpose.

check_world_writable() {
    section "World-writable files"

    if ! is_root; then
        skip "Full filesystem scan needs root (run with sudo)"
        return
    fi

    local files count
    files=$(find / -xdev -type f -perm -0002 \
        -not -path "/proc/*" -not -path "/sys/*" -not -path "/dev/*" \
        -not -path "/run/*" -not -path "/tmp/*" -not -path "/var/tmp/*" 2>/dev/null || true)

    if [ -z "$files" ]; then
        pass "No world-writable files found"
    else
        count=$(echo "$files" | wc -l)
        warn "$count world-writable file(s) found (first 10 shown):"
        echo "$files" | head -n 10 | while read -r f; do info "$f"; done
    fi
}

# ---------- 8. Snap interfaces ------------------------------------------
# Snaps run in a sandbox (AppArmor + seccomp). Interfaces are holes in that
# sandbox. Some interfaces give access to sensitive data, so it is worth
# knowing which snaps have them.

check_snaps() {
    section "Snap interfaces"

    if ! have snap; then
        skip "snapd is not installed"
        return
    fi

    local sensitive="home|camera|audio-record|kerberos-tickets|ssh-keys|ssh-public-keys|removable-media|personal-files|system-files|password-manager-service"
    local found
    # Columns: Interface  Plug  Slot  Notes.  A slot of "-" means "not connected".
    found=$(snap connections 2>/dev/null \
        | awk -v pat="^($sensitive)$" 'NR > 1 && $1 ~ pat && $3 != "-" {print $1 "  ->  " $2}' \
        | sort)

    if [ -z "$found" ]; then
        pass "No snaps have sensitive interfaces connected"
    else
        warn "Snaps with sensitive interfaces connected (check that each is needed):"
        echo "$found" | while read -r line; do info "$line"; done
        info "Remove one with: sudo snap disconnect <snap>:<plug>"
    fi
}

# ---------- main --------------------------------------------------------

main() {
    echo "${BOLD}Ubuntu Security Audit${RESET}"
    echo "Host: $(hostname)   OS: $(. /etc/os-release 2>/dev/null && echo "$PRETTY_NAME")   Date: $(date '+%Y-%m-%d %H:%M')"
    is_root || echo "${YELLOW}Not running as root: some checks will be skipped. Use sudo for a full audit.${RESET}"

    check_apparmor
    check_firewall
    check_updates
    check_ssh
    check_users
    check_suid
    check_world_writable
    check_snaps

    section "Summary"
    echo "  ${GREEN}PASS: $PASS_COUNT${RESET}   ${YELLOW}WARN: $WARN_COUNT${RESET}   ${RED}FAIL: $FAIL_COUNT${RESET}   ${BLUE}SKIP: $SKIP_COUNT${RESET}"

    # Exit code is useful for automation: 0 = no failures, 1 = failures found.
    [ "$FAIL_COUNT" -eq 0 ]
}

main "$@"
