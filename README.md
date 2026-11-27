# Ubuntu Security Audit

A small Bash script that audits an Ubuntu system for common security
misconfigurations and prints a short PASS / WARN / FAIL report.

It is **read-only**: it never changes the system.

## What it checks

| Area | Check | Why it matters |
|------|-------|----------------|
| AppArmor | Enabled? Any profiles in complain mode? | Complain mode only logs violations, it does not block them |
| Firewall | Is `ufw` active? | Ubuntu desktop ships with the firewall off |
| Updates | Automatic security updates on? Pending security updates? | Unpatched packages are the most common way in |
| SSH | Root login and password authentication | Password SSH is a brute-force target |
| Users | Extra UID 0 accounts, empty passwords | Hidden root accounts are a classic backdoor |
| SUID binaries | SUID files outside standard locations | A common privilege-escalation path |
| World-writable files | Files any user can modify | Can let a normal user tamper with others' files |
| Snaps | Sensitive interfaces connected (`home`, `camera`, `kerberos-tickets`, `ssh-keys`, ...) | Interfaces are openings in the snap sandbox |

## Usage

```bash
chmod +x ubuntu-audit.sh
sudo ./ubuntu-audit.sh    # full audit
./ubuntu-audit.sh         # partial audit, root-only checks skipped
```

For fresh update data, run `sudo apt update` first.

Exit code is `0` if no check failed and `1` otherwise, so it can be used in automation.

## Example output

```
== AppArmor ==
  [PASS] AppArmor is enabled in the kernel
         Profiles in enforce mode:  91
         Profiles in complain mode: 12
  [WARN] 12 profile(s) only log violations instead of blocking them

== Firewall ==
  [WARN] ufw firewall is inactive (enable with: sudo ufw enable)

== Security updates ==
  [PASS] Automatic security updates are enabled
  [PASS] No pending security updates (based on last 'apt update')
```

## Tested on

- Ubuntu 22.04 LTS

## Ideas for future work

- JSON output for use with other tools
- Check kernel hardening settings (`sysctl`), e.g. `kernel.kptr_restrict`
- Compare SUID binaries against the package database (`dpkg -S`)
