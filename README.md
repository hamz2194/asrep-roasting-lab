# AS-REP Roasting — Active Directory Lab Scenario

## Overview

This repository documents a full AS-REP Roasting attack scenario executed in a self-built Active Directory lab. The goal is to demonstrate the complete attack chain: enumeration, hash extraction, offline cracking, and detection/remediation guidance.

**Lab environment:**
- 1 Domain Controller (Windows Server)
- 3 Windows 10 workstations joined to the domain `test.local`
- Attacker machine: Kali Linux
- Domain: `test.local` | DC IP: `192.168.1.40`

**MITRE ATT&CK:** `T1558.004` — Steal or Forge Kerberos Tickets: AS-REP Roasting

---

## Attack Chain Summary

| Phase | Action | Result |
|-------|--------|--------|
| 1. Enumeration | `Get-DomainUser -PreauthNotRequired` | Found `user1` (Admin) and `user2` |
| 2. Extraction | `Get-ASREPHash` / `Rubeus asreproast` | Obtained AS-REP hash for `user2` |
| 3. Cracking | `hashcat -m 18200` + rockyou.txt | Recovered `Password2` in <1s |
| 4. Validation | `netexec smb --shares` | Confirmed valid credentials |

**Critical finding:** `user1` is a member of the `Administrators` group and also has `DONT_REQ_PREAUTH` enabled. Cracking its hash would result in full domain compromise.

---

## 1. Enumeration

See [`01-enumeration/powerview-enumeration.md`](01-enumeration/powerview-enumeration.md)

```powershell
Get-DomainUser -PreauthNotRequired -Verbose
