# Hack The Box writeups

Writeups of retired Hack The Box machines. Each one explains why a step was taken, not only the command, and ends with a table of findings (impact and mitigation) so the defensive lesson is explicit. Full HTB profile: [Hack The Box](https://app.hackthebox.com/public/users/1308428).

## Featured: client-style report

**[Titanic: penetration test report](reports/Titanic-Report.md)** presents one machine as a client deliverable would: document control, executive summary, a findings table with CVSS vectors, impact and remediation per finding, and the single root cause to fix first. The [step-by-step walkthrough](Easy/Titanic.md) of the same machine sits beside it, so the two formats can be compared.

## Index

| Machine | OS | Difficulty | Key techniques | Format |
|---|---|---|---|---|
| Titanic | Linux | Easy | Path traversal, Gitea hash cracking, ImageMagick library hijack (CVE-2024-41817) | [Report](reports/Titanic-Report.md), [Walkthrough](Easy/Titanic.md) |
| Magic | Linux | Medium | SQL injection login bypass, magic-byte upload bypass, database credential reuse, SUID PATH hijack | [Walkthrough](Medium/Magic.md) |
| BoardLight | Linux | Easy | Virtual host discovery, Dolibarr RCE (CVE-2023-30253), credential reuse, enlightenment_sys (CVE-2022-37706) | [Walkthrough](Easy/BoardLight.md) |
| CozyHosting | Linux | Easy | Spring Boot Actuator session leak, session hijack, command injection, sudo misuse | [Walkthrough](Easy/CozyHosting.md) |
| Networked | Linux | Easy | Upload filter bypass, cron filename injection, ifcfg injection | [Walkthrough](Easy/Networked.md) |
| Pandora | Linux | Easy | SNMP enumeration, SSH port forwarding, Pandora FMS SQL injection (CVE-2021-32099) and RCE (CVE-2020-13851), SUID PATH hijack | [Walkthrough](Easy/Pandora.md) |
| Usage | Linux | Easy | Blind SQL injection, bcrypt cracking, Laravel-Admin file upload, 7-Zip wildcard injection | [Walkthrough](Easy/Usage.md) |
| Granny | Windows | Easy | WebDAV upload and MOVE bypass, SeImpersonatePrivilege | [Walkthrough](Easy/Granny.md) |
| Jerry | Windows | Easy | Tomcat default credentials, WAR deployment | [Walkthrough](Easy/Jerry.md) |
| Optimum | Windows | Easy | HFS template injection (CVE-2014-6287), WES-NG patch enumeration, MS16-032 | [Walkthrough](Easy/Optimum.md) |

## Scope and rules

- Only retired machines are published, in line with Hack The Box's rules on writeups.
- Flags are not reproduced.
- Everything here is lab work against machines I was permitted to attack. Nothing in this repository is a guide to testing systems without authorisation.
- Machines are filed by difficulty (`Easy`, `Medium`); client-style reports are in `reports`.
