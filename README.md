# Hack The Box: writeups, and one client-format report

Eleven documents from retired Hack The Box machines. Ten are technical walkthroughs that explain the mechanism behind each step. One is the same machine written up as a client deliverable, which is the document worth reading first.

Full profile: [Hack The Box](https://app.hackthebox.com/public/users/1308428).

## Start here: the client-format report

**[Titanic: penetration test report](reports/Titanic-Report.md)**

Solving a box and reporting on it are different skills, and the second one is what a consultancy actually sells. This is the same machine as [the walkthrough](Easy/Titanic.md), rewritten for a reader who has to decide what to fix and in what order:

- **Document control block**: target, assessment type, author, version, date, classification.
- **Executive summary** with no commands in it, which states that no single finding is exotic and that the Critical overall rating comes from the chain rather than from any one issue.
- **Summary of findings table**: four findings, each with a CWE and, for three of the four, a CVSS v3.1 vector with the base score.
- **Per finding**: severity, vector, CWE, location, mechanism, then Impact, Evidence and Remediation as separate headings. The remediation lines are specific (map ticket identifiers to an internal lookup rather than a filename; prefer system library paths over the working directory for a privileged process), not "apply patches".
- **Attack narrative** condensed to five numbered steps.
- **Overall recommendation** that names one finding to fix first and says why: F1 is the root cause, and nothing else was reachable by an unauthenticated attacker without it.
- **References** to the vendor advisory, the NVD entry and each CWE.

### The contrast, concretely

![Two documents side by side: the client report orders findings by identifier with CVSS vectors, impact and remediation, while the walkthrough follows the attack in the order it happened and explains the mechanism at each step](docs/report-vs-walkthrough.svg)

| | Report | Walkthrough |
|---|---|---|
| Reader | Decides what to fix | Learns how it was done |
| Order | By finding, each scored independently | By what happened, in sequence |
| Root cause | Named explicitly, with the reasoning | Implicit in the chain |
| Severity | CVSS v3.1 vector and CWE per finding | Not scored |
| Commands | Only where they are evidence | Throughout, with the reason before each one |
| Length | 1,374 words | 1,826 words |

The same path traversal appears in both. In the report it is F1, scored 7.5 `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N`, with impact, evidence and a remediation line. In the walkthrough it is section 2, with the request, the response and an explanation of why the parameter is unsafe. Neither replaces the other, which is the point of keeping both.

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

Eight Linux, three Windows. Nine Easy, one Medium.

## What a walkthrough contains

Each one leads with difficulty, OS and a table of contents, then follows the attack in order. The commands are there, but the section headings are mechanisms rather than tool names: "Why Double Extension Worked, Apache Misconfiguration", "Prefix checks are not path resolution", "Understanding PATH Hijacking". A step is included only when the reasoning behind it is included too.

Six of the ten close with a defensive section. Five of those (BoardLight, Granny, Jerry, Optimum, Magic) use a **Finding / Impact / Mitigation** table, which is the format closest to report writing; CozyHosting uses a bullet list. The remaining four (Networked, Pandora, Usage, Titanic) end on the technical account. Bringing the other five up to the table format is the next job in this repository, and the Titanic report shows what the end state looks like.

Example, from BoardLight:

| Finding | Impact | Mitigation |
|---|---|---|
| SUID binary validates a path prefix without resolving `..` | Root-level command injection via path traversal | Resolve paths to their canonical form before validating them, and build shell commands with proper argument arrays, never string concatenation |

## Layout

```
reports/      client-format deliverables
Easy/         walkthroughs, Easy machines
Medium/       walkthroughs, Medium machines
docs/         diagrams used in this README
```

## Scope and rules

- Only retired machines are published, in line with Hack The Box's rules on writeups.
- Flags are not reproduced.
- Everything here is lab work against machines I was permitted to attack. Nothing in this repository is a guide to testing systems without authorisation.
