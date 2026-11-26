# Penetration Test Report: Titanic

## Document control

| | |
|---|---|
| Target | `titanic.htb`, `dev.titanic.htb` (single host, Hack The Box retired machine) |
| Assessment type | Black-box, unauthenticated |
| Author | Nishad Khobragade |
| Version | 1.1 |
| Date | 26 November 2026 |
| Classification | Public, lab target |

This report presents work on a retired Hack The Box lab machine in the format of a client deliverable: findings first, technical detail second. It is a second presentation of the [Titanic walkthrough](../Easy/Titanic.md) in this repository, which remains available. The walkthrough is a step-by-step account; this report is not a replacement for it.

---

## Executive Summary

Four chained findings in the `titanic.htb` booking application and its supporting Gitea instance led to full compromise of the host, from unauthenticated network access to root.

An unauthenticated path traversal vulnerability in the ticket-download feature allowed retrieval of arbitrary files from the server, including application source and the database backing an internal Gitea (self-hosted Git) instance. That database held password hashes, and one of them, for an account with a weak password, cracked against a standard wordlist within minutes, yielding valid SSH credentials. Once authenticated, an outdated version of ImageMagick running under a root-owned cron job was vulnerable to a shared-library search-order flaw, allowing arbitrary code execution as root.

No single finding here is exotic. The severity comes from the chain: a missing input check on one endpoint exposed enough internal information to defeat authentication entirely, and a scheduled task running a vulnerable third-party binary turned that foothold into full root.

**Overall risk: Critical.**

## Summary of Findings

| ID | Finding | Severity | CVSS v3.1 | CWE |
|---|---|---|---|---|
| F1 | Unauthenticated path traversal (ticket download) | High | 7.5 (`AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N`) | CWE-22 |
| F2 | Internal service exposure via subdomain (`dev.titanic.htb`) | Medium | 5.3 (`AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N`) | CWE-200 |
| F3 | Weak password on an SSH-enabled account | Medium | Not yet scored | CWE-521 |
| F4 | Local privilege escalation via ImageMagick (CVE-2024-41817) | High | 7.0 (`AV:L/AC:H/PR:L/UI:N/S:U/C:H/I:H/A:H`) | CWE-427 |

The F4 vector is the one published for CVE-2024-41817 by the GitHub CNA (see References). The Critical overall rating reflects the chain from F1 to F4, not any single finding.

---

## Scope

- `titanic.htb` (public booking application)
- `dev.titanic.htb` (internal-facing subdomain, Gitea instance): discovered during testing on the same IP address as the in-scope host. In a client engagement this would have been confirmed with the client before testing continued.

---

## Findings

### Finding 1: Unauthenticated Path Traversal (Ticket Download)

**Severity:** High
**CVSS v3.1:** 7.5, `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N`
**CWE:** CWE-22
**Location:** `GET /download?ticket=<value>`

The booking confirmation feature accepts a filename via the `ticket` parameter and reads it from disk with no path validation. Supplying an absolute path in place of a ticket filename returns the contents of that file directly:

```
GET /download?ticket=/etc/passwd HTTP/1.1
Host: titanic.htb
```

This returned the full contents of `/etc/passwd`, confirming arbitrary file read with no authentication required.

**Impact:** Any file readable by the web server process can be retrieved by an unauthenticated attacker. In this case, that included application configuration and, once the internal Gitea deployment's file layout was mapped, its SQLite database, containing every user's password hash.

**Evidence:** Retrieved `/etc/passwd`, a Gitea `docker-compose.yml` configuration file, and ultimately `gitea.db` itself via successive requests to the vulnerable endpoint.

**Remediation:** Never resolve user-supplied input directly against the filesystem. Map ticket identifiers to an internal lookup (a database ID or a UUID validated against an allow list of issued tickets) rather than a raw filename, and if a filename must be used, resolve it against a fixed base directory and reject any result that escapes it.

---

### Finding 2: Internal Service Exposure via Subdomain (dev.titanic.htb)

**Severity:** Medium
**CVSS v3.1:** 5.3, `AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N`
**CWE:** CWE-200
**Location:** `dev.titanic.htb`

A virtual host not linked from the public site, and not obviously discoverable without hostname fuzzing, exposed a Gitea instance and a `/developer` path containing deployment configuration (`docker-compose.yml`) with embedded credentials and volume-mapping information.

**Impact:** This subdomain provided the roadmap for Finding 1's exploitation. Its `docker-compose.yml` revealed exactly where Gitea's data directory lived on the host filesystem, turning a generic arbitrary file read into a targeted request for one specific file.

**Remediation:** Internal or developer-facing services should not be reachable on the same public-facing infrastructure as the production application, even behind an unlinked hostname. Segregate development tooling onto a separate network with independent access controls.

---

### Finding 3: Weak Password on an SSH-Enabled Account

**Severity:** Medium
<!-- NISHAD: score this finding yourself with the FIRST CVSS v3.1 calculator, record the vector here and in the summary table, and confirm whether Medium still stands. Do not leave a number you cannot defend in an interview. -->
**CVSS v3.1:** Not yet scored
**CWE:** CWE-521
**Location:** Gitea user database (`gitea.db`)

Gitea stores credentials as PBKDF2-HMAC-SHA256 with 50,000 iterations. That is a reasonable algorithm choice in principle, but the iteration count alone does not compensate for a weak underlying password. One of three extracted hashes cracked against the `rockyou.txt` wordlist in a matter of minutes:

```bash
hashcat -m 10900 hash.txt rockyou.txt
```

**Impact:** The cracked credential (`developer`) had valid SSH access to the host, converting a database read into an authenticated shell.

**Remediation:** Enforce a minimum password complexity and length policy for any account with system-level (SSH) access, independent of how well the application-layer hash is implemented. A slow hash only raises the cost of cracking a weak password; it does not fix a weak password.

---

### Finding 4: Local Privilege Escalation via ImageMagick (CVE-2024-41817)

**Severity:** High
**CVSS v3.1:** 7.0, `AV:L/AC:H/PR:L/UI:N/S:U/C:H/I:H/A:H` (vector published for the CVE by the GitHub CNA)
**CWE:** CWE-427
**Location:** Root-owned cron job invoking `magick identify` from `/opt/app/static/assets/images`

A scheduled task, running as root, executed the `magick` binary from a directory that the low-privileged `developer` account (via group ownership) could write to. The installed ImageMagick version (7.1.1-35) was vulnerable to CVE-2024-41817: when resolving shared libraries, it checks the current working directory before checking system library paths.

Because the cron job's working directory was writable, a malicious shared library placed there and named to match one ImageMagick expects to load is picked up ahead of the legitimate system library. Code inside that library runs the moment it is loaded, as root, because the process loading it is root's cron job.

**Impact:** Full root compromise, achieved without any local exploit requiring memory corruption or a kernel bug, purely from an unsafe library search order combined with a writable working directory.

**Evidence:** A shared library containing a constructor function (code that runs automatically on load) was placed at the expected filename inside the writable directory. Within one cron cycle, the constructor executed as root and copied `/bin/bash` to a SUID-root binary.

**Remediation:** Update ImageMagick past 7.1.1-35. Independently of the patch, root-owned scheduled tasks should never execute binaries from a working directory writable by a lower-privileged account, and library search order should always prefer system paths over the current working directory for any privileged process.

---

## Attack Narrative (condensed)

1. Discovered `dev.titanic.htb` via subdomain fuzzing; found a Gitea instance and a leaked `docker-compose.yml`.
2. Used the path traversal in `/download?ticket=` to retrieve that config, then to retrieve Gitea's SQLite database directly, using the config's volume mapping to calculate the real host path.
3. Extracted and cracked a user password hash from the database (`developer:[REDACTED]`).
4. Authenticated over SSH as `developer`.
5. Identified a root cron job invoking a vulnerable ImageMagick version from a writable directory; exploited CVE-2024-41817 to achieve code execution as root.

## Overall Recommendation

Fix Finding 1 first. It is the root cause that made every subsequent finding reachable: arbitrary file read is what exposed the Gitea database in the first place. Findings 2 through 4 are real and should be remediated independently, but none of them were reachable by an external, unauthenticated attacker without Finding 1.

## References

- CVE-2024-41817, ImageMagick security advisory GHSA-8rxc-922v-phg8: <https://github.com/ImageMagick/ImageMagick/security/advisories/GHSA-8rxc-922v-phg8>
- NVD entry for CVE-2024-41817: <https://nvd.nist.gov/vuln/detail/CVE-2024-41817>
- CWE-22, Improper Limitation of a Pathname to a Restricted Directory: <https://cwe.mitre.org/data/definitions/22.html>
- CWE-200, Exposure of Sensitive Information to an Unauthorized Actor: <https://cwe.mitre.org/data/definitions/200.html>
- CWE-427, Uncontrolled Search Path Element: <https://cwe.mitre.org/data/definitions/427.html>
- CWE-521, Weak Password Requirements: <https://cwe.mitre.org/data/definitions/521.html>
- OWASP, Path Traversal: <https://community.owasp.org/attacks/Path_Traversal>
