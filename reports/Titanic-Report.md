# Penetration Test Report: Titanic

**Target:** titanic.htb (HackTheBox retired machine)
**Assessment type:** Black-box, unauthenticated
**Report format note:** This is a client-report rewrite of the [Titanic walkthrough](../Easy/Titanic.md) in this repository, written the way I'd structure a real engagement deliverable: findings first, technical detail second. The walkthrough version stays up as-is; this is a second, different way of presenting the same work, not a replacement.

---

## Executive Summary

Three chained vulnerabilities in the `titanic.htb` booking application and its supporting Gitea instance led to full compromise of the host, from unauthenticated network access to root.

An unauthenticated path traversal vulnerability in the ticket-download feature allowed retrieval of arbitrary files from the server, including application source and the database backing an internal Gitea (self-hosted Git) instance. Password hashes recovered from that database were weak enough that one cracked against a standard wordlist within minutes, yielding valid SSH credentials. Once authenticated, an outdated version of ImageMagick running under a root-owned cron job was vulnerable to a shared-library search-order flaw, allowing arbitrary code execution as root.

No single finding here is exotic. The severity comes from the chain: a missing input check on one endpoint exposed enough internal information to defeat authentication entirely, and a scheduled task running a vulnerable third-party binary turned that foothold into full root.

**Overall risk: Critical.**

---

## Scope

- `titanic.htb` (public booking application)
- `dev.titanic.htb` (internal-facing subdomain, Gitea instance, discovered during testing, not initially in scope documentation but in-scope by IP)

---

## Findings

### Finding 1: Unauthenticated Path Traversal (Ticket Download)

**Severity:** High
**Location:** `GET /download?ticket=<value>`

The booking confirmation feature accepts a filename via the `ticket` parameter and reads it from disk with no path validation. Supplying an absolute path in place of a ticket filename returns the contents of that file directly:

```
GET /download?ticket=/etc/passwd HTTP/1.1
Host: titanic.htb
```

This returned the full contents of `/etc/passwd`, confirming arbitrary file read with no authentication required.

**Impact:** Any file readable by the web server process can be retrieved by an unauthenticated attacker. In this case, that included application configuration and, once the internal Gitea deployment's file layout was mapped, its SQLite database, containing every user's password hash.

**Evidence:** Retrieved `/etc/passwd`, a Gitea `docker-compose.yml` configuration file, and ultimately `gitea.db` itself via successive requests to the vulnerable endpoint.

**Remediation:** Never resolve user-supplied input directly against the filesystem. Map ticket identifiers to an internal lookup (a database ID or a UUID validated against a whitelist of issued tickets) rather than a raw filename, and if a filename must be used, resolve it against a fixed base directory and reject any result that escapes it.

---

### Finding 2: Internal Service Exposure via Subdomain (dev.titanic.htb)

**Severity:** Medium
**Location:** `dev.titanic.htb`

A virtual host not linked from the public site, and not obviously discoverable without hostname fuzzing, exposed a Gitea instance and a `/developer` path containing deployment configuration (`docker-compose.yml`) with embedded credentials and volume-mapping information.

**Impact:** This subdomain provided the roadmap for Finding 1's exploitation. Its `docker-compose.yml` revealed exactly where Gitea's data directory lived on the host filesystem, turning a generic "I can read arbitrary files" bug into "I know precisely which file to ask for."

**Remediation:** Internal or developer-facing services should not be reachable on the same public-facing infrastructure as the production application, even behind an unlinked hostname. Segregate development tooling onto a separate network with independent access controls.

---

### Finding 3: Weak Password Hashing Enabled Offline Cracking

**Severity:** Medium
**Location:** Gitea user database (`gitea.db`)

Gitea stores credentials as PBKDF2-HMAC-SHA256 with 50,000 iterations. That's a reasonable algorithm choice in principle, but iteration count alone doesn't compensate for a weak underlying password. One of three extracted hashes cracked against the `rockyou.txt` wordlist in a matter of minutes:

```bash
hashcat -m 10900 hash.txt rockyou.txt
```

**Impact:** The cracked credential (`developer`) had valid SSH access to the host, converting a database read into an authenticated shell.

**Remediation:** Enforce a minimum password complexity and length policy for any account with system-level (SSH) access, independent of how well the application-layer hash is implemented. A slow hash only raises the cost of cracking a weak password; it doesn't fix a weak password.

---

### Finding 4: Local Privilege Escalation via ImageMagick (CVE-2024-41817)

**Severity:** Critical
**Location:** Root-owned cron job invoking `magick identify` from `/opt/app/static/assets/images`

A scheduled task, running as root, executed the `magick` binary from a directory that the low-privileged `developer` account (via group ownership) could write to. The installed ImageMagick version (7.1.1-35) was vulnerable to CVE-2024-41817: when resolving shared libraries, it checks the current working directory before checking system library paths.

Because the cron job's working directory was writable, a malicious shared library placed there and named to match one ImageMagick expects to load gets picked up ahead of the legitimate system library. Code inside that library runs the moment it's loaded, as root, because the process loading it is root's cron job.

**Impact:** Full root compromise, achieved without any local exploit requiring memory corruption or a kernel bug, purely from an unsafe library search order combined with a writable working directory.

**Evidence:** A shared library containing a constructor function (code that runs automatically on load) was placed at the expected filename inside the writable directory. Within one cron cycle, the constructor executed as root and copied `/bin/bash` to a SUID-root binary.

**Remediation:** Update ImageMagick past 7.1.1-35. Independently of the patch, root-owned scheduled tasks should never execute binaries from a working directory writable by a lower-privileged account, and package/library search order should always prefer system paths over the current working directory for any privileged process.

---

## Attack Narrative (condensed)

1. Discovered `dev.titanic.htb` via subdomain fuzzing; found a Gitea instance and a leaked `docker-compose.yml`.
2. 2. Used the path traversal in `/download?ticket=` to retrieve that config, then to retrieve Gitea's SQLite database directly, using the config's volume mapping to calculate the real host path.
3. 3. Extracted and cracked a user password hash from the database (`developer:25282528`).
4. 4. Authenticated over SSH as `developer`.
5. 5. Identified a root cron job invoking a vulnerable ImageMagick version from a writable directory; exploited CVE-2024-41817 to achieve code execution as root.

## Overall Recommendation

Fix Finding 1 first. It is the root cause that made every subsequent finding reachable: arbitrary file read is what exposed the Gitea database in the first place. Findings 2 through 4 are real and should be remediated independently, but none of them were reachable by an external, unauthenticated attacker without Finding 1.
