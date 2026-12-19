# Security write-ups

[Русская версия](README.ru.md)

Short, hands-on solutions of training security tasks. The focus is the reasoning and the fix, not just the final payload. Each one follows the same path: **reconnaissance → vulnerability → safe PoC → remediation.**

All tasks are solved on a local copy of [OWASP Juice Shop](https://github.com/juice-shop/juice-shop), an application that is vulnerable by design.

## Covered vulnerabilities

| # | Task | Term | CWE | Diff. |
|---|---|---|---|---|
| 1 | [Confidential Document](writeups/01-confidential-document.md) | Broken access control / directory listing | CWE-548, 552 | 1 |
| 2 | [DOM XSS](writeups/02-dom-xss.md) | Cross-site scripting (DOM-based) | CWE-79 | 1 |
| 3 | [Login Admin](writeups/03-login-admin.md) | SQL injection (auth bypass) | CWE-89 | 2 |
| 4 | [View Basket](writeups/04-view-basket.md) | Broken access control (IDOR) | CWE-639 | 2 |
| 5 | [Password Strength](writeups/05-password-strength.md) | Weak password + no brute-force protection | CWE-521, 307 | 2 |
| 6 | [Exposed Metrics](writeups/06-exposed-metrics.md) | Security misconfiguration / info exposure | CWE-200, 16 | 1 |
| 7 | [Database Schema](writeups/07-database-schema.md) | SQL injection (UNION-based) | CWE-89 | 3 |
| 8 | [Admin Registration](writeups/08-admin-registration.md) | Mass assignment / improper input validation | CWE-915, 269 | 3 |
| 9 | [Forgotten Developer Backup](writeups/09-forgotten-backup.md) | Poison null byte / sensitive file exposure | CWE-158, 434 | 4 |
| 10 | [User Credentials](writeups/10-user-credentials.md) | SQL injection → credential theft, weak hashing | CWE-89, 759, 916 | 4 |

One line each:

1. **Confidential Document** — a public `/ftp` folder lists its files and exposes a confidential document. *Fix: no directory listing, serve internal files behind an access check.*
2. **DOM XSS** — the search field renders user input as HTML, so a link can run code in the victim's browser. *Fix: output as text, add a Content Security Policy.*
3. **Login Admin** — the login query is built from the input, so `' OR 1=1;--` logs in as admin. *Fix: parameterized queries.*
4. **View Basket** — the server returns a basket by its number without checking the owner. *Fix: ownership check tied to the session.*
5. **Password Strength** — the admin password is `admin123` and the login has no rate limit. *Fix: password policy, rate limiting, MFA.*
6. **Exposed Metrics** — `/metrics` is public and leaks the total wallet balance, user and order counts. *Fix: restrict it to the monitoring system.*
7. **Database Schema** — a UNION injection in the product search dumps the full table structure. *Fix: parameterized queries, least-privilege DB account.*
8. **Admin Registration** — the registration endpoint trusts a `role` field that is not in the form, so anyone can self-register as admin. *Fix: allowlist the fields, set the role on the server.*
9. **Forgotten Developer Backup** — a poison null byte (`%2500`) bypasses the `/ftp` extension filter to download `package.json.bak` and its dependency versions. *Fix: reject null bytes, canonicalize paths, keep backups out of the web root.*
10. **User Credentials** — the UNION injection reads the `Users` table, exposing every email and unsalted-MD5 password hash. *Fix: parameterized queries plus salted bcrypt/Argon2 hashing.*

## Incident response

- [Malformed requests break an API](incident-response/01-malformed-input-500.md): a real incident in my own products found by my own outside-in test, with timeline, root cause, what changed and follow-ups for my detection tool.

## Rules

- Only my own local lab or systems I have written permission to test.
- No spoilers for active or paid machines on Hack The Box and similar platforms.
- Every PoC stops at proof: no data destroyed, no persistence.
