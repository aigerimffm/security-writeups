# Forgotten Developer Backup

[Русская версия](09-forgotten-backup.ru.md)

**Lab:** OWASP Juice Shop 20.5.0, local · **Class:** Poison null byte → sensitive file exposure, [CWE-158](https://cwe.mitre.org/data/definitions/158.html), [CWE-434](https://cwe.mitre.org/data/definitions/434.html) · **Difficulty:** 4/6 · **Solved:** 2026-12-19

## Summary

The `/ftp` folder only serves `.md` and `.pdf` files. A poison null byte in the URL makes the extension check pass while the server opens a different file, so a forgotten `package.json.bak` backup can be downloaded.

## 1. Reconnaissance

This builds on write-up 1. The `/ftp` folder lists its files, and among them is `package.json.bak`, a backup. Opening it directly is blocked:

```
GET /ftp/package.json.bak  ->  403 "Only .md and .pdf files are allowed!"
```

The filter looks only at the file extension. Two things stand out: the check is by name ending, and the 403 page also leaks the local project path and Express details ([CWE-209](https://cwe.mitre.org/data/definitions/209.html)).

## 2. Finding the vulnerability

**Hypothesis:** the extension is checked on one form of the name, but the file is opened from another. A null byte can split the two.

A null byte (`%00`) means "end of string" to many libraries. If the name ends in `.md` for the check but is cut at the null byte when opened, the real target is `package.json.bak`. The server decodes the URL twice, so the byte is written double-encoded as `%2500`.

## 3. Safe proof of concept

```js
fetch('/ftp/package.json.bak%2500.md').then(r => r.text()).then(t => console.log(t.slice(0, 400)))
```

The response was the backup file, starting with:

```json
{ "name": "juice-shop", "version": "...", "dependencies": { ... } }
```

The filter saw `.md` and allowed it; the server cut the name at the null byte and served `package.json.bak`. The test stopped once the file content was shown.

## 4. Impact

The backup leaks the full list of the project's libraries and their exact versions (`dependencies`). With exact versions an attacker can pick ready-made exploits for specific CVEs and vulnerable components (OWASP Top 10) instead of guessing, and can also read the project's internal structure, contributors and paths. The same trick reaches other non-public files left in `/ftp`.

## 5. Remediation

Two layers failed: a sensitive file was reachable, and the filter was bypassable.

**1. The file should not be there.** Backups and service files like `package.json.bak` do not belong in a web-reachable folder. Keep them outside the web root, or in a closed repository / archive.

**2. The filter must be robust.** Vulnerable code (`routes/fileServer.ts`, `lib/insecurity.ts`):

```ts
if (file && (endsWithAllowlistedFileType(file) || file === 'incident-support.kdbx')) {
  file = security.cutOffPoisonNullByte(file)   // strips %00 AFTER the check
  res.sendFile(path.resolve('ftp/', file))
}
```

The check runs on the raw name, then the null byte is cut off, so the two see different names. Fix, not applied to the lab:

- reject any request whose name contains a null byte (`%00` / `\0`) outright;
- canonicalize the path (`realpath`) and confirm it stays inside the allowed directory;
- use an allowlist of specific files or IDs, and check access, not just the extension.

**How to verify the fix:**

- `/ftp/package.json.bak%2500.md` returns `400` or `403`, not the file;
- `/ftp/package.json.bak` still returns `403`;
- allowed files (`legal.md`) still open;
- the error page shows a short message, no paths or stack;
- automated tests cover null-byte and path-traversal names.

**Detection (SOC view):**

- log and alert on request paths containing `%00`, `%2500`, `..`, or backup/extension patterns (`.bak`, `.old`, `.zip`);
- treat these as scanning for leftover files;
- keep an inventory of what is in public folders and check it does not drift.

## Takeaways

- Security by file extension is fragile: the check and the file open can read the name differently (a parser mismatch).
- Null-byte injection is the classic way to exploit that mismatch.
- Defense is layered: keep sensitive files out of the web root *and* validate paths strictly. Neither alone is enough.

## References

- [OWASP File Upload / Path Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html)
- [OWASP Top 10: Vulnerable and Outdated Components](https://owasp.org/Top10/A06_2021-Vulnerable_and_Outdated_Components/)
