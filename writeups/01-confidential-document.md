# Confidential Document

[Русская версия](01-confidential-document.ru.md)

**Lab:** OWASP Juice Shop 20.5.0, local · **Class:** Broken Access Control, [CWE-548](https://cwe.mitre.org/data/definitions/548.html), [CWE-552](https://cwe.mitre.org/data/definitions/552.html) · **Difficulty:** 1/6 · **Solved:** 2026-12-19

## Summary

The shop serves its terms of use from a public folder, `/ftp`. The folder lists everything inside it to any visitor, including a confidential document about planned acquisitions. No login is needed.

## 1. Reconnaissance

The **About Us** page links to the terms of use. The link leads to a file, not to a page:

```
/ftp/legal.md
```

If the site hands out one file directly from a folder, the next question is what else is in that folder and whether the folder itself is closed.

`robots.txt` points to the same place. It asks search engines to stay away, and anyone can read it:

```
User-agent: *
Disallow: /ftp
```

## 2. Finding the vulnerability

**Hypothesis:** the server shows the folder contents if the file name is removed from the address.

Opening `/ftp` confirmed it: the response was `200 OK` with a list of files.

**What did not work:** another file in the folder returned `403` with the message `Only .md and .pdf files are allowed!`. So there is a check, but it looks only at the file extension. It never asks who is opening the file.

That left the `.md` files. One of them, `acquisitions.md`, has a name that does not belong in a public folder.

## 3. Safe proof of concept

One read-only request, without a session or a token:

```bash
curl -i http://localhost:3000/ftp/acquisitions.md
```

```
HTTP/1.1 200 OK
Content-Type: text/markdown; charset=UTF-8

# Planned Acquisitions

> This document is confidential! Do not distribute!
```

The first lines are enough to prove the issue. The check stopped there: nothing was changed, and the extension filter was not bypassed.

## 4. Impact

Anyone who opens the document gets inside information: which deals the company plans before they are announced. Competitors could interfere with the deals, and traders could act on the information illegally. For the company this means financial loss, legal risk, and loss of trust.

## 5. Remediation

**Root cause:** public and confidential files share one folder, directory listing is on, and access depends on the file extension instead of the user.

**Fix:**

1. Turn off directory listing.
2. Check login and permissions on the server before returning an internal document.
3. Move confidential files out of the public folder, so that one configuration mistake does not expose them.

Vulnerable code (`server.ts`):

```ts
app.use('/ftp', serveIndexMiddleware, serveIndex('ftp', { icons: true }))
app.use('/ftp(?!/quarantine)/:file', servePublicFiles())
```

Sketch of the fix, not applied to the lab. `requireRole` and `sendInternalDocument` stand for the application's own functions:

```ts
// Public: only the one file that is meant to be public, no listing
app.get('/ftp/legal.md', (req, res) => res.sendFile(path.resolve('public-docs/legal.md')))

// Internal: stored elsewhere, login and role are checked first
app.get('/internal/documents/:id', isAuthorized(), requireRole('legal'), sendInternalDocument)
```

`robots.txt` is not a fix. It is a request to search engines and also tells an attacker where to look.

**How to verify the fix:**

- `/ftp` returns `403` or `404` and no file list;
- `/ftp/acquisitions.md` returns `404`;
- an internal document returns `401` without login and `403` for a user without the right role;
- `/ftp/legal.md` still opens.

**Detection (SOC view):**

- log every request to `/ftp` and to files in it (who, what, when); a folder listing followed by downloads from one address is the footprint of this finding;
- alert on directory-listing requests, on a burst of requests or a series of `403` responses from one address (enumeration), and on any download of a file that should be internal;
- place a decoy file (a canary) with an attractive name in the folder: nobody legitimate opens it, so any request to it is an alert;
- check regularly that no confidential files have appeared in public folders;
- limit of signature rules: a log scanner cannot tell that `acquisitions.md` is confidential, so the folder and file inventory has to say what is internal.

## Also noticed

The `403` response includes a stack trace with internal file paths and library names ([CWE-209](https://cwe.mitre.org/data/definitions/209.html)). In production, the user should see a short message, and the details should go only to the server log.

## Takeaways

- A direct link to a file is a reason to check the folder around it.
- Checking the file type does not replace checking the user's permissions.

## References

- [OWASP Authorization Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html)
- [OWASP Error Handling Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Error_Handling_Cheat_Sheet.html)
