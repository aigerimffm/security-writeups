# User Credentials

[Русская версия](10-user-credentials.ru.md)

**Lab:** OWASP Juice Shop 20.5.0, local · **Class:** SQL injection → credential theft + weak password storage, [CWE-89](https://cwe.mitre.org/data/definitions/89.html), [CWE-759](https://cwe.mitre.org/data/definitions/759.html), [CWE-916](https://cwe.mitre.org/data/definitions/916.html) · **Difficulty:** 4/6 · **Solved:** 2026-12-19

## Summary

The UNION injection from write-up 7 is pointed at the `Users` table instead of the schema, so it returns every user's email and password hash. The hashes are unsalted MD5, which is fast to crack — the full SQL injection kill chain, from bypassing login to stealing all credentials.

## 1. Reconnaissance

Write-up 3 bypassed the login; write-up 7 dumped the schema and showed the `Users` table has `email` and `password` columns. The next step is to read those columns' data through the same injection point, `/rest/products/search?q=`.

## 2. Finding the vulnerability

**Hypothesis:** the same UNION injection can select real columns from `Users`.

Same 10-column UNION as write-up 7, but selecting `email` and `password` from `Users` instead of `sql` from `sqlite_master`.

## 3. Safe proof of concept

```
/rest/products/search?q=qwert')) UNION SELECT id,email,password,4,5,6,7,8,9,10 FROM Users--
```

The response listed all 28 users. The email landed in the product `name` field, the password hash in `description`:

```
admin@juice-sh.op   0192023a7bbd73250516f069df18b500
jim@juice-sh.op     e541ca7ecf72b8d1286474fc613e5e45
```

The data was read and the test stopped. No hashes were cracked and no account was logged into.

## 4. Impact

Every user's email and password hash is exposed at once. Two weaknesses make the hashes almost as good as plaintext:

- **Fast, unsalted MD5.** The admin hash `0192023a7bbd73250516f069df18b500` is MD5 of `admin123` (the weak password from write-up 5) and is found instantly in public hash lookups.
- **No salt — proven from the data.** Several different accounts share the same hash `e10adc3949ba59abbe56e057f20f883e` (MD5 of `123456`). Identical passwords producing identical hashes is the classic sign of missing per-user salt: the attacker sees matches directly and cracks once to open many accounts.

With email plus fast hashes an attacker cracks weak passwords offline — rainbow tables, GPU brute force — then uses the pairs for targeted phishing and for credential stuffing on other services, since people reuse passwords. Returning the `password` field in an API response at all is itself a leak.

## 5. Remediation

Two independent fixes.

**1. Close the injection** (as in write-ups 3 and 7): parameterized queries in the product search.

**2. Store passwords properly.** Vulnerable code (`lib/insecurity.ts`):

```ts
export const hash = (data: string) => crypto.createHash('md5').update(data).digest('hex')
```

Fix, not applied to the lab:

- use a slow, adaptive password hash designed for the job — [Argon2](https://www.rfc-editor.org/rfc/rfc9106.html), bcrypt or scrypt;
- a unique salt per user, so identical passwords give different hashes;
- never MD5 or SHA for passwords (they are fast by design — see [RFC 1321](https://datatracker.ietf.org/doc/html/rfc1321));
- never return the `password` field in any API response.

```ts
import bcrypt from 'bcrypt'
const hash = await bcrypt.hash(password, 12)   // unique salt built in
```

**Defense in depth:**

- the DB account the app uses has least privilege;
- combine with a password policy and MFA (write-up 5), so a cracked hash is not enough.

**How to verify the fix:**

- the UNION payload returns a normal search result, not user rows;
- stored hashes are bcrypt/Argon2, not 32-hex MD5;
- two users with the same password have different hashes;
- automated tests cover the injection and the hash format.

**Detection (SOC view):**

- same as write-up 7: alert on SQL errors and on `UNION`/`SELECT`/`FROM Users` in search input;
- a sudden successful search returning many "products" with email-shaped names is a strong signal;
- alert on logins from many accounts shortly after such a query (mass credential use).

## Takeaways

- The complete SQL injection chain: bypass login (3) → map the schema (7) → steal the data (here).
- A password hash is only as safe as the algorithm: unsalted MD5 is barely better than plaintext.
- You can prove "no salt" straight from the data: identical hashes mean identical passwords.

## References

- [OWASP Password Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html)
- [OWASP SQL Injection Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html)
