# Login Admin

[Русская версия](03-login-admin.ru.md)

**Lab:** OWASP Juice Shop 20.5.0, local · **Class:** SQL injection, [CWE-89](https://cwe.mitre.org/data/definitions/89.html) · **Difficulty:** 2/6 · **Solved:** 2026-12-19

## Summary

The login form puts the email straight into a database query. By adding SQL to the email field, an attacker logs in as the administrator without knowing the password.

## 1. Reconnaissance

The login form at **Account → Login** takes an email and a password. A normal wrong login just fails, which says nothing. The interesting question is how the server builds the database query behind the form.

## 2. Finding the vulnerability

**Hypothesis:** the input is placed inside the SQL query as text.

Test with a single quote in the email field:

```
test@test.com'
```

The login failed with a server error instead of the normal "invalid email or password". A quote ends a text value in SQL, so the error means the input reached the query and broke it. The input is not separated from the query.

## 3. Safe proof of concept

Email field:

```
' OR 1=1;--
```

Any password. The login succeeded as **admin@juice-sh.op**, the first user in the table.

How the payload works:
- `'` closes the email text;
- `OR 1=1` adds a condition that is always true, so the database returns the first matching user;
- `;--` comments out the rest of the query, including the password check.

The test stopped at logging in. Other data was not read or changed, although the same flaw would allow it.

## 4. Impact

SQL injection is worse than one admin login, because the attacker speaks to the database directly. Through the same hole they could:

- **log in as any user**, not only the admin;
- **read the whole database:** emails, password hashes, every customer's orders;
- **change or delete data.**

This is why SQL injection is high severity: it can expose and damage all data on the server, while XSS stays in one user's browser.

## 5. Remediation

**Root cause:** the query is built by pasting user input into a text string.

Vulnerable code (`routes/login.ts`):

```ts
models.sequelize.query(
  `SELECT * FROM Users WHERE email = '${req.body.email || ''}' AND password = '${security.hash(req.body.password || '')}' AND deletedAt IS NULL`,
  { model: UserModel, plain: true }
)
```

**Fix:** use a parameterized query. The input is passed separately, so the database always treats it as a value, never as part of the command. Not applied to the lab.

```ts
models.sequelize.query(
  'SELECT * FROM Users WHERE email = ? AND password = ? AND deletedAt IS NULL',
  { replacements: [req.body.email, security.hash(req.body.password)], model: UserModel, plain: true }
)
```

Removing quotes from the input is not a reliable fix: attackers have many ways around a blocklist. Parameterized queries remove the problem instead of patching its symptoms.

**Defense in depth:**

- an ORM or query builder so queries are parameterized by default;
- the database account used by the app has only the rights it needs;
- a short, generic error message to the user, details only in the server log.

**How to verify the fix:**

- `' OR 1=1;--` in the email field returns "invalid email or password", not a login;
- a single quote no longer causes a server error;
- normal login still works;
- automated tests cover both the attack and the normal case;
- code review looks for other queries built from strings.

**Detection (SOC view):**

- the login data travels in the request body, which access logs do not record, so the payload itself is usually invisible there; the application or a web firewall must log it;
- the server error from a single quote (a `500` or an SQL error on the login endpoint) is the probe; log and alert on SQL errors caused by user input and on 5xx responses at login;
- where the application does log the input, watch for `'`, `OR`, `--`, `;` or `UNION` in login fields;
- a web application firewall catches common injection patterns, as one layer, not the only one;
- alert on a successful administrator login from an address, country or device not seen before, and on any login right after a burst of 5xx or failures from the same address;
- log every administrator login with time and source, and review the list of administrator accounts regularly.

## Takeaways

- A single quote is a quick test for SQL injection.
- The fix is about *how* input reaches the query (as a parameter), not about filtering the input.
- XSS targets the user; SQL injection targets the server and its database.

## References

- [OWASP SQL Injection Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html)
- [OWASP Query Parameterization Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Query_Parameterization_Cheat_Sheet.html)
