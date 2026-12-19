# Database Schema

[Русская версия](07-database-schema.ru.md)

**Lab:** OWASP Juice Shop 20.5.0, local · **Class:** SQL injection (UNION-based), [CWE-89](https://cwe.mitre.org/data/definitions/89.html) · **Difficulty:** 3/6 · **Solved:** 2026-12-19

## Summary

The product search puts the query straight into an SQL statement. A UNION injection turns the search into a tool that returns rows from any table, and here it dumps the whole database schema without logging in.

## 1. Reconnaissance

The product search is a `GET` request:

```
/rest/products/search?q=apple
```

The search returns rows (products), which makes it a good target for UNION injection: if a second SELECT can be attached to it, its rows come back in the same response.

## 2. Finding the vulnerability

**Hypothesis:** the search text goes into the SQL query unescaped.

A single quote confirmed it:

```
/rest/products/search?q=test'
```

The response was an SQL error, not an empty list, so the input reaches the query.

This is the same flaw class as write-up 3 (Login Admin), but used differently. There the injection bypassed the password check to log in. Here the query *returns data*, so instead of bypassing a check, a second query is attached and data is read out.

## 3. Safe proof of concept

**Find the column count.** UNION needs the same number of columns on both sides. Increasing the count until the error stops showed this version uses **10** columns:

```
/rest/products/search?q=qwert')) UNION SELECT 1,2,3,4,5,6,7,8,9,10 FROM sqlite_master--
```

**Dump the schema.** Replacing the first value with `sql` returns the definition of every table from SQLite's internal `sqlite_master`:

```
/rest/products/search?q=qwert')) UNION SELECT sql,2,3,4,5,6,7,8,9,10 FROM sqlite_master--
```

The test stopped at the schema. The row data was not read, although the same technique would allow it.

## 4. Impact

The response reveals the full structure of the database — 22 tables, grouped by what they hold:

- **Users and access:** Users, Passkeys, SecurityQuestions, SecurityAnswers, PrivacyRequests
- **Payment and address data:** Cards, Addresses, Wallets
- **Catalog, basket and orders:** Products, Quantities, Baskets, BasketItems, Deliveries, Recycles
- **Content and activity:** Challenges, Hints, Complaints, Feedbacks, Memories, Captchas

The exact columns are the dangerous part (all confirmed in the dump):

- `Users`: `username`, `email`, `password`, `role`, `deluxeToken`, `totpSecret`, `lastLoginIp`, `profileImage`;
- `Cards`: `fullName`, `cardNum`, `expMonth`, `expYear`, with a foreign key to `Users`;
- `Wallets`: `balance`, with a foreign key to `Users`;
- `Passkeys`: `credentialID`, `publicKey`, `counter`;
- `SecurityAnswers`: links each user to their security-question answers.

Why leaking the structure is so damaging:

- **Targeting:** it is immediately clear where credentials, secrets/tokens, bank cards, balances and addresses live, so no guessing is needed.
- **Cost of a breach:** the `UserId` foreign keys show how deeply compromising one account pulls in finances and personal data.
- **Easier next step:** knowing the exact column names (`password`, `totpSecret`, `deluxeToken`, `cardNum`) makes it simple to build the next query and pull the data itself.

## 5. Remediation

**Root cause:** the query is built by pasting the search text into a string, exactly as in write-up 3.

Vulnerable code (`routes/search.ts`):

```ts
models.sequelize.query(
  `SELECT * FROM Products WHERE ((name LIKE '%${criteria}%' OR description LIKE '%${criteria}%') AND deletedAt IS NULL) ORDER BY name`
)
```

Note: the code caps the input at 200 characters. That is not a fix — the schema dump fits well under 200. Length limits are not a defense against injection.

**Fix:** use a parameterized query, so the input is always data. Not applied to the lab.

```ts
models.sequelize.query(
  'SELECT * FROM Products WHERE ((name LIKE :q OR description LIKE :q) AND deletedAt IS NULL) ORDER BY name',
  { replacements: { q: `%${criteria}%` } }
)
```

**Defense in depth:**

- the database account used by the app has only the rights it needs (no access to unrelated tables);
- a short, generic error to the user; the SQL error text stays in the server log;
- store secrets (`password`, `totpSecret`) hashed/encrypted, so a dump is less useful.

**How to verify the fix:**

- the UNION payload returns a normal (empty) search result, not table definitions;
- a single quote no longer causes an SQL error;
- normal search still works;
- automated tests cover the injection and the normal case;
- code review looks for other string-built queries (the same file also builds one from `sqlite_master`).

**Detection (SOC view):**

- log and alert on SQL errors triggered by user input;
- watch search input for `UNION`, `SELECT`, `sqlite_master`, `--` and stacked quotes;
- a web application firewall catches common UNION patterns, as one layer only.

## Takeaways

- UNION injection reads data out; the login injection bypassed a check. Same flaw, different use.
- The real power of the attack is the column names: they are the map an attacker uses next.
- A length limit (200 chars here) looks like protection but is not.

## References

- [OWASP SQL Injection Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html)
- [OWASP Query Parameterization Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Query_Parameterization_Cheat_Sheet.html)
