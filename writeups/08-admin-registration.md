# Admin Registration

[Русская версия](08-admin-registration.ru.md)

**Lab:** OWASP Juice Shop 20.5.0, local · **Class:** Mass assignment / improper input validation, [CWE-915](https://cwe.mitre.org/data/definitions/915.html), [CWE-269](https://cwe.mitre.org/data/definitions/269.html) · **Difficulty:** 3/6 · **Solved:** 2026-12-19

## Summary

The registration endpoint builds the new user from the whole request body. The sign-up form never shows a `role` field, but if the request includes `role: admin`, the server trusts it and creates an administrator account.

## 1. Reconnaissance

Registered a normal account and watched the request in the browser's Network tab. The registration is:

```
POST /api/Users
{ "email", "password", "passwordRepeat", "securityQuestion", "securityAnswer" }
```

There is no `role` field in the form. The question is whether the server would accept one if it were added by hand.

## 2. Finding the vulnerability

**Hypothesis:** the server creates the user from whatever fields are sent, not from a fixed allowlist.

Resent the same registration from the browser console with one extra field, `role: "admin"`, and a fresh email.

## 3. Safe proof of concept

In the Chrome console (after allowing paste), with a new email:

```js
fetch('/api/Users/', {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({
    email: 'admin2@test.local', password: '123456', passwordRepeat: '123456',
    securityQuestion: { id: 1 }, securityAnswer: 'x',
    role: 'admin'
  })
}).then(r => r.json()).then(d => console.log('role:', d.data.role))
```

The response was `201 Created` and `role: admin`. A self-created administrator account, with no admin involved. The test stopped at creating the account.

## 4. Impact

Anyone can make themselves a full administrator. From the admin role an attacker can steal customer data and orders, change prices or balances, and delete products or replace content. It needs no existing account and no other vulnerability — one extra field in a public request.

## 5. Remediation

**Root cause:** the endpoint passes the whole request body into the user model, so a client-supplied `role` is accepted. This is mass assignment.

**Fix:** the server must ignore or reject an incoming `role` on registration. Use an explicit allowlist (a DTO with only the permitted fields), and set the admin role only on the server through separate, protected procedures.

Sketch, not applied to the lab:

```ts
// take only the allowed fields; never spread req.body
const { email, password, passwordRepeat, securityQuestion, securityAnswer } = req.body
const user = await UserModel.create({ email, password, /* ... */, role: 'customer' })  // role fixed on the server
```

**Defense in depth:**

- never build a model directly from `req.body`; map fields explicitly;
- keep role changes behind an admin-only, authenticated endpoint;
- the same check on every create/update endpoint, not only registration.

**How to verify the fix:**

- registering with `role: admin` creates a normal customer, not an admin;
- normal registration still works;
- automated tests send extra fields (`role`, `isAdmin`, `id`) and confirm they are ignored;
- code review looks for other endpoints that pass `req.body` straight into a model.

**Detection (SOC view):**

- log registrations and alert on any that carry unexpected fields such as `role`;
- alert when a new account appears with an elevated role;
- review the list of admin accounts regularly against the ones that should exist.

## Takeaways

- The form shows some fields; the server may accept many more. Trust only what the server validates.
- Mass assignment needs no complex exploit — one extra field in a normal request.
- The fix is an allowlist of fields plus server-side role assignment, not client input.

## References

- [OWASP Mass Assignment Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Mass_Assignment_Cheat_Sheet.html)
- [OWASP Top 10: Broken Access Control](https://owasp.org/Top10/A01_2021-Broken_Access_Control/)
