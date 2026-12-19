# Password Strength

[Русская версия](05-password-strength.ru.md)

**Lab:** OWASP Juice Shop 20.5.0, local · **Class:** Weak password + no brute-force protection, [CWE-521](https://cwe.mitre.org/data/definitions/521.html), [CWE-307](https://cwe.mitre.org/data/definitions/307.html) · **Difficulty:** 2/6 · **Solved:** 2026-12-19

## Summary

The administrator uses the weak password `admin123`, and the login endpoint has no rate limiting. The account can be taken over by guessing, with no exploit at all.

## 1. Reconnaissance

The admin email is already known from the Login Admin task: `admin@juice-sh.op`. A normal wrong login just returns an error, so there is nothing stopping repeated attempts. That is the first thing to check for an authentication attack: does the form push back after several failures?

## 2. Finding the vulnerability

**Hypothesis:** the admin password is weak enough to guess, and nothing limits the number of tries.

Tried the most common passwords for the admin email, by hand:

```
admin, password, 123456, admin123
```

`admin123` worked. No delay, no lockout, no captcha appeared between attempts. In a real attack a tool would try thousands of passwords from a list (a brute-force / password-spraying attack); here four guesses were enough.

## 3. Safe proof of concept

Logged in as **admin@juice-sh.op** with the password `admin123`, through the normal login form. One correct guess, no automated tool, nothing changed on the account.

This differs from the SQL injection in write-up 3: there the password check was bypassed, here the real password was simply guessed because it was weak and tries were unlimited.

## 4. Impact

An attacker gets the full administrator account: all orders, all customer data, and admin functions. Because the login has no limit on attempts, even a less obvious password could be found by an automated tool over time. The same weak-password problem on any normal customer account is the usual target of password-spraying.

## 5. Remediation

Two problems, two fixes.

**1. Weak password — enforce a password policy.**

- require length and complexity on registration and password change;
- check new passwords against a list of known-breached and common passwords;
- force a change of the default admin password before go-live.

**2. No brute-force protection — limit attempts.**

The login endpoint has no rate limit (the project applies `express-rate-limit` only to a few routes such as password reset, not to login). Sketch, not applied to the lab:

```ts
import { rateLimit } from 'express-rate-limit'

app.post('/rest/user/login',
  rateLimit({ windowMs: 15 * 60 * 1000, max: 5 }),   // 5 tries per 15 min per source
  login()
)
```

- add a temporary lockout or a growing delay after several failures;
- add MFA, so a known password alone is not enough;
- keep the same error for wrong email and wrong password, so the form does not reveal which part was wrong.

**How to verify the fix:**

- `admin123` is rejected as too weak when set;
- after a few failed logins the endpoint returns `429 Too Many Requests`;
- a normal user can still log in;
- automated tests cover both the weak password and the rate limit.

**Detection (SOC view):**

- log every failed login with time and source address;
- alert on many failures for one account, or a few failures across many accounts (password spraying);
- alert on a successful login right after a burst of failures;
- this is the same idea as `fail2ban` on a server: watch the failures, then block the source.

## What I learned

- An authentication attack starts with a simple question: does the form limit attempts?
- A weak password and missing rate limiting are two separate fixes; one without the other is not enough.
- This is detection-friendly: unlike the quiet SQL injection, brute force leaves a clear trail of failed logins to alert on.

## References

- [OWASP Authentication Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html)
- [OWASP Credential Stuffing Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Credential_Stuffing_Prevention_Cheat_Sheet.html)
