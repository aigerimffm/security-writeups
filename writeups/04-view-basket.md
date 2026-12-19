# View Basket

[Русская версия](04-view-basket.ru.md)

**Lab:** OWASP Juice Shop 20.5.0, local · **Class:** Broken Access Control / IDOR, [CWE-639](https://cwe.mitre.org/data/definitions/639.html) · **Difficulty:** 2/6 · **Solved:** 2026-12-19

## Summary

The shop returns a basket by its number and does not check who the basket belongs to. By changing the stored basket number, a logged-in user sees another customer's basket.

## 1. Reconnaissance

After logging in as a normal customer and adding a product, the basket number is stored in the browser, in **Session Storage** under the key `bid`. In this run it was `6`.

A number that identifies someone's data, stored on the client where the user can edit it, is worth testing: can it be changed to point at another person's data?

## 2. Finding the vulnerability

**Hypothesis:** the server returns the basket purely by its number, without checking the owner.

Changed `bid` from `6` to `1` in Session Storage and reloaded the basket.

**Result:** the basket showed different products, belonging to basket number 1. The server did not refuse. This is an Insecure Direct Object Reference: the object (basket) is addressed by a direct number, with no access check.

## 3. Safe proof of concept

Logged in as an ordinary user, with only the basket number changed:

```
GET /rest/basket/1
```

The response contained another basket's products. Read-only, one basket, nothing changed. Other numbers were not tried.

## 4. Impact

Any logged-in customer can read other customers' baskets by trying numbers in order. That is a privacy breach: it shows what and how much other people buy. As the user noted, the same weakness can also allow changing another person's basket, not only viewing it. Checking a few numbers is enough to confirm the pattern; an attacker could script it across all of them.

## 5. Remediation

**Root cause:** the server trusts the basket number sent by the client and does not compare it to the logged-in user.

Vulnerable code (`routes/basket.ts`):

```ts
const id = req.params.id
const basket = await BasketModel.findOne({ where: { id }, include: [/* products */] })
```

**Fix:** find the basket by the logged-in user, or check that the requested basket belongs to them. Not applied to the lab.

```ts
const userId = req.user.id            // taken from the verified session, not from the client
const basket = await BasketModel.findOne({ where: { id: req.params.id, UserId: userId }, include: [/* products */] })
if (!basket) return res.status(404).json({ error: 'Not found' })
```

The owner must come from the server-side session, never from a value the client can edit.

**Defense in depth:**

- the same ownership check on every basket action: view, add, remove, checkout;
- one shared access-control helper, so no single endpoint is forgotten;
- random, hard-to-guess identifiers reduce the damage but are not a substitute for the check.

**How to verify the fix:**

- requesting another user's basket number returns `404` or `403`, not their data;
- the user's own basket still works;
- the same check holds for changing the basket, not only viewing it;
- automated tests cover access by a different user;
- code review looks for other endpoints that take an id straight from the request.

**Detection (SOC view):**

- log which account requested which basket; a request for a basket number that does not belong to the session user is the signal;
- alert on one address or session requesting many different `/rest/basket/<number>` values in a short time (number enumeration); a candidate rule for [weblog-detector](https://github.com/aigerimffm/weblog-detector);
- return `403` for a foreign basket and count those answers: a rising count of 403 on one endpoint points to someone trying numbers;
- the same pattern applies to other objects addressed by id (orders, profiles);
- limit: a single request for one foreign basket looks like a normal request, so the server-side ownership check is the real defense, and logging only helps find the attempts.

## Takeaways

- An id stored on the client is a prompt to test for IDOR.
- The fix is a server-side ownership check tied to the session, not a harder-to-guess number.
- This is the same class as write-up 1, from the other side: there a public file, here a direct object reference.

## References

- [OWASP Access Control Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Access_Control_Cheat_Sheet.html)
- [OWASP Insecure Direct Object Reference Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Insecure_Direct_Object_Reference_Prevention_Cheat_Sheet.html)
