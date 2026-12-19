# DOM XSS

[Русская версия](02-dom-xss.ru.md)

**Lab:** OWASP Juice Shop 20.5.0, local · **Class:** Cross-site scripting, [CWE-79](https://cwe.mitre.org/data/definitions/79.html) · **Difficulty:** 1/6 · **Solved:** 2026-12-19

## Summary

The shop search puts the user's text on the page as HTML instead of plain text. An attacker can place code in a link, and it runs in the browser of anyone who opens that link.

## 1. Reconnaissance

Searching for `apple` changed the address:

```
http://localhost:3000/#/search?q=apple
```

Two observations:

- The search text is in the address, so a search can be sent to someone as a link.
- It comes after `#`. The browser does not send that part to the server when it loads the page, so the page code itself reads the text. This points to DOM XSS.

The same word also appears on the page, in the line **Search Results - apple**.

## 2. Finding the vulnerability

**Hypothesis:** the page inserts the search text as HTML.

Test with harmless markup:

```html
<h1>apple</h1>
```

In the **Search Results** line the word became a large heading, without the brackets. The page treated the input as markup.

**Easy to get wrong:** the search box and the address still show `<h1>` with brackets, because that is simply what was typed. Only the place where the page outputs the text matters.

## 3. Safe proof of concept

The string given in the task, entered in the search box:

```html
<iframe src="javascript:alert(`xss`)">
```

A message box with the text `xss` appeared, so the browser ran code from the search text. The check stopped there: the code reads nothing, changes nothing, and sends nothing.

## 4. Impact

If a signed-in customer opens the attacker's link, the code runs as part of the real shop page. It could:

- **replace page content:** for example, show a fake login or payment form on the real site;
- **steal the session:** the shop keeps the login token in `localStorage`, where any script on the page can read it;
- **act as the customer:** for example, change the basket.

The attack affects the victim's browser and account. It does not by itself give access to the shop's database. The risk grows if the link is opened by an administrator, because the code gets that person's permissions.

## 5. Remediation

**Root cause:** Angular cleans dangerous HTML by default, but the code turns this protection off for the search text.

Vulnerable code (`search-result.component.ts` and its template):

```ts
this.searchValue = this.sanitizer.bypassSecurityTrustHtml(queryParam)
```

```html
<span id="searchValue" [innerHTML]="searchValue"></span>
```

**Fix:** output the search text as text. Not applied to the lab.

```ts
this.searchValue = queryParam
```

```html
<span id="searchValue">{{ searchValue }}</span>
```

The type of `searchValue` changes from `SafeHtml` to `string`.

**Extra protection:**

- a Content Security Policy that blocks inline scripts; the lab does not send this header;
- keep the session token in an `HttpOnly` cookie, so scripts cannot read it. This also requires CSRF protection.

Blocking the word `iframe` is not a fix: there are many other ways to run code in HTML.

**How to verify the fix:**

- searching for `<h1>apple</h1>` shows the brackets as text;
- the PoC string is shown as text and no message box appears;
- an automated test checks both cases;
- code review looks for other uses of `bypassSecurityTrustHtml`.

**Detection (SOC view):**

- the part of the address after `#` is never sent to the server, so the access log of the page itself does not show the payload;
- the request the page then makes to the search API does carry it (`q=`), so a log scanner can alert on `<script`, `<iframe`, `javascript:` and `on...=` handlers in query parameters (rule `XSS` in [weblog-detector](https://github.com/aigerimffm/weblog-detector));
- set a Content-Security-Policy with a violation report address: blocked inline scripts then arrive as reports and show real attempts;
- limit: an attacker can avoid the obvious words with encodings, so these alerts are leads, and the fix (output as text, CSP) is what actually protects.

## Takeaways

- Look at where the page outputs the input, not at the input field.
- Harmless markup is enough to test the hypothesis before running any script.
- Turning off a framework's built-in protection needs a strong reason.

## References

- [OWASP DOM based XSS Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/DOM_based_XSS_Prevention_Cheat_Sheet.html)
- [OWASP Content Security Policy Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html)
