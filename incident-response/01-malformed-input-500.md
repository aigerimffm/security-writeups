# Incident report: malformed requests break an API (found by an outside-in test)

[Русская версия](01-malformed-input-500.ru.md)

> A real incident in a production environment, written up with product names and internal details removed. No customer data was reported lost. Dates are 2026.

| | |
|---|---|
| **Severity** | Medium: availability and data-integrity weaknesses; no confirmed data exposure |
| **Class** | Improper input validation ([CWE-20](https://cwe.mitre.org/data/definitions/20.html)), improper handling of exceptional conditions ([CWE-755](https://cwe.mitre.org/data/definitions/755.html)), uncontrolled resource use ([CWE-400](https://cwe.mitre.org/data/definitions/400.html)) |
| **Detected** | 16 December, 19:17 (server time), by a black-box test of the public demo |
| **Fixed** | 17 December (next day), then re-verified |
| **Affected** | the API of an education product; the same flaw then found in a second product |
| **Status** | Closed; two deployment rules added |

## 1. Summary

During a black-box test of a product demo, run from outside as an ordinary visitor with no access to the code or the server, a malformed request to the state-saving endpoint returned an **HTTP 500**. It was treated as a class of bug, not a single bug: the same endpoint broke on several kinds of bad input, and a second product in the same environment had the same problems. Within a day both servers rejected bad input cleanly, every other product was checked, and "test bad input before every release" became a mandatory rule.

## 2. How it was found

By a test of the finished demo, run from outside as an anonymous visitor would, **after** the code was already released. The release process itself did not find it. That is the first finding of this report: the pre-release checks only used **valid** input, so the requests that break the server were never sent before release.

## 3. Timeline

| When | Event |
|---|---|
| 16 Dec, 19:17 | An outside-in test of the demo gets a 500 from a POST to the state endpoint. |
| 17 Dec | Reproduced: invalid JSON, a `null` body, broken UTF-8 and `null` inside a list all return 500; a corrupt cookie returns 500 on **every** request; a body over 8 MB drops the connection; wrongly shaped data is written to the database. |
| 17 Dec | Fix 1 released (input parsed safely, size limit, data shape checked **before** writing). |
| 17 Dec | Fix 2: only finite numbers accepted (`1e400` no longer stored as `null`), field types enforced, a 30-second read timeout (an unfinished body now gets 408 instead of holding the connection for up to 5 minutes). |
| 17 Dec | Second product checked: same flaw class (null body, corrupt cookie, oversize request, bad data written). Fixed; the fix was replaced about 30 seconds later by a parallel change that did the same job. |
| 17 Dec | Remaining services reviewed (a lead form, a Telegram bot, a third product). The form and the bot had the same weakness and were fixed. |
| 17 Dec | Two rules added to the deployment document (see section 8). |

## 4. What exactly broke

| Input | Before | After |
|---|---|---|
| Invalid JSON, empty body, `null`, array or number instead of an object | 500 | 400 |
| Broken UTF-8 | 500 | 400 |
| `null` or wrong types inside lists and fields, `NaN`, `1e400`, deep nesting | 500, or garbage saved | 400, nothing saved |
| Corrupt cookie (including one set by a sibling subdomain) | 500 on **all** that user's requests | ignored, request treated as signed out (401) |
| Body larger than the limit | connection dropped | 413 with a response |
| Declared length larger than what was sent | connection held up to 5 min | 408 after a short timeout |

## 5. Root cause

1. **Input was trusted at the boundary.** The code assumed the body was a valid object of the right shape and parsed it without guarding errors.
2. **Data shape was not checked before the database write**, so bad data could be stored and break later reads.
3. **No handling of exceptional conditions:** one unexpected value turned into an unhandled exception and a 500.
4. **No limits or timeouts** on body size and read time (CWE-400).
5. **Cookie parsing was not guarded**, and a cookie from another subdomain of the same parent domain was enough to trigger it.
6. **Process:** testing used valid input only.

## 6. Impact

- **Availability:** a single bad cookie could lock one user out of every request until it was cleared; oversized or never-finished requests tied up server connections.
- **Integrity:** wrongly typed data could be written into stored progress. After the fix, every record in the production databases was re-checked against the new rules and all were valid, so there is **no evidence of corrupted production data**.
- **Confidentiality:** access checks were run after the fix (one user reading or changing another's data, wrong roles, no login, forged cookie): 56 checks on the first product and 29 on the second, **0 leaks**.
- **Not established:** whether anyone else triggered the bug earlier. A search of past logs for 500s on that endpoint was not recorded. That is a gap, and one a log scanner can close (section 9).

## 7. Response

1. **Contain / fix** (same day as the reproduction): the server rejects invalid input with 4xx, never 5xx, and validates shape before any write.
2. **Verify on a copy, not the live database:** a throwaway container with an empty database. 27 kinds of bad input on the first product, 27 to 40 kinds on the second, and the web form was tested the same way. Expected: only 400/401/403/404/413/422/408; **no 500, no dropped connection, data unchanged, normal writes still work**.
3. **Confirm the test is real:** on the old code the same inputs reproduced the errors; on the new code they were rejected. A test that cannot fail proves nothing.
4. **A rollback to the previous version** was recorded for the release, in case the fix misbehaved.
5. **Check everything else** that takes requests from the internet, not just the product where the bug was reported.

## 8. Lessons and what changed

- **Rule 1 (mandatory before any release that takes requests from the internet):** run a fixed set of bad inputs on a copy: invalid JSON and UTF-8, empty body, wrong types, `null`/`NaN`/huge numbers/deep nesting, oversize body, declared length longer than sent, broken cookie or token, no login, wrong role. Allowed answers: 400/401/403/413/422. Record the result in the change log; no record, no release.
- **Rule 2 (mandatory for APIs with user data):** "can a user see someone else's data?" checks with two users and different roles; expect 403/404 and no foreign fields.
- **Fix the class, not the instance:** one finding led to checking every product and finding the same bug twice more.
- **Two parallel fixes collided** in the second product. One person (or session) should own a release.
- **Honest limit:** these tests check robustness against malformed input, not against a clever attacker. They do not replace a security review.

## 9. Follow-ups for the detection tool

Mapped to [weblog-detector](https://github.com/aigerimffm/weblog-detector):

- A rule for **5xx responses on POST** from one address in a short window: the first signal here was exactly a 500 caused by a probe.
- A rule for **repeated 408/413** (slow or oversized bodies from one address).
- A scan mode for **looking back through past logs** for these patterns after a finding, to answer "did anyone else hit this before?".

## 10. References

- [OWASP Input Validation Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Input_Validation_Cheat_Sheet.html)
- [OWASP Error Handling Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Error_Handling_Cheat_Sheet.html)
- [NIST SP 800-61 Rev. 3: Incident Response Recommendations](https://csrc.nist.gov/pubs/sp/800/61/r3/final)
