# Exposed Metrics

[Русская версия](06-exposed-metrics.ru.md)

**Lab:** OWASP Juice Shop 20.5.0, local · **Class:** Security misconfiguration / Information exposure, [CWE-200](https://cwe.mitre.org/data/definitions/200.html), [CWE-16](https://cwe.mitre.org/data/definitions/16.html) · **Difficulty:** 1/6 · **Solved:** 2026-12-19

## Summary

A monitoring endpoint, `/metrics`, is open to anyone with no login. It is meant to be read only by the internal monitoring system, but it hands internal operational data to any visitor.

## 1. Reconnaissance

The task hints at an endpoint "scraped by a popular monitoring system". That system is Prometheus, and its endpoint is almost always named `/metrics`. This is a known default path, so it is worth trying directly.

## 2. Finding the vulnerability

**Hypothesis:** the metrics endpoint is reachable without authentication.

Opening `/metrics` returned many lines of counters and numbers, not a normal shop page. No login was asked. An internal endpoint is served to the public: a security misconfiguration.

## 3. Safe proof of concept

One read-only request, no session:

```bash
curl http://localhost:3000/metrics
```

The response (~25 KB) includes, among others:

```
http_requests_count{...}          # request counts by status code
file_uploads_count{...}           # uploads by file type
process_resident_memory_bytes ... # memory use
nodejs_version_info{...}          # exact runtime version
juiceshop_orders_placed_total ... # number of orders placed
juiceshop_users_registered_total  # number of registered users
juiceshop_wallet_balance_total    # total balance of all users' wallets
```

Reading the page is the whole proof. Nothing was changed.

## 4. Impact

The leak is both technical and business data.

Technical, useful for an attacker's reconnaissance:

- the **exact software and runtime version**, which can be matched against known vulnerabilities;
- **traffic and error rates**, which reveal load and when the service is weak.

Business data, sensitive on its own:

- **total money held in all users' wallets** (`juiceshop_wallet_balance_total`);
- **number of registered users and orders placed.**

These are figures a company would not publish: a competitor could estimate its size and revenue, and the wallet total shows how much money sits in the system. And if `/metrics` was left open, other internal endpoints may be open too.

## 5. Remediation

**Root cause:** the endpoint is served to everyone, with no restriction on who may read it.

Vulnerable code (`server.ts`):

```ts
app.get('/metrics', utils.asyncHandler(metrics.serveMetrics()))
```

**Fix:** let only the monitoring system reach it. Options, not applied to the lab:

- bind the metrics endpoint to an internal interface or port that is not published to the internet;
- or require authentication (a token the monitoring system sends);
- or restrict by source address at the reverse proxy, so only the monitoring host is allowed.

Sketch with an allowlist check:

```ts
app.get('/metrics', allowOnlyMonitoring(), utils.asyncHandler(metrics.serveMetrics()))
```

**How to verify the fix:**

- `/metrics` from an outside address returns `401`, `403`, or `404`;
- the monitoring system can still read it;
- a quick scan finds no other internal endpoints open (`/debug`, `/status`, admin tools).

**Detection (SOC view):**

- log and alert on outside requests to `/metrics` and other internal paths;
- treat repeated requests to known default paths as scanning;
- keep an inventory of which endpoints should be internal, and check it does not drift.

## What I learned

- Default paths like `/metrics` are worth checking directly; attackers try them first.
- Information disclosure is low severity alone but is the first step of an attack and a sign of wider misconfiguration.
- Monitoring is good; exposing the monitoring data is not. Keep it internal.

## References

- [OWASP Top 10: Security Misconfiguration](https://owasp.org/Top10/A05_2021-Security_Misconfiguration/)
- [Prometheus: securing endpoints](https://prometheus.io/docs/operating/security/)
