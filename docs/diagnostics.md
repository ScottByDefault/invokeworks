# Infrastructure diagnostics expansion

Implemented against clean local `main` at `270b725`. No pre-existing local diagnostics
refactor or alternate local branch was present. Site Audit remains the flagship.

## Catalog, schemas, and manual LiveAuth registrations

Manually register, publish, and activate exactly these additions:

| Tool                  | Exact title           | Sats/call | Input                                              |
| --------------------- | --------------------- | --------: | -------------------------------------------------- |
| email_domain_audit    | Email Domain Audit    |         5 | `{ "domain": "example.com" }`                      |
| dns_propagation_check | DNS Propagation Check |         3 | `{ "hostname": "example.com", "recordType": "A" }` |
| redirect_trace        | Redirect Trace        |         2 | `{ "url": "http://example.com" }`                  |
| robots_inspect        | Robots Inspect        |         2 | `{ "target": "https://example.com" }`              |
| headers_audit         | Headers Audit         |         2 | `{ "url": "https://example.com" }`                 |
| uptime_check          | Uptime Check          |         2 | `{ "url": "https://example.com" }`                 |

Existing registrations remain unchanged: site_audit 5, http_inspect 2,
tls_inspect 2, dns_lookup 1. No production registrations were modified.

Inputs use Zod with inferred TypeScript types. Domain/hostname: trimmed DNS names,
1–253 characters, no URLs, IP literals, or known local suffixes. DNS recordType
accepts A (default), AAAA, CNAME, MX, TXT, NS, SOA. URL inputs require HTTP(S), at
most 2048 characters, without credentials or known private/local literals.
Robots target reuses Site Audit's hostname-or-URL schema. DNS-resolved private
addresses are rejected during execution before web connections.

## Structured results

- Email: domain, mx/spf/dmarc query status and records, dkim discovery status and
  per-selector records, issues, score. DKIM status is discovered or unknown.
- Propagation: hostname, recordType, resolvers (name/address/status/answers),
  consistent, issues. Status is ok, empty, nxdomain, or failure. Answers are sorted,
  deduplicated canonical JSON strings; DNS names and IPs are normalized and TXT
  chunks joined without changing case. Unanimous empty/NXDOMAIN observations can
  be consistent; any resolver failure makes consistent false.
- Redirects: initialUrl, finalUrl, hops with source URL/status, terminal status,
  schemeTransitions, issues. On failure finalUrl is the last attempted destination;
  status can be null and completed hops are retained.
- Robots: url, status, groups with userAgents/allow/disallow/crawlDelay, sitemaps,
  issues. Empty Disallow and repeated directives are preserved.
- Headers: final url, status, evaluatedHeaders, issues, score. The existing six
  header objects retain present/value/applicable; frameAncestors, coop, and corp
  contain observed values or null.
- Uptime: reachable, status, elapsedMs, finalUrl, tlsValid,
  certificateDaysRemaining, issues. Reachable means an HTTP response was received,
  even for an error status. TLS null means not checked/not applicable.

## Reuse and compatibility

- Extracted the existing security-header evaluator into security-headers.ts.
  Site Audit calls it with the same inputs and retains its output, findings,
  ordering, and scoring. Its implementation was not recreated.
- Extended the existing HTTP implementation with opt-in bounded text capture,
  redirect diagnostics, and no-follow mode. Existing HTTP results do not acquire
  body content. Diagnostics use the same pinning and transport protections.
- Email and propagation reuse createDnsLookup and DnsBackend. New DNS queries use
  bounded Node resolvers (3-second timeout, one try); propagation uses only three
  fixed public resolver addresses. DNS observations do not connect to returned MX,
  TXT, or address destinations. Email-only domains need not have A/AAAA records.
- Uptime reuses the existing verified TLS inspector on the final HTTPS endpoint.
- Server, LiveAuth adapter, backend, and SDK code are untouched. The registry flows
  through the existing validate → charge → execute boundary.

## Issue codes and scoring

Findings use `{ severity: "info" | "warning" | "critical", code, message }`.

| Area                      | Codes                                                                                                                                                                                                                                                               |
| ------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Email                     | dns_lookup_failed, missing_mx, missing_spf, duplicate_spf, missing_dmarc, duplicate_dmarc, dmarc_monitoring_only, dkim_discovery_limited                                                                                                                            |
| Propagation               | resolver_sample_only, dns_failure, dns_nxdomain, dns_empty, inconsistent_answers                                                                                                                                                                                    |
| HTTP / redirects / uptime | http_failed, timeout, tls_failed, unsafe_destination, redirect_loop, excessive_redirects, redirect_missing_location, invalid_redirect_target, https_downgrade, cross_host_redirect, http_error_status, tls_certificate_expiring                                     |
| Robots                    | robots_invalid_line, robots_ungrouped_rule, robots_invalid_crawl_delay, robots_redirect_not_followed, robots_missing, robots_http_status, robots_unexpected_content_type                                                                                            |
| Headers                   | http_not_https, missing_hsts, missing_csp, missing_x_content_type_options, missing_frame_protection, missing_referrer_policy, missing_permissions_policy, invalid_hsts, invalid_nosniff, invalid_frame_options, invalid_coop, invalid_corp, invalid_referrer_policy |

Email and headers reuse the existing score: max(0, 100 − 25 × critical findings
− 5 × warning findings). Informational findings do not deduct points. This is an
informational heuristic, not a certification. Existing Site Audit issue codes
and score behavior are preserved.

## Safety and limitations

Web/TLS connections retain public-address rejection, mixed-address rejection,
DNS pinning against rebinding, redirect validation, certificate verification,
10-second transport timeouts, a five-redirect ceiling, 256 KiB body ceiling, and
sensitive response-header filtering. No new insecure TLS mode is introduced.
The inherited host-resolution step is outside the HTTP transport timer, so there
is no new total end-to-end deadline guarantee. Tests cover pre-charge invalid
schemas and sanitized accepted execution failures with receipts. DNS discovery
failures and web diagnostics may return partial structured observations.

DKIM probes only default/google/selector1/selector2; undiscovered does not mean
absent. No signing test, organizational-domain DMARC fallback, recursive SPF
expansion, or SMTP delivery test is included. DNS consistency is only a sample,
not worldwide certainty. Robots fetches only origin /robots.txt and deliberately
does not follow redirects or fetch sitemaps. Robots directives are not access
control. Header checks do not fully interpret CSP or Permissions-Policy. Uptime
uses a separate final-endpoint TLS connection; it is a point-in-time observation.

Intentionally excluded: monitoring, scheduling, alerting, persistence, uptime
history, paid APIs, production calls, production smoke tests, sats spending,
LiveAuth production edits, deployment, publishing, commits, and pushes.

## Tests and validation

Added 40 deterministic tests covering metadata, schemas, DNS success/failure and
normalization, conservative DKIM, redirect loops/limits/unsafe targets/downgrades,
robots parsing and bounded reads, header checks and sensitive data, HTTP status,
TLS expiry, a fake-timer timeout, and DNS rebinding. Expanded MCP integration
coverage by seven cases to include all six new billed/sanitized failures plus
new-tool discovery and invalid input rejection. The SDK/backend is mocked, with
only local loopback HTTP used by integration tests.

- pnpm test: 129 passed across 8 files.
- pnpm typecheck: passed; Astro reported zero errors/warnings/hints.
- pnpm build: passed; 15 static pages including all 10 tool pages.
- pnpm test:integration: 20 passed.
- git diff --check: passed.

The 35 Site Audit tests pass; only their catalog expectation was expanded.
Build emitted dependency annotation and Node experimental SQLite warnings;
integration emitted the existing SDK JSON notification-mode notices.

## Website and documentation

Registry-driven cards and detail pages now include all six additions with exact
prices and example inputs. Site Audit remains featured. Catalog copy now says ten
tools, with domain/email, web/HTTP, and DNS/network category labels. README includes
all tools, schemas, return fields, limits, billing behavior, and manual registration
instructions. No broad redesign was performed.

## Files changed

Added:

- packages/tools/src/diagnostics.ts
- packages/tools/src/security-headers.ts
- packages/tools/src/email-domain-audit.ts
- packages/tools/src/dns-propagation-check.ts
- packages/tools/src/web-diagnostics.ts
- packages/tools/src/diagnostics.test.ts
- docs/diagnostics.md

Modified:

- packages/tools/src/http.ts
- packages/tools/src/index.ts
- packages/tools/src/site-audit.ts
- packages/tools/src/site-audit.test.ts
- tests/integration/mcp.test.ts
- apps/web/src/components/ToolCards.astro
- apps/web/src/pages/tools/index.astro
- README.md

Follow-up: review the uncommitted changes and manually activate the six LiveAuth
registrations when ready for a separately authorized release.
Suggested commit: `feat: expand InvokeWorks infrastructure diagnostics`.
