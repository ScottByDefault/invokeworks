import { performance } from 'node:perf_hooks';
import { z } from 'zod';
import { createHttpInspect, HttpDiagnosticError, type HttpDependencies } from './http.js';
import { createTlsInspect } from './tls.js';
import { normalizeSiteTarget, siteAuditInput } from './site-audit.js';
import { evaluateSecurityHeaders } from './security-headers.js';
import { errorCode, issue, scoreDiagnostics, urlInput, type Issue } from './diagnostics.js';
import { defineTool, type ToolContext } from './types.js';
export const redirectTraceInput = urlInput;
export const headersAuditInput = urlInput;
export const uptimeCheckInput = urlInput;
export const robotsInspectInput = z.object({ target: siteAuditInput.shape.target });
type Hop = { url: string; status: number };
function transitions(initialUrl: string, finalUrl: string, hops: Hop[], issues: Issue[]) {
  const urls = hops.length ? [...hops.map((h) => h.url), finalUrl] : [initialUrl, finalUrl];
  const result = urls.slice(1).map((url, index) => {
    const from = new URL(urls[index]!);
    const to = new URL(url);
    if (from.protocol === 'https:' && to.protocol === 'http:')
      issues.push(issue('https_downgrade', 'A redirect downgraded HTTPS to HTTP.', 'critical'));
    if (from.hostname !== to.hostname)
      issues.push(issue('cross_host_redirect', 'A redirect changed hostname.', 'info'));
    return {
      from: from.href,
      to: to.href,
      fromScheme: from.protocol.slice(0, -1),
      toScheme: to.protocol.slice(0, -1),
    };
  });
  return result;
}
function failureIssue(error: unknown): Issue {
  if (error instanceof HttpDiagnosticError)
    return issue(error.code, 'HTTP redirect or destination validation failed.', 'critical');
  const code = errorCode(error);
  if (/TLS|CERT|SSL/.test(code))
    return issue('tls_failed', 'TLS negotiation or certificate verification failed.', 'critical');
  if (
    /TIMEOUT|TIMEDOUT/.test(code) ||
    (error instanceof Error && /timed out|timeout/i.test(error.message))
  )
    return issue('timeout', 'The request timed out.', 'critical');
  return issue('http_failed', 'HTTP inspection could not be completed.', 'critical');
}
export function createRedirectTrace(deps: HttpDependencies = {}) {
  return defineTool({
    name: 'redirect_trace',
    displayName: 'Redirect Trace',
    priceSats: 2,
    description: 'Trace safe HTTP redirects and identify loops and HTTPS downgrades.',
    longDescription:
      'Trace up to five redirects for 2 sats. Every destination is validated and pinned. Cross-host redirects are informational. Failure results retain completed hops; finalUrl is the last attempted URL.',
    inputSchema: redirectTraceInput,
    docs: { category: 'Web / HTTP', examples: [{ url: 'http://example.com' }] },
    async handler({ url }, context) {
      const initialUrl = normalizeSiteTarget(url).href;
      const issues: Issue[] = [];
      let finalUrl = initialUrl;
      let hops: Hop[] = [];
      let status: number | null = null;
      try {
        const { data } = await createHttpInspect(deps, { diagnostics: true }).handler(
          { url: initialUrl },
          context,
        );
        finalUrl = data.finalUrl;
        hops = data.redirects;
        status = data.status;
      } catch (error) {
        if (error instanceof HttpDiagnosticError) {
          finalUrl = error.finalUrl;
          hops = error.redirects;
        }
        issues.push(failureIssue(error));
      }
      const schemeTransitions = transitions(initialUrl, finalUrl, hops, issues);
      return { data: { initialUrl, finalUrl, hops, status, schemeTransitions, issues } };
    },
  });
}
export function parseRobots(text: string) {
  const groups: Array<{
    userAgents: string[];
    allow: string[];
    disallow: string[];
    crawlDelay: number[];
  }> = [];
  const sitemaps: string[] = [];
  const issues: Issue[] = [];
  let group: (typeof groups)[number] | undefined;
  let rules = false;
  for (const raw of text.replace(/^\uFEFF/, '').split(/\r?\n/)) {
    const line = raw.replace(/#.*/, '').trim();
    if (!line) continue;
    const split = line.indexOf(':');
    if (split < 0) {
      issues.push(issue('robots_invalid_line', 'A robots.txt line lacks a directive separator.'));
      continue;
    }
    const key = line.slice(0, split).trim().toLowerCase();
    const value = line.slice(split + 1).trim();
    if (key === 'sitemap') {
      sitemaps.push(value);
      continue;
    }
    if (key === 'user-agent') {
      if (!group || rules) {
        group = { userAgents: [], allow: [], disallow: [], crawlDelay: [] };
        groups.push(group);
        rules = false;
      }
      group.userAgents.push(value);
      continue;
    }
    if (['allow', 'disallow', 'crawl-delay'].includes(key)) {
      if (!group) {
        issues.push(issue('robots_ungrouped_rule', 'A rule appears before a user-agent group.'));
        continue;
      }
      rules = true;
      if (key === 'allow') group.allow.push(value);
      if (key === 'disallow') group.disallow.push(value);
      if (key === 'crawl-delay') {
        if (/^\d+(?:\.\d+)?$/.test(value) && Number.isFinite(Number(value)))
          group.crawlDelay.push(Number(value));
        else
          issues.push(
            issue('robots_invalid_crawl_delay', 'Crawl-delay is not a nonnegative number.'),
          );
      }
    }
  }
  return { groups, sitemaps, issues };
}
export function createRobotsInspect(deps: HttpDependencies = {}) {
  return defineTool({
    name: 'robots_inspect',
    displayName: 'Robots Inspect',
    priceSats: 2,
    description: 'Read robots.txt user-agent groups, rules, sitemaps, and crawl delays.',
    longDescription:
      'Fetch only the origin /robots.txt for 2 sats. Redirect targets and sitemap contents are not fetched. Robots directives are crawler guidance, not access control. Crawl-delay support varies by crawler.',
    inputSchema: robotsInspectInput,
    docs: { category: 'Web / HTTP', examples: [{ target: 'https://example.com' }] },
    async handler({ target }, context) {
      const url = new URL('/robots.txt', normalizeSiteTarget(target)).href;
      const { data } = await createHttpInspect(deps, {
        text: true,
        followRedirects: false,
      }).handler({ url }, context);
      const parsed = parseRobots(
        data.status >= 200 && data.status < 300 ? (data.bodyText ?? '') : '',
      );
      if (data.status >= 300 && data.status < 400)
        parsed.issues.push(
          issue(
            'robots_redirect_not_followed',
            'The robots.txt redirect was not followed; only /robots.txt is fetched.',
          ),
        );
      else if (data.status === 404)
        parsed.issues.push(
          issue('robots_missing', 'The server returned 404 for robots.txt.', 'info'),
        );
      else if (data.status < 200 || data.status >= 400)
        parsed.issues.push(
          issue(
            'robots_http_status',
            'The server did not return a successful robots.txt response.',
          ),
        );
      if (data.contentType?.includes('text/html'))
        parsed.issues.push(
          issue(
            'robots_unexpected_content_type',
            'The server returned HTML rather than a robots text document.',
          ),
        );
      return { data: { url, status: data.status, ...parsed } };
    },
  });
}
export function createHeadersAudit(deps: HttpDependencies = {}) {
  return defineTool({
    name: 'headers_audit',
    displayName: 'Headers Audit',
    priceSats: 2,
    description: 'Evaluate recommended HTTP security headers and framing policies.',
    longDescription:
      'Evaluate HSTS, CSP, nosniff, framing, referrer and permissions policies for 2 sats, plus COOP and CORP when present. The score is informational; policy presence does not prove effective security.',
    inputSchema: headersAuditInput,
    docs: { category: 'Web / HTTP', examples: [{ url: 'https://example.com' }] },
    async handler({ url }, context) {
      const { data } = await createHttpInspect(deps).handler({ url }, context);
      const https = new URL(data.finalUrl).protocol === 'https:';
      const evaluated = evaluateSecurityHeaders(data.securityHeaders, https);
      const issues = evaluated.issues;
      const headers = evaluated.securityHeaders;
      if (!https)
        issues.push(
          issue('http_not_https', 'The final response is not encrypted with HTTPS.', 'critical'),
        );
      if (data.status >= 400)
        issues.push(issue('http_error_status', 'The endpoint returned an HTTP error status.'));
      if (
        headers.strictTransportSecurity.present &&
        https &&
        !/(?:^|;)\s*max-age\s*=\s*[1-9]\d*\s*(?:;|$)/i.test(headers.strictTransportSecurity.value!)
      )
        issues.push(issue('invalid_hsts', 'HSTS lacks a positive max-age.'));
      if (
        headers.xContentTypeOptions.present &&
        headers.xContentTypeOptions.value!.trim().toLowerCase() !== 'nosniff'
      )
        issues.push(issue('invalid_nosniff', 'X-Content-Type-Options is not nosniff.'));
      const frameAncestors =
        /(?:^|;)\s*frame-ancestors\s+([^;]+)/i
          .exec(headers.contentSecurityPolicy.value ?? '')?.[1]
          ?.trim() ?? null;
      if (
        headers.xFrameOptions.present &&
        !/^(deny|sameorigin)$/i.test(headers.xFrameOptions.value!.trim()) &&
        !frameAncestors
      )
        issues.push(issue('invalid_frame_options', 'X-Frame-Options is not DENY or SAMEORIGIN.'));
      const coop = data.headers['cross-origin-opener-policy'] ?? null;
      const corp = data.headers['cross-origin-resource-policy'] ?? null;
      if (
        coop &&
        ![
          'unsafe-none',
          'same-origin',
          'same-origin-allow-popups',
          'noopener-allow-popups',
        ].includes(coop.split(';')[0]!.trim())
      )
        issues.push(issue('invalid_coop', 'COOP has an unrecognized policy.'));
      if (corp && !['same-site', 'same-origin', 'cross-origin'].includes(corp.trim()))
        issues.push(issue('invalid_corp', 'CORP has an unrecognized policy.'));
      const referrerPolicies = [
        'no-referrer',
        'no-referrer-when-downgrade',
        'origin',
        'origin-when-cross-origin',
        'same-origin',
        'strict-origin',
        'strict-origin-when-cross-origin',
        'unsafe-url',
      ];
      if (
        headers.referrerPolicy.present &&
        !headers.referrerPolicy.value!.split(',').some((v) => referrerPolicies.includes(v.trim()))
      )
        issues.push(
          issue('invalid_referrer_policy', 'No recognized Referrer-Policy value was found.'),
        );
      transitions(normalizeSiteTarget(url).href, data.finalUrl, data.redirects, issues);
      return {
        data: {
          url: data.finalUrl,
          status: data.status,
          evaluatedHeaders: { ...headers, frameAncestors, coop, corp },
          issues,
          score: scoreDiagnostics(issues),
        },
      };
    },
  });
}
export function createUptimeCheck(
  deps: HttpDependencies & { tls?: ReturnType<typeof createTlsInspect>['handler'] } = {},
) {
  return defineTool({
    name: 'uptime_check',
    displayName: 'Uptime Check',
    priceSats: 2,
    description: 'Perform a one-shot HTTP reachability and TLS validity check.',
    longDescription:
      'One bounded check for 2 sats: HTTP status, timing, redirects, and final HTTPS endpoint certificate validity. No monitoring, scheduling, alerts, storage, or uptime history. TLS null means not checked or not applicable.',
    inputSchema: uptimeCheckInput,
    docs: { category: 'Web / HTTP', examples: [{ url: 'https://example.com' }] },
    async handler({ url }, context: ToolContext) {
      const started = performance.now();
      const issues: Issue[] = [];
      let reachable = false;
      let status: number | null = null;
      let finalUrl = normalizeSiteTarget(url).href;
      let tlsValid: boolean | null = null;
      let certificateDaysRemaining: number | null = null;
      try {
        const { data } = await createHttpInspect(deps, { diagnostics: true }).handler(
          { url },
          context,
        );
        reachable = true;
        status = data.status;
        finalUrl = data.finalUrl;
        transitions(normalizeSiteTarget(url).href, finalUrl, data.redirects, issues);
        if (status < 200 || status >= 400)
          issues.push(issue('http_error_status', 'The endpoint returned a non-2xx/3xx status.'));
        const final = new URL(finalUrl);
        if (final.protocol === 'https:') {
          try {
            const { data: tls } = await (
              deps.tls ?? createTlsInspect(deps.resolver ? { resolver: deps.resolver } : {}).handler
            )({ hostname: final.hostname, port: Number(final.port || 443) }, context);
            certificateDaysRemaining = tls.certificate.daysRemaining;
            tlsValid = tls.hostnameValid && certificateDaysRemaining >= 0;
            if (!tlsValid)
              issues.push(
                issue(
                  'tls_failed',
                  'The certificate is expired or does not match the hostname.',
                  'critical',
                ),
              );
            else if (certificateDaysRemaining <= 30)
              issues.push(
                issue('tls_certificate_expiring', 'The certificate expires within 30 days.'),
              );
          } catch {
            tlsValid = false;
            issues.push(
              issue(
                'tls_failed',
                'TLS negotiation or certificate verification failed.',
                'critical',
              ),
            );
          }
        }
      } catch (error) {
        if (error instanceof HttpDiagnosticError) {
          finalUrl = error.finalUrl;
          transitions(normalizeSiteTarget(url).href, finalUrl, error.redirects, issues);
        }
        const finding = failureIssue(error);
        issues.push(finding);
        if (finding.code === 'tls_failed') tlsValid = false;
      }
      return {
        data: {
          reachable,
          status,
          elapsedMs: Math.round(performance.now() - started),
          finalUrl,
          tlsValid,
          certificateDaysRemaining,
          issues,
        },
      };
    },
  });
}
