import type { SiteAuditResult } from './site-audit.js';

// Only project normalized hostnames, numeric observations and local copy. Never forward diagnostics.
export function websiteHealth({
  hostname,
  dns,
  tls,
  http,
  securityHeaders,
  issues,
}: SiteAuditResult) {
  const has = (code: string) => issues.some((i) => i.code === code);
  const expired = has('tls_certificate_expired');
  const mismatch = has('tls_hostname_mismatch');
  const obsolete = has('tls_obsolete_protocol');
  const soon = has('tls_certificate_expiring');
  const failed = dns.failedRecordTypes.length;
  const noAddress =
    !failed &&
    ![dns.records.A, dns.records.AAAA].some((records) => Array.isArray(records) && records.length);
  const unavailable = 'unavailable';
  const headers = [
    ['missing_hsts', 'HSTS'],
    ['missing_csp', 'Content-Security-Policy'],
    ['missing_frame_protection', 'frame protection'],
    ['missing_x_content_type_options', 'X-Content-Type-Options'],
    ['missing_referrer_policy', 'Referrer-Policy'],
    ['missing_permissions_policy', 'Permissions-Policy'],
  ] as const;
  const missing = headers.filter(([code]) => has(code)).map(([, label]) => label);
  const insecure = has('http_insecure_hop') || has('http_not_https');
  const error = http && http.status >= 400;
  const checks = [
    {
      name: 'DNS',
      state: failed ? unavailable : noAddress ? 'issue' : 'checked',
      evidence: noAddress
        ? 'No A or AAAA records returned'
        : `${5 - failed} of 5 DNS queries completed`,
    },
    {
      name: 'TLS certificate',
      state: expired || mismatch || obsolete || soon ? 'issue' : tls ? 'checked' : unavailable,
      evidence: expired
        ? 'Certificate expired'
        : mismatch
          ? 'Certificate name mismatch'
          : obsolete
            ? 'Obsolete TLS version'
            : tls
              ? `${tls.certificate.daysRemaining} days until expiry`
              : 'Could not verify the certificate',
    },
    {
      name: 'HTTP & redirects',
      state: !http ? unavailable : insecure || error ? 'issue' : 'checked',
      evidence: http
        ? `HTTP ${http.status} · ${http.redirects.length} redirects${insecure ? ' · unencrypted hop' : ''}`
        : 'No response available',
    },
    {
      name: 'Security headers',
      state: !securityHeaders ? unavailable : missing.length ? 'issue' : 'checked',
      evidence: !securityHeaders
        ? 'No headers evaluated'
        : missing.length
          ? `Missing: ${missing.join(', ')}`
          : 'Recommended protections detected',
    },
  ];
  function guidance() {
    if (expired) return 'Renew the expired certificate and install it on the public server.';
    if (mismatch) return 'Install a certificate covering this exact hostname.';
    if (obsolete) return 'Enable TLS 1.2 or newer on the public server.';
    if (noAddress) return 'Verify A or AAAA records with your DNS provider.';
    if (!tls) return 'Check the certificate chain and port 443, then retry.';
    if (insecure) return 'Use HTTPS for every redirect and the final page.';
    if (!http)
      return 'Check that the HTTPS homepage responds from outside your network, then retry.';
    if (error) return `Check the homepage route and server logs for HTTP ${http?.status}.`;
    if (soon) return 'Renew the certificate and check automatic renewal.';
    if (failed)
      return 'Retry the DNS queries. If failures persist, check your authoritative nameservers.';
    if (missing.length)
      return `Review ${missing[0]} with your hosting provider and test changes before enforcing them.`;
    return 'Recheck after your next configuration change.';
  }
  return {
    hostname,
    complete: !failed && Boolean(tls && http && securityHeaders),
    checks,
    nextStep: guidance(),
  };
}
