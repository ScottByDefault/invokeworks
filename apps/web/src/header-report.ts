import { evaluateSecurityHeaders } from '../../../packages/tools/src/security-headers';
export const fixes = new Map([
  [
    'strict-transport-security',
    'Confirm the site works over HTTPS before gradually increasing the HSTS lifetime.',
  ],
  [
    'content-security-policy',
    'Start with a report-only content policy. Review blocked resources before enforcing it.',
  ],
  [
    'x-content-type-options',
    'Check the MIME types of scripts and styles, then set X-Content-Type-Options to nosniff.',
  ],
  ['x-frame-options', 'Limit embedding with a CSP frame-ancestors directive or X-Frame-Options.'],
  ['referrer-policy', 'Choose a referrer policy that limits disclosure across sites.'],
  [
    'permissions-policy',
    'Restrict browser features your pages do not need, such as camera or microphone access.',
  ],
]);
export function analyze(raw: string) {
  const lines = raw.trimEnd().split(/\r?\n/);
  if (
    raw.length > 32768 ||
    !/^HTTP\/(?:1\.[01]|[23](?:\.0)?) [2-5]\d\d(?: .*)?$/.test(lines.shift() ?? '') ||
    !lines.length
  )
    return null;
  const headers: Record<string, string> = {};
  for (const line of lines) {
    const at = line.indexOf(':');
    const key = line.slice(0, at).toLowerCase();
    if (at < 1 || !/^[a-z0-9!#$%&'*+.^_`|~-]+$/.test(key) || Object.hasOwn(headers, key))
      return null;
    if (fixes.has(key)) headers[key] = line.slice(at + 1).trim();
  }
  const { issues } = evaluateSecurityHeaders(headers, true);
  const codes = [
    'missing_hsts',
    'missing_csp',
    'missing_x_content_type_options',
    'missing_frame_protection',
    'missing_referrer_policy',
    'missing_permissions_policy',
  ];
  const missing = [...fixes.keys()].filter((_, i) =>
    issues.some((issue) => issue.code === codes[i]),
  );
  return {
    scope: 'HTTPS response header presence only',
    missing,
    nextStep: fixes.get(missing[0] ?? '') ?? 'Review actual policy values and test other pages.',
  };
}
