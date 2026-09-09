import type { SiteAuditIssue } from './site-audit.js';
const headerNames = {
  strictTransportSecurity: 'strict-transport-security',
  contentSecurityPolicy: 'content-security-policy',
  xContentTypeOptions: 'x-content-type-options',
  xFrameOptions: 'x-frame-options',
  referrerPolicy: 'referrer-policy',
  permissionsPolicy: 'permissions-policy',
} as const;
export type SiteAuditSecurityHeaders = Record<
  keyof typeof headerNames,
  {
    present: boolean;
    value: string | null;
    applicable: boolean;
  }
>;

export function evaluateSecurityHeaders(headers: Record<string, string | null>, https: boolean) {
  const issues: SiteAuditIssue[] = [];
  const add = (severity: SiteAuditIssue['severity'], code: string, message: string) =>
    issues.push({ severity, code, message });
  const securityHeaders = Object.fromEntries(
    Object.entries(headerNames).map(([key, name]) => {
      const value = headers[name] ?? null;
      return [
        key,
        {
          present: Boolean(value?.trim()),
          value,
          applicable: key !== 'strictTransportSecurity' || https,
        },
      ];
    }),
  ) as SiteAuditSecurityHeaders;
  const checks: Array<[keyof SiteAuditSecurityHeaders, string, SiteAuditIssue['severity']]> = [
    ['strictTransportSecurity', 'missing_hsts', 'warning'],
    ['contentSecurityPolicy', 'missing_csp', 'warning'],
    ['xContentTypeOptions', 'missing_x_content_type_options', 'warning'],
    ['xFrameOptions', 'missing_frame_protection', 'warning'],
    ['referrerPolicy', 'missing_referrer_policy', 'info'],
    ['permissionsPolicy', 'missing_permissions_policy', 'info'],
  ];
  for (const [key, code, severity] of checks) {
    if (
      key === 'xFrameOptions' &&
      /(?:^|;)\s*frame-ancestors\s+[^;]+/i.test(securityHeaders.contentSecurityPolicy.value ?? '')
    )
      continue;
    if (securityHeaders[key].applicable && !securityHeaders[key].present)
      add(
        severity,
        code,
        `${headerNames[key]} is absent; consider this recommended protection where appropriate.`,
      );
  }
  return { securityHeaders, issues };
}
