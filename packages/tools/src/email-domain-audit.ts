import { Resolver } from 'node:dns/promises';
import { z } from 'zod';
import { createDnsLookup, type DnsBackend } from './dns.js';
import { errorCode, issue, publicHostname, scoreDiagnostics, type Issue } from './diagnostics.js';
import { defineTool } from './types.js';
export const emailDomainAuditInput = z.object({ domain: publicHostname });
const selectors = ['default', 'google', 'selector1', 'selector2'] as const;
export function createEmailDomainAudit(deps: { dns?: DnsBackend } = {}) {
  const resolver = new Resolver({ timeout: 3000, tries: 1 });
  const dns = createDnsLookup({
    dns: deps.dns ?? { resolve: (host, type) => resolver.resolve(host, type) },
  });
  return defineTool({
    name: 'email_domain_audit',
    displayName: 'Email Domain Audit',
    priceSats: 5,
    description: 'Inspect MX, SPF, DMARC, and a small set of DKIM selectors.',
    longDescription:
      'Inspect email DNS configuration for 5 sats. DKIM discovery is limited to four common selectors; undiscovered selectors do not establish absence. The score is informational and does not verify mail delivery.',
    inputSchema: emailDomainAuditInput,
    docs: { category: 'Domain / Email', examples: [{ domain: 'example.com' }] },
    async handler({ domain }, context) {
      const issues: Issue[] = [];
      async function query(hostname: string, recordType: 'MX' | 'TXT') {
        try {
          const result = await dns.handler({ hostname, recordType }, context);
          return { status: 'ok' as const, records: result.data.records };
        } catch (error) {
          if (['ENODATA', 'ENOTFOUND'].includes(errorCode(error)))
            return { status: 'empty' as const, records: [] };
          issues.push(
            issue('dns_lookup_failed', `Could not complete ${recordType} query for ${hostname}.`),
          );
          return { status: 'failure' as const, records: [] };
        }
      }
      function txt(records: unknown): string[] {
        return Array.isArray(records)
          ? records.flatMap((row: unknown) =>
              Array.isArray(row) && row.every((v) => typeof v === 'string')
                ? [row.join('')]
                : typeof row === 'string'
                  ? [row]
                  : [],
            )
          : [];
      }
      const [mx, root, dmarcQuery, ...dkimQueries] = await Promise.all([
        query(domain, 'MX'),
        query(domain, 'TXT'),
        query(`_dmarc.${domain}`, 'TXT'),
        ...selectors.map((selector) => query(`${selector}._domainkey.${domain}`, 'TXT')),
      ]);
      const spf = {
        status: root.status,
        records: txt(root.records).filter((v) => /^v=spf1(?:\s|$)/i.test(v)),
      };
      const dmarc = {
        status: dmarcQuery.status,
        records: txt(dmarcQuery.records).filter((v) => /^v=DMARC1(?:;|\s|$)/i.test(v)),
      };
      if (mx.status !== 'failure' && Array.isArray(mx.records) && !mx.records.length)
        issues.push(
          issue('missing_mx', 'No MX record found; implicit SMTP fallback was not tested.'),
        );
      if (spf.status !== 'failure' && !spf.records.length)
        issues.push(issue('missing_spf', 'No SPF policy found.'));
      if (spf.records.length > 1)
        issues.push(issue('duplicate_spf', 'Multiple SPF policies are invalid.', 'critical'));
      if (dmarc.status !== 'failure' && !dmarc.records.length)
        issues.push(
          issue(
            'missing_dmarc',
            'No DMARC policy found at the exact domain; organizational-domain fallback was not evaluated.',
          ),
        );
      if (dmarc.records.length > 1)
        issues.push(issue('duplicate_dmarc', 'Multiple DMARC policies found.', 'critical'));
      if (dmarc.records.some((v) => /(?:^|;)\s*p\s*=\s*none\s*(?:;|$)/i.test(v)))
        issues.push(
          issue('dmarc_monitoring_only', 'DMARC p=none requests monitoring without enforcement.'),
        );
      const dkim = {
        status: 'unknown' as 'unknown' | 'discovered',
        selectors: selectors.map((selector, index) => ({
          selector,
          status: dkimQueries[index]!.status,
          records: txt(dkimQueries[index]!.records).filter((v) =>
            /(?:^|;)\s*p\s*=\s*[^;\s]+/i.test(v),
          ),
        })),
      };
      if (dkim.selectors.some((v) => v.records.length)) dkim.status = 'discovered';
      issues.push(
        issue(
          'dkim_discovery_limited',
          'Only default, google, selector1, and selector2 were queried. DKIM use and signing validity cannot be established by selector discovery.',
          'info',
        ),
      );
      return { data: { domain, mx, spf, dmarc, dkim, issues, score: scoreDiagnostics(issues) } };
    },
  });
}
