import ipaddr from 'ipaddr.js';
import { Resolver } from 'node:dns/promises';
import { z } from 'zod';
import { createDnsLookup, dnsRecordType, type DnsBackend } from './dns.js';
import { errorCode, issue, publicHostname } from './diagnostics.js';
import { defineTool } from './types.js';
export const dnsPropagationCheckInput = z.object({
  hostname: publicHostname,
  recordType: dnsRecordType.default('A'),
});
export const propagationResolvers = [
  { name: 'Cloudflare', address: '1.1.1.1' },
  { name: 'Google', address: '8.8.8.8' },
  { name: 'Quad9', address: '9.9.9.9' },
] as const;
function canonical(value: unknown, text: boolean): unknown {
  if (typeof value === 'string') return text ? value : value.toLowerCase().replace(/\.$/, '');
  if (Array.isArray(value)) return value.map((v) => canonical(v, text));
  if (value && typeof value === 'object')
    return Object.fromEntries(
      Object.entries(value)
        .sort(([a], [b]) => a.localeCompare(b))
        .map(([k, v]) => [k, canonical(v, text)]),
    );
  return value;
}
export function normalizeAnswers(records: unknown, recordType: string): string[] {
  const rows = (Array.isArray(records) ? records : [records]).map((row) =>
    (recordType === 'A' || recordType === 'AAAA') && typeof row === 'string' && ipaddr.isValid(row)
      ? ipaddr.parse(row).toString()
      : row,
  );
  return [
    ...new Set(
      rows.map((row) =>
        JSON.stringify(
          canonical(
            recordType === 'TXT' && Array.isArray(row) ? row.join('') : row,
            recordType === 'TXT',
          ),
        ),
      ),
    ),
  ].sort();
}
export function createDnsPropagationCheck(
  deps: { backend?: (address: string) => DnsBackend } = {},
) {
  return defineTool({
    name: 'dns_propagation_check',
    displayName: 'DNS Propagation Check',
    priceSats: 3,
    description: 'Compare DNS answers from Cloudflare, Google, and Quad9.',
    longDescription:
      'Compare three fixed public recursive resolvers for 3 sats. Agreement is a point-in-time sample, not proof of worldwide propagation. No paid APIs are used.',
    inputSchema: dnsPropagationCheckInput,
    docs: { category: 'DNS / Network', examples: [{ hostname: 'example.com', recordType: 'A' }] },
    async handler(input, context) {
      const resolvers = await Promise.all(
        propagationResolvers.map(async ({ name, address }) => {
          const resolver = new Resolver({ timeout: 3000, tries: 1 });
          resolver.setServers([address]);
          const backend = deps.backend?.(address) ?? {
            resolve: (hostname: string, type: z.infer<typeof dnsRecordType>) =>
              resolver.resolve(hostname, type),
          };
          try {
            const { data } = await createDnsLookup({ dns: backend }).handler(input, context);
            const answers = normalizeAnswers(data.records, input.recordType);
            return {
              name,
              address,
              status: answers.length ? ('ok' as const) : ('empty' as const),
              answers,
            };
          } catch (error) {
            const code = errorCode(error);
            return {
              name,
              address,
              status:
                code === 'ENOTFOUND'
                  ? ('nxdomain' as const)
                  : code === 'ENODATA'
                    ? ('empty' as const)
                    : ('failure' as const),
              answers: [] as string[],
            };
          }
        }),
      );
      const comparable = resolvers.filter((r) => r.status !== 'failure');
      const mismatch =
        new Set(comparable.map((r) => JSON.stringify([r.status, r.answers]))).size > 1;
      const issues = [
        issue(
          'resolver_sample_only',
          'Three recursive resolver observations do not establish worldwide propagation.',
          'info',
        ),
      ];
      for (const r of resolvers)
        if (r.status !== 'ok')
          issues.push(
            issue(
              `dns_${r.status}`,
              `${r.name}: ${r.status === 'failure' ? 'resolver query failed' : r.status === 'nxdomain' ? 'domain does not exist' : 'no records of this type'}.`,
            ),
          );
      if (mismatch)
        issues.push(
          issue(
            'inconsistent_answers',
            'The sampled resolvers returned different answers or DNS statuses.',
          ),
        );
      return {
        data: { ...input, resolvers, consistent: comparable.length === 3 && !mismatch, issues },
      };
    },
  });
}
