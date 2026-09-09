import { describe, expect, it, vi } from 'vitest';
import { createEmailDomainAudit, emailDomainAuditInput } from './email-domain-audit.js';
import { createDnsPropagationCheck, normalizeAnswers } from './dns-propagation-check.js';
import {
  createRedirectTrace,
  createHeadersAudit,
  createRobotsInspect,
  createUptimeCheck,
  parseRobots,
} from './web-diagnostics.js';
import { tools } from './index.js';
import { type Fetcher } from './http.js';
const context = { correlationId: 'fixture' };
const resolver = { lookup: async () => [{ address: '93.184.216.34', family: 4 as const }] };
const response = (status = 200, headers: Record<string, string> = {}, body = '') => ({
  status,
  headers: new Headers(headers),
  body: new Response(body).body,
});
const input = { url: 'https://example.com' };
const metadata = [
  ['dns_lookup', 'DNS Lookup', 1],
  ['http_inspect', 'HTTP Inspect', 2],
  ['tls_inspect', 'TLS Inspect', 2],
  ['site_audit', 'Site Audit', 5],
  ['email_domain_audit', 'Email Domain Audit', 5],
  ['dns_propagation_check', 'DNS Propagation Check', 3],
  ['redirect_trace', 'Redirect Trace', 2],
  ['robots_inspect', 'Robots Inspect', 2],
  ['headers_audit', 'Headers Audit', 2],
  ['uptime_check', 'Uptime Check', 2],
];
it('preserves exact registry names, titles and prices', () =>
  expect(tools.map((t) => [t.name, t.displayName, t.priceSats])).toEqual(metadata));
it('rejects invalid schemas before execution', () => {
  for (const tool of tools.slice(4)) expect(tool.inputSchema.safeParse({}).success).toBe(false);
  for (const value of ['localhost', '127.0.0.1', 'a.local', 'https://example.com', 'bad host'])
    expect(emailDomainAuditInput.safeParse({ domain: value }).success).toBe(false);
  for (const tool of [createRedirectTrace(), createHeadersAudit(), createUptimeCheck()])
    for (const url of [
      'ftp://example.com',
      'https://user:secret@example.com',
      'http://127.0.0.1',
      'http://localhost',
    ])
      expect(tool.inputSchema.safeParse({ url }).success).toBe(false);
});
describe('email audit', () => {
  it('joins TXT chunks, discovers DKIM, and scores healthy records', async () => {
    const tool = createEmailDomainAudit({
      dns: {
        resolve: async (host, type) =>
          type === 'MX'
            ? [{ exchange: 'mail.example.com', priority: 10 }]
            : host.startsWith('_dmarc')
              ? [['v=DMARC1; p=reject']]
              : host.includes('_domainkey')
                ? [['v=DKIM1; p=abc']]
                : [['v=spf1 ', '-all']],
      },
    });
    const { data } = await tool.handler({ domain: 'example.com' }, context);
    expect(data.score).toBe(100);
    expect(data.spf.records).toEqual(['v=spf1 -all']);
    expect(data.dkim.status).toBe('discovered');
  });
  it('reports duplicate SPF and monitoring DMARC without claiming DKIM absence', async () => {
    const { data } = await createEmailDomainAudit({
      dns: {
        resolve: async (host) =>
          host.includes('_domainkey')
            ? []
            : host.startsWith('_dmarc')
              ? [['v=DMARC1; p=none']]
              : [['v=spf1 -all'], ['v=spf1 ~all']],
      },
    }).handler({ domain: 'example.com' }, context);
    expect(data.issues.map((i) => i.code)).toContain('duplicate_spf');
    expect(data.issues.map((i) => i.code)).toContain('dmarc_monitoring_only');
    expect(data.dkim.status).toBe('unknown');
    expect(data.score).toBe(70);
  });
  it.each(['ENODATA', 'ENOTFOUND', 'ETIMEOUT'])(
    'distinguishes missing records from %s failures',
    async (code) => {
      const { data } = await createEmailDomainAudit({
        dns: {
          resolve: async () => {
            throw Object.assign(new Error('secret'), { code });
          },
        },
      }).handler({ domain: 'example.com' }, context);
      expect(data.issues.map((i) => i.code)).toContain(
        code === 'ETIMEOUT' ? 'dns_lookup_failed' : 'missing_spf',
      );
      expect(data.issues.map((i) => i.code).includes('missing_dmarc')).toBe(code !== 'ETIMEOUT');
      expect(JSON.stringify(data)).not.toContain('secret');
    },
  );
});
describe('propagation', () => {
  it('normalizes answer order, duplicates, IPv6, DNS names, and TXT chunks', () => {
    expect(normalizeAnswers(['B.EXAMPLE.', 'a.example', 'a.example'], 'CNAME')).toEqual([
      '"a.example"',
      '"b.example"',
    ]);
    expect(normalizeAnswers(['2001:4860:0:0:0:0:0:8888'], 'AAAA')).toEqual(
      normalizeAnswers(['2001:4860::8888'], 'AAAA'),
    );
    expect(normalizeAnswers([['hello', 'World']], 'TXT')).toEqual(['"helloWorld"']);
  });
  it.each(['ok', 'ENODATA', 'ENOTFOUND', 'ETIMEOUT', 'mismatch'])(
    'distinguishes %s',
    async (mode) => {
      const { data } = await createDnsPropagationCheck({
        backend: (address) => ({
          resolve: async () => {
            if (mode.startsWith('E') && address === '9.9.9.9')
              throw Object.assign(new Error('secret'), { code: mode });
            return [mode === 'mismatch' && address === '9.9.9.9' ? '8.8.8.8' : '1.1.1.1'];
          },
        }),
      }).handler({ hostname: 'example.com', recordType: 'A' }, context);
      expect(data.consistent).toBe(mode === 'ok');
      expect(JSON.stringify(data)).not.toContain('secret');
      if (mode === 'ENOTFOUND') expect(data.resolvers[2]!.status).toBe('nxdomain');
      if (mode === 'ENODATA') expect(data.resolvers[2]!.status).toBe('empty');
      if (mode === 'ETIMEOUT') {
        expect(data.resolvers[2]!.status).toBe('failure');
        expect(data.issues.map((i) => i.code)).not.toContain('inconsistent_answers');
      }
      if (mode === 'mismatch')
        expect(data.issues.map((i) => i.code)).toContain('inconsistent_answers');
    },
  );
});
describe('redirect trace', () => {
  it('returns hops, final status, downgrades and informational host changes', async () => {
    const fetcher = vi
      .fn<Fetcher>()
      .mockResolvedValueOnce(response(302, { location: 'http://other.example/' }))
      .mockResolvedValueOnce(response());
    const { data } = await createRedirectTrace({ resolver, fetcher }).handler(input, context);
    expect(data.hops).toEqual([{ url: 'https://example.com/', status: 302 }]);
    expect(data.status).toBe(200);
    expect(data.issues).toContainEqual(
      expect.objectContaining({ code: 'https_downgrade', severity: 'critical' }),
    );
    expect(data.issues).toContainEqual(
      expect.objectContaining({ code: 'cross_host_redirect', severity: 'info' }),
    );
  });
  it.each([
    ['https://example.com/', 'redirect_loop'],
    ['file:///secret', 'invalid_redirect_target'],
    ['http://127.0.0.1/', 'unsafe_destination'],
  ])('detects %s safely', async (location, code) => {
    const fetcher = vi.fn<Fetcher>(async () => response(302, { location }));
    const { data } = await createRedirectTrace({ resolver, fetcher }).handler(input, context);
    expect(data.issues.map((i) => i.code)).toContain(code);
    expect(fetcher).toHaveBeenCalledOnce();
  });
  it('enforces the redirect ceiling and handles missing location', async () => {
    let count = 0;
    const { data } = await createRedirectTrace({
      resolver,
      fetcher: async () => response(302, { location: `/hop${++count}` }),
    }).handler(input, context);
    expect(data.issues.map((i) => i.code)).toContain('excessive_redirects');
    expect(count).toBe(6);
    expect(
      (
        await createRedirectTrace({ resolver, fetcher: async () => response(302) }).handler(
          input,
          context,
        )
      ).data.issues[0]!.code,
    ).toBe('redirect_missing_location');
  });
});
describe('robots', () => {
  it('parses groups, comments, repeated agents, empty rules, sitemap and delays', () => {
    expect(
      parseRobots(
        'User-agent: a\nUser-agent: b\nDisallow: /private # comment\nAllow: /public\nCrawl-delay: 2.5\nUser-agent: *\nDisallow:\nSitemap: https://example.com/map.xml',
      ).groups,
    ).toEqual([
      { userAgents: ['a', 'b'], allow: ['/public'], disallow: ['/private'], crawlDelay: [2.5] },
      { userAgents: ['*'], allow: [], disallow: [''], crawlDelay: [] },
    ]);
    expect(parseRobots('Allow: /\nUser-agent: *\nCrawl-delay: nope\nbad').issues).toHaveLength(3);
  });
  it.each([200, 302, 404, 500])('fetches only /robots.txt at status %i', async (status) => {
    const fetcher = vi.fn<Fetcher>(async () =>
      response(
        status,
        { location: '/other' },
        'User-agent: *\nSitemap: https://example.com/map.xml',
      ),
    );
    const { data } = await createRobotsInspect({ resolver, fetcher }).handler(
      { target: 'https://example.com/path?q=1' },
      context,
    );
    expect(fetcher).toHaveBeenCalledOnce();
    expect(fetcher.mock.calls[0]![0]).toBe('https://example.com/robots.txt');
    expect(data.status).toBe(status);
    expect(data.groups.length).toBe(status === 200 ? 1 : 0);
  });
  it('rejects oversized bodies and private destinations', async () => {
    await expect(
      createRobotsInspect({
        resolver,
        fetcher: async () => response(200, {}, 'a'.repeat(262145)),
      }).handler({ target: 'example.com' }, context),
    ).rejects.toThrow('byte limit');
    const fetcher = vi.fn();
    await expect(
      createRobotsInspect({
        resolver: { lookup: async () => [{ address: '10.0.0.1', family: 4 }] },
        fetcher,
      }).handler({ target: 'example.com' }, context),
    ).rejects.toThrow();
    expect(fetcher).not.toHaveBeenCalled();
  });
});
describe('headers', () => {
  it('shares Site Audit checks and recognizes CSP frame-ancestors', async () => {
    const { data } = await createHeadersAudit({
      resolver,
      fetcher: async () =>
        response(200, {
          'content-security-policy': "frame-ancestors 'none'",
          'set-cookie': 'secret',
          'strict-transport-security': 'max-age=31536000',
          'x-content-type-options': 'nosniff',
        }),
    }).handler(input, context);
    expect(data.evaluatedHeaders.frameAncestors).toBe("'none'");
    expect(data.issues.map((i) => i.code)).not.toContain('missing_frame_protection');
    expect(JSON.stringify(data)).not.toContain('secret');
  });
  it('evaluates invalid present values and optional policies', async () => {
    const { data } = await createHeadersAudit({
      resolver,
      fetcher: async () =>
        response(200, {
          'strict-transport-security': 'max-age=0',
          'x-content-type-options': 'yes',
          'x-frame-options': 'allow',
          'referrer-policy': 'bad',
          'cross-origin-opener-policy': 'bad',
          'cross-origin-resource-policy': 'bad',
        }),
    }).handler(input, context);
    expect(data.issues.map((i) => i.code)).toEqual(
      expect.arrayContaining([
        'invalid_hsts',
        'invalid_nosniff',
        'invalid_frame_options',
        'invalid_referrer_policy',
        'invalid_coop',
        'invalid_corp',
      ]),
    );
    expect(data.score).toBeLessThan(100);
  });
});
describe('uptime', () => {
  it.each([200, 503])(
    'reports HTTP reachability for status %i without probing TLS on HTTP',
    async (status) => {
      const tls = vi.fn();
      const { data } = await createUptimeCheck({
        resolver,
        tls,
        fetcher: async () => response(status),
      }).handler({ url: 'http://example.com' }, context);
      expect(data.reachable).toBe(true);
      expect(data.status).toBe(status);
      expect(data.tlsValid).toBeNull();
      expect(tls).not.toHaveBeenCalled();
      expect(data.elapsedMs).toBeGreaterThanOrEqual(0);
      expect(data.issues.map((i) => i.code).includes('http_error_status')).toBe(status === 503);
    },
  );
  it('reports TLS inspection failures without leaking errors', async () => {
    const { data } = await createUptimeCheck({
      resolver,
      fetcher: async () => response(),
      tls: async () => {
        throw new Error('secret');
      },
    }).handler(input, context);
    expect(data.tlsValid).toBe(false);
    expect(JSON.stringify(data)).not.toContain('secret');
  });
  it.each(['CERT_HAS_EXPIRED', 'ETIMEDOUT', 'ECONNRESET'])('reports %s', async (code) => {
    const { data } = await createUptimeCheck({
      resolver,
      fetcher: async () => {
        throw Object.assign(new Error('secret'), { code });
      },
    }).handler(input, context);
    expect(data.reachable).toBe(false);
    expect(data.issues[0]!.code).toBe(
      code === 'CERT_HAS_EXPIRED' ? 'tls_failed' : code === 'ETIMEDOUT' ? 'timeout' : 'http_failed',
    );
    expect(JSON.stringify(data)).not.toContain('secret');
  });
});

it.each([100, 30, -1])(
  'checks final HTTPS certificate with %i days remaining',
  async (daysRemaining) => {
    const tls = vi.fn<NonNullable<NonNullable<Parameters<typeof createUptimeCheck>[0]>['tls']>>(
      async ({ hostname, port }) => ({
        data: {
          hostname,
          port,
          protocol: 'TLSv1.3',
          hostnameValid: true,
          cipher: { name: 'fixture', version: 'TLSv1.3' },
          certificate: {
            subject: { CN: hostname },
            issuer: { CN: 'fixture' },
            sans: [hostname],
            validFrom: '2026-01-01',
            validUntil: '2027-01-01',
            daysRemaining,
            fingerprint256: 'fixture',
          },
          chain: [],
        },
      }),
    );
    const fetcher = vi
      .fn<Fetcher>()
      .mockResolvedValueOnce(response(302, { location: 'https://other.example:8443/end' }))
      .mockResolvedValueOnce(response());
    const { data } = await createUptimeCheck({ resolver, fetcher, tls }).handler(input, context);
    expect(tls).toHaveBeenCalledWith({ hostname: 'other.example', port: 8443 }, context);
    expect(data.tlsValid).toBe(daysRemaining >= 0);
    expect(data.certificateDaysRemaining).toBe(daysRemaining);
    expect(data.issues.map((i) => i.code).includes('tls_certificate_expiring')).toBe(
      daysRemaining === 30,
    );
  },
);
it('reports uptime downgrade and redirect loop findings', async () => {
  const fetcher = vi
    .fn<Fetcher>()
    .mockResolvedValueOnce(response(302, { location: 'http://example.com/' }))
    .mockResolvedValueOnce(response(302, { location: 'https://example.com/' }));
  const { data } = await createUptimeCheck({ resolver, fetcher }).handler(input, context);
  expect(data.reachable).toBe(false);
  expect(data.issues.map((i) => i.code)).toEqual(
    expect.arrayContaining(['https_downgrade', 'redirect_loop']),
  );
});
it('keeps completed hops when a later hostname fails DNS', async () => {
  let count = 0;
  const { data } = await createRedirectTrace({
    resolver: {
      lookup: async () => {
        if (count++) throw new Error('secret');
        return [{ address: '93.184.216.34', family: 4 }];
      },
    },
    fetcher: async () => response(302, { location: 'https://other.example/' }),
  }).handler(input, context);
  expect(data.hops).toHaveLength(1);
  expect(data.finalUrl).toBe('https://other.example/');
  expect(JSON.stringify(data)).not.toContain('secret');
});
it('blocks mixed and rebound redirect DNS before connecting', async () => {
  let count = 0;
  const fetcher = vi.fn<Fetcher>(async () => response(302, { location: '/next' }));
  const { data } = await createRedirectTrace({
    resolver: {
      lookup: async () =>
        count++
          ? [
              { address: '93.184.216.34', family: 4 },
              { address: '10.0.0.1', family: 4 },
            ]
          : [{ address: '93.184.216.34', family: 4 }],
    },
    fetcher,
  }).handler(input, context);
  expect(data.issues.map((i) => i.code)).toContain('unsafe_destination');
  expect(fetcher).toHaveBeenCalledOnce();
});
it('reports an actual HTTP timer abort without waiting ten seconds', async () => {
  vi.useFakeTimers();
  try {
    const fetcher: Fetcher = async (_url, { signal }) =>
      new Promise((_resolve, reject) =>
        signal.addEventListener('abort', () => reject(signal.reason), { once: true }),
      );
    const pending = createUptimeCheck({ resolver, fetcher }).handler(input, context);
    await vi.advanceTimersByTimeAsync(10001);
    expect((await pending).data.issues[0]!.code).toBe('timeout');
  } finally {
    vi.useRealTimers();
  }
});
it('treats unanimous NXDOMAIN or empty answers as consistent observations', async () => {
  for (const code of ['ENOTFOUND', 'ENODATA']) {
    const { data } = await createDnsPropagationCheck({
      backend: () => ({
        resolve: async () => {
          throw Object.assign(new Error(), { code });
        },
      }),
    }).handler({ hostname: 'example.com', recordType: 'A' }, context);
    expect(data.consistent).toBe(true);
    expect(data.resolvers.map((r) => r.status)).toEqual(
      Array(3).fill(code === 'ENOTFOUND' ? 'nxdomain' : 'empty'),
    );
  }
});
