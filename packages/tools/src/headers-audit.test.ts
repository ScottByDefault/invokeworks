import type { LookupFunction } from 'node:net';
import type * as Undici from 'undici';
import { describe, expect, it, vi } from 'vitest';
import { createHeadersAudit } from './web-diagnostics.js';
import { createHttpInspect } from './http.js';

const captured = vi.hoisted(() => ({ lookup: undefined as LookupFunction | undefined }));
// Capture the real Agent's connection options. Fetching is replaced below, so
// these tests perform no DNS, socket, LiveAuth, or production requests.
vi.mock('undici', async (importOriginal) => {
  const original = await importOriginal<typeof Undici>();
  return {
    ...original,
    Agent: class extends original.Agent {
      constructor(options: ConstructorParameters<typeof original.Agent>[0]) {
        super(options);
        const connect = options?.connect;
        captured.lookup =
          typeof connect === 'object' && 'lookup' in connect ? connect.lookup : undefined;
      }
    },
  };
});

describe('Headers Audit pinned DNS regression', () => {
  it.each([
    { all: true, address: '93.184.216.34', family: 4 as const },
    { all: false, address: '93.184.216.34', family: 4 as const },
    { all: true, address: '2606:4700:4700::1111', family: 6 as const },
    { all: false, address: '2606:4700:4700::1111', family: 6 as const },
  ])(
    'uses the Node lookup contract for $address with all=$all',
    async ({ all, address, family }) => {
      const pinned = { address, family };
      const resolver = {
        lookup: vi.fn(async () => [pinned, { address: '8.8.8.8', family: 4 as const }]),
      };
      const fetcher = vi.fn(async () => {
        const lookup = captured.lookup;
        expect(lookup).toBeTypeOf('function');
        if (!lookup) throw new Error('Agent lookup was not captured');
        const callback = vi.fn();
        lookup('example.com', { all }, callback);
        // Node's autoSelectFamily path requires LookupAddress[], not a string.
        // Before the fix, the all=true cases fail here with the scalar shape.
        if (all) expect(callback).toHaveBeenCalledExactlyOnceWith(null, [pinned]);
        else expect(callback).toHaveBeenCalledExactlyOnceWith(null, address, family);
        return {
          status: 200,
          headers: new Headers({ 'content-type': 'text/html', 'set-cookie': 'private-fixture' }),
          body: new Response('<!doctype html><title>Example Domain</title>').body,
        };
      });
      const context = { correlationId: 'headers-local-regression' };
      const tool = createHeadersAudit({ resolver, fetcher });
      const input = tool.inputSchema.parse({ url: 'https://example.com' });
      const { data } = await tool.handler(input, context);
      expect(data).toMatchObject({
        url: 'https://example.com/',
        status: 200,
        score: 80,
        evaluatedHeaders: {
          strictTransportSecurity: { present: false, value: null, applicable: true },
          contentSecurityPolicy: { present: false, value: null },
          frameAncestors: null,
          coop: null,
          corp: null,
        },
      });
      expect(data.issues.map((issue) => issue.code)).toEqual([
        'missing_hsts',
        'missing_csp',
        'missing_x_content_type_options',
        'missing_frame_protection',
        'missing_referrer_policy',
        'missing_permissions_policy',
      ]);
      expect(JSON.stringify(data)).not.toContain('private-fixture');
      expect(resolver.lookup).toHaveBeenCalledOnce();
      expect(fetcher).toHaveBeenCalledOnce();
      const inspected = await createHttpInspect({ resolver, fetcher }).handler(input, context);
      expect(inspected.data).toMatchObject({
        status: 200,
        finalUrl: 'https://example.com/',
        redirects: [],
        securityHeaders: { 'strict-transport-security': null, 'content-security-policy': null },
      });
      expect(inspected.data).not.toHaveProperty('bodyText');
    },
  );
});
