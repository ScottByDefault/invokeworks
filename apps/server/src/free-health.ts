import { Hono } from 'hono';
import { bodyLimit } from 'hono/body-limit';
import {
  auditSite,
  createHttpInspect,
  websiteHealth,
  type SiteAuditDependencies,
  type Fetcher,
} from '@invokeworks/tools';
import { z } from 'zod';

// Local harness only. The server entrypoint supplies no free-route dependencies.
export interface FreeHealthOptions extends Required<
  Pick<SiteAuditDependencies, 'resolver' | 'dns' | 'tls'>
> {
  reserve?(key: string, kind: 'challenge' | 'scan'): false | (() => void);
  pow: {
    challenge(
      key: string,
      host: string,
      signal: AbortSignal,
    ): Promise<{ status: number; data?: unknown }>;
    verify(key: string, host: string, proof: string, signal: AbortSignal): Promise<number>;
  };
  fetcher: Fetcher;
  enabled(): boolean;
  clientKey(request: Request, peer: unknown): string | null;
}
const input = z.strictObject({
  hostname: z
    .string()
    .max(253)
    .toLowerCase()
    .regex(/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/),
});
export function freeHealth(options: FreeHealthOptions) {
  const app = new Hono();
  let active = 0;
  let attempts: { at: number; key: string }[] = [];
  let issues: typeof attempts = [];
  app.on('POST', ['/', '/challenge'], bodyLimit({ maxSize: 512 }), async (c) => {
    c.header('Cache-Control', 'no-store');
    if (c.req.header('content-type')?.split(';')[0] !== 'application/json')
      return c.json({ error: 'expected_json' }, 415);
    const parsed = input.safeParse(await c.req.json().catch(() => null));
    if (
      !parsed.success ||
      /\.(localhost|local|localdomain|internal|home|lan|arpa|onion|invalid|test|example)$/.test(
        parsed.data.hostname,
      )
    )
      return c.json({ error: 'invalid_hostname' }, 400);
    if (
      ![options.fetcher, options.resolver?.lookup, options.dns, options.tls].every(
        (fn) => typeof fn === 'function',
      )
    )
      return c.json({ error: 'disabled' }, 503);
    let key: string | null;
    try {
      key = options.enabled() === true ? options.clientKey(c.req.raw, c.env) : null;
    } catch {
      key = null;
    }
    if (typeof key !== 'string' || !key.trim() || key.length > 128)
      return c.json({ error: 'disabled' }, 503);
    const now = performance.now();
    const target = parsed.data.hostname;
    const issuing = c.req.path.endsWith('/challenge');
    issues = issues.filter((a) => now - a.at < 60000);
    attempts = attempts.filter((a) => now - a.at < 60000);
    const window = issuing ? issues : attempts;
    if (active >= 2 || window.length >= 12 || window.filter((a) => a.key === key).length >= 3)
      return c.json({ error: 'limit' }, 429);
    let release: (() => void) | undefined;
    try {
      if (options.reserve) {
        const slot = options.reserve(key, issuing ? 'challenge' : 'scan');
        if (typeof slot !== 'function') return c.json({ error: 'limit' }, 429);
        release = slot;
      }
    } catch {
      return c.json({ error: 'disabled' }, 503);
    }
    window.push({ at: now, key });
    active++;
    const controller = new AbortController();
    const { signal } = controller;
    const deadline = new Promise<never>((_, reject) =>
      signal.addEventListener('abort', () => reject(signal.reason), { once: true }),
    );
    let timer = setTimeout(() => controller.abort(), 3500);
    let stopped = false;
    function checkEnabled() {
      try {
        if (options.enabled() === true) return;
      } catch {
        /* Store unavailable: stop. */
      }
      stopped = true;
      controller.abort();
    }
    const watch = setInterval(checkEnabled, 100);
    signal.addEventListener('abort', () => clearInterval(watch), { once: true });
    const work = (async () => {
      if (issuing) {
        const result = await options.pow.challenge(key, target, signal);
        checkEnabled();
        signal.throwIfAborted();
        if (result.status === 200 && result.data) return c.json(result.data);
        return c.json({ error: 'challenge_denied' }, result.status === 429 ? 429 : 503);
      }
      const proof = c.req.header('x-iw-proof');
      if (!proof || proof.length > 100) return c.json({ error: 'proof_required' }, 403);
      const status = await options.pow.verify(key, target, proof, signal);
      checkEnabled();
      signal.throwIfAborted();
      if (status !== 200)
        return c.json({ error: 'proof_denied' }, status === 429 ? 429 : status === 403 ? 403 : 503);
      clearTimeout(timer);
      timer = setTimeout(() => controller.abort(), 5000);
      const resolver = {
        lookup: async (host: string) => {
          signal.throwIfAborted();
          const records = await options.resolver.lookup(host);
          signal.throwIfAborted();
          return records;
        },
      };
      const roots = new Set([`https://${target}/`, `https://www.${target}/`]);
      const http = createHttpInspect(
        { resolver, fetcher: options.fetcher },
        {
          aggregateBodyLimit: true,
          allowDestination: (url) => roots.has(url.href),
          diagnostics: true,
        },
      ).handler;
      try {
        return c.json(
          websiteHealth(
            await auditSite(
              { target },
              { correlationId: 'free', signal },
              { resolver, dns: options.dns, tls: options.tls, http },
            ),
          ),
        );
      } catch {
        return c.json({ error: 'unavailable' }, 422);
      }
    })().finally(() => {
      // Never recycle a slot on response timeout. A failed delete leaves capacity closed.
      active--;
      clearInterval(watch);
      clearTimeout(timer);
      release?.();
    });
    try {
      return await Promise.race([work, deadline]);
    } catch {
      return signal.aborted && !stopped
        ? c.json({ error: 'unavailable' }, 504)
        : c.json({ error: 'disabled' }, 503);
    }
  });
  return app;
}
