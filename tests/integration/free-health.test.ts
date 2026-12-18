import { it, expect, vi, afterEach } from 'vitest';
import { parseEnv } from '@invokeworks/shared';
import { createApp } from '../../apps/server/src/app.js';
import type { Fetcher, SiteAuditDependencies } from '@invokeworks/tools';
const invoke = vi.fn();
const close: Array<() => Promise<void>> = [];
afterEach(async () => {
  await Promise.all(close.splice(0).map((fn) => fn()));
  expect(invoke).not.toHaveBeenCalled();
});
it('stops stalled scans without freeing slots or starting fetches', async () => {
  vi.useFakeTimers();
  try {
    const { options, send, lookup, fetcher } = setup();
    let finish!: () => void;
    const gate = new Promise<void>((r) => {
      finish = r;
    });
    lookup.mockImplementation(async () => {
      await gate;
      return [{ address: '93.184.216.34', family: 4 as const }];
    });
    const jobs = Promise.all([send(), send()]);
    await vi.advanceTimersByTimeAsync(1);
    expect(lookup).toHaveBeenCalledTimes(2);
    options.enabled = () => false;
    await vi.advanceTimersByTimeAsync(250);
    options.enabled = () => true;
    expect((await send()).status).toBe(429);
    finish();
    expect((await jobs).map((x) => x.status)).toEqual([503, 503]);
    await vi.advanceTimersByTimeAsync(1);
    expect(fetcher).not.toHaveBeenCalled();
    expect((await send()).status).toBe(200);
  } finally {
    vi.useRealTimers();
  }
});
it('times out uncooperative proof checks without admitting late success', async () => {
  vi.useFakeTimers();
  try {
    const { options, send, lookup } = setup();
    let finish!: () => void;
    const gate = new Promise<void>((r) => {
      finish = r;
    });
    options.pow.verify = async () => {
      await gate;
      return 200;
    };
    const statuses: number[] = [];
    const jobs = Promise.all([send(), send()].map(async (p) => statuses.push((await p).status)));
    await vi.advanceTimersByTimeAsync(3501);
    expect(statuses).toEqual([504, 504]);
    expect((await send()).status).toBe(429);
    finish();
    await jobs;
    await vi.advanceTimersByTimeAsync(1);
    expect(lookup).not.toHaveBeenCalled();
    expect((await send()).status).toBe(200);
  } finally {
    vi.useRealTimers();
  }
});
it('stops before redirect DNS when the first body exhausts the scan budget', async () => {
  const { fetcher, lookup, send } = setup();
  fetcher.mockResolvedValueOnce(
    new Response(new Uint8Array(256 * 1024), {
      status: 302,
      headers: { location: 'https://www.example.com/' },
    }),
  );
  const response = await send();
  expect(fetcher).toHaveBeenCalledTimes(1);
  expect(lookup).toHaveBeenCalledTimes(2);
  expect((await response.json()).checks[2].state).toBe('unavailable');
});
it.each([
  [1, 'checked'],
  [2, 'unavailable'],
])('shares remaining allowance with final body of %i bytes', async (size, state) => {
  const { fetcher, send } = setup();
  fetcher
    .mockResolvedValueOnce(
      new Response(new Uint8Array(256 * 1024 - 1), {
        status: 302,
        headers: { location: 'https://www.example.com/' },
      }),
    )
    .mockResolvedValueOnce(new Response(new Uint8Array(size)));
  expect((await (await send()).json()).checks[2].state).toBe(state);
  expect(fetcher).toHaveBeenCalledTimes(2);
});
it('keeps free request data out of access logs and response IDs', async () => {
  const { app, logger, send } = setup();
  await send('sensitive.example.com');
  for (const path of [
    '/free/website-health',
    '/free/website-health/challenge',
    '/free/website-health/private-marker',
  ]) {
    const res = await app.request(path + '?q=private-marker', {
      method: 'POST',
      headers: {
        'x-request-id': 'private-marker',
        'x-iw-proof': 'private-marker',
        'content-type': 'application/json',
      },
      body: JSON.stringify({ hostname: 'sensitive.example.com' }),
    });
    expect(res.headers.get('x-request-id')).not.toBe('private-marker');
  }
  expect(logger.info).toHaveBeenCalledTimes(4);
  expect(JSON.stringify(logger.info.mock.calls)).not.toMatch(
    /private-marker|sensitive|test-only|secret/,
  );
  expect(logger.error).not.toHaveBeenCalled();
});
function setup(enabled = true, production = false) {
  const lookup = vi.fn<(host: string) => Promise<{ address: string; family: 4 }[]>>(async () => [
    { address: '93.184.216.34', family: 4 as const },
  ]);
  const fetcher = vi.fn<Fetcher>(async () => ({
    status: 200,
    headers: new Headers({ 'set-cookie': 'secret' }),
    body: null,
  }));
  const dns: NonNullable<SiteAuditDependencies['dns']> = async ({ hostname, recordType }) => ({
    data: { hostname, recordType, records: ['sample'] },
  });
  const options = {
    pow: {
      challenge: async () => ({ status: 200 as const, data: {} }),
      verify: async (_key: string, _host: string, proof: string): Promise<number> =>
        proof === 'test-only' ? 200 : 403,
    },
    enabled: () => true,
    clientKey: (): string | null => 'client',
    resolver: { lookup },
    fetcher,
    dns,
    tls: async () => {
      throw Error('secret');
    },
  };
  const logger = { info: vi.fn(), error: vi.fn() };
  const { app, close: stop } = createApp(
    parseEnv(
      production
        ? { NODE_ENV: 'production', LIVEAUTH_PUBLIC_KEY: 'fixture' }
        : { NODE_ENV: 'test' },
    ),
    {
      logger,
      liveAuth: { invoke },
      ...(enabled ? { freeHealth: options } : {}),
    },
  );
  close.push(stop);
  const send = (hostname = 'example.com', extra = {}) =>
    app.request('/free/website-health', {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-iw-proof': 'test-only' },
      body: JSON.stringify({ hostname, ...extra }),
    });
  return { options, lookup, fetcher, send, app, logger };
}
it('is absent by default; an injected local request returns only a safe report', async () => {
  expect((await setup(false).send()).status).toBe(404);
  const { send, fetcher } = setup();
  const response = await send();
  expect(response.status).toBe(200);
  expect(response.headers.get('cache-control')).toContain('no-store');
  const report = await response.json();
  expect(report).toMatchObject({ hostname: 'example.com', complete: false });
  expect(JSON.stringify(report)).not.toContain('secret');
  expect(fetcher.mock.calls[0]?.[0]).toBe('https://example.com/');
});
it('denies non-host input, tool dispatch and mixed resolution before fetching', async () => {
  const { send, lookup, fetcher } = setup();
  for (const host of [
    '127.0.0.1',
    'local',
    'example.com:443',
    'https://example.com',
    'foo.local',
    'example.com/x',
    'example.com?secret',
  ])
    expect((await send(host)).status).toBe(400);
  expect((await send('example.com', { tool: 'site_audit' })).status).toBe(400);
  expect(lookup).not.toHaveBeenCalled();
  lookup.mockResolvedValueOnce([
    { address: '93.184.216.34', family: 4 },
    { address: '10.1.2.3', family: 4 },
  ]);
  expect((await send()).status).toBe(422);
  expect(fetcher).not.toHaveBeenCalled();
});
it.each([
  'http://example.com/',
  'https://example.com:444/',
  'https://example.com/path',
  'https://other.com/',
  'https://example.com/?key=secret',
  'https://127.0.0.1/',
])('stops before fetching forbidden redirect %s', async (location) => {
  const { send, fetcher, lookup } = setup();
  fetcher.mockResolvedValueOnce({ status: 302, headers: new Headers({ location }), body: null });
  const result = await send();
  expect(fetcher).toHaveBeenCalledTimes(1);
  expect(lookup).toHaveBeenCalledTimes(2);
  expect(await result.text()).not.toContain('secret');
});
it('revalidates an allowed www redirect and blocks private answers', async () => {
  const { send, fetcher, lookup } = setup();
  lookup.mockImplementation(async (host) => [
    { address: host.startsWith('www.') ? '10.0.0.1' : '93.184.216.34', family: 4 },
  ]);
  fetcher.mockResolvedValueOnce({
    status: 301,
    headers: new Headers({ location: 'https://www.example.com/' }),
    body: null,
  });
  await send();
  expect(lookup).toHaveBeenCalledWith('www.example.com');
  expect(fetcher).toHaveBeenCalledTimes(1);
});
it('fails closed on disable, missing identity or broken control', async () => {
  const { send, options, lookup } = setup();
  options.enabled = () => false;
  expect((await send()).status).toBe(503);
  options.enabled = () => true;
  options.clientKey = () => null;
  expect((await send()).status).toBe(503);
  options.clientKey = () => {
    throw Error('secret');
  };
  expect((await send()).status).toBe(503);
  expect(lookup).not.toHaveBeenCalled();
});
it('caps attempts per client and globally without sharing cached results', async () => {
  const { send, options, fetcher } = setup();
  for (let i = 0; i < 3; i++) expect((await send()).status).toBe(200);
  expect((await send()).status).toBe(429);
  for (let i = 3; i < 12; i++) {
    options.clientKey = () => String(i);
    expect((await send()).status).toBe(200);
  }
  options.clientKey = () => 'new';
  expect((await send()).status).toBe(429);
  expect(fetcher).toHaveBeenCalledTimes(12);
});
it('retains both concurrency slots until timed-out work settles', async () => {
  vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
  try {
    const { send, lookup, fetcher } = setup();
    const pending = Promise.withResolvers<{ address: string; family: 4 }[]>();
    lookup.mockImplementation(() => pending.promise);
    const first = send(),
      second = send();
    await vi.advanceTimersByTimeAsync(0);
    expect(lookup).toHaveBeenCalledTimes(2);
    const third = send();
    await vi.advanceTimersByTimeAsync(5001);
    expect(lookup).toHaveBeenCalledTimes(2);
    expect((await third).status).toBe(429);
    expect((await first).status).toBe(504);
    expect((await second).status).toBe(504);
    expect((await send()).status).toBe(429);
    pending.resolve([{ address: '93.184.216.34', family: 4 }]);
    await vi.advanceTimersByTimeAsync(1);
    expect(fetcher).not.toHaveBeenCalled();
    expect((await send()).status).toBe(200);
  } finally {
    vi.useRealTimers();
  }
});
it('never mounts in production even with injected dependencies', async () => {
  const { send, lookup } = setup(true, true);
  expect((await send()).status).toBe(404);
  expect(lookup).not.toHaveBeenCalled();
});
it('rejects missing fixture dependencies before resolving', async () => {
  const { send, options, lookup } = setup();
  Object.assign(options, { fetcher: null });
  lookup.mockRejectedValue(new Error('stop'));
  expect((await send()).status).toBe(503);
  expect(lookup).not.toHaveBeenCalled();
});
it('rejects oversized input without resolution', async () => {
  const { send, lookup } = setup();
  expect((await send('a'.repeat(600))).status).toBe(413);
  expect(lookup).not.toHaveBeenCalled();
});
it.runIf(process.env.IW_LOCAL_BENCH === '1')('measures fixture processing only', async () => {
  const samples: number[] = [];
  const sizes: number[] = [];
  const { send, options } = setup();
  let n = 0;
  options.clientKey = () => String(Math.floor(n / 3));
  const cpu = process.cpuUsage();
  const rss = process.memoryUsage().rss;
  for (; n < 12; n++) {
    const start = performance.now();
    const response = await send();
    sizes.push((await response.arrayBuffer()).byteLength);
    samples.push(performance.now() - start);
    expect(response.status).toBe(200);
  }
  const used = process.cpuUsage(cpu);
  samples.sort((a, b) => a - b);
  console.log(
    'IW_BENCH',
    JSON.stringify({
      n,
      medianMs: (samples[5] + samples[6]) / 2,
      maxMs: samples.at(-1),
      cpuMs: (used.user + used.system) / 1000,
      rssChangeBytes: process.memoryUsage().rss - rss,
      maxJsonBytes: Math.max(...sizes),
    }),
  );
});
it('requires proof before any lookup', async () => {
  const { app, lookup } = setup();
  const res = await app.request('/free/website-health', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ hostname: 'example.com' }),
  });
  expect(res.status).toBe(403);
  expect(lookup).not.toHaveBeenCalled();
});
it('limits challenge issuance separately and fails closed on provider errors', async () => {
  const { options, app, send, lookup } = setup();
  const challenge = () =>
    app.request('/free/website-health/challenge', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ hostname: 'example.com' }),
    });
  expect((await challenge()).status).toBe(200);
  options.pow.challenge = async () => {
    throw Error();
  };
  expect((await challenge()).status).toBe(503);
  options.pow.verify = async () => 429;
  expect((await send()).status).toBe(429);
  options.pow.verify = async () => {
    throw Error();
  };
  expect((await send()).status).toBe(503);
  expect(lookup).not.toHaveBeenCalled();
});
