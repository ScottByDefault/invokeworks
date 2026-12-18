import { createServer } from 'node:http';
import { once } from 'node:events';
import { request } from 'undici';
import { describe, expect, it, vi } from 'vitest';
import { createHttpInspect } from './http.js';

const context = { correlationId: 'test' };
const publicResolver = {
  lookup: vi.fn(async () => [{ address: '93.184.216.34', family: 4 as const }]),
};

describe('http_inspect', () => {
  it('returns structured inspection output', async () => {
    const fetcher = vi.fn(async () => ({
      status: 200,
      headers: new Headers({
        'content-type': 'text/plain',
        'content-security-policy': "default-src 'none'",
      }),
      body: new Response('hello').body,
    }));
    const result = await createHttpInspect({ resolver: publicResolver, fetcher }).handler(
      { url: 'https://example.com' },
      context,
    );
    expect(result.data).toMatchObject({
      status: 200,
      finalUrl: 'https://example.com/',
      bytesRead: 5,
    });
    expect(fetcher).toHaveBeenCalledOnce();
  });
  it('blocks redirect to a forbidden address before the second fetch', async () => {
    const fetcher = vi.fn(async () => ({
      status: 302,
      headers: new Headers({ location: 'http://169.254.169.254/latest/meta-data' }),
      body: null,
    }));
    const tool = createHttpInspect({ resolver: publicResolver, fetcher });
    await expect(tool.handler({ url: 'https://example.com' }, context)).rejects.toThrow(
      'publicly routable',
    );
    expect(fetcher).toHaveBeenCalledOnce();
  });
  it('blocks a hostname resolving to private space without fetching', async () => {
    const fetcher = vi.fn();
    const tool = createHttpInspect({
      resolver: { lookup: async () => [{ address: '10.0.0.4', family: 4 }] },
      fetcher,
    });
    await expect(tool.handler({ url: 'https://internal.example' }, context)).rejects.toThrow();
    expect(fetcher).not.toHaveBeenCalled();
  });
  it('enforces the response-size ceiling', async () => {
    const fetcher = vi.fn(async () => ({
      status: 200,
      headers: new Headers(),
      body: new Response(new Uint8Array(256 * 1024 + 1)).body,
    }));
    await expect(
      createHttpInspect({ resolver: publicResolver, fetcher }).handler(
        { url: 'https://example.com' },
        context,
      ),
    ).rejects.toThrow('byte limit');
  });
});
it('does not start IO after cancellation during resolution', async () => {
  const ac = new AbortController();
  const fetcher = vi.fn(async () => new Response());
  const deps = { fetcher };
  const task = createHttpInspect({
    ...deps,
    resolver: {
      lookup: async () => {
        ac.abort();
        return publicResolver.lookup();
      },
    },
  }).handler({ url: 'https://example.com' }, { ...context, signal: ac.signal });
  await expect(task).rejects.toThrow();
  expect(fetcher).not.toHaveBeenCalled();
});
it('cancels the reader before a second read after abort', async () => {
  const ac = new AbortController();
  const cancel = vi.fn(async () => {});
  const read = vi
    .fn(async () => ({ done: true }))
    .mockImplementationOnce(async () => {
      ac.abort();
      return { done: false, value: new Uint8Array(1) };
    });
  const fetcher = async () => ({
    status: 200,
    headers: new Headers(),
    body: { getReader: () => ({ read, cancel }) },
  });
  await expect(
    createHttpInspect({ resolver: publicResolver, fetcher }).handler(
      { url: 'https://example.com' },
      { ...context, signal: ac.signal },
    ),
  ).rejects.toThrow();
  expect(read).toHaveBeenCalledTimes(1);
  expect(cancel).toHaveBeenCalledOnce();
});
it('skips resolution for an already cancelled request', async () => {
  const lookup = vi.fn(async () => []);
  await expect(
    createHttpInspect({ resolver: { lookup }, fetcher: vi.fn(async () => new Response()) }).handler(
      { url: 'https://example.com' },
      { ...context, signal: AbortSignal.abort() },
    ),
  ).rejects.toThrow();
  expect(lookup).not.toHaveBeenCalled();
});
it.each([1, 2])('limits loopback transport on the second hop with %i final bytes', async (size) => {
  let hits = 0;
  const server = createServer((_req, res) => {
    if (++hits === 1) {
      res.writeHead(302, { location: 'https://www.example.com/' });
      res.end(Buffer.alloc(256 * 1024 - 1));
    } else res.end(Buffer.alloc(size));
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  try {
    const address = server.address();
    if (!address || typeof address === 'string') throw Error('missing loopback port');
    let transportError = '';
    const tool = createHttpInspect(
      {
        resolver: publicResolver,
        fetcher: async (_url, { dispatcher, signal, headers }) => {
          try {
            const resp = await request(`http://127.0.0.1:${address.port}/`, {
              dispatcher,
              signal,
              headers,
            });
            const bytes = await resp.body.arrayBuffer();
            return new Response(bytes, {
              status: resp.statusCode,
              headers: resp.headers.location ? { location: String(resp.headers.location) } : {},
            });
          } catch (e) {
            transportError = (e as { code: string }).code;
            throw e;
          }
        },
      },
      { aggregateBodyLimit: true },
    );
    const task = tool.handler({ url: 'https://example.com/' }, context);
    if (size === 1) await task;
    else await expect(task).rejects.toThrow();
    expect(hits).toBe(2);
    expect(transportError).toBe(size === 1 ? '' : 'UND_ERR_RES_EXCEEDED_MAX_SIZE');
  } finally {
    server.closeAllConnections();
    server.close();
  }
});
it('requests identity and cancels encoded bodies before reading in budget mode', async () => {
  const cancel = vi.fn(async () => {}),
    read = vi.fn(async () => ({ done: true }));
  let encoding;
  const tool = createHttpInspect(
    {
      resolver: publicResolver,
      fetcher: async (_url, { headers }) => {
        encoding = headers['accept-encoding'];
        return {
          status: 200,
          headers: new Headers({ 'content-encoding': 'gzip' }),
          body: { getReader: () => ({ read, cancel }) },
        };
      },
    },
    { aggregateBodyLimit: true },
  );
  await expect(tool.handler({ url: 'https://example.com/' }, context)).rejects.toThrow();
  expect(encoding).toBe('identity');
  expect(read).not.toHaveBeenCalled();
  expect(cancel).toHaveBeenCalledOnce();
});
