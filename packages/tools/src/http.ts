import { performance } from 'node:perf_hooks';
import { Agent, fetch, type Dispatcher } from 'undici';
import { z } from 'zod';
import {
  UnsafeDestinationError,
  parsePublicHttpUrl,
  resolvePublicHost,
  systemResolver,
  type AddressResolver,
} from './network.js';
import { defineTool } from './types.js';

const MAX_REDIRECTS = 5;
const MAX_BYTES = 256 * 1024;
const TIMEOUT_MS = 10_000;
const securityHeaderNames = [
  'strict-transport-security',
  'content-security-policy',
  'x-content-type-options',
  'x-frame-options',
  'referrer-policy',
  'permissions-policy',
];

export const httpInspectInput = z.object({ url: z.url().max(2048) });
interface FetchOptions {
  method: string;
  headers: Record<string, string>;
  signal: AbortSignal;
  maxRedirections: number;
  dispatcher: Dispatcher;
}
export type Fetcher = (
  input: string,
  init: FetchOptions,
) => Promise<{ status: number; headers: HeadersLike; body: ReadableBody | null }>;

interface HeadersLike {
  get(name: string): string | null;
  forEach(callback: (value: string, key: string) => void): void;
}

interface ReadableBody {
  getReader(): {
    read(): Promise<{ done: boolean; value?: unknown }>;
    cancel(reason?: unknown): Promise<void>;
  };
}

async function drainBounded(
  body: ReadableBody | null,
  limit: number,
  signal: AbortSignal,
  chunks?: Uint8Array[],
): Promise<number> {
  if (!body) {
    signal.throwIfAborted();
    return 0;
  }
  const reader = body.getReader();
  let total = 0;
  try {
    while (true) {
      signal.throwIfAborted();
      const { done, value } = await reader.read();
      signal.throwIfAborted();
      if (done) return total;
      if (!(value instanceof Uint8Array)) throw new Error('Unexpected response body chunk');
      total += value.byteLength;
      if (total > limit) throw new Error(`Response exceeds ${limit} byte limit`);
      chunks?.push(value);
    }
  } finally {
    await reader.cancel().catch(() => undefined);
  }
}

function safeHeaders(headers: HeadersLike): Record<string, string> {
  const out: Record<string, string> = {};
  headers.forEach((value, key) => {
    if (!['set-cookie', 'proxy-authenticate'].includes(key.toLowerCase())) out[key] = value;
  });
  return out;
}

export interface HttpDependencies {
  resolver?: AddressResolver;
  fetcher?: Fetcher;
}
export class HttpDiagnosticError extends Error {
  constructor(
    public code: string,
    public finalUrl: string,
    public redirects: Array<{ status: number; url: string }>,
    message: string,
  ) {
    super(message);
  }
}
export function createHttpInspect(
  deps: HttpDependencies = {},
  options: {
    aggregateBodyLimit?: boolean;
    allowDestination?: (url: URL) => boolean;
    text?: boolean;
    followRedirects?: boolean;
    diagnostics?: boolean;
  } = {},
) {
  const resolver = deps.resolver ?? systemResolver;
  return defineTool({
    name: 'http_inspect',
    displayName: 'HTTP Inspect',
    priceSats: 2,
    description: 'Inspect a public HTTP/HTTPS endpoint, redirects, headers, and security posture.',
    longDescription:
      'Fetches a bounded response while blocking private destinations and validating every redirect.',
    inputSchema: httpInspectInput,
    docs: { category: 'Network', examples: [{ url: 'https://example.com' }] },
    async handler({ url: rawUrl }, context) {
      const started = performance.now();
      const redirects: Array<{ status: number; url: string }> = [];
      let current = parsePublicHttpUrl(rawUrl);
      let remaining = MAX_BYTES;
      const visited = new Set<string>();
      for (let count = 0; count <= MAX_REDIRECTS; count++) {
        context.signal?.throwIfAborted();
        if (options.allowDestination && !options.allowDestination(current))
          throw new UnsafeDestinationError();
        if (options.diagnostics && visited.has(current.href))
          throw new HttpDiagnosticError('redirect_loop', current.href, redirects, 'Redirect loop');
        visited.add(current.href);
        let addresses;
        try {
          addresses = await resolvePublicHost(current.hostname, resolver);
        } catch (error) {
          if (options.diagnostics && error instanceof UnsafeDestinationError)
            throw new HttpDiagnosticError(
              'unsafe_destination',
              current.href,
              redirects,
              error.message,
            );
          if (options.diagnostics)
            throw new HttpDiagnosticError(
              'http_failed',
              current.href,
              redirects,
              'DNS resolution failed',
            );
          throw error;
        }
        context.signal?.throwIfAborted();
        const pinned = addresses[0]!;
        const dispatcher = new Agent({
          ...(options.aggregateBodyLimit ? { maxResponseSize: remaining, allowH2: false } : {}),
          connect: {
            lookup: (_host, options, callback) => {
              // Node's automatic family selection requests an array with all: true.
              // Return only the validated, pinned address in either callback shape.
              if (options.all) callback(null, [pinned]);
              else callback(null, pinned.address, pinned.family);
            },
          },
        });
        const controller = new AbortController();
        const timeout = setTimeout(
          () => controller.abort(new Error('HTTP inspection timed out')),
          TIMEOUT_MS,
        );
        const abort = () => controller.abort(context.signal?.reason);
        context.signal?.addEventListener('abort', abort, { once: true });
        if (context.signal?.aborted) abort();
        try {
          const requestHeaders: Record<string, string> = {
            'user-agent': 'InvokeWorks/0.1 (+https://invokeworks.dev)',
          };
          if (options.aggregateBodyLimit) requestHeaders['accept-encoding'] = 'identity';
          const response = deps.fetcher
            ? await deps.fetcher(current.href, {
                method: 'GET',
                headers: requestHeaders,
                signal: controller.signal,
                maxRedirections: 0,
                dispatcher,
              })
            : await fetch(current, {
                method: 'GET',
                redirect: 'manual',
                headers: {
                  ...requestHeaders,
                  accept: '*/*',
                },
                signal: controller.signal,
                dispatcher,
              });
          if (options.aggregateBodyLimit) {
            const encoding = response.headers.get('content-encoding');
            if (encoding && encoding.trim().toLowerCase() !== 'identity') {
              await response.body?.getReader().cancel();
              throw new Error('Encoded response outside body budget');
            }
          }
          if (
            options.followRedirects !== false &&
            [301, 302, 303, 307, 308].includes(response.status)
          ) {
            const location = response.headers.get('location');
            const bytes = await drainBounded(response.body, remaining, controller.signal);
            if (options.aggregateBodyLimit) {
              remaining -= bytes;
              if (remaining <= 0) throw new Error('Body budget exhausted');
            }
            if (!location)
              throw new HttpDiagnosticError(
                'redirect_missing_location',
                current.href,
                redirects,
                'Redirect response lacks a Location header',
              );
            if (count === MAX_REDIRECTS)
              throw new HttpDiagnosticError(
                'excessive_redirects',
                current.href,
                redirects,
                `Exceeded ${MAX_REDIRECTS} redirects`,
              );
            redirects.push({ status: response.status, url: current.href });
            try {
              current = parsePublicHttpUrl(new URL(location, current).href);
              if (options.diagnostics) current.hash = '';
            } catch {
              throw new HttpDiagnosticError(
                'invalid_redirect_target',
                current.href,
                redirects,
                'Invalid redirect target',
              );
            }
            continue;
          }
          const chunks: Uint8Array[] = [];
          const bytesRead = await drainBounded(
            response.body,
            remaining,
            controller.signal,
            options.text ? chunks : undefined,
          );
          const headers = safeHeaders(response.headers);
          return {
            data: {
              ...(options.text ? { bodyText: Buffer.concat(chunks).toString('utf8') } : {}),
              status: response.status,
              finalUrl: current.href,
              redirects,
              headers,
              contentType: response.headers.get('content-type'),
              contentLength: response.headers.get('content-length'),
              bytesRead,
              elapsedMs: Math.round(performance.now() - started),
              securityHeaders: Object.fromEntries(
                securityHeaderNames.map((name) => [name, response.headers.get(name)]),
              ),
            },
          };
        } catch (error) {
          if (!options.diagnostics || error instanceof HttpDiagnosticError) throw error;
          let code = 'http_failed';
          const cause = error instanceof Error && error.cause ? error.cause : error;
          const nativeCode =
            typeof cause === 'object' && cause && 'code' in cause ? String(cause.code) : '';
          if (controller.signal.aborted || /TIMEOUT|TIMEDOUT/.test(nativeCode)) code = 'timeout';
          else if (/TLS|CERT|SSL/.test(nativeCode)) code = 'tls_failed';
          throw new HttpDiagnosticError(code, current.href, redirects, 'HTTP inspection failed');
        } finally {
          clearTimeout(timeout);
          context.signal?.removeEventListener('abort', abort);
          await dispatcher.close();
        }
      }
      throw new Error('Redirect limit exceeded');
    },
  });
}
