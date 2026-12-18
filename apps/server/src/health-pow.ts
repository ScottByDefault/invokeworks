import { createHash } from 'node:crypto';
import { z } from 'zod';
const challengeSchema = z.object({
  projectPublicKey: z.string(),
  challengeHex: z.string().regex(/^[0-9a-f]{32}$/),
  targetHex: z.string().regex(/^[0-9a-f]{64}$/),
  difficultyBits: z.number().int().min(8).max(24),
  expiresAtUnix: z.number().int(),
  sig: z.string().regex(/^[0-9a-f]{64}$/),
});
type Challenge = z.infer<typeof challengeSchema>;
// Inject transport explicitly. Never inherit client headers, cookies or a user-supplied URL.
export function healthPow(
  origin: string,
  project: string,
  transport: (request: Request) => Promise<Response>,
  shared?: {
    save(key: string, host: string, data: Challenge): boolean;
    take(key: string, host: string, id: string): unknown;
  },
) {
  if (!project.trim() || new URL(origin).origin !== origin || !origin.startsWith('https://'))
    throw Error('Invalid PoW configuration');
  // Redeemed IDs retain only their Unix expiry and share the pending challenge cap.
  const challenges = new Map<string, { data: Challenge; key: string; host: string } | number>();
  function prune(now: number) {
    for (const [id, item] of challenges) {
      const expiry = typeof item === 'number' ? item : item.data.expiresAtUnix;
      if (expiry <= now) challenges.delete(id);
    }
  }
  async function request(signal?: AbortSignal, body?: object) {
    const headers = new Headers({ 'X-LW-Public': project });
    if (body) headers.set('content-type', 'application/json');
    return transport(
      new Request(origin + '/api/public/pow/' + (body ? 'verify' : 'challenge'), {
        headers,
        redirect: 'error',
        credentials: 'omit',
        signal: signal
          ? AbortSignal.any([signal, AbortSignal.timeout(3500)])
          : AbortSignal.timeout(3500),
        ...(body ? { method: 'POST', body: JSON.stringify(body) } : { method: 'GET' }),
      }),
    );
  }
  return {
    async challenge(key: string, host: string, signal?: AbortSignal) {
      prune(Math.floor(Date.now() / 1000));
      if (challenges.size >= 64) return { status: 429 };
      const res = await request(signal);
      signal?.throwIfAborted();
      if (res.status !== 200) return { status: res.status === 429 ? 429 : 503 };
      const data = challengeSchema.parse(await res.json());
      const now = Math.floor(Date.now() / 1000);
      prune(now);
      if (
        data.projectPublicKey !== project ||
        data.expiresAtUnix <= now ||
        data.targetHex !==
          ((1n << BigInt(256 - data.difficultyBits)) - 1n).toString(16).padStart(64, '0') ||
        challenges.has(data.challengeHex) ||
        challenges.size >= 64
      )
        return { status: 503 };
      if (shared) {
        if (!shared.save(key, host, data)) return { status: 503 };
      } else challenges.set(data.challengeHex, { key, host, data });
      const safe = challengeSchema.omit({ sig: true }).parse(data);
      return { status: 200, data: safe };
    },
    async verify(key: string, host: string, proof: string, signal?: AbortSignal) {
      const match = /^([a-f0-9]{32}):([1-9][0-9]{0,14})$/.exec(proof);
      if (!match) return 403;
      const challengeHex = match[1]!,
        nonce = Number(match[2]);
      const stored = shared?.take(key, host, challengeHex);
      const item = shared
        ? stored
          ? { key, host, data: challengeSchema.parse(stored) }
          : undefined
        : challenges.get(challengeHex);
      if (
        !item ||
        typeof item === 'number' ||
        item.data.projectPublicKey !== project ||
        item.data.challengeHex !== challengeHex
      )
        return 403;
      if (key !== item.key || host !== item.host || item.data.expiresAtUnix * 1000 <= Date.now())
        return 403;
      const { difficultyBits, sig, expiresAtUnix } = item.data;
      if (!shared) challenges.set(challengeHex, expiresAtUnix);
      const hashHex = createHash('sha256')
        .update(`${project}:${challengeHex}:${nonce}`)
        .digest('hex');
      if (hashHex > item.data.targetHex) return 403;
      const res = await request(signal, {
        challengeHex,
        nonce,
        hashHex,
        expiresAtUnix,
        difficultyBits,
        sig,
      });
      if (res.status !== 200) return res.status === 429 ? 429 : 503;
      const decision = await res.json();
      return decision.verified === true &&
        typeof decision.token === 'string' &&
        decision.token.trim() &&
        !decision.fallback
        ? 200
        : 403;
    },
  };
}
