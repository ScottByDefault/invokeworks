// Real HTTP/MCP servers and SQLite ledger. Local TEST Lightning simulation only.
import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { mkdtemp, writeFile, readFile } from 'node:fs/promises';
import { createWriteStream } from 'node:fs';
import { tmpdir } from 'node:os';
import { resolve, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';
import { createHmac } from 'node:crypto';
import { Client, StreamableHTTPClientTransport } from '@modelcontextprotocol/client';
import { tools } from '../packages/tools/dist/index.js';
const require = createRequire(new URL('../packages/liveauth/package.json', import.meta.url));
const { LiveAuthMcpClient } = await import(require.resolve('@liveauth-labs/mcp-server'));
const { requestHash } = await import(require.resolve('@liveauth-labs/mcp-server/server'));
const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const backend = resolve(process.env.LIVEAUTH_REPO ?? resolve(root, '../LiveAuth'));
const work = await mkdtemp(resolve(tmpdir(), 'liveauth-caller-smoke-'));
const database = resolve(work, 'smoke.db');
const catalog = resolve(work, 'catalog.json');
await writeFile(
  catalog,
  JSON.stringify(tools.map((t) => ({ name: t.name, priceSats: t.priceSats }))),
);
function run(command, args, cwd = root) {
  const result = spawnSync(command, args, { cwd, encoding: 'utf8', env: process.env });
  if (result.status !== 0)
    throw new Error(`${command} failed: ${(result.stderr || result.stdout).slice(-3000)}`);
  return result.stdout;
}
const seed = run('dotnet', [
  'run',
  '--project',
  resolve(backend, 'scripts/CallerFundingSmokeSeed'),
  '--no-launch-profile',
  '--',
  database,
  catalog,
]);
const identity = JSON.parse(seed.trim().split('\n').at(-1));
const servers = [];
function start(command, args, env, log, cwd) {
  const out = createWriteStream(resolve(work, log));
  const child = spawn(command, args, {
    cwd,
    env: { ...process.env, ...env },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  child.stdout.pipe(out);
  child.stderr.pipe(out);
  servers.push(child);
  return child;
}
const apiPort = Number(process.env.SMOKE_API_PORT ?? 5189),
  mcpPort = Number(process.env.SMOKE_MCP_PORT ?? 5190);
const api = `http://127.0.0.1:${apiPort}`,
  mcpUrl = `http://127.0.0.1:${mcpPort}/mcp`;
const publicKey = identity.publicKey;
async function waitFor(url) {
  for (let i = 0; i < 100; i++) {
    try {
      const r = await fetch(url);
      if (r.ok) return;
    } catch {
      // Connection failures are expected while the local servers start.
    }
    await new Promise((r) => setTimeout(r, 100));
  }
  throw new Error(`Server did not start: ${url}. Diagnostics: ${work}`);
}
function snapshot() {
  const script = `import sqlite3,json,sys\nc=sqlite3.connect(sys.argv[1])\np=c.execute('select L402BalanceSats from Projects where PublicKey=?',('la_pk_invokeworks_caller_smoke',)).fetchone()[0]\ne=c.execute("select count(*),coalesce(sum(GrossSats),0),coalesce(sum(NetSats),0) from McpToolRevenueEvents where FundingMode='caller' and Status='Charged'").fetchone()\nprint(json.dumps(dict(providerBalance=p,calls=e[0],callerSpend=e[1],providerRevenue=e[2])))`;
  return JSON.parse(run('python3', ['-c', script, database]));
}
let mcp;
try {
  start(
    'dotnet',
    [resolve(backend, 'LiveAuthCore/bin/Debug/net8.0/LiveAuthCore.dll')],
    {
      ASPNETCORE_ENVIRONMENT: 'Development',
      ASPNETCORE_URLS: api,
      ConnectionStrings__Default: `Data Source=${database}`,
      LiveAuth__DemoProjectId: identity.projectId,
      LiveAuth__PowHmacSecret: 'isolated-test-pow-key-not-for-production',
      Jwt__SigningKey: 'isolated-test-jwt-key-at-least-32-bytes',
      Jwt__Issuer: 'LiveAuth',
      Jwt__Audience: 'LiveAuthUsers',
      Mcp__ReceiptSigningKey: 'isolated-test-receipt-key-not-for-production',
      Lnd__UseMock: 'true',
      DevLogin__MockLightningIdentity: 'false',
      Resend__ApiKey: 'unused-test',
      Logging__LogLevel__Default: 'Warning',
    },
    'backend.log',
    resolve(backend, 'LiveAuthCore'),
  );
  start(
    'node',
    ['apps/server/dist/index.js'],
    {
      NODE_ENV: 'test',
      HOST: '127.0.0.1',
      PORT: String(mcpPort),
      LIVEAUTH_PUBLIC_KEY: publicKey,
      LIVEAUTH_API_URL: api,
      LIVEAUTH_BYPASS_FOR_TESTS: 'false',
    },
    'invokeworks.log',
    root,
  );
  await waitFor(`${api}/api/health`);
  await waitFor(`http://127.0.0.1:${mcpPort}/health`);
  const before = snapshot();
  let token,
    requestId = 'caller-paid-smoke';
  mcp = new Client({ name: 'caller-funded-smoke', version: '1.0.0' });
  await mcp.connect(
    new StreamableHTTPClientTransport(new URL(mcpUrl), {
      fetch: (input, init) =>
        fetch(input, {
          ...init,
          headers: {
            ...Object.fromEntries(new Headers(init?.headers)),
            ...(token ? { authorization: `Bearer ${token}` } : {}),
            'x-request-id': requestId,
          },
        }),
    }),
  );
  const list = await mcp.listTools();
  assert.equal(list.tools.length, tools.length);
  const caller = new LiveAuthMcpClient({ publicKey, baseUrl: api, autoRefresh: false });
  const session = await caller.start();
  assert.ok(session.powChallenge);
  await caller.confirmWithPow(session);
  token = caller.token;
  assert.ok(token);
  const usageBefore = await caller.getUsage();
  assert.equal(usageBefore.callerBalanceSats, 0);
  const args = { name: 'http_inspect', arguments: { url: 'https://example.com' } };
  const challenge = await mcp.callTool(args);
  assert.equal(challenge.isError, true);
  const payment = challenge.structuredContent.liveauth.payment;
  assert.equal(payment.amountSats, 2);
  assert.ok(payment.invoice);
  assert.deepEqual(snapshot(), before);
  // Existing LiveAuth Lnd:UseMock settlement is confined to an isolated TEST project.
  const confirmation = await caller.confirmPayment(payment.paymentId);
  assert.equal(confirmation.status, 'paid');
  const paid = await mcp.callTool(args);
  assert.ok(!paid.isError, JSON.stringify(paid));
  assert.equal(paid._meta.liveauth.grossSats, 2);
  assert.ok(paid._meta.liveauth.receipt.signature);
  const receipt = paid._meta.liveauth.receipt;
  assert.equal(
    receipt.signature,
    createHmac('sha256', 'isolated-test-receipt-key-not-for-production')
      .update(receipt.payload)
      .digest('base64url'),
  );
  const signed = JSON.parse(Buffer.from(receipt.payload, 'base64url').toString());
  assert.equal(signed.fundingMode, 'caller');
  assert.equal(signed.providerProjectId, identity.projectId);
  assert.equal(signed.payingProjectId, null);
  assert.equal(signed.requestHash, requestHash(args.arguments));
  assert.equal(signed.idempotencyKey, requestId);
  assert.equal(signed.grossSats, 2);
  assert.equal(signed.netSats, 2);
  assert.deepEqual(JSON.parse(signed.fundingAllocations), [
    { paymentSessionId: payment.paymentId, sats: 2 },
  ]);
  assert.equal(
    signed.mcpGateSessionId,
    JSON.parse(Buffer.from(token.split('.')[1], 'base64url').toString()).mcpQuoteId,
  );
  const retry = await mcp.callTool(args);
  assert.equal(retry.structuredContent.liveauth.duplicate, true);
  assert.equal(retry.structuredContent.liveauth.revenueEventId, paid._meta.liveauth.revenueEventId);
  const usageAfter = await caller.getUsage();
  assert.equal(usageAfter.satsUsed - usageBefore.satsUsed, 2);
  assert.equal(usageBefore.remainingBudgetSats - usageAfter.remainingBudgetSats, 2);
  const after = snapshot();
  assert.equal(after.providerBalance, before.providerBalance);
  assert.equal(after.callerSpend - before.callerSpend, 2);
  assert.equal(after.providerRevenue - before.providerRevenue, 2);
  assert.equal(after.calls - before.calls, 1);
  await new Promise((r) => setTimeout(r, 50));
  const logs = (await readFile(resolve(work, 'invokeworks.log'), 'utf8'))
    .split('\n')
    .filter(Boolean)
    .flatMap((l) => {
      try {
        return [JSON.parse(l)];
      } catch {
        return [];
      }
    });
  assert.equal(
    logs.filter((l) => l.message === 'MCP tool call' && l.tool === 'http_inspect' && l.success)
      .length,
    1,
  );
  console.log(
    JSON.stringify(
      {
        status: 'PASS',
        mode: 'local TEST; Lightning settlement simulated',
        catalogTools: list.tools.length,
        health: 'PASS',
        initialize: 'PASS',
        toolsList: 'PASS',
        pow: 'PASS',
        paymentRequired: 'PASS',
        confirm: 'PASS',
        toolExecution: 'PASS',
        receipt: 'PASS',
        duplicate: 'PASS',
        before,
        after,
        callerUsageDelta: usageAfter.satsUsed - usageBefore.satsUsed,
        budgetDelta: usageBefore.remainingBudgetSats - usageAfter.remainingBudgetSats,
        executions: 1,
        diagnostics: work,
      },
      null,
      2,
    ),
  );
} catch (error) {
  console.error(`Smoke diagnostics: ${work}`);
  throw error;
} finally {
  if (mcp) await mcp.close();
  for (const server of servers) server.kill('SIGTERM');
}
