import { createRequire } from 'node:module';
import { Client } from '@modelcontextprotocol/client';
import { StdioClientTransport } from '@modelcontextprotocol/client/stdio';
import { describe, expect, it } from 'vitest';

const tsx = createRequire(new URL('../../apps/server/package.json', import.meta.url)).resolve(
  'tsx',
);

describe('MCP over stdio', () => {
  it.each([undefined, 'wrong-token', 'test-token'])(
    'discovers tools and enforces auth with %s',
    async (token) => {
      const client = new Client({ name: 'stdio-test', version: '1.0.0' });
      const transport = new StdioClientTransport({
        command: process.execPath,
        args: ['--conditions=development', '--import', tsx, 'apps/server/src/stdio.ts'],
        env: {
          NODE_ENV: 'test',
          LIVEAUTH_BYPASS_FOR_TESTS: 'true',
          ...(token ? { LIVEAUTH_TOKEN: token } : {}),
        },
        stderr: 'pipe',
      });
      try {
        await client.connect(transport);
        const { tools } = await client.listTools();
        expect(tools).toHaveLength(10);
        const result = await client.callTool({
          name: 'dns_lookup',
          arguments: { hostname: 'localhost', recordType: 'A' },
        });
        if (token === 'test-token') {
          // DNS availability varies; an authorized call must reach execution rather than
          // fail at the authentication boundary.
          expect(JSON.stringify(result.content)).not.toContain('authorization');
          expect(result._meta).toHaveProperty('requestId');
        } else {
          expect(result.isError).toBe(true);
          expect(JSON.stringify(result.content)).toContain('authorization');
          expect(result._meta).not.toHaveProperty('liveauth.status', 'ok');
        }
      } finally {
        await client.close();
      }
    },
  );
});
