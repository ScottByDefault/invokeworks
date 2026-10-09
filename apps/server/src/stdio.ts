import { StdioServerTransport } from '@modelcontextprotocol/server/stdio';
import { parseEnv } from '@invokeworks/shared';
import { createLiveAuthAdapter, createTestBypassAdapter } from '@invokeworks/liveauth';
import { createInvokeWorksServer } from './mcp.js';
import type { Logger } from './logger.js';

// stdout is reserved exclusively for MCP protocol messages.
const logger: Logger = {
  info: (data, message) => process.stderr.write(`${JSON.stringify({ ...data, message })}\n`),
  error: (data, message) => process.stderr.write(`${JSON.stringify({ ...data, message })}\n`),
};
const config = parseEnv(process.env);
const liveAuth =
  config.LIVEAUTH_BYPASS_FOR_TESTS === 'true'
    ? createTestBypassAdapter()
    : createLiveAuthAdapter({
        publicKey: config.LIVEAUTH_PUBLIC_KEY ?? '',
        baseUrl: config.LIVEAUTH_API_URL,
      });
const server = createInvokeWorksServer({ liveAuth, logger }, process.env.LIVEAUTH_TOKEN || null);
await server.connect(new StdioServerTransport());
process.once('SIGTERM', () => void server.close());
process.once('SIGINT', () => void server.close());
