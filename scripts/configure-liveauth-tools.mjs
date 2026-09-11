// Run by the provider during deployment, after building packages/tools.
import { tools } from '../packages/tools/dist/index.js';
const api = (process.env.LIVEAUTH_API_URL ?? 'https://api.liveauth.app').replace(/\/$/, '');
const projectId = process.env.LIVEAUTH_PROJECT_ID,
  token = process.env.LIVEAUTH_DEVELOPER_TOKEN;
if (!projectId || !token)
  throw new Error(
    'Set LIVEAUTH_PROJECT_ID and LIVEAUTH_DEVELOPER_TOKEN for the provider configuration API.',
  );
async function apiCall(path, method = 'GET', body) {
  const response = await fetch(`${api}${path}`, {
    method,
    headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' },
    ...(body ? { body: JSON.stringify(body) } : {}),
  });
  if (!response.ok)
    throw new Error(
      `Provider configuration request failed (${response.status}); no credential details logged.`,
    );
  return response.json();
}
const registered = (await apiCall('/api/dev/mcp-tools')).tools;
for (const tool of tools) {
  const slug = tool.name.replaceAll('_', '-');
  const existing = registered.find(
    (t) => t.projectId === projectId && (t.name === tool.name || t.slug === slug),
  );
  const settings = {
    projectId,
    name: tool.name,
    slug,
    description: tool.description,
    visibility: 'Public',
    status: 'Active',
    fundingMode: 'caller',
    defaultCostSats: tool.priceSats,
    minCostSats: tool.priceSats,
    maxCostSats: tool.priceSats,
  };
  await apiCall(
    existing ? `/api/dev/mcp-tools/${existing.id}` : '/api/dev/mcp-tools',
    existing ? 'PATCH' : 'POST',
    settings,
  );
  console.log(`${tool.name}: caller-funded, ${tool.priceSats} sats`);
}
