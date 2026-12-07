import express from 'express';
import { readFileSync } from 'node:fs';
import { rateLimit } from 'express-rate-limit';
import { LATEST_PROTOCOL_VERSION, ListToolsRequestSchema, CallToolRequestSchema, McpError, ErrorCode } from '@modelcontextprotocol/sdk/types.js';
import { Server } from '@modelcontextprotocol/sdk/server/index.js';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';

const origin = 'https://risvex.io';
const alternate = '/agent/homepage';
const cardPath = '/.well-known/mcp/server-card.json';
const linkHeader = [
  '<' + origin + '/>; rel="canonical"',
  '<' + origin + alternate + '>; rel="alternate"; type="text/markdown"',
  '<' + origin + '/llms.txt>; rel="describedby"; type="text/plain"',
  '<' + origin + cardPath + '>; rel="service-desc"; type="application/json"'
].join(', ');
const homepage = readFileSync(new URL('./homepage.md', import.meta.url), 'utf8');
const guide = readFileSync(new URL('../public/llms.txt', import.meta.url), 'utf8');
const serverInfo = { name: 'io.risvex/public-guide', title: 'RISVEX public guide', version: '1.0.0' };
const capabilities = { tools: {} };
const guideTool = {
  name: 'get_risvex_guide',
  description: 'Read the RISVEX public guide, including product, catalog, support and policy links.',
  inputSchema: { type: 'object', properties: {}, additionalProperties: false },
  annotations: { readOnlyHint: true, openWorldHint: false }
};

async function serveMcp(req, res) {
  const server = new Server(serverInfo, { capabilities });
  server.setRequestHandler(ListToolsRequestSchema, () => ({ tools: [guideTool] }));
  server.setRequestHandler(CallToolRequestSchema, ({ params }) => {
    if (params.name !== guideTool.name || Object.keys(params.arguments ?? {}).length) {
      throw new McpError(ErrorCode.InvalidParams, 'Use get_risvex_guide with an empty object.');
    }
    return { content: [{ type: 'text', text: guide }] };
  });
  const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined, enableJsonResponse: true });
  res.once('close', () => { void server.close(); });
  await server.connect(transport);
  await transport.handleRequest(req, res, req.body);
}

export function installAgentDiscovery(app) {
  app.get(['/', '/index.html'], (req, res, next) => {
    res.set('Link', linkHeader).vary('Accept');
    const format = req.accepts(['text/html', 'text/markdown']);
    if (!format) return res.sendStatus(406);
    if (format === 'text/html') return next();
    res.set('Content-Location', alternate).type('text/markdown').send(homepage);
  });
  app.get(alternate, (_req, res) => res.set('Link', linkHeader).type('text/markdown').send(homepage));
  app.get(cardPath, (_req, res) => res.json({
    $schema: 'https://static.modelcontextprotocol.io/schemas/mcp-server-card/v1.json',
    version: '1.0',
    protocolVersion: LATEST_PROTOCOL_VERSION,
    serverInfo,
    description: 'Read-only access to public RISVEX site information.',
    documentationUrl: origin + '/llms.txt',
    iconUrl: origin + '/assets/risvex-mark.png',
    transport: { type: 'streamable-http', endpoint: origin + '/mcp' },
    capabilities,
    tools: [guideTool]
  }));
  app.all('/mcp', (req, res, next) => {
    res.set('Cache-Control', 'no-store');
    if (req.get('Origin') && req.get('Origin') !== origin) return res.sendStatus(403);
    if (req.method !== 'POST') return res.set('Allow', 'POST').sendStatus(405);
    next();
  });
  app.post('/mcp',
    rateLimit({ windowMs: 60_000, limit: 180, standardHeaders: 'draft-8', legacyHeaders: false,
      validate: { trustProxy: false, xForwardedForHeader: false } }),
    express.json({ limit: '16kb' }),
    serveMcp
  );
}
