import assert from 'node:assert/strict';
import inject from 'light-my-request';
import { test } from 'node:test';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';

process.env.NODE_ENV = 'test';
const { app } = await import('../server.js');

// Hosting builds block loopback fetches. Exercise the Express listener in process.
const origin = 'http://localhost';
async function requestSite(input, init) {
  const request = new Request(input, init);
  const url = new URL(request.url);
  const result = await inject(app, {
    url: url.pathname + url.search,
    method: request.method,
    headers: Object.fromEntries(request.headers),
    payload: request.body ? Buffer.from(await request.arrayBuffer()) : undefined
  });
  const noBody = [204, 205, 304].includes(result.statusCode) || request.method === 'HEAD';
  return new Response(noBody ? null : result.rawPayload, { status: result.statusCode, headers: result.headers });
}

test('homepage negotiates HTML and Markdown with discoverable, cache-safe links', async () => {
  for (const [accept, type] of [
    ['*/*', 'text/html'], ['text/html,text/markdown;q=0.5', 'text/html'],
    ['text/markdown', 'text/markdown'], ['text/markdown;q=0,*/*', 'text/html']
  ]) {
    const result = await requestSite(origin, { headers: { Accept: accept } });
    assert.equal(result.status, 200);
    assert.ok(result.headers.get('content-type').startsWith(type));
    assert.match(result.headers.get('link'), /llms\.txt/);
    assert.match(result.headers.get('vary'), /Accept/);
    const body = await result.text();
    if (type === 'text/markdown') {
      const direct = await requestSite(origin + result.headers.get('content-location'));
      assert.equal(await direct.text(), body);
    } else {
      assert.match(body, /rel="canonical" href="https:\/\/risvex\.io\/"/);
      assert.match(body, /application\/ld\+json/);
    }
  }
});

test('MCP card matches initialization and the public guide returned by a real client', async () => {
  const response = await requestSite(origin + '/.well-known/mcp/server-card.json');
  assert.equal(response.status, 200);
  const card = await response.json();
  assert.equal(card.transport.type, 'streamable-http');
  const url = new URL(new URL(card.transport.endpoint).pathname, origin);
  const client = new Client({ name: 'risvex-test', version: '1.0' });
  try {
    await client.connect(new StreamableHTTPClientTransport(url, { fetch: requestSite }));
    assert.deepEqual(client.getServerVersion(), card.serverInfo);
    assert.deepEqual(client.getServerCapabilities(), card.capabilities);
    const { tools } = await client.listTools();
    assert.deepEqual(tools.map(tool => tool.name), ['get_risvex_guide']);
    const result = await client.callTool({ name: tools[0].name, arguments: {} });
    assert.equal(result.content[0].text, await (await requestSite(origin + '/llms.txt')).text());
    assert.equal((await requestSite(url)).status, 405);
    assert.equal((await requestSite(url, {method:'POST', headers:{Origin:'https://other.example'}})).status, 403);
  } finally { await client.close(); }
});

test('contact is linked from the homepage and matches the published business address', async () => {
  const home = await (await requestSite(origin + '/')).text();
  assert.match(home, /<a href="\/contact\/">Contact/);
  const graph = JSON.parse(home.match(/<script type="application\/ld\+json">([\s\S]*?)<\/script>/)[1]);
  const { address } = graph['@graph'].find(node => node['@type'] === 'Organization');
  assert.equal(address['@type'], 'PostalAddress');
  assert.equal(address.addressCountry, 'PK');
  const contact = await requestSite(origin + '/contact/');
  assert.equal(contact.status, 200);
  const html = await contact.text();
  const visibleAddress = html.match(/<address>([\s\S]*?)<\/address>/)[1];
  for (const value of [address.streetAddress, address.addressLocality, address.addressRegion, address.postalCode]) {
    assert.ok(value && visibleAddress.includes(value));
  }
  assert.match(html, /rel="canonical" href="https:\/\/risvex\.io\/contact\/"/);
  assert.match(html, /href="https:\/\/support\.risvex\.io\/"/);
});
