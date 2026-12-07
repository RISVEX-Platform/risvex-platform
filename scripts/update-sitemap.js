// Record published HTML changes before packaging a release. Rebuilding an
// unchanged archive preserves its recorded dates, including after extraction.
import { createHash } from 'node:crypto';
import { existsSync, readFileSync, writeFileSync } from 'node:fs';

const publicRoot = new URL('../public/', import.meta.url);
const revisionsFile = new URL('./sitemap-revisions.json', import.meta.url);
const previous = readFileSync(revisionsFile, 'utf8');
const pages = JSON.parse(previous);
const today = new Date().toISOString().slice(0, 10);
const entries = [];
for (const [path, revision] of Object.entries(pages)) {
  const file = path.endsWith('/') ? path.slice(1) + 'index.html' : path.slice(1);
  const bytes = readFileSync(new URL(file, publicRoot));
  const digest = createHash('sha256').update(bytes).digest('hex');
  if (digest !== revision.sha256) {
    pages[path] = { lastmod: today, sha256: digest };
  }
  const url = new URL(path, 'https://risvex.io').href.replaceAll('&', '&amp;');
  entries.push('  <url><loc>' + url + '</loc><lastmod>' + pages[path].lastmod + '</lastmod></url>');
}
const xml = [
  '<?xml version="1.0" encoding="UTF-8"?>',
  '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">',
  ...entries,
  '</urlset>',
  ''
].join('\n');
const next = JSON.stringify(pages, null, 2) + '\n';
if (next !== previous) writeFileSync(revisionsFile, next);
const sitemap = new URL('sitemap.xml', publicRoot);
if (!existsSync(sitemap) || readFileSync(sitemap, 'utf8') !== xml) writeFileSync(sitemap, xml);
