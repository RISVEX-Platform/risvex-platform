import { createHash } from 'node:crypto';
import { repository } from './security.js';

const scanners = ['semgrep', 'trivy', 'osv', 'gitleaks'];
const invalid = message => { throw Object.assign(new Error(message), {status:400}); };
const object = value => value !== null && typeof value === 'object' && !Array.isArray(value);
const digest = value => createHash('sha256').update(JSON.stringify(value)).digest('hex');
const versionPattern = /^v?\d{1,6}\.\d{1,6}(?:\.\d{1,6})?(?:[-+][0-9A-Za-z.-]{1,32})?$/;

function versionFor(entry) {
  const supplied = entry.scannerVersion;
  const embedded = entry.scanner === 'semgrep' ? entry.report?.version :
    entry.scanner === 'trivy' ? entry.report?.Trivy?.Version : undefined;
  const valid = value => typeof value === 'string' && versionPattern.test(value);
  if (supplied != null && supplied !== '' && !valid(supplied))
    invalid('Enter a scanner version such as 1.23.0, or leave it blank.');
  if (!valid(embedded)) return supplied || null;
  if (supplied && supplied.replace(/^v/, '') !== embedded.replace(/^v/, ''))
    invalid('Scanner version differs from the version in the report.');
  return embedded;
}

// Do not retain diagnostic text, unparsed JSON, or credentials from scanner output.
function diagnostics(scanner, report) {
  if (scanner === 'gitleaks') return {errors:0, unknown:false};
  if (!object(report)) invalid('Expected a scanner JSON object.');
  let errors = 0;
  for (const name of ['errors','Errors']) {
    if (!Object.hasOwn(report,name)) continue;
    if (!Array.isArray(report[name])) invalid('Scanner errors must be an array.');
    errors += report[name].length;
  }
  if (report.error != null || report.Error != null) errors++;
  if (scanner === 'semgrep') {
    if (report.paths != null && (!object(report.paths) || !Array.isArray(report.paths.scanned)))
      invalid('Expected Semgrep scanned paths.');
    return {errors, unknown:!Array.isArray(report.errors) || report.paths?.scanned.length === 0};
  }
  if (scanner === 'osv' && Array.isArray(report.results)) {
    for (const target of report.results) {
      if (!Array.isArray(target?.packages)) continue;
      for (const item of target.packages) {
        if (!Array.isArray(item?.groups)) continue;
        const ids = new Set(Array.isArray(item.vulnerabilities) ? item.vulnerabilities.map(v=>v?.id) : []);
        if (item.groups.some(group=>Array.isArray(group?.ids) && group.ids.some(id=>!ids.has(id)))) errors++;
      }
    }
  }
  return {errors, unknown:false};
}

export function prepareReports(body, normalize) {
  if (!object(body)) invalid('Choose a report to import.');
  const batch = Object.hasOwn(body,'reports');
  if (batch && Object.keys(body).some(k => !['repository','commit','reports'].includes(k)))
    invalid('Supply repository, commit and reports together without single-report fields.');
  const entries = batch ? body.reports : [{
    scanner:body.scanner === undefined ? 'semgrep' : body.scanner,
    scannerVersion:body.scannerVersion, sourceRoot:body.sourceRoot, status:body.status, report:body.report
  }];
  if (!Array.isArray(entries) || !entries.length || entries.length > scanners.length)
    invalid('Select between one and four reports.');
  if (typeof body.commit !== 'string' || !/^[a-f0-9]{7,64}$/i.test(body.commit) ||
      (batch && ![40,64].includes(body.commit.length)))
    invalid(batch ? 'Use a full 40- or 64-character commit SHA.' : 'Use a commit SHA of 7–64 hexadecimal characters.');
  const repo = repository(body.repository), commit = body.commit.toLowerCase();
  const seen = new Set();
  let total = 0;
  return entries.map(entry => {
    if (!object(entry) || !scanners.includes(entry.scanner) ||
        Object.keys(entry).some(k => !['scanner','scannerVersion','sourceRoot','status','report'].includes(k)))
      invalid('Each report needs a supported scanner and shares the same repository and commit.');
    const {scanner, status='completed', report} = entry;
    if (seen.has(scanner)) invalid('Only one report per scanner is allowed per import.');
    seen.add(scanner);
    const scannerVersion = versionFor(entry);
    if (status === 'failed') {
      if (report !== undefined || entry.sourceRoot) invalid('Record failed runs without a report or checkout root.');
      // The old table requires a digest. Never present this marker as a file digest.
      return {scanner, scannerVersion, repository:repo, commit, outcome:'failed',
        reportDigest:digest({scanner,status}), errors:1, ignored:0, rows:[], duplicates:0};
    }
    if (status !== 'completed') invalid('Choose a completed or failed run.');
    const result = normalize({repository:body.repository, commit, scanner, report, sourceRoot:entry.sourceRoot});
    const {errors, unknown} = diagnostics(scanner,report);
    total += result.rows.length + result.duplicates;
    if (total > 500) invalid('Import at most 500 findings across the selected reports.');
    const ignored = result.ignored || 0;
    const outcome = errors || ignored ? 'incomplete' : unknown ? 'unknown' :
      result.rows.length ? 'findings' : 'empty';
    return {...result, scanner, scannerVersion, errors, ignored, outcome, reportDigest:digest(report)};
  });
}

export const evidenceColumns = `r.id,r.scanner,r.scanner_errors,r.ignored_count,r.created_at,
  CASE WHEN p.outcome='failed' THEN NULL ELSE r.report_digest END AS report_digest,
  p.batch_id,p.scanner_version,p.finding_count,COALESCE(p.outcome,'unknown') AS outcome`;
export const evidenceSource = 'report_imports r LEFT JOIN report_provenance p ON p.import_id=r.id';

export function coverageIssue(evidence) {
  if (!evidence) return 'missing';
  if (evidence.outcome === 'failed') return 'failed';
  if (evidence.scanner_errors > 0 || evidence.ignored_count > 0 || evidence.outcome === 'incomplete')
    return 'incomplete';
  if (evidence.scanner_errors !== 0 || evidence.ignored_count !== 0 ||
      !Number.isSafeInteger(evidence.finding_count) || evidence.finding_count < 0 ||
      evidence.outcome !== (evidence.finding_count === 0 ? 'empty' : 'findings')) return 'unknown';
  return null;
}
