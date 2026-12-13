import {createHash} from 'node:crypto';
import {appendFileSync, readFileSync, rmSync} from 'node:fs';
import {join} from 'node:path';
import {spawnSync} from 'node:child_process';
import {pathToFileURL} from 'node:url';

export function summarize(scanner, version, code, raw) {
  if (!/^\d+\.\d+\.\d+$/.test(version)) throw Error('Scanner version unavailable');
  const parsed = JSON.parse(raw);
  const digest = createHash('sha256').update(raw).digest('hex');
  if (scanner === 'gitleaks') {
    if (!Array.isArray(parsed) || code !== (parsed.length ? 10 : 0)) throw Error('Incomplete Gitleaks run');
    return {version,digest,total:parsed.length,status:parsed.length ? 'findings' : 'clean'};
  }
  const counts = parsed.metadata?.vulnerabilities;
  if (scanner !== 'npm' || parsed.error || !counts) throw Error('Incomplete npm audit');
  const {info,low,moderate,high,critical,total} = counts;
  if (![info,low,moderate,high,critical,total].every(n => Number.isSafeInteger(n) && n >= 0) ||
      info + low + moderate + high + critical !== total ||
      code !== (moderate + high + critical > 0 ? 1 : 0)) throw Error('Inconsistent npm audit counts');
  return {version,digest,total,status:total ? 'findings' : 'clean',severity:{info,low,moderate,high,critical}};
}

function scan(scanner) {
  const file = join(process.env.RUNNER_TEMP,'risvex-leaks.json');
  const leaks = scanner === 'gitleaks';
  const executable = leaks ? join(process.env.RUNNER_TEMP,'gitleaks') : 'npm';
  const args = leaks ? ['dir','--no-banner','--redact','--exit-code','10','--report-format','json','--report-path',file,'.']
    : ['audit','--omit=dev','--audit-level=moderate','--json'];
  let summary = {status:'error'};
  try {
    const version = spawnSync(executable,[leaks ? 'version' : '--version'],{encoding:'utf8'}).stdout.trim();
    const result = spawnSync(executable,args,{timeout:180000,maxBuffer:16*1024*1024});
    if (result.error) throw result.error;
    summary = summarize(scanner,version,result.status,leaks ? readFileSync(file) : result.stdout);
    console.log(scanner + ' ' + version + ' reported ' + summary.total + ' findings.');
    if (result.status !== 0) process.exitCode = 1;
  } catch {
    console.error(scanner + ' could not produce a complete report.');
    process.exitCode = 1;
  } finally {
    if (leaks) rmSync(file,{force:true});
  }
  appendFileSync(process.env.GITHUB_OUTPUT,'summary='+JSON.stringify(summary)+'\n');
  const label = leaks ? 'Gitleaks' : 'npm audit';
  const outcome = summary.status === 'error' ? 'scanner failed' : summary.total + ' findings · version ' + summary.version;
  appendFileSync(process.env.GITHUB_STEP_SUMMARY,'**'+label+'** · '+outcome+'\n\n');
}
if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) scan(process.argv[2]);
