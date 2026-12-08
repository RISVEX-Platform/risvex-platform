import { githubId, problem, repositoryName } from './member-github.js';

const checkName = 'RISVEX release evidence';
const conclusions = new Map([
  ['allow', 'neutral'],
  ['flag', 'action_required'],
  ['review', 'action_required'],
  ['block', 'failure']
]);

export async function publishEvidence(request, access, slug, record) {
  const name = repositoryName(record.repository_url);
  const conclusion = conclusions.get(record.decision);
  if (!conclusion) throw problem('This release decision cannot be published.', 409);
  const path = '/repos/' + name;
  const repo = await request(path, access);
  if (String(repo.id) !== String(record.github_id) || repo.full_name.toLowerCase() !== name.toLowerCase())
    throw problem('The repository identity changed. Refresh it in Repositories.', 409);
  if (repo.archived || !(repo.permissions?.push || repo.permissions?.admin))
    throw problem('Publishing requires write access to an active repository.', 403);
  if (!/^[a-f0-9]{40}$/.test(record.commit_sha))
    throw problem('Publishing requires a full 40-character GitHub commit SHA.', 409);
  const externalId = 'risvex:'+record.id+':'+record.digest;
  // Recover a remote write if the prior request ended before its database commit.
  for (let page=1; page<=5; page++) {
    const params = new URLSearchParams({check_name:checkName, filter:'all', per_page:'100', page:String(page)});
    const previous = await request(path+'/commits/'+record.commit_sha+'/check-runs?'+params, access);
    if (!Array.isArray(previous?.check_runs) || !Number.isSafeInteger(previous.total_count) ||
        previous.total_count < 0) throw problem('GitHub returned incomplete check history.', 502);
    const expected = Math.min(100, Math.max(0, previous.total_count - (page - 1) * 100));
    if (previous.check_runs.length !== expected) throw problem('GitHub returned incomplete check history.', 502);
    const match = previous.check_runs.find(item => item.app?.slug === slug && item.external_id === externalId && item.head_sha === record.commit_sha);
    if (match) return githubId(match.id);
    if (page * 100 >= previous.total_count) break;
    if (page === 5) throw problem('This commit has too many existing checks to confirm publication. Check its history on GitHub.', 409);
  }
  const result = await request(path+'/check-runs', access, {
    name:checkName, head_sha:record.commit_sha, external_id:externalId, status:'completed', conclusion,
    output:{
      title:'Recorded policy decision: '+record.decision,
      summary:'RISVEX evaluated user-imported reports for this commit. '+
        'Scanner execution and remediation were not independently verified.\n\nEvidence SHA-256: `'+record.digest+'`'
    }
  });
  return githubId(result.id);
}
