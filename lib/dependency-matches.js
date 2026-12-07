import {createHash} from 'node:crypto';

const lockfiles = new Map([
  ['package-lock.json', 'npm'],
  ['npm-shrinkwrap.json', 'npm'],
  ['yarn.lock', 'yarn'],
  ['pnpm-lock.yaml', 'pnpm']
]);

export function dependencyIdentity({repository, commit, file, scanner, type, ecosystem, advisory, aliases, pkg, version}) {
  if (!/^(?:[a-f0-9]{40}|[a-f0-9]{64})$/.test(commit)) return null;
  const lockType = lockfiles.get(file.split('/').at(-1));
  if (!lockType) return null;
  if (scanner === 'osv' && (type !== 'lockfile' || ecosystem !== 'npm')) return null;
  if (scanner === 'trivy' && type != null && type !== '' && type !== lockType) return null;
  if (scanner !== 'osv' && scanner !== 'trivy') return null;
  if (!/^(?:CVE-\d{4}-\d{4,}|GHSA-[23456789cfghjmpqrvwx]{4}-[23456789cfghjmpqrvwx]{4}-[23456789cfghjmpqrvwx]{4})$/i.test(advisory)) return null;
  const id = advisory.toUpperCase();
  const fingerprint = advisoryId => createHash('sha256')
    .update(JSON.stringify(['npm-lockfile-v1', repository.toLowerCase(), commit, file, advisoryId, pkg, version]))
    .digest('hex');
  const result = {digest:fingerprint(id), scanner, advisory:id, pkg, version};
  if (scanner === 'osv' && id.startsWith('GHSA-') && Array.isArray(aliases)) {
    const cves = new Set(aliases.filter(value => typeof value === 'string' && /^CVE-\d{4}-\d{4,}$/i.test(value)).map(value => value.toUpperCase()));
    if (cves.size === 1) result.aliasDigest = fingerprint([...cves][0]);
  }
  return result;
}

export function dependencyGroups(rows) {
  const groups = new Map();
  const trivy = new Map(rows.filter(row => row.scanner === 'trivy').map(row => [row.group_digest,row]));
  for (const row of rows) {
    const key = row.scanner === 'osv' && !trivy.has(row.group_digest) && trivy.has(row.alias_digest)
      ? row.alias_digest : row.group_digest;
    let group = groups.get(key);
    if (!group) {
      group = {
        repository:row.repository_url, commit:row.commit_sha, file:row.file_path,
        advisory:trivy.get(key)?.advisory ?? row.advisory, package:row.package_name, version:row.installed_version, observations:[]
      };
      groups.set(key, group);
    }
    group.observations.push({id:row.id, scanner:row.scanner, severity:row.severity, status:row.status});
  }
  return [...groups.values()].filter(group => new Set(group.observations.map(row => row.scanner)).size > 1);
}
