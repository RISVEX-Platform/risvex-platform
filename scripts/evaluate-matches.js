import {readFileSync} from 'node:fs';
import {resolve} from 'node:path';
import {pathToFileURL} from 'node:url';
import {dependencyGroups} from '../lib/dependency-matches.js';
import {normalizeReport} from '../lib/findings.js';

function summarize(decisions) {
  const counts = {truePositive:0, trueNegative:0, falsePositive:0, falseNegative:0};
  const errors = [];
  for (const {id, expected, predicted} of decisions) {
    if (expected === predicted) counts[expected ? 'truePositive' : 'trueNegative']++;
    else {
      const kind = predicted ? 'falsePositive' : 'falseNegative';
      counts[kind]++;
      errors.push({id, kind});
    }
  }
  const {truePositive:tp, falsePositive:fp, falseNegative:fn} = counts;
  const ratio = (n,d) => d ? n/d : null;
  return {...counts, precision:ratio(tp,tp+fp), recall:ratio(tp,tp+fn), f1:ratio(2*tp,2*tp+fp+fn), errors};
}

export function evaluate(dataset) {
  if (!dataset || !['fixture','reviewed'].includes(dataset.kind) || !Array.isArray(dataset.pairs) || !dataset.pairs.length ||
      !dataset.observations || typeof dataset.observations !== 'object' || Array.isArray(dataset.observations)) {
    throw Error('Supply a fixture or reviewed dataset containing observations and labelled pairs.');
  }
  const observations = new Map();
  for (const [key, input] of Object.entries(dataset.observations)) {
    if (!input || !['osv','trivy'].includes(input.scanner)) throw Error('Invalid scanner for '+key);
    const {rows} = normalizeReport(input);
    if (rows.length !== 1) throw Error('Each observation must normalize to exactly one finding: '+key);
    observations.set(key,{...rows[0], scanner:input.scanner});
  }
  const ids = new Set(), pairs = new Set(), exact = [], baseline = [];
  for (const pair of dataset.pairs) {
    if (!pair || typeof pair.id !== 'string' || !pair.id.trim() || ids.has(pair.id) || typeof pair.same !== 'boolean') {
      throw Error('Each pair needs a unique ID and a boolean label.');
    }
    const left = observations.get(pair.left), right = observations.get(pair.right);
    if (!left || !right || left.scanner === right.scanner) throw Error('Expected one observation per scanner in '+pair.id);
    const key = JSON.stringify([pair.left,pair.right].sort());
    if (pairs.has(key)) throw Error('Repeated observation pair: '+pair.id);
    ids.add(pair.id); pairs.add(key);
    const label = {id:pair.id, expected:pair.same};
    exact.push({...label, predicted:dependencyGroups([left,right].filter(row=>row.dependency).map(row=>({
      scanner:row.scanner, group_digest:row.dependency.digest, alias_digest:row.dependency.aliasDigest
    }))).length > 0});
    const advisory = row => row.rule.slice(row.rule.indexOf(':')+1).toUpperCase();
    baseline.push({...label, predicted:advisory(left) === advisory(right)});
  }
  return {kind:dataset.kind, pairCount:pairs.size, dependencyMatcher:summarize(exact), advisoryOnly:summarize(baseline)};
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  try {
    const path = process.argv[2] ?? new URL('../evaluation/dependency-pairs.json',import.meta.url);
    console.log(JSON.stringify(evaluate(JSON.parse(readFileSync(path,'utf8'))),null,2));
  } catch (error) {
    console.error(error.message);
    process.exitCode=1;
  }
}
