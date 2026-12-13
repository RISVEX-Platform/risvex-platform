import {readFileSync} from 'node:fs';
import {resolve} from 'node:path';
import {pathToFileURL} from 'node:url';
import {rankFindings,scoreRisk,riskModel} from '../lib/risk.js';

function prepare(f) {
  if (!f || typeof f.id !== 'string' || !f.id.trim() ||
      !['Critical','High','Medium','Low','Info','Unknown'].includes(f.severity) ||
      !['Open','Reviewing','Dismissed'].includes(f.status) ||
      !Number.isInteger(f.grade) || f.grade < 0 || f.grade > 3) throw Error('Invalid finding or reviewer grade');
  const c = f.context ?? {};
  if (typeof c !== 'object' || Array.isArray(c)) throw Error('Invalid context');
  for (const key of ['changed','reachable','kev']) {
    if (c[key] !== undefined && !['yes','no','unknown'].includes(c[key])) throw Error('Invalid '+key);
  }
  if (c.epss != null && (!Number.isFinite(c.epss) || c.epss < 0 || c.epss > 1)) throw Error('Invalid EPSS');
  return {...f,risk:scoreRisk(f,c)};
}

function discountedGain(rows) {
  return rows.reduce((sum,row,i)=>sum+(2**row.grade-1)/Math.log2(i+2),0);
}

export function evaluateRanking(data,k=3) {
  if (!Number.isSafeInteger(k) || k<1 || !['fixture','reviewed'].includes(data?.kind) ||
      !Array.isArray(data.prs) || !data.prs.length) throw Error('Supply labelled PRs and a positive integer cutoff');
  const seen=new Set();
  const prs=data.prs.map(pr=>{
    if (typeof pr?.id!=='string' || !pr.id.trim() || seen.has(pr.id) ||
        !Array.isArray(pr.findings) || !pr.findings.length) throw Error('Invalid or duplicate PR');
    seen.add(pr.id);
    const rows=pr.findings.map(prepare);
    if(new Set(rows.map(r=>r.id)).size!==rows.length) throw Error('Duplicate finding in '+pr.id);
    const ideal=discountedGain([...rows].sort((a,b)=>b.grade-a.grade).slice(0,k));
    const relevant=rows.filter(row=>row.grade>=2).length;
    function measure(order) {
      const top=rankFindings(rows,order).slice(0,k);
      return {top:top.map(row=>row.id), ndcg:ideal?discountedGain(top)/ideal:null,
        recall:relevant?top.filter(row=>row.grade>=2).length/relevant:null};
    }
    return {id:pr.id,risk:measure('risk'),severity:measure('severity')};
  });
  function average(method,metric) {
    const values=prs.map(pr=>pr[method][metric]).filter(value=>value!==null);
    return {mean:values.length?values.reduce((a,b)=>a+b,0)/values.length:null,eligiblePRs:values.length};
  }
  return {kind:data.kind,model:riskModel,k,summary:Object.fromEntries(['risk','severity'].map(method=>
    [method,{ndcg:average(method,'ndcg'),recall:average(method,'recall')}])),prs};
}

if (process.argv[1] && import.meta.url===pathToFileURL(resolve(process.argv[1])).href) {
  try {
    const file=process.argv[2]??new URL('../evaluation/ranking-fixture.json',import.meta.url);
    console.log(JSON.stringify(evaluateRanking(JSON.parse(readFileSync(file,'utf8')),Number(process.argv[3]??3)),null,2));
  } catch(error) {console.error(error.message);process.exitCode=1;}
}
