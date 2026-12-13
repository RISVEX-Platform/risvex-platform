import {createHash, randomInt} from 'node:crypto';
import {readFileSync,writeFileSync} from 'node:fs';
import {resolve} from 'node:path';
import {pathToFileURL} from 'node:url';
import {evaluateRanking} from './evaluate-ranking.js';

const hash = value => createHash('sha256').update(JSON.stringify(value)).digest('hex');
const key = (pr,f) => hash([pr.id,f.id]);
const validGrade = grade => Number.isInteger(grade) && grade >= 0 && grade <= 3;

function snapshot(data) {
  if (!['fixture','pilot'].includes(data?.kind) || !Array.isArray(data.prs)) throw Error('Expected a pilot or fixture dataset.');
  const prs = data.prs.map(pr=>({...pr,findings:pr.findings.map(f=>{
    if(typeof f.evidence!=='string' || !f.evidence.trim()) throw Error('Each finding needs a reviewer-safe evidence description.');
    const {grade,...fields}=f;
    return {...fields,grade:0};
  })}));
  evaluateRanking({kind:'fixture',prs}); // Validate the exact inputs used by the scorer.
  return {kind:data.kind,prs};
}

export function preparePacket(data) {
  const source=snapshot(data);
  const items=source.prs.flatMap(pr=>pr.findings.map(f=>({
    key:key(pr,f), pr:pr.id, evidence:f.evidence, grade:null, rationale:''
  })));
  for(let i=items.length-1;i>0;i--){
    const j=randomInt(i+1);
    [items[i],items[j]]=[items[j],items[i]];
  }
  return {format:'risvex-ranking-review-v1',dataset:hash(source),items};
}

export function applyReview(data,packet) {
  const source=snapshot(data);
  if(packet?.format!=='risvex-ranking-review-v1' || packet.dataset!==hash(source) || !Array.isArray(packet.items)) throw Error('Review packet does not match the frozen source.');
  const labels=new Map();
  for(const item of packet.items){
    if(!item || labels.has(item.key) || !validGrade(item.grade) || typeof item.rationale!=='string' || !item.rationale.trim()) throw Error('Every review item requires one grade and rationale.');
    labels.set(item.key,item);
  }
  const prs=source.prs.map(pr=>({...pr,findings:pr.findings.map(f=>{
    const id=key(pr,f), item=labels.get(id);
    if(!item || item.pr!==pr.id || item.evidence!==f.evidence) throw Error('Missing or altered review item.');
    labels.delete(id);
    return {...f,grade:item.grade,reviewRationale:item.rationale.trim()};
  })}));
  if(labels.size) throw Error('Unexpected review items.');
  return {kind:data.kind==='fixture'?'fixture':'reviewed',prs};
}

export function compareReviews(data,left,right) {
  // Validate both complete submissions against the same frozen source before comparing.
  applyReview(data,left);
  applyReview(data,right);
  const second=new Map(right.items.map(item=>[item.key,item]));
  const pairs=[...left.items].sort((a,b)=>a.key.localeCompare(b.key)).map(a=>[a,second.get(a.key)]);
  const matrix=Array.from({length:4},()=>[0,0,0,0]);
  const conflicts=[];
  const provenance=[];
  for(const [a,b] of pairs){
    matrix[a.grade][b.grade]++;
    provenance.push([a.key,a.grade,a.rationale,b.grade,b.rationale]);
    if(a.grade!==b.grade) conflicts.push({
      key:a.key,pr:a.pr,
      evidence:[a.evidence,'Reviewer A · '+a.grade+' — '+a.rationale,'Reviewer B · '+b.grade+' — '+b.rationale].join('\n\n'),
      grade:null,rationale:''
    });
  }
  const total=pairs.length;
  return {
    summary:{total,agreed:total-conflicts.length,disagreed:conflicts.length,exactAgreement:(total-conflicts.length)/total,matrix},
    packet:{format:'risvex-ranking-review-v1',dataset:hash(['adjudication-v1',left.dataset,provenance]),items:conflicts}
  };
}

export function finalizeReviews(data,left,right,decisions){
  const {summary,packet}=compareReviews(data,left,right);
  if(decisions?.dataset!==packet.dataset || decisions.format!==packet.format || !Array.isArray(decisions.items) ||
      decisions.items.length!==packet.items.length) throw Error('Decisions must match these reviews and cover every disagreement.');
  const byKey=new Map(decisions.items.map(item=>[item?.key,item]));
  for(const expected of packet.items){
    const item=byKey.get(expected.key);
    if(!item || item.pr!==expected.pr || item.evidence!==expected.evidence || !validGrade(item.grade) ||
       typeof item.rationale!=='string' || !item.rationale.trim()) throw Error('Each disagreement needs a valid decision and reason.');
  }
  const second=new Map(right.items.map(item=>[item.key,item]));
  const audit=new Map();
  const items=left.items.map(a=>{
    const b=second.get(a.key), decision=byKey.get(a.key);
    audit.set(a.key,{reviewerA:{grade:a.grade,rationale:a.rationale},reviewerB:{grade:b.grade,rationale:b.rationale},method:decision?'adjudicated':'agreement'});
    return {...a,grade:decision?.grade??a.grade,rationale:decision?.rationale??'Both reviewers assigned this grade.'};
  });
  const reviewed=applyReview(data,{...left,items});
  for(const pr of reviewed.prs) for(const finding of pr.findings) finding.reviewHistory=audit.get(key(pr,finding));
  return {...reviewed,agreement:summary};
}

if(process.argv[1] && import.meta.url===pathToFileURL(resolve(process.argv[1])).href){
  try{
    const [mode,...args]=process.argv.slice(2);
    const read=path=>JSON.parse(readFileSync(path,'utf8'));
    let output;
    if(mode==='prepare' && args.length===2) output=preparePacket(read(args[0]));
    else if(mode==='apply' && args.length===3) output=applyReview(read(args[0]),read(args[1]));
    else if(mode==='compare' && args.length===4) {
      const comparison=compareReviews(read(args[0]),read(args[1]),read(args[2]));
      output=comparison.packet;
      console.log(JSON.stringify(comparison.summary));
    } else if(mode==='finalize' && args.length===5) {
      output=finalizeReviews(read(args[0]),read(args[1]),read(args[2]),read(args[3]));
    } else throw Error('Use prepare SOURCE PACKET, apply SOURCE COMPLETED REVIEWED, compare SOURCE A B CONFLICTS, or finalize SOURCE A B DECISIONS REVIEWED.');
    writeFileSync(args.at(-1),JSON.stringify(output,null,2)+'\n',{flag:'wx',mode:0o600});
  }catch(error){console.error(error.message);process.exitCode=1;}
}
