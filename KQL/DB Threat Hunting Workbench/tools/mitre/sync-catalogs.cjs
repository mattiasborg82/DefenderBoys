'use strict';

const {appendFile, readFile, rename, rm, writeFile}=require('node:fs/promises');
const {randomUUID}=require('node:crypto');
const path=require('node:path');
const {isDeepStrictEqual, parseArgs}=require('node:util');
const normalizeAttack=require('./catalog.js');

const upstream='https://raw.githubusercontent.com/mitre-attack/attack-stix-data/';
const upstreamRef='https://api.github.com/repos/mitre-attack/attack-stix-data/git/ref/heads/master';
const domains=[
  {id:'enterprise',collection:'Enterprise ATT&CK',slug:'enterprise-attack',output:'EnterpriseATTACK.json',minimum:100},
  {id:'ics',collection:'ICS ATT&CK',slug:'ics-attack',output:'ICSATTACK.json',minimum:50}
];
const versionPattern=/^\d+\.\d+$/;
const techniquePattern=/^T\d{4}(?:\.\d{3})?$/;
const shaPattern=/^[0-9a-f]{40}$/i;
const maxUpstreamBytes=128*1024*1024;
const maxWorkbenchBytes=4*1024*1024;
const json=value=>JSON.stringify(value,null,2)+'\n';

async function fetchJson(url) {
  const response=await fetch(url,{
    redirect:'error',
    headers:{Accept:'application/json','User-Agent':'Defender-Boys-Workbench-catalog-sync'},
    signal:AbortSignal.timeout(90000)
  });
  if(!response.ok) throw Error(`HTTP ${response.status} fetching ${url}`);
  const buffers=[];
  let size=0;
  for await (const chunk of response.body) {
    size+=chunk.byteLength;
    if(size>maxUpstreamBytes) throw Error(`Upstream download exceeds the size limit: ${url}`);
    buffers.push(Buffer.from(chunk));
  }
  return JSON.parse(Buffer.concat(buffers,size).toString('utf8'));
}
const parseFile=async filename=>JSON.parse(await readFile(filename,'utf8'));

function compareVersions(a,b) {
  const [majorA,minorA]=a.split('.').map(Number);
  const [majorB,minorB]=b.split('.').map(Number);
  return majorA-majorB||minorA-minorB;
}

function latestVersion(index,domain) {
  const collection=index.collections?.find(item=>item.name===domain.collection);
  const versions=(collection?.versions??[]).map(item=>item.version)
    .filter(version=>typeof version==='string'&&versionPattern.test(version));
  versions.sort((a,b)=>compareVersions(b,a));
  if(!versions.length) throw Error(`No versioned ${domain.collection} bundle in the upstream index.`);
  return versions[0];
}

function validateCatalog(catalog,domain) {
  const record=value=>value!==null && typeof value==='object' && !Array.isArray(value);
  const str=value=>typeof value==='string';
  const listOf=(value,check)=>Array.isArray(value)&&value.every(check);
  const strs=value=>listOf(value,str);
  const unique=(items,key)=>new Set(items.map(item=>item[key])).size===items.length;
  const isTactic=t=>record(t)&&str(t.id)&&t.id.length>0&&str(t.name)&&t.name.length>0;
  const isEntry=e=>record(e)&&str(e.id)&&techniquePattern.test(e.id)&&
    ['name','modified','version','flags'].every(key=>str(e[key]))&&
    strs(e.categories)&&strs(e.platforms)&&strs(e.signals)&&
    ['','Deprecated','Revoked','Removed upstream'].includes(e.flags)&&
    listOf(e.hints,h=>Array.isArray(h)&&h.length===3&&str(h[0])&&strs(h[1])&&listOf(h[2],id=>str(id)&&/^AN\d+$/.test(id)))&&
    listOf(e.strategies,s=>strs(s)&&s.length===2&&/^DET\d+$/.test(s[0]));
  if(!record(catalog)||catalog.domain!==domain.id||!str(catalog.version)||!versionPattern.test(catalog.version)||
      !listOf(catalog.tactics,isTactic)||!catalog.tactics.length||!unique(catalog.tactics,'id')||
      !listOf(catalog.entries,isEntry)||!unique(catalog.entries,'id')||
      catalog.entries.filter(entry=>!entry.flags).length<domain.minimum) {
    throw Error(`Catalog does not match the workbench contract: ${domain.output}`);
  }
  const tactics=new Set(catalog.tactics.map(tactic=>tactic.id));
  if(catalog.entries.some(entry=>!entry.flags&&entry.categories.some(id=>!tactics.has(id)))) {
    throw Error(`Active technique has an unknown tactic in ${domain.output}.`);
  }
}

function preserveRemoved(current,previous) {
  const ids=new Set(current.entries.map(entry=>entry.id));
  for (const entry of previous.entries) {
    if(!ids.has(entry.id)) current.entries.push({...entry,flags:'Removed upstream'});
  }
  current.entries.sort((a,b)=>a.id.localeCompare(b.id,'en'));
}

async function replaceFile(filename,contents) {
  const temporary=filename+'.'+randomUUID()+'.tmp';
  try {
    await writeFile(temporary,contents,{flag:'wx'});
    await rename(temporary,filename);
  } finally {await rm(temporary,{force:true});}
}

async function main() {
  const {values}=parseArgs({options:{
    'stix-dir':{type:'string'},
    'schemas-dir':{type:'string'},
    'dry-run':{type:'boolean',default:false}
  }});
  const destination=path.resolve(values['schemas-dir']??path.join(__dirname,'..','..','Schemas'));
  const fixtures=values['stix-dir'];
  let commit='';
  if (!fixtures) {
    commit=(await fetchJson(upstreamRef)).object?.sha;
    if(typeof commit!=='string'||!shaPattern.test(commit)) throw Error('Could not resolve the upstream MITRE commit.');
  }
  const index=fixtures?await parseFile(path.join(fixtures,'index.json')):await fetchJson(upstream+commit+'/index.json');
  const results=[];
  for(const domain of domains) {
    const filename=path.join(destination,domain.output);
    const previousText=await readFile(filename,'utf8');
    const previous=JSON.parse(previousText);
    validateCatalog(previous,domain);
    const release=latestVersion(index,domain);
    if(compareVersions(release,previous.version)<0) throw Error(`Refusing a catalog downgrade for ${domain.collection}.`);
    const basename=`${domain.slug}-${release}.json`;
    const bundle=fixtures?await parseFile(path.join(fixtures,basename)):await fetchJson(`${upstream}${commit}/${domain.slug}/${basename}`);
    const catalog=normalizeAttack(bundle);
    if(catalog.version!==release) throw Error(`The downloaded bundle does not match the indexed release for ${domain.collection}.`);
    preserveRemoved(catalog,previous);
    validateCatalog(catalog,domain);
    const output=json(catalog);
    if(Buffer.byteLength(output)>maxWorkbenchBytes) throw Error(`${domain.output} exceeds the workbench's 4 MiB limit.`);
    results.push({domain,filename,catalog,output,changed:!isDeepStrictEqual(previous,catalog)});
  }
  const ids=new Set(results[0].catalog.entries.map(entry=>entry.id));
  const collision=results[1].catalog.entries.find(entry=>ids.has(entry.id));
  if(collision) throw Error(`Enterprise and ICS share a technique ID: ${collision.id}`);

  for(const result of results) {
    if(result.changed&&!values['dry-run']) await replaceFile(result.filename,result.output);
  }
  const summary=results.map(({domain,catalog,changed})=>
    `- ${domain.collection} v${catalog.version} · ${catalog.entries.filter(entry=>!entry.flags).length} active techniques · ${changed?'update available':'up to date'}`);
  if(commit) summary.unshift(`MITRE source commit ${commit}`, '');
  if(values['dry-run']) summary.unshift('Check only', '');
  console.log(summary.join('\n'));
  if(process.env.GITHUB_STEP_SUMMARY) await appendFile(process.env.GITHUB_STEP_SUMMARY,summary.join('\n')+'\n');
  if(process.env.GITHUB_OUTPUT) {
    await appendFile(process.env.GITHUB_OUTPUT,[
      'changed='+results.some(result=>result.changed),
      'upstream_sha='+commit,
      ...results.map(({domain,catalog})=>`${domain.id}_version=${catalog.version}`),''
    ].join('\n'));
  }
}
main().catch(error=>{console.error(error.message);process.exitCode=1;});
