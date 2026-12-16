const ATTACK_BASE = 'https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/';
const ATTACK_INDEX = 'https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/index.json';
const attackDomains = {
  enterprise:{label:'Enterprise', collection:'Enterprise ATT&CK', matrix:'Enterprise ATT&CK', slug:'enterprise-attack'},
  ics:{label:'ICS', collection:'ICS ATT&CK', matrix:'ATT&CK for ICS', slug:'ics-attack'}
};
const techniqueId = /^T\d{4}(?:\.\d{3})?$/;
const releaseId = /^\d+\.\d+$/;
const active = object => !object.revoked && !object.x_mitre_deprecated;
const external = object => object.external_references?.find(ref => ref.source_name === 'mitre-attack')?.external_id;

function normalizeAttack(bundle, matchAnalytic = typeof module === 'undefined' ? analyticMatches : require('./attack-hints.js')) {
  if (bundle?.type !== 'bundle' || !Array.isArray(bundle.objects)) throw Error('Select an official Enterprise or ICS ATT&CK STIX JSON bundle.');
  const latest = new Map();
  for (const object of bundle.objects) {
    if (typeof object?.id !== 'string') continue;
    if (!latest.has(object.id) || (latest.get(object.id).modified ?? '') < (object.modified ?? '')) latest.set(object.id, object);
  }
  const objects = [...latest.values()];
  const domain = Object.keys(attackDomains).find(key=>objects.some(o=>o.type==='x-mitre-collection' && o.name===attackDomains[key].collection && active(o)));
  if (!domain) throw Error('This bundle does not identify a supported ATT&CK collection.');
  const metadata=attackDomains[domain];
  const collection = objects.find(o => o.type === 'x-mitre-collection' && o.name === metadata.collection && active(o));
  const matrix = objects.find(o => o.type === 'x-mitre-matrix' && o.name === metadata.matrix && active(o));
  if (!releaseId.test(collection?.x_mitre_version) || !Array.isArray(matrix?.tactic_refs))
    throw Error('This bundle does not identify a versioned ATT&CK matrix.');
  const tactics = matrix.tactic_refs.map(id => latest.get(id)).filter(o => o && active(o))
    .map(o => ({id:o.x_mitre_shortname, name:o.name}));
  const tacticIds = new Set(tactics.map(t => t.id));
  const detections = new Map();
  for (const o of objects) {
    if (o.type !== 'relationship' || o.relationship_type !== 'detects' || !active(o)) continue;
    const strategy = latest.get(o.source_ref);
    if (!strategy || !active(strategy) || strategy.type !== 'x-mitre-detection-strategy') continue;
    if (!detections.has(o.target_ref)) detections.set(o.target_ref, []);
    detections.get(o.target_ref).push(strategy);
  }
  const entries = objects.filter(o => o.type === 'attack-pattern' && o.x_mitre_domains?.includes(metadata.slug) && techniqueId.test(external(o)))
    .map(o => {
      const flags = o.revoked ? 'Revoked' : o.x_mitre_deprecated ? 'Deprecated' : '';
      const categories = [...new Set((o.kill_chain_phases ?? []).map(p => p.phase_name).filter(p => tacticIds.has(p)))].sort();
      const strategies = (detections.get(o.id) ?? []).sort((a,b) => (external(a) ?? '').localeCompare(external(b) ?? ''));
      const signals = new Set();
      const hints = new Map();
      for (const s of strategies) for (const id of s.x_mitre_analytic_refs ?? []) {
        const analytic = latest.get(id);
        if (!analytic || !active(analytic)) continue;
        const analyticId=external(analytic);
        const platforms=(o.x_mitre_platforms ?? []).filter(p=>(analytic.x_mitre_platforms ?? []).includes(p));
        if (/^AN\d+$/.test(analyticId) && typeof analytic.description==='string') {
          for (const [key,args] of matchAnalytic(analytic.description,platforms)) {
            if (!hints.has(key)) hints.set(key,{args:new Set(),refs:new Set()});
            args.forEach(arg=>hints.get(key).args.add(arg));
            hints.get(key).refs.add(analyticId);
          }
        }
        for (const ref of analytic.x_mitre_log_source_references ?? []) {
          const component = latest.get(ref.x_mitre_data_component_ref);
          if (component?.name && active(component)) signals.add(component.name);
        }
      }
      return {id:external(o), name:o.name, categories, platforms:[...(o.x_mitre_platforms ?? [])].sort(),
        signals:[...signals].sort(), strategies:strategies.map(s => [external(s),s.name]).filter(([id]) => /^DET\d+$/.test(id)),
        hints:[...hints].sort(([a],[b])=>a.localeCompare(b))
          .map(([key,v])=>[key,[...v.args].sort(),[...v.refs].sort().slice(0,4)]),
        modified:o.modified ?? '', version:o.x_mitre_version ?? '', flags};
    }).sort((a,b) => a.id.localeCompare(b.id));
  const current = entries.filter(e => !e.flags);
  if (!tactics.length || current.length < (domain==='ics'?50:100) || new Set(entries.map(e=>e.id)).size !== entries.length)
    throw Error('The ATT&CK matrix is incomplete or contains duplicate technique IDs.');
  return {domain, version:collection.x_mitre_version, tactics, entries};
}
if (typeof module !== 'undefined') module.exports = normalizeAttack;
