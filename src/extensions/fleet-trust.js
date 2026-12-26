import {createPublicKey,verify} from 'node:crypto';
import {fields,digest,check,id} from './manifest.js';

export function fingerprint(pem){
  check(typeof pem==='string'&&pem.startsWith('-----BEGIN PUBLIC KEY-----')&&pem.length<512,'Public key required');
  const key=createPublicKey(pem);
  check(key.asymmetricKeyType==='ed25519','Ed25519 public key required');
  return digest(key.export({format:'der',type:'spki'}));
}

// Stable v1 digest shared by Sandbox and Stackliner. Member and grant order are
// intentional. Never include local paths, the observing node or connection data.
export function fleetPolicyId(p){
  const generation=p.generation===undefined?0:p.generation;
  check(Number.isSafeInteger(generation)&&generation>=0&&id(p.fleet)&&
    Array.isArray(p.members)&&p.members.length>0&&p.members.length<=64&&
    new Set(p.members).size===p.members.length&&p.members.every(id)&&
    Array.isArray(p.grants)&&p.grants.every(g=>typeof g==='string'),'Invalid fleet policy');
  const pins=[p.publisher,p.approver].map(fingerprint);
  if(p.revoker!==undefined)pins.push(fingerprint(p.revoker));
  check(new Set(pins).size===pins.length,'Distinct signing authorities required');
  return digest(JSON.stringify([p.fleet,p.members,p.grants,pins,generation]));
}

// Only a legacy two-key, generation-zero fleet can read its old v1 approvals.
export function checkPlanPolicy(plan,policy){
  const pin=fleetPolicyId(policy);
  if(plan.policyId===undefined&&policy.revoker===undefined&&!policy.generation)return;
  check(plan.policyId===pin,'Approval policy changed');
}

// This trust change is independent of deployment approval. The replaced key can
// neither authorize its own successor nor sign a reinstatement of a retired key.
export function rotateTrust(trust,document,now=Date.now()){
  fields(document,['change','signature']);
  const {change,signature}=document;
  fields(change,['schema','fleet','members','from','successor','generation','issued','expires']);
  check(change.schema==='stackliner.approver-retirement/v1'&&change.fleet===trust.fleet&&
    JSON.stringify(change.members)===JSON.stringify(trust.members)&&trust.members.includes(trust.node),'Wrong key scope');
  const revoker=fingerprint(trust.revoker),publisher=fingerprint(trust.publisher);
  const next=fingerprint(change.successor),current=fingerprint(trust.approver);
  check(new Set([revoker,publisher,current]).size===3&&![publisher,revoker].includes(next),'Separate custodian required');
  check(Number.isSafeInteger(change.issued)&&Number.isSafeInteger(change.expires)&&
    change.issued<=now+30000&&change.expires>now&&change.expires>change.issued&&
    change.expires-change.issued<=3600000,'Invalid rotation window');
  const payload=Buffer.from(JSON.stringify(change));
  check(typeof signature==='string'&&signature.length===88&&verify(null,payload,trust.revoker,Buffer.from(signature,'base64')),
    'Invalid custodian signature');
  const proof=digest(payload);
  const history=trust.retirements??[];
  // Exact retries are safe after a lost response.
  if(trust.generation===change.generation&&history.at(-1)?.proof===proof&&next===current)return trust;
  check(change.from===current&&Number.isSafeInteger(change.generation)&&change.generation===(trust.generation??0)+1,
    'Stale rotation');
  check(next!==current&&!history.some(item=>item.old===next),'Retired key cannot be restored');
  check(history.length<512,'Archive trust history before further changes');
  return {...trust,approver:change.successor,generation:change.generation,
    retirements:[...history,{old:current,next,proof,at:new Date(now).toISOString()}]};
}
