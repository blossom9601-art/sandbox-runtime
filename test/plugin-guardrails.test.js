import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,rmSync,writeFileSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {Registry,pipeline} from '../src/extensions/registry.js';
import {bundle,document} from '../src/extensions/manifest.js';
import {engineView,preflight} from '../src/extensions/diagnostics.js';
import {createLifecycleEvent,createOperationContext} from '../src/native/contracts.js';
const get=n=>bundle('examples/plugins/'+n+'/'+n+'.wasm');
test('untrusted input never selects a command or arbitrary policy field',()=>{
  assert.throws(()=>engineView('ps','wrong'));
  assert.throws(()=>engineView('run','docker'));
  const result=preflight({name:'web',image:{name:'local/unsigned:1'},env:{API_KEY:'sensitive'},resources:{cpus:999999}});
  assert.ok(result.risks.find(r=>r.rule==='SECRET_ENV'));assert.doesNotMatch(JSON.stringify(result),/sensitive/);
  const doc=document('examples/plugin-order.yaml');
  doc.spec.plugins.push(doc.spec.plugins[0]);assert.throws(()=>pipeline(doc));
});
test('pipeline order, persisted state, lock contention and corrupt event chain',async t=>{
  const dir=mkdtempSync(join(tmpdir(),'extension-regression-'));
  t.after(()=>rmSync(dir,{recursive:true,force:true}));
  const reg=new Registry(dir),context=()=>createOperationContext({actor:{type:'operator',id:'lab',roles:['native-runtime-operator']},source:'sandbox-native-container-start'});
  const events=[],rpc={inspectContainer:()=>({container:{state:'created'}}),watchEvents:({afterSequence})=>({schema:'sandbox.native.event-list/v1',events:events.slice(afterSequence)})};
  for(const n of ['container-audit','custom-health-check','resource-monitor']){
    const r=get(n);reg.install(r);reg.change(n,'enable',{grants:r.manifest.spec.permissions.hostFunctions});await reg.attach(n,'web',rpc,context);
  }
  events.push(createLifecycleEvent({type:'container.running',containerId:'web',beforeState:'created',afterState:'running',operation:context()}));
  const r=await new Registry(dir).drain('web',rpc,context,undefined,pipeline(document('examples/plugin-order.yaml')));
  assert.deepEqual(r.logs.map(x=>x.plugin),['resource-monitor','container-audit','custom-health-check']);
  assert.equal(r.logs[0].output[0].value,65535);
  assert.equal((await reg.drain('web',rpc,context)).logs.length,0);
  events[0]={...events[0],hash:'invalid'};
  assert.equal((await reg.drain('web',rpc,context)).errors.length,3);
  writeFileSync(reg.file('container-audit')+'.lock','busy');
  assert.throws(()=>reg.change('container-audit','disable'),{code:'EEXIST'});
  assert.equal(reg.get('container-audit').enabled,true);
});

test('a bounded batch gives each event fresh counters and isolated output',async()=>{
  const {invokeBatch}=await import('../src/extensions/runner.js');
  const record=get('container-audit'),grants=record.manifest.spec.permissions.hostFunctions;
  const events=Array.from({length:16},(_,i)=>({type:i%2?'container.stop':'container.start'}));
  const out=invokeBatch({record},grants,events);
  assert.equal(out.length,16);
  assert.ok(out.every((x,i)=>x.calls===2 && x.batchSize===16 && x.output.length===1 && x.output[0].value===1+i%2));
  assert.throws(()=>invokeBatch({record},grants,[...events,events[0]]));
});
