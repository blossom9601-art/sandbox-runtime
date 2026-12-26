/* Runtime adapter: only typed host requests; no renderer socket or host access. */
(function(g){
  'use strict';
  const t=k=>g.OperationsCopy.text(k),instances=new Map();
  const unwrap=result=>{if(!result?.ok)throw Object.assign(Error('RESOURCE_READ_FAILED'),{code:result?.errorCode??'RESOURCE_READ_FAILED'});return typeof result.data==='string'?JSON.parse(result.data):result.data;};
  const unknown='unknown';
  function records(view){
    if(view==='workloads')return state.workloads.map(r=>({id:r.name,name:r.name,type:'Container',state:r.state,health:unknown,cpu:typeof r.cpu==='number'?r.cpu:null,memory:null,endpoint:r.ports==='—'?null:r.ports,raw:r,actions:['start','stop','remove']}));
    return state.wasmReceipts.map(r=>({id:r.receiptId,name:r.invocationId,type:'WASM',state:r.outcome,health:unknown,cpu:null,memory:null,duration:r.durationMs,revision:r.sequence,updated:r.finishedAt,raw:r,actions:[]}));
  }
  async function details(view,row,tab){
    if(view==='workloads'){
      const r=unwrap(await hostInvoke('inspectContainer',{name:row.name})).container;
      if(!r||r.name!==row.name)throw Error('CONTAINER_IDENTITY_MISMATCH');
      if(tab==='logs'){const data=unwrap(await hostInvoke('containerLogs',{name:row.name}));return {text:(data.entries??[]).map(e=>e.data??e.message??'').join('\n')};}
      if(tab==='configuration')return {pairs:[['ID',r.id],['Image',r.image?.reference,()=>{setView('images');state.query=r.image?.reference??'';renderTable();}],['Digest',r.image?.digest],['Backend',r.backend],['PID',r.pid],['revision',r.revision],['cpuUsage',t('unknown')],['memoryUsage',t('unknown')]]};
      if(tab==='network')return {pairs:[['network',r.network],['endpoint',row.endpoint]]};
      return {pairs:[['name',r.name],['state',r.state],['health',t('unknown')],['Created',r.createdAt],['Exit code',r.exitCode],['Failure',r.failure?.reason]],actions:[{label:'console',run:()=>g.SandboxContainerDetails.open(row.raw,'connect'),disabled:r.state!=='running',reason:'stateBlocked'}]};
    }
    const r=row.raw;
    if(tab==='configuration')return {pairs:[['Artifact digest',r.artifactDigest],['Engine',r.engine],['Engine version',r.engineVersion],['WASI',r.wasi],['Isolation',r.isolationClass],['Limits',r.limits]]};
    if(tab==='policy')return {pairs:[['Policy digest',r.policyDigest],['Capabilities',r.capabilitiesGranted],['Containment',r.containment],['Verification',r.algorithm],['Key ID',r.keyId]]};
    return {pairs:[['Invocation ID',r.invocationId],['Receipt ID',r.receiptId],['state',t(r.outcome)],['duration',r.durationMs],['Exit code',r.exitCode],['Started',r.startedAt],['Finished',r.finishedAt],['Failure',r.reason]],actions:[{label:'manage',run:()=>openReceiptDrawer(r)}]};
  }
  // Use the Runtime-specific dock without changing the shared Fleet component.
  // Keep real controls and listeners in one row. The workspace rebuilds tools on
  // selection changes, so persistent page actions must be siblings of tools.
  const pageActions = document.querySelector('#page .page-heading .heading-actions');
  const actionHome = pageActions.parentElement;
  function dockAt(parent) {
    if (pageActions.parentElement !== parent) parent.append(pageActions);
  }
  function attachInventoryDock(ws) {
    const dock = document.createElement('div');
    dock.className = 'inventory-dock';
    ws.tools.before(dock);
    dock.append(ws.tools);
    const icons = {columns:'sidebar', remove:'trash', stop:'logout'};
    function sync() {
      for(const [action,name] of Object.entries(icons)) {
        for (const img of ws.root.querySelectorAll('.ops-action-'+action+' img')) {
          const path = './assets/icons/'+name+'.svg';
          if(img.getAttribute('src')!==path) img.setAttribute('src',path);
        }
      }
      const count = ws.tools.querySelector('.ops-selection');
      if (count) count.hidden = ws.selected.size === 0;
      const toggle = ws.tasks.querySelector(':scope > button');
      if(toggle) {
        toggle.classList.add('ops-task-toggle');
        const previous = ws.tools.querySelector('.ops-task-toggle');
        if(previous) previous.replaceWith(toggle);
        else ws.tools.prepend(toggle);
      }
    }
    const observer = new MutationObserver(sync);
    for(const panel of [ws.tools,ws.tasks,ws.detail]) observer.observe(panel,{childList:true});
    sync();
  }
  function update(){
    const view=state.view,supported=['workloads','wasm'].includes(view);
    document.body.classList.toggle('ops-active',supported);
    const original=document.querySelector('#page > .data-panel');if(original)original.hidden=supported;
    for(const [key,ws]of instances){ws.root.hidden=key!==view;if(ws.root.hidden)ws.suspend();}
    if(!supported){dockAt(actionHome);return false;}
    if(!instances.has(view)){
      const adapter={product:'sandbox',title:viewDefinitions[view].title,source:'Sandbox desktop typed bridge',query:()=>state.query,
        columns:view==='wasm'?['name','state','duration','revision','updated']:undefined,
        notify:message=>toast(message,'',true),requester:()=>t('local'),tabs:row=>view==='workloads'?['overview','configuration','network','logs']:['overview','configuration','policy'],
        detail:(row,tab)=>details(view,row,tab),refresh:()=>refreshAll({quiet:true}),
        act:async(row,action)=>{
          if(view==='workloads'){const current=unwrap(await hostInvoke('inspectContainer',{name:row.name})).container;const reason=g.OperationsModel.eligibility({...row,state:current?.state},action,true);if(reason)throw Object.assign(Error(reason),{code:reason});const result=await hostInvoke(action==='remove'?'removeWorkload':'lifecycle',{name:row.name,operation:action});if(result?.ok===false)throw Object.assign(Error('ACTION_FAILED'),{code:'ACTION_FAILED'});return result;}throw Error('UNSUPPORTED_OPERATION');}
      };
      const ws=new g.OperationsWorkspace(document.querySelector('#page'),adapter,'sandbox.'+view);attachInventoryDock(ws);instances.set(view,ws);
    }
    dockAt(instances.get(view).tools.parentElement);
    const error=state.loadError;
    const connected=state.usingHost&&(state.dataReady&&!error&&(view==='wasm'?!state.wasmEvidenceError:state.workloadReadReady));
    instances.get(view).update(state.usingHost?records(view):[],{connected,loading:state.loading,error,observedAt:state.lastObservedAt});
    for(const [key,count]of [['workloads',state.workloadReadReady?state.workloads.length:null],['wasm',state.dataReady&&!state.wasmEvidenceError?state.wasmReceipts.length:null]]){
      const nav=document.querySelector(`[data-view="${key}"]`);if(!nav)continue;let badge=nav.querySelector('.ops-inventory-count');if(!badge){badge=document.createElement('span');badge.className='ops-inventory-count';badge.setAttribute('data-i18n-lock','');nav.append(badge);}badge.textContent=count==null?'':String(count);
    }
    return true;
  }
  g.SandboxOperations={update,instances};
  update();
})(globalThis);
