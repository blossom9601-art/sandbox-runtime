// SPDX-License-Identifier: Apache-2.0
// Local, explicit file selection. Reports are untrusted data. No IPC, uploads,
// output interpretation, script injection, persistent storage or live lookups.
(()=>{
  'use strict';
  const text=globalThis.SandboxReportText;
  const t=k=>text.label(k);
  const node=(tag,content,cls)=>{
    const q=document.createElement(tag);
    if(content!=null)q.textContent=String(content);
    if(cls)q.className=cls;
    return q;
  };
  const button=(label,action,cls='button secondary')=>{
    const b=node('button',label,cls);b.type='button';b.onclick=action;
    return b;
  };
  const require=ok=>{if(!ok)throw Error('INVALID_REPORT');};
  const digest=async value=>Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',
      new TextEncoder().encode(value))),n=>n.toString(16).padStart(2,'0')).join('');
  const states=new Set(['denied','succeeded','failed','cancelled','interrupted']);
  const fingerprint=/^[a-f0-9]{64}$/;
  async function verify(data){
    require(data?.schema==='sandbox.agent.report/v1'&&data.scope==='terminal-only'&&
      typeof data.project==='string'&&/^[a-z0-9][a-z0-9_.-]{0,62}$/i.test(data.project)&&
      Number.isSafeInteger(data.after)&&data.after>=0&&data.after%2===0&&
      fingerprint.test(data.anchor)&&(!data.after?data.anchor==='0'.repeat(64):true)&&
      Array.isArray(data.pairs)&&data.pairs.length<=50&&typeof data.more==='boolean'&&
      typeof data.pending==='boolean'&&(!data.more||data.pairs.length===50));
    let prior=data.anchor,index=data.after;
    const seen=new Set();
    for(const {started,end,receipt:r}of data.pairs){
      const inScope=p=>p===data.project||(p===undefined&&data.project==='local');
      require(r.schema==='sandbox.agent.receipt/v1'&&inScope(r.project)&&started.event.project===r.project&&
        /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/.test(r.requestId)&&!seen.has(r.requestId)&&
        states.has(r.phase)&&r.success===(r.phase==='succeeded')&&r.workloadType==='ai-agent'&&
        r.policyDigest==='sha256:'+await digest(JSON.stringify(r.policy)));
      seen.add(r.requestId);
      for(const [record,state]of [[started,'running'],[end,r.phase]]){
        const e=record.event;
        require(e.schema==='sandbox.agent.audit/v1'&&e.requestId===r.requestId&&e.phase===state&&
          e.actor===r.actor&&inScope(e.project)&&e.profile===r.profile&&
          record.previous===prior&&record.seq===++index&&record.hash===await digest(prior+JSON.stringify(e)));
        prior=record.hash;
      }
      require(end.event.receiptSHA256===await digest(JSON.stringify(r))&&end.event.reason===r.failure);
    }
    require(prior===data.head&&index===data.through);
    return data;
  }
  const format=(n,unit='')=>Number.isFinite(n)?new Intl.NumberFormat(text.locale(),{maximumFractionDigits:2}).format(n)+unit:t('unknown');
  const date=n=>typeof n==='string'&&Number.isFinite(Date.parse(n))?new Intl.DateTimeFormat(text.locale(),{dateStyle:'short',timeStyle:'medium'}).format(new Date(n)):t('unknown');
  function plain(v){
    if(typeof v==='string')return v.replace(/[\u0000-\u001f\u007f-\u009f\u202a-\u202e\u2066-\u2069]/g,'').slice(0,164);
    return Number.isFinite(v)?String(v):t('unknown');
  }
  const scope=limits=>{
    if(!limits)return t('unknown');
    if(!Object.keys(limits).length)return t('profileDefaults');
    const units={cpuMillis:'m',memoryMiB:' MiB',diskMiB:' MiB',processes:'',timeoutMs:' ms',outputBytes:' B'};
    return ['cpuMillis','memoryMiB','diskMiB','processes','timeoutMs','outputBytes','network','uid','gid','seccomp']
      .filter(k=>Object.hasOwn(limits,k)).map(k=>{
        const value=limits[k],key=({cpuMillis:'CPU',uid:'UID',gid:'GID'})[k]||t(k);
        return key+' '+(Object.hasOwn(units,k)?format(value,units[k]):k==='network'&&value==='deny'?t('deny'):plain(value));
      }).join(' · ');
  };
  const dialog=node('dialog',null,'agent-report');
  dialog.id='agent-report';
  dialog.setAttribute('data-i18n-lock','');
  dialog.setAttribute('aria-labelledby','agent-report-title');
  document.body.append(dialog);
  let version=0,project=null,current=0,phase='prompt';
  function clear(){
    ++version;project=null;current=0;phase='prompt';dialog.replaceChildren();
  }
  dialog.addEventListener('close',clear);
  async function load(file){
    if(!file)return;
    const rev=++version;
    current=0;project=null;phase='check';render();
    try{
      require(file.size>0&&file.size<=1024*1024);
      const checked=await verify(JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(await file.arrayBuffer())));
      if(rev!==version||!dialog.open)return;
      project=checked;phase='chain';
    }catch{if(rev!==version||!dialog.open)return;phase='invalid';}
    render();
  }
  function render(){
    const head=node('header'),body=node('div',null,'ar-main'),foot=node('footer');
    const h=node('h2',t('report'));h.id='agent-report-title';
    head.append(h);
    const input=node('input');input.type='file';input.accept='.json,application/json';input.hidden=true;
    input.setAttribute('aria-label',t('open'));
    input.onchange=()=>load(input.files?.[0]);
    head.append(input,button(t('open'),()=>input.click()));
    const msg=node('p',t(phase),'ar-note '+phase);
    msg.setAttribute('role',phase==='invalid'?'alert':'status');
    if(!project){
      body.append(msg,node('code','sandbox receipt export > report.json'));
    }else{
      const list=project.pairs,receipt=list[current]?.receipt;
      if(receipt){
        const badge=node('span',t(receipt.phase),'ar-state '+receipt.phase);
        const icon=node('img');icon.alt='';icon.width=12;icon.height=12;
        icon.src='./assets/icons/'+(receipt.success?'check':'alert')+'.svg';badge.prepend(icon);
        const info=node('div',null,'ar-summary');
        info.append(node('strong',project.project),node('code',receipt.requestId),badge);
        body.append(info);
        const details=node('dl');
        function row(label,value,full=false){
          const pair=node('div',null,full?'wide':'');
          pair.append(node('dt',label),node('dd',plain(value)));
          details.append(pair);
        }
        row(t('actor'),receipt.actor);row(t('language'),receipt.language);
        row(t('profile'),receipt.profile);row(t('engine'),receipt.engine);
        row(t('time'),date(receipt.requestedAt));row(t('started'),date(receipt.startedAt));
        const usage=receipt.usage||{};
        row(t('finished'),date(receipt.finishedAt));row(t('elapsed'),format(usage.elapsedMs,' ms'));
        row(t('isolation'),receipt.isolation==='guest-confirmed'?t('guest'):receipt.isolation);
        row(t('cleanup'),receipt.cleanup==='guest-reaped-and-workspace-removed'?t('cleared'):receipt.cleanup);
        row('CPU',format(usage.cpuMicros,' μs'));row(t('peak'),format(usage.peakBytes,' B'));
        row(t('exit'),receipt.exitCode);
        if(receipt.failure)row(t('reason'),receipt.failure);
        for(const [label,value]of [['request',receipt.requested?.limits],['preview',receipt.policy],['applied',receipt.granted]]){
          const pair=node('div',null,'wide');pair.append(node('dt',t(label)),node('dd',scope(value)));details.append(pair);
        }
        for(const [label,field] of [['policy','policyDigest'],['artifact','artifactDigest'],['image','imageDigest']])
          row(t(label),receipt[field],true);
        body.append(details);
        const move=d=>{current+=d;render();dialog.querySelector('.ar-main').scrollTop=0;};
        const last=button(t('back'),()=>move(-1)),next=button(t('next'),()=>move(1));
        last.disabled=current===0;next.disabled=current+1===list.length;
        foot.append(last,node('span',format(current+1)+' / '+format(list.length)),next);
      }else body.append(node('p',t('empty')));
      body.append(msg);
      if(project.more)body.append(node('p',t('more')),node('code','sandbox receipt export '+project.through+' > next.json'));
    }
    foot.append(button(t('close'),()=>dialog.close(),'button primary'));
    dialog.replaceChildren(head,body,foot);
  }
  new MutationObserver(()=>{if(dialog.open)render();}).observe(document.documentElement,{attributes:true,attributeFilter:['lang']});
  globalThis.SandboxAgentReport=Object.freeze({
    label:()=>t('report'),
    open:()=>{if(dialog.open)return;clear();render();dialog.showModal();}
  });
})();
