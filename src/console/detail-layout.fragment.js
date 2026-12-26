/* Shared, offline detail tabs. Existing nodes move; form values and handlers stay intact. */
(() => {
  const stack = document.documentElement.dataset.swProduct === 'stackliner';
  const $ = (selector, root = document) => root.querySelector(selector);
  const all = (selector, root = document) => [...root.querySelectorAll(selector)];
  const locales = ['en-US','ko-KR','ja-JP','zh-CN','fr-FR','de-DE','es-ES'];
  const copy = {
    overview:['Overview','개요','概要','概览','Vue générale','Übersicht','Resumen'],
    runtime:['Runtime','실행 환경','ランタイム','运行时','Exécution','Laufzeit','Ejecución'],
    security:['Security','보안','セキュリティ','安全','Sécurité','Sicherheit','Seguridad'],
    configuration:['Configuration','설정','設定','配置','Configuration','Konfiguration','Configuración'],
    results:['Results','결과','結果','结果','Résultats','Ergebnisse','Resultados'],
    records:['Records','기록','記録','记录','Historique','Protokolle','Registros'],
    details:['Details','상세 정보','詳細','详情','Détails','Details','Detalles'],
    close:['Close','닫기','閉じる','关闭','Fermer','Schließen','Cerrar'],
    artifact:['Artifact','아티팩트','アーティファクト','制品','Artefact','Artefakt','Artefacto'],
    capacity:['Capacity','자원','リソース','资源','Ressources','Ressourcen','Recursos'],
    network:['Network','네트워크','ネットワーク','网络','Réseau','Netzwerk','Red'],
    simulation:['Simulation','모의 실행','シミュレーション','模拟','Simulation','Simulation','Simulación'],
    live:['Live test','실제 실행 테스트','実環境テスト','实际运行测试','Test réel','Live-Test','Prueba real'],
    failover:['Failover','장애 전환','フェイルオーバー','故障转移','Basculement','Failover','Conmutación'],
    policy:['Policy','정책','ポリシー','策略','Politique','Richtlinie','Política']
  };
  const t = key => copy[key]?.[Math.max(0,locales.indexOf(document.documentElement.lang))] || key;
  new MutationObserver(()=>{
    all('[data-layout-label]').forEach(e=>{e.textContent=t(e.dataset.layoutLabel);});
    all('.layout-tablist').forEach(e=>e.setAttribute('aria-label',t('details')));
    all('.layout-close').forEach(e=>e.setAttribute('aria-label',t('close')));
  }).observe(document.documentElement,{attributes:true,attributeFilter:['lang']});
  let serial = 0;
  function mount(host, groups, before = null) {
    groups = groups.map(g=>({...g,nodes:g.nodes.filter(Boolean)})).filter(g=>g.nodes.length);
    if (groups.length < 2) return null;
    const box=document.createElement('div');box.className='layout-tabs';
    const list=document.createElement('div');list.className='layout-tablist';list.setAttribute('role','tablist');list.setAttribute('aria-label',t('details'));list.setAttribute('data-i18n-lock','');
    const body=document.createElement('div');body.className='layout-panels';box.append(list,body);host.insertBefore(box,before);
    const id=`layout-${++serial}`,buttons=[],panels=[];
    function select(index,focus=false){
      buttons.forEach((b,i)=>{b.setAttribute('aria-selected',String(i===index));b.tabIndex=i===index?0:-1;panels[i].hidden=i!==index;});
      if(focus)buttons[index].focus();
    }
    groups.forEach((group,index)=>{
      const button=document.createElement('button');button.type='button';button.id=`${id}-tab-${index}`;button.setAttribute('role','tab');button.textContent=t(group.key);button.dataset.layoutLabel=group.key;button.setAttribute('aria-controls',`${id}-panel-${index}`);
      const panel=document.createElement('section');panel.id=`${id}-panel-${index}`;panel.className='layout-panel';panel.setAttribute('role','tabpanel');panel.setAttribute('aria-labelledby',button.id);panel.tabIndex=0;
      panel.append(...group.nodes);list.append(button);body.append(panel);buttons.push(button);panels.push(panel);
      button.addEventListener('click',()=>select(index));
      button.addEventListener('keydown',event=>{let next=index;if(event.key==='ArrowRight')next=(index+1)%groups.length;else if(event.key==='ArrowLeft')next=(index+groups.length-1)%groups.length;else if(event.key==='Home')next=0;else if(event.key==='End')next=groups.length-1;else return;event.preventDefault();select(next,true);});
    });
    box.addEventListener('invalid',event=>{const index=panels.findIndex(p=>p.contains(event.target));if(index>=0)select(index);},true);
    select(0);
    return {box,select,panels,buttons,reveal(node){const index=panels.findIndex(p=>p.contains(node));if(index>=0)select(index);}};
  }
  const field=(selector)=>$(selector)?.closest('label');
  const groupsForForm=(id,groups)=>{const form=$(id);if(!form)return;return mount(form,groups,$('.dialog-actions',form));};
  const dl=(nodes)=>{const list=document.createElement('dl');list.className=stack?'inspector-list':'receipt-metadata';list.append(...nodes.filter(Boolean));return list;};
  const row=(id)=>$(id)?.closest('div');
  const inspectors=new Map();
  function inspector(id,groups,title,action) {
    const old=$(id);if(!old)return;
    const dialog=document.createElement('dialog');dialog.id=old.id;dialog.className=old.className+' console-inspector';dialog.hidden=true;dialog.setAttribute('aria-labelledby',title);dialog.append(...old.childNodes);old.replaceWith(dialog);document.body.append(dialog);
    const head=$('.resource-inspector-head',dialog);const close=document.createElement('button');close.type='button';close.className='icon-button layout-close';close.setAttribute('aria-label',t('close'));close.setAttribute('data-i18n-lock','');
    const icon=document.createElement('img');icon.src='/console/assets/icons/close.svg';icon.alt='';icon.setAttribute('aria-hidden','true');close.append(icon);head.append(close);close.onclick=()=>dialog.close();
    const info=mount(dialog,groups,$('.resource-inspector-actions',dialog));
    all('.inspector-section',dialog).filter(e=>!e.querySelector('dd')).forEach(e=>e.remove());
    let focusId=null;
    dialog.addEventListener('close',()=>{
      dialog.hidden=true;
      if(action==='focus-driver'){focusId=state.focusedDriverId;state.focusedDriverId=null;renderDrivers();}
      else{focusId=state.focusedSandboxId;state.focusedSandboxId=null;renderSandboxes();}
      const trigger=all(`[data-action="${action}"]`).find(e=>e.dataset.id===focusId);trigger?.focus();
    });
    dialog.addEventListener('click',event=>{if(event.target!==dialog)return;const r=dialog.getBoundingClientRect();if(event.clientX<r.left||event.clientX>r.right||event.clientY<r.top||event.clientY>r.bottom)dialog.close();});
    inspectors.set(dialog,{info,close});
  }
  function syncInspector(dialog,visible){
    if(!inspectors.has(dialog))return;
    if(visible&&!dialog.open){dialog.hidden=false;inspectors.get(dialog).info?.select(0);dialog.showModal();inspectors.get(dialog).close.focus();}
    if(!visible&&dialog.open)dialog.close();
  }
  function receiptTabs(){
    const host=$('#receipt-metadata');if(!host)return;
    const rows=all(':scope > div[data-receipt-group]',host);
    mount(host,['overview','runtime','security','records'].map(key=>({key,nodes:[dl(rows.filter(r=>r.dataset.receiptGroup===key))]})));
  }
  globalThis.ConsoleLayout={mount,syncInspector,receiptTabs};
  if(stack){
    inspector('#driver-inspector',[
      {key:'overview',nodes:[$('#driver-inspector .capacity-gauge'),dl(['endpoint','runtimes'].map(s=>row('#driver-inspector-'+s)))]},
      {key:'runtime',nodes:[dl(['network','native','native-blockers'].map(s=>row('#driver-inspector-'+s)))]},
      {key:'security',nodes:[dl(['secret-key','lease','certificate'].map(s=>row('#driver-inspector-'+s)))]}
    ],'driver-inspector-title','focus-driver');
    inspector('#workload-inspector',[
      {key:'overview',nodes:[dl(['driver','runtime','desired','observed','workspaces'].map(s=>row('#workload-inspector-'+s)))]},
      {key:'runtime',nodes:[dl(['readiness','liveness','retry','recovery'].map(s=>row('#workload-inspector-'+s)))]},
      {key:'security',nodes:[dl(['egress','rules','expires'].map(s=>row('#workload-inspector-'+s)))]}
    ],'workload-inspector-title','focus-sandbox');
    groupsForForm('#apply-form',[{key:'configuration',nodes:[field('#spec-path'),$('#start-sandbox')?.closest('label')]},{key:'details',nodes:[$('#apply-form .dialog-copy')]}]);
    groupsForForm('#wasm-apply-form',[{key:'artifact',nodes:[field('#wasm-name'),field('#wasm-artifact-digest')]},{key:'runtime',nodes:[field('#wasm-profile'),field('#wasm-desired')]},{key:'details',nodes:[$('#wasm-apply-form .dialog-copy')]}]);
    const gateway=groupsForForm('#gateway-form',[{key:'configuration',nodes:[field('#gateway-port'),field('#gateway-ttl')]},{key:'results',nodes:[$('#gateway-result')]},{key:'security',nodes:[$('#gateway-form .dialog-copy')]}]);
    new MutationObserver(()=>{if(!$('#gateway-result').classList.contains('is-hidden'))gateway?.reveal($('#gateway-result'));}).observe($('#gateway-result'),{attributes:true,attributeFilter:['class']});
    groupsForForm('#secret-form',[{key:'configuration',nodes:[field('#secret-name'),field('#secret-value')]},{key:'policy',nodes:[$('#secret-rollout')?.closest('label'),$('#secret-form .dialog-copy')]}]);
    for(const [id,groups] of [
      ['#network-audit-dialog',[{key:'records',nodes:[$('#network-audit-dialog .audit-table-wrap')]},{key:'overview',nodes:[$('#network-audit-summary')]}]],
      ['#network-conformance-dialog',[{key:'results',nodes:[$('#network-conformance-checks')]},{key:'overview',nodes:[$('#network-conformance-summary')]}]]
    ]){const form=$(id+' form');mount(form,groups,$('.dialog-actions',form));}
    const labs=all('#resilience-dialog .resilience-runtime-labs > section');
    const resilience=groupsForForm('#resilience-form',[
      {key:'simulation',nodes:[$('#resilience-form > .dialog-copy'),$('#resilience-form .resilience-controls')]},
      {key:'live',nodes:[labs[0]]},{key:'failover',nodes:[labs[1]]},{key:'policy',nodes:[labs[2]]},
      {key:'results',nodes:[$('#resilience-summary'),$('#resilience-metrics'),$('#resilience-checks')]}
    ]);
    $('#resilience-submit').addEventListener('click',()=>resilience?.reveal($('#resilience-summary')));
    groupsForForm('#evacuation-form',[{key:'overview',nodes:[$('#plan-summary'),$('#plan-list')]},{key:'configuration',nodes:[$('#evacuation-form .evacuation-controls')]}]);
  }else{
    const form=$('[data-editor-pane="form"]'),sections=all(':scope > .form-section',form);
    mount(form,[{key:'overview',nodes:[sections[0]]},{key:'capacity',nodes:[sections[1]]},{key:'security',nodes:[sections[2]]}],sections[0]);
    // The existing Visual editor / YAML toggle remains the source of truth.
    const editorTabs=all('[data-editor-tab]');const editorList=editorTabs[0]?.parentElement;
    editorList?.setAttribute('role','tablist');editorList?.setAttribute('aria-label',t('configuration'));
    function syncEditor(){editorTabs.forEach((b,i)=>{const active=b.classList.contains('active');b.setAttribute('role','tab');b.setAttribute('aria-selected',String(active));b.tabIndex=active?0:-1;b.id='editor-tab-'+i;const p=$(`[data-editor-pane="${b.dataset.editorTab}"]`);p.id='editor-panel-'+i;p.setAttribute('role','tabpanel');p.setAttribute('aria-labelledby',b.id);b.setAttribute('aria-controls',p.id);});}
    editorTabs.forEach((b,i)=>{b.addEventListener('click',syncEditor);b.addEventListener('keydown',e=>{if(!['ArrowLeft','ArrowRight','Home','End'].includes(e.key))return;e.preventDefault();const next=e.key==='Home'?0:e.key==='End'?editorTabs.length-1:(i+1)%editorTabs.length;editorTabs[next].click();editorTabs[next].focus();});});syncEditor();
    const wasm=$('#wasm-run-form'),wasmSections=all(':scope > .form-section',wasm);
    const wasmTabs=mount(wasm,[{key:'artifact',nodes:[wasmSections[0]]},{key:'runtime',nodes:[wasmSections[1]]},{key:'results',nodes:[$('#wasm-run-output')]}],wasmSections[0]);
    new MutationObserver(()=>{if(!$('#wasm-run-output').classList.contains('hidden'))wasmTabs?.reveal($('#wasm-run-output'));}).observe($('#wasm-run-output'),{childList:true,attributes:true,attributeFilter:['class']});
    // Hidden form controls stay mounted. Validation activates their containing tab.
    $('#sandbox-form').addEventListener('invalid',()=>{if(!$('[data-editor-tab="form"]').classList.contains('active'))$('[data-editor-tab="form"]').click();},true);
  }
})();
