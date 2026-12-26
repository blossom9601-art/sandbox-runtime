/* Container details use the same host boundary as the console; no host socket access. */
(() => {
  const locales=['en-US','ko-KR','ja-JP','zh-CN','fr-FR','de-DE','es-ES'];
  const words={
    failed:['The runtime operation failed.','런타임 작업이 실패했습니다.','ランタイムの操作に失敗しました。','运行时操作失败。','L’opération du runtime a échoué.','Der Runtime-Vorgang ist fehlgeschlagen.','La operación del runtime falló.'],
    technical:['Technical details','기술 정보','技術情報','技术详情','Détails techniques','Technische Details','Detalles técnicos'],
    overview:['Overview','개요','概要','概览','Aperçu','Übersicht','Resumen'],
    runtime:['Runtime','실행 환경','実行環境','运行环境','Exécution','Laufzeit','Ejecución'],
    network:['Network','네트워크','ネットワーク','网络','Réseau','Netzwerk','Red'],
    generation:['Runtime generation','실행 세대','実行世代','运行代次','Génération','Laufzeitgeneration','Generación'],
    revision:['Revision','리비전','リビジョン','修订','Révision','Revision','Revisión'],
    logs:['Logs','로그','ログ','日志','Journaux','Protokolle','Registros'],
    connect:['Connect','접속','接続','连接','Connexion','Verbinden','Conectar'],
    close:['Close','닫기','閉じる','关闭','Fermer','Schließen','Cerrar'],
    refresh:['Refresh','새로고침','更新','刷新','Actualiser','Aktualisieren','Actualizar'],
    command:['Command','명령','コマンド','命令','Commande','Befehl','Comando'],
    run:['Run','실행','実行','运行','Exécuter','Ausführen','Ejecutar'],
    loading:['Loading…','불러오는 중…','読み込み中…','加载中…','Chargement…','Laden…','Cargando…'],
    name:['Name','이름','名前','名称','Nom','Name','Nombre'],
    state:['State','상태','状態','状态','État','Status','Estado'],
    image:['Image','이미지','イメージ','镜像','Image','Image','Imagen'],
    created:['Created','생성 시각','作成日時','创建时间','Création','Erstellt','Creado'],
    reason:['Failure reason','실패 원인','失敗原因','失败原因','Cause','Fehlerursache','Causa'],
    exit:['Exit code','종료 코드','終了コード','退出代码','Code de sortie','Exitcode','Código de salida'],
    missing:['Not reported','보고되지 않음','未報告','未报告','Non disponible','Nicht gemeldet','No informado'],
    noLogs:['No logs','로그 없음','ログなし','无日志','Aucun journal','Keine Protokolle','Sin registros'],
    denied:['Start the container before connecting.','실행 중인 컨테이너에만 접속할 수 있습니다.','実行中のコンテナーに接続してください。','请先启动容器。','Démarrez le conteneur.','Starten Sie den Container.','Inicie el contenedor.'],
    note:['Commands run inside this container (30 s limit). Each command starts a new shell; interactive TTY is not provided here.','컨테이너 내부에서 실행합니다(30초 제한). 명령마다 새 셸을 사용하며, 이 화면은 대화형 TTY를 제공하지 않습니다.','コンテナー内で実行します（30秒）。コマンドごとに新しいシェルを使用し、TTY は提供しません。','在容器内执行（30秒限制）。每条命令使用新 shell，不提供交互式 TTY。','Exécution dans le conteneur (30 s). Chaque commande ouvre un shell, sans TTY interactif.','Ausführung im Container (30 s). Neue Shell pro Befehl; kein interaktives TTY.','Ejecución en el contenedor (30 s). Nuevo shell por comando; sin TTY interactivo.'],
    recovery:['The runtime operation failed. Check Runtime and Logs before retrying; stored data is retained.','런타임 작업이 실패했습니다. 실행 환경과 로그를 확인한 뒤 재시도하세요. 저장 데이터는 유지됩니다.','処理に失敗しました。実行環境とログを確認してください。保存データは保持されます。','运行时操作失败。请检查运行环境和日志。保留存储数据。','Opération échouée. Consultez les journaux. Les données sont conservées.','Vorgang fehlgeschlagen. Prüfen Sie Laufzeit und Protokolle. Daten bleiben erhalten.','Operación fallida. Revise ejecución y registros. Los datos se conservan.']
  };
  const text=key=>words[key]?.[Math.max(0,locales.indexOf(document.documentElement.lang))]??key;
  const mask=value=>String(value??'').replace(/((?:password|token|secret|authorization)\s*[=:]\s*)[^\s,;]+/gi,'$1[redacted]');
  const el=(tag,content,cls)=>{const e=document.createElement(tag);if(content!==undefined)e.textContent=content;if(cls)e.className=cls;return e;};
  const localized=(tag,key,cls)=>{const node=el(tag,text(key),cls);node.dataset.containerLocale=key;return node;};
  let row,record,tab='overview',generation=0,busy=false,returnFocus;
  const shade=el('div',undefined,'drawer-backdrop hidden');shade.id='container-detail-backdrop';
  const drawer=el('aside',undefined,'drawer container-detail-drawer');drawer.id='container-detail-drawer';drawer.setAttribute('role','dialog');drawer.setAttribute('aria-modal','true');drawer.setAttribute('aria-labelledby','container-detail-title');drawer.setAttribute('aria-hidden','true');drawer.setAttribute('data-i18n-lock','');
  const header=el('header',undefined,'drawer-header'), title=el('h2');title.id='container-detail-title';const close=el('button');close.type='button';close.className='icon-button';close.innerHTML='<img class="ui-icon" src="./assets/icons/close.svg" alt="">';header.append(title,close);
  const tabs=el('div',undefined,'layout-tablist');tabs.setAttribute('role','tablist');const body=el('section',undefined,'container-detail-body');body.setAttribute('role','tabpanel');body.id='container-detail-panel';body.tabIndex=0;
  const footer=el('footer',undefined,'drawer-footer');const refresh=el('button',undefined,'button secondary');refresh.type='button';footer.append(refresh);
  drawer.append(header,tabs,body,footer);document.body.append(shade,drawer);
  const showError=e=>{const alert=localized('p','failed','container-detail-error');alert.setAttribute('role','alert');const technical=el('details');technical.append(localized('summary','technical'),el('pre',mask(e.message)));body.replaceChildren(alert,technical);};
  function labels(){close.setAttribute('aria-label',text('close'));refresh.textContent=text('refresh');tabs.replaceChildren();for(const key of ['overview','runtime','logs','connect']){const b=el('button',text(key));b.type='button';b.id='container-tab-'+key;b.setAttribute('role','tab');b.setAttribute('aria-controls',body.id);b.setAttribute('aria-selected',String(tab===key));b.tabIndex=tab===key?0:-1;b.onclick=()=>{tab=key;labels();void render();};b.onkeydown=e=>{const keys=['overview','runtime','logs','connect'];let i=keys.indexOf(key);if(!['ArrowRight','ArrowLeft','Home','End'].includes(e.key))return;e.preventDefault();i=e.key==='Home'?0:e.key==='End'?3:(i+(e.key==='ArrowRight'?1:3))%4;tab=keys[i];labels();document.getElementById('container-tab-'+tab).focus();void render();};tabs.append(b);}body.setAttribute('aria-labelledby','container-tab-'+tab);}
  function pairs(values){const dl=el('dl',undefined,'receipt-metadata');for(const [k,v]of values){const item=el('div');item.append(el('dt',text(k)),el('dd',mask(k==='created'&&v?SandboxLocaleUi.formatDate(v):typeof v==='object'&&v!==null?JSON.stringify(v,null,2):v??text('missing'))));dl.append(item);}return dl;}
  async function fetchRecord(name){const r=await hostInvoke('inspectContainer',{name});if(!r.ok)throw Error(r.error||text('missing'));const value=JSON.parse(r.data).container;if(!value||value.name!==name)throw Error(text('missing'));return value;}
  async function render(){const g=++generation,key=tab;body.replaceChildren(el('p',text('loading')));try{
    if(!record){const value=await fetchRecord(row.name);if(g!==generation)return;record=value;}if(g!==generation)return;
    if(key==='logs'){const r=await hostInvoke('containerLogs',{name:row.name});if(g!==generation)return;if(!r.ok)throw Error(r.error||text('missing'));const entries=JSON.parse(r.data).entries??[];body.replaceChildren(el('pre',entries.map(x=>mask(x.data??x.message??JSON.stringify(x))).join('\n')||text('noLogs'),'container-output'));return;}
    if(key==='connect'){body.replaceChildren(localized('p','note'));if(record.state!=='running'){body.append(localized('p','denied'));return;}const form=el('form'),label=localized('label','command'),input=el('textarea');input.id='container-command';input.maxLength=4096;input.rows=3;input.spellcheck=false;label.htmlFor=input.id;const run=localized('button','run','button primary');run.type='submit';const output=el('pre','', 'container-output');output.setAttribute('aria-live','polite');form.append(label,input,run);body.append(form,output);form.onsubmit=async e=>{e.preventDefault();if(busy||!input.value.trim())return;busy=true;run.disabled=true;input.disabled=true;output.dataset.containerBusy='true';output.textContent=text('loading');try{const result=await hostInvoke('containerExec',{name:row.name,command:input.value});let data;try{data=JSON.parse(result.data);}catch{data={stdout:result.data,stderr:result.error,exitCode:result.exitCode};}output.replaceChildren(document.createTextNode(mask((data.stdout??'')+(data.stderr??''))+'\n'),localized('span','exit'),document.createTextNode(': '+String(data.exitCode??result.exitCode)));}catch(error){output.textContent=mask(error.message);}finally{busy=false;delete output.dataset.containerBusy;run.disabled=false;input.disabled=false;}};return;}
    const r=record;body.replaceChildren(key==='overview'?pairs([['name',r.name],['state',r.state],['created',r.createdAt],['exit',r.exitCode],['reason',r.failure?.reason]]):pairs([['ID',r.id],['image',r.image?.reference],['Digest',r.image?.digest],['PID',r.pid],['runtime',r.backend],['network',r.network],['generation',r.runtimeGeneration],['revision',r.revision]]));
    if(key==='overview'&&r.state==='failed')body.append(el('p',text('recovery'),'container-detail-error'));
    if(key==='runtime'){const rel=document.getElementById('management-relationship');if(rel){const clone=rel.cloneNode(true);clone.removeAttribute('id');clone.querySelectorAll('[id]').forEach(e=>e.removeAttribute('id'));clone.className='container-management';clone.hidden=false;body.append(clone);}}
  }catch(error){if(g===generation)showError(error);}}
  function hide(){generation++;drawer.classList.remove('open');drawer.setAttribute('aria-hidden','true');shade.classList.add('hidden');returnFocus?.focus();}
  close.onclick=hide;shade.onclick=hide;refresh.onclick=()=>{record=null;void render();};
  drawer.addEventListener('keydown',e=>{if(e.key==='Escape'){e.preventDefault();hide();}if(e.key==='Tab'){const nodes=[...drawer.querySelectorAll('button:not(:disabled),textarea:not(:disabled),[tabindex="0"]')].filter(e=>!e.hidden);if(e.shiftKey&&document.activeElement===nodes[0]){e.preventDefault();nodes.at(-1).focus();}else if(!e.shiftKey&&document.activeElement===nodes.at(-1)){e.preventDefault();nodes[0].focus();}}});
  new MutationObserver(()=>{labels();if(!drawer.classList.contains('open'))return;if(tab==='connect'||busy){body.querySelectorAll('[data-container-locale]').forEach(node=>node.textContent=text(node.dataset.containerLocale));body.querySelectorAll('[data-container-busy]').forEach(node=>node.textContent=text('loading'));}else void render();}).observe(document.documentElement,{attributes:true,attributeFilter:['lang']});
  globalThis.SandboxContainerDetails={text,open(value,initial='overview'){if(!value)return;returnFocus=document.activeElement;row=value;record=null;tab=initial;title.textContent=row.name;labels();drawer.classList.add('open');drawer.setAttribute('aria-hidden','false');shade.classList.remove('hidden');close.focus();void render();},close:hide};
})();
