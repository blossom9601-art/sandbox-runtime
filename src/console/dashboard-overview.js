/* Operational overview shares the existing observations and navigation. */
(function (g) {
  const catalog = {
    en:['Overview','Containers','WASM receipts','Images','Virtual machines','Container states','Runtime readiness','Needs attention','Status','Resource','Observation','Open','Current observation','Stale observation','Connection unavailable','Loading','Ready','Unknown','No records observed','Not observed','Display settings','WASM'],
    ko:['개요','컨테이너','WASM 수행 기록','이미지','가상 머신','컨테이너 상태','런타임 준비 상태','확인이 필요한 항목','상태','대상','관측 내용','열기','최신 관측','오래된 관측','연결 불가','불러오는 중','준비됨','미확인','관측된 항목 없음','미관측','화면 설정','WASM'],
    ja:['概要','コンテナー','WASM 実行記録','イメージ','仮想マシン','コンテナー状態','ランタイム準備状態','確認が必要な項目','状態','対象','観測内容','開く','最新の観測','古い観測','接続できません','読み込み中','準備完了','不明','観測された項目なし','未観測','表示設定','WASM'],
    zh:['概览','容器','WASM 执行记录','镜像','虚拟机','容器状态','运行时就绪状态','需要关注','状态','资源','观测内容','打开','当前观测','过期观测','无法连接','加载中','就绪','未知','未观测到记录','未观测','显示设置','WASM'],
    fr:['Vue générale','Conteneurs','Exécutions WASM','Images','Machines virtuelles','État des conteneurs','Disponibilité des runtimes','Points à examiner','État','Ressource','Observation','Ouvrir','Observation actuelle','Observation ancienne','Connexion indisponible','Chargement','Prêt','Inconnu','Aucun élément observé','Non observé','Paramètres d’affichage','WASM'],
    de:['Übersicht','Container','WASM-Ausführungen','Images','Virtuelle Maschinen','Containerstatus','Runtime-Bereitschaft','Handlungsbedarf','Status','Ressource','Beobachtung','Öffnen','Aktuelle Beobachtung','Veraltete Beobachtung','Verbindung nicht verfügbar','Wird geladen','Bereit','Unbekannt','Keine Einträge beobachtet','Nicht beobachtet','Anzeigeeinstellungen','WASM'],
    es:['Resumen','Contenedores','Ejecuciones WASM','Imágenes','Máquinas virtuales','Estado de contenedores','Disponibilidad de runtimes','Requiere atención','Estado','Recurso','Observación','Abrir','Observación actual','Observación antigua','Conexión no disponible','Cargando','Listo','Desconocido','Sin registros observados','No observado','Ajustes de visualización','WASM']
  };
  const text = index => (catalog[document.documentElement.lang.split('-')[0]] || catalog.en)[index];
  const el = (tag,value,cls) => {const node=document.createElement(tag);if(value!=null)node.textContent=value;if(cls)node.className=cls;return node;};
  const nav=el('button',null,'nav-item');nav.type='button';nav.dataset.view='overview';nav.dataset.i18nLock='';
  const icon=el('img');icon.src='./assets/icons/dashboard.svg';icon.alt='';icon.className='ui-icon';nav.append(icon,el('span',text(0)));
  document.querySelector('[data-view="workloads"]').before(nav);nav.addEventListener('click',()=>setView('overview'));
  const root=el('section',null,'runtime-dashboard');root.id='runtime-dashboard';root.dataset.i18nLock='';document.querySelector('#page').before(root);
  let latest;
  const statuses={current:12,stale:13,unavailable:14,loading:15,ready:16,unknown:17};
  const status=value=>text(statuses[value] ?? 17);
  function open(view){const button=el('button',text(11),'runtime-dashboard-link');button.type='button';button.onclick=()=>setView(view);return button;}
  function panel(title){const node=el('section',null,'runtime-dashboard-panel');node.append(el('h2',title));return node;}
  const fields={
    'en':['Name','Image','Runtime','Sequence','Artifact','Duration','Latest executions','Running'],
    'ko':['이름','이미지','런타임','순번','파일','실행 시간','최근 실행','실행 중'],
    'ja':['名前','イメージ','ランタイム','順番','ファイル','所要時間','最近の実行','実行中'],
    'zh':['名称','镜像','运行时','序号','文件','耗时','最近运行','运行中'],
    'fr':['Nom','Image','Moteur','Séquence','Fichier','Durée','Exécutions récentes','En cours'],
    'de':['Name','Image','Laufzeit','Folge','Datei','Dauer','Letzte Ausführungen','Aktiv'],
    'es':['Nombre','Imagen','Motor','Secuencia','Archivo','Duración','Últimas ejecuciones','En ejecución']
  };
  function samples(model,snapshot){
    const lang=document.documentElement.lang, f=fields[lang.split('-')[0]]||fields.en;
    const area=el('div',null,'runtime-dashboard-middle runtime-ledgers');
    const count=new Intl.NumberFormat(lang),ms=new Intl.NumberFormat(lang,{style:'unit',unit:'millisecond',maximumFractionDigits:2});
    const ledger=(title,view,cols,rows,numeric=[])=>{
      const section=panel(title), table=el('table'),head=table.createTHead().insertRow();
      section.firstChild.append(open(view));
      cols.forEach((value,i)=>{const th=el('th',value,numeric.includes(i)?'runtime-num':'');th.scope='col';head.append(th)});
      const body=table.createTBody();
      for(const data of rows){
        const row=body.insertRow();
        data.forEach((value,i)=>{
          const td=row.insertCell();td.textContent=value&&value!=='—'?String(value):'';
          if(view==='workloads'&&i===1&&td.textContent)td.replaceChildren(stateBadge(value));
          td.title=td.textContent;
          if(numeric.includes(i))td.className='runtime-num';
        });
      }
      if(!rows.length){const td=body.insertRow().insertCell();td.colSpan=cols.length;td.textContent=text(model.current?18:19);}
      section.append(table);area.append(section);
    };
    const workloads=model.current&&model.counts.containers!=null?snapshot.workloads||[]:[];
    const receipts=model.current&&model.counts.receipts!=null?snapshot.wasmReceipts||[]:[];
    const priority=row=>['failed','dead','error'].includes(row.state)?0:row.state==='running'?1:2;
    ledger('OCI · '+text(1),'workloads',[f[0],text(8),f[1],f[2]],workloads.slice().sort((a,b)=>priority(a)-priority(b)).slice(0,5)
      .map(r=>[r.name,r.state,r.image,r.runtime]));
    ledger('WASM · '+f[6],'wasm',[f[3],f[4],f[5]],receipts.slice().sort((a,b)=>b.sequence-a.sequence).slice(0,5)
      .map(r=>[Number.isSafeInteger(r.sequence)?count.format(r.sequence):'',r.filename,Number.isFinite(r.durationMs)?ms.format(r.durationMs):'']),[0,2]);
    return area;
  }
  const levels={en:['Critical','Warning'],ko:['심각','경고'],ja:['重大','警告'],zh:['严重','警告'],
    fr:['Critique','Avertissement'],de:['Kritisch','Warnung'],es:['Crítico','Advertencia']};
  function stateLabel(value){
    if(value==='critical'||value==='warning'){
      const copy=levels[document.documentElement.lang.split('-')[0]]||levels.en;
      return copy[value==='critical'?0:1];
    }
    if(Object.hasOwn(g.OperationsCopy?.rows||{},value))return g.OperationsCopy.text(value);
    return g.SandboxI18n?.translateText(value,document.documentElement.lang)||value;
  }
  function stateBadge(value,label=stateLabel(value)){
    const badge=el('span',label,'ops-status');
    badge.dataset.status=value||'unknown';badge.title=label;
    return badge;
  }
  function render(snapshot){
    latest=snapshot;root.hidden=snapshot.view!=='overview';const label=text(0);nav.querySelector('span').textContent=label;nav.setAttribute('aria-label',label);nav.title=label;if(root.hidden)return;
    const model=g.SandboxDashboardModel.summarize(snapshot);
    root.replaceChildren();const header=el('header',null,'runtime-dashboard-heading');const heading=el('div');heading.append(el('h1',text(0)));
    const observed=el('p',status(model.status),'runtime-dashboard-freshness');if(model.observedAt)observed.append(document.createTextNode(' · '+new Date(model.observedAt).toLocaleString(document.documentElement.lang)));heading.append(observed);
    const settings=el('button',text(20),'button secondary dashboard-settings-open');settings.type='button';settings.setAttribute('aria-label',text(20));settings.title=text(20);const settingsIcon=el('img');settingsIcon.src='./assets/icons/policy.svg';settingsIcon.alt='';settingsIcon.setAttribute('aria-hidden','true');settings.replaceChildren(settingsIcon);settings.onclick=()=>setView('settings');header.append(heading,settings);root.append(header);
    const metrics=el('div',null,'runtime-dashboard-metrics');
    root.dataset.current=String(model.current);for(const [key,label,view] of [['containers',1,'workloads'],['receipts',2,'wasm'],['images',3,'images']]){const card=el('button',null,'runtime-dashboard-metric');card.type='button';card.onclick=()=>setView(view);card.append(el('span',text(label)),el('strong',model.counts[key]??'—'),el('small',model.counts[key]==null?text(19):status(model.status)));if(key==='containers'&&model.current&&model.counts.containers!=null){
        const running=model.states.find(v=>v.name==='running')?.count??0;
        card.lastChild.textContent=(fields[document.documentElement.lang.split('-')[0]]||fields.en)[7]+'  '+running+' / '+model.counts.containers;
      }
      metrics.append(card);}root.append(metrics);
    const middle=el('div',null,'runtime-dashboard-middle');const states=panel(text(5));if(!model.states.length)states.append(el('p',model.counts.containers==null?text(19):text(18),'runtime-dashboard-empty'));
    for(const row of model.states){const item=el('div',null,'runtime-dashboard-bar');item.dataset.state=['failed','dead','error'].includes(row.name)?'failed':row.name==='running'?'running':'neutral';const track=el('div',null,'runtime-dashboard-track');track.setAttribute('aria-hidden','true');const fill=el('i');fill.style.width=(100*row.count/Math.max(model.counts.containers,1))+'%';track.append(fill);item.append(el('span',stateLabel(row.name)),track,el('strong',row.count));states.append(item);}middle.append(states);
    const readiness=panel(text(6));for(const row of model.runtimes){const item=el('div',null,'runtime-dashboard-runtime');item.append(el('span',text(row.kind==='containers'?1:row.kind==='wasm'?21:4)),stateBadge(row.status,status(row.status)),open(row.view));readiness.append(item);}middle.append(readiness);root.append(middle,samples(model,snapshot));
    const attention=panel(text(7)),table=el('table'),head=el('thead'),tr=el('tr');[8,9,10,11].forEach(i=>tr.append(el('th',text(i))));head.append(tr);table.append(head);const body=el('tbody');
    for(const row of model.attention){const item=el('tr');const severity=el('td');const badge=el('span',stateLabel(row.severity),'runtime-dashboard-severity');badge.dataset.severity=row.severity||'unknown';severity.append(badge);item.append(severity,el('td',row.source),el('td',row.title));const action=el('td');action.append(open(['workloads','wasm','policy','conformance'].includes(row.sourceView)?row.sourceView:'notifications'));item.append(action);body.append(item);}if(!model.attention.length){const item=el('tr'),cell=el('td',model.current?text(18):text(19));cell.colSpan=4;item.append(cell);body.append(item);}table.append(body);attention.append(table);root.append(attention);
  }
  g.SandboxDashboard=Object.freeze({render});new MutationObserver(()=>{if(latest)render(latest);}).observe(document.documentElement,{attributes:true,attributeFilter:['lang']});render(state);
})(globalThis);
