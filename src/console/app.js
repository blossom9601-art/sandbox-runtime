/* BEGIN NATIVE TESSARA PRESENTATION */
/* Native presentation adapter. Authentication and resource operations stay with each product. */
(function(g){
  'use strict';
  const locales=['en-US','ko-KR','ja-JP','zh-CN','fr-FR','de-DE','es-ES'];
  const names=['English (United States)','한국어','日本語','简体中文','Français','Deutsch','Español'];
  const copy={
    language:['Language','언어','言語','语言','Langue','Sprache','Idioma'],
    verifyTitle:['Two-step verification','2단계 인증','2段階認証','两步验证','Vérification en deux étapes','Bestätigung in zwei Schritten','Verificación en dos pasos'],
    verifyHelp:['Enter the code from your authenticator or a recovery code.','인증 앱의 코드 또는 복구 코드를 입력하세요.','認証アプリのコードまたは復旧コードを入力してください。','请输入身份验证器代码或恢复代码。','Saisissez le code de votre application ou un code de récupération.','Geben Sie den Code der Authenticator-App oder einen Wiederherstellungscode ein.','Introduzca el código de la aplicación o un código de recuperación.'],
    verify:['Verify','인증','認証','验证','Vérifier','Bestätigen','Verificar'],
    signIn:['Sign in','로그인','サインイン','登录','Se connecter','Anmelden','Iniciar sesión'],
    back:['Back','뒤로','戻る','返回','Retour','Zurück','Atrás']
  };
  let authStep='password';
  const text=k=>copy[k]?.[Math.max(0,locales.indexOf(document.documentElement.lang))]??k;
  const setHidden=(id,hidden)=>document.getElementById(id)?.classList.toggle('is-hidden',hidden);
  function refreshCopy(){
    document.querySelectorAll('[data-native-copy]').forEach(n=>{n.setAttribute('data-i18n-lock','');n.textContent=text(n.dataset.nativeCopy);});
    document.querySelectorAll('.native-language select').forEach(n=>{n.value=locales.includes(document.documentElement.lang)?document.documentElement.lang:'en-US';n.setAttribute('aria-label',text('language'));});
    const submit=document.querySelector('#local-login-form button[type=submit]');
    if(submit&&!submit.disabled){submit.textContent=text(authStep==='challenge'?'verify':'signIn');submit.dataset.i18nLock='';}
  }
  function mountLocale(surface){
    if(!surface||surface.querySelector('.native-language'))return;
    const label=document.createElement('label');label.className='native-language';label.setAttribute('data-i18n-lock','');
    const caption=document.createElement('span');caption.dataset.nativeCopy='language';
    const select=document.createElement('select');
    locales.forEach((value,i)=>{const option=document.createElement('option');option.value=value;option.textContent=names[i];select.append(option);});
    select.addEventListener('change',()=>{
      if(g.SandboxI18n){const locale=g.SandboxI18n.persistLocale(select.value);g.SandboxI18n.apply(locale);}
      else g.dispatchEvent(new CustomEvent('native-parity:locale',{detail:{locale:select.value}}));
    });
    label.append(caption,select);surface.append(label);refreshCopy();
  }
  function setAuthStep(step){
    authStep=step;
    const root=document.getElementById('native-login-root');if(root)root.dataset.authStep=step;
    setHidden('login-password-step',step!=='password');
    setHidden('login-mfa-step',step!=='challenge');
    setHidden('login-mfa-field',step!=='challenge');
    if(step==='challenge')setHidden('local-login-form',false);
    if(step==='enroll'||step==='recovery'){setHidden('local-login-form',true);setHidden('connected-login-form',true);}
    refreshCopy();
  }
  function syncShell(){
    const shell=document.querySelector('.app-shell');if(!shell)return;
    const compact=document.documentElement.dataset.sidebar==='collapsed';
    shell.classList.toggle('sidebar-mode-compact',compact);shell.classList.toggle('sidebar-mode-expanded',!compact);
  }
  const headingActions=[...document.querySelectorAll('.heading-actions button,.page-context-actions button')];
  function labelHeadingActions(){headingActions.forEach(button=>{const label=button.textContent.trim();if(label){button.setAttribute('aria-label',label);button.title=label;}});}
  document.documentElement.dataset.nativeParity='tessara';
  document.body.dataset.loginLayout='sylvara';
  if(document.documentElement.dataset.swProduct==='sandbox-runtime')document.querySelector('.native-global-topbar .brand strong').textContent='Sandbox Runtime';
  g.NativeShellParity={setAuthStep,mountLocale,refreshCopy,copy,locales};
  refreshCopy();
  syncShell();
  labelHeadingActions();
  headingActions.forEach(button=>new MutationObserver(labelHeadingActions).observe(button,{subtree:true,childList:true,characterData:true}));
  new MutationObserver(records=>{if(records.some(r=>r.attributeName==='data-sidebar'))syncShell();if(records.some(r=>r.attributeName==='lang'))refreshCopy();}).observe(document.documentElement,{attributes:true,attributeFilter:['data-sidebar','lang']});
})(globalThis);

/* END NATIVE TESSARA PRESENTATION */

/* BEGIN NATIVE STATUS PRESENTATION */
/* Native status adapter: only raw states/classes select icons; existing label nodes and handlers remain. */
(function(g){
'use strict';
// Presentation only. Callers retain the original state, locale, permission and operation.
const kinds = new Set(['success','progress','pending','danger','warning','neutral']);
const states = {
 success: new Set(['ACTIVE','AVAILABLE','READY','HEALTHY','CONNECTED','ENABLED','EMPLOYED','PUBLISHED','COMPLETED','COMPLETE','DONE','APPROVED','SUCCESS','SUCCEEDED','PASSED','CONFIGURED']),
 progress: new Set(['IN_PROGRESS','PROCESSING','RUNNING','STARTING','STOPPING','PROVISIONING','INSTALLING','APPLYING','CHECKING','RESTORING','RECONCILING']),
 pending: new Set(['PENDING','QUEUED','REVIEW_PENDING','SUBMITTED','SCHEDULED','WAITING']),
 danger: new Set(['FAILED','ERROR','CRITICAL','REJECTED','BLOCKED','QUARANTINE','QUARANTINED']),
 warning: new Set(['WARNING','PARTIAL','STALE','DEGRADED','EXPIRED','LOCKED'])
};
const icons = {success:'check',progress:'sylvara-detail-loading',pending:'sylvara-detail-loading',danger:'alert',warning:'alert',neutral:'comment-info'};
function statusKind(value, explicitKind) {
 if(kinds.has(explicitKind))return explicitKind;
 if(value===true)return 'success';
 if(value===false||value==null)return 'neutral';
 const state=String(value).trim().toUpperCase();
 return Object.keys(states).find(kind=>states[kind].has(state))||'neutral';
}

const selector='.status-badge,.status-pill,.pill,.ops-status,.notification-severity,.runtime-dashboard-severity';
const nativeKinds={active:'progress',accepted:'pending',dispatched:'pending',timed_out:'danger',fuel_exhausted:'danger',unavailable:'danger',revoked:'danger',verified:'success'};
function kindFor(node){
 const raw=node.dataset.status??node.dataset.state??node.dataset.phase??node.dataset.severity;
 if(raw!==undefined)return statusKind(raw,nativeKinds[String(raw).toLowerCase()]);
 for(const [name,kind] of [['danger','danger'],['error','danger'],['failed','danger'],['critical','danger'],['warning','warning'],['success','success'],['ready','success'],['verified','success'],['running','progress'],['active','progress'],['pending','pending']])if(node.classList.contains(name))return kind;
 return 'neutral';
}
function decorate(node){
 if(!node.matches?.(selector)||!node.textContent.trim())return;
 const kind=kindFor(node);
 if(!node.classList.contains('sw-status-pill'))node.classList.add('sw-status-pill');
 if(node.dataset.statusKind!==kind)node.dataset.statusKind=kind;
 let mark=node.querySelector(':scope > .sw-status-pill__icon'),label=node.querySelector(':scope > .sw-status-pill__label');
 if(!mark||!label){
  const children=[...node.childNodes];
  mark=document.createElement('span');mark.className='sw-status-pill__icon';mark.setAttribute('aria-hidden','true');
  label=document.createElement('span');label.className='sw-status-pill__label';
  for(const child of children)label.append(child);
  node.append(mark,label);
 }
 let img=mark.querySelector('img');if(!img){img=document.createElement('img');img.alt='';img.width=img.height=10;mark.append(img);}
 const path='./assets/icons/'+icons[kind]+'.svg';if(img.getAttribute('src')!==path)img.setAttribute('src',path);
}
function scan(root){if(root.nodeType!==1)return;decorate(root);root.querySelectorAll(selector).forEach(decorate);}
scan(document.body);
const observer=new MutationObserver(records=>{for(const r of records){if(r.type==='attributes'){decorate(r.target);continue;}const owner=r.target.nodeType===1?r.target.closest(selector):r.target.parentElement?.closest(selector);if(owner)decorate(owner);for(const n of r.addedNodes)scan(n);}});
observer.observe(document.body,{subtree:true,childList:true,attributes:true,attributeFilter:['class','data-status','data-state','data-phase','data-severity']});
g.NativeStatusPills={decorate,kindFor};
})(globalThis);
/* END NATIVE STATUS PRESENTATION */

const runtimeListLocales=['en-US','ko-KR','ja-JP','zh-CN','fr-FR','de-DE','es-ES'];
const runtimeListLabels={
 connecting:["Checking access", "연결 확인 중", "接続を確認中", "正在检查连接", "Vérification de l’accès", "Zugriff wird geprüft", "Comprobando el acceso"],
 noInventory:["Inventory unavailable", "목록을 불러올 수 없습니다", "一覧を取得できません", "无法获取列表", "Liste indisponible", "Liste nicht verfügbar", "Lista no disponible"],
 inventoryHelp:["Check the local runtime connection and refresh.", "로컬 런타임 연결을 확인한 뒤 새로고침하세요.", "ローカルランタイムへの接続を確認して更新してください。", "请检查本地运行时连接，然后刷新。", "Vérifiez la connexion au moteur local puis actualisez.", "Verbindung zur lokalen Laufzeit prüfen und aktualisieren.", "Comprueba la conexión al entorno local y actualiza."],
 vaultHelp:["Check access to the local vault and refresh.", "로컬 비밀 저장소의 접근 권한을 확인한 뒤 새로고침하세요.", "ローカル保管庫へのアクセス権を確認して更新してください。", "请检查本地保管库访问权限，然后刷新。", "Vérifiez l’accès au coffre local puis actualisez.", "Zugriff auf den lokalen Tresor prüfen und aktualisieren.", "Comprueba el acceso al almacén local y actualiza."],
 page:['Page','페이지','ページ','页','Page','Seite','Página'],
 rows:['Rows per page','페이지당 항목','表示件数','每页条数','Lignes par page','Zeilen pro Seite','Filas por página'],
 verified:['Signature verified','서명 검증됨','署名検証済み','签名已验证','Signature vérifiée','Signatur geprüft','Firma verificada'],
 succeeded:['Succeeded','완료','成功','成功','Réussi','Erfolgreich','Completado'],
 timed_out:['Timed out','시간 초과','タイムアウト','超时','Délai dépassé','Zeitüberschreitung','Tiempo agotado'],
 fuel_exhausted:['Compute limit','연산 한도 초과','計算上限','计算超限','Limite de calcul','Rechenlimit','Límite de cálculo'],
 failed:['Failed','실패','失敗','失败','Échec','Fehlgeschlagen','Error'],
 unknown:['Not reported','확인할 수 없음','未報告','未报告','Non indiqué','Nicht gemeldet','No informado'],
 receiptNote:['Execution history; sequence numbers count receipts, not running apps.','실행 기록입니다. 순번은 실행 중인 앱 수가 아니라 증명 기록의 순서입니다.','実行履歴です。連番は実行中のアプリ数ではなく記録の順序です。','执行历史；序号表示记录顺序，而非运行中的应用数。','Historique : les numéros indiquent les reçus, pas les apps actives.','Ausführungsverlauf: Sequenzen zählen Belege, keine laufenden Apps.','Historial: la secuencia cuenta registros, no apps en ejecución.']
};
function runtimeListText(key){return runtimeListLabels[key][Math.max(0,runtimeListLocales.indexOf(document.documentElement.lang))];}
/* Application-owned validation never uses the browser's UI language. */
(() => {
  const copy = {
    required: ['Complete this field.','이 항목을 입력하세요.','この項目を入力してください。','请填写此项。','Renseignez ce champ.','Füllen Sie dieses Feld aus.','Completa este campo.'],
    invalid: ['Enter a value in the required format.','요구된 형식으로 값을 입력하세요.','指定された形式で入力してください。','请输入符合要求格式的值。','Saisissez une valeur au format demandé.','Geben Sie einen Wert im erforderlichen Format ein.','Introduce un valor con el formato requerido.'],
    short: ['Use at least {value} characters.','{value}자 이상 입력하세요.','{value}文字以上入力してください。','请至少输入{value}个字符。','Utilisez au moins {value} caractères.','Verwenden Sie mindestens {value} Zeichen.','Usa al menos {value} caracteres.'],
    long: ['Use no more than {value} characters.','{value}자 이하로 입력하세요.','{value}文字以内で入力してください。','请输入不超过{value}个字符。','Utilisez au maximum {value} caractères.','Verwenden Sie höchstens {value} Zeichen.','Usa como máximo {value} caracteres.'],
    min: ['Enter a value of {value} or greater.','{value} 이상의 값을 입력하세요.','{value}以上の値を入力してください。','请输入不小于{value}的值。','Saisissez une valeur supérieure ou égale à {value}.','Geben Sie einen Wert ab {value} ein.','Introduce un valor igual o mayor que {value}.'],
    max: ['Enter a value of {value} or less.','{value} 이하의 값을 입력하세요.','{value}以下の値を入力してください。','请输入不大于{value}的值。','Saisissez une valeur inférieure ou égale à {value}.','Geben Sie einen Wert bis {value} ein.','Introduce un valor igual o menor que {value}.'],
    step: ['Use the required increment of {value}.','{value} 단위로 입력하세요.','{value}刻みで入力してください。','请使用{value}的步长。','Utilisez le pas requis de {value}.','Verwenden Sie die erforderliche Schrittweite {value}.','Usa el incremento requerido de {value}.'],
  };
  const locale = () => document.documentElement.lang || 'en-US';
  const formatNumber = (value, options) => Number.isFinite(Number(value)) ? new Intl.NumberFormat(locale(), options).format(Number(value)) : String(value ?? '');
  const formatDate = (value, options = {dateStyle:'medium',timeStyle:'medium'}) => {
    const parsed = new Date(value);
    return value && !Number.isNaN(parsed.getTime()) ? new Intl.DateTimeFormat(locale(), options).format(parsed) : String(value ?? '');
  };
  const records = new Map();
  let nextId = 0;
  const message = (key, value) => copy[key][Math.max(0,runtimeListLocales.indexOf(locale()))].replace('{value}', formatNumber(value));
  function reason(control) {
    if (!control.willValidate) return null;
    const validity = control.validity;
    if (validity.valueMissing) return ['required'];
    if (validity.badInput || validity.typeMismatch || validity.patternMismatch || validity.customError) return ['invalid'];
    if (validity.tooShort || (control.value && control.minLength > 0 && control.value.length < control.minLength)) return ['short',control.minLength];
    if (validity.tooLong || (control.maxLength >= 0 && control.value.length > control.maxLength)) return ['long',control.maxLength];
    if (validity.rangeUnderflow) return ['min',control.min];
    if (validity.rangeOverflow) return ['max',control.max];
    if (validity.stepMismatch) return ['step',control.step];
    return validity.valid ? null : ['invalid'];
  }
  function clear(control) {
    const record = records.get(control);
    if (!record) return;
    record.node.remove();
    const described = (control.getAttribute('aria-describedby') || '').split(/\s+/).filter(id=>id && id!==record.node.id);
    if (described.length) control.setAttribute('aria-describedby',described.join(' ')); else control.removeAttribute('aria-describedby');
    if (record.ariaInvalid === null) control.removeAttribute('aria-invalid'); else control.setAttribute('aria-invalid',record.ariaInvalid);
    records.delete(control);
  }
  function update(control, issue) {
    if (!issue) { clear(control); return; }
    let record = records.get(control);
    if (!record) {
      const node = document.createElement('p');
      node.id = `sandbox-validation-${++nextId}`;
      node.className = 'field-validation';
      node.setAttribute('role','alert');
      node.setAttribute('data-i18n-lock','');
      control.insertAdjacentElement('afterend',node);
      record = {node,ariaInvalid:control.getAttribute('aria-invalid')};
      records.set(control,record);
      control.setAttribute('aria-describedby',`${control.getAttribute('aria-describedby') || ''} ${node.id}`.trim());
    }
    control.setAttribute('aria-invalid','true');
    record.node.textContent = message(...issue);
  }
  function validateForm(form) {
    form.noValidate = true;
    let first = null;
    for (const control of form.elements) {
      if (!control.validity) continue;
      const issue = reason(control);
      update(control,issue);
      if (issue && !first) first = control;
    }
    first?.dispatchEvent?.(new Event('invalid', {cancelable:true}));
    first?.focus();
    return !first;
  }
  function clearValidation(form) { for (const control of records.keys()) if (form.contains(control)) clear(control); }
  document.addEventListener('input',event=>{if(records.has(event.target)) update(event.target,reason(event.target));});
  document.addEventListener('change',event=>{if(records.has(event.target)) update(event.target,reason(event.target));});
  new MutationObserver(()=>{
    for (const control of records.keys()) { if (!control.isConnected) clear(control); else update(control,reason(control)); }
  }).observe(document.documentElement,{attributes:true,attributeFilter:['lang']});
  globalThis.SandboxLocaleUi = Object.freeze({validateForm,clearValidation,formatNumber,formatDate});
})();
/* Account chrome uses real session data; no identity is inferred from the host. */
(() => {
  const $ = s => document.querySelector(s);
  const stack = document.documentElement.dataset.swProduct === 'stackliner';
  const locales = ['en-US','ko-KR','ja-JP','zh-CN','fr-FR','de-DE','es-ES'];
  const copy = {
    account:['Account','계정','アカウント','账户','Compte','Konto','Cuenta'],
    local:['Local console','로컬 콘솔','ローカルコンソール','本地控制台','Console locale','Lokale Konsole','Consola local'],
    noSession:['No signed-in user is reported.','로그인한 사용자 정보가 제공되지 않습니다.','ログイン中のユーザー情報はありません。','未提供已登录用户信息。','Aucun utilisateur connecté signalé.','Kein angemeldeter Benutzer gemeldet.','No se informa de un usuario conectado.'],
    settings:['Settings','설정','設定','设置','Paramètres','Einstellungen','Configuración'],
    signals:['Signals','운영 알림','シグナル','运行信号','Signaux','Signale','Señales'],
    refresh:['Refresh','새로고침','更新','刷新','Actualiser','Aktualisieren','Actualizar']
  };
  let session = null;
  const button = $('#account-button'), panel = $('#account-panel');
  const t = key => copy[key][Math.max(0,locales.indexOf(document.documentElement.lang))];
  function render() {
    document.querySelectorAll('[data-chrome-copy]').forEach(e => e.textContent=t(e.dataset.chromeCopy));
    button.title=t('account'); button.setAttribute('aria-label',session ? `${t('account')}: ${session.displayName || session.subject}` : t('account')); panel.setAttribute('aria-label',t('account'));
    $('#account-name').textContent=session?.displayName || session?.subject || t('local');
    $('#account-context').textContent=session ? [session.provider,session.subject].filter(Boolean).join(' · ') : t('noSession');
    $('#account-name').toggleAttribute('data-i18n-lock',Boolean(session));
    $('#account-context').toggleAttribute('data-i18n-lock',Boolean(session));
    const portrait=session?.profilePath?.replace(/^\/static\/image\/svg\/profil\//,'');
    const files=['free-icon-bussiness-man.svg',...Array.from({length:20},(_,i)=>`${String(i+1).padStart(3,'0')}-${({5:'man',11:'man',13:'man'})[i+1] || ((i+1)%2?'boy':'girl')}.svg`)];
    const avatar=$('#account-portrait');
    const fallback=stack?'./assets/free-icon-bussiness-man.svg':'./assets/profile/free-icon-bussiness-man.svg';
    avatar.onerror=()=>{avatar.onerror=null;avatar.src=fallback;};
    avatar.src=files.includes(portrait)?`./assets/profile/${portrait}`:fallback;
    const signals=$('#header-signals'); if(signals){signals.title=t('signals'); signals.setAttribute('aria-label',t('signals'));}
    const refresh=$('#refresh-button'); if(refresh){refresh.title=t('refresh');refresh.setAttribute('aria-label',t('refresh'));}
  }
  function close(restore=false){panel.hidden=true;button.setAttribute('aria-expanded','false');if(restore)button.focus();}
  button.addEventListener('click',()=>{const open=panel.hidden;panel.hidden=!open;button.setAttribute('aria-expanded',String(open));if(open)$('#account-settings').focus();});
  document.addEventListener('click',e=>{if(!e.target.closest('.console-account'))close();});
  document.addEventListener('keydown',e=>{if(e.key==='Escape'&&!panel.hidden){e.preventDefault();close(true);}});
  document.addEventListener('focusin',e=>{if(!panel.hidden&&!e.target.closest('.console-account'))close();});
  $('#account-settings').addEventListener('click',()=>{close();document.querySelector(stack?'[data-panel="settings"]':'[data-view="settings"]').click();const title=$('#settings-title')||$('#page-title');title?.setAttribute('tabindex','-1');title?.focus();});
  $('#header-signals')?.addEventListener('click',()=>{document.querySelector('[data-panel="overview"]').click();document.querySelector('[data-command-tab="signals"]').click();});
  globalThis.ConsoleChrome={setSession(value){session=value;render();}};
  new MutationObserver(render).observe(document.documentElement,{attributes:true,attributeFilter:['lang']});
  render();
})();

/* Read-only relationship presentation. Registration comes only from the existing
 * authenticated /v1/drivers inventory. A local runtime probe is NOT enrollment. */
(function (global) {

  const text = (value) => global.SandboxI18n
    ? global.SandboxI18n.translateText(value, document.documentElement.lang)
    : translateConsoleText(value, document.documentElement.lang);

  function model({product, drivers = [], selectedDriverId, connected = false, membership}) {
    const host = connected ? drivers.find(item => item.id === selectedDriverId) : null;
    const group = host?.labels?.group;
    return product === 'stackliner' ? {
      manager: connected ? 'This Stackliner' : 'Not reported',
      fleet: connected ? String(drivers.length) : 'Not reported',
      host: host?.id ?? 'Select an execution target',
      group: typeof group === 'string' && group.trim() ? group : 'Not reported',
      note: connected ? "Stackliner manages placement; Sandbox Runtime executes apps on each host." : "Connection unavailable; membership cannot be verified.",
      rawHost: Boolean(host), rawGroup: typeof group === 'string' && Boolean(group.trim())
    } : membership?.schema==='sandbox.stackliner-membership/v1' && membership.state==='registered' ? {manager:membership.managerName,fleet:membership.driverId,host:membership.hostname,group:membership.group || 'Not reported',rawManager:true,rawHost:true,rawGroup:Boolean(membership.group),note:'Stackliner manages placement; Sandbox Runtime executes apps on each host.'} : {manager:'Not reported', fleet:'Not reported', host:'This computer', group:'Not reported', note:"This runtime does not report its manager or fleet. Verify membership in Stackliner’s Fleet inventory."};
  }
  function render(input) {
    const root = document.getElementById('management-relationship');
    if (!root) return;
    const value = model(input);
    const heading = document.createElement('strong'); heading.id='management-relationship-title'; heading.textContent=text("Management relationship");
    const list = document.createElement('dl');
    for (const [label,key,raw] of [['Managed by','manager',value.rawManager],['Fleet inventory','fleet'],['Execution host','host',value.rawHost],['Group label','group',value.rawGroup]]) {
      const entry=document.createElement('div'), dt=document.createElement('dt'), dd=document.createElement('dd');
      dt.textContent=text(label); dd.textContent=raw?value[key]:text(value[key]);
      if (raw) dd.setAttribute('data-i18n-lock','');
      if (key === 'manager' && value.manager === 'This Stackliner' && /^https?:$/.test(global.location?.protocol)) { const endpoint=document.createElement('small'); endpoint.textContent=global.location.host; dd.append(document.createElement('br'),endpoint); }
      entry.append(dt,dd); list.append(entry);
    }
    root.replaceChildren(heading,list);
  }
  global.RuntimeRelationship=Object.freeze({model,render});
})(globalThis);

/* END RUNTIME RELATIONSHIP */
const $ = (selector, root = document) => root.querySelector(selector);
const $$ = (selector, root = document) => [...root.querySelectorAll(selector)];

const viewDefinitions = {
  workloads: {
    title: "Container Workloads",
    subtitle: "Run and inspect OCI container environments on this local execution plane.",
    create: "New Sandbox",
    emptyTitle: "No workloads yet",
    emptyCopy: "Create a secure Sandbox from an image or manifest.",
    sticker: "sandbox-01-manifest-workshop.webp",
  },
  wasm: {
    title: "Local WASM",
    subtitle: "Inspect the local Wasmtime worker and cryptographically verified execution receipts.",
    create: "Run WASM",
    emptyTitle: "No verified WASM receipts",
    emptyCopy: "No terminal WASM execution receipts are retained on this Sandbox node.",
    sticker: "sandbox-06-wasm-foundry.webp",
  },
  images: {
    title: "Images",
    subtitle: "Manage verified OCI images in the native Sandbox content store.",
    create: "Pull Image",
    emptyTitle: "No local images",
    emptyCopy: "Pull an OCI image to make it available to workloads.",
    sticker: "sandbox-03-image-exchange.webp",
  },
  storage: {
    title: "Storage",
    subtitle: "Operate persistent, runtime-managed volumes without exposing host paths.",
    create: "Create Volume",
    emptyTitle: "No managed volumes",
    emptyCopy: "Create a managed volume for persistent workload data.",
    sticker: "sandbox-05-resource-harness.webp",
  },
  networks: {
    title: "Networks",
    subtitle: "Inspect isolated networks and default deny egress enforcement.",
    create: "Create Network",
    emptyTitle: "No managed networks",
    emptyCopy: "Create an isolated network for related workloads.",
    sticker: "sandbox-02-egress-gate.webp",
  },
  secrets: {
    title: "Secrets Vault",
    subtitle: "Store protected values locally and inject them without command-line disclosure.",
    create: "Add Secret",
    emptyTitle: "No protected secrets",
    emptyCopy: "Add a protected value to the local Sandbox vault.",
    sticker: "sandbox-07-secrets-vault.webp",
  },
  policy: {
    title: "Policy & Security",
    subtitle: "Review runtime isolation, host-native enforcement, and secure-by-default controls.",
    create: "Run Audit",
    emptyTitle: "No policy data",
    emptyCopy: "Refresh runtime discovery to inspect enforcement posture.",
    sticker: "sandbox-08-policy-shield.webp",
  },
  conformance: {
    title: "Conformance",
    subtitle: "Check native Sandbox and Wasmtime readiness.",
    create: "Run Checks",
    emptyTitle: "No conformance results",
    emptyCopy: "Run a non-destructive policy conformance check.",
    sticker: "sandbox-04-probe-station.webp",
  },
  notifications: {
    title: "Notifications",
    subtitle: "Review runtime, WASM, policy, and workload events observed by this Sandbox console.",
    create: "Mark all read",
    emptyTitle: "No notifications",
    emptyCopy: "Operational alerts and recovery events will appear here after a real state change is observed.",
    sticker: "sandbox-09-notification-beacon.webp",
  },
};

const cliCommands = {
  workloads: [
    { label: "List Sandbox containers", command: "sandbox ps", detail: "Show containers owned by the local Sandbox runtime; add --json for automation." },
    { label: "Run a Sandbox container", command: "sandbox run --name <name> <oci-image> -- <command...>", detail: "Create and start a native Sandbox container." },
    { label: "Inspect a container", command: "sandbox inspect <name>", detail: "Show state, image, identity, and lifecycle metadata." },
  ],
  wasm: [
    { label: "Check the local Wasmtime worker", command: "sandbox wasm version", detail: "Show embedded Wasmtime, WASI, and worker versions." },
    { label: "Inspect WASM admission", command: "sandbox wasm inspect C:\\path\\module.wasm --profile ai-untrusted", detail: "Validate the artifact and preview its immutable safety profile." },
    { label: "Run WASM and retain a receipt", command: "sandbox wasm run C:\\path\\module.wasm --profile ai-untrusted --show-receipt", detail: "Execute without ambient authority and show the signed receipt reference." },
  ],
  images: [
    { label: "List OCI images", command: "sandbox image list", detail: "Show verified images in the Sandbox content store." },
    { label: "Pull an OCI image", command: "sandbox image pull <image>", detail: "Fetch and verify an image for the native Sandbox runtime." },
  ],
  secrets: [
    { label: "List protected secret metadata", command: "sandbox secret list", detail: "Values remain write-only and are never printed." },
    { label: "Store a secret from a file", command: "sandbox secret set <name> --file <owner-only-file>", detail: "Avoid exposing protected values in command history." },
  ],
  policy: [
    { label: "Inspect native readiness", command: "sandbox doctor", detail: "Check Sandbox containers, Wasmtime, and secret-provider readiness." },
  ],
  conformance: [
    { label: "Run runtime conformance", command: "sandbox conformance runtime", detail: "Verify the native Sandbox and Wasmtime execution prerequisites." },
    { label: "Print the CLI contract", command: "sandbox commands --json", detail: "Machine-readable Sandbox command inventory." },
  ],
};

const CONSOLE_PREFERENCE_KEYS = Object.freeze({
  refreshMs: "sandbox-console-refresh-ms",
  pageSize: "sandbox-console-page-size",
  density: "sandbox-console-density",
  motion: "sandbox-console-motion",
});
const VALID_REFRESH_INTERVALS = new Set([0, 5_000, 15_000, 30_000]);
const VALID_PAGE_SIZES = new Set([10, 20, 50, 100]);
const VALID_DENSITIES = new Set(["comfortable", "compact"]);
const VALID_MOTION = new Set(["standard", "reduced"]);

function readStoredInteger(key, allowed, fallback) {
  try {
    const value = Number.parseInt(localStorage.getItem(key), 10);
    return allowed.has(value) ? value : fallback;
  } catch {
    return fallback;
  }
}

function readStoredChoice(key, allowed, fallback) {
  try {
    const value = localStorage.getItem(key);
    return allowed.has(value) ? value : fallback;
  } catch {
    return fallback;
  }
}

function persistConsolePreference(key, value) {
  try {
    localStorage.setItem(key, String(value));
  } catch {
    // Keep the in-memory preference active when profile storage is unavailable.
  }
}

const state = {
  view: "overview",
  filter: "all",
  query: "",
  page: 1,
  pageSize: readStoredInteger(CONSOLE_PREFERENCE_KEYS.pageSize, VALID_PAGE_SIZES, 10),
  pollIntervalMs: readStoredInteger(CONSOLE_PREFERENCE_KEYS.refreshMs, VALID_REFRESH_INTERVALS, 5_000),
  refreshTimer: null,
  loading: false,
  dataReady: false,
  loadError: null,
  density: readStoredChoice(CONSOLE_PREFERENCE_KEYS.density, VALID_DENSITIES, "comfortable"),
  motion: readStoredChoice(CONSOLE_PREFERENCE_KEYS.motion, VALID_MOTION, "standard"),
  runtimeReady: false,
  selectedRuntime: null,
  doctor: null,
  workloads: [],
  images: [],
  volumes: [],
  networks: [],
  secrets: [],
  wasmWorker: null,
  wasmEvidence: null,
  wasmEvidenceError: null,
  wasmReceipts: [],
  selectedReceipt: null,
  pending: new Map(),
  requestSequence: 0,
  usingHost: Boolean(window.chrome?.webview),
  notifications: loadNotificationHistory(),
  cliRunning: false,
};

function loadNotificationHistory() {
  try {
    const value = JSON.parse(localStorage.getItem("sandbox-notifications") || "[]");
    return Array.isArray(value)
      ? value.filter((item) => item && item.id && item.title).slice(0, 200)
      : [];
  } catch {
    return [];
  }
}

function saveNotificationHistory() {
  try {
    localStorage.setItem("sandbox-notifications", JSON.stringify(state.notifications.slice(0, 200)));
  } catch {
    // Keep the current session usable when browser storage is unavailable.
  }
}

function unreadNotifications() {
  return state.notifications.filter((item) => !item.read).length;
}

function deriveOperationalNotifications() {
  const now = new Date().toISOString();
  const active = [];
  if (!state.runtimeReady) {
    active.push({
      id: "sandbox-native-runtime-unavailable",
      severity: "critical",
      title: "Sandbox Native runtime unavailable",
      detail: "The local Sandshim execution plane did not report ready. Container actions remain blocked without a fallback runtime.",
      source: "Container runtime",
      sourceView: "workloads",
    });
  }
  if (!state.wasmWorker?.available) {
    active.push({
      id: "wasmtime-worker-unavailable",
      severity: "warning",
      title: "Wasmtime worker unavailable",
      detail: "The local Sandbox WASM worker did not report a ready execution engine.",
      source: "Local WASM",
      sourceView: "wasm",
    });
  }
  if (state.wasmEvidenceError) {
    active.push({
      id: "wasm-receipt-verification-unavailable",
      severity: "critical",
      title: "WASM receipt verification unavailable",
      detail: "The retained execution receipt chain could not be verified during the latest probe.",
      source: "WASM receipts",
      sourceView: "wasm",
    });
  }
  state.workloads
    .filter((item) => ["failed", "dead", "error"].includes(String(item.state || "").toLowerCase()))
    .forEach((item) => active.push({
      id: `workload-${String(item.name || item.id || "unknown")}-failed`,
      severity: "critical",
      title: `Workload ${item.name || item.id || "unknown"} requires attention`,
      detail: `Sandbox reported the workload state as ${item.state}.`,
      source: "Container workloads",
      sourceView: "workloads",
    }));

  const activeIds = new Set(active.map((item) => item.id));
  const history = new Map(state.notifications.map((item) => [item.id, item]));
  active.forEach((item) => {
    const previous = history.get(item.id);
    history.set(item.id, {
      ...previous,
      ...item,
      status: "active",
      firstObservedAt: previous?.firstObservedAt || now,
      lastObservedAt: now,
      read: previous?.read ?? false,
    });
  });
  history.forEach((item, id) => {
    if (item.status === "active" && !activeIds.has(id)) {
      history.set(id, { ...item, status: "resolved", lastObservedAt: now, read: false });
    }
  });
  state.notifications = [...history.values()]
    .sort((left, right) => {
      if (left.status !== right.status) return left.status === "active" ? -1 : 1;
      return String(right.lastObservedAt || "").localeCompare(String(left.lastObservedAt || ""));
    })
    .slice(0, 200);
  saveNotificationHistory();
}

function renderNotificationIndicator() {
  const count = unreadNotifications();
  const badge = $("#notification-count");
  badge.textContent = count > 99 ? "99+" : String(count);
  badge.classList.toggle("hidden", count === 0);
  badge.setAttribute("aria-label", `${count} unread notification${count === 1 ? "" : "s"}`);
  $("#notification-button").classList.toggle("active", state.view === "notifications");
}

const demo = {
  doctor: {
    ok: false,
    selectedRuntime: null,
    platform: "browser-preview",
    runtimes: [
      { name: "sandbox", available: false },
    ],
  },
  workloads: [],
};

const ICON_ASSETS = Object.freeze({
  activity: "health.svg",
  arrow: "arrow.svg",
  audit: "audit.svg",
  bell: "bell.svg",
  box: "service.svg",
  check: "check.svg",
  checklist: "checklist.svg",
  close: "close.svg",
  command: "project.svg",
  container: "service.svg",
  cpu: "health.svg",
  file: "file.svg",
  grid: "grid.svg",
  image: "file.svg",
  info: "audit.svg",
  key: "key.svg",
  link: "link.svg",
  memory: "dashboard.svg",
  menu: "menu.svg",
  moon: "policy.svg",
  network: "link.svg",
  panel: "menu.svg",
  play: "arrow.svg",
  plus: "plus.svg",
  policy: "policy.svg",
  refresh: "refresh.svg",
  search: "search.svg",
  service: "service.svg",
  settings: "policy.svg",
  shield: "shield.svg",
  stop: "close.svg",
  storage: "dashboard.svg",
  sun: "policy.svg",
  terminal: "service.svg",
  split: "sidebar.svg",
  trash: "trash.svg",
  wasm: "file.svg",
});

function icon(name, className = "") {
  const filename = ICON_ASSETS[name];
  if (!filename) throw new Error(`Unsupported console icon: ${name}`);
  const classes = ["ui-icon", ...String(className).split(/\s+/).filter(Boolean)]
    .map(escapeHtml)
    .join(" ");
  return `<img class="${classes}" src="./assets/icons/${filename}" alt="" aria-hidden="true" />`;
}

function escapeHtml(value) {
  return String(value ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#039;");
}

function parseMaybeJson(value) {
  if (value == null || typeof value !== "string") return value;
  const trimmed = value.trim();
  if (!trimmed) return null;
  try {
    return JSON.parse(trimmed);
  } catch {
    return value;
  }
}

function hostInvoke(action, payload = {}) {
  if (!state.usingHost) return mockInvoke(action, payload);
  const id = `request-${Date.now()}-${++state.requestSequence}`;
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      state.pending.delete(id);
      reject(new Error("The native Sandbox host did not respond."));
    }, action === "createImage" ? 200000 : 90000);
    state.pending.set(id, { resolve, reject, timer });
    window.chrome.webview.postMessage({ id, action, payload });
  });
}

async function mockInvoke(action, payload) {
  if (["createImage", "selectOciFolder"].includes(action)) throw new Error("NATIVE_HOST_REQUIRED");
  await new Promise((resolve) => setTimeout(resolve, action === "bootstrap" ? 280 : 520));
  if (action === "bootstrap") {
    return {
      doctor: {
        ok: true,
        data: {
          ok: false,
          selectedRuntime: null,
          platform: "browser-preview",
          runtimes: [
            { name: "sandbox", available: false },
          ],
          wasmWorker: {
            available: false,
            reason: "Native host bridge is unavailable in the browser preview.",
          },
        },
      },
      workloads: { ok: true, data: [] },
      images: { ok: true, data: [] },
      volumes: { ok: true, data: [] },
      networks: { ok: true, data: [] },
      secrets: { ok: true, data: [] },
      wasmEvidence: {
        ok: false,
        exitCode: 3,
        data: "",
        error: "Native host bridge is unavailable; local WASM state was not queried.",
      },
    };
  }
  if (action === "validateManifest") {
    return { message: "Valid Sandbox manifest · policy hash verified · no inline secrets detected" };
  }
  if (action === "runManifest") {
    throw new Error("The browser preview cannot start a Sandbox container. Open the installed console.");
  }
  if (action === "executeCli") {
    return {
      command: payload.command,
      exitCode: 3,
      standardOutput: "",
      standardError: "Sandbox CLI execution is available only inside the installed Windows console.",
      timedOut: false,
      durationMs: 0,
    };
  }
  if (action === "lifecycle") {
    const row = demo.workloads.find((item) => item.name === payload.name);
    if (row) row.state = payload.operation === "start" ? "running" : "stopped";
    return { message: `${payload.name} ${payload.operation} completed.` };
  }
  if (action === "removeWorkload") {
    demo.workloads = demo.workloads.filter((item) => item.name !== payload.name);
    return { message: `${payload.name} removed.` };
  }
  return { message: "Action completed." };
}

if (state.usingHost) {
  window.chrome.webview.addEventListener("message", (event) => {
    const response = event.data;
    const pending = state.pending.get(response?.id);
    if (!pending) return;
    clearTimeout(pending.timer);
    state.pending.delete(response.id);
    if (response.ok) pending.resolve(response.data);
    else pending.reject(new Error(response.error || "Sandbox host action failed."));
  });
}

function normalizeCommandResult(result, fallback = []) {
  if (!result?.ok) return fallback;
  const data = parseMaybeJson(result.data);
  if (Array.isArray(data)) return data;
  if (Array.isArray(data?.items)) return data.items;
  if (Array.isArray(data?.sandboxes)) return data.sandboxes;
  if (Array.isArray(data?.containers)) return data.containers;
  if (Array.isArray(data?.images)) return data.images;
  if (Array.isArray(data?.resources)) return data.resources;
  return data ?? fallback;
}

function readInventory(result, key) {
  const value = normalizeCommandResult(result, null);
  if (Array.isArray(value)) return value;
  return Array.isArray(value?.[key]) ? value[key] : null;
}

function normalizeWorkload(item) {
  return {
    name: item.name || item.Names?.[0] || item.Names || "unnamed",
    state: String(item.state || item.State || item.status || item.Status || "unknown").toLowerCase().split(" ")[0],
    image: item.image?.reference || item.image || item.Image || "—",
    id: String(item.id || item.Id || item.ID || item.containerId || "—").slice(0, 12),
    ports: formatPorts(item.ports || item.Ports),
    created: item.created || item.createdAt || item.CreatedAt || item.age || "—",
    runtime: item.runtime || item.Runtime || state.selectedRuntime || "auto",
    cpu: item.cpu || item.cpus || "—",
    memory: item.memory || item.memUsage || "—",
  };
}

function normalizeWasmReceipt(item) {
  return {
    sequence: Number.isSafeInteger(item?.sequence) ? item.sequence : "—",
    receiptId: item?.receiptId || "—",
    status: "verified",
    receiptDigest: item?.receiptDigest || "—",
    filename: item?.filename || "—",
    schema: item?.schema || "—",
    invocationId: item?.invocationId || "—",
    startedAt: item?.startedAt || null,
    finishedAt: item?.finishedAt || null,
    durationMs: Number.isFinite(item?.durationMs) ? item.durationMs : null,
    artifactDigest: item?.artifactDigest || "—",
    engine: item?.engine || "—",
    engineVersion: item?.engineVersion || "—",
    wasi: item?.wasi || "—",
    isolationClass: item?.isolationClass || "—",
    outcome: item?.outcome || "—",
    exitCode: Number.isInteger(item?.exitCode) ? item.exitCode : null,
    reason: item?.reason || null,
    outputTruncated: Boolean(item?.outputTruncated),
    policyDigest: item?.policyDigest || "—",
    limits: item?.limits || null,
    capabilitiesGranted: Array.isArray(item?.capabilitiesGranted) ? item.capabilitiesGranted : [],
    containment: item?.containment || null,
    previousReceiptDigest: item?.previousReceiptDigest || null,
    algorithm: item?.algorithm || "—",
    keyId: item?.keyId || "—",
  };
}

const interfaceLocaleMap = Object.freeze({
  en: "en-US",
  ko: "ko-KR",
  ja: "ja-JP",
  zh: "zh-CN",
  fr: "fr-FR",
  de: "de-DE",
  es: "es-ES",
});

function getInterfaceLocale() {
  if (globalThis.SandboxI18n?.resolveLocale) {
    return globalThis.SandboxI18n.resolveLocale();
  }
  const requested = String(document.documentElement.lang || "en").trim().toLowerCase();
  const language = requested.split("-")[0];
  return interfaceLocaleMap[language] || interfaceLocaleMap.en;
}

function formatLocalizedClock(parsed, locale) {
  const usesDayPeriod = /^(en|ko|ja|zh)-/i.test(locale);
  const options = {
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    ...(usesDayPeriod ? { hour12: true } : { hourCycle: "h23" }),
  };
  const values = Object.fromEntries(
    new Intl.DateTimeFormat(locale, options)
      .formatToParts(parsed)
      .filter((part) => part.type !== "literal")
      .map((part) => [part.type, part.value]),
  );
  const clock = `${values.hour}:${values.minute}:${values.second}`;
  if (!values.dayPeriod) return clock;
  if (locale.startsWith("en-")) return `${clock} ${values.dayPeriod}`;
  const afternoon = parsed.getHours() >= 12;
  const dayPeriods = {
    "ko-KR": afternoon ? "오후" : "오전",
    "ja-JP": afternoon ? "午後" : "午前",
    "zh-CN": afternoon ? "下午" : "上午",
  };
  return `${dayPeriods[locale] || values.dayPeriod} ${clock}`;
}

function formatReceiptTime(value) {
  if (!value) return "—";
  const parsed = new Date(value);
  if (Number.isNaN(parsed.getTime())) return String(value);
  const date = new Intl.DateTimeFormat(getInterfaceLocale(), {year:"numeric",month:"2-digit",day:"2-digit"}).format(parsed);
  return `${date} ${formatLocalizedClock(parsed, getInterfaceLocale())}`;
}

function formatWasiSupport(wasi) {
  if (!wasi || typeof wasi !== "object") {
    return { label: "NOT REPORTED", detail: "No worker capability descriptor" };
  }
  const supported = Object.entries(wasi)
    .filter(([, status]) => status === "supported")
    .map(([version]) => version)
    .sort((left, right) => Number(left) - Number(right));
  const latest = supported.at(-1);
  const locale = getInterfaceLocale();
  const wasi03Pending = Object.hasOwn(wasi, "0.3") && wasi["0.3"] !== "supported";
  const detail = globalThis.SandboxI18n.translateText(wasi03Pending
    ? "0.3 standard · not admitted by the Sandbox worker"
    : "Actual support reported by the local worker", locale);
  return {
    label: latest ? `WASI ${latest}` : "NONE ADMITTED",
    detail,
  };
}

function formatPorts(value) {
  if (!value) return "—";
  if (typeof value === "string") return value || "—";
  if (Array.isArray(value)) {
    return value.map((port) => port.publicPort ? `${port.publicPort}:${port.privatePort}` : port.privatePort).join(", ") || "—";
  }
  return String(value);
}

async function refreshAll({ quiet = false } = {}) {
  const refreshButton = $("#refresh-button");
  state.loading = true;
  state.loadError = null;
  $("#empty-sticker").hidden = true;
  refreshButton.classList.add("spinning");
  try {
    const data = await hostInvoke("bootstrap");
    const doctor = normalizeCommandResult(data.doctor, {});
    state.membership=normalizeCommandResult(data.membership,null);
    state.doctor = doctor;
    // Container readiness is reported only by the Sandbox-owned native runtime;
    // Wasmtime readiness cannot mask an offline container execution plane.
    state.runtimeReady = Boolean(
      doctor?.nativeRuntime?.available ||
      doctor?.runtimes?.some?.((item) => item.name === "sandbox" && item.available),
    );
    state.selectedRuntime = state.runtimeReady ? "sandbox" : null;
    state.workloads = normalizeCommandResult(data.workloads).map(normalizeWorkload);
    state.workloadReadReady = data.workloads?.ok === true;
    const inventory = {
      images: readInventory(data.images, "images"),
      storage: readInventory(data.volumes, "volumes"),
      networks: readInventory(data.networks, "networks"),
      secrets: readInventory(data.secrets, "secrets"),
    };
    state.inventoryReads = Object.fromEntries(Object.entries(inventory).map(([key, value]) => [key, value !== null]));
    state.imageStoreReady = Boolean(state.usingHost && state.inventoryReads.images);
    state.imagesReadReady = state.inventoryReads.images;
    state.images = (inventory.images ?? []).map(item => ({...item, name: item.name || item.references?.[0] || "—",
      id: item.id || item.manifest?.digest || "—",
      created: item.created || item.createdAt || "—"}));
    state.volumes = inventory.storage ?? [];
    state.networks = inventory.networks ?? [];
    state.secrets = inventory.secrets ?? [];
    state.wasmWorker = doctor?.wasmWorker || {
      available: false,
      reason: state.usingHost
        ? "The Sandbox doctor did not return a WASM worker descriptor."
        : "Native host bridge is unavailable; the local worker was not probed.",
    };
    state.wasmEvidence = normalizeCommandResult(data.wasmEvidence, null);
    state.wasmEvidenceError = data.wasmEvidence?.ok
      ? null
      : (data.wasmEvidence?.error || "Local receipt verification did not complete.");
    state.wasmReceipts = data.wasmEvidence?.ok && Array.isArray(state.wasmEvidence?.receipts)
      ? state.wasmEvidence.receipts.map(normalizeWasmReceipt)
      : [];
    state.lastObservedAt = new Date().toISOString();
    state.dataReady = true;
    state.loadError = null;
    state.loading = false;
    deriveOperationalNotifications();
    render();
    if (!quiet) toast("Runtime data refreshed", `${state.workloads.length} workloads and ${state.images.length} images loaded.`);
  } catch (error) {
    state.loadError = error;
    state.loading = false;
    state.runtimeReady = false;
    deriveOperationalNotifications();
    render();
    if (!quiet) toast("Refresh failed", error.message, true);
  } finally {
    refreshButton.classList.remove("spinning");
    updateCreationAvailability();
  }
}

function render() {
  globalThis.RuntimeRelationship?.render({product:"sandbox",membership:state.membership});
  renderRuntime();
  if ($("#header-search-scope")?.options?.length) syncSearchScope(state.view);
  $("#command-button").classList.toggle("hidden", state.view === "notifications");
  const overviewView = state.view === "overview";
  globalThis.SandboxDashboard?.render(state);
  const settingsView = state.view === "settings";
  const resourcesView = state.view === "resources";
  // Settings is a first-class navigation page.
  $("#page").classList.toggle("hidden", settingsView || resourcesView || overviewView);
  $("#appShell").dataset.activeView = state.view;
  $("#settings-surface").classList.toggle("hidden", !settingsView);
  $("#resources-surface").classList.toggle("hidden", !resourcesView);
  if (resourcesView) {
    $$(".nav-item").forEach(button => button.classList.toggle("active", button.dataset.view === "resources"));
    globalThis.SandboxResourceManagement?.render();
    return;
  }
  if (overviewView) {
    globalThis.SandboxOperations?.update();
    $$(".nav-item").forEach(button => button.classList.toggle("active", button.dataset.view === "overview"));
    return;
  }
  if (settingsView) {
    renderSettings();
    return;
  }
  renderHeading();
  renderMetrics();
  renderWasmStatus();
  renderTable();
}

function renderConsolePreferences() {
  if ($("#settings-surface").dataset.dirty === "true") return;
  const i18n = globalThis.SandboxI18n;
  const locale = i18n?.resolveLocale?.() || "en-US";
  $("#settings-language").value = locale;
  $("#settings-current-language").textContent = i18n?.localeNames?.[locale] || locale;
  $("#settings-theme").value = document.documentElement.dataset.theme === "dark" ? "dark" : "light";
  $("#settings-refresh").value = String(state.pollIntervalMs);
  $("#settings-page-size").value = String(state.pageSize);
  $("#settings-density").value = state.density;
  $("#settings-motion").value = state.motion;
}

function renderSettings() {
  renderConsolePreferences();
  $$(".nav-item").forEach((button) => button.classList.toggle("active", button.dataset.view === "settings"));
}

function configureAutoRefresh() {
  if (state.refreshTimer !== null) {
    window.clearInterval(state.refreshTimer);
    state.refreshTimer = null;
  }
  if (state.pollIntervalMs === 0) return;
  state.refreshTimer = window.setInterval(() => {
    if (document.visibilityState === "visible" && state.view !== "settings" && state.view !== "resources") {
      void refreshAll({ quiet: true });
    }
  }, state.pollIntervalMs);
}

function applyPresentationPreferences() {
  document.documentElement.dataset.density = state.density;
  document.documentElement.dataset.motion = state.motion;
}

function waitForLanguageProgress(delay = 140) {
  return new Promise((resolve) => setTimeout(resolve, delay));
}

async function applyLanguageSetting(selected = $("#settings-language").value) {
  const i18n = globalThis.SandboxI18n;
  if (!i18n?.supportedLocales?.includes(selected)) return;

  const region = $("#settings-language-progress");
  const bar = $("#settings-progress-bar");
  const value = $("#settings-progress-value");
  const label = $("#settings-progress-label");
  const detail = $("#settings-progress-detail");
  region.classList.remove("hidden");

  const stages = [
    [12, "Preparing language pack", "Loading the selected translation catalog."],
    [36, "Validating translations", "Checking navigation, actions, tables, and status labels."],
    [64, "Updating interface", "Applying the language pack to every visible console surface."],
    [88, "Saving preference", "Persisting the language for the next launch."],
    [100, "Language ready", "Language applied without restarting the console."],
  ];
  for (const [percent, stageLabel, stageDetail] of stages) {
    bar.value = percent;
    value.textContent = `${percent}%`;
    label.textContent = stageLabel;
    detail.textContent = stageDetail;
    await waitForLanguageProgress(percent === 100 ? 320 : 180);
    if (percent === 88) i18n.persistLocale(selected);
  }
  i18n.persistLocale(selected);
  i18n.apply(selected);
  render();
  if (state.selectedReceipt) renderReceiptMetadata(state.selectedReceipt);
  applySidebarState(document.documentElement.dataset.sidebar === "collapsed", {persist:false});
  renderConsolePreferences();
}

async function applyConsoleSettings() {
  const i18n = globalThis.SandboxI18n;
  const selectedLocale = $("#settings-language").value;
  const selectedTheme = $("#settings-theme").value;
  const selectedRefreshMs = Number.parseInt($("#settings-refresh").value, 10);
  const selectedPageSize = Number.parseInt($("#settings-page-size").value, 10);
  const selectedDensity = $("#settings-density").value;
  const selectedMotion = $("#settings-motion").value;
  if (!i18n?.supportedLocales?.includes(selectedLocale)) return;
  if (!["light", "dark"].includes(selectedTheme)) return;
  if (!VALID_REFRESH_INTERVALS.has(selectedRefreshMs)) return;
  if (!VALID_PAGE_SIZES.has(selectedPageSize)) return;
  if (!VALID_DENSITIES.has(selectedDensity)) return;
  if (!VALID_MOTION.has(selectedMotion)) return;
  delete $("#settings-surface").dataset.dirty;

  document.documentElement.dataset.theme = selectedTheme;
  document.documentElement.style.colorScheme = selectedTheme;
  persistConsolePreference("sandbox-theme", selectedTheme);
  state.pollIntervalMs = selectedRefreshMs;
  state.pageSize = selectedPageSize;
  state.page = 1;
  state.density = selectedDensity;
  state.motion = selectedMotion;
  persistConsolePreference(CONSOLE_PREFERENCE_KEYS.refreshMs, selectedRefreshMs);
  persistConsolePreference(CONSOLE_PREFERENCE_KEYS.pageSize, selectedPageSize);
  persistConsolePreference(CONSOLE_PREFERENCE_KEYS.density, selectedDensity);
  persistConsolePreference(CONSOLE_PREFERENCE_KEYS.motion, selectedMotion);
  applyPresentationPreferences();
  configureAutoRefresh();
  render();

  const currentLocale = i18n.resolveLocale();
  if (selectedLocale !== currentLocale) {
    const actions = $$("#settings-surface button, #settings-surface select");
    const enabled = actions.filter(control => !control.disabled);
    enabled.forEach(control => { control.disabled = true; });
    try {
      await applyLanguageSetting(selectedLocale);
    } finally {
      $("#settings-language-progress").classList.add("hidden");
      enabled.forEach(control => { control.disabled = false; });
    }
    return;
  }
  toast("Settings saved", "Console preferences were updated.");
}

function renderRuntime() {
  renderNotificationIndicator();
}

function renderHeading() {
  const definition = viewDefinitions[state.view];
  const notificationView = state.view === "notifications";
  $("#breadcrumb-view").textContent = definition.title;
  $("#page-title").textContent = definition.title;
  $("#page-subtitle").textContent = definition.subtitle;
  $("#create-button").innerHTML = notificationView
    ? `${icon("check")}Mark all read`
    : `${icon("plus")}${escapeHtml(definition.create)}`;
  $("#create-button").disabled = notificationView && unreadNotifications() === 0;
  $("#empty-title").textContent = definition.emptyTitle;
  $("#empty-copy").textContent = definition.emptyCopy;
  $("#empty-sticker").src = `./assets/stickers/${definition.sticker}`;
  $("#metric-strip").classList.toggle("hidden", !["workloads", "policy", "conformance"].includes(state.view));
  $("#wasm-summary").classList.toggle("hidden", state.view !== "wasm");
  $("#wasm-provenance").classList.toggle("hidden", state.view !== "wasm");
  $("#table-tabs").classList.toggle("hidden", !["workloads", "notifications"].includes(state.view));
  $("#inventory-toolbar").hidden = !["workloads", "notifications"].includes(state.view);
  $("#inventory-toolbar .toolbar-actions").hidden = true;
  const tabs = notificationView
    ? [["all", "All"], ["unread", "Unread"], ["resolved", "Resolved"]]
    : [["all", "All"], ["running", "Running"], ["stopped", "Stopped"]];
  $$("#table-tabs button").forEach((button, index) => {
    button.dataset.filter = tabs[index][0];
    button.textContent = tabs[index][1];
    button.classList.toggle("active", button.dataset.filter === state.filter);
  });
  $$(".nav-item").forEach((button) => button.classList.toggle("active", button.dataset.view === state.view));
}

function renderWasmStatus() {
  const worker = state.wasmWorker || {};
  const workerReady = Boolean(worker.available);
  $("#wasm-worker-status").textContent = workerReady ? "READY" : "UNAVAILABLE";
  $("#wasm-worker-version").textContent = worker.version
    ? `Worker ${worker.version}`
    : (worker.executable || "No executable reported");
  $("#wasm-engine").textContent = worker.engine ? String(worker.engine).toUpperCase() : "NOT REPORTED";
  $("#wasm-engine-version").textContent = worker.engineVersion
    ? `Version ${worker.engineVersion}`
    : "No engine version reported";
  const wasiSupport = formatWasiSupport(worker.wasi);
  $("#wasm-wasi").textContent = wasiSupport.label;
  $("#wasm-wasi-detail").textContent = wasiSupport.detail;
  $("#wasm-receipt-count").textContent = state.wasmReceipts.length;
  $("#wasm-chain-state").textContent = state.wasmEvidenceError
    ? "Verification unavailable"
    : (state.wasmEvidence?.ok ? "Ed25519 chain verified" : "No chain result");

  const problem = state.wasmEvidenceError || (!workerReady && (worker.reason || "The local worker probe failed."));
  $("#wasm-notice").classList.toggle("hidden", state.view !== "wasm" || !problem);
  if (problem) {
    $("#wasm-notice-title").textContent = state.wasmEvidenceError
      ? "WASM receipt verification is unavailable"
      : "WASM worker is unavailable";
    $("#wasm-notice-detail").textContent = problem;
  }
  updateWasmRunAvailability();
}

function renderMetrics() {
  const running = state.workloads.filter((item) => item.state === "running").length;
  const cpu = state.workloads.reduce((total, item) => total + (Number.parseFloat(item.cpu) || 0), 0);
  const memory = state.workloads.reduce((total, item) => total + (Number.parseFloat(item.memory) || 0), 0);
  const cpuReported = state.workloads.every(item => Number.isFinite(Number.parseFloat(item.cpu)));
  const memoryReported = state.workloads.every(item => Number.isFinite(Number.parseFloat(item.memory)));
  const nativeBackends = state.doctor?.nativeBackends?.backends || [];
  const nativeReady = nativeBackends.filter((item) => item.available).length;
  const policy = policyRows();
  const egress = state.doctor?.egressEnforcer || {};
  const egressBackend = egress.enforcement?.backend || "not reported";
  const egressPosture = state.runtimeReady && egress.ok
    ? "ENFORCED"
    : egress.ok
      ? "CONFIGURED"
      : "UNAVAILABLE";
  const conformance = conformanceRows();
  const executableChecks = conformance.filter((item) => item.status === "confirmed").length;
  const blockedChecks = conformance.filter((item) => ["attention", "unknown"].includes(item.status)).length;
  const diagnosticRows = state.view === "policy" ? policy : conformance;
  const diagnosticText = globalThis.SandboxPolicyAudit?.text || (()=>"");
  const metrics = ["policy","conformance"].includes(state.view)
    ? [
        {label:state.view === "policy" ? "CONTROLS INVENTORIED" : "CHECK CATALOG",value:diagnosticRows.length,detail:"",icon:"audit",tone:"teal"},
        ...["confirmed","attention","unknown"].map((status,index)=>({label:diagnosticText(status),value:diagnosticRows.filter(row=>row.status===status).length,detail:"",icon:["check","info","activity"][index],tone:["green","violet","blue"][index]})),
      ]
      : [
          { label: "RUNNING", value: state.runtimeReady ? running : "Not reported", detail: state.runtimeReady ? (running ? `${running} healthy on this plane` : "No active workloads") : null, icon: "container", tone: "teal" },
          { label: "CPU ALLOCATED", value: state.runtimeReady && cpuReported ? cpu.toFixed(2) : "Not reported", detail: "cores requested", icon: "cpu", tone: "blue" },
          { label: "MEMORY", value: state.runtimeReady && memoryReported ? `${Math.round(memory)} MB` : "Not reported", detail: "reserved locally", icon: "memory", tone: "violet" },
          { label: "POLICY POSTURE", value: egressPosture, detail: "default-deny egress", icon: "policy", tone: "green" },
        ];
  const valueIds = ["metric-running", "metric-cpu", "metric-memory", "metric-policy"];
  const detailIds = ["metric-running-delta", "metric-cpu-detail", "metric-memory-detail", "metric-policy-detail"];
  metrics.forEach((metric, index) => {
    $("#metric-label-" + index).textContent = metric.label;
    $("#" + valueIds[index]).textContent = metric.value;
    $("#" + detailIds[index]).textContent = metric.detail;
    const iconSlot = $("#metric-icon-" + index);
    iconSlot.className = `metric-icon ${metric.tone}`;
    iconSlot.innerHTML = icon(metric.icon, metric.icon === "container" ? "container-icon metric-container-icon" : "");
  });
}

function currentRows() {
  let rows = rowsForView();
  if (state.view === "workloads" && state.filter !== "all") {
    rows = rows.filter((row) => state.filter === "running" ? row.state === "running" : row.state !== "running");
  }
  if (state.view === "notifications" && state.filter !== "all") {
    rows = rows.filter((row) => state.filter === "unread" ? !row.read : row.status === "resolved");
  }
  const query = state.query.trim().toLowerCase();
  if (query) {
    rows = rows.filter((row) => Object.values(row).some((value) => String(value ?? "").toLowerCase().includes(query)));
  }
  return rows;
}

function rowsForView() {
  let rows;
  if (state.view === "workloads") rows = state.workloads;
  else if (state.view === "wasm") rows = state.wasmReceipts;
  else if (state.view === "images") rows = state.images;
  else if (state.view === "storage") rows = state.volumes;
  else if (state.view === "networks") rows = state.networks;
  else if (state.view === "secrets") rows = state.secrets;
  else if (state.view === "notifications") rows = state.notifications;
  else if (state.view === "policy") rows = policyRows();
  else rows = conformanceRows();
  return rows;
}

function contextualEmptyMode({ total, visible, constrained }) {
  if (state.loading || state.loadError || !state.dataReady) return "hidden";
  if (total === 0 && !constrained) return "true-empty";
  if (visible === 0 && constrained) return "filtered-empty";
  return "hidden";
}

function policyRows() { return globalThis.SandboxPolicyAudit?.rows('policy') || []; }
function conformanceRows() { return globalThis.SandboxPolicyAudit?.rows('conformance') || []; }

function columnsForView() {
  if (state.view === "notifications") return [
    ["SEVERITY", "severity", "12%"], ["NOTIFICATION", "notification", "42%"], ["SOURCE", "source", "16%"], ["OBSERVED", "lastObservedAt", "18%"], ["ACTIONS", "actions", "12%"],
  ];
  if (state.view === "wasm") return [
    ["SEQUENCE", "sequence", "7%"], ["RECEIPT", "receiptId", "32%"], ["STATUS", "status", "14%"], ["Verified", "verification", "12%"], ["FINISHED", "finishedAt", "23%"], ["ACTIONS", "actions", "12%"],
  ];
  if (state.view === "workloads") return [
    ["WORKLOAD", "name", "40%"], ["STATUS", "state", "16%"], ["CPU", "cpu", "12%"], ["MEMORY", "memory", "12%"], ["ACTIONS", "actions", "20%"],
  ];
  if (state.view === "images") return [
    ["IMAGE", "name", "33%"], ["TAG", "tag", "13%"], ["DIGEST", "id", "20%"], ["SIZE", "size", "11%"], ["CREATED", "created", "14%"], ["", "actions", "9%"],
  ];
  if (state.view === "storage" || state.view === "networks") return [
    ["RESOURCE", "name", "32%"], ["DRIVER", "driver", "15%"], ["SCOPE", "scope", "13%"], ["MANAGED", "managed", "13%"], ["DETAIL", "detail", "20%"], ["", "actions", "7%"],
  ];
  if (state.view === "secrets") return [
    ["SECRET", "name", "36%"], ["PROVIDER", "provider", "32%"], ["LAST UPDATED", "updatedAt", "22%"], ["", "actions", "10%"],
  ];
  if (state.view === "policy") return [["CONTROL", "control", "65%"], ["STATUS", "status", "20%"], ["ACTIONS", "actions", "15%"]];
  return [["CHECK", "check", "65%"], ["STATUS", "status", "20%"], ["ACTIONS", "actions", "15%"]];
}

function renderTable() {
  if(globalThis.SandboxOperations?.update())return;
  $('#data-table').dataset.view=state.view;
  $('#list-page-size').value=String(state.pageSize);
  for(const option of $('#list-page-size').options)option.textContent=option.value;
  $('#list-page-size-label').textContent=runtimeListText('rows');
  if(state.view==='wasm')$('#wasm-provenance').textContent=runtimeListText('receiptNote');
  const columns = columnsForView();
  const cellClass = key => ["size", "durationMs"].includes(key) ? ' class="runtime-number"' : '';
  $("#table-head").innerHTML = `<tr>${columns.map(([label, key, width]) => `<th${cellClass(key)} style="width:${width}">${escapeHtml(label)}</th>`).join("")}</tr>`;
  const inventoryPage = ["images", "storage", "networks", "secrets"].includes(state.view);
  const noRead = inventoryPage && (Boolean(state.loadError) || !state.inventoryReads?.[state.view]);
  const waiting = noRead && state.loading;
  const allRows = noRead ? [] : rowsForView();
  const filteredRows = noRead ? [] : currentRows();
  const pageCount = Math.max(1, Math.ceil(filteredRows.length / state.pageSize));
  state.page = Math.min(Math.max(1, state.page), pageCount);
  const start = (state.page - 1) * state.pageSize;
  const rows = filteredRows.slice(start, start + state.pageSize);
  const constrained = Boolean(state.query.trim()) ||
    (["workloads", "notifications"].includes(state.view) && state.filter !== "all");
  let emptyMode = contextualEmptyMode({
    total: allRows.length,
    visible: filteredRows.length,
    constrained,
  });
  if (noRead) emptyMode = "unavailable";
  const showEmpty = emptyMode !== "hidden";
  const pane = $("#empty-state");
  pane.dataset.emptyMode = emptyMode;
  pane.setAttribute("role", "status");
  pane.setAttribute("aria-busy", String(waiting));
  const definition = viewDefinitions[state.view];
  $("#data-table").classList.toggle("hidden", showEmpty);
  $("#empty-state").classList.toggle("hidden", !showEmpty);
  $("#empty-sticker").hidden = emptyMode !== "true-empty";
  $("#empty-title").textContent = noRead ? runtimeListText(waiting ? "connecting" : "noInventory")
    : emptyMode === "filtered-empty"
    ? "No matching records"
    : definition.emptyTitle;
  $("#empty-copy").textContent = noRead ? (waiting ? "" : runtimeListText(state.view === "secrets" ? "vaultHelp" : "inventoryHelp"))
    : emptyMode === "filtered-empty"
    ? "Clear or adjust the active search and filters."
    : definition.emptyCopy;
  $("#table-body").innerHTML = rows.map((row) => `<tr>${columns.map(([, key]) => `<td${cellClass(key)}>${renderCell(row, key)}</td>`).join("")}</tr>`).join("");
  $("#table-summary").textContent = noRead ? runtimeListText(waiting ? "connecting" : "noInventory")
    : filteredRows.length
    ? `${start + 1}–${start + rows.length} of ${filteredRows.length} resources`
    : "0 resources";
  if (state.view === "notifications") {
    $("#table-summary").textContent = filteredRows.length
      ? `${start + 1}–${start + rows.length} of ${filteredRows.length} notifications`
      : "0 notifications";
  }
  $("#page-indicator").textContent = noRead ? "" : `${state.page} / ${pageCount}`;
  $("#page-previous").disabled = state.page === 1;
  $("#page-next").disabled = state.page === pageCount;
  bindRowActions();
}

function renderCell(row, key) {
  if (["policy","conformance"].includes(state.view)) {
    const diagnostics=globalThis.SandboxPolicyAudit;
    const target=`data-diagnostic-id="${escapeHtml(row.id)}" data-diagnostic-view="${state.view}"`;
    if(key==='control'||key==='check')return `<button class="diagnostic-link" ${target} data-i18n-lock>${escapeHtml(row[key])}</button>`;
    if(key==='status')return `<span class="audit-status ${row.status}" data-i18n-lock>${escapeHtml(diagnostics.text(row.status))}</span>`;
    if(key==='actions')return `<button class="button secondary compact" ${target} data-i18n-lock>${escapeHtml(diagnostics.text('details'))}</button>`;
  }

  if (state.view === "notifications") {
    if (key === "severity") return `<span class="notification-severity ${escapeHtml(row.severity)}" data-i18n-lock>${escapeHtml(row.severity)}</span>`;
    if (key === "notification") return `<button class="receipt-link" data-notification-action="details" data-notification-id="${escapeHtml(row.id)}" data-i18n-lock>${escapeHtml(row.title)}</button>`;
    if (key === "source") return `<span class="notification-source" data-i18n-lock>${escapeHtml(row.source)}</span>`;
    if (key === "lastObservedAt") return `<time class="notification-time" datetime="${escapeHtml(row.lastObservedAt || "")}">${escapeHtml(formatReceiptTime(row.lastObservedAt))}</time>`;
  }
  if (state.view === "wasm" && key === "receiptId") {
    return `<button class="receipt-link" data-row-action="inspect-receipt" data-receipt-id="${escapeHtml(row.receiptId)}" data-i18n-lock><span class="resource-glyph wasm-glyph">${icon("wasm", "wasm-icon")}</span><span><strong>${escapeHtml(row.receiptId.replace(/^receipt:/, ""))}</strong></span></button>`;
  }
  if (state.view === "workloads" && key === "name") return `<button class="receipt-link container-name-link" data-row-action="inspect" data-name="${escapeHtml(row.name)}" data-i18n-lock><span class="resource-glyph">${icon("container")}</span><strong>${escapeHtml(row.name)}</strong></button>`;
  if (key === "name" || key === "control" || key === "check") {
    const glyph = state.view === "images" ? "image" : state.view === "secrets" ? "key" : state.view === "policy" ? "shield" : state.view === "conformance" ? "activity" : state.view === "storage" ? "storage" : state.view === "networks" ? "network" : "box";
    const glyphMarkup = state.view === "workloads"
      ? icon("container", "container-icon")
      : icon(glyph);
    const primary = row[key] || "unnamed";
    return `<button class="receipt-link" data-row-action="inspect" data-name="${escapeHtml(primary)}" data-i18n-lock><span class="resource-glyph">${glyphMarkup}</span><strong>${escapeHtml(primary)}</strong></button>`;
  }
  if (state.view === "wasm" && key === "status") {
    const result=Object.hasOwn(runtimeListLabels,row.outcome)?row.outcome:'unknown';
    const tone=result==='succeeded'?'result-ok':result==='unknown'?'':'result-error';
    return `<button class="status-badge ${tone}" data-status="${escapeHtml(result)}" data-i18n-lock data-row-action="inspect-receipt" data-receipt-id="${escapeHtml(row.receiptId)}">${escapeHtml(runtimeListText(result))}</button>`;
  }
  if (state.view === "wasm" && key === "verification") return `<span class="receipt-integrity" data-i18n-lock>${icon('check')}${escapeHtml(runtimeListText('verified'))}</span>`;
  if (state.view === "wasm" && key === "finishedAt") return `<time class="receipt-time" datetime="${escapeHtml(row.finishedAt || "")}">${escapeHtml(formatReceiptTime(row.finishedAt))}</time>`;
  if (key === "state" || key === "status") return `<span class="status-badge ${escapeHtml(row[key])}" data-status="${escapeHtml(row[key])}">${escapeHtml(row[key])}</span>`;
  if (["size","tag","id","created","updatedAt"].includes(key) && (row[key] == null || row[key] === "—")) return "";
  if (["id", "provider", "receiptDigest", "filename", "sequence", "exitCode"].includes(key)) return `<span class="mono" data-i18n-lock>${escapeHtml(row[key] ?? "")}</span>`;
  if (key === "managed" && row.managed == null) return "";
  if (key === "managed") return row.managed ? `<span class="status-badge active" data-status="managed">managed</span>` : `<span class="status-badge" data-status="external">external</span>`;
  if (key === "actions") return actionButtons(row);
  if (["created","updatedAt"].includes(key)) return `<span data-i18n-lock>${escapeHtml(globalThis.SandboxLocaleUi.formatDate(row[key]))}</span>`;
  const value = typeof row[key] === 'number' ? globalThis.SandboxLocaleUi.formatNumber(row[key]) : row[key] ?? "";
  return `<span data-i18n-lock>${escapeHtml(value)}</span>`;
}

function actionButtons(row) {
  if (state.view === "notifications") {
    return `<div class="row-actions notification-actions">
      <button data-notification-action="read" data-notification-id="${escapeHtml(row.id)}" title="${row.read ? "Mark unread" : "Mark read"}" aria-label="${row.read ? "Mark unread" : "Mark read"}">${icon(row.read ? "bell" : "check")}</button>
      <button data-notification-action="source" data-notification-id="${escapeHtml(row.id)}" title="Open source" aria-label="Open notification source">${icon("info")}</button>
    </div>`;
  }
  const name = escapeHtml(row.name);
  if (state.view === "wasm") {
    const isLatest =
      row.receiptId === state.wasmEvidence?.head?.receiptId &&
      row.receiptDigest === state.wasmEvidence?.head?.receiptDigest;
    return `<div class="row-actions receipt-actions">
      <button data-row-action="inspect-receipt" data-receipt-id="${escapeHtml(row.receiptId)}" title="View metadata" aria-label="View receipt metadata">${icon("info")}</button>
      <button class="danger-action" data-row-action="delete-receipt" data-receipt-id="${escapeHtml(row.receiptId)}" title="${isLatest ? "Delete latest receipt" : "Delete newer receipts first"}" aria-label="Delete receipt" ${isLatest ? "" : "disabled"}>${icon("trash")}</button>
    </div>`;
  }
  if (state.view === "workloads") {
    const running = row.state === "running";
    return `<div class="row-actions">
      <button data-row-action="${running ? "stop" : "start"}" data-name="${name}" title="${running ? "Stop" : "Start"}">${icon(running ? "stop" : "play")}</button>
      <button data-row-action="inspect" data-name="${name}" title="Inspect" aria-label="Inspect">${icon("info")}</button>
      <button data-row-action="connect" data-name="${name}" ${running ? "" : "disabled"} title="Connect" aria-label="Connect">${icon("terminal")}<span>${globalThis.SandboxContainerDetails?.text("connect") || "Connect"}</span></button>
      <button data-row-action="remove" data-name="${name}" title="Remove">${icon("trash")}</button>
    </div>`;
  }
  if (["images", "storage", "networks", "secrets"].includes(state.view)) {
    return `<div class="row-actions"><button data-row-action="inspect" data-name="${name}" title="Inspect" aria-label="Inspect">${icon("info")}</button>${["images","secrets"].includes(state.view) ? `<button data-row-action="remove" data-name="${name}" title="Remove" aria-label="Remove">${icon("trash")}</button>` : ""}</div>`;
  }
  return "";
}

function bindRowActions() {
  $$("[data-row-action]").forEach((button) => button.addEventListener("click", async () => {
    const operation = button.dataset.rowAction;
    if (["inspect-receipt", "delete-receipt"].includes(operation)) {
      const receipt = state.wasmReceipts.find((item) => item.receiptId === button.dataset.receiptId);
      if (!receipt) return;
      openReceiptDrawer(receipt);
      if (operation === "delete-receipt") requestReceiptDeletion();
      return;
    }
    const name = button.dataset.name;
    if (state.view === "workloads" && ["inspect", "connect"].includes(operation)) {
      globalThis.SandboxContainerDetails.open(state.workloads.find(row => row.name === name), operation === "connect" ? "connect" : "overview");
      return;
    }
    if (["images", "storage", "networks", "secrets"].includes(state.view)) {
      globalThis.SandboxResourceDetails.open(state.view, rowsForView().find(row => row.name === name), operation === "remove" ? "actions" : "overview");
      return;
    }
    button.disabled = true;
    try {
      if (state.view === "workloads" && ["start", "stop"].includes(operation)) {
        const result = await hostInvoke("lifecycle", { name, operation });
        toast("Lifecycle complete", result.message || `${name} ${operation} completed.`);
      } else if (state.view === "workloads" && operation === "remove") {
        const result = await hostInvoke("removeWorkload", { name });
        toast("Workload removed", result.message || `${name} removed.`);
      } else {
        toast("Protected action", `Removal for ${state.view} requires explicit CLI confirmation.`);
      }
      await refreshAll({ quiet: true });
    } catch (error) {
      toast("Action failed", error.message, true);
    } finally {
      button.disabled = false;
    }
  }));
  $$("[data-notification-action]").forEach((button) => button.addEventListener("click", () => {
    const item = state.notifications.find((notification) => notification.id === button.dataset.notificationId);
    if (!item) return;
    if (button.dataset.notificationAction === "details") {
      globalThis.SandboxResourceDetails.open("notifications", {...item,name:item.title});
      return;
    }
    item.read = button.dataset.notificationAction === "source" ? true : !item.read;
    saveNotificationHistory();
    if (button.dataset.notificationAction === "source") {
      setView(item.sourceView || "workloads");
      return;
    }
    render();
  }));
}

function capitalize(value) {
  const text = String(value || "");
  return text ? text[0].toUpperCase() + text.slice(1) : text;
}

function toast(title, message, error = false) {
  const stack = $("#toast-stack");
  if ([...stack.children].some(item => item.classList.contains("error") === Boolean(error)
      && item.querySelector("strong")?.textContent === String(title ?? "")
      && item.querySelector("small")?.textContent === String(message ?? ""))) return;
  const node = document.createElement("div");
  node.className = `toast${error ? " error" : ""}`;
  node.setAttribute("role", error ? "alert" : "status");
  node.innerHTML = `<span>${icon(error ? "close" : "check")}</span><div><strong>${escapeHtml(title)}</strong><small>${escapeHtml(message)}</small></div>`;
  $("#toast-stack").append(node);
  setTimeout(() => node.remove(), 6500);
}

function setView(view) {
  closeReceiptDrawer();
  state.view = view;
  syncSearchScope(view);
  $("#global-search").value = "";
  state.filter = "all";
  state.query = "";
  state.page = 1;
  render();
  if (view === "resources") void globalThis.SandboxResourceManagement?.refresh();
}

function syncSearchScope(view) {
  const scope = $("#header-search-scope");
  const input = $("#global-search");
  if (!scope?.options || !input) return;
  const searchable = [...scope.options].some(option => option.value === view && !option.disabled);
  // Non-inventory pages use the first searchable inventory as a landing scope.
  scope.value = searchable ? view : 'workloads';
  input.disabled = false;
  input.setAttribute('aria-label', input.placeholder);
  scope.setAttribute('aria-label', scope.selectedOptions?.[0]?.textContent || input.placeholder);
}

function toggleTheme() {
  const theme = document.documentElement.dataset.theme === "dark" ? "light" : "dark";
  document.documentElement.dataset.theme = theme;
  document.documentElement.style.colorScheme = theme;
  localStorage.setItem("sandbox-theme", theme);
}

function applySidebarState(collapsed, { persist = true } = {}) {
  document.documentElement.dataset.sidebar = collapsed ? "collapsed" : "expanded";
  const button = $("#sidebar-toggle");
  button.setAttribute("aria-expanded", String(!collapsed));
  button.querySelector(".sidebar-toggle-label").textContent = globalThis.SandboxI18n.translateText(collapsed ? "Expand navigation" : "Collapse navigation", document.documentElement.lang);
  const toggleLabel = button.querySelector(".sidebar-toggle-label").textContent;
  button.setAttribute("aria-label", toggleLabel);
  button.setAttribute("title", toggleLabel);
  $$(".nav-item").forEach((item) => {
    const label = item.querySelector(":scope > span:not(.ops-inventory-count)")?.textContent?.trim() || "Navigation";
    item.setAttribute("aria-label", label);
    if (collapsed) item.setAttribute("title", label);
    else item.removeAttribute("title");
  });
  if (persist) localStorage.setItem("sandbox-sidebar", collapsed ? "collapsed" : "expanded");
}

function toggleSidebar() {
  applySidebarState(document.documentElement.dataset.sidebar !== "collapsed");
}

function openDrawer() {
  if (state.view !== "workloads") {
    toast("Workflow available from CLI", `${viewDefinitions[state.view].create} will be added to this unified drawer next.`);
    return;
  }
  regenerateYaml();
  updateCreationAvailability();
  $("#drawer-backdrop").classList.remove("hidden");
  $("#create-drawer").classList.add("open");
  $("#create-drawer").setAttribute("aria-hidden", "false");
  setTimeout(() => { if (document.activeElement?.id !== "network-destinations") $("#field-name").focus(); }, 80);
}

function openPrimaryAction() {
  if (state.view === "secrets") { globalThis.SandboxResourceDetails.open("secrets", {}, "configuration"); return; }
  if (["policy", "conformance"].includes(state.view)) { globalThis.SandboxPolicyAudit.open(state.view === "conformance" ? "conformance" : "audit"); return; }
  if (["images", "storage", "networks"].includes(state.view)) { globalThis.SandboxResourceCreate.open(state.view); return; }
  if (state.view === "notifications") {
    state.notifications.forEach((item) => { item.read = true; });
    saveNotificationHistory();
    render();
    toast("Notifications updated", "All notifications were marked as read.");
    return;
  }
  if (state.view === "workloads") {
    openDrawer();
    return;
  }
  if (state.view === "wasm") {
    openWasmDrawer();
    return;
  }
  toast("Action unavailable", "This resource does not yet support creation in the console.", true);
}

function closeDrawer() {
  $("#create-drawer").classList.remove("open");
  $("#create-drawer").setAttribute("aria-hidden", "true");
  if (!$("#wasm-drawer").classList.contains("open")) {
    setTimeout(() => $("#drawer-backdrop").classList.add("hidden"), 180);
  }
}

let checkedWasm = null, wasmRevision = 0, wasmBusy = false;
function updateWasmRunAvailability() {
  const ready = Boolean(state.wasmWorker?.available);
  const selected = Boolean($("#wasm-artifact-path").value.trim());
  $("#wasm-run-button").disabled = !ready || !selected || !checkedWasm || wasmBusy;
  for(const id of ["wasm-job","wasm-example","wasm-profile","wasm-browse-button"]) $("#"+id).disabled=wasmBusy;
  $("#wasm-inspect-button").disabled = !selected || wasmBusy;
}

function openWasmDrawer() {
  $("#drawer-backdrop").classList.remove("hidden");
  $("#wasm-drawer").classList.add("open");
  $("#wasm-drawer").setAttribute("aria-hidden", "false");
  wasmOutput=null;
  $("#wasm-run-output").classList.add("hidden");
  updateWasmRunAvailability();
  if (!state.wasmWorker?.available) {
    toast(
      "WASM worker unavailable",
      state.wasmWorker?.reason || "Retry the local worker probe before execution.",
      true,
    );
  }
  setTimeout(() => $("#wasm-browse-button").focus(), 80);
}

function closeWasmDrawer() {
  $("#wasm-drawer").classList.remove("open");
  $("#wasm-drawer").setAttribute("aria-hidden", "true");
  if (!$("#create-drawer").classList.contains("open")) {
    setTimeout(() => $("#drawer-backdrop").classList.add("hidden"), 180);
  }
}

function receiptIsLatest(receipt) {
  return Boolean(
    receipt &&
    receipt.receiptId === state.wasmEvidence?.head?.receiptId &&
    receipt.receiptDigest === state.wasmEvidence?.head?.receiptDigest,
  );
}

function metadataValue(value) {
  if (value == null || value === "") return "—";
  if (Array.isArray(value)) return value.length ? value.join(", ") : globalThis.SandboxI18n.translateText("None", getInterfaceLocale());
  if (typeof value === "object") return JSON.stringify(value);
  return String(value);
}

function renderReceiptMetadata(receipt) {
  const rows = [
    ["Verification", `${receipt.algorithm} · ${runtimeListText('verified')}`],
    ["Sequence", receipt.sequence],
    ["Finished", formatReceiptTime(receipt.finishedAt)],
    ["Started", formatReceiptTime(receipt.startedAt)],
    ["Duration", receipt.durationMs == null ? "—" : `${globalThis.SandboxLocaleUi.formatNumber(receipt.durationMs)} ms`],
    ["Outcome", receipt.outcome],
    ["Exit code", receipt.exitCode],
    ["Engine", `${receipt.engine} ${receipt.engineVersion}`],
    ["WASI", receipt.wasi],
    ["Isolation", receipt.isolationClass],
    ["Artifact digest", receipt.artifactDigest],
    ["Policy digest", receipt.policyDigest],
    ["Receipt digest", receipt.receiptDigest],
    ["Previous digest", receipt.previousReceiptDigest || globalThis.SandboxI18n.translateText("Genesis receipt", getInterfaceLocale())],
    ["Signing key ID", receipt.keyId],
    ["Local record", receipt.filename],
    ["Limits", receipt.limits],
    ["Granted capabilities", receipt.capabilitiesGranted],
    ["Containment", receipt.containment?.status || (receipt.containment?.applied ? "enforced" : "not reported")],
  ];
  $("#receipt-metadata").innerHTML = rows.map(([label, value]) => {
    const rendered = metadataValue(value);
    const technical = /digest|key|record|limits/i.test(label);
    const group = ["Engine","WASI","Isolation","Limits"].includes(label) ? "runtime" : ["Verification","Granted capabilities","Containment","Policy digest"].includes(label) ? "security" : /digest|key|record/i.test(label) ? "records" : "overview";
    return `<div data-receipt-group="${group}"><dt>${escapeHtml(label)}</dt><dd data-i18n-lock class="${technical ? "technical" : ""}" title="${escapeHtml(rendered)}">${escapeHtml(rendered)}</dd></div>`;
  }).join("");
  globalThis.ConsoleLayout?.receiptTabs();
}

function openReceiptDrawer(receipt) {
  state.selectedReceipt = receipt;
  $("#receipt-detail-id").textContent = receipt.receiptId.replace(/^receipt:/, "");
  $("#receipt-detail-id").setAttribute("data-i18n-lock", "");
  renderReceiptMetadata(receipt);
  const latest = receiptIsLatest(receipt);
  const deleteButton = $("#receipt-delete-button");
  deleteButton.disabled = !latest;
  deleteButton.innerHTML = latest
    ? `${icon("trash")}Delete latest receipt`
    : `${icon("trash")}Delete newer receipts first`;
  $("#receipt-delete-note").textContent = latest
    ? "This is the current chain head. Deleting it safely rolls the verified chain back by one entry."
    : "This receipt is protected by newer signed entries. Delete newer receipts first to preserve chain integrity.";
  $("#drawer-backdrop").classList.remove("hidden");
  $("#receipt-drawer").classList.add("open");
  $("#receipt-drawer").setAttribute("aria-hidden", "false");
  setTimeout(() => $("#receipt-drawer-close").focus(), 80);
}

function closeReceiptDrawer() {
  $("#receipt-drawer").classList.remove("open");
  $("#receipt-drawer").setAttribute("aria-hidden", "true");
  state.selectedReceipt = null;
  if (!$("#create-drawer").classList.contains("open") && !$("#wasm-drawer").classList.contains("open")) {
    setTimeout(() => $("#drawer-backdrop").classList.add("hidden"), 180);
  }
}

function requestReceiptDeletion() {
  if (!receiptIsLatest(state.selectedReceipt)) return;
  $("#receipt-delete-id").textContent = state.selectedReceipt.receiptId;
  $("#receipt-delete-dialog").showModal();
}

async function deleteSelectedReceipt() {
  const receipt = state.selectedReceipt;
  if (!receiptIsLatest(receipt)) return;
  const button = $("#receipt-delete-confirm");
  button.disabled = true;
  try {
    const result = await hostInvoke("deleteWasmReceipt", {
      receiptId: receipt.receiptId,
      receiptDigest: receipt.receiptDigest,
    });
    $("#receipt-delete-dialog").close();
    closeReceiptDrawer();
    await refreshAll({ quiet: true });
    toast("Receipt deleted", result.message || "The verified chain head was rolled back safely.");
  } catch (error) {
    toast("Receipt deletion failed", error.message, true);
  } finally {
    button.disabled = false;
  }
}

function closeAllDrawers() {
  closeDrawer();
  closeWasmDrawer();
  closeReceiptDrawer();
}

function quoteYaml(value) {
  return JSON.stringify(String(value ?? ""));
}

function generatedManifest() {
  const command = $("#field-command").value.split(/\r?\n/).map(item => item.trim()).filter(Boolean);
  const network = $('input[name="network"]:checked')?.value || "deny";
  const allow = ($("#network-destinations")?.value || "").split(/\r?\n/).filter(line => line.trim()).map(line => {
    const [domain, port, ...extra] = line.trim().split(":");
    return { domain: extra.length ? line : domain, ports: [/^[0-9]+$/.test(port || "") ? Number(port) : 0], protocols: ["tcp"] };
  });
  // JSON is valid YAML; serialization keeps user input inside scalar values.
  return JSON.stringify({
    apiVersion: "sandbox.stackliner.dev/v1alpha1", kind: "Sandbox",
    name: $("#field-name").value.trim(), runtime: $("#field-runtime").value,
    image: { name: $("#field-image").value.trim(), pull: $("#field-pull").value },
    command,
    resources: { cpus: $("#field-cpu").value, memory: `${$("#field-memory").value}MiB` },
    security: { readOnlyRootFilesystem: $("#field-readonly").checked, noNewPrivileges: true,
      network: network === "deny" ? "none" : "bridge", capDrop: $("#field-capdrop").checked ? ["ALL"] : [] },
    networkPolicy: { profile: network === "deny" ? "offline" : "restricted", egress: network === "deny" ? "deny" : "restricted", allow },
    lifecycle: { removeOnExit: false, ttlSeconds: 3600 }
  }, null, 2);
}

function regenerateYaml() {
  $("#yaml-editor").value = generatedManifest();
  invalidateCreation();
}

function activeManifest() {
  return $('[data-editor-tab="yaml"]').classList.contains("active") ? $("#yaml-editor").value : generatedManifest();
}

const creation = { validated: null, validating: false, running: false, revision: 0 };
function creationSnapshot() {
  return JSON.stringify({ manifest: activeManifest(), workloadIrPath: $("#field-admission").value });
}
function invalidateCreation() {
  creation.revision += 1;
  creation.validated = null;
  $("#validation-output").classList.add("hidden");
  updateCreationAvailability();
}
function creationBlocker() {
  if (!state.usingHost) return "Open Sandbox Desktop to connect to this computer.";
  if (!state.dataReady || state.loadError) return "Check the connection before running this Sandbox.";
  if (!state.runtimeReady) {
    const blockers = state.doctor?.windowsNative?.blockers || [];
    if (blockers.some(item => (typeof item === "string" ? item : item.code) === "WINDOWS_SKU_UNSUPPORTED"))
      return "This Windows edition cannot run native containers. Use a supported execution host; your settings are preserved.";
    return "The container engine is unavailable. Check Policy & Security before running this Sandbox.";
  }
  if (!$("#field-admission").value) return "Select an approved deployment file in Security, then validate the configuration.";
  if (creation.validated !== creationSnapshot()) return "Validate this configuration before running.";
  return "Configuration verified. The runtime will check admission again before execution.";
}
function updateCreationAvailability() {
  $("#creation-readiness").textContent = creationBlocker();
  $("#run-button").disabled = creation.running || creation.validating || !state.usingHost || !state.runtimeReady || state.loading || !!state.loadError || !$("#field-admission").value || creation.validated !== creationSnapshot();
  $("#validate-button").disabled = creation.running || creation.validating || !state.usingHost;
  $("#select-admission").disabled = creation.running || creation.validating || !state.usingHost;
}
async function chooseAdmission() {
  try {
    const selection = await hostInvoke("selectWorkloadAdmission");
    if (!selection?.path) return;
    $("#field-admission").value = selection.path;
    invalidateCreation();
  } catch (error) { toast("Deployment failed", error.message, true); }
}
async function validateManifest() {
  if (creation.validating || creation.running || !state.usingHost) return;
  if ($('[data-editor-tab="form"]').classList.contains("active") && !globalThis.SandboxLocaleUi.validateForm($("#sandbox-form"))) return;
  const output = $("#validation-output");
  const snapshot = creationSnapshot(), revision = creation.revision;
  creation.validating = true; creation.validated = null;
  updateCreationAvailability();
  output.classList.remove("hidden", "error");
  output.textContent = "Validating schema, runtime policy, and secret safety…";
  try {
    const result = await hostInvoke("validateManifest", JSON.parse(snapshot));
    if (revision !== creation.revision || snapshot !== creationSnapshot()) return;
    creation.validated = result.admissionChecked === true ? snapshot : null;
    output.textContent = result.admissionChecked === true
      ? "Configuration and deployment file checked."
      : "Configuration is valid. An approved deployment file is still required to run.";
  } catch (error) {
    if (revision !== creation.revision || snapshot !== creationSnapshot()) return;
    output.classList.add("error"); output.textContent = error.message;
  } finally { creation.validating = false; updateCreationAvailability(); }
}
async function runManifest() {
  updateCreationAvailability();
  if ($("#run-button").disabled || creation.running) return;
  const snapshot = creation.validated;
  creation.running = true; updateCreationAvailability();
  $("#sandbox-form").inert = true;
  const button = $("#run-button");
  button.innerHTML = `${icon("refresh")}Deploying…`;
  try {
    const result = await hostInvoke("runManifest", JSON.parse(snapshot));
    toast("Sandbox deployed", result.message || "The workload is now running.");
    closeDrawer();
    await refreshAll({ quiet: true });
  } catch (error) {
    const output = $("#validation-output");
    output.classList.remove("hidden"); output.classList.add("error");
    output.textContent = error.message;
    toast("Deployment failed", error.message, true);
  } finally {
    creation.running = false; creation.validated = null;
    $("#sandbox-form").inert = false;
    button.innerHTML = `${icon("play")}Run Sandbox`;
    updateCreationAvailability();
  }
}

function wasmRequest() {
  const artifactPath = $("#wasm-artifact-path").value.trim();
  if (!artifactPath) throw new Error("Choose a local .wasm artifact first.");
  return {
    artifactPath,
    profile: $("#wasm-profile").value,
  };
}

async function chooseWasmArtifact(example=false) {
  try {
    const selection = await hostInvoke(example===true?"selectWasmExample":"selectWasmArtifact");
    if (!selection?.path) return;
    $("#wasm-artifact-path").value = selection.path;
    wasmOutput=null;
  $("#wasm-run-output").classList.add("hidden");
    updateWasmRunAvailability();
    await inspectWasmArtifact();
  } catch (error) {
    toast("WASM selection failed", error.message, true);
  }
}

// Update labels on a language change without translating guest output or
// rerunning a job. Drop the previous rendering whenever its result is cleared.
let wasmOutput = null;
function showWasmResult(label) {
  const output = $("#wasm-run-output");
  const value = label();
  output.textContent = value;
  wasmOutput = { value, label };
}
window.addEventListener("native-parity:locale", () => {
  const output = $("#wasm-run-output");
  if (wasmOutput && output?.textContent === wasmOutput.value && !output.classList.contains("hidden")) {
    showWasmResult(wasmOutput.label);
  }
});

async function inspectWasmArtifact(){
  const revision = ++wasmRevision;
  checkedWasm = null;
  updateWasmRunAvailability();
  const output=$("#wasm-run-output");
  output.classList.remove("hidden","error");
  output.setAttribute("data-i18n-lock","");
  wasmOutput=null;
  output.textContent="…";
  try {
    const request=wasmRequest();
    const value=parseMaybeJson((await hostInvoke("inspectWasm",request)).result);
    if(revision!==wasmRevision)return;
    if(value?.policy?.decision!=="allow" || !/^sha256:[a-f0-9]{64}$/.test(value.artifact?.digest))throw Error("WASM_INSPECTION_FAILED");
    checkedWasm={...request, expectedDigest:value.artifact.digest};
    showWasmResult(() => [window.wasmLabel(3)+" · WASI "+value.wasi.selected+" · "+value.artifact.bytes+" B",
      request.artifactPath.split(/[\\/]/).pop(),value.artifact.digest].join("\n"));
  } catch(error) {
    if(revision!==wasmRevision)return;
    output.classList.add("error");
    output.textContent=/core module|WASM_COMPONENT_REQUIRED/i.test(error.message)?window.wasmLabel(10):error.message;
  } finally { updateWasmRunAvailability(); }
}

async function runWasmArtifactFromConsole() {
  if(wasmBusy||!checkedWasm)return;
  wasmBusy=true;
  updateWasmRunAvailability();
  const button = $("#wasm-run-button");
  const output = $("#wasm-run-output");
  button.disabled = true;
  button.innerHTML = `${icon("refresh")}Running…`;
  output.classList.remove("hidden", "error");
  wasmOutput=null;
  output.textContent = globalThis.SandboxI18n.translateText("Executing in the bounded Wasmtime worker…",document.documentElement.lang);
  try {
    const result = await hostInvoke("runWasm", checkedWasm);
    const receipt = parseMaybeJson(result.result) || {};
    if(!receipt.receiptId || receipt.artifactDigest!==checkedWasm.expectedDigest || receipt.exitCode!==0 || !receipt.evidence?.receiptDigest)
      throw Error("WASM_RECEIPT_INVALID");
    showWasmResult(() => [window.wasmLabel(8)+" · WASI "+receipt.wasi+" · "+receipt.engine,
      window.wasmLabel(5)+" "+receipt.durationMs+" ms · "+receipt.isolationClass,
      window.wasmLabel(4),String(receipt.stdout??"").trimEnd(),String(receipt.stderr??"").trimEnd(),
      window.wasmLabel(6)+" "+receipt.receiptId,receipt.evidence.receiptDigest].filter(Boolean).join("\n"));
    await refreshAll({quiet:true});
    output.scrollIntoView({block:"nearest"});
  } catch (error) {
    checkedWasm=null;
    output.classList.add("error");
    output.textContent=error.message;
  } finally {
    wasmBusy=false;
    button.innerHTML = `${icon("play")}Run WASM`;
    updateWasmRunAvailability();
  }
}

// The GTK host supports a narrower, read-only command set. The host
// still validates all requests, including free-form input.
function gtkCliBridge() {
  return Boolean(globalThis.webkit?.messageHandlers?.desktop && typeof globalThis.__desktopReply==='function');
}

function paletteEntries() {
  const definition = viewDefinitions[state.view];
  const entries = [];
  if (["workloads", "wasm"].includes(state.view)) {
    entries.push({
      kind: "action",
      icon: "plus",
      label: definition.create,
      detail: state.view === "wasm"
        ? "Open the local artifact runner and immutable profile selector."
        : "Open the secure visual manifest editor.",
      action: "primary",
    });
  }
  // Dashboard and settings pages have no resource definition. Reuse the
  // existing read-only suggestions. Selecting one never runs it automatically.
  const commands = gtkCliBridge() ? [
    cliCommands.workloads[0], cliCommands.images[0], cliCommands.policy[0],
    {command:'sandbox volume list',label:$('#primaryNavigation [data-view="storage"] span')?.textContent || 'Storage'},
    {command:'sandbox network list',label:$('#primaryNavigation [data-view="networks"] span')?.textContent || 'Networks'}
  ] : cliCommands[state.view] ?? [
    cliCommands.workloads[0], cliCommands.wasm[0], cliCommands.images[0],
    cliCommands.policy[0], cliCommands.conformance[1],
  ];
  entries.push(...commands.map((entry) => ({
    ...entry,
    kind: "command",
    icon: "terminal",
  })));
  entries.push({ kind: "action", icon: "refresh", label: "Refresh this page", detail: "Reload only real state returned by the local Sandbox API.", action: "refresh" });
  return entries;
}

// Localized terminal controls. Commands and captured output keep their original text.
const cliLabels = {
  'en-US': 'Terminal|Commands|Single pane|Split left and right|Split top and bottom|Resize panes|Clear output|Close terminal|Local|Ready|Running|Run|Filter commands|Command library|Command|Output|Select a command to insert it|No matching commands|Switch pane|History|Sandbox commands only|Elapsed|Exit code|Waiting for Sandbox CLI…|Completed without output|Start with sandbox and enter one line.|Refresh|Create|Containers|Run a container|Inspect container|WASM version|Inspect WASM|Run WASM|Images|Pull image|Secret metadata|Store secret|Runtime diagnostics|Conformance|CLI reference|Run the command in this pane|Reset pane sizes|Wrap',
  'ko-KR': '터미널|명령어|한 화면|좌우 분할|상하 분할|분할 크기 조절|출력 지우기|터미널 닫기|로컬|준비|실행 중|실행|명령어 필터|명령어 목록|명령어|출력|명령어를 선택하면 입력창에 추가됩니다|일치하는 명령어가 없습니다|창 전환|입력 기록|Sandbox 명령어 전용|실행 시간|종료 코드|Sandbox CLI 응답 대기 중…|출력 없이 완료됨|sandbox로 시작하는 명령어 한 줄을 입력하세요.|새로고침|새로 만들기|컨테이너 목록|컨테이너 실행|컨테이너 상세|WASM 버전|WASM 검사|WASM 실행|이미지 목록|이미지 가져오기|시크릿 정보|시크릿 저장|런타임 진단|적합성 검사|CLI 사용법|이 창에서 명령 실행|분할 크기 초기화|줄바꿈',
  'ja-JP': 'ターミナル|コマンド|単一ペイン|左右に分割|上下に分割|ペイン幅を調整|出力を消去|ターミナルを閉じる|ローカル|準備完了|実行中|実行|コマンドを絞り込む|コマンド一覧|コマンド|出力|選択したコマンドを入力欄に挿入します|一致するコマンドはありません|ペイン切替|履歴|Sandbox コマンドのみ|経過時間|終了コード|Sandbox CLI の応答待ち…|出力なしで完了|sandbox で始まるコマンドを一行で入力してください。|更新|新規作成|コンテナ一覧|コンテナ実行|コンテナ詳細|WASM バージョン|WASM 検査|WASM 実行|イメージ一覧|イメージを取得|シークレット情報|シークレット保存|ランタイム診断|適合性検査|CLI リファレンス|このペインでコマンドを実行|分割をリセット|折り返し',
  'zh-CN': '终端|命令|单窗口|左右分屏|上下分屏|调整窗格大小|清空输出|关闭终端|本地|就绪|运行中|运行|筛选命令|命令库|命令|输出|选择命令以填入输入框|没有匹配的命令|切换窗格|历史记录|仅限 Sandbox 命令|用时|退出代码|正在等待 Sandbox CLI…|完成，无输出|请输入以 sandbox 开头的一行命令。|刷新|创建|容器列表|运行容器|检查容器|WASM 版本|检查 WASM|运行 WASM|镜像列表|拉取镜像|密钥元数据|保存密钥|运行时诊断|合规检查|CLI 参考|在此窗格运行命令|重置窗格大小|换行',
  'fr-FR': 'Terminal|Commandes|Un volet|Côte à côte|Haut et bas|Redimensionner les volets|Effacer la sortie|Fermer le terminal|Local|Prêt|En cours|Exécuter|Filtrer les commandes|Bibliothèque|Commande|Sortie|Sélectionnez une commande pour l’insérer|Aucune commande trouvée|Changer de volet|Historique|Commandes Sandbox uniquement|Durée|Code de sortie|Attente de Sandbox CLI…|Terminé sans sortie|Entrez une seule ligne commençant par sandbox.|Actualiser|Créer|Conteneurs|Exécuter un conteneur|Inspecter le conteneur|Version WASM|Inspecter WASM|Exécuter WASM|Images|Récupérer une image|Métadonnées des secrets|Enregistrer un secret|Diagnostic du moteur|Conformité|Référence CLI|Exécuter dans ce volet|Réinitialiser les volets|Renvoi',
  'de-DE': 'Terminal|Befehle|Einzelansicht|Nebeneinander|Untereinander|Größe anpassen|Ausgabe löschen|Terminal schließen|Lokal|Bereit|Läuft|Ausführen|Befehle filtern|Befehlsliste|Befehl|Ausgabe|Befehl zum Einfügen auswählen|Keine passenden Befehle|Bereich wechseln|Verlauf|Nur Sandbox-Befehle|Dauer|Exitcode|Warten auf Sandbox CLI…|Ohne Ausgabe beendet|Eine Zeile mit sandbox am Anfang eingeben.|Aktualisieren|Erstellen|Container|Container starten|Container prüfen|WASM-Version|WASM prüfen|WASM ausführen|Images|Image abrufen|Secret-Metadaten|Secret speichern|Laufzeitdiagnose|Konformität|CLI-Referenz|Befehl hier ausführen|Größen zurücksetzen|Umbruch',
  'es-ES': 'Terminal|Comandos|Un panel|Dividir en columnas|Dividir en filas|Cambiar tamaño|Borrar salida|Cerrar terminal|Local|Listo|En ejecución|Ejecutar|Filtrar comandos|Biblioteca|Comando|Salida|Seleccione un comando para insertarlo|Sin coincidencias|Cambiar de panel|Historial|Solo comandos Sandbox|Duración|Código de salida|Esperando a Sandbox CLI…|Finalizado sin salida|Introduzca una línea que empiece por sandbox.|Actualizar|Crear|Contenedores|Ejecutar contenedor|Inspeccionar contenedor|Versión de WASM|Inspeccionar WASM|Ejecutar WASM|Imágenes|Descargar imagen|Metadatos de secretos|Guardar secreto|Diagnóstico del motor|Conformidad|Referencia de CLI|Ejecutar en este panel|Restablecer tamaños|Ajustar'
};
const cliDesk = (() => {
  const box = $('#command-palette'), work = $('.cli-workspace-body',box);
  const col = $('.cli-library',box), header = $('.cli-workspace-header',box);
  const main = $('.cli-terminal',box), close = $('#cli-close');
  const split = document.createElement('div'), divider = document.createElement('div');
  const clear = $('#cli-clear');
  let active = 0, mode = 'one', words = [], previousFocus, library = true;
  const sizes = {cols:50,rows:50};
  const iconBtn = (id, glyph, label) => '<button type="button" id="'+id+'" class="cli-tool" data-caption="'+label+'">'+icon(glyph)+'</button>';
  box.setAttribute('data-i18n-lock','');
  header.replaceChildren();
  header.innerHTML = '<div class="term-brand">'+icon('terminal')+'<strong>Sandbox CLI</strong></div>'+
    '<button type="button" id="cli-library-toggle" class="cli-tool" data-caption="13" aria-controls="palette-results">'+icon('checklist')+'<span data-word="1"></span></button>'+
    '<div class="term-modes">'+iconBtn('cli-one','service',2)+iconBtn('cli-cols','split',3)+iconBtn('cli-rows','split',4)+'</div>';
  close.className='cli-tool';close.dataset.caption='7';header.append(close);
  split.id='cli-panes';
  divider.className='term-divider';divider.setAttribute('role','separator');divider.tabIndex=0;
  divider.setAttribute('aria-valuemin','30');divider.setAttribute('aria-valuemax','70');
  const second=main.cloneNode(true);
  $$('[id]',second).forEach(el=>el.id+='-2');
  second.removeAttribute('id');
  work.append(split);split.append(main,divider,second);
  const foot=document.createElement('div');
  foot.className='cli-terminal-footer term-hints';$('.cli-workspace',box).append(foot);
  $('.palette-heading span',col).dataset.word='13';
  const panes=[main,second].map((el,i)=>{
    const toolbar=$('.cli-terminal-toolbar',el),input=$('input',el),output=$('.cli-output',el);
    const status=$('code',toolbar),run=$('.cli-run-button',el);
    $('.cli-terminal-footer',el).remove();
    toolbar.innerHTML='<strong class="term-index">0'+(i+1)+'</strong><span data-word="8"></span>';
    const reset=i?clear.cloneNode(true):clear;
    reset.id=i?'cli-clear-2':'cli-clear';reset.className='cli-tool';reset.dataset.caption='6';reset.innerHTML=icon('trash');
    reset.onclick=()=>resetCliOutput(i);
    const wrap=document.createElement('button');
    wrap.type='button';wrap.className='cli-tool term-wrap';wrap.dataset.word='43';
    wrap.setAttribute('aria-controls',output.id);wrap.setAttribute('aria-pressed','false');
    wrap.onclick=()=>wrap.setAttribute('aria-pressed',String(output.classList.toggle('wrap-lines')));
    toolbar.append(status,wrap,reset);
    $('.cli-prompt',el).textContent='$';
    run.dataset.caption='41';$('span',run).dataset.word='11';
    el.setAttribute('role','region');
    output.tabIndex=0;
    const pane={el,input,output,run,reset,status,history:[],cursor:0,draft:'',busy:false};
    input.spellcheck=false;
    el.addEventListener('focusin',()=>focus(i,false));
    el.addEventListener('pointerdown',()=>focus(i,false));
    toolbar.addEventListener('click',e=>{if(!e.target.closest('button'))focus(i)});
    $('form',el).addEventListener('submit',e=>{e.preventDefault();focus(i,false);void executeCliCommand(i)});
    input.addEventListener('keydown',e=>{
      if(e.isComposing||!['ArrowUp','ArrowDown'].includes(e.key)||!pane.history.length)return;
      e.preventDefault();
      if(pane.cursor===pane.history.length)pane.draft=input.value;
      pane.cursor=Math.max(0,Math.min(pane.history.length,pane.cursor+(e.key==='ArrowUp'?-1:1)));
      input.value=pane.history[pane.cursor]??pane.draft;
      input.setSelectionRange(input.value.length,input.value.length);
    });
    return pane;
  });
  function focus(i,move=true) {
    active=mode==='one'?0:i;
    panes.forEach((pane,k)=>pane.el.classList.toggle('term-active',k===active));
    if(move)panes[active].input.focus({preventScroll:true});
  }
  function title(el,value){
    el.title=value;el.setAttribute('aria-label',value);
  }
  function ready(pane) {
    pane.reset.disabled=pane.busy;pane.run.disabled=pane.busy;
    pane.status.textContent=words[pane.busy?10:9];
    pane.status.classList.toggle('running',pane.busy);
    pane.output.setAttribute('aria-busy',String(pane.busy));
    state.cliRunning=panes.some(p=>p.busy);close.disabled=state.cliRunning;
    $('#cli-one').disabled=panes[1].busy;
  }
  function welcome(pane) {
    const other = pane === panes[1];
    const starters = gtkCliBridge()
      ? (other ? ['sandbox doctor','sandbox volume list','sandbox network list'] : ['sandbox ps','sandbox image list'])
      : other ? ['sandbox wasm version','sandbox doctor','sandbox commands --json'] : ['sandbox ps','sandbox image list','sandbox wasm version'];
    pane.output.innerHTML='<article class="cli-welcome">'+
      '<strong>'+escapeHtml(other ? words[38] : words[13])+'</strong><p>'+escapeHtml(words[16])+'</p>'+
      '<div class="term-starters">'+starters.map(cmd=>
        '<button type="button"><code>'+cmd+'</code></button>').join('')+'</div></article>';
    $$('.term-starters button',pane.output).forEach(b=>b.onclick=()=>insertCliCommand(b.textContent));
  }
  function label(){
    words=(cliLabels[document.documentElement.lang]||cliLabels['en-US']).split('|');
    box.setAttribute('aria-label','Sandbox CLI');col.setAttribute('aria-label',words[13]);
    title(divider,words[5]+' · '+words[42]);title($('#palette-input'),words[12]);
    $('#palette-input').placeholder=words[12];
    $$('[data-caption]',box).forEach(el=>title(el,words[+el.dataset.caption]));
    $$('[data-word]',box).forEach(el=>el.textContent=words[+el.dataset.word]);
    panes.forEach((pane,i)=>{
      pane.input.setAttribute('aria-label',words[14]+' '+(i+1));pane.output.setAttribute('aria-label',words[15]+' '+(i+1));
      pane.el.setAttribute('aria-label',words[0]+' '+(i+1));ready(pane);
      if(!pane.output.childElementCount||$('.cli-welcome',pane.output))welcome(pane);
    });
    foot.innerHTML='<span>'+escapeHtml(words[20])+'</span><span'+(mode==='one'?' hidden':'')+'><kbd>Alt + 1 / 2</kbd> '+escapeHtml(words[18])+'</span>'+
      '<span><kbd>Ctrl + L</kbd> '+escapeHtml(words[6])+'</span><span><kbd>Esc</kbd> '+escapeHtml(words[7])+'</span>';
  }
  function ratio(value){
    if(mode==='one')return;
    sizes[mode]=Math.round(Math.min(70,Math.max(30,value)));
    split.style.setProperty('--division',sizes[mode]+'%');
    divider.setAttribute('aria-valuenow',String(sizes[mode]));
  }
  function layout(next,move=true) {
    if(next==='one'&&panes[1].busy)return;
    mode=next;split.dataset.mode=mode;
    const two=mode!=='one';
    divider.hidden=second.hidden=!two;
    divider.setAttribute('aria-orientation',mode==='cols'?'vertical':'horizontal');
    divider.setAttribute('aria-controls',panes.map(p=>p.output.id).join(' '));
    $('.term-hints span:nth-child(2)',foot).hidden=!two;
    for(const m of ['one','cols','rows'])$('#cli-'+m).setAttribute('aria-pressed',String(m===next));
    if(mode==='cols'&&innerWidth<1120)library=false;
    if(mode==='rows'&&innerWidth<820)library=false;
    work.dataset.library=String(library);
    $('#cli-library-toggle').setAttribute('aria-pressed',String(library));
    ratio(sizes[mode]);focus(active,move);
  }
  for(const m of ['one','cols','rows'])$('#cli-'+m).onclick=()=>layout(m);
  $('#cli-library-toggle').onclick=()=>{
    library=!library;

    work.dataset.library=String(library);
    $('#cli-library-toggle').setAttribute('aria-pressed',String(library));
    if(library)$('#palette-input').focus();else focus(active);
  };
  divider.onpointerdown=e=>{if(e.button===0){e.preventDefault();divider.focus();divider.setPointerCapture(e.pointerId)}};
  divider.onpointermove=e=>{
    if(!divider.hasPointerCapture(e.pointerId))return;
    const rect=split.getBoundingClientRect();
    ratio(100*(mode==='cols'?(e.clientX-rect.left)/rect.width:(e.clientY-rect.top)/rect.height));
  };
  divider.ondblclick=()=>ratio(50);
  divider.onkeydown=e=>{
    const keys=mode==='cols'?['ArrowLeft','ArrowRight']:['ArrowUp','ArrowDown'];
    if(e.key==='Enter')ratio(50);
    else if(keys.includes(e.key))ratio(sizes[mode]+(e.key===keys[0]?-5:5));
    else return;
    e.preventDefault();
  };
  box.addEventListener('keydown',e=>{
    if(e.isComposing)return;
    if(e.altKey&&['1','2'].includes(e.key)&&mode!=='one'){
      e.preventDefault();e.stopPropagation();focus(Number(e.key)-1);
    }
    if(e.key==='Tab'){
      const nodes=$$('button:not(:disabled),input,[tabindex="0"]',box).filter(el=>el.getClientRects().length);
      const cycle=e.shiftKey?nodes[0]:nodes.at(-1);
      if(e.target===cycle){e.preventDefault();(e.shiftKey?nodes.at(-1):nodes[0]).focus();}
    }
  });
  window.addEventListener('native-parity:locale',()=>{
    label();
    // Read the translated active page after the sidebar's frame has committed.
    requestAnimationFrame(()=>requestAnimationFrame(()=>{
      if(!box.classList.contains('hidden'))renderPalette();
    }));
  });
  function show(){
    if(box.classList.contains('hidden'))previousFocus=document.activeElement;
    box.classList.remove('hidden');box.setAttribute('aria-hidden','false');
    $('#appShell').inert=true;
    label();renderPalette();focus(active);
  }
  function hide(){
    if(state.cliRunning||box.classList.contains('hidden'))return;
    box.classList.add('hidden');box.setAttribute('aria-hidden','true');
    $('#appShell').inert=false;$('#palette-input').value='';
    const back=previousFocus?.isConnected && previousFocus.getClientRects().length ? previousFocus : $('#sf-menu-2');
    back?.focus({preventScroll:true});
  }
  label();layout(mode,false);
  return {panes,get active(){return active},get words(){return words},show,hide,welcome,ready};
})();
function renderPalette(){
  const words=cliDesk.words;
  const labels=new Map();
  for(const [key,start] of Object.entries({workloads:28,wasm:31,images:34,secrets:36,policy:38,conformance:39})){
    cliCommands[key].forEach((entry,i)=>labels.set(entry.command,words[start+i]));
  }
  const query=$("#palette-input").value.trim().toLowerCase();
  const entries=paletteEntries().map(e=>({...e,label:e.command?labels.get(e.command)||e.label:words[e.action==='refresh'?26:27]}))
    .filter(e=>[e.label,e.detail,e.command].some(v=>String(v||'').toLowerCase().includes(query)));
  const currentPage=$('#sf-pages [aria-current="page"]');
  const navName = document.querySelector('#primaryNavigation .nav-item.active span')?.textContent.trim();
  $('#palette-view-name').textContent=(currentPage?.dataset.sfKey===state.view&&currentPage.querySelector('.sf-name')?.textContent.trim())||navName||viewDefinitions[state.view]?.title||'Sandbox Runtime';
  const results=$('#palette-results');
  results.replaceChildren();results.dataset.entries=JSON.stringify(entries);
  if(!entries.length){results.textContent=words[17];return;}
  entries.forEach((entry,index)=>{
    const b=document.createElement('button');b.type='button';
    if(entry.command)b.dataset.paletteCommand=String(index);
    else b.dataset.paletteAction=entry.action;
    b.innerHTML='<span><strong>'+escapeHtml(entry.label)+'</strong>'+
      (entry.command?'<code>'+escapeHtml(entry.command)+'</code>':'')+'</span>'+icon(entry.command?'arrow':entry.icon);
    if(document.documentElement.lang==='en-US')b.title=entry.detail;
    results.append(b);
  });
}

function insertCliCommand(command) {
  const input=cliDesk.panes[cliDesk.active].input;
  input.value=command;input.focus();input.setSelectionRange(command.length,command.length);
}
function resetCliOutput(index=cliDesk.active) {
  const pane=cliDesk.panes[index];
  if(!pane.busy)cliDesk.welcome(pane);
}
function renderCliResult(node,command,result,startedAt) {
  const w=cliDesk.words;
  const exit=Number.isInteger(result?.exitCode)?result.exitCode:3;
  const stdout=String(result?.standardOutput ?? result?.output ?? '').trimEnd(),err=String(result?.standardError||'').trimEnd();
  const elapsed=Number.isFinite(result?.durationMs)?result.durationMs:Math.max(0,Date.now()-startedAt);
  const lang=document.documentElement.lang||'en-US';
  node.className='cli-record '+(exit===0?'succeeded':'failed');
  node.innerHTML='<header><code><span>$</span> '+escapeHtml(command)+'</code><div><time>'+
    escapeHtml(new Date(startedAt).toLocaleTimeString(lang))+'</time><b>'+escapeHtml(w[22])+' '+exit+
    '</b><em>'+elapsed.toLocaleString(lang)+' ms</em></div></header>';
  for(const [text,style] of [[stdout,'stdout'],[err,'stderr'],[!stdout&&!err?w[24]:'','stdout muted']]){
    if(!text)continue;
    const pre=document.createElement('pre');pre.className=style;pre.textContent=text;node.append(pre);
  }
}
async function executeCliCommand(index=cliDesk.active){
  const pane=cliDesk.panes[index],input=pane.input,output=pane.output,w=cliDesk.words;
  if(pane.busy)return;
  const command=input.value.trim();
  if(!/^sandbox(?:\s|$)/i.test(command)||/[\r\n]/.test(command)){
    input.setAttribute("aria-invalid","true");
    input.addEventListener("input",()=>input.removeAttribute("aria-invalid"),{once:true});
    toast(w[14], w[25], true);
    input.focus();return;
  }
  pane.busy=true;cliDesk.ready(pane);
  pane.history.push(command);if(pane.history.length>50)pane.history.shift();
  pane.cursor=pane.history.length;pane.draft='';input.value='sandbox ';
  const startedAt=Date.now(),node=document.createElement('article');
  $('.cli-welcome',output)?.remove();
  node.className='cli-record running';
  node.innerHTML='<header><code><span>$</span> '+escapeHtml(command)+'</code><div><b>'+escapeHtml(w[10])+'</b></div></header><pre class="stdout muted">'+escapeHtml(w[23])+'</pre>';
  output.append(node);output.scrollTop=output.scrollHeight;
  try{
    const result = await hostInvoke("executeCli", { command });
    renderCliResult(node,command,result,startedAt);
    void refreshAll({quiet:true});
  }catch(error){
    renderCliResult(node,command,{exitCode:3,standardError:error.message,durationMs:Date.now()-startedAt},startedAt);
  }finally{
    pane.busy=false;cliDesk.ready(pane);
    if(cliDesk.active===index && document.activeElement===pane.run)input.focus();
    output.scrollTop=output.scrollHeight;
  }
}
function openPalette(){cliDesk.show()}
function closePalette(){cliDesk.hide()}

function wireEvents() {
  $("#settings-surface").addEventListener("change", event => {
    if (event.target.matches(".settings-field select")) $("#settings-surface").dataset.dirty = "true";
  });
  $("#settings-cancel").addEventListener("click", () => {
    delete $("#settings-surface").dataset.dirty;
    renderConsolePreferences();
  });
  $$(".nav-item[data-view]").forEach((button) => button.addEventListener("click", () => setView(button.dataset.view)));

  $("#settings-apply-language").addEventListener("click", () => void applyConsoleSettings());
  $("#refresh-button").addEventListener("click", () => state.view === "resources" ? globalThis.SandboxResourceManagement?.refresh() : refreshAll());
  $("#notification-button").addEventListener("click", () => setView("notifications"));
  $("#retry-wasm").addEventListener("click", () => refreshAll());

  $("#sidebar-toggle").addEventListener("click", toggleSidebar);
  $("#create-button").addEventListener("click", openPrimaryAction);
  $("#drawer-close").addEventListener("click", closeDrawer);
  $("#drawer-cancel").addEventListener("click", closeDrawer);
  $("#drawer-backdrop").addEventListener("click", closeAllDrawers);
  $("#wasm-drawer-close").addEventListener("click", closeWasmDrawer);
  $("#wasm-drawer-cancel").addEventListener("click", closeWasmDrawer);
  $("#wasm-job").addEventListener("click",async()=>{
    if(wasmBusy)return;
    ++wasmRevision;
    checkedWasm=null;
    wasmBusy=true;
    updateWasmRunAvailability();
    const out=$("#wasm-run-output");
    out.setAttribute("data-i18n-lock","");
    out.classList.remove("hidden","error");
    showWasmResult(() => jobLabel(6));
    try {
      const result=await hostInvoke("wasmCheckpointExample");
      if(!result.ok)throw Error(result.error||"WASI_JOB_FAILED");
      const j=parseMaybeJson(result.data);
      if(j.wasi!=="0.3.0"||j.count!==10||j.committed!==10||j.state!==55||!/^[0-9a-f]{64}$/.test(j.checkpoint))throw Error("CHECKPOINT_INVALID");
      showWasmResult(() => ["WASI 0.3.0 · 1 + 2 + … + 10 = "+j.state,
        jobLabel(1)+" "+j.committed+"/"+j.count+" · "+jobLabel(2)+" "+j.resumedAt,
        jobLabel(3)+" "+j.compilation.compiled+" · "+jobLabel(4)+" "+j.compilation.reused,
        "SHA-256 "+j.checkpoint,j.unavailableControls?.length?jobLabel(5)+" · "+j.unavailableControls.join(", "):""].filter(Boolean).join("\n"));
    } catch(e){out.textContent=e.message;out.classList.add("error")}
    finally{wasmBusy=false;updateWasmRunAvailability();out.scrollIntoView({block:"nearest"})}
  });
  $("#wasm-example").addEventListener("click",()=>chooseWasmArtifact(true));
  $("#wasm-browse-button").addEventListener("click", chooseWasmArtifact);
  $("#wasm-inspect-button").addEventListener("click", inspectWasmArtifact);
  $("#wasm-run-button").addEventListener("click", runWasmArtifactFromConsole);
  $("#receipt-drawer-close").addEventListener("click", closeReceiptDrawer);
  $("#receipt-detail-close").addEventListener("click", closeReceiptDrawer);
  $("#receipt-delete-button").addEventListener("click", requestReceiptDeletion);
  $("#receipt-delete-confirm").addEventListener("click", deleteSelectedReceipt);
  $("#wasm-profile").addEventListener("change", () => {
    if ($("#wasm-artifact-path").value.trim()) void inspectWasmArtifact();
  });
  $("#sandbox-form").addEventListener("input", invalidateCreation);
  $("#sandbox-form").addEventListener("submit", event => { event.preventDefault(); void validateManifest(); });
  $("#select-admission").addEventListener("click", chooseAdmission);
  $("#validate-button").addEventListener("click", validateManifest);
  $("#run-button").addEventListener("click", runManifest);
  $("#format-yaml").addEventListener("click", regenerateYaml);
  $("#command-button").addEventListener("click", openPalette);
  // Aurora-style header search filters the selected inventory, without opening CLI.
  const applyHeaderSearch = () => {
    const query = $("#global-search").value;
    const view = $("#header-search-scope").value;
    if (!view) return;
    if (state.view !== view) setView(view);
    $("#global-search").value = query;
    state.query = query; state.page = 1;
    const inventory = globalThis.SandboxOperations?.instances.get(view);
    if (inventory) {
      inventory.page = 1;
      if (inventory.p.mode === 'detail') {
        inventory.p.mode = 'list';
        inventory.persist();
      }
    }
    renderTable();
  };
  const search = $("#global-search");
  search.addEventListener("input", event => { if (!event.isComposing) applyHeaderSearch(); });
  search.addEventListener("compositionend", applyHeaderSearch);
  search.addEventListener("keydown", event => {
    if (event.isComposing) return;
    if (event.key === 'Enter') { event.preventDefault(); applyHeaderSearch(); }
    if (event.key === "Escape" && search.value) {
      event.preventDefault(); event.stopPropagation(); search.value = ""; applyHeaderSearch();
    }
  });
  $("#header-search-scope").addEventListener("change", applyHeaderSearch);
  document.addEventListener("keydown", event => {
    if (event.key === "/"
      && !event.ctrlKey && !event.metaKey && !event.altKey && !event.target.closest("input,textarea,select,[contenteditable=true]")) {
      event.preventDefault(); ($("#global-search").disabled ? $("#header-search-scope") : $("#global-search")).focus();
    }
  });
  $("#palette-input").addEventListener("input", renderPalette);
  $("#cli-close").addEventListener("click", closePalette);
  $$("#table-tabs button").forEach((button) => button.addEventListener("click", () => {
    state.filter = button.dataset.filter;
    state.page = 1;
    $$("#table-tabs button").forEach((item) => item.classList.toggle("active", item === button));
    renderTable();
  }));
  $("#page-previous").addEventListener("click", () => {
    state.page = Math.max(1, state.page - 1);
    renderTable();
  });
  $('#list-page-size').addEventListener('change',event=>{
    const value=Number(event.target.value);if(!VALID_PAGE_SIZES.has(value))return;
    state.pageSize=value;state.page=1;persistConsolePreference(CONSOLE_PREFERENCE_KEYS.pageSize,value);render();
  });
  $("#page-next").addEventListener("click", () => {
    state.page += 1;
    renderTable();
  });
  $$("[data-editor-tab]").forEach((button) => button.addEventListener("click", () => {
    $$("[data-editor-tab]").forEach((item) => item.classList.toggle("active", item === button));
    $$("[data-editor-pane]").forEach((pane) => pane.classList.toggle("hidden", pane.dataset.editorPane !== button.dataset.editorTab));
    if (button.dataset.editorTab === "yaml") regenerateYaml();
  }));
  $$('input[name="network"]').forEach((input) => input.addEventListener("change", () => {
    $$(".policy-choice").forEach((choice) => choice.classList.toggle("selected", $("input", choice).checked));
  }));
  $("#command-palette").addEventListener("click", (event) => {
    const button = event.target.closest("[data-palette-action], [data-palette-command]");
    if (!button) return;
    if (button.dataset.paletteCommand !== undefined) {
      const entries = JSON.parse($("#palette-results").dataset.entries || "[]");
      const entry = entries[Number(button.dataset.paletteCommand)];
      if (entry?.command) insertCliCommand(entry.command);
      return;
    }
    if (state.cliRunning) return;
    const action = button.dataset.paletteAction;
    closePalette();
    if (action === "primary") openPrimaryAction();
    if (action === "refresh") void refreshAll();
  });
  document.addEventListener("keydown", (event) => {
    if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === "k") {
      event.preventDefault();
      openPalette();
    }
    if (event.key === "Escape") {
      closePalette();
      closeAllDrawers();
    }
    if (event.ctrlKey && event.key.toLowerCase() === "l" && !$("#command-palette").classList.contains("hidden")) {
      event.preventDefault();
      resetCliOutput();
    }
  });
}

wireEvents();
applySidebarState(document.documentElement.dataset.sidebar === "collapsed" || matchMedia("(max-width:900px)").matches, { persist: false });
applyPresentationPreferences();
configureAutoRefresh();
render();
refreshAll({ quiet: true });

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
    all('[data-layout-aria]').forEach(e=>e.setAttribute('aria-label',t(e.dataset.layoutAria)));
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
    const editorGroups=mount(form,[{key:'overview',nodes:[sections[0]]},{key:'capacity',nodes:[sections[1]]},{key:'security',nodes:[sections[2]]}],sections[0]);
    form.addEventListener('sandbox-network-editor',()=>editorGroups?.reveal(sections[2]));
    // The existing Visual editor / YAML toggle remains the source of truth.
    const editorTabs=all('[data-editor-tab]');const editorList=editorTabs[0]?.parentElement;
    editorList?.setAttribute('role','tablist');editorList?.setAttribute('aria-label',t('configuration'));
    if(editorList)editorList.dataset.layoutAria='configuration';
    const drawerClose=$('#drawer-close');if(drawerClose){drawerClose.dataset.layoutAria='close';drawerClose.setAttribute('data-i18n-lock','');drawerClose.setAttribute('aria-label',t('close'));}
    function syncEditor(){editorTabs.forEach((b,i)=>{const active=b.classList.contains('active');b.setAttribute('role','tab');b.setAttribute('aria-selected',String(active));b.tabIndex=active?0:-1;b.id='editor-tab-'+i;const p=$(`[data-editor-pane="${b.dataset.editorTab}"]`);p.id='editor-panel-'+i;p.setAttribute('role','tabpanel');p.setAttribute('aria-labelledby',b.id);b.setAttribute('aria-controls',p.id);});}
    editorTabs.forEach((b,i)=>{b.addEventListener('click',syncEditor);b.addEventListener('keydown',e=>{if(!['ArrowLeft','ArrowRight','Home','End'].includes(e.key))return;e.preventDefault();const next=e.key==='Home'?0:e.key==='End'?editorTabs.length-1:(i+1)%editorTabs.length;editorTabs[next].click();editorTabs[next].focus();});});syncEditor();
    // Hidden form controls stay mounted. Validation activates their containing tab.
    $('#sandbox-form').addEventListener('invalid',()=>{if(!$('[data-editor-tab="form"]').classList.contains('active'))$('[data-editor-tab="form"]').click();},true);
  }
})();

// Access settings share the shell footer and the existing authenticated client.
;(() => {
  const stack = false;
  const page = document.getElementById(stack ? 'panel-settings' : 'settings-surface');
  if (!page || page.querySelector('.ac-tabs')) return;
  const labels = {
  "general": [
    "General",
    "일반",
    "一般",
    "常规",
    "Général",
    "Allgemein",
    "General"
  ],
  "ip": [
    "IP access",
    "IP 접근 통제",
    "IP アクセス",
    "IP 访问",
    "Accès IP",
    "IP-Zugriff",
    "Acceso IP"
  ],
  "mfa": [
    "Two-factor authentication",
    "2단계 인증",
    "2 段階認証",
    "双重验证",
    "Double authentification",
    "Zwei-Faktor-Anmeldung",
    "Autenticación en dos pasos"
  ],
  "sessions": [
    "Session & lockout",
    "세션 및 잠금",
    "セッションとロック",
    "会话与锁定",
    "Session et blocage",
    "Sitzung und Sperre",
    "Sesión y bloqueo"
  ],
  "out": [
    "Outbound access",
    "외부 통신 제어",
    "外部通信",
    "出站访问",
    "Accès sortant",
    "Ausgehender Zugriff",
    "Acceso saliente"
  ],
  "local": [
    "Local access",
    "로컬 접근 관리",
    "ローカルアクセス",
    "本地访问",
    "Accès local",
    "Lokaler Zugriff",
    "Acceso local"
  ],
  "read": [
    "Loading access policy…",
    "접근 정책을 불러오는 중…",
    "ポリシーを読み込み中…",
    "正在加载策略…",
    "Chargement de la politique…",
    "Richtlinie wird geladen…",
    "Cargando la política…"
  ],
  "unavailable": [
    "Access policy unavailable. Check the server connection and administrator role.",
    "접근 정책을 열 수 없습니다. 서버 연결과 관리자 역할을 확인하세요.",
    "ポリシーを開けません。接続と管理者権限を確認してください。",
    "无法打开策略。请检查连接和管理员权限。",
    "Politique indisponible. Vérifiez la connexion et le rôle administrateur.",
    "Richtlinie nicht verfügbar. Verbindung und Administratorrolle prüfen.",
    "Política no disponible. Compruebe la conexión y el rol de administrador."
  ],
  "verified": [
    "Changes require a two-factor administrator session.",
    "설정을 바꾸려면 관리자가 2단계 인증으로 로그인해야 합니다.",
    "変更には管理者の 2 段階認証が必要です。",
    "更改需要管理员双重验证。",
    "Les modifications exigent la double authentification administrateur.",
    "Änderungen erfordern eine Administratoranmeldung mit zwei Faktoren.",
    "Los cambios requieren acceso administrativo en dos pasos."
  ],
  "networks": [
    "Allowed IP addresses and subnets",
    "허용할 IP 주소와 대역",
    "許可する IP アドレスとサブネット",
    "允许的 IP 地址和子网",
    "Adresses IP et sous-réseaux autorisés",
    "Zulässige IP-Adressen und Subnetze",
    "Direcciones IP y subredes permitidas"
  ],
  "peer": [
    "Your address on this server",
    "서버에서 확인한 내 주소",
    "サーバーが認識するアドレス",
    "此服务器看到的地址",
    "Votre adresse vue par le serveur",
    "Adresse aus Sicht des Servers",
    "Su dirección en el servidor"
  ],
  "append": [
    "Add my IP",
    "내 IP 추가",
    "自分の IP を追加",
    "添加我的 IP",
    "Ajouter mon IP",
    "Eigene IP hinzufügen",
    "Añadir mi IP"
  ],
  "hint": [
    "One IPv4, IPv6 or CIDR per line, up to 64. An empty list removes IP restrictions for console sign-in and active sessions.",
    "한 줄에 IPv4, IPv6 또는 CIDR을 하나씩 최대 64개까지 입력하세요. 목록을 비우면 콘솔 로그인과 기존 세션의 IP 제한이 해제됩니다.",
    "IPv4、IPv6 または CIDR を 1 行に 1 件、最大 64 件。空欄でログインと既存セッションの IP 制限を解除します。",
    "每行一个 IPv4、IPv6 或 CIDR，最多 64 项。留空将解除登录和现有会话的 IP 限制。",
    "Une IPv4, IPv6 ou un CIDR par ligne, 64 maximum. Une liste vide lève la restriction IP de connexion et des sessions actives.",
    "Je Zeile eine IPv4, IPv6 oder ein CIDR, maximal 64. Eine leere Liste hebt IP-Sperren für Anmeldung und aktive Sitzungen auf.",
    "Una IPv4, IPv6 o CIDR por línea, hasta 64. Una lista vacía elimina el límite de IP para el acceso y las sesiones activas."
  ],
  "unknown": [
    "Unverified address",
    "확인되지 않은 주소",
    "未確認のアドレス",
    "地址未验证",
    "Adresse non vérifiée",
    "Unbestätigte Adresse",
    "Dirección sin verificar"
  ],
  "required": [
    "Require a second factor for",
    "추가 인증 필수 대상",
    "追加認証の対象",
    "要求双重验证的范围",
    "Second facteur requis pour",
    "Zweiter Faktor für",
    "Exigir segundo factor para"
  ],
  "admins": [
    "Administrators",
    "관리자",
    "管理者",
    "管理员",
    "Administrateurs",
    "Administratoren",
    "Administradores"
  ],
  "all": [
    "All users",
    "모든 사용자",
    "すべてのユーザー",
    "所有用户",
    "Tous les utilisateurs",
    "Alle Benutzer",
    "Todos los usuarios"
  ],
  "optional": [
    "Optional",
    "선택 사항",
    "任意",
    "可选",
    "Facultatif",
    "Optional",
    "Opcional"
  ],
  "factor": [
    "Local users register an authenticator at sign-in. Enrolled users still need a code. Keep recovery codes offline.",
    "로컬 사용자는 로그인할 때 인증 앱을 등록합니다. 등록한 사용자는 계속 인증 코드가 필요합니다. 복구 코드는 오프라인에 보관하세요.",
    "ローカルユーザーはログイン時に認証アプリを登録します。登録後はコードが必要です。復旧コードはオフラインで保管してください。",
    "本地用户在登录时注册验证器。已注册用户仍需验证码。请离线保存恢复码。",
    "Les utilisateurs locaux enregistrent une application à la connexion. Le code reste obligatoire après inscription. Conservez les codes de secours hors ligne.",
    "Lokale Benutzer registrieren beim Anmelden eine App. Danach bleibt ein Code erforderlich. Wiederherstellungscodes offline aufbewahren.",
    "Los usuarios locales registran una aplicación al iniciar sesión. El código seguirá siendo obligatorio. Guarde los códigos de recuperación sin conexión."
  ],
  "sessionTtlSeconds": [
    "Session lifetime (s)",
    "세션 유효 시간(초)",
    "セッション有効期間（秒）",
    "会话时长（秒）",
    "Durée de session (s)",
    "Sitzungsdauer (s)",
    "Duración de sesión (s)"
  ],
  "idleTimeoutSeconds": [
    "Idle timeout (s)",
    "미사용 만료 시간(초)",
    "無操作タイムアウト（秒）",
    "空闲超时（秒）",
    "Délai d’inactivité (s)",
    "Inaktivitätslimit (s)",
    "Tiempo de inactividad (s)"
  ],
  "maxFailedAttempts": [
    "Failed attempts before lockout",
    "잠금 기준 실패 횟수",
    "ロックまでの失敗回数",
    "锁定前失败次数",
    "Échecs avant blocage",
    "Fehlversuche bis zur Sperre",
    "Intentos fallidos hasta el bloqueo"
  ],
  "lockoutSeconds": [
    "Lockout duration (s)",
    "잠금 유지 시간(초)",
    "ロック期間（秒）",
    "锁定时长（秒）",
    "Durée du blocage (s)",
    "Sperrdauer (s)",
    "Duración del bloqueo (s)"
  ],
  "timing": [
    "Lifetime applies to new sessions. Idle timeout also applies to active sessions and cannot exceed the lifetime.",
    "유효 시간은 새 세션에 적용됩니다. 미사용 만료 시간은 기존 세션에도 적용되며 유효 시간을 넘을 수 없습니다.",
    "有効期間は新規セッションに適用されます。無操作時間は既存セッションにも適用され、有効期間以下にします。",
    "时长适用于新会话。空闲超时也适用于现有会话，不能超过会话时长。",
    "La durée concerne les nouvelles sessions. Le délai d’inactivité concerne aussi les sessions actuelles et ne peut dépasser cette durée.",
    "Die Dauer gilt für neue Sitzungen. Das Inaktivitätslimit betrifft auch aktive Sitzungen und darf die Dauer nicht überschreiten.",
    "La duración rige para sesiones nuevas. La inactividad también afecta a las activas y no puede superar la duración."
  ],
  "apply": [
    "Save policy",
    "정책 저장",
    "ポリシーを保存",
    "保存策略",
    "Enregistrer",
    "Speichern",
    "Guardar política"
  ],
  "cancel": [
    "Cancel",
    "취소",
    "キャンセル",
    "取消",
    "Annuler",
    "Abbrechen",
    "Cancelar"
  ],
  "saved": [
    "Policy saved",
    "정책을 저장했습니다",
    "保存しました",
    "策略已保存",
    "Politique enregistrée",
    "Richtlinie gespeichert",
    "Política guardada"
  ],
  "reload": [
    "Reload",
    "다시 불러오기",
    "再読み込み",
    "重新加载",
    "Recharger",
    "Neu laden",
    "Volver a cargar"
  ],
  "invalid": [
    "Check the field values. No changes were saved.",
    "입력값을 확인하세요. 변경 사항은 저장되지 않았습니다.",
    "入力内容を確認してください。変更は保存されませんでした。",
    "请检查输入。未保存更改。",
    "Vérifiez les valeurs. Aucun changement enregistré.",
    "Eingaben prüfen. Keine Änderungen gespeichert.",
    "Revise los valores. No se guardaron los cambios."
  ],
  "conflict": [
    "The policy changed. Reload before editing.",
    "정책이 변경됐습니다. 다시 불러온 후 편집하세요.",
    "変更されたため再読み込みしてください。",
    "策略已更改。请重新加载。",
    "Politique modifiée. Rechargez avant de modifier.",
    "Richtlinie geändert. Vor Bearbeitung neu laden.",
    "La política ha cambiado. Vuelva a cargarla."
  ],
  "lock": [
    "Include your verified address to keep access.",
    "접근 권한을 유지하려면 확인된 내 주소를 포함하세요.",
    "確認済みの自分のアドレスを含めてください。",
    "请包含您已验证的地址以保留访问权限。",
    "Incluez votre adresse vérifiée pour conserver l’accès.",
    "Bestätigte eigene Adresse einschließen, um Zugriff zu behalten.",
    "Incluya su dirección verificada para conservar el acceso."
  ],
  "unsaved": [
    "Save or cancel changes before leaving.",
    "변경 사항을 저장하거나 취소한 후 이동하세요.",
    "移動前に保存またはキャンセルしてください。",
    "离开前请保存或取消。",
    "Enregistrez ou annulez avant de quitter.",
    "Vor dem Wechsel speichern oder abbrechen.",
    "Guarde o cancele antes de salir."
  ],
  "os": [
    "Local access uses operating system accounts. Configure sign-in and a second factor in the operating system.",
    "PC 운영체제 계정으로 접근합니다. 로그인과 2단계 인증은 운영체제에서 설정하세요.",
    "ローカルアクセスは OS アカウントを使用します。ログインと追加認証は OS 側で設定します。",
    "本地访问使用操作系统帐户。请在操作系统中配置登录和双重验证。",
    "Les comptes locaux dépendent du système. Configurez la connexion et le second facteur dans le système.",
    "Lokaler Zugriff über Betriebssystemkonten. Anmeldung und zweiten Faktor im Betriebssystem einrichten.",
    "Acceso con cuentas del sistema. Configure el inicio de sesión y el segundo factor en el sistema operativo."
  ],
  "dest": [
    "Allowed destinations",
    "허용할 목적지",
    "許可する宛先",
    "允许的目标",
    "Destinations autorisées",
    "Zulässige Ziele",
    "Destinos permitidos"
  ],
  "draft": [
    "One domain and TCP port per line. Apply only to a new container draft. Network access stays blocked by default.",
    "한 줄에 도메인과 TCP 포트를 하나씩 입력하세요. 새 컨테이너 초안에만 적용됩니다. 기본 통신 정책은 차단입니다.",
    "1 行にドメインと TCP ポートを 1 件。新規コンテナの下書きのみに適用します。既定は通信拒否です。",
    "每行一个域名和 TCP 端口。仅应用到新容器草稿。网络默认阻止。",
    "Un domaine et port TCP par ligne. Limité au brouillon du nouveau conteneur. Réseau bloqué par défaut.",
    "Eine Domain und TCP-Port pro Zeile. Nur für den neuen Containerentwurf. Netzwerk standardmäßig gesperrt.",
    "Un dominio y puerto TCP por línea. Solo para el borrador de un contenedor nuevo. Red bloqueada por defecto."
  ],
  "use": [
    "Use in container draft",
    "컨테이너 초안에 적용",
    "下書きに適用",
    "应用到容器草稿",
    "Appliquer au brouillon",
    "Für Containerentwurf nutzen",
    "Aplicar al borrador"
  ],
  "existing": [
    "An existing draft needs review.",
    "기존 초안을 먼저 확인하세요.",
    "既存の下書きを確認してください。",
    "请先检查现有草稿。",
    "Vérifiez le brouillon existant.",
    "Vorhandenen Entwurf prüfen.",
    "Revise el borrador existente."
  ],
  "check": [
    "Check enforcement",
    "적용 상태 확인",
    "適用状態を確認",
    "检查执行状态",
    "Vérifier l’application",
    "Durchsetzung prüfen",
    "Verificar aplicación"
  ],
  "resources": [
    "Account permissions",
    "계정 권한",
    "アカウント権限",
    "帐户权限",
    "Droits des comptes",
    "Kontoberechtigungen",
    "Permisos de cuenta"
  ],
  "secrets": [
    "Secrets vault",
    "보안 저장소",
    "シークレット保管庫",
    "机密保管库",
    "Coffre de secrets",
    "Geheimnisspeicher",
    "Bóveda de secretos"
  ],
  "net": [
    "Networks",
    "네트워크",
    "ネットワーク",
    "网络",
    "Réseaux",
    "Netzwerke",
    "Redes"
  ],
  "policy": [
    "Policy & security",
    "정책 및 보안",
    "ポリシーとセキュリティ",
    "策略与安全",
    "Politique et sécurité",
    "Richtlinien und Sicherheit",
    "Política y seguridad"
  ],
  "ready": [
    "Enforcement available",
    "통신 제어 사용 가능",
    "制御可能",
    "可执行",
    "Contrôle disponible",
    "Durchsetzung verfügbar",
    "Control disponible"
  ],
  "pending": [
    "Enforcement not verified",
    "통신 제어 미확인",
    "制御未確認",
    "未验证执行状态",
    "Contrôle non vérifié",
    "Durchsetzung nicht bestätigt",
    "Control sin verificar"
  ]
};
  const text = key => {
    const index = ['en','ko','ja','zh','fr','de','es'].indexOf(document.documentElement.lang.split('-')[0]);
    return labels[key][index] || labels[key][0];
  };
  function element(tag, cls, value) {
    const n = document.createElement(tag);
    if (cls) n.className = cls;
    if (value !== undefined) n.textContent = value;
    n.setAttribute('data-i18n-lock', '');
    return n;
  }
  function button(label, fn, cls = 'ac-button') {
    const b = element('button', cls, text(label));
    b.type = 'button';
    b.onclick = fn;
    return b;
  }
  const tabs = element('div','ac-tabs');
  const pane = element('section','ac-pane');
  const actions = element('div','ac-actions');
  const note = element('p','ac-note');
  note.setAttribute('role','status');
  const sections = stack ? ['general','ip','mfa','sessions'] : ['general','out','local'];
  const anchor = page.querySelector('.settings-heading');
  if (anchor) anchor.after(tabs); else page.prepend(tabs);
  tabs.after(pane);
  const mount = () => {
    const footer = page.querySelector('.native-page-action-footer') || page;
    if (actions.parentElement !== footer) footer.append(actions);
  };
  mount();
  document.addEventListener('DOMContentLoaded',mount,{once:true});
  let active = 'general', dirty = false, writing = false, revision = 0;
  let current = null, draft = null;
  const route = '/v1/identity/console-security';
  const inform = (key='',error=false) => {
    note.textContent = key ? text(key) : '';
    note.classList.toggle('ac-error',error);
  };
  function controls() {
    const save = actions.querySelector('.ac-primary');
    if (save) save.disabled = writing || !dirty || (stack && (!current?.verified || draft?.mfa==='optional'));
    for (const b of actions.querySelectorAll('button:not(.ac-primary)')) b.disabled = writing;
  }
  function change(key, value) {
    draft[key] = value;
    dirty = JSON.stringify(draft) !== JSON.stringify(current);
    inform(); controls();
  }
  function strip() {
    tabs.replaceChildren();
    for (const key of sections) {
      const b = button(key,()=>open(key),'ac-tab');
      b.dataset.access = key;
      b.setAttribute('aria-pressed',String(active===key));
      tabs.append(b);
    }
    page.dataset.access = active;
    actions.hidden = pane.hidden = active === 'general';
    actions.replaceChildren();
    pane.replaceChildren();
    inform();
  }
  function open(key, reset=false) {
    if (!sections.includes(key) || writing) return;
    if (dirty && !reset) { inform('unsaved',true); return; }
    active = key; current = draft = null; dirty = false;
    page.scrollTop = 0; mount(); strip();
    const ticket = ++revision;
    if (active==='general') return;
    if (stack) loadPolicy(ticket);
    else {
      current = {addresses:''}; draft = {...current}; draw();
    }
  }
  function renderFailure(key) {
    strip();
    inform(key,true);
    pane.append(note,button('reload',()=>open(active,true)));
  }
  const loadPolicy = null, savePolicy = null;
  function useDraft() {
    const entries = draft.addresses.split(/\r?\n/).map(line=>line.trim()).filter(Boolean);
    if (!entries.length || entries.length>64 || entries.some(line=>{
      const [domain,port,...extra]=line.split(':');
      return extra.length || domain.length>253 ||
        !/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i.test(domain) ||
        !/^[1-9]\d{0,4}$/.test(port||'') || Number(port)>65535;
    })) return inform('invalid',true);
    const field=document.getElementById('network-destinations');
    const bridge=document.querySelector('input[name="network"][value="bridge"]');
    if (!field || !bridge || bridge.disabled || field.value.trim() ||
        document.querySelector('[data-editor-tab="yaml"].active')) return inform('existing',true);
    dirty=false;
    setView('workloads'); openDrawer();
    bridge.click(); field.value=[...new Set(entries)].join('\n');
    field.dispatchEvent(new Event('input',{bubbles:true}));
    field.dispatchEvent(new Event('sandbox-network-editor',{bubbles:true}));
    field.focus(); field.scrollIntoView({block:'center'});
    open('general',true);
  }
  function draw() {
    strip();
    const group = element('div','ac-group');
    const body = element('div','ac-body');
    const head = element('div','ac-head');
    const img = element('img','ui-icon');
    img.src='./assets/icons/'+({ip:'organization',mfa:'key',sessions:'audit',out:'link',local:'shield'})[active]+'.svg';
    img.alt='';
    head.append(img,element('h2','',text(active)));
    const info=element('div','ac-info');
    info.append(head,element('p','',text(({ip:'hint',mfa:'factor',sessions:'timing',out:'draft',local:'os'})[active])));
    group.append(info,body); pane.append(group);
    function field(name,input) {
      const label=element('label','ac-field');
      label.append(element('span','',text(name)),input);body.append(label);
    }
    if(active==='ip' || active==='out') {
      const ip=active==='ip';
      const area=element('textarea');
      area.maxLength=ip?3400:8192; area.rows=6; area.spellcheck=false;
      area.placeholder=ip?'192.0.2.0/24\n2001:db8::/48':'api.example.com:443';
      area.value=ip?draft.networks.join('\n'):draft.addresses;
      area.oninput=()=>ip?change('networks',area.value.split(/\r?\n/).map(v=>v.trim()).filter(Boolean)):change('addresses',area.value);
      field(ip?'networks':'dest',area);
      const row=element('div','ac-row');
      if(ip) {
        row.append(element('span','',text('peer')),element('code','',current.peer||text('unknown')));
        if(current.peer) row.append(button('append',()=>{
          if(!draft.networks.includes(current.peer)) {
            area.value=[...draft.networks,current.peer].join('\n');area.oninput();
          }
          area.focus();
        }));
      } else {
        row.append(element('span','',text(state.runtimeReady&&state.doctor?.egressEnforcer?.ok?'ready':'pending')));
        row.append(button('check',()=>setView('policy')),button('net',()=>setView('networks')));
      }
      body.append(row);
    } else if (active==='mfa') {
      const select=element('select');
      for(const key of ['optional','admins','all']) {
        if(key==='optional' && current.mfa!=='optional') continue;
        const opt=element('option','',text(key));opt.value=key;opt.disabled=key==='optional';select.append(opt);
      }
      select.value=draft.mfa; select.onchange=()=>change('mfa',select.value);field('required',select);
    } else if(active==='sessions') {
      body.classList.add('ac-fields');
      for(const [name,min,max] of [['sessionTtlSeconds',300,86400],['idleTimeoutSeconds',60,86400],['maxFailedAttempts',3,20],['lockoutSeconds',60,86400]]) {
        const input=element('input');input.type='number';input.min=min;input.max=max;
        input.step=1;input.required=true;input.value=draft[name];input.oninput=()=>change(name,input.valueAsNumber);
        field(name,input); input.after(element('small','',min+' – '+max));
      }
    } else {
      const row=element('div','ac-row');
      for(const key of ['policy','resources','secrets'])row.append(button(key,()=>setView(key)));
      body.append(row);
    }
    if(stack && !current.verified) { body.inert=true;inform('verified',true); }
    actions.append(note);
    if(active!=='local') {
      actions.append(button('cancel',()=>open(active,true)),button(stack?'apply':'use',stack?savePolicy:useDraft,'ac-button ac-primary'));
      controls();
    }
  }
  globalThis.ConsoleAccessPages={open,text,items:sections.slice(1)};
  new MutationObserver(()=>{
    if(!page.getClientRects().length && active!=='general' && !writing && !dirty) open('general',true);
  }).observe(page,{attributes:true,attributeFilter:['class','hidden']});
  new MutationObserver(()=>{if(draft)draw();else if(!writing)open(active,true);})
    .observe(document.documentElement,{attributes:true,attributeFilter:['lang']});
  window.addEventListener('beforeunload',e=>{if(dirty||writing){e.preventDefault();e.returnValue='';}});
  strip();
})();
