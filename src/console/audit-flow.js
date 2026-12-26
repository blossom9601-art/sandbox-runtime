/* Guided audit UI. All displayed findings come from a fresh native report. */
(() => {
  const locales = ['en-US','ko-KR','ja-JP','zh-CN','fr-FR','de-DE','es-ES'];
  const copy = {
    title:['Run audit','감사 실행','監査を実行','运行审计','Lancer un audit','Audit ausführen','Ejecutar auditoría'],
    scope:['1 · Choose scope','1 · 범위 선택','1 · 範囲を選択','1 · 选择范围','1 · Choisir le périmètre','1 · Umfang wählen','1 · Elegir alcance'],
    review:['2 · Review','2 · 확인','2 · 確認','2 · 确认','2 · Vérifier','2 · Prüfen','2 · Revisar'],
    results:['3 · Results','3 · 결과','3 · 結果','3 · 结果','3 · Résultats','3 · Ergebnisse','3 · Resultados'],
    choose:['What would you like to check?','어떤 항목을 점검할까요?','何を確認しますか？','您要检查哪些项目？','Que souhaitez-vous vérifier ?','Was möchten Sie prüfen?','¿Qué desea comprobar?'],
    runtime:['Execution engines','실행 엔진','実行エンジン','执行引擎','Moteurs d’exécution','Ausführungs-Engines','Motores de ejecución'],
    protection:['Host and network protection','호스트·네트워크 보호','ホストとネットワークの保護','主机与网络保护','Protection de l’hôte et du réseau','Host- und Netzwerkschutz','Protección del host y la red'],
    vault:['Secret storage','비밀번호·인증키 저장소','シークレットストレージ','机密存储','Stockage des secrets','Geheimnisspeicher','Almacén de secretos'],
    native:['Native container engine','네이티브 컨테이너 엔진','ネイティブコンテナエンジン','原生容器引擎','Moteur de conteneurs natif','Native Container-Engine','Motor de contenedores nativo'],
    wasm:['WebAssembly worker','WebAssembly 실행기','WebAssembly ワーカー','WebAssembly 工作进程','Worker WebAssembly','WebAssembly-Worker','Worker WebAssembly'],
    egress:['Outbound enforcement','외부 연결 통제','送信通信の制御','出站控制','Contrôle des connexions sortantes','Ausgehende Verbindungen','Control de conexiones salientes'],
    host:['Windows native backend','Windows 네이티브 백엔드','Windows ネイティブバックエンド','Windows 原生后端','Backend natif Windows','Nativer Windows-Backend','Backend nativo de Windows'],
    effect:['Checks readiness on this computer. App settings and permissions stay unchanged.','이 컴퓨터의 준비 상태를 점검합니다. 앱 설정과 권한은 변경하지 않습니다.','このコンピューターの準備状態を確認します。アプリ設定と権限は変更しません。','检查本机就绪状态，不更改应用设置或权限。','Vérifie cet ordinateur sans modifier les paramètres ni les droits des applications.','Prüft diesen Computer ohne Änderungen an App-Einstellungen oder Berechtigungen.','Comprueba este equipo sin cambiar ajustes ni permisos de las apps.'],
    limits:['The diagnostic collects all readiness probes; only your selected groups are shown. This is not a workload isolation or penetration test.','진단은 전체 준비 상태를 수집하고 선택한 항목만 표시합니다. 실행 중인 앱의 격리 검사나 침투 테스트는 아닙니다.','診断は全項目を収集し、選択したグループのみ表示します。実行中アプリの分離検証や侵入テストではありません。','诊断收集全部就绪信息，仅显示所选分组。这不是工作负载隔离或渗透测试。','Le diagnostic collecte tous les contrôles mais affiche les groupes choisis. Il ne teste pas l’isolation des applications ni les intrusions.','Die Diagnose erfasst alle Prüfungen und zeigt gewählte Gruppen. Kein Isolationstest laufender Apps oder Penetrationstest.','El diagnóstico recopila todas las comprobaciones y muestra los grupos elegidos. No prueba el aislamiento ni realiza pruebas de penetración.'],
    next:['Continue','계속','続行','继续','Continuer','Weiter','Continuar'],
    back:['Back','뒤로','戻る','返回','Retour','Zurück','Volver'],
    close:['Close','닫기','閉じる','关闭','Fermer','Schließen','Cerrar'],
    busy:['Checking this computer…','이 컴퓨터를 점검하는 중…','このコンピューターを確認中…','正在检查此计算机…','Vérification de cet ordinateur…','Dieser Computer wird geprüft…','Comprobando este equipo…'],
    confirmed:['Readiness confirmed','준비 상태 확인됨','準備完了を確認','已确认就绪','Préparation confirmée','Bereitschaft bestätigt','Disponibilidad confirmada'],
    attention:['Needs attention','확인 필요','確認が必要','需要关注','À vérifier','Prüfung erforderlich','Requiere atención'],
    unknown:['Not reported','확인 불가','報告なし','未报告','Non signalé','Nicht gemeldet','No informado'],
    resultTab:['Findings','점검 결과','確認結果','检查结果','Constats','Befunde','Hallazgos'],
    technical:['Technical details','기술 정보','技術情報','技术详情','Détails techniques','Technische Details','Detalles técnicos'],
    done:['Audit completed','감사 완료','監査完了','审计完成','Audit terminé','Audit abgeschlossen','Auditoría completada'],
    unavailable:['Open the installed console to run this audit. The browser preview cannot check this computer.','설치된 콘솔에서 실행하세요. 브라우저 미리보기에서는 이 컴퓨터를 점검할 수 없습니다.','インストール済みコンソールで実行してください。ブラウザープレビューでは確認できません。','请在已安装的控制台中运行，浏览器预览无法检查此计算机。','Ouvrez la console installée. L’aperçu navigateur ne peut pas vérifier cet ordinateur.','Installierte Konsole öffnen. Die Browservorschau kann diesen Computer nicht prüfen.','Abra la consola instalada. La vista previa no puede comprobar este equipo.'],
    failed:['The audit could not finish. No readiness conclusion is available. Check the runtime connection and retry.','감사를 완료하지 못해 준비 상태를 판단할 수 없습니다. 런타임 연결을 확인한 뒤 다시 시도하세요.','監査を完了できず、準備状態は不明です。接続を確認して再試行してください。','审计未完成，无法判断就绪状态。请检查运行时连接后重试。','Audit incomplet, état inconnu. Vérifiez la connexion au runtime puis réessayez.','Audit nicht abgeschlossen, Bereitschaft unbekannt. Runtime-Verbindung prüfen und erneut versuchen.','No se completó la auditoría. Estado desconocido. Compruebe la conexión y reintente.'],
    retry:['Try again','다시 시도','再試行','重试','Réessayer','Erneut versuchen','Reintentar'],
    followup:['Review runtime setup before using this capability.','이 기능을 사용하기 전에 런타임 구성을 확인하세요.','使用前にランタイム設定を確認してください。','使用此功能前请检查运行时配置。','Vérifiez la configuration du runtime avant utilisation.','Runtime-Konfiguration vor Nutzung prüfen.','Revise la configuración del runtime antes de usarla.'],
    missing:['This diagnostic provides no evidence for this control. Use the runtime’s supported verification procedure.','진단이 이 통제 항목의 근거를 제공하지 않았습니다. 런타임에서 지원하는 검증 절차를 확인하세요.','この制御の根拠はありません。ランタイムの検証手順を確認してください。','诊断未提供此控制项的证据，请使用运行时支持的验证流程。','Aucune preuve pour ce contrôle. Consultez la procédure de vérification du runtime.','Kein Nachweis für diese Kontrolle. Unterstütztes Prüfverfahren des Runtimes verwenden.','Sin evidencia para este control. Use el procedimiento de verificación del runtime.'],
  };
  Object.assign(copy, {"checks": ["Run checks", "검사 실행", "チェックを実行", "运行检查", "Lancer les contrôles", "Prüfungen ausführen", "Ejecutar comprobaciones"], "checkDone": ["Checks completed", "검사 완료", "チェック完了", "检查完成", "Contrôles terminés", "Prüfungen abgeschlossen", "Comprobaciones completadas"], "checkLimits": ["Checks native engine and Wasmtime readiness. This does not test network isolation or workload recovery. Both engines are probed; selected results are displayed.", "네이티브 엔진과 Wasmtime 준비 상태를 점검합니다. 네트워크 격리나 앱 복구 검사는 아닙니다. 두 엔진을 점검하고 선택한 결과를 표시합니다.", "ネイティブエンジンと Wasmtime の準備状態を確認します。ネットワーク分離やアプリ復旧のテストではありません。両方を確認し選択した結果を表示します。", "检查原生引擎和 Wasmtime 就绪状态，不测试网络隔离或应用恢复。检查两个引擎，仅显示所选结果。", "Vérifie les moteurs natif et Wasmtime, sans tester l’isolation réseau ni la reprise. Affiche les résultats choisis.", "Prüft native Engine und Wasmtime, nicht Netzwerkisolation oder Wiederherstellung. Zeigt ausgewählte Ergebnisse.", "Comprueba el motor nativo y Wasmtime, no el aislamiento ni la recuperación. Muestra los resultados elegidos."], "details": ["Details", "상세 정보", "詳細", "详情", "Détails", "Details", "Detalles"], "overview": ["Overview", "개요", "概要", "概览", "Aperçu", "Übersicht", "Resumen"], "actions": ["Actions", "작업", "操作", "操作", "Actions", "Aktionen", "Acciones"], "recheck": ["Check again", "다시 점검", "再確認", "重新检查", "Revérifier", "Erneut prüfen", "Comprobar de nuevo"], "readonly": ["This is a built-in control or diagnostic, not a saved policy. Its status comes from runtime evidence and cannot be edited or deleted. Run a fresh check after correcting the underlying setup.", "저장된 사용자 정책이 아닌 내장 통제·진단 항목입니다. 상태는 런타임 근거로 결정되므로 직접 변경하거나 삭제할 수 없습니다. 실제 구성을 수정한 뒤 다시 점검하세요.", "保存されたポリシーではなく組み込みの制御・診断です。状態は実行時の根拠で決まり、編集や削除はできません。構成を修正して再確認してください。", "这是内置控制或诊断，不是已保存的策略。状态由运行时证据决定，不能编辑或删除。修正配置后重新检查。", "Contrôle ou diagnostic intégré, pas une politique enregistrée. Son état dépend des preuves et ne peut être modifié ni supprimé. Corrigez la configuration puis revérifiez.", "Integrierte Kontrolle oder Diagnose, keine gespeicherte Richtlinie. Der Status folgt Nachweisen und kann nicht bearbeitet oder gelöscht werden. Konfiguration korrigieren und erneut prüfen.", "Control o diagnóstico integrado, no una política guardada. Su estado depende de evidencias y no se puede editar ni eliminar. Corrija la configuración y vuelva a comprobar."], "nnp": ["No new privileges", "권한 상승 차단", "権限昇格の禁止", "禁止权限提升", "Aucune élévation de privilèges", "Keine neuen Privilegien", "Sin nuevos privilegios"], "rootfs": ["Read-only root", "읽기 전용 루트", "読み取り専用ルート", "只读根目录", "Racine en lecture seule", "Schreibgeschütztes Root-Dateisystem", "Raíz de solo lectura"], "unmeasured": ["Not measured", "측정되지 않음", "未測定", "未测量", "Non mesuré", "Nicht gemessen", "Sin medir"], "observed": ["Last checked", "최근 점검", "最終確認", "上次检查", "Dernier contrôle", "Zuletzt geprüft", "Última comprobación"], "notRun": ["Not checked in this session", "현재 세션에서 점검하지 않음", "このセッションでは未確認", "本次会话尚未检查", "Non vérifié dans cette session", "In dieser Sitzung nicht geprüft", "Sin comprobar en esta sesión"], "noDirectCheck": ["This control requires per-app configuration and execution evidence. The readiness diagnostic cannot verify it.", "이 통제는 앱별 설정과 실행 근거가 필요합니다. 준비 상태 진단으로는 검증할 수 없습니다.", "アプリごとの設定と実行根拠が必要です。準備状態診断では検証できません。", "此控制需要应用配置和执行证据，就绪诊断无法验证。", "Ce contrôle nécessite la configuration et les preuves de chaque application. Le diagnostic de préparation ne le vérifie pas.", "Benötigt App-Konfiguration und Ausführungsnachweise. Die Bereitschaftsdiagnose kann dies nicht prüfen.", "Requiere configuración y evidencias de cada app. El diagnóstico de disponibilidad no lo verifica."]});
  const t = key => copy[key]?.[Math.max(0, locales.indexOf(getInterfaceLocale()))] || copy[key]?.[0] || '';
  const e = escapeHtml;
  const model = globalThis.SandboxAuditModel;
  const runners = {audit:model.createRunner(hostInvoke,()=>state.usingHost),conformance:model.createRunner(hostInvoke,()=>state.usingHost,'conformance')};
  let mode='audit'; const latest={audit:null,conformance:null};
  const groups=()=>mode==='conformance'?['native','wasm']:model.groups;
  const title=()=>t(mode==='conformance'?'checks':'title');
  const limits=()=>t(mode==='conformance'?'checkLimits':'limits');
  const dialog = document.createElement('dialog');
  dialog.id = 'policy-audit-dialog'; dialog.className = 'resource-create-dialog policy-audit-dialog diagnostic-drawer';
  dialog.setAttribute('data-i18n-lock',''); dialog.setAttribute('aria-labelledby','policy-audit-title');
  document.body.append(dialog);
  let step=0, busy=false, report=null, error='', tab='findings', previousFocus, renderOpenDialog=draw;
  let selected = [...model.groups];
  const save = () => { try {sessionStorage.setItem(`sandbox.${mode}-scope`,JSON.stringify(selected));} catch {} };
  function close(){ if(!busy){dialog.close();previousFocus?.focus();} }
  dialog.addEventListener('cancel', event=>{event.preventDefault();close();});
  function draw(focus=false){
    dialog.innerHTML=`<header><h2 id="policy-audit-title">${e(title())}</h2></header>
      <ol class="resource-steps">${['scope','review','results'].map((key,i)=>`<li ${i===step?'aria-current="step"':''}>${e(t(key))}</li>`).join('')}</ol>
      <div class="resource-create-body">
      ${step===0?`<fieldset><legend>${e(t('choose'))}</legend>${groups().map(key=>`<label class="audit-scope"><input type="checkbox" value="${key}" ${selected.includes(key)?'checked':''}><span>${e(t(key))}</span></label>`).join('')}</fieldset>`:''}
      ${step===1?`<ul class="audit-review">${selected.map(key=>`<li>${e(t(key))}</li>`).join('')}</ul><p>${e(t('effect'))}</p><p class="audit-limits">${e(limits())}</p>`:''}
      ${step===2?`<div class="layout-tablist" role="tablist" aria-label="${e(t('results'))}">${['findings','technical'].map((key,i)=>`<button id="audit-tab-${key}" type="button" role="tab" aria-selected="${tab===key}" aria-controls="audit-panel-${key}" tabindex="${tab===key?'0':'-1'}" data-tab="${key}">${e(t(i?'technical':'resultTab'))}</button>`).join('')}</div>
        <section role="tabpanel" tabindex="0" id="audit-panel-findings" aria-labelledby="audit-tab-findings" ${tab!=='findings'?'hidden':''}>${report.rows.map(row=>`<article class="audit-finding"><div><strong>${e(t(row.id))}</strong><span class="audit-status ${row.status}">${e(t(row.status))}</span></div>${row.status!=='confirmed'?`<p>${e(t(row.status==='unknown'?'missing':'followup'))}</p>`:''}</article>`).join('')}</section>
        <section role="tabpanel" tabindex="0" id="audit-panel-technical" aria-labelledby="audit-tab-technical" ${tab!=='technical'?'hidden':''}><p>${e(limits())}</p><p><time datetime="${report.completedAt}">${e(new Date(report.completedAt).toLocaleString(getInterfaceLocale()))}</time></p><code>${e(report.schema)}</code><dl class="audit-evidence">${report.rows.map(row=>`<dt>${e(row.source)}</dt><dd>${e(t(row.status))}</dd>`).join('')}</dl></section>`:''}
      <p role="status" aria-live="polite" id="audit-status">${e(t(busy?'busy':error?'failed':step===2?(mode==='conformance'?'checkDone':'done'):''))}</p>
      ${error?`<p class="audit-error-code">${e(error)}</p>`:''}
      ${!state.usingHost?`<p>${e(t('unavailable'))}</p>`:''}
      </div><footer><button type="button" class="button secondary" id="audit-close" ${busy?'disabled':''}>${e(t('close'))}</button><div>
      ${step===1?`<button type="button" class="button secondary" id="audit-back" ${busy?'disabled':''}>${e(t('back'))}</button>`:''}
      ${step<2?`<button type="button" class="button primary" id="audit-next" ${busy||!selected.length||!state.usingHost?'disabled':''}>${e(t(step===0?'next':error?'retry':mode==='conformance'?'checks':'title'))}</button>`:''}</div></footer>`;
    dialog.querySelector('#audit-close').onclick=close;
    dialog.querySelectorAll('input[type="checkbox"]').forEach(input=>input.onchange=()=>{
      selected=[...dialog.querySelectorAll('input:checked')].map(input=>input.value);save();
      dialog.querySelector('#audit-next').disabled=!selected.length||!state.usingHost;
    });
    dialog.querySelector('#audit-back')?.addEventListener('click',()=>{step=0;error='';draw(true);});
    dialog.querySelector('#audit-next')?.addEventListener('click',async()=>{
      if(busy||!selected.length||!state.usingHost)return;
      if(step===0){step=1;draw(true);return;}
      busy=true;error='';draw();
      try {report=await runners[mode](selected); latest[mode]=report;step=2;tab='findings';renderTable();renderMetrics();}
      catch(failure){error=/^AUDIT_[A-Z_]+$/.test(failure.message)?failure.message:'AUDIT_CONNECTION_FAILED';}
      finally {busy=false;draw(true);}
    });
    dialog.querySelectorAll('[role="tab"]').forEach(button=>{
      button.onclick=()=>{tab=button.dataset.tab;draw();dialog.querySelector(`#audit-tab-${tab}`).focus();};
      button.onkeydown=event=>{if(['ArrowLeft','ArrowRight','Home','End'].includes(event.key)){event.preventDefault();tab=event.key==='Home'?'findings':event.key==='End'?'technical':tab==='findings'?'technical':'findings';draw();dialog.querySelector(`#audit-tab-${tab}`).focus();}};
    });
    if(focus)dialog.querySelector(step===2?'[role="tab"][aria-selected="true"]':step===0?'input':'#audit-next')?.focus();
  }

  function open(kind='audit',scope){
    if(busy)return; if(dialog.open)dialog.close();else previousFocus=document.activeElement;
    mode=kind==='conformance'?'conformance':'audit';
    let saved;try{saved=JSON.parse(sessionStorage.getItem(`sandbox.${mode}-scope`));}catch{}
    selected=(scope || (Array.isArray(saved)?saved:groups())).filter(v=>groups().includes(v));
    step=0;report=null;error='';renderOpenDialog=draw;draw();dialog.showModal();dialog.querySelector('input')?.focus();
  }
  function rows(view){
    const check=view==='conformance',kind=check?'conformance':'audit';
    const definitions=check?[['native','checks.sandboxContainerRuntime','native'],['wasm','checks.wasmtimeWorker','wasm']]:[
      ['egress','egressEnforcer.ok','protection'],['nnp','OCI process.noNewPrivileges',null],['rootfs','OCI root.readonly',null],['vault','secretsVault.ok','vault'],['host','windowsNative.available','protection']];
    return definitions.map(([id,source,scope])=>{
      const result=latest[kind]?.rows.find(r=>r.id===id);
      const value=state.usingHost&&!check?source.split('.').reduce((v,key)=>v?.[key],state.doctor):undefined;
      const status=result?.status||(value===true?'confirmed':value===false?'attention':'unknown');
      return {id,control:t(id),check:t(id),status,source,scope,kind,observed:result?latest[kind].completedAt:null};
    });
  }
  function inspect(view,id){
    if(busy)return;const row=rows(view).find(item=>item.id===id);if(!row)return;
    previousFocus=document.activeElement;if(dialog.open)dialog.close();let active='overview';
    function detail(){
      dialog.innerHTML=`<header><h2 id="policy-audit-title">${e(t(row.id))}</h2></header>
        <div class="layout-tablist" role="tablist" aria-label="${e(t('details'))}">${['overview','technical','actions'].map(key=>`<button type="button" id="control-tab-${key}" role="tab" aria-controls="control-panel-${key}" aria-selected="${key===active}" tabindex="${key===active?0:-1}" data-detail-tab="${key}">${e(t(key))}</button>`).join('')}</div>
        <div class="resource-create-body">
          <section role="tabpanel" id="control-panel-overview" aria-labelledby="control-tab-overview" ${active!=='overview'?'hidden':''}><span class="audit-status ${row.status}">${e(t(row.status))}</span><p>${e(t('readonly'))}</p></section>
          <section role="tabpanel" id="control-panel-technical" aria-labelledby="control-tab-technical" ${active!=='technical'?'hidden':''}><dl><dt>${e(t('technical'))}</dt><dd>${e(row.source)}</dd><dt>${e(t('observed'))}</dt><dd>${row.observed?e(new Date(row.observed).toLocaleString(getInterfaceLocale())):e(t('notRun'))}</dd></dl><p>${e(t(!row.scope?'noDirectCheck':row.status==='unknown'?'missing':'effect'))}</p></section>
          <section role="tabpanel" id="control-panel-actions" aria-labelledby="control-tab-actions" ${active!=='actions'?'hidden':''}><p>${e(t('readonly'))}</p>${row.scope?`<button type="button" class="button primary" id="control-recheck">${e(t('recheck'))}</button>`:`<p>${e(t('noDirectCheck'))}</p>`}</section>
        </div><footer><button class="button secondary" id="audit-close">${e(t('close'))}</button></footer>`;
      dialog.querySelector('#audit-close').onclick=close;
      dialog.querySelector('#control-recheck')?.addEventListener('click',()=>open(row.kind,[row.scope]));
      const tabs=['overview','technical','actions'];
      dialog.querySelectorAll('[data-detail-tab]').forEach(button=>{
        button.onclick=()=>{active=button.dataset.detailTab;detail();dialog.querySelector(`[data-detail-tab="${active}"]`).focus();};
        button.onkeydown=event=>{if(!['ArrowLeft','ArrowRight','Home','End'].includes(event.key))return;event.preventDefault();active=event.key==='Home'?tabs[0]:event.key==='End'?tabs[2]:tabs[(tabs.indexOf(active)+(event.key==='ArrowRight'?1:2))%3];detail();dialog.querySelector(`[data-detail-tab="${active}"]`).focus();};
      });
    }
    renderOpenDialog=detail;detail();dialog.showModal();dialog.querySelector('[role="tab"]').focus();
  }
  new MutationObserver(()=>{
    if(!dialog.open)return;
    const focused=document.activeElement?.id;
    renderOpenDialog();
    if(focused)document.getElementById(focused)?.focus();
  }).observe(document.documentElement,{attributes:true,attributeFilter:['lang']});
  document.addEventListener('click',event=>{const button=event.target.closest('[data-diagnostic-id]');if(button)inspect(button.dataset.diagnosticView,button.dataset.diagnosticId);});
  globalThis.SandboxPolicyAudit=Object.freeze({open,rows,inspect,text:t});
})();
