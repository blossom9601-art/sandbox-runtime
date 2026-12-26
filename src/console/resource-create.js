/* Resource creation uses the authenticated native bridge, never a shell. */
(() => {
  const locales = ['en-US','ko-KR','ja-JP','zh-CN','fr-FR','de-DE','es-ES'];
  const copy = {
    add:['Add image','이미지 가져오기','イメージを追加','添加镜像','Ajouter une image','Image hinzufügen','Añadir imagen'],
    source:['1 · Source','1 · 가져오기 방식','1 · ソース','1 · 来源','1 · Source','1 · Quelle','1 · Origen'],
    details:['2 · Details','2 · 내용 입력','2 · 詳細','2 · 详细信息','2 · Détails','2 · Details','2 · Detalles'],
    review:['3 · Review','3 · 확인','3 · 確認','3 · 检查','3 · Vérifier','3 · Prüfen','3 · Revisar'],
    registry:['Container registry','컨테이너 이미지 저장소','コンテナレジストリ','容器仓库','Registre de conteneurs','Container-Registry','Registro de contenedores'],
    local:['Local OCI folder · offline','로컬 OCI 폴더 · 오프라인','ローカル OCI フォルダー · オフライン','本地 OCI 文件夹 · 离线','Dossier OCI local · hors ligne','Lokaler OCI-Ordner · offline','Carpeta OCI local · sin conexión'],
    reference:['Image reference','이미지 주소 또는 이름','イメージ参照','镜像引用','Référence de l’image','Image-Referenz','Referencia de imagen'],
    folder:['OCI folder','OCI 이미지 폴더','OCI フォルダー','OCI 文件夹','Dossier OCI','OCI-Ordner','Carpeta OCI'],
    browse:['Choose folder','폴더 선택','フォルダーを選択','选择文件夹','Choisir un dossier','Ordner auswählen','Elegir carpeta'],
    next:['Continue','계속','続行','继续','Continuer','Weiter','Continuar'],
    back:['Back','뒤로','戻る','返回','Retour','Zurück','Volver'],
    close:['Close','닫기','閉じる','关闭','Fermer','Schließen','Cerrar'],
    start:['Import image','이미지 가져오기','イメージを取り込む','导入镜像','Importer l’image','Image importieren','Importar imagen'],
    busy:['Importing and verifying image…','이미지를 가져오고 검증하는 중…','イメージを取り込み、検証しています…','正在导入并验证镜像…','Importation et vérification…','Image wird importiert und geprüft…','Importando y verificando…'],
    done:['Image verified in the local store.','로컬 저장소의 이미지를 확인했습니다.','ローカルストアのイメージを確認しました。','已确认本地存储中的镜像。','Image vérifiée dans le stockage local.','Image im lokalen Speicher bestätigt.','Imagen verificada en el almacén local.'],
    failed:['The image could not be verified. Check the runtime connection and image source, then retry.','이미지를 확인하지 못했습니다. 런타임 연결과 이미지 원본을 확인한 뒤 다시 시도하세요.','イメージを確認できません。接続とソースを確認して再試行してください。','无法验证镜像。请检查运行时连接和来源后重试。','Vérification impossible. Vérifiez la connexion et la source, puis réessayez.','Image nicht bestätigt. Verbindung und Quelle prüfen, dann erneut versuchen.','No se pudo verificar. Compruebe la conexión y el origen e inténtelo de nuevo.'],
    technical:['Technical details','기술 정보','技術情報','技术详情','Détails techniques','Technische Details','Detalles técnicos'],
    effect:['Stores an OCI image for Linux / amd64. It does not start an app or grant app permissions.','Linux / amd64 OCI 이미지를 저장합니다. 앱 실행이나 앱 권한 부여는 하지 않습니다.','Linux / amd64 OCI イメージを保存します。アプリの起動や権限付与は行いません。','保存 Linux / amd64 OCI 镜像，不启动应用或授予应用权限。','Stocke une image OCI Linux / amd64 sans démarrer d’application ni accorder de droits.','Speichert ein OCI-Image für Linux / amd64, ohne App-Start oder Rechtevergabe.','Guarda una imagen OCI Linux / amd64 sin iniciar una app ni conceder permisos.'],
    online:['Downloads from the specified registry. Existing registry authentication is used.','지정한 이미지 저장소에서 다운로드합니다. 기존 저장소 인증을 사용합니다.','指定したレジストリから既存の認証で取得します。','从指定仓库下载，使用现有仓库身份验证。','Télécharge depuis le registre avec l’authentification existante.','Download aus der Registry mit bestehender Authentifizierung.','Descarga del registro con la autenticación existente.'],
    offline:['Reads the selected OCI layout, checks its content, and copies it to the runtime store.','선택한 OCI 폴더를 읽고 내용을 검증하여 런타임 저장소로 복사합니다.','選択した OCI を検証し、ランタイムストアへコピーします。','读取并验证所选 OCI 布局，然后复制到运行时存储。','Vérifie le dossier OCI sélectionné et le copie dans le stockage du runtime.','Prüft den gewählten OCI-Ordner und kopiert ihn in den Runtime-Speicher.','Verifica la carpeta OCI y la copia al almacén del runtime.'],
    connection:['Image operations need the native runtime connection. Connect the runtime and reopen this form.','이미지 작업에는 네이티브 런타임 연결이 필요합니다. 연결한 뒤 이 창을 다시 여세요.','ネイティブランタイムを接続し、この画面を開き直してください。','请连接原生运行时并重新打开此表单。','Connectez le runtime natif puis rouvrez ce formulaire.','Native Runtime verbinden und Formular erneut öffnen.','Conecte el runtime nativo y vuelva a abrir este formulario.'],
    invalid:['Enter a registry image reference without spaces, credentials, or a URL scheme.','공백, 인증정보, URL 스킴 없이 이미지 주소를 입력하세요.','空白、認証情報、URL スキームのない参照を入力してください。','请输入不含空格、凭据或 URL 协议的镜像引用。','Saisissez une référence sans espaces, identifiants ni schéma URL.','Referenz ohne Leerzeichen, Zugangsdaten oder URL-Schema eingeben.','Introduzca una referencia sin espacios, credenciales ni esquema URL.'],
    storage:['Storage availability','저장공간 지원 상태','ストレージの対応状況','存储支持状态','Disponibilité du stockage','Speicherverfügbarkeit','Disponibilidad de almacenamiento'],
    storageReason:['This engine does not implement standalone volume creation or approved volume attachment. Persistent storage cannot be created here yet.','이 엔진에는 독립 볼륨 생성과 승인된 볼륨 연결이 구현되어 있지 않습니다. 아직 이 화면에서 영구 저장공간을 만들 수 없습니다.','このエンジンは独立ボリュームの作成と承認済み接続に未対応です。永続ストレージはまだ作成できません。','此引擎尚未实现独立卷创建和授权挂载，暂时无法创建持久存储。','Ce moteur ne gère pas encore la création ni le montage autorisé de volumes persistants.','Diese Engine unterstützt noch keine eigenständigen Volumes oder zugelassenen Volume-Mounts.','Este motor aún no implementa la creación ni el montaje autorizado de volúmenes persistentes.'],
    networks:['App network settings','앱 네트워크 설정','アプリのネットワーク設定','应用网络设置','Réseau de l’application','App-Netzwerkeinstellungen','Red de la aplicación'],
    networkReason:['Standalone networks are not implemented. Configure isolation and allowed outbound destinations when creating an app. No shared network will be created.','독립 네트워크 생성은 미구현입니다. 앱을 만들 때 격리와 외부 연결 허용 대상을 설정할 수 있습니다. 공유 네트워크를 생성하지는 않습니다.','独立ネットワークは未対応です。アプリ作成時に分離と送信先を設定できます。共有ネットワークは作成しません。','尚不支持独立网络。创建应用时可配置隔离和允许的出站目标，不会创建共享网络。','Les réseaux indépendants ne sont pas disponibles. Configurez l’isolation et les destinations sortantes lors de la création de l’application.','Eigenständige Netzwerke sind nicht implementiert. Isolation und ausgehende Ziele werden bei der App-Erstellung konfiguriert.','No se admiten redes independientes. Configure el aislamiento y los destinos salientes al crear la app.'],
    configure:['Configure a new app','새 앱 설정하기','新しいアプリを設定','配置新应用','Configurer une application','Neue App konfigurieren','Configurar una app nueva'],
    unsupported:['Not supported by this engine','현재 엔진에서 지원 안 됨','このエンジンでは未対応','此引擎不支持','Non pris en charge par ce moteur','Von dieser Engine nicht unterstützt','No compatible con este motor'],
    destinations:['Allowed destinations · one domain:port per line (TCP)','외부 연결 허용 대상 · 줄마다 도메인:포트 (TCP)','許可する送信先 · 1 行にドメイン:ポート (TCP)','允许的目标 · 每行 域名:端口 (TCP)','Destinations autorisées · un domaine:port par ligne (TCP)','Erlaubte Ziele · eine Domain:Port pro Zeile (TCP)','Destinos permitidos · un dominio:puerto por línea (TCP)'],
    required:['Choose an OCI folder first.','먼저 OCI 폴더를 선택하세요.','OCI フォルダーを選択してください。','请先选择 OCI 文件夹。','Choisissez d’abord un dossier OCI.','Zuerst einen OCI-Ordner auswählen.','Seleccione primero una carpeta OCI.'],
  };
  const t = key => copy[key][Math.max(0, locales.indexOf(getInterfaceLocale()))];
  const e = escapeHtml;
  viewDefinitions.images.create=t('add');
  viewDefinitions.storage.create=t('storage');
  viewDefinitions.storage.subtitle=t('storageReason');
  viewDefinitions.storage.emptyTitle=t('unsupported');
  viewDefinitions.storage.emptyCopy=t('storageReason');
  viewDefinitions.networks.create=t('networks');
  viewDefinitions.networks.subtitle=t('networkReason');
  viewDefinitions.networks.emptyTitle=t('unsupported');
  viewDefinitions.networks.emptyCopy=t('networkReason');
  const dialog = document.createElement('dialog');
  dialog.id = 'resource-create-dialog';
  dialog.className = 'resource-create-dialog';
  dialog.setAttribute('data-i18n-lock','');
  dialog.setAttribute('aria-labelledby','resource-create-title');
  document.body.append(dialog);
  let step = 0, kind, busy = false, requestId = null, previousFocus, resultKey='', technicalText='';
  let draft = { method: 'pull', reference: '', folder: '' };
  try { draft = { ...draft, ...JSON.parse(sessionStorage.getItem('sandbox.image-draft') || '{}') }; } catch {}
  function save() {
    // Do not persist accidentally pasted credential URLs or registry user-info.
    if (draft.reference.includes('://') || draft.reference.includes('@') && !/@sha256:[a-f0-9]{64}$/.test(draft.reference)) return;
    try { sessionStorage.setItem('sandbox.image-draft', JSON.stringify(draft)); } catch {}
  }
  function close() { if (!busy) { dialog.close(); previousFocus?.focus(); } }
  dialog.addEventListener('cancel', event => { event.preventDefault(); close(); });
  function showResult(key,technical='') {
    resultKey=key;technicalText=technical;
    dialog.querySelector('#resource-result').textContent=key?t(key):'';
    const reference=dialog.querySelector('#resource-reference');
    if(reference){reference.setAttribute('aria-invalid',String(key==='invalid'));reference.setAttribute('aria-describedby','resource-result');}
    dialog.querySelector('#resource-technical').hidden=!technical;
    dialog.querySelector('#resource-technical pre').textContent=technical;
  }
  function draw() {
    const image = kind === 'images';
    dialog.innerHTML = `<header><h2 id="resource-create-title">${e(t(image ? 'add' : kind === 'storage' ? 'storage' : 'networks'))}</h2></header>
      ${image ? `<ol class="resource-steps">${['source','details','review'].map((key,i)=>`<li ${i===step?'aria-current="step"':''}>${e(t(key))}</li>`).join('')}</ol>` : ''}
      <form id="resource-create-form" novalidate><div class="resource-create-body">
      ${!image ? `<p>${e(t(kind === 'storage' ? 'storageReason' : 'networkReason'))}</p><p class="resource-note">${e(t('unsupported'))}</p>` :
        step===0 ? `<label class="field"><span>${e(t('source'))}</span><select id="resource-method"><option value="pull">${e(t('registry'))}</option><option value="import">${e(t('local'))}</option></select></label>` :
        step===1 ? `<label class="field"><span>${e(t('reference'))}</span><input id="resource-reference" maxlength="255" required autocomplete="off" spellcheck="false" placeholder="registry.example.com/team/app:1.0" value="${e(draft.reference)}"></label>${draft.method==='import'?`<label class="field"><span>${e(t('folder'))}</span><input id="resource-folder" readonly value="${e(draft.folder)}"><button class="button secondary" id="resource-browse" type="button">${e(t('browse'))}</button></label>`:''}` :
        `<dl><dt>${e(t('source'))}</dt><dd>${e(t(draft.method==='pull'?'registry':'local'))}</dd><dt>${e(t('reference'))}</dt><dd>${e(draft.reference)}</dd>${draft.method==='import'?`<dt>${e(t('folder'))}</dt><dd>${e(draft.folder)}</dd>`:''}</dl><p>${e(t('effect'))}</p><p>${e(t(draft.method==='pull'?'online':'offline'))}</p>`}
      ${image && !state.imageStoreReady ? `<p class="resource-note">${e(t('connection'))}</p>` : ''}
      <p id="resource-result" role="status" aria-live="polite"></p><details id="resource-technical" hidden><summary>${e(t('technical'))}</summary><pre></pre></details></div>
      <footer><button type="button" id="resource-close" class="button secondary">${e(t('close'))}</button><div>${image && step>0?`<button type="button" id="resource-back" class="button secondary">${e(t('back'))}</button>`:''}${image?`<button class="button primary" id="resource-next" ${step===2&&!state.imageStoreReady?'disabled':''}>${e(t(step===2?'start':'next'))}</button>`:kind==='networks'?`<button type="button" id="resource-configure" class="button primary">${e(t('configure'))}</button>`:''}</div></footer></form>`;
    dialog.querySelector('#resource-close').onclick=close;
    dialog.querySelector('#resource-back')?.addEventListener('click',()=>{step--;resultKey='';technicalText='';draw();});
    const method=dialog.querySelector('#resource-method');
    if(method){method.value=draft.method;method.onchange=()=>{draft.method=method.value;requestId=null;save();};}
    dialog.querySelector('#resource-reference')?.addEventListener('input',event=>{draft.reference=event.target.value.trim();requestId=null;showResult('');save();});
    dialog.querySelector('#resource-browse')?.addEventListener('click',async()=>{
      try { const result=await hostInvoke('selectOciFolder'); if(result.path){draft.folder=result.path;requestId=null;save();draw();} }
      catch { showResult('connection'); }
    });
    dialog.querySelector('#resource-configure')?.addEventListener('click',()=>{
      close(); document.querySelector('[data-view="workloads"]').click();
      openDrawer(); document.querySelector('[data-editor-tab="form"]').click();
    });
    dialog.querySelector('#resource-create-form').onsubmit=async event=>{
      event.preventDefault(); if(busy || !image)return;
      if(step===1){
        const input=dialog.querySelector('#resource-reference');
        if(!/^[a-zA-Z0-9][a-zA-Z0-9._/:@-]{0,254}$/.test(draft.reference)||draft.reference.includes('://')||draft.reference.includes('@')&&!/@sha256:[a-f0-9]{64}$/.test(draft.reference)){
          showResult('invalid');input.focus();return;
        }
        if(draft.method==='import'&&!draft.folder){showResult('required');return;}
      }
      if(step<2){step++;resultKey='';technicalText='';draw();return;}
      if(!state.imageStoreReady)return;
      busy=true;requestId ||= crypto.randomUUID();
      dialog.querySelectorAll('button').forEach(button=>button.disabled=true);
      showResult('busy');
      try{
        const result=await hostInvoke('createImage',{schema:'sandbox.console.image-create/v1',requestId,method:draft.method,reference:draft.reference,folder:draft.folder});
        if(result?.verified!==true)throw new Error('IMAGE_VERIFICATION_NOT_CONFIRMED');
        showResult('done');
        try { sessionStorage.removeItem('sandbox.image-draft'); } catch {}
        await refreshAll({quiet:true});
        dialog.querySelector('#resource-close').disabled=false;
      }catch(error){
        showResult('failed',String(error.message).slice(0,2000));
        dialog.querySelectorAll('button').forEach(button=>button.disabled=false);
      }finally{busy=false;}
    };
    showResult(resultKey,technicalText);
    if(busy)dialog.querySelectorAll('button,input,select').forEach(control=>control.disabled=true);
    dialog.querySelector('input:not([readonly]),select,#resource-next,#resource-configure,#resource-close')?.focus();
  }
  globalThis.SandboxResourceCreate={open(view){if(busy)return;previousFocus=document.activeElement;kind=view;step=0;resultKey='';technicalText='';draw();dialog.showModal();dialog.querySelector('select,input,button')?.focus();}};
  const field=document.createElement('label');
  field.className='field';field.setAttribute('data-i18n-lock','');
  field.innerHTML=`<span>${e(t('destinations'))}</span><textarea id="network-destinations" rows="3" maxlength="8192" placeholder="api.example.com:443"></textarea>`;
  document.querySelector('input[name="network"][value="bridge"]').closest('label').after(field);
  const update=()=>{field.hidden=!document.querySelector('input[name="network"][value="bridge"]').checked;regenerateYaml();};
  document.querySelectorAll('input[name="network"]').forEach(input=>input.addEventListener('change',update));
  field.querySelector('textarea').addEventListener('input',regenerateYaml);update();
  new MutationObserver(()=>{
    viewDefinitions.images.create=t('add');
    Object.assign(viewDefinitions.storage,{create:t('storage'),subtitle:t('storageReason'),emptyTitle:t('unsupported'),emptyCopy:t('storageReason')});
    Object.assign(viewDefinitions.networks,{create:t('networks'),subtitle:t('networkReason'),emptyTitle:t('unsupported'),emptyCopy:t('networkReason')});
    field.querySelector('span').textContent=t('destinations');
    if(['images','storage','networks'].includes(state.view))render();
    if(dialog.open){const focused=document.activeElement?.id,reference=dialog.querySelector('#resource-reference')?.value;draw();const input=dialog.querySelector('#resource-reference');if(input&&reference!==undefined)input.value=reference;if(focused)document.getElementById(focused)?.focus();}
  }).observe(document.documentElement,{attributes:true,attributeFilter:['lang']});
})();
