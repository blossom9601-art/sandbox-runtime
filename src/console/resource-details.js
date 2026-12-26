/* Resource operations cross the desktop host boundary. Secret values are write-only. */
(() => {
  const locales=['en-US','ko-KR','ja-JP','zh-CN','fr-FR','de-DE','es-ES'];
  const labels={
    overview:['Overview','개요','概要','概览','Aperçu','Übersicht','Resumen'],
    configuration:['Configuration','구성','構成','配置','Configuration','Konfiguration','Configuración'],
    actions:['Actions','작업','操作','操作','Actions','Aktionen','Acciones'],
    close:['Close','닫기','閉じる','关闭','Fermer','Schließen','Cerrar'],
    name:['Name','이름','名前','名称','Nom','Name','Nombre'],
    provider:['Provider','공급자','プロバイダー','提供方','Fournisseur','Anbieter','Proveedor'],
    createdAt:['Created','생성 시각','作成日時','创建时间','Création','Erstellt','Creado'],
    updatedAt:['Updated','수정 시각','更新日時','更新时间','Modification','Aktualisiert','Actualizado'],
    value:['New secret value','새 시크릿 값','新しいシークレット値','新密钥值','Nouvelle valeur secrète','Neuer Geheimniswert','Nuevo valor secreto'],
    save:['Save','저장','保存','保存','Enregistrer','Speichern','Guardar'],
    remove:['Delete','삭제','削除','删除','Supprimer','Löschen','Eliminar'],
    confirm:['Confirm resource name','자원 이름 확인','リソース名を確認','确认资源名称','Confirmer le nom','Ressourcennamen bestätigen','Confirmar nombre'],
    add:['Add secret','시크릿 추가','シークレット追加','添加密钥','Ajouter un secret','Geheimnis hinzufügen','Añadir secreto'],
    import:['Import image','이미지 가져오기','イメージの取得','导入镜像','Importer une image','Image importieren','Importar imagen'],
    availability:['Modification','수정 지원','変更','修改','Modification','Bearbeitung','Modificación'],
    immutable:['Immutable image','변경 불가 이미지','変更不可イメージ','不可变镜像','Image immuable','Unveränderliches Image','Imagen inmutable'],
    unsupported:['Not supported by this runtime','현재 런타임에서 지원하지 않음','このランタイムでは未対応','当前运行时不支持','Non pris en charge','Von dieser Laufzeit nicht unterstützt','No compatible con este runtime'],
    loading:['Loading…','불러오는 중…','読み込み中…','加载中…','Chargement…','Laden…','Cargando…'],
    failed:['Operation failed','작업 실패','操作失敗','操作失败','Échec de l’opération','Vorgang fehlgeschlagen','Error de operación'],
    inUse:['Image is used by a container','컨테이너에서 사용 중인 이미지입니다','使用中のイメージです','镜像正在被容器使用','Image utilisée par un conteneur','Image wird verwendet','Imagen en uso'],
    saved:['Saved','저장됨','保存済み','已保存','Enregistré','Gespeichert','Guardado'],
    deleted:['Deleted','삭제됨','削除済み','已删除','Supprimé','Gelöscht','Eliminado'],
    missing:['Not reported','보고되지 않음','未報告','未报告','Non disponible','Nicht gemeldet','No informado'],
    os:['Operating system','운영체제','OS','操作系统','Système','Betriebssystem','Sistema operativo'],
    architecture:['Architecture','아키텍처','アーキテクチャ','架构','Architecture','Architektur','Arquitectura'],
    size:['Size','크기','サイズ','大小','Taille','Größe','Tamaño'],
    digest:['Digest','다이제스트','ダイジェスト','摘要','Empreinte','Prüfsumme','Resumen'],
    driver:['Driver','드라이버','ドライバー','驱动','Pilote','Treiber','Controlador'],
    scope:['Scope','범위','範囲','范围','Portée','Bereich','Ámbito'],
    status:['Status','상태','状態','状态','État','Status','Estado'],
    details:['Details','상세 정보','詳細','详情','Détails','Details','Detalles']
  };
  const t=k=>labels[k]?.[Math.max(0,locales.indexOf(document.documentElement.lang))]??k;
  const el=(tag,value,cls)=>{const n=document.createElement(tag);if(value!==undefined)n.textContent=value;if(cls)n.className=cls;if(tag==='form')n.noValidate=true;return n;};
  const localized=(tag,key,cls)=>{const node=el(tag,t(key),cls);node.dataset.resourceLocale=key;return node;};
  const format=(key,value)=>value==null||value===''?t('missing'):['createdAt','updatedAt'].includes(key)?SandboxLocaleUi.formatDate(value):key==='size'&&Number.isFinite(Number(value))?SandboxLocaleUi.formatNumber(Number(value)):String(value);
  const dialog=el('dialog',undefined,'resource-detail-dialog');dialog.setAttribute('data-i18n-lock','');dialog.setAttribute('aria-labelledby','resource-detail-title');
  document.body.append(dialog);
  let kind,row,tab,previousFocus,generation=0,busy=false,record;
  function close(){if(busy)return;generation++;dialog.querySelectorAll('input').forEach(x=>x.value='');dialog.close();previousFocus?.focus();}
  dialog.addEventListener('cancel',e=>{e.preventDefault();close();});
  function pairs(data){const dl=el('dl',undefined,'receipt-metadata');for(const [key,value] of data){const item=el('div');item.append(el('dt',t(key)),el('dd',format(key,value)));dl.append(item);}return dl;}
  function field(form,key,type='text',initial=''){const label=localized('label',key,'field'),input=el('input');input.id='resource-field-'+key;label.htmlFor=input.id;input.type=type;input.value=initial;input.autocomplete=type==='password'?'new-password':'off';input.required=true;input.maxLength=type==='password'?65536:255;form.append(label,input);return input;}
  function button(form,key){const b=localized('button',key,'button secondary');b.type='submit';form.append(b);return b;}
  function unpack(result){if(!result?.ok)throw Error(result?.error||t('failed'));return result.data?JSON.parse(result.data):result;}
  async function mutate(form,action,payload,success){if(busy)return;busy=true;const g=generation;form.querySelectorAll('button,input').forEach(x=>x.disabled=true);try{unpack(await hostInvoke(action,payload));if(g!==generation)return;await refreshAll({quiet:true});if(action==='saveSecret'){row={...row,name:payload.name};record=null;tab='overview';}else{row=null;}busy=false;draw(success);}catch(error){if(g===generation){const alert=localized('p',String(error.message).includes('IMAGE_IN_USE')?'inUse':'failed','container-detail-error');alert.setAttribute('role','alert');form.querySelector('[role="alert"]')?.remove();form.append(alert);}}finally{busy=false;form.querySelectorAll('button,input').forEach(x=>x.disabled=false);form.querySelector('input[type="password"]')?.setAttribute('value','');}}
  function draw(status){const g=++generation;dialog.replaceChildren();const header=el('header'),title=el('h2',row?.name||t('add'));title.id='resource-detail-title';if(row&&!row.name)title.dataset.resourceLocale='add';const exit=el('button',undefined,'icon-button');exit.type='button';exit.setAttribute('aria-label',t('close'));exit.dataset.resourceAria='close';exit.innerHTML='<img class="ui-icon" src="./assets/icons/close.svg" alt="">';exit.onclick=close;header.append(title,exit);dialog.append(header);
    if(!row){title.textContent=t('deleted');const message=el('p',t(status||'deleted'));message.setAttribute('role','status');dialog.append(message);return;}
    const tabs=el('div',undefined,'layout-tablist');tabs.setAttribute('role','tablist');const body=el('section',undefined,'resource-detail-body');body.id='resource-detail-panel';body.setAttribute('role','tabpanel');body.tabIndex=0;
    const keys=['notifications','console'].includes(kind)?['overview','configuration']:['overview','configuration','actions'];for(const key of keys){const b=localized('button',key);b.type='button';b.id='resource-tab-'+key;b.setAttribute('role','tab');b.setAttribute('aria-selected',String(tab===key));b.setAttribute('aria-controls',body.id);b.tabIndex=tab===key?0:-1;b.disabled=busy;b.onclick=()=>{if(busy)return;tab=key;draw();document.getElementById(b.id)?.focus();};b.onkeydown=e=>{if(busy)return;if(!['ArrowLeft','ArrowRight','Home','End'].includes(e.key))return;e.preventDefault();tab=keys[e.key==='Home'?0:e.key==='End'?keys.length-1:(keys.indexOf(key)+(e.key==='ArrowLeft'?keys.length-1:1))%keys.length];draw();document.getElementById('resource-tab-'+tab).focus();};tabs.append(b);}body.setAttribute('aria-labelledby','resource-tab-'+tab);dialog.append(tabs,body);
    if(kind==='notifications'){body.append(pairs(tab==='overview'?[['name',row.title],['status',row.status]]:[['details',row.detail],['updatedAt',row.lastObservedAt]]));return;}
    if(kind==='console'){body.append(pairs(tab==='overview'?row.overview:row.relationship));return;}
    if(status){const message=localized('p',status);message.setAttribute('role','status');body.append(message);}
    if(tab==='configuration'&&kind==='secrets'){const form=el('form');const name=field(form,'name','text',row.name||'');name.readOnly=Boolean(row.name);const value=field(form,'value','password');button(form,'save');form.onsubmit=e=>{e.preventDefault();if(!SandboxLocaleUi.validateForm(form))return;const payload={kind,name:name.value.trim(),value:value.value};value.value='';void mutate(form,'saveSecret',payload,'saved');};body.append(form);return;}
    if(tab==='actions'){if(['images','secrets'].includes(kind)&&row.name){const form=el('form'),confirmation=field(form,'confirm');const remove=button(form,'remove');remove.disabled=true;confirmation.oninput=()=>{remove.disabled=confirmation.value!==row.name;};form.onsubmit=e=>{e.preventDefault();if(!SandboxLocaleUi.validateForm(form))return;if(confirmation.value!==row.name)return;void mutate(form,'removeResource',{kind,name:row.name,confirmation:confirmation.value},'deleted');};body.append(form);}else body.append(pairs([['availability',t('unsupported')]]));return;}
    if(tab==='configuration'&&kind==='images'){body.append(pairs([['availability',t('immutable')]]));const b=el('button',t('import'),'button secondary');b.onclick=()=>{close();SandboxResourceCreate.open('images');};body.append(b);return;}
    if(!['images','secrets'].includes(kind)){body.append(pairs([['name',row.name],['driver',row.driver],['scope',row.scope],['availability',t('unsupported')]]));return;}
    body.append(el('p',t('loading')));
    (async()=>{try{if(!record){const data=unpack(await hostInvoke('inspectResource',{kind,name:row.name}));if(g!==generation)return;record=kind==='secrets'?(Array.isArray(data)?data:data.secrets||data.items||[]).find(x=>x.name===row.name):data.image||data;}if(g!==generation)return;if(!record)throw Error(t('missing'));const r=record;body.replaceChildren(kind==='secrets'?pairs([['name',r.name],['provider',r.provider],['createdAt',r.createdAt],['updatedAt',r.updatedAt]]):pairs([['name',row.name],['digest',r.manifest?.digest||r.digest||r.id],['os',r.platform?.os||r.config?.os],['architecture',r.platform?.architecture||r.config?.architecture],['size',r.sizeBytes||r.size],['createdAt',r.createdAt||r.created]]));}catch(error){if(g===generation){body.replaceChildren(el('p',t('failed'),'container-detail-error'));body.firstChild.setAttribute('role','alert');}}})();
  }
  globalThis.SandboxResourceDetails={open(resourceKind,value,initial='overview'){if(busy||!value)return;kind=resourceKind;row=value;record=null;tab=initial;previousFocus=document.activeElement;draw();if(!dialog.open)dialog.showModal();dialog.querySelector('button')?.focus();},close};
  const pageDetails=el('button','','button secondary page-context-details');
  const detailsIcon=document.createElement('img');
  detailsIcon.className='ui-icon';
  detailsIcon.src='./assets/icons/comment-info.svg';
  detailsIcon.alt='';
  detailsIcon.setAttribute('aria-hidden','true');
  pageDetails.append(detailsIcon);
  function labelDetails(){
    const label=t('details');
    pageDetails.title=label;
    pageDetails.setAttribute('aria-label',label);
  }
  labelDetails();
  pageDetails.type='button';pageDetails.setAttribute('data-i18n-lock','');
  pageDetails.onclick=()=>{
    const visibleCards=[...document.querySelectorAll('#metric-strip article,.wasm-summary article')].filter(node=>node.getClientRects().length);
    const overview=[['details',document.getElementById('page-subtitle').textContent],...visibleCards.map(node=>[node.querySelector('small')?.textContent,node.querySelector('strong')?.textContent])];
    const relationship=[...document.querySelectorAll('#management-relationship dl>div')].map(node=>[node.querySelector('dt')?.textContent,node.querySelector('dd')?.textContent]);
    globalThis.SandboxResourceDetails.open('console',{name:document.getElementById('page-title').textContent,overview,relationship});
  };
  document.getElementById('command-button').before(pageDetails);
  new MutationObserver(labelDetails).observe(document.documentElement,{attributes:true,attributeFilter:['lang']});
  const noticeDetails=el('button',t('details'),'button secondary compact');noticeDetails.type='button';noticeDetails.setAttribute('data-i18n-lock','');noticeDetails.onclick=()=>globalThis.SandboxResourceDetails.open('notifications',{name:document.getElementById('wasm-notice-title').textContent,title:document.getElementById('wasm-notice-title').textContent,status:t('failed'),detail:document.getElementById('wasm-notice-detail').textContent},'configuration');document.getElementById('wasm-notice').append(noticeDetails);
  new MutationObserver(()=>{noticeDetails.textContent=t('details');if(!dialog.open)return;if(!busy&&!dialog.querySelector('input'))draw();else{dialog.querySelectorAll('[data-resource-locale]').forEach(node=>node.textContent=t(node.dataset.resourceLocale));dialog.querySelectorAll('[data-resource-aria]').forEach(node=>node.setAttribute('aria-label',t(node.dataset.resourceAria)));const form=dialog.querySelector('form');if(form?.querySelector('[aria-invalid="true"]'))SandboxLocaleUi.validateForm(form);}}).observe(document.documentElement,{attributes:true,attributeFilter:['lang']});
})();
