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
