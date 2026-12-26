/* Offline operations workspace shared by the Runtime and Fleet consoles. */
(function(g){
  'use strict';
  const M=g.OperationsModel,t=k=>g.OperationsCopy.text(k);
  const el=(tag,text,cls)=>{const n=document.createElement(tag);if(text!=null)n.textContent=text;if(cls)n.className=cls;return n;};
  const button=(key,fn)=>{const b=el('button',t(key));b.type='button';b.onclick=fn;return b;};
  const icons={filter:'filter',layout:'grid',columns:'grid',save:'file',export:'download',start:'arrow',stop:'close',remove:'close',manage:'policy',reconcile:'refresh',clear:'close',split:'grid',detail:'file',previous:'chevron',next:'chevron'};
  const iconButton=(key,fn)=>{const b=button(key,fn);b.className='ops-icon-action ops-action-'+key;b.setAttribute('aria-label',t(key));b.title=t(key);b.textContent='';const img=el('img');img.src='./assets/icons/'+(icons[key]??'policy')+'.svg';img.alt='';img.setAttribute('aria-hidden','true');b.append(img);return b;};
  const safeLoad=(key,fallback)=>{try{return JSON.parse(localStorage.getItem(key))??fallback;}catch{return fallback;}};
  const save=(key,value)=>{try{localStorage.setItem(key,JSON.stringify(value));}catch{}};
  const date=v=>v?new Date(v).toLocaleString(document.documentElement.lang):t('unknown');
  const defaults={mode:'split',height:260,pageSize:20,columns:['name','type','state','health','cpu','memory'],widths:{},sort:'name',direction:1,type:'',phase:'',density:'compact',selected:[],focus:null,tasks:false};
  const definitions=['name','type','state','health','cpu','memory','disk','endpoint','node','duration','revision','updated','cpuUsage','memoryUsage','id'];
  const numeric=new Set(['cpu','memory','disk','duration','revision']);
  const workspaces=new Set();
  class Workspace {
    constructor(host,adapter,key){
      this.adapter=adapter;this.key='operations.workspace.v1.'+key;this.p={...defaults,...safeLoad(this.key,{})};
      if(adapter.columns&&JSON.stringify(this.p.columns)===JSON.stringify(defaults.columns))this.p.columns=[...adapter.columns];
      this.p.columns=this.p.columns.filter(k=>definitions.includes(k));if(!this.p.columns.includes('name'))this.p.columns.unshift('name');
      this.p.pageSize=[10,20,50,100].includes(this.p.pageSize)?this.p.pageSize:20;
      this.selected=new Set(this.p.selected);this.page=1;this.rows=[];this.tab='overview';this.generation=0;
      this.jobsKey='operations.tasks.v1.'+adapter.product;
      this.jobs=safeLoad(this.jobsKey,[]).slice(0,100).map(j=>({...j,status:['running','waiting'].includes(j.status)?'unconfirmed':j.status}));
      this.root=el('section',null,'ops-workspace');this.root.setAttribute('data-i18n-lock','');this.root.setAttribute('aria-label',adapter.title);
      this.summary=el('div',null,'ops-summary');this.tools=el('div',null,'ops-tools');this.grid=el('div',null,'ops-grid');
      this.grid.tabIndex=0;this.grid.setAttribute('aria-label',adapter.title);this.pager=el('div',null,'ops-pager sw-console-table-footer');
      this.separator=el('div',null,'ops-separator');this.separator.tabIndex=0;this.separator.role='separator';this.separator.setAttribute('aria-orientation','horizontal');
      this.detail=el('section',null,'ops-detail');this.tasks=el('section',null,'ops-tasks');
      this.root.append(this.summary,this.tools,this.grid,this.separator,this.detail,this.tasks,this.pager);host.append(this.root);
      this.separator.onkeydown=e=>{if(!['ArrowUp','ArrowDown'].includes(e.key))return;e.preventDefault();this.resize(this.p.height+(e.key==='ArrowUp'?-16:16));};
      this.separator.onpointerdown=e=>{this.separator.setPointerCapture(e.pointerId);const y=e.clientY,height=this.p.height;this.separator.onpointermove=move=>this.resize(height+move.clientY-y);this.separator.onpointerup=()=>{this.separator.onpointermove=null;this.persist();};};
      this.root.addEventListener('keydown',e=>{if(e.key==='Escape'&&!document.querySelector('dialog[open]')){this.p.mode='list';this.persist();this.paint();}});
      workspaces.add(this);
      new MutationObserver(()=>{this.signature=null;this.paint();}).observe(document.documentElement,{attributes:true,attributeFilter:['lang']});
      this.ageTimer=setInterval(()=>{if(!document.hidden&&!this.root.hidden)this.paint();},15000);
    }
    persist(){this.p.selected=[...this.selected];save(this.key,this.p);}
    resize(height){this.p.height=Math.min(620,Math.max(128,height));this.layout();this.persist();}
    layout(){this.root.dataset.mode=this.p.mode;this.root.dataset.density=this.p.density;this.root.style.setProperty('--ops-list-height',this.p.height+'px');this.separator.setAttribute('aria-label',t('resize'));this.separator.setAttribute('aria-valuenow',String(this.p.height));}
    suspend(){this.cleanup?.();this.cleanup=null;this.signature=null;++this.generation;}
    stale(){const at=this.connection?.observedAt;return Boolean(at&&Date.now()-new Date(at).getTime()>90000);}
    connected(){return Boolean(this.connection?.connected&&!this.stale());}
    update(rows,connection={}){
      this.rows=rows;this.connection=connection;
      if(!this.p.focus&&rows.length){this.p.focus=rows[0].id;this.persist();}
      const changed=this.jobs.filter(j=>this.connected()&&j.scope===this.key&&j.status==='waiting'&&M.observed(j,rows.find(r=>r.id===j.targetId)));
      for(const job of changed){job.status='succeeded';job.ended=Date.now();}if(changed.length)this.saveJobs();
      this.paint();
    }
    value(row,key){const value=row[key];if(value==null)return t(['cpu','memory','disk'].includes(key)&&row.type==='WASM'?'na':'unknown');
      if(key==='updated')return date(value);if(['state','health','cpuUsage','memoryUsage'].includes(key))return t(value);return String(value);}
    paint(){
      this.layout();const {loading=false,observedAt,error}=this.connection??{};const connected=this.connected();
      this.summary.replaceChildren();this.summary.role='tablist';this.summary.setAttribute('aria-label',t('state'));
      const phases=[...new Set(this.rows.map(r=>r.state))].sort();
      for(const [label,phase,count]of [['all','',this.rows.length],...phases.map(p=>[p,p,this.rows.filter(r=>r.state===p).length])]){
        const b=button(label,()=>{this.p.phase=phase;this.page=1;this.persist();this.paint();});b.role='tab';b.setAttribute('aria-selected',String(this.p.phase===phase));if(connected)b.append(el('strong',count));this.summary.append(b);
      }
      this.grid.setAttribute('aria-busy',String(loading));
      const feedback=!loading&&!connected?(error?.status===403?'denied':this.stale()?'stale':'disconnected'):null;
      const feedbackKey=feedback?JSON.stringify([feedback,document.documentElement.lang]):null;
      if(feedbackKey&&feedbackKey!==this.feedbackKey)this.adapter.notify?.(t(feedback));
      this.feedbackKey=feedbackKey;
      const stamp=JSON.stringify([this.rows.map(({raw,...r})=>r),this.p,this.adapter.query(),connected,loading,error?.status,document.documentElement.lang]);
      if(stamp!==this.paintStamp){this.paintStamp=stamp;this.renderTools();this.renderGrid();}
      void this.renderDetail();this.renderTasks();
    }
    selectControl(label,items,value,onchange){const wrap=el('label',t(label)),select=el('select');select.setAttribute('aria-label',t(label));for(const [v,name]of items){const o=el('option',name);o.value=v;select.append(o);}select.value=value;select.onchange=()=>onchange(select.value);wrap.append(select);return wrap;}
    renderTools(){
      this.tools.replaceChildren();
      this.tools.append(iconButton('filter',()=>this.filterDialog()),iconButton('layout',()=>this.layoutDialog()),iconButton('columns',()=>this.columnDialog()),iconButton('save',()=>this.savedViews()),iconButton('export',()=>this.export()));
      const selection=el('span',`${t('selected')}: ${this.selected.size}`,'ops-selection');this.tools.append(selection);
      const choices=new Set(this.rows.flatMap(r=>r.actions??[]));
      for(const action of choices){const b=iconButton(action,()=>this.review(action));b.disabled=![...this.selected].some(id=>!M.eligibility(this.rows.find(r=>r.id===id),action,this.connected()));b.title=b.disabled?t('stateBlocked'):t('review');this.tools.append(b);}
      if(this.selected.size)this.tools.append(iconButton('clear',()=>{this.selected.clear();this.persist();this.paint();}));
    }
    filtered(){return M.sort(M.filter(this.rows,{query:this.adapter.query(),type:this.p.type,phase:this.p.phase}),this.p.sort,this.p.direction);}
    renderGrid(){
      const scroll={top:this.grid.scrollTop,left:this.grid.scrollLeft};
      const focus=document.activeElement?.dataset?.opsFocus,focusedRow=document.activeElement?.matches('.ops-grid tr')?document.activeElement.dataset.id:null;
      const rows=this.filtered(),pages=Math.max(1,Math.ceil(rows.length/this.p.pageSize));this.page=Math.min(this.page,pages);
      const current=rows.slice((this.page-1)*this.p.pageSize,this.page*this.p.pageSize);
      const table=el('table'),head=el('thead'),tr=el('tr');table.setAttribute('aria-label',this.adapter.title);
      const th=el('th'),all=el('input');all.type='checkbox';all.setAttribute('aria-label',t('pageSelect'));all.checked=current.length>0&&current.every(r=>this.selected.has(r.id));all.indeterminate=current.some(r=>this.selected.has(r.id))&&!all.checked;
      all.onchange=()=>{current.forEach(r=>all.checked?this.selected.add(r.id):this.selected.delete(r.id));this.persist();this.paint();};th.append(all);th.className='ops-check';tr.append(th);
      for(const key of this.p.columns){const cell=el('th');cell.style.width=(this.p.widths[key]??({name:270,type:120,state:150,health:140,cpu:120,memory:180}[key]??180))+'px';cell.style.minWidth=cell.style.width;cell.dataset.column=key;
        cell.setAttribute('aria-sort',this.p.sort===key?(this.p.direction===1?'ascending':'descending'):'none');
        const sort=button(key,()=>{this.p.direction=this.p.sort===key?-this.p.direction:1;this.p.sort=key;this.persist();this.renderGrid();});sort.title=t(key);cell.append(sort);
        const width=el('span',null,'ops-column-resize');width.tabIndex=0;width.role='separator';width.setAttribute('aria-label',t('columns')+': '+t(key));width.setAttribute('aria-orientation','vertical');
        width.onkeydown=e=>{if(!['ArrowLeft','ArrowRight'].includes(e.key))return;e.preventDefault();this.p.widths[key]=Math.max(90,(this.p.widths[key]??parseInt(cell.style.width))+(e.key==='ArrowLeft'?-16:16));this.persist();this.renderGrid();};
        width.onpointerdown=e=>{e.preventDefault();width.setPointerCapture(e.pointerId);const x=e.clientX,start=cell.getBoundingClientRect().width;width.onpointermove=move=>{this.p.widths[key]=Math.max(90,Math.min(600,start+move.clientX-x));cell.style.width=cell.style.minWidth=this.p.widths[key]+'px';};width.onpointerup=()=>{width.onpointermove=null;this.persist();};};cell.append(width);tr.append(cell);
      }head.append(tr);table.append(head);const body=el('tbody');
      for(const row of current){const line=el('tr');line.dataset.id=row.id;line.setAttribute('aria-selected',String(row.id===this.p.focus));line.classList.toggle('is-selected',row.id===this.p.focus);line.tabIndex=0;
        line.onclick=e=>{if(e.target.closest('input,button'))return;this.choose(row);};line.onkeydown=e=>{if(e.target!==line)return;if(['Enter',' '].includes(e.key)){e.preventDefault();this.choose(row);}if(['ArrowDown','ArrowUp'].includes(e.key)){e.preventDefault();const next=e.key==='ArrowDown'?line.nextElementSibling:line.previousElementSibling;next?.focus();}};
        const c=el('td'),check=el('input');check.type='checkbox';check.checked=this.selected.has(row.id);check.setAttribute('aria-label',t('selected')+': '+row.name);check.dataset.opsFocus=row.id;check.onchange=()=>{check.checked?this.selected.add(row.id):this.selected.delete(row.id);this.persist();this.paint();};c.className='ops-check';c.append(check);line.append(c);
        for(const key of this.p.columns){const td=el('td');td.dataset.column=key;td.classList.toggle('ops-numeric',numeric.has(key));const value=this.value(row,key);td.title=value;
          if(key==='name'){const b=el('button',value,'ops-name');b.type='button';b.onclick=()=>{this.p.mode='detail';this.choose(row);};td.append(b);}
          else if(['state','health'].includes(key)){const status=el('span',value,'ops-status');status.dataset.status=String(row[key]??'unknown');td.append(status);if(key==='state')td.dataset.phase=row.state;}else{td.textContent=value;}line.append(td);
        }body.append(line);
      }table.append(body);this.grid.replaceChildren(table);
      if(!current.length)this.grid.append(el('p',this.connection.loading?t('loading'):!this.connected()?t('disconnected'):t('empty'),'ops-empty'));
      this.grid.scrollTop=scroll.top;this.grid.scrollLeft=scroll.left;
      if(focus)[...this.grid.querySelectorAll('[data-ops-focus]')].find(n=>n.dataset.opsFocus===focus)?.focus({preventScroll:true});
      if(focusedRow)[...this.grid.querySelectorAll('tr[data-id]')].find(n=>n.dataset.id===focusedRow)?.focus({preventScroll:true});
      this.pager.replaceChildren(el('span',this.connected()?`${rows.length?((this.page-1)*this.p.pageSize+1):0}–${Math.min(this.page*this.p.pageSize,rows.length)} / ${rows.length}`:t('unknown')));
      this.pager.append(this.selectControl('rows',[10,20,50,100].map(v=>[String(v),`${v} / ${t('page')}`]),String(this.p.pageSize),v=>{this.p.pageSize=Number(v);this.page=1;this.persist();this.renderGrid();}));
      const prev=iconButton('previous',()=>{this.page--;this.renderGrid();}),next=iconButton('next',()=>{this.page++;this.renderGrid();});prev.disabled=this.page===1;next.disabled=this.page===pages;
      this.pager.append(prev,el('span',`${this.page} / ${pages}`),next);
    }
    choose(row){this.p.focus=row.id;if(this.p.mode==='list')this.p.mode='split';this.persist();this.paint();}
    created(row){this.p.focus=row.id;this.p.mode='split';this.p.phase='';this.p.type='';this.p.tasks=true;this.persist();this.jobs.unshift({id:crypto.randomUUID(),scope:this.key,targetId:row.id,target:row.spec?.name??row.name,action:'created',requester:this.adapter.requester(),started:Date.now(),ended:Date.now(),status:'succeeded',source:this.adapter.source,result:''});this.saveJobs();this.paint();}
    async renderDetail(force=false){
      if(this.p.mode==='list'||this.root.hidden){this.suspend();return;}
      const row=this.rows.find(r=>r.id===this.p.focus),signature=JSON.stringify([row?.id,row?.revision,row?.state,this.tab,document.documentElement.lang,this.connected(),this.connection.error?.status]);
      if(signature===this.signature&&!force)return;this.signature=signature;const generation=++this.generation;this.cleanup?.();this.cleanup=null;
      this.detail.replaceChildren();if(!row){this.detail.append(el('p',t('select'),'ops-empty'));return;}
      const heading=el('header'),name=el('h2',row.name);heading.append(name,iconButton(this.p.mode==='detail'?'split':'detail',()=>{this.p.mode=this.p.mode==='detail'?'split':'detail';this.persist();this.paint();}));
      this.detail.append(heading);
      for(const action of row.actions??[]){const b=iconButton(action,()=>this.review(action,[row.id])),reason=M.eligibility(row,action,this.connected());b.disabled=Boolean(reason);if(reason)b.title=t(reason);heading.append(b);}
      const available=this.adapter.tabs(row);if(!available.includes(this.tab))this.tab=available[0];const tabs=el('div',null,'ops-tabs');tabs.role='tablist';
      available.forEach((key,i)=>{const b=button(key,()=>{this.tab=key;void this.renderDetail(true);});b.role='tab';b.tabIndex=key===this.tab?0:-1;b.setAttribute('aria-selected',String(key===this.tab));b.onkeydown=e=>{if(!['ArrowLeft','ArrowRight','Home','End'].includes(e.key))return;e.preventDefault();this.tab=available[e.key==='Home'?0:e.key==='End'?available.length-1:(i+(e.key==='ArrowRight'?1:available.length-1))%available.length];void this.renderDetail(true).then(()=>this.detail.querySelector('[aria-selected="true"]')?.focus());};tabs.append(b);});this.detail.append(tabs);
      const content=el('div',null,'ops-detail-content');content.role='tabpanel';content.tabIndex=0;content.setAttribute('aria-label',t(this.tab));this.detail.append(content);
      if(!this.connected()){content.append(el('p',t(this.connection.error?.status===403?'denied':'disconnected')));return;}
      content.append(el('p',t('loading')));
      try{const result=await this.adapter.detail(row,this.tab);if(generation!==this.generation)return;content.replaceChildren();
        if(result.pairs){const dl=el('dl',null,'ops-properties');for(const [key,value,link]of result.pairs){const group=el('div'),dt=el('dt',t(key)),dd=el('dd');
          const text=value==null?t('unknown'):typeof value==='object'?M.redact(JSON.stringify(value)):M.redact(value);dd.title=text;
          if(link){const b=el('button',text,'ops-name');b.onclick=link;dd.append(b);}
          else if(key==='state'||key==='health'){
            const code=value===t(row[key])?row[key]:value;
            const label=code!=null&&Object.hasOwn(g.OperationsCopy.rows,code)?t(code):text;
            const badge=el('span',label,'ops-status');
            badge.dataset.status=String(code??'unknown');dd.title=label;dd.append(badge);
          }else dd.textContent=text;
          if(/id|digest/i.test(key)&&value){const copy=button('copy',()=>navigator.clipboard.writeText(text).catch(()=>{}));dd.append(copy);}group.append(dt,dd);dl.append(group);}content.append(dl);}
        if(result.text!=null)content.append(el('pre',M.redact(result.text),'ops-log'));
        if(result.mount)this.cleanup=result.mount(content);
        for(const action of result.actions??[]){const b=button(action.label,action.run);b.disabled=Boolean(action.disabled);if(action.reason)b.title=t(action.reason);content.append(b);}
      }catch(error){if(generation===this.generation){content.replaceChildren(el('p',t(error.status===403?'denied':'error')));content.append(el('code',M.redact(error.code??'DETAIL_READ_FAILED')));}}
    }
    modal(title){const dialog=el('dialog',null,'ops-dialog');dialog.setAttribute('data-i18n-lock','');const head=el('header');head.append(el('h2',t(title)),button('close',()=>dialog.close()));dialog.append(head);document.body.append(dialog);dialog.addEventListener('close',()=>dialog.remove());dialog.showModal();return dialog;}
    filterDialog(){const d=this.modal('filter');for(const [key,field]of [['type','type'],['state','phase']]){const values=[...new Set(this.rows.map(r=>r[key]))].sort();d.append(this.selectControl(key,[['',t('all')],...values.map(v=>[v,t(v)])],this.p[field],v=>{this.p[field]=v;this.page=1;this.persist();this.paint();}));}}
    layoutDialog(){const d=this.modal('layout');d.append(this.selectControl('layout',[['split',t('split')],['list',t('list')],['detail',t('detail')]],this.p.mode,v=>{this.p.mode=v;this.suspend();this.persist();this.paint();d.close();}));}
    columnDialog(){const d=this.modal('columns');for(const key of definitions){const l=el('label',t(key)),c=el('input');c.type='checkbox';c.checked=this.p.columns.includes(key);c.disabled=key==='name';c.onchange=()=>{this.p.columns=c.checked?[...this.p.columns,key]:this.p.columns.filter(k=>k!==key);this.persist();this.renderGrid();};l.prepend(c);d.append(l);}d.append(this.selectControl('density',[['compact',t('compact')],['comfortable',t('comfortable')]],this.p.density,v=>{this.p.density=v;this.persist();this.layout();}));}
    savedViews(){const d=this.modal('views'),views=safeLoad(this.key+'.views',{}),name=el('input');name.maxLength=48;name.setAttribute('aria-label',t('name'));d.append(name,button('save',()=>{if(!name.value.trim())return;views[name.value.trim()]={...this.p,selected:[],focus:null};save(this.key+'.views',views);d.close();}));for(const [key,value]of Object.entries(views)){const b=el('button',key);b.onclick=()=>{this.p={...defaults,...value};this.selected.clear();this.persist();this.paint();d.close();};d.append(b);}}
    export(){const columns=this.p.columns.map(key=>({key,label:t(key)}));const rows=this.filtered().map(r=>Object.fromEntries(columns.map(c=>[c.key,this.value(r,c.key)])));const url=URL.createObjectURL(new Blob(['\ufeff'+M.csv(rows,columns)],{type:'text/csv;charset=utf-8'}));const a=el('a');a.href=url;a.download='inventory.csv';a.click();setTimeout(()=>URL.revokeObjectURL(url),0);}
    review(action,ids=[...this.selected]){const d=this.modal('review');d.append(el('h3',t(action)));const body=el('tbody'),table=el('table');table.append(body);d.append(table);
      for(const id of ids){const r=this.rows.find(x=>x.id===id),reason=M.eligibility(r,action,this.connected()),tr=el('tr');tr.append(el('td',r?.name??id),el('td',t(reason??'eligible')));body.append(tr);}
      let confirmation=null;if(action==='remove'){d.append(el('p',t('removeWarning')));const label=el('label',t('confirmRemoval'));confirmation=el('input');confirmation.type='checkbox';label.prepend(confirmation);d.append(label);}
      const run=button('apply',async()=>{if(confirmation&&!confirmation.checked)return;run.disabled=true;d.querySelectorAll('button').forEach(b=>b.disabled=true);await this.execute(ids,action);d.close();});const allowed=ids.some(id=>!M.eligibility(this.rows.find(r=>r.id===id),action,this.connected()));run.disabled=!allowed||Boolean(confirmation);if(confirmation)confirmation.onchange=()=>run.disabled=!allowed||!confirmation.checked;d.append(run);
    }
    async execute(ids,action){
      for(const id of ids){const row=this.rows.find(r=>r.id===id),reason=M.eligibility(row,action,this.connected());const job={id:crypto.randomUUID(),scope:this.key,targetId:id,target:row?.name??id,action,requester:this.adapter.requester(),started:Date.now(),status:reason?'failed':'running',result:reason??'',source:this.adapter.source};this.jobs.unshift(job);this.jobs=this.jobs.slice(0,100);this.p.tasks=true;this.saveJobs();this.renderTasks();if(reason)continue;
        try{await this.adapter.act(row,action);job.status=['start','stop','remove'].includes(action)?'waiting':'submitted';job.result='';}
        catch(error){job.status='failed';job.result=M.redact(error.code??(error.status===403?'denied':'REQUEST_FAILED'));job.ended=Date.now();}
        this.saveJobs();this.renderTasks();
      }await this.adapter.refresh();
    }
    saveJobs(){save(this.jobsKey,this.jobs);for(const ws of workspaces)if(ws!==this&&ws.jobsKey===this.jobsKey){ws.jobs=this.jobs;ws.renderTasks();}}
    renderTasks(){this.tasks.replaceChildren();const toggle=button('tasks',()=>{this.p.tasks=!this.p.tasks;this.persist();this.renderTasks();});toggle.setAttribute('aria-expanded',String(this.p.tasks));toggle.append(el('span',` (${this.jobs.length})`));this.tasks.append(toggle);if(!this.p.tasks)return;
      if(!this.jobs.length){this.tasks.append(el('p',t('notasks')));return;}
      const table=el('table'),head=el('tr');for(const k of ['actions','target','requester','state','started','elapsed','result'])head.append(el('th',t(k)));table.append(head);
      for(const job of this.jobs){const row=el('tr');const action=el('td'),b=button(job.action,()=>{const d=this.modal('tasks');for(const [k,v]of [['requestId',job.id],['target',job.target],['source',job.source],['result',job.result||t(job.status)]])d.append(el('p',t(k)),el('pre',String(v)));});action.append(b);row.append(action);for(const [index,v] of [job.target,job.requester,t(job.status),date(job.started),Math.floor(((job.ended??Date.now())-job.started)/1000),job.result?t(job.result):t(job.status)].entries()){const cell=el('td');if(index===2){const status=el('span',v,'ops-status');status.dataset.status=String(job.status??'unknown');cell.append(status);}else cell.textContent=v;row.append(cell);}table.append(row);}const wrap=el('div',null,'ops-task-scroll');wrap.append(table);this.tasks.append(wrap);
    }
  }
  document.getElementById('refresh-button')?.addEventListener('click',()=>{for(const ws of workspaces){ws.signature=null;void ws.renderDetail(true);}});
  g.OperationsWorkspace=Workspace;
})(globalThis);
