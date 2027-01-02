/* Page-level actions share the navigation footer; original controls keep listeners. */
(() => {
  const mappings = [
    ['#settings-surface', '.settings-actions'],
    ['#panel-settings', '.settings-actions']
  ];
  for (const [pageSelector, actionSelector] of mappings) {
    const page = document.querySelector(pageSelector);
    const actions = page?.querySelector(actionSelector);
    if (!page || !actions || page.querySelector(':scope > .native-page-action-footer')) continue;
    const footer = document.createElement('footer');
    footer.className = 'native-page-action-footer';
    footer.append(actions);
    page.classList.add('native-page-has-actions');
    page.append(footer);
  }
})();

/* Stackflow navigation. Existing command handlers own routing, access and drafts. */
;(() => {
  'use strict';
  const mount = () => {
    const root=document.documentElement, stack=root.dataset.swProduct==='stackliner';
    const q=(s,el=document)=>el.querySelector(s);
    const shell=q(stack?'#app-shell':'#appShell'), nav=q('#primaryNavigation');
    if(!shell || !nav || root.hasAttribute('data-sf')) return;
    const bar=q('.native-global-topbar',shell), side=nav.closest('.sidebar');
    const search=q('#header-search',bar), tools=q('.topbar-actions',shell);
    if(!bar || !side || !search || !tools) return;
    const create=(tag,cls)=>Object.assign(document.createElement(tag),{className:cls});
    const tabbar=create('div','sf-switch'), pane=create('div','sf-sections');
    const notify=q(stack?'#header-signals':'#notification-button');
    const refresh=q('#refresh-button');
    tabbar.setAttribute('data-i18n-lock','');
    pane.setAttribute('data-i18n-lock','');
    side.dataset.sfRail='';
    bar.insertBefore(tabbar,search);
    if(refresh)search.after(refresh);
    nav.after(pane,tools);
    const titles={
      en:['Runtime','Workspace','Monitoring','Manage','Cluster','Workloads','Navigation','Activity'],
      ko:['런타임','작업 공간','모니터링','관리','클러스터','워크로드','탐색','활동'],
      ja:['ランタイム','ワークスペース','監視','管理','クラスター','ワークロード','ナビゲーション','アクティビティ'],
      zh:['运行时','工作区','监控','管理','集群','工作负载','导航','活动'],
      de:['Laufzeit','Arbeitsbereich','Monitoring','Verwaltung','Cluster','Workloads','Navigation','Aktivität'],
      fr:['Exécution','Espace de travail','Supervision','Gestion','Cluster','Charges','Navigation','Activité'],
      es:['Ejecución','Espacio de trabajo','Supervisión','Gestión','Clúster','Cargas','Navegación','Actividad']
    };
    const groups=stack?[
      [4,'overview','@topology','fleet','gateway'],
      [5,'sandboxes','wasm','studio'],
      [2,'@signals','@release','ha'],
      [3,'secrets','security','settings','resources']
    ]:[
      [0,'overview','workloads','wasm'],
      [1,'images','storage','networks','secrets'],
      [2,'notifications','conformance'],
      [3,'policy','settings','resources']
    ];
    function nameOf(el) {
      const copy=el.cloneNode(true);
      copy.querySelectorAll('img,.ops-inventory-count,.badge,.sr-only,[hidden]').forEach(i=>i.remove());
      return copy.textContent.trim().replace(/\s+/g,' ') || el.getAttribute('aria-label') || el.title;
    }
    const permitted=el=>el && !el.hidden && !el.disabled && !el.classList.contains('is-hidden') && el.getAttribute('aria-disabled')!=='true' && el.style.display!=='none';
    const all=new Map();
    function visit(id) {
      const target=all.get(id);
      if(!permitted(target)) return;
      if(stack && (id.startsWith('@') || id==='overview')) {
        const home=all.get('overview');
        if(!permitted(home))return;
        if(shell.dataset.activePanel!=='overview')home.click();
        if(shell.dataset.activePanel==='overview')q('[data-command-tab="'+(id==='overview'?'overview':id.slice(1))+'"]')?.click();
      } else target.click();
      schedule();
    }
    function button(label,key) {
      const item=create('button','sf-link');
      item.type='button'; item.dataset.sfKey=key;item.title=label;
      const text=create('span','sf-name');text.textContent=label;
      item.append(text);return item;
    }
    function update(el,nodes) {
      const prev=document.activeElement;
      const key=el.contains(prev)?prev.dataset.sfKey:null;
      el.replaceChildren(...nodes);
      if(key)nodes.find(n=>n.dataset.sfKey===key)?.focus({preventScroll:true});
    }
    // One destination per rail button. Only existing authorized routes feed the section list.
    const rail=create('nav','sf-rail'), menu=create('div','sf-menu');
    const lookup={0:'dashboard',1:'grid',2:'checklist',3:'policy',4:'dashboard',5:'brand'};
    const copy={
      en:['Settings','View','Tools','Help','Search this view','Expand navigation','Collapse navigation','Compact rows','Comfortable rows','Recent pages','Keyboard shortcuts','Switch section','Move through menus','Close menu','Use the left rail to choose a section. Select a page beside it.','Open the command console','Start page','Clear recent pages','Choose a section'],
      ko:['설정','보기','도구','도움말','현재 화면 검색','탐색 펼치기','탐색 접기','행 간격 좁게','행 간격 넓게','최근 페이지','키보드 단축키','기능 그룹 이동','메뉴 이동','메뉴 닫기','왼쪽 아이콘으로 기능 그룹을 고르고 옆 목록에서 페이지를 선택하세요.','명령 콘솔 열기','시작 화면','최근 목록 비우기','기능 그룹 선택'],
      ja:['設定','表示','ツール','ヘルプ','この画面を検索','ナビゲーションを展開','ナビゲーションを折りたたむ','行間を狭くする','行間を広げる','最近のページ','キーボードショートカット','セクションの切り替え','メニュー内の移動','メニューを閉じる','左のアイコンでセクションを選び、隣の一覧からページを開きます。','コマンドコンソールを開く','スタートページ','履歴をクリア','セクションを選択'],
      zh:['设置','视图','工具','帮助','搜索当前视图','展开导航','收起导航','紧凑行距','宽松行距','最近的页面','键盘快捷键','切换分区','浏览菜单','关闭菜单','点击左侧图标选择分区，再从旁边的列表中打开页面。','打开命令控制台','起始页','清空最近记录','选择分区'],
      fr:['Paramètres','Affichage','Outils','Aide','Rechercher dans cette vue','Développer la navigation','Réduire la navigation','Lignes compactes','Lignes espacées','Pages récentes','Raccourcis clavier','Changer de section','Parcourir les menus','Fermer le menu','Choisissez une section à gauche puis une page dans la liste adjacente.','Ouvrir la console de commandes','Page de démarrage','Effacer les pages récentes','Choisir une section'],
      de:['Einstellungen','Ansicht','Werkzeuge','Hilfe','Ansicht durchsuchen','Navigation erweitern','Navigation einklappen','Kompakte Zeilen','Lockere Zeilen','Zuletzt besucht','Tastenkürzel','Bereich wechseln','Im Menü bewegen','Menü schließen','Wählen Sie links einen Bereich und daneben die gewünschte Seite aus.','Befehlskonsole öffnen','Startseite','Verlauf leeren','Bereich auswählen'],
      es:['Ajustes','Vista','Herramientas','Ayuda','Buscar en esta vista','Expandir navegación','Contraer navegación','Filas compactas','Filas espaciadas','Páginas recientes','Atajos de teclado','Cambiar de sección','Navegar por menús','Cerrar menú','Elige una sección a la izquierda y abre una página en la lista contigua.','Abrir consola de comandos','Página de inicio','Borrar páginas recientes','Elegir sección']
    };
    const words=()=>copy[root.lang.slice(0,2)]||copy.en;
    const input=q('input',search),toggle=q('#sidebar-toggle',side);
    const currentText=()=>titles[root.lang.slice(0,2)]||titles.en;
    for(const node of [rail,menu]) node.setAttribute('data-i18n-lock','');
    rail.id='sf-rail';menu.id='sf-commands';menu.hidden=true;menu.setAttribute('role','menu');
    nav.before(rail);
    shell.append(menu);
    const recent=[];
    let openAt=-1,available=[],lastPage='',railSig='',locale='';
    function pageLabel(key) {
      const el=all.get(key);
      return !el?'':key==='notifications'?(el.title||el.getAttribute('aria-label')):nameOf(el);
    }
    function jump(index) {
      const group=available[index];
      if(!group)return;
      if(root.dataset.sidebar==='collapsed' && toggle)toggle.click();
      const key=group.slice(1).includes(lastPage)?lastPage:group[1];
      if(key!==lastPage)visit(key);
    }
    function dismiss(focus=false) {
      if(openAt<0)return;
      const btn=tabbar.children[openAt];
      openAt=-1;menu.hidden=true;menu.replaceChildren();
      btn?.setAttribute('aria-expanded','false');
      if(focus)btn?.focus({preventScroll:true});
    }
    function place() {
      if(openAt<0)return;
      const rect=tabbar.children[openAt].getBoundingClientRect();
      menu.style.left=Math.max(6,Math.min(innerWidth-menu.offsetWidth-6,rect.left))+'px';
      menu.style.top=(bar.getBoundingClientRect().bottom+3)+'px';
    }
    // Commands reuse the console's mounted controls and their authorization checks.
    const desktopLabels={
      en:['File','Exit','New container','Run WASM','Split left and right','Split top and bottom','Refresh','Discard unsaved changes and exit?','Close this tab to exit.'],
      ko:['파일','나가기','컨테이너 만들기','WASM 실행','좌우 분할','상하 분할','새로고침','저장하지 않은 변경 사항을 버리고 나갈까요?','이 탭을 닫으면 종료됩니다.'],
      ja:['ファイル','終了','コンテナを作成','WASM を実行','左右に分割','上下に分割','更新','未保存の変更を破棄して終了しますか？','このタブを閉じて終了してください。'],
      zh:['文件','退出','新建容器','运行 WASM','左右拆分','上下拆分','刷新','放弃未保存的更改并退出？','请关闭此标签页退出。'],
      fr:['Fichier','Quitter','Créer un conteneur','Exécuter WASM','Diviser gauche/droite','Diviser haut/bas','Actualiser','Quitter sans enregistrer les modifications ?','Fermez cet onglet pour quitter.'],
      de:['Datei','Beenden','Container erstellen','WASM ausführen','Nebeneinander teilen','Untereinander teilen','Aktualisieren','Ungespeicherte Änderungen verwerfen und beenden?','Schließen Sie diesen Tab zum Beenden.'],
      es:['Archivo','Salir','Crear contenedor','Ejecutar WASM','Dividir en columnas','Dividir en filas','Actualizar','¿Descartar los cambios sin guardar y salir?','Cierre esta pestaña para salir.']
    };
    const desktopWords=()=>desktopLabels[root.lang.slice(0,2)]||desktopLabels.en;
    const glyphs={overview:'dashboard',workloads:'service',sandboxes:'service',wasm:'project',
      images:'file',storage:'grid',networks:'link',secrets:'key',policy:'shield',security:'shield',
      resources:'users',settings:'policy',notifications:'bell',conformance:'checklist',
      studio:'plus',fleet:'organization',gateway:'link',ha:'health','@signals':'alert','@topology':'grid','@release':'approval'};
    function open(index,reverse=false) {
      dismiss();
      const owner=tabbar.children[index],w=words(),d=desktopWords();
      if(!owner)return;
      openAt=index;
      owner.setAttribute('aria-expanded','true');
      owner.scrollIntoView({block:'nearest',inline:'nearest'});
      menu.setAttribute('aria-labelledby',owner.id);
      function add(label,fn,glyph,shortcut,id) {
        const el=create(fn?'button':'div',fn?'sf-action':'sf-instruction');
        if(glyph){
          const img=create('img','sf-command-icon');
          img.src=(stack?'/console/':'./')+'assets/icons/'+glyph+'.svg';
          img.alt='';img.setAttribute('aria-hidden','true');el.append(img);
        }
        const name=create('span','sf-action-name');name.textContent=label;el.append(name);
        if(shortcut){const kb=create('kbd','sf-kbd');kb.textContent=shortcut;el.append(kb);}
        if(fn){
          el.type='button';el.tabIndex=-1;el.setAttribute('role','menuitem');
          if(id)el.dataset.sfAction=id;
          el.onclick=ev=>{dismiss(true);fn(ev);};
        }
        menu.append(el);
      }
      function heading(value){
        const row=create('div','sf-caption');row.textContent=value;menu.append(row);
      }
      function split(){
        if(!menu.childElementCount)return;
        const line=create('div','sf-divider');line.setAttribute('role','separator');menu.append(line);
      }
      function route(key,label){
        if(permitted(all.get(key)))add(label||pageLabel(key),()=>visit(key),glyphs[key]||'file',null,key);
      }
      function createResource(key,label){
        if(!permitted(all.get(key)))return;
        add(label,()=>{
          visit(key);
          requestAnimationFrame(()=>{
            const action=q('#create-button');
            if(shell.dataset.activeView===key&&permitted(action)&&action.getClientRects().length)action.click();
          });
        },key==='workloads'?'plus':'project',null,'new-'+key);
      }
      if(index===0){
        if(stack){route('studio');route('sandboxes');route('wasm');}
        else{createResource('workloads',d[2]);createResource('wasm',d[3]);route('images');}
        const entries=recent.filter(id=>id!==lastPage && !(stack?['studio','sandboxes','wasm']:['images']).includes(id) && permitted(all.get(id))).slice(0,3);
        if(entries.length){heading(w[9]);entries.forEach(id=>route(id));add(w[17],()=>recent.splice(0),'trash');}
        split();
        add(d[1],ev=>{
          if(!ev.isTrusted)return;
          if(q('[data-dirty="true"]')&&!window.confirm(d[7]))return;
          window.close();
          // A browser tab opened by the user can refuse window.close().
          setTimeout(()=>{if(!window.closed&&!document.hidden)window.alert(d[8]);},1000);
        },'logout',root.hasAttribute('data-runtime-caption')?'Alt+F4':null,'exit');
      }else if(index===1){
        if(permitted(toggle))add(w[root.dataset.sidebar==='collapsed'?5:6],()=>toggle.click(),'sidebar','Ctrl+B','sidebar');
        add(w[root.dataset.rowSize==='compact'?8:7],()=>{
          root.dataset.rowSize=root.dataset.rowSize==='compact'?'regular':'compact';
          try{localStorage.setItem('sf.rows.'+root.dataset.swProduct,root.dataset.rowSize);}catch{}
        },'sort',null,'density');
        heading(w[18]);
        available.forEach(([group],n)=>add(currentText()[group],()=>jump(n),['dashboard','grid','checklist','policy'][n],'Alt+'+(n+1)));
      }else if(index===2){
        if(input&&!input.disabled)add(w[4],()=>{input.focus();input.select();},'search','/','search');
        if(permitted(refresh))add(d[6],()=>refresh.click(),'refresh',null,'refresh');
        if(!stack&&globalThis.SandboxAgentReport) {
          const report=globalThis.SandboxAgentReport;
          add(report.label(),report.open,'audit',null,'agent-report');
        }
        const cli=q('#command-button');
        if(!stack && permitted(cli) && (!cli.classList.contains('hidden')||lastPage==='notifications')){
          const launchConsole=()=>{
            if(lastPage==='notifications'&&cli.classList.contains('hidden'))visit('workloads');
            if(permitted(cli)&&!cli.classList.contains('hidden'))cli.click();
          };
          split();
          add(w[15],launchConsole,'service',null,'cli');
          for(const [mode,text,glyph] of [['cols',d[4],'sidebar'],['rows',d[5],'menu']]){
            add(text,()=>{launchConsole();requestAnimationFrame(()=>{
              const button=q('#cli-'+mode);
              if(permitted(button)&&button.getClientRects().length)button.click();
            });},glyph,null,'cli-'+mode);
          }
        }
        split();
        (stack?['@topology','@signals','fleet','gateway','ha','@release']:['storage','networks','notifications','conformance']).forEach(id=>route(id));
      }else if(index===3){
        route('settings');route('resources');split();
        const access=globalThis.ConsoleAccessPages;
        if(access && permitted(all.get('settings'))){
          for(const id of access.items) {
            const glyph={ip:'organization',mfa:'key',sessions:'audit',out:'link',local:'shield'}[id];
            add(access.text(id),()=>{visit('settings');access.open(id);},glyph,null,'access-'+id);
          }
          split();
        }
        route(stack?'security':'policy');route('secrets');
      }else{
        heading(stack?'Stackliner':'Sandbox Runtime');
        route('overview',w[16]);add(w[14]);
        heading(w[10]);add(w[4],null,null,'/');add(w[11],null,null,'Alt+1…'+available.length);
        add(w[6],null,null,'Ctrl+B');add(w[12],null,null,'← ↑ ↓ →');add(w[13],null,null,'Esc');
      }
      if(menu.lastChild?.classList.contains('sf-divider'))menu.lastChild.remove();
      menu.hidden=false;place();menu.scrollTop=reverse?menu.scrollHeight:0;
      const choices=menu.querySelectorAll('button');
      choices[reverse?choices.length-1:0]?.focus({preventScroll:true});
    }
    function configureMenus(){
      const w=words();
      const list=[desktopWords()[0],w[1],w[2],w[0],w[3]].map((name,index)=>{
        const item=button(name,'menu-'+index);
        item.id='sf-menu-'+index;
        item.setAttribute('aria-haspopup','menu');item.setAttribute('aria-controls',menu.id);
        item.setAttribute('aria-expanded','false');
        item.onclick=()=>openAt===index?dismiss(true):open(index);
        item.addEventListener('pointerenter',ev=>{if(ev.pointerType==='mouse'&&openAt>=0&&openAt!==index)open(index);});
        return item;
      });
      update(tabbar,list);
      tabbar.setAttribute('role','group');tabbar.setAttribute('aria-label',currentText()[6]);
      rail.setAttribute('aria-label',w[18]);
    }
    try {if(localStorage.getItem('sf.rows.'+root.dataset.swProduct)==='compact')root.dataset.rowSize='compact';}catch{}
    window.addEventListener('resize',place);
    window.addEventListener('blur',()=>dismiss());
    document.addEventListener('pointerdown',e=>{if(!menu.contains(e.target)&&!tabbar.contains(e.target))dismiss();},true);
    document.addEventListener('keydown',e=>{
      if(!shell.getClientRects().length || shell.closest('[hidden],.is-hidden') || e.isComposing || e.defaultPrevented)return;
      const inside=menu.contains(e.target),owner=e.target.closest('.sf-switch .sf-link');
      const code=e.key;
      const stop=()=>{e.preventDefault();e.stopPropagation();};
      if(code==='Escape'&&openAt>=0){stop();dismiss(true);return;}
      if(code==='Tab'&&openAt>=0){dismiss(true);return;}
      if(inside||owner){
        if(code==='ArrowLeft'||code==='ArrowRight'){
          stop();const i=((openAt>=0?openAt:[...tabbar.children].indexOf(owner))+(code==='ArrowLeft'?tabbar.children.length-1:1))%tabbar.children.length;
          if(openAt>=0)open(i);else tabbar.children[i].focus();return;
        }
        if(owner&&['ArrowDown','ArrowUp'].includes(code)){
          stop();open([...tabbar.children].indexOf(owner),code==='ArrowUp');return;
        }
        if(inside&&['ArrowDown','ArrowUp','Home','End'].includes(code)){
          stop();const choices=[...menu.querySelectorAll('button')],n=choices.length;
          const pos=code==='Home'?0:code==='End'?n-1:(choices.indexOf(document.activeElement)+(code==='ArrowUp'?n-1:1))%n;
          choices[pos]?.focus();return;
        }
      }
      if(e.target.closest('input,textarea,select,[contenteditable=true]')||document.querySelector('dialog[open]')||
        [...document.querySelectorAll('[aria-modal=true]')].some(n=>n.getAttribute('aria-hidden')!=='true' && n.getClientRects().length && getComputedStyle(n).visibility==='visible' && n.getBoundingClientRect().left<innerWidth))return;
      if(code==='F1'){stop();const help=tabbar.children.length-1;if(openAt===help)dismiss(true);else open(help);return;}
      if(e.ctrlKey&&!e.altKey&&!e.shiftKey&&code.toLowerCase()==='b'&&permitted(toggle)){stop();dismiss();toggle.click();return;}
      if(e.altKey&&!e.ctrlKey&&!e.shiftKey&&/^[1-4]$/.test(code)&&available[Number(code)-1]){stop();dismiss();jump(Number(code)-1);}
    },true);
    let last='',pending=false;
    function render() {
      pending=false;all.clear();
      const txt=currentText();
      for (const el of nav.querySelectorAll('button, a[href]')) {
        const key=el.dataset.view||el.dataset.panel||(el.tagName==='A'?'studio':'ha');
        if(!permitted(el))continue;
        all.set(key,el);
        const label=nameOf(el);
        if(label && el.title!==label)el.title=label;
        if(label && el.getAttribute('aria-label')!==label)el.setAttribute('aria-label',label);
      }
      if(stack && all.has('overview')) {
        for(const t of shell.querySelectorAll('button[data-command-tab]'))if(permitted(t))all.set('@'+t.dataset.commandTab,t);
      } else if(!stack && permitted(notify)) all.set('notifications',notify);
      let active=stack?shell.dataset.activePanel:shell.dataset.activeView;
      active=active||nav.querySelector('.is-active')?.dataset.panel||nav.querySelector('.active')?.dataset.view||'overview';
      const cmd=q('#panel-overview')?.dataset.commandView;
      if(stack && active==='overview' && cmd && cmd!=='overview' && all.has('@'+cmd))active='@'+cmd;
      if(stack && all.get('ha')?.matches('.is-active,.active,[aria-current=page]')) active='ha';
      available=groups.map(([i,...ids])=>[i,...ids.filter(id=>all.has(id))]).filter(g=>g.length>1);
      const cur=available.find(g=>g.includes(active))||available[0];
      if(!cur){dismiss();rail.replaceChildren();pane.replaceChildren();last=railSig='';return;}
      if(locale!==root.lang || !tabbar.childElementCount){
        locale=root.lang;dismiss();configureMenus();
      }
      if(active!==lastPage){
        dismiss();lastPage=active;
        if(all.has(active)){
          const pos=recent.indexOf(active);
          if(pos>=0)recent.splice(pos,1);
          recent.unshift(active);recent.length=Math.min(recent.length,6);
        }
      }
      const next=JSON.stringify([root.lang,available]);
      if(next!==railSig){
        railSig=next;dismiss();
        update(rail,available.map(([group],i)=>{
          const el=button(txt[group],String(group)),icon=create('img','sf-symbol');
          el.className='sf-group';icon.alt='';icon.setAttribute('aria-hidden','true');icon.src=(stack?'/console/':'./')+'assets/icons/'+lookup[group]+'.svg';
          el.setAttribute('aria-label',txt[group]);el.setAttribute('aria-controls','sf-pages');
          el.setAttribute('aria-keyshortcuts','Alt+'+(i+1));el.title=txt[group]+'  ·  Alt+'+(i+1);
          el.replaceChildren(icon);el.onclick=()=>jump(i);return el;
        }));
      }
      for(const item of rail.children)item.setAttribute('aria-pressed',String(item.dataset.sfKey===String(cur[0])));
      pane.id='sf-pages';
      const rows=cur.slice(1).map(id=>{
        const el=all.get(id);
        const label=id==='notifications'?(el.title||el.getAttribute('aria-label')):nameOf(el);
        return [id,label,q('.ops-inventory-count',el)?.textContent.trim()||''];
      });
      const sig=JSON.stringify([root.lang,cur[0],active,rows]);
      if(sig===last)return;
      last=sig;
      const heading=create('strong','sf-heading');heading.textContent=txt[cur[0]];
      pane.setAttribute('role','navigation');pane.setAttribute('aria-label',txt[cur[0]]);
      update(pane,[heading,...rows.map(([key,label,count])=>{
        const b=button(label,key);
        if(count){const n=create('span','sf-count');n.textContent=count;b.append(n);}
        if(key===active)b.setAttribute('aria-current','page');
        b.onclick=()=>visit(key);
        return b;
      })]);
    }
    function schedule() {
      if(!pending){pending=true;requestAnimationFrame(render);}
    }
    if(stack)nav.addEventListener('click',event=>{
      if(event.target.closest('[data-panel="overview"]'))q('[data-command-tab="overview"]')?.click();
    });
    const watcher=new MutationObserver(schedule);
    watcher.observe(nav,{subtree:true,childList:true,characterData:true,attributes:true,attributeFilter:['class','disabled','hidden','aria-disabled']});
    watcher.observe(root,{attributes:true,attributeFilter:['lang']});
    watcher.observe(shell,{attributes:true,attributeFilter:['data-active-panel','data-active-view','class']});
    const overview=q('#panel-overview');
    if(overview)watcher.observe(overview,{attributes:true,attributeFilter:['data-command-view']});
    for(const b of shell.querySelectorAll('[data-command-tab]'))watcher.observe(b,{childList:true,subtree:true,characterData:true});
    if(notify)watcher.observe(notify,{attributes:true,attributeFilter:['title','aria-label']});
    root.dataset.sf='stackflow';
    render();
  };
  if(document.readyState==='loading')document.addEventListener('DOMContentLoaded',mount,{once:true});
  else mount();
})();

/* Workspace entry. Keep the product's own form, events and authentication state. */
;(() => {
  'use strict';
  function init() {
    const root = document.getElementById('runtime-welcome') || document.getElementById('login-shell');
    if (!root) return;
    const local = root.id === 'runtime-welcome';
    const labels = {
      en: ['Local workspace', 'Fleet orchestration', 'Show', 'Hide'],
      ko: ['로컬 작업 공간', '클러스터 통합 관리', '보기', '숨기기'],
      ja: ['ローカルワークスペース', 'クラスターの統合管理', '表示', '隠す'],
      zh: ['本地工作区', '集群编排', '显示', '隐藏'],
      fr: ['Espace de travail local', 'Orchestration de clusters', 'Afficher', 'Masquer'],
      de: ['Lokaler Arbeitsbereich', 'Cluster-Orchestrierung', 'Anzeigen', 'Ausblenden'],
      es: ['Espacio de trabajo local', 'Orquestación de clústeres', 'Mostrar', 'Ocultar']
    };
    function add(parent, cls) {
      const node = document.createElement('div');
      node.className = cls;
      parent.append(node);
      return node;
    }
    function decorate() {
      const brand = root.querySelector('.login-brand');
      const card = root.querySelector('.login-card');
      if (!brand || !card) return;
      if (!brand.querySelector('.entry-art')) {
        const art = add(brand, 'entry-art');
        art.setAttribute('aria-hidden','true');
        const lattice = add(art, 'entry-grid');
        for (let i=0; i<4; i++) add(lattice, 'entry-contact');
        for (let i=0; i<3; i++) {
          const layer = add(art,'entry-layer layer-' + i);
          add(layer, 'entry-slab');
        }
        const top = art.querySelector('.layer-2 .entry-slab');
        for (let i=0; i < (local ? 1 : 4); i++) add(top, 'entry-die');
      }
      if (local && !card.querySelector('.eyebrow')) {
        const suite = add(card, 'eyebrow');
        suite.textContent = 'Sandbox Workspace';
        card.querySelector('h2').before(suite);
      }
      if (!card.querySelector('.native-language') && window.NativeShellParity?.mountLocale) {
        window.NativeShellParity.mountLocale(card);
      }
      const toggle = card.querySelector('[data-native-password-toggle="login-password"]');
      if (toggle && !toggle.hasAttribute('data-entry-toggle')) {
        toggle.setAttribute('data-entry-toggle','');
        new MutationObserver(translate).observe(toggle, {attributes:true, attributeFilter:['aria-pressed']});
      }
      translate();
    }
    function translate() {
      const words = labels[document.documentElement.lang.split('-')[0]] || labels.en;
      const heading = root.querySelector(local ? '.welcome-card h2' : '.login-brand-copy p');
      if (heading && heading.textContent !== words[local ? 0 : 1]) heading.textContent = words[local ? 0 : 1];
      const toggle = root.querySelector('[data-entry-toggle]');
      if (toggle) {
        const action = words[toggle.getAttribute('aria-pressed') === 'true' ? 3 : 2];
        if (toggle.textContent !== action) toggle.textContent = action;
      }
    }
    // Runtime rebuilds the welcome panel on each locale change.
    new MutationObserver(decorate).observe(root, {childList:true});
    new MutationObserver(translate).observe(document.documentElement, {attributes:true, attributeFilter:['lang']});
    window.addEventListener('native-parity:locale', decorate);
    decorate();
  }
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init, {once:true});
  else init();
})();
