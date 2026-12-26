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
      g.dispatchEvent(new CustomEvent('native-parity:locale',{detail:{locale:select.value}}));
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
