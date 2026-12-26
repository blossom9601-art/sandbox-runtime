(() => {
  'use strict';
  const copy = {
  "en-US": [
    "Native containers and WebAssembly.",
    "Open the runtime using this computer’s account.",
    "Open Sandbox Runtime",
    "Language"
  ],
  "ko-KR": [
    "네이티브 컨테이너와 WebAssembly를 관리합니다.",
    "이 PC의 계정으로 런타임을 사용합니다.",
    "Sandbox Runtime 열기",
    "언어"
  ],
  "ja-JP": [
    "ネイティブコンテナと WebAssembly を管理します。",
    "このPCのアカウントでランタイムを使用します。",
    "Sandbox Runtimeを開く",
    "言語"
  ],
  "zh-CN": [
    "管理原生容器和 WebAssembly。",
    "使用此电脑的账户访问运行时。",
    "打开Sandbox Runtime",
    "语言"
  ],
  "fr-FR": [
    "Gérez les conteneurs natifs et WebAssembly.",
    "Accédez au runtime avec le compte de cet ordinateur.",
    "Ouvrir Sandbox Runtime",
    "Langue"
  ],
  "de-DE": [
    "Native Container und WebAssembly verwalten.",
    "Runtime mit dem Konto dieses Computers öffnen.",
    "Sandbox Runtime öffnen",
    "Sprache"
  ],
  "es-ES": [
    "Gestione contenedores nativos y WebAssembly.",
    "Acceda al runtime con la cuenta de este equipo.",
    "Abrir Sandbox Runtime",
    "Idioma"
  ]
};
  const surface = document.getElementById('runtime-welcome');
  const app = document.querySelector('.app-shell');
  // A start screen never creates a product session or changes runtime authorization.
  let locale = window.SandboxI18n?.resolveLocale() || 'en-US';
  function render() {
    const text = copy[locale] || copy['en-US'];
    surface.innerHTML = '<div class="welcome-brand login-brand"><span class="welcome-suite">SANDBOX WORKSPACE</span><h1 id="welcome-title">Sandbox Runtime</h1><p></p><img class="welcome-sticker" src="./assets/stickers/sandbox-01-manifest-workshop.webp" alt=""><div class="welcome-caption login-caption">SANDBOX WORKSPACE</div></div><div class="welcome-panel login-panel"><div class="welcome-card login-card"><img class="welcome-logo login-mark" src="./assets/sandbox-mark.png" alt="Sandbox Runtime"><h2>Sandbox Runtime</h2><p class="welcome-account"></p><button type="button" class="btn-login"></button></div></div>';
    surface.querySelector('.welcome-brand p').textContent=text[0];
    surface.querySelector('.welcome-account').textContent=text[1];
    // Reuse the existing offline locale preference on this start screen.
    const button=surface.querySelector('button');button.textContent=text[2];
    button.addEventListener('click',()=>{surface.hidden=true;app.inert=false;app.querySelector('button,a,input')?.focus();});
  }
  window.addEventListener('native-parity:locale',event=>{if(copy[event.detail?.locale]){locale=event.detail.locale;render();}});
  app.inert=true;render();
})();
