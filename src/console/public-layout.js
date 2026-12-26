// Optional portraits and customer graphics are not part of the open-source bundle.
(() => {
  const failure = event => {
    const image = event.target;
    if (!(image instanceof HTMLImageElement)) return;
    const link = new URL(image.src, document.baseURI);
    if (!link.pathname.includes('/assets/')) return;
    const name = link.pathname.split('/').pop();
    if (!image.dataset.communityFallback) {
      const registered = {'comment-info.svg':'file', 'sylvara-detail-loading.svg':'refresh',
        'dropdown-chevron.svg':'chevron', 'settings-icon.svg':'settings',
        'container-storage-icon.svg':'grid', 'wasm-icon.svg':'project'};
      if (Object.hasOwn(registered, name)) {
        image.dataset.communityFallback = 'true';
        image.src = new URL('assets/icons/'+registered[name]+'.svg',document.baseURI).href;
        return;
      }
    }
    const control = image.closest('button,a');
    if (control && !control.innerText.trim()) {
      const label = control.getAttribute('aria-label') || control.title || image.alt;
      if (label) {
        control.style.width='auto';
        control.style.maxWidth='100%';
        control.append(document.createTextNode(label));
      }
    }
    image.hidden = true;
  };
  document.addEventListener('error',failure,true);
  for (const image of document.images) if(image.complete && !image.naturalWidth) failure({target:image});
})();
