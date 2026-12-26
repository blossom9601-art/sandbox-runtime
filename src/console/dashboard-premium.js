// Keep preferences and the language selector in one form with one save path.
(() => {
  const cancel = document.getElementById('settings-cancel');
  const labels = { en:'Cancel', ko:'취소', ja:'キャンセル', zh:'取消', fr:'Annuler', de:'Abbrechen', es:'Cancelar' };
  function sync() {
    cancel.textContent = labels[document.documentElement.lang.split('-')[0]] || labels.en;
  }
  new MutationObserver(sync).observe(document.documentElement, {attributes:true, attributeFilter:['lang']});
  sync();
})();
