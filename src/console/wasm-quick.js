(() => {
  const copy = {
    en:["Run a component","Choose a .wasm file or use the built-in example. Check the preview, then run it.","Use hello.wasm","File checked","Output","Time","Receipt","No network or host files","Finished","Choose a component","This file is a core module. Choose a WASI component."],
    ko:["컴포넌트 실행","파일이나 예제를 선택하세요. 검사 결과를 확인한 뒤 실행할 수 있습니다.","hello.wasm 예제 사용","파일 검사 완료","실행 결과","실행 시간","실행 기록","네트워크와 호스트 파일 접근 차단","실행 완료","컴포넌트 선택","코어 모듈입니다. WASI 컴포넌트를 선택하세요."],
    ja:["コンポーネント実行","ファイルまたは例を選び、確認して実行します。","hello.wasm を試す","ファイル確認済み","出力","時間","実行記録","ネットワークとホストファイルへのアクセスなし","実行完了","コンポーネントを選択","コアモジュールです。WASI コンポーネントを選んでください。"],
    zh:["运行组件","选择文件或内置示例。检查后即可运行。","使用 hello.wasm 示例","已检查文件","输出","时间","运行记录","禁止访问网络和主机文件","运行完成","选择组件","这是核心模块。请选择 WASI 组件。"],
    fr:["Exécuter un composant","Choisissez un fichier ou l’exemple, vérifiez puis exécutez.","Essayer hello.wasm","Fichier vérifié","Sortie","Durée","Reçu","Réseau et fichiers hôtes bloqués","Terminé","Choisir un composant","Module de base. Sélectionnez un composant WASI."],
    de:["Komponente ausführen","Datei oder Beispiel wählen, prüfen und ausführen.","hello.wasm testen","Datei geprüft","Ausgabe","Dauer","Beleg","Kein Zugriff auf Netzwerk oder Hostdateien","Abgeschlossen","Komponente wählen","Kernmodul erkannt. Bitte WASI-Komponente wählen."],
    es:["Ejecutar componente","Elija un archivo o el ejemplo. Revíselo y ejecútelo.","Probar hello.wasm","Archivo comprobado","Salida","Duración","Recibo","Sin acceso a red ni archivos del equipo","Finalizado","Elegir componente","Módulo básico. Elija un componente WASI."]
  };
  const jobs = {
  "en": [
    "Try checkpoints",
    "Completed",
    "Resumed at",
    "Compilations",
    "Reused",
    "Unverified controls",
    "Run 1–10 and save progress. Run again to resume."
  ],
  "ko": [
    "체크포인트 체험",
    "처리 완료",
    "이어받은 단계",
    "컴파일",
    "재사용",
    "확인되지 않은 격리 항목",
    "1부터 10까지 더하고 저장합니다. 다시 누르면 저장한 지점부터 이어갑니다."
  ],
  "ja": [
    "チェックポイントを試す",
    "完了",
    "再開位置",
    "コンパイル",
    "再利用",
    "未確認の制御",
    "1〜10 を合計して保存し、次回は続きから実行します。"
  ],
  "zh": [
    "体验检查点",
    "已完成",
    "恢复位置",
    "编译",
    "重用",
    "未确认的隔离项",
    "累加 1 到 10 并保存。再次单击以继续。"
  ],
  "fr": [
    "Tester la reprise",
    "Terminé",
    "Reprise",
    "Compilations",
    "Réutilisations",
    "Contrôles non vérifiés",
    "Additionne 1 à 10 et enregistre la progression. Cliquez à nouveau pour reprendre."
  ],
  "de": [
    "Fortsetzung testen",
    "Fertig",
    "Fortgesetzt ab",
    "Kompiliert",
    "Wiederverwendet",
    "Unbestätigte Kontrollen",
    "Addiert 1 bis 10 und speichert den Stand. Erneut klicken zum Fortsetzen."
  ],
  "es": [
    "Probar reanudación",
    "Completado",
    "Reanudado en",
    "Compilaciones",
    "Reutilizaciones",
    "Controles sin verificar",
    "Suma del 1 al 10 y guarda el progreso. Pulse de nuevo para reanudar."
  ]
};
  window.jobLabel=index=>(jobs[locale.split("-")[0]]||jobs.en)[index];
  let locale = document.documentElement.lang;
  const text = index => (copy[locale.split("-")[0]] || copy.en)[index];
  window.wasmLabel = text;
  const root = document.getElementById("wasm-drawer");
  function render(){
    const job=root.querySelector("#wasm-job");
    job.textContent="WASI 0.3 · "+window.jobLabel(0);
    job.title=window.jobLabel(6);
    for (const [selector,index] of [[".drawer-header h2",0],[".drawer-header p",1],["#wasm-example",2],[".wasm-authority-note strong",7]]) {
      const e=root.querySelector(selector);
      e.setAttribute("data-i18n-lock","");
      e.textContent=text(index);
    }
  }
  window.addEventListener("native-parity:locale",e=>{locale=e.detail?.locale||"en";render()});
  render();
})();
