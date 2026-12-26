(function initializeSandboxI18n(global) {
  "use strict";

  const supportedLocales = Object.freeze([
    "en-US", "ko-KR", "ja-JP", "zh-CN", "fr-FR", "de-DE", "es-ES",
  ]);
  const localeNames = Object.freeze({
    "en-US": "English",
    "ko-KR": "한국어",
    "ja-JP": "日本語",
    "zh-CN": "简体中文",
    "fr-FR": "Français",
    "de-DE": "Deutsch",
    "es-ES": "Español",
  });
  const aliases = Object.freeze({
    en: "en-US", "en-us": "en-US", ko: "ko-KR", "ko-kr": "ko-KR",
    ja: "ja-JP", "ja-jp": "ja-JP", zh: "zh-CN", "zh-cn": "zh-CN",
    fr: "fr-FR", "fr-fr": "fr-FR", de: "de-DE", "de-de": "de-DE",
    es: "es-ES", "es-es": "es-ES",
  });

  // English source followed by Korean, Japanese, Simplified Chinese, French,
  // German, and Spanish. Product and command names intentionally remain English.
  const baseRows = [
    ["Connected", "연결됨", "接続済み", "已连接", "Connecté", "Verbunden", "Conectado"],
    ["Not connected", "연결되지 않음", "未接続", "未连接", "Non connecté", "Nicht verbunden", "No conectado"],

    ["Environment settings", "환경설정", "環境設定", "环境设置", "Configuration de l’environnement", "Umgebungseinstellungen", "Configuración del entorno"],
    ["System settings", "시스템 설정", "システム設定", "系统设置", "Paramètres système", "Systemeinstellungen", "Configuración del sistema"],
    ["Resource management", "자원 관리", "リソース管理", "资源管理", "Gestion des ressources", "Ressourcenverwaltung", "Gestión de recursos"],
    ["User management", "사용자 관리", "ユーザー管理", "用户管理", "Gestion des utilisateurs", "Benutzerverwaltung", "Gestión de usuarios"],
    ["Review the authority responsible for user access to this runtime.", "이 런타임의 사용자 접근 권한을 관리하는 주체를 확인합니다.", "このランタイムへのユーザーアクセスを管理する権限元を確認します。", "查看负责管理此运行时用户访问的权限主体。", "Consultez l’autorité responsable de l’accès des utilisateurs à ce runtime.", "Prüfen Sie die zuständige Stelle für den Benutzerzugriff auf diese Laufzeit.", "Consulte la autoridad responsable del acceso de usuarios a este entorno de ejecución."],
    ["Sandbox Runtime does not maintain an application user directory.", "Sandbox Runtime은 애플리케이션 사용자 목록을 별도로 관리하지 않습니다.", "Sandbox Runtime はアプリケーションのユーザー一覧を個別に管理しません。", "Sandbox Runtime 不维护独立的应用用户目录。", "Sandbox Runtime ne gère pas d’annuaire d’utilisateurs applicatif.", "Sandbox Runtime verwaltet kein eigenes Anwendungsbenutzerverzeichnis.", "Sandbox Runtime no mantiene un directorio de usuarios de aplicación."],
    ["Local access authority", "로컬 접근 권한 관리", "ローカルアクセスの権限管理", "本地访问权限管理", "Autorité d’accès local", "Lokale Zugriffsverwaltung", "Autoridad de acceso local"],
    ["Operating system accounts and runtime access permissions", "운영체제 계정과 런타임 접근 권한", "OS アカウントとランタイムのアクセス権限", "操作系统账户和运行时访问权限", "Comptes du système d’exploitation et droits d’accès au runtime", "Betriebssystemkonten und Laufzeit-Zugriffsrechte", "Cuentas del sistema operativo y permisos de acceso al entorno de ejecución"],
    ["User directory", "사용자 목록", "ユーザー一覧", "用户目录", "Annuaire des utilisateurs", "Benutzerverzeichnis", "Directorio de usuarios"],
    ["Not provided by this console", "이 콘솔에서 제공하지 않음", "このコンソールでは提供されません", "此控制台不提供", "Non fourni par cette console", "Von dieser Konsole nicht bereitgestellt", "No disponible en esta consola"],
    ["Workspace connection", "Workspace 연결", "Workspace 接続", "Workspace 连接", "Connexion Workspace", "Workspace-Verbindung", "Conexión de Workspace"],
    ["Manage local accounts through the operating system. Workspace product access does not provide user-directory access.", "로컬 계정은 운영체제에서 관리합니다. Workspace 제품 접근 권한은 사용자 목록 접근 권한을 제공하지 않습니다.", "ローカルアカウントは OS で管理します。Workspace の製品アクセス権限にはユーザー一覧へのアクセスは含まれません。", "本地账户由操作系统管理。Workspace 产品访问权限不包含用户目录访问权限。", "Gérez les comptes locaux dans le système d’exploitation. L’accès aux produits Workspace ne donne pas accès à un annuaire d’utilisateurs.", "Verwalten Sie lokale Konten im Betriebssystem. Der Zugriff auf Workspace-Produkte gewährt keinen Zugriff auf ein Benutzerverzeichnis.", "Gestione las cuentas locales desde el sistema operativo. El acceso a productos de Workspace no concede acceso a un directorio de usuarios."],
    ["Access unavailable", "접근 불가", "アクセス不可", "无法访问", "Accès indisponible", "Zugriff nicht verfügbar", "Acceso no disponible"],
    ["Checking connection", "연결 확인 중", "接続を確認中", "正在检查连接", "Vérification de la connexion", "Verbindung wird geprüft", "Comprobando la conexión"],

    ["CPU", "CPU", "CPU", "CPU", "CPU", "CPU", "CPU"],
    ['Connect','접속','接続','连接','Connexion','Verbinden','Conectar'],
  ["Search","검색","検索","搜索","Rechercher","Suchen","Buscar"],
  ["Search by name or ID", "이름 또는 ID 검색", "名前または ID で検索", "按名称或 ID 搜索", "Rechercher par nom ou ID", "Nach Name oder ID suchen", "Buscar por nombre o ID"],
  ["Management relationship", "관리 관계", "管理関係", "管理关系", "Relation de gestion", "Verwaltungsbeziehung", "Relación de gestión"],
  ["Managed by", "관리 서버", "管理元", "管理方", "Géré par", "Verwaltet von", "Gestionado por"],
  ["This Stackliner", "현재 Stackliner", "この Stackliner", "此 Stackliner", "Ce Stackliner", "Dieser Stackliner", "Este Stackliner"],
  ["Fleet inventory", "플릿 인벤토리", "フリート一覧", "舰队清单", "Inventaire de flotte", "Flotteninventar", "Inventario de flota"],
  ["Execution host", "실행 호스트", "実行ホスト", "执行主机", "Hôte d’exécution", "Ausführungshost", "Host de ejecución"],
  ["This computer", "이 컴퓨터", "このコンピューター", "此计算机", "Cet ordinateur", "Dieser Computer", "Este equipo"],
  ["Group label", "그룹 레이블", "グループラベル", "组标签", "Étiquette de groupe", "Gruppenlabel", "Etiqueta de grupo"],
  ["Not reported", "보고되지 않음", "報告なし", "未报告", "Non signalé", "Nicht gemeldet", "No informado"],
  ["Select an execution target", "실행 대상을 선택하세요", "実行対象を選択", "选择执行目标", "Sélectionnez une cible", "Ausführungsziel wählen", "Selecciona un destino"],
  ["Stackliner manages placement; Sandbox Runtime executes apps on each host.", "Stackliner는 배치를 관리하고 Sandbox Runtime은 각 호스트에서 앱을 실행합니다.", "Stackliner は配置を管理し、Sandbox Runtime は各ホストでアプリを実行します。", "Stackliner 管理放置；Sandbox Runtime 在各主机执行应用。", "Stackliner gère le placement ; Sandbox Runtime exécute les apps sur chaque hôte.", "Stackliner verwaltet die Platzierung; Sandbox Runtime führt Apps auf jedem Host aus.", "Stackliner gestiona la ubicación; Sandbox Runtime ejecuta las apps en cada host."],
  ["This runtime does not report its manager or fleet. Verify membership in Stackliner’s Fleet inventory.", "이 런타임은 관리 서버와 플릿 소속을 보고하지 않습니다. Stackliner의 플릿 인벤토리에서 등록 상태를 확인하세요.", "このランタイムは管理元やフリートを報告しません。Stackliner のフリート一覧で登録を確認してください。", "此运行时不报告管理方或舰队归属。请在 Stackliner 舰队清单中核实。", "Ce runtime ne signale ni gestionnaire ni flotte. Vérifiez son inscription dans Stackliner.", "Diese Runtime meldet weder Verwaltung noch Flotte. Prüfen Sie die Registrierung in Stackliner.", "Este runtime no informa de su gestor ni flota. Verifica su registro en Stackliner."],
  ["Connection unavailable; membership cannot be verified.", "연결할 수 없어 소속을 확인할 수 없습니다.", "接続できないため所属を確認できません。", "连接不可用；无法验证归属。", "Connexion indisponible ; appartenance non vérifiable.", "Keine Verbindung; Zugehörigkeit nicht überprüfbar.", "Sin conexión; no se puede verificar la pertenencia."],

    ["OPERATE", "운영", "運用", "运行", "EXPLOITATION", "BETRIEB", "OPERACIÓN"],
    ["ASSURE", "보증", "保証", "保障", "ASSURANCE", "SICHERHEIT", "GARANTÍA"],
    ["PRODUCT", "제품", "製品", "产品", "PRODUIT", "PRODUKT", "PRODUCTO"],
    ["Products", "제품", "製品", "产品", "Produits", "Produkte", "Productos"],
    ["Products available to your current access", "현재 권한으로 이용 가능한 제품", "現在の権限で利用可能な製品", "当前权限可用的产品", "Produits disponibles avec vos accès actuels", "Produkte mit Ihrer aktuellen Berechtigung", "Productos disponibles con su acceso actual"],
    ["Close product switcher", "제품 전환기 닫기", "製品スイッチャーを閉じる", "关闭产品切换器", "Fermer le sélecteur de produits", "Produktwechsler schließen", "Cerrar selector de productos"],
    ["Containers", "컨테이너", "コンテナー", "容器", "Conteneurs", "Container", "Contenedores"],
    ["Images", "이미지", "イメージ", "镜像", "Images", "Images", "Imágenes"],
    ["Storage", "스토리지", "ストレージ", "存储", "Stockage", "Speicher", "Almacenamiento"],
    ["Networks", "네트워크", "ネットワーク", "网络", "Réseaux", "Netzwerke", "Redes"],
    ["Secrets Vault", "시크릿 볼트", "シークレット保管庫", "密钥保管库", "Coffre de secrets", "Secret-Tresor", "Bóveda de secretos"],
    ["Policy & Security", "정책 및 보안", "ポリシーとセキュリティ", "策略与安全", "Politiques et sécurité", "Richtlinien und Sicherheit", "Políticas y seguridad"],
    ["Conformance", "적합성", "適合性", "合规性", "Conformité", "Konformität", "Conformidad"],
    ["Settings", "설정", "設定", "设置", "Paramètres", "Einstellungen", "Configuración"],
    ["Container Workloads", "컨테이너 워크로드", "コンテナーワークロード", "容器工作负载", "Charges de travail conteneurisées", "Container-Workloads", "Cargas de trabajo de contenedor"],
    ["Run and inspect OCI container environments on this local execution plane.", "이 로컬 실행 플레인에서 OCI 컨테이너 환경을 실행하고 점검합니다.", "このローカル実行プレーンで OCI コンテナー環境を実行・検査します。", "在此本地执行平面上运行并检查 OCI 容器环境。", "Exécutez et inspectez les environnements de conteneurs OCI sur ce plan local.", "OCI-Containerumgebungen auf dieser lokalen Ausführungsebene starten und prüfen.", "Ejecute e inspeccione entornos de contenedores OCI en este plano local."],
    ["New Sandbox", "새 Sandbox", "新しい Sandbox", "新建 Sandbox", "Nouveau Sandbox", "Neue Sandbox", "Nuevo Sandbox"],
    ["Local WASM", "로컬 WASM", "ローカル WASM", "本地 WASM", "WASM local", "Lokales WASM", "WASM local"],
    ["Inspect the local Wasmtime worker and cryptographically verified execution receipts.", "로컬 Wasmtime 워커와 암호학적으로 검증된 실행 영수증을 점검합니다.", "ローカル Wasmtime ワーカーと暗号学的に検証された実行レシートを確認します。", "检查本地 Wasmtime 工作器和经过加密验证的执行收据。", "Inspectez le worker Wasmtime local et les reçus d’exécution vérifiés.", "Lokalen Wasmtime-Worker und kryptografisch verifizierte Ausführungsbelege prüfen.", "Inspeccione el worker Wasmtime local y los recibos de ejecución verificados."],
    ["Run WASM", "WASM 실행", "WASM を実行", "运行 WASM", "Exécuter WASM", "WASM ausführen", "Ejecutar WASM"],
    ["Manage verified OCI images in the native Sandbox content store.", "Sandbox 네이티브 콘텐츠 저장소의 검증된 OCI 이미지를 관리합니다.", "Sandbox ネイティブコンテンツストアの検証済み OCI イメージを管理します。", "管理 Sandbox 原生内容存储中的已验证 OCI 镜像。", "Gérez les images OCI vérifiées dans le magasin Sandbox natif.", "Verifizierte OCI-Images im nativen Sandbox-Inhaltsspeicher verwalten.", "Gestione imágenes OCI verificadas en el almacén nativo de Sandbox."],
    ["Pull Image", "이미지 가져오기", "イメージを取得", "拉取镜像", "Récupérer l’image", "Image abrufen", "Obtener imagen"],
    ["Operate persistent, runtime-managed volumes without exposing host paths.", "호스트 경로를 노출하지 않고 런타임 관리 영구 볼륨을 운영합니다.", "ホストパスを公開せずにランタイム管理の永続ボリュームを運用します。", "在不公开主机路径的情况下管理运行时托管的持久卷。", "Gérez les volumes persistants sans exposer les chemins de l’hôte.", "Persistente, laufzeitverwaltete Volumes ohne Hostpfade betreiben.", "Opere volúmenes persistentes sin exponer rutas del host."],
    ["Create Volume", "볼륨 생성", "ボリュームを作成", "创建卷", "Créer un volume", "Volume erstellen", "Crear volumen"],
    ["Inspect isolated networks and default deny egress enforcement.", "격리 네트워크와 기본 차단 송신 정책 적용 상태를 점검합니다.", "分離ネットワークと既定拒否の送信制御を確認します。", "检查隔离网络和默认拒绝出站策略。", "Inspectez les réseaux isolés et le refus de sortie par défaut.", "Isolierte Netzwerke und standardmäßig verweigerten Egress prüfen.", "Inspeccione redes aisladas y la denegación de salida predeterminada."],
    ["Create Network", "네트워크 생성", "ネットワークを作成", "创建网络", "Créer un réseau", "Netzwerk erstellen", "Crear red"],
    ["Store protected values locally and inject them without command-line disclosure.", "보호 값을 로컬에 저장하고 명령줄 노출 없이 주입합니다.", "保護された値をローカルに保存し、コマンドラインへ公開せず注入します。", "在本地存储受保护值，并在命令行不暴露的情况下注入。", "Stockez les valeurs protégées localement sans les exposer en ligne de commande.", "Geschützte Werte lokal speichern und ohne Befehlszeilenoffenlegung injizieren.", "Almacene valores protegidos localmente sin exponerlos en la línea de comandos."],
    ["Add Secret", "시크릿 추가", "シークレットを追加", "添加密钥", "Ajouter un secret", "Secret hinzufügen", "Añadir secreto"],
    ["Review runtime isolation, host-native enforcement, and secure-by-default controls.", "런타임 격리, 호스트 네이티브 적용 및 기본 보안 제어를 검토합니다.", "ランタイム分離、ホストネイティブ強制、既定のセキュリティ制御を確認します。", "检查运行时隔离、主机原生强制和默认安全控制。", "Examinez l’isolation, l’application native et les contrôles sécurisés par défaut.", "Laufzeitisolation, hostnative Durchsetzung und sichere Standardkontrollen prüfen.", "Revise el aislamiento, la aplicación nativa y los controles seguros predeterminados."],
    ["Run Audit", "감사 실행", "監査を実行", "运行审计", "Exécuter l’audit", "Audit ausführen", "Ejecutar auditoría"],
    ["Validate network isolation and bounded workload recovery against the active runtime.", "활성 런타임에서 네트워크 격리와 제한된 워크로드 복구를 검증합니다.", "アクティブなランタイムに対してネットワーク分離と制限付き復旧を検証します。", "针对活动运行时验证网络隔离和受限恢复。", "Validez l’isolation réseau et la récupération bornée sur le runtime actif.", "Netzwerkisolation und begrenzte Wiederherstellung gegen die aktive Laufzeit prüfen.", "Valide el aislamiento de red y la recuperación limitada en el runtime activo."],
    ["Run Checks", "점검 실행", "チェックを実行", "运行检查", "Exécuter les contrôles", "Prüfungen ausführen", "Ejecutar comprobaciones"],
    ["Notifications", "알림", "通知", "通知", "Notifications", "Benachrichtigungen", "Notificaciones"],
    ["Search workloads, images, IDs, policies…", "워크로드, 이미지, ID, 정책 검색…", "ワークロード、イメージ、ID、ポリシーを検索…", "搜索工作负载、镜像、ID、策略…", "Rechercher charges, images, ID, politiques…", "Workloads, Images, IDs, Richtlinien suchen…", "Buscar cargas, imágenes, ID y políticas…"],
    ["Refresh", "새로고침", "更新", "刷新", "Actualiser", "Aktualisieren", "Actualizar"],
    ["Toggle theme", "테마 전환", "テーマ切替", "切换主题", "Changer de thème", "Design wechseln", "Cambiar tema"],
    ["CLI", "CLI", "CLI", "CLI", "CLI", "CLI", "CLI"],
    ["RUNNING", "실행 중", "実行中", "运行中", "EN COURS", "LÄUFT", "EN EJECUCIÓN"],
    ["CPU ALLOCATED", "할당 CPU", "割り当て CPU", "已分配 CPU", "CPU ALLOUÉ", "ZUGEWIESENE CPU", "CPU ASIGNADA"],
    ["MEMORY", "메모리", "メモリ", "内存", "MÉMOIRE", "ARBEITSSPEICHER", "MEMORIA"],
    ["POLICY POSTURE", "정책 상태", "ポリシー状態", "策略状态", "ÉTAT DES POLITIQUES", "RICHTLINIENSTATUS", "ESTADO DE POLÍTICA"],
    ["No active workloads", "활성 워크로드 없음", "アクティブなワークロードなし", "无活动工作负载", "Aucune charge active", "Keine aktiven Workloads", "Sin cargas activas"],
    ["cores requested", "요청 코어", "要求コア", "请求的核心", "cœurs demandés", "angeforderte Kerne", "núcleos solicitados"],
    ["reserved locally", "로컬 예약", "ローカル予約", "本地预留", "réservée localement", "lokal reserviert", "reservada localmente"],
    ["default-deny egress", "기본 차단 송신", "既定拒否の送信", "默认拒绝出站", "sortie refusée par défaut", "Egress standardmäßig verweigert", "salida denegada por defecto"],
    ["SANDBOX WORKLOADS", "SANDBOX 워크로드", "SANDBOX ワークロード", "SANDBOX 工作负载", "CHARGES SANDBOX", "SANDBOX-WORKLOADS", "CARGAS SANDBOX"],
    ["Workload operations", "워크로드 운영", "ワークロード運用", "工作负载操作", "Opérations des charges", "Workload-Betrieb", "Operaciones de cargas"],
    ["Name, Driver, runtime or policy", "이름, 드라이버, 런타임 또는 정책", "名前、ドライバー、ランタイム、ポリシー", "名称、驱动、运行时或策略", "Nom, pilote, runtime ou politique", "Name, Treiber, Laufzeit oder Richtlinie", "Nombre, controlador, runtime o política"],
    ["Status", "상태", "状態", "状态", "État", "Status", "Estado"],
    ["All states", "모든 상태", "すべての状態", "所有状态", "Tous les états", "Alle Zustände", "Todos los estados"],
    ["All engines", "모든 엔진", "すべてのエンジン", "所有引擎", "Tous les moteurs", "Alle Engines", "Todos los motores"],
    ["All", "전체", "すべて", "全部", "Tous", "Alle", "Todos"],
    ["Running", "실행 중", "実行中", "运行中", "En cours", "Läuft", "En ejecución"],
    ["Stopped", "중지됨", "停止", "已停止", "Arrêté", "Gestoppt", "Detenido"],
    ["UNAVAILABLE", "사용 불가", "利用不可", "不可用", "INDISPONIBLE", "NICHT VERFÜGBAR", "NO DISPONIBLE"],
    ["Filter this view", "이 보기 필터", "このビューを絞り込む", "筛选此视图", "Filtrer cette vue", "Diese Ansicht filtern", "Filtrar esta vista"],
    ["No workloads yet", "아직 워크로드가 없습니다", "ワークロードはまだありません", "尚无工作负载", "Aucune charge pour le moment", "Noch keine Workloads", "Aún no hay cargas"],
    ["No matching workloads", "일치하는 워크로드가 없습니다", "一致するワークロードなし", "没有匹配的工作负载", "Aucune charge correspondante", "Keine passenden Workloads", "No hay cargas coincidentes"],
    ["No matching records", "일치하는 레코드가 없습니다", "一致するレコードはありません", "没有匹配的记录", "Aucun enregistrement correspondant", "Keine passenden Datensätze", "No hay registros coincidentes"],
    ["Clear or adjust the active search and filters.", "활성 검색과 필터를 지우거나 조정하세요.", "有効な検索とフィルターを解除または調整してください。", "清除或调整当前搜索和筛选条件。", "Effacez ou ajustez la recherche et les filtres actifs.", "Aktive Suche und Filter löschen oder anpassen.", "Borre o ajuste la búsqueda y los filtros activos."],
    ["Create a secure Sandbox from an image or manifest.", "이미지 또는 매니페스트에서 안전한 Sandbox를 생성하세요.", "イメージまたはマニフェストから安全な Sandbox を作成します。", "从镜像或清单创建安全的 Sandbox。", "Créez un Sandbox sécurisé depuis une image ou un manifeste.", "Eine sichere Sandbox aus Image oder Manifest erstellen.", "Cree una Sandbox segura desde una imagen o manifiesto."],
    ["Previous", "이전", "前へ", "上一页", "Précédent", "Zurück", "Anterior"],
    ["Next", "다음", "次へ", "下一页", "Suivant", "Weiter", "Siguiente"],
    ["WORKLOAD INSPECTOR", "워크로드 인스펙터", "ワークロードインスペクター", "工作负载检查器", "INSPECTEUR DE CHARGE", "WORKLOAD-INSPEKTOR", "INSPECTOR DE CARGA"],
    ["Select a workload", "워크로드 선택", "ワークロードを選択", "选择工作负载", "Sélectionner une charge", "Workload auswählen", "Seleccionar una carga"],
    ["Placement, policy, TTL and retry details appear here.", "배치, 정책, TTL 및 재시도 상세 정보가 여기에 표시됩니다.", "配置、ポリシー、TTL、再試行の詳細が表示されます。", "此处显示放置、策略、TTL 和重试详情。", "Les détails de placement, politique, TTL et reprise apparaissent ici.", "Platzierungs-, Richtlinien-, TTL- und Wiederholungsdetails erscheinen hier.", "Aquí aparecen los detalles de ubicación, política, TTL y reintentos."],
    ["PLACEMENT", "배치", "配置", "放置", "PLACEMENT", "PLATZIERUNG", "UBICACIÓN"],
    ["Driver", "드라이버", "ドライバー", "驱动", "Pilote", "Treiber", "Controlador"],
    ["Runtime", "런타임", "ランタイム", "运行时", "Runtime", "Laufzeit", "Runtime"],
    ["Desired", "희망 상태", "希望状態", "期望状态", "Souhaité", "Gewünscht", "Deseado"],
    ["Observed", "관측 상태", "観測状態", "观察状态", "Observé", "Beobachtet", "Observado"],
    ["Readiness", "준비 상태", "準備状態", "就绪状态", "Disponibilité", "Bereitschaft", "Disponibilidad"],
    ["Liveness", "생존 상태", "稼働状態", "存活状态", "Vitalité", "Aktivität", "Actividad"],
    ["Workspaces", "작업 공간", "ワークスペース", "工作空间", "Espaces de travail", "Arbeitsbereiche", "Espacios de trabajo"],
    ["POLICY & LIFECYCLE", "정책 및 수명주기", "ポリシーとライフサイクル", "策略与生命周期", "POLITIQUE ET CYCLE DE VIE", "RICHTLINIE UND LEBENSZYKLUS", "POLÍTICA Y CICLO DE VIDA"],
    ["Choose the interface language used by this console. Product names and window titles remain in English.", "이 콘솔에서 사용할 인터페이스 언어를 선택합니다. 제품명과 창 제목은 영어로 유지됩니다.", "このコンソールの表示言語を選択します。製品名とウィンドウタイトルは英語のままです。", "选择此控制台使用的界面语言。产品名称和窗口标题保持英文。", "Choisissez la langue de la console. Les noms de produit et titres restent en anglais.", "Wählen Sie die Konsolensprache. Produktnamen und Fenstertitel bleiben Englisch.", "Elija el idioma de la consola. Los nombres del producto y títulos permanecen en inglés."],
    ["LANGUAGE & REGION", "언어 및 지역", "言語と地域", "语言与区域", "LANGUE ET RÉGION", "SPRACHE UND REGION", "IDIOMA Y REGIÓN"],
    ["Interface language", "인터페이스 언어", "表示言語", "界面语言", "Langue de l’interface", "Oberflächensprache", "Idioma de la interfaz"],
    ["Language changes apply to the console immediately after the verified language pack is loaded.", "검증된 언어 팩을 불러온 후 콘솔에 즉시 적용됩니다.", "検証済み言語パックの読み込み後すぐに適用されます。", "验证语言包加载后立即应用。", "La langue est appliquée dès le chargement du pack vérifié.", "Die Sprache wird nach Laden des geprüften Pakets sofort angewendet.", "El idioma se aplica al cargar el paquete verificado."],
    ["Language", "언어", "言語", "语言", "Langue", "Sprache", "Idioma"],
    ["Current language", "현재 언어", "現在の言語", "当前语言", "Langue actuelle", "Aktuelle Sprache", "Idioma actual"],
    ["Installation default", "설치 기본값", "インストール既定値", "安装默认值", "Valeur d’installation", "Installationsstandard", "Valor de instalación"],
    ["Open settings", "설정 열기", "設定を開く", "打开设置", "Ouvrir les paramètres", "Einstellungen öffnen", "Abrir configuración"],
    ["CONSOLE PREFERENCES", "콘솔 환경 설정", "コンソール設定", "控制台首选项", "PRÉFÉRENCES DE LA CONSOLE", "KONSOLENEINSTELLUNGEN", "PREFERENCIAS DE LA CONSOLA"],
    ["Appearance and data", "화면 및 데이터", "表示とデータ", "外观与数据", "Apparence et données", "Darstellung und Daten", "Apariencia y datos"],
    ["Control how this console looks, refreshes, and presents operational resource lists.", "이 콘솔의 화면 모드, 새로고침 및 운영 리소스 목록 표시 방식을 설정합니다.", "このコンソールの表示、更新、運用リソース一覧の表示方法を設定します。", "控制此控制台的外观、刷新和运行资源列表显示方式。", "Contrôlez l’apparence, l’actualisation et l’affichage des ressources opérationnelles.", "Darstellung, Aktualisierung und Anzeige betrieblicher Ressourcenlisten steuern.", "Controle la apariencia, la actualización y la presentación de recursos operativos."],
    ["Theme", "테마", "テーマ", "主题", "Thème", "Design", "Tema"],
    ["Light", "라이트", "ライト", "浅色", "Clair", "Hell", "Claro"],
    ["Dark", "다크", "ダーク", "深色", "Sombre", "Dunkel", "Oscuro"],
    ["Automatic refresh", "자동 새로고침", "自動更新", "自动刷新", "Actualisation automatique", "Automatische Aktualisierung", "Actualización automática"],
    ["Off", "사용 안 함", "オフ", "关闭", "Désactivée", "Aus", "Desactivada"],
    ["Every 5 seconds", "5초마다", "5 秒ごと", "每 5 秒", "Toutes les 5 secondes", "Alle 5 Sekunden", "Cada 5 segundos"],
    ["Every 15 seconds", "15초마다", "15 秒ごと", "每 15 秒", "Toutes les 15 secondes", "Alle 15 Sekunden", "Cada 15 segundos"],
    ["Every 30 seconds", "30초마다", "30 秒ごと", "每 30 秒", "Toutes les 30 secondes", "Alle 30 Sekunden", "Cada 30 segundos"],
    ["Table page size", "표 페이지 크기", "表のページサイズ", "表格分页大小", "Taille des pages", "Tabellenseitengröße", "Tamaño de página"],
    ["10 rows", "10개 행", "10 行", "10 行", "10 lignes", "10 Zeilen", "10 filas"],
    ["25 rows", "25개 행", "25 行", "25 行", "25 lignes", "25 Zeilen", "25 filas"],
    ["50 rows", "50개 행", "50 行", "50 行", "50 lignes", "50 Zeilen", "50 filas"],
    ["Display density", "표시 밀도", "表示密度", "显示密度", "Densité d’affichage", "Anzeigedichte", "Densidad de visualización"],
    ["Comfortable", "기본", "標準", "舒适", "Confortable", "Komfortabel", "Cómoda"],
    ["Compact", "컴팩트", "コンパクト", "紧凑", "Compacte", "Kompakt", "Compacta"],
    ["Interface motion", "인터페이스 동작 효과", "画面の動き", "界面动效", "Animations de l’interface", "Oberflächenbewegung", "Movimiento de la interfaz"],
    ["Standard", "표준", "標準", "标准", "Standard", "Standard", "Estándar"],
    ["Reduced", "줄임", "軽減", "减少", "Réduites", "Reduziert", "Reducido"],
    ["Preferences are stored in this Windows profile. Destructive actions always require confirmation.", "환경 설정은 현재 Windows 프로필에 저장됩니다. 데이터에 영향을 주는 작업은 항상 확인을 요구합니다.", "設定は現在の Windows プロファイルに保存されます。破壊的な操作には常に確認が必要です。", "首选项存储在当前 Windows 配置文件中。破坏性操作始终需要确认。", "Les préférences sont stockées dans ce profil Windows. Les actions destructives exigent toujours une confirmation.", "Einstellungen werden in diesem Windows-Profil gespeichert. Destruktive Aktionen erfordern immer eine Bestätigung.", "Las preferencias se guardan en este perfil de Windows. Las acciones destructivas siempre requieren confirmación."],
    ["Apply settings", "설정 적용", "設定を適用", "应用设置", "Appliquer les paramètres", "Einstellungen anwenden", "Aplicar configuración"],
    ["Settings saved", "설정 저장됨", "設定を保存しました", "设置已保存", "Paramètres enregistrés", "Einstellungen gespeichert", "Configuración guardada"],
    ["Console preferences were updated.", "콘솔 환경 설정을 업데이트했습니다.", "コンソール設定を更新しました。", "控制台首选项已更新。", "Les préférences de la console ont été mises à jour.", "Die Konsoleneinstellungen wurden aktualisiert.", "Se actualizaron las preferencias de la consola."],
    ["Preparing language pack", "언어 팩 준비 중", "言語パックを準備中", "正在准备语言包", "Préparation du pack", "Sprachpaket wird vorbereitet", "Preparando paquete"],
    ["Validating translations and interface resources.", "번역과 인터페이스 리소스를 검증하고 있습니다.", "翻訳とインターフェース資源を検証しています。", "正在验证翻译和界面资源。", "Validation des traductions et ressources.", "Übersetzungen und Ressourcen werden geprüft.", "Validando traducciones y recursos."],
    ["LANGUAGE PACKS", "언어 팩", "言語パック", "语言包", "PACKS DE LANGUE", "SPRACHPAKETE", "PAQUETES DE IDIOMA"],
    ["Available languages", "사용 가능한 언어", "利用可能な言語", "可用语言", "Langues disponibles", "Verfügbare Sprachen", "Idiomas disponibles"],
    ["0.3 standard · not admitted by the Sandbox worker", "0.3 표준 · Sandbox 워커에서 현재 허용 안 됨", "0.3 標準 · Sandbox ワーカーでは許可されていません", "0.3 标准 · Sandbox 工作器尚未准入", "Norme 0.3 · non admise par le worker Sandbox", "Standard 0.3 · vom Sandbox-Worker nicht zugelassen", "Estándar 0.3 · no admitido por el worker de Sandbox"],
    ["Actual support reported by the local worker", "로컬 워커가 보고한 실제 지원 범위", "ローカルワーカーが報告した実際の対応状況", "本地工作器报告的实际支持情况", "Prise en charge réelle signalée par le worker local", "Tatsächliche Unterstützung laut lokalem Worker", "Compatibilidad real comunicada por el worker local"],
    ["Language applied without restarting the console.", "콘솔을 다시 시작하지 않고 언어를 적용했습니다.", "コンソールを再起動せずに言語を適用しました。", "无需重启控制台，语言已应用。", "Langue appliquée sans redémarrer la console.", "Sprache ohne Neustart der Konsole angewendet.", "Idioma aplicado sin reiniciar la consola."],
  ];

  // The generated catalog covers every remaining static and interactive Console
  // surface. Hand-authored rows remain authoritative when a key overlaps.
  const rows = [
    ...(Array.isArray(global.SandboxConsoleGeneratedRows) ? global.SandboxConsoleGeneratedRows : []),
    ...baseRows,
  ];

  const localeIndex = Object.freeze({
    "ko-KR": 1, "ja-JP": 2, "zh-CN": 3, "fr-FR": 4, "de-DE": 5, "es-ES": 6,
  });
  const catalogs = Object.freeze(Object.fromEntries(
    Object.entries(localeIndex).map(([locale, index]) => [
      locale,
      new Map(rows.map((row) => [row[0], row[index]])),
    ]),
  ));

  // Product-quality Korean copy for operational surfaces. The generated
  // catalog guarantees full seven-locale coverage, while these overrides keep
  // the most frequently used drawers, confirmations, and CLI surfaces concise
  // and natural for Korean operators.
  const localeOverrides = Object.freeze({
    "ko-KR": new Map([
      ["0.3 standard · not admitted by the Sandbox worker", "0.3 표준 · Sandbox 워커에서 현재 허용 안 됨"],
      ["0.3 표준 · Sandbox 워커에서 현재 허용 안 됨", "0.3 표준 · Sandbox 워커에서 현재 허용 안 됨"],
      ["SEQUENCE", "순번"],
      ["No ambient authority", "기본 접근 권한 없음"],
      ["Check the local Wasmtime worker", "로컬 Wasmtime 워커 확인"],
      ["Show embedded Wasmtime, WASI, and worker versions.", "내장 Wasmtime, WASI 및 워커 버전을 확인합니다."],
      ["Inspect WASM admission", "WASM 실행 허용 여부 검사"],
      ["Run WASM and retain a receipt", "WASM 실행 및 영수증 보관"],
      ["Execute without ambient authority and show the signed receipt reference.", "기본 접근 권한 없이 실행하고 서명된 영수증을 표시합니다."],
      ["Run first-party", "여기에서"],
      ["commands here. Standard output, errors, exit code, and elapsed time stay in this session.", "전용 명령을 실행하세요. 표준 출력, 오류, 종료 코드와 소요 시간은 이 세션에 기록됩니다."],
      ["Native host bridge is unavailable in the browser preview.", "브라우저 미리보기에서는 네이티브 호스트를 사용할 수 없습니다."],
      ["OPEN", "열기"],
      ["INSERT", "입력"],
      ["Remove all ambient process privileges.", "기본으로 부여되는 프로세스 권한을 모두 제거합니다."],
      ["This view contains only the local worker probe and verified terminal execution receipts. Active invocation tracking is not exposed by the current worker.", "로컬 워커 상태와 검증된 실행 완료 영수증을 표시합니다. 실행 중인 호출 추적은 아직 지원하지 않습니다."],
      ["DEPLOYMENT WORKFLOW", "배포 워크플로"],
      ["Create Sandbox", "Sandbox 생성"],
      ["Configure an isolated workload with secure defaults.", "안전한 기본값으로 격리 워크로드를 구성합니다."],
      ["Definition", "정의"],
      ["Security", "보안"],
      ["Review", "검토"],
      ["Visual editor", "시각적 편집기"],
      ["Identity & image", "식별 정보 및 이미지"],
      ["Name the workload and select its immutable base.", "워크로드 이름과 변경 불가능한 기본 이미지를 선택합니다."],
      ["Sandbox name", "Sandbox 이름"],
      ["Required", "필수"],
      ["Unique on this execution plane.", "이 실행 플레인에서 고유해야 합니다."],
      ["Container image", "컨테이너 이미지"],
      ["Runtime", "런타임"],
      ["Pull policy", "가져오기 정책"],
      ["If missing", "없을 때"],
      ["Always", "항상"],
      ["Never", "안 함"],
      ["Process & capacity", "프로세스 및 용량"],
      ["Set the entry command and bounded resources.", "시작 명령과 리소스 한도를 설정합니다."],
      ["Command", "명령"],
      ["One argument per line.", "한 줄에 인수 하나를 입력합니다."],
      ["CPU limit", "CPU 한도"],
      ["cores", "코어"],
      ["Memory limit", "메모리 한도"],
      ["Network & hardening", "네트워크 및 보안 강화"],
      ["Outbound access is denied unless explicitly opened.", "명시적으로 허용하지 않은 외부 통신은 차단됩니다."],
      ["Isolated / default deny", "격리 / 기본 차단"],
      ["No external network. Recommended for untrusted code.", "외부 네트워크를 차단합니다. 신뢰할 수 없는 코드에 권장합니다."],
      ["RECOMMENDED", "권장"],
      ["Restricted bridge", "제한된 브리지"],
      ["Allow only declared destinations and published ports.", "선언한 대상과 공개 포트만 허용합니다."],
      ["Read-only root filesystem", "읽기 전용 루트 파일 시스템"],
      ["Block writes outside mounted volumes.", "마운트한 볼륨 외부의 쓰기를 차단합니다."],
      ["Drop Linux capabilities", "Linux 권한 제거"],
      ["MANIFEST / sandbox.yaml", "매니페스트 / sandbox.yaml"],
      ["Regenerate", "다시 생성"],
      ["Validate manifest", "매니페스트 검증"],
      ["Cancel", "취소"],
      ["Run Sandbox", "Sandbox 실행"],
      ["LOCAL WASM EXECUTION", "로컬 WASM 실행"],
      ["Select a component, inspect its admission profile, then execute it in the bounded Wasmtime worker.", "구성요소와 승인 프로필을 확인한 뒤 제한된 Wasmtime 워커에서 실행합니다."],
      ["Artifact", "아티팩트"],
      ["Only a local .wasm file is admitted; the worker verifies the WebAssembly header and content digest.", "로컬 .wasm 파일만 허용되며 워커가 WebAssembly 헤더와 콘텐츠 다이제스트를 검증합니다."],
      ["WASM artifact", "WASM 아티팩트"],
      ["Choose a local .wasm file", "로컬 .wasm 파일 선택"],
      ["Browse", "찾아보기"],
      ["Execution profile", "실행 프로필"],
      ["Profiles are immutable safety presets; ambient filesystem, network, environment, secrets, and stdin remain denied.", "프로필은 변경 불가능한 안전 프리셋입니다. 파일 시스템, 네트워크, 환경 변수, 시크릿 및 표준 입력 권한은 계속 차단됩니다."],
      ["Profile", "프로필"],
      ["No ambient authority", "주변 권한 없음"],
      ["Execution is run-to-completion in a dedicated worker. A signed local receipt is retained after every admitted run.", "전용 워커에서 완료 시점까지 실행하며 허용된 실행마다 서명된 로컬 영수증을 보관합니다."],
      ["Inspect admission", "승인 검사"],
      ["VERIFIED EXECUTION RECORD", "검증된 실행 기록"],
      ["Receipt metadata", "영수증 메타데이터"],
      ["Cryptographically verified metadata from the local Ed25519 receipt chain.", "로컬 Ed25519 영수증 체인에서 암호학적으로 검증된 메타데이터입니다."],
      ["RECEIPT", "영수증"],
      ["Verified", "검증됨"],
      ["Signed receipts form an ordered chain. Only the latest receipt can be deleted safely.", "서명된 영수증은 순서가 있는 체인을 구성합니다. 최신 영수증만 안전하게 삭제할 수 있습니다."],
      ["Close", "닫기"],
      ["Delete latest receipt", "최신 영수증 삭제"],
      ["Delete the latest receipt?", "최신 영수증을 삭제할까요?"],
      ["This removes the local record and rolls the verified chain head back by one entry. This action cannot be undone.", "로컬 기록을 삭제하고 검증된 체인의 선두를 한 항목 되돌립니다. 이 작업은 취소할 수 없습니다."],
      ["Delete receipt", "영수증 삭제"],
      ["SANDBOX NATIVE CLI", "SANDBOX 네이티브 CLI"],
      ["Command workspace", "명령 작업 공간"],
      ["Sandbox commands only", "Sandbox 명령만 허용"],
      ["Clear output", "출력 지우기"],
      ["Close CLI", "CLI 닫기"],
      ["Filter commands…", "명령 필터…"],
      ["Filter CLI commands", "CLI 명령 필터"],
      ["COMMAND LIBRARY", "명령 라이브러리"],
      ["Sandbox command terminal", "Sandbox 명령 터미널"],
      ["Sandbox local session", "Sandbox 로컬 세션"],
      ["Sandbox CLI is ready.", "Sandbox CLI가 준비되었습니다."],
      ["Run first-party sandbox commands here. Standard output, errors, exit code, and elapsed time stay in this session.", "여기에서 Sandbox 전용 명령을 실행합니다. 표준 출력, 오류, 종료 코드 및 경과 시간은 이 세션에 유지됩니다."],
      ["Run", "실행"],
      ["Enter to run · ↑/↓ history · Ctrl+L clear", "Enter 실행 · ↑/↓ 기록 · Ctrl+L 지우기"],
      ["No PowerShell, CMD, pipes, or shell chaining", "PowerShell, CMD, 파이프 및 셸 연결은 허용하지 않음"],
      ["EXECUTION RUNTIME", "실행 런타임"],
      ["WORKER", "워커"],
      ["CHECKING", "확인 중"],
      ["ENGINE", "엔진"],
      ["BLOCKED", "차단됨"],
      ["DETAIL", "상세"],
      ["PROVIDER", "제공자"],
      ["TARGET RUNTIME", "대상 런타임"],
      ["NATIVE BACKENDS", "네이티브 백엔드"],
      ["NONE", "없음"],
      ["OBSERVED", "관측 상태"],
      ["CATEGORY", "범주"],
      ["LAYER", "계층"],
      ["SIZE", "크기"],
      ["SCOPE", "범위"],
      ["SEVERITY", "심각도"],
    ]),
    "ja-JP": new Map([
      ["EXECUTION RUNTIME", "実行ランタイム"],
      ["CONFIGURED", "構成済み"],
      ["WORKER", "ワーカー"],
      ["CHECKING", "確認中"],
      ["ENGINE", "エンジン"],
      ["Sandbox name", "Sandbox名"],
      ["MANIFEST / sandbox.yaml", "マニフェスト / sandbox.yaml"],
      ["LOCAL WASM EXECUTION", "ローカルWASM実行"],
      ["RECEIPT", "実行証明"],
      ["Sandbox commands only", "Sandboxコマンドのみ"],
      ["Sandbox local session", "Sandboxローカルセッション"],
      ["Sandbox CLI is ready.", "Sandbox CLIの準備ができました。"],
      ["Sandbox CLI workspace", "Sandbox CLIワークスペース"],
      ["Sandbox command terminal", "Sandboxコマンドターミナル"],
      ["Sandbox CLI command", "Sandbox CLIコマンド"],
    ]),
    "zh-CN": new Map([
      ["WORKER", "工作器"],
      ["Sandbox name", "Sandbox 名称"],
      ["CPU limit", "CPU 限制"],
      ["MANIFEST / sandbox.yaml", "清单 / sandbox.yaml"],
      ["LOCAL WASM EXECUTION", "本地 WASM 执行"],
      ["Artifact", "构件"],
      ["RECEIPT", "执行凭证"],
      ["Sandbox commands only", "仅允许 Sandbox 命令"],
      ["Sandbox local session", "Sandbox 本地会话"],
      ["Sandbox CLI is ready.", "Sandbox CLI 已就绪。"],
      ["Sandbox CLI workspace", "Sandbox CLI 工作区"],
      ["Sandbox command terminal", "Sandbox 命令终端"],
      ["Sandbox CLI command", "Sandbox CLI 命令"],
    ]),
    "fr-FR": new Map([
      ["EXECUTION RUNTIME", "ENVIRONNEMENT D’EXÉCUTION"],
      ["WORKER", "AGENT D’EXÉCUTION"],
      ["CHECKING", "VÉRIFICATION"],
      ["ENGINE", "MOTEUR"],
      ["Sandbox name", "Nom du Sandbox"],
      ["Runtime", "Environnement d’exécution"],
      ["Command", "Commande"],
      ["CPU limit", "Limite CPU"],
      ["cores", "cœurs"],
      ["RECOMMENDED", "RECOMMANDÉ"],
      ["MANIFEST / sandbox.yaml", "MANIFESTE / sandbox.yaml"],
      ["Artifact", "Artefact"],
      ["RECEIPT", "REÇU D’EXÉCUTION"],
      ["Sandbox commands only", "Commandes Sandbox uniquement"],
      ["Sandbox local session", "Session Sandbox locale"],
      ["Sandbox CLI is ready.", "La CLI Sandbox est prête."],
      ["Sandbox CLI workspace", "Espace de travail CLI Sandbox"],
      ["Sandbox command terminal", "Terminal de commandes Sandbox"],
      ["Sandbox CLI command", "Commande CLI Sandbox"],
    ]),
    "de-DE": new Map([
      ["EXECUTION RUNTIME", "AUSFÜHRUNGSUMGEBUNG"],
      ["WORKER", "AUSFÜHRUNGSAGENT"],
      ["ENGINE", "LAUFZEIT-ENGINE"],
      ["DEPLOYMENT WORKFLOW", "BEREITSTELLUNGSABLAUF"],
      ["Sandbox name", "Sandbox-Name"],
      ["MANIFEST / sandbox.yaml", "MANIFEST / sandbox.yaml"],
      ["RECEIPT", "AUSFÜHRUNGSBELEG"],
      ["Sandbox commands only", "Nur Sandbox-Befehle"],
      ["Sandbox local session", "Lokale Sandbox-Sitzung"],
      ["Sandbox CLI is ready.", "Die Sandbox-CLI ist bereit."],
      ["Sandbox CLI workspace", "Sandbox-CLI-Arbeitsbereich"],
      ["Sandbox command terminal", "Sandbox-Befehlsterminal"],
      ["Sandbox CLI command", "Sandbox-CLI-Befehl"],
    ]),
    "es-ES": new Map([
      ["EXECUTION RUNTIME", "ENTORNO DE EJECUCIÓN"],
      ["CONFIGURED", "CONFIGURADO"],
      ["WORKER", "AGENTE DE EJECUCIÓN"],
      ["CHECKING", "COMPROBANDO"],
      ["Sandbox name", "Nombre del Sandbox"],
      ["Runtime", "Entorno de ejecución"],
      ["RECOMMENDED", "RECOMENDADO"],
      ["MANIFEST / sandbox.yaml", "MANIFIESTO / sandbox.yaml"],
      ["Artifact", "Artefacto"],
      ["RECEIPT", "RECIBO DE EJECUCIÓN"],
      ["Sandbox commands only", "Solo comandos de Sandbox"],
      ["Sandbox local session", "Sesión local de Sandbox"],
      ["Sandbox CLI is ready.", "La CLI de Sandbox está lista."],
      ["Sandbox CLI workspace", "Espacio de trabajo CLI de Sandbox"],
      ["Sandbox command terminal", "Terminal de comandos de Sandbox"],
      ["Sandbox CLI command", "Comando CLI de Sandbox"],
    ]),
  });

  function normalizeLocale(value) {
    return aliases[String(value || "en-US").trim().toLowerCase()] || "en-US";
  }

  function readStoredLocale() {
    try { return localStorage.getItem("sandbox.uiLocale"); } catch { return null; }
  }

  function resolveLocale(value) {
    return normalizeLocale(
      value ?? readStoredLocale() ?? global.SandboxDefaultUiLocale ?? document.documentElement.lang,
    );
  }

  function translateText(value, locale = resolveLocale()) {
    if (locale === "en-US" || typeof value !== "string") return value;
    const leading = value.match(/^\s*/)?.[0] || "";
    const trailing = value.match(/\s*$/)?.[0] || "";
    const source = value.trim();
    if (!source) return value;
    let translated = localeOverrides[locale]?.get(source) ?? catalogs[locale]?.get(source);
    if (!translated) {
      const range = /^(\d+)–(\d+) of (\d+) (resources|notifications)$/.exec(source);
      if (range) {
        const [, first, last, total, kind] = range;
        const notice = kind === "notifications";
        const labels = {
          "ko-KR": `${notice ? "알림" : "리소스"} ${total}개 중 ${first}–${last}`,
          "ja-JP": `${notice ? "通知" : "リソース"} ${total} 件中 ${first}–${last}`,
          "zh-CN": `${notice ? "通知" : "资源"}：共 ${total} 项，第 ${first}–${last} 项`,
          "fr-FR": `${first}–${last} sur ${total} ${notice ? "notifications" : "ressources"}`,
          "de-DE": `${first}–${last} von ${total} ${notice ? "Benachrichtigungen" : "Ressourcen"}`,
          "es-ES": `${first}–${last} de ${total} ${notice ? "notificaciones" : "recursos"}`,
        };
        translated = labels[locale];
      }
    }
    if (!translated) {
      const version = /^(Worker|Version) (\d+(?:\.\d+){1,3})$/.exec(source);
      if (version) {
        const names = {
          "ko-KR": ["워커", "버전"], "ja-JP": ["ワーカー", "バージョン"],
          "zh-CN": ["运行器", "版本"], "fr-FR": ["Worker", "Version"],
          "de-DE": ["Worker", "Version"], "es-ES": ["Worker", "Versión"],
        };
        translated = `${names[locale]?.[version[1] === "Worker" ? 0 : 1] || version[1]} ${version[2]}`;
      }
    }
    if (!translated) {
      const resourceMatch = /^(\d+) resources$/.exec(source);
      if (resourceMatch) {
        const labels = {
          "ko-KR": `${resourceMatch[1]}개 리소스`,
          "ja-JP": `${resourceMatch[1]} 件のリソース`,
          "zh-CN": `${resourceMatch[1]} 个资源`,
          "fr-FR": `${resourceMatch[1]} ressources`,
          "de-DE": `${resourceMatch[1]} Ressourcen`,
          "es-ES": `${resourceMatch[1]} recursos`,
        };
        translated = labels[locale];
      }
    }
    if (!translated) {
      const notificationMatch = /^(\d+) unread notifications?$/.exec(source);
      if (notificationMatch) {
        const count = notificationMatch[1];
        const singular = count === "1";
        const labels = {
          "ko-KR": `${count}개의 읽지 않은 알림`,
          "ja-JP": `${count} 件の未読通知`,
          "zh-CN": `${count} 条未读通知`,
          "fr-FR": `${count} notification${singular ? "" : "s"} non lue${singular ? "" : "s"}`,
          "de-DE": `${count} ungelesene Benachrichtigung${singular ? "" : "en"}`,
          "es-ES": `${count} notificación${singular ? "" : "es"} sin leer`,
        };
        translated = labels[locale];
      }
    }
    return translated ? `${leading}${translated}${trailing}` : value;
  }

  // Keep the English source on each live node. A render may replace a node's
  // content while a non-English locale is active, so a value changed outside
  // this translator becomes that node's new source on the next pass.
  const textSources = new WeakMap();
  const attributeSources = new WeakMap();
  const attributesToTranslate = ["aria-label", "placeholder", "title"];

  function protectedContent(element, text = false) {
    if (!element?.closest) return false;
    if (element.closest("[data-i18n-lock], .ops-workspace, script, style, pre")) return true;
    const code = element.closest("code");
    if (code && !code.matches(".cli-welcome > code")) return true;
    return text && Boolean(element.closest("input, textarea"));
  }

  function translateNode(node, locale) {
    if (protectedContent(node.parentElement, true)) return;
    const current = node.nodeValue;
    const previous = textSources.get(node);
    const source = previous && current === previous.rendered ? previous.source : current;
    const rendered = translateText(source, locale);
    textSources.set(node, { source, rendered });
    if (rendered !== current) node.nodeValue = rendered;
  }

  function translateAttribute(element, attribute, locale) {
    if (protectedContent(element) || !element.hasAttribute(attribute)) return;
    const current = element.getAttribute(attribute);
    let tracked = attributeSources.get(element);
    if (!tracked) { tracked = new Map(); attributeSources.set(element, tracked); }
    const previous = tracked.get(attribute);
    const source = previous && current === previous.rendered ? previous.source : current;
    const rendered = translateText(source, locale);
    tracked.set(attribute, { source, rendered });
    if (rendered !== current) element.setAttribute(attribute, rendered);
  }

  function translateElement(element, locale) {
    if (element?.nodeType !== 1 || protectedContent(element)) return;
    for (const target of [element, ...element.querySelectorAll("*")]) {
      if (protectedContent(target)) continue;
      for (const attribute of attributesToTranslate) translateAttribute(target, attribute, locale);
    }
    const walker = document.createTreeWalker(element, NodeFilter.SHOW_TEXT);
    for (let node = walker.nextNode(); node; node = walker.nextNode()) translateNode(node, locale);
  }

  let activeObserver = null;
  function apply(locale = resolveLocale()) {
    activeObserver?.disconnect();
    const selected = normalizeLocale(locale);
    document.documentElement.lang = selected;
    document.title = "Sandbox Execution Runtime Console";
    translateElement(document.body, selected);
    const observer = new MutationObserver((mutations) => {
      for (const mutation of mutations) {
        if (mutation.type === "attributes") {
          const target = mutation.target;
          translateAttribute(target, mutation.attributeName, selected);
          continue;
        }
        if (mutation.type === "characterData") {
          translateNode(mutation.target, selected);
          continue;
        }
        for (const node of mutation.addedNodes) {
          if (node.nodeType === 3) translateNode(node, selected);
          else if (node.nodeType === 1) {
            translateElement(node, selected);
          }
        }
      }
    });
    activeObserver = observer;
    observer.observe(document.body, {
      childList: true,
      subtree: true,
      characterData: true,
      attributes: true,
      attributeFilter: ["aria-label", "placeholder", "title"],
    });
    // Settings and the sign-in language control share one offline locale.
    if (typeof global.dispatchEvent === "function" && typeof global.CustomEvent === "function") {
      global.dispatchEvent(new global.CustomEvent("native-parity:locale", { detail: { locale: selected } }));
    }
    return selected;
  }

  function persistLocale(locale) {
    const selected = normalizeLocale(locale);
    try { localStorage.setItem("sandbox.uiLocale", selected); } catch { /* session only */ }
    return selected;
  }

  global.SandboxI18n = Object.freeze({
    supportedLocales, localeNames, resolveLocale, translateText, apply, persistLocale,
  });
  apply();
})(globalThis);
