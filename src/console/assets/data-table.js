const COPY = Object.freeze({
  'ko-KR': { search: '검색', columns: '열 관리', export: '내보내기', empty: '표시할 데이터가 없습니다.', loading: '데이터를 불러오는 중입니다.', error: '데이터를 불러오지 못했습니다.', selected: '개 선택', previous: '이전', next: '다음', page: '페이지' },
  'en-US': { search: 'Search', columns: 'Columns', export: 'Export', empty: 'No records.', loading: 'Loading data.', error: 'Unable to load data.', selected: 'selected', previous: 'Previous', next: 'Next', page: 'Page' },
  'ja-JP': { search: '検索', columns: '列', export: 'エクスポート', empty: '表示するデータがありません。', loading: 'データを読み込んでいます。', error: 'データを読み込めませんでした。', selected: '件選択', previous: '前へ', next: '次へ', page: 'ページ' },
  'zh-CN': { search: '搜索', columns: '列', export: '导出', empty: '没有可显示的数据。', loading: '正在加载数据。', error: '无法加载数据。', selected: '项已选择', previous: '上一页', next: '下一页', page: '页' },
  'fr-FR': { search: 'Rechercher', columns: 'Colonnes', export: 'Exporter', empty: 'Aucun enregistrement.', loading: 'Chargement des données.', error: 'Impossible de charger les données.', selected: 'sélectionnés', previous: 'Précédent', next: 'Suivant', page: 'Page' },
  'de-DE': { search: 'Suchen', columns: 'Spalten', export: 'Exportieren', empty: 'Keine Datensätze.', loading: 'Daten werden geladen.', error: 'Daten konnten nicht geladen werden.', selected: 'ausgewählt', previous: 'Zurück', next: 'Weiter', page: 'Seite' },
  'es-ES': { search: 'Buscar', columns: 'Columnas', export: 'Exportar', empty: 'No hay registros.', loading: 'Cargando datos.', error: 'No se pudieron cargar los datos.', selected: 'seleccionados', previous: 'Anterior', next: 'Siguiente', page: 'Página' }
});

function text(value) { return value == null ? '' : String(value); }
function localeCopy(locale) { return COPY[locale] || COPY['en-US']; }
function compareValues(left, right) {
  if (left == null && right == null) return 0;
  if (left == null) return 1;
  if (right == null) return -1;
  if (typeof left === 'number' && typeof right === 'number') return left - right;
  return text(left).localeCompare(text(right), undefined, { numeric: true, sensitivity: 'base' });
}
export function projectRows(rows, columns, state) {
  const searchable = columns.filter(column => column.searchable !== false);
  const query = text(state.query).trim().toLocaleLowerCase();
  let projected = query ? rows.filter(row => searchable.some(column => text(column.value(row)).toLocaleLowerCase().includes(query))) : [...rows];
  if (state.sortId) {
    const column = columns.find(candidate => candidate.id === state.sortId);
    if (column) projected.sort((a, b) => compareValues(column.value(a), column.value(b)) * (state.sortDirection === 'desc' ? -1 : 1));
  }
  const total = projected.length;
  const pageCount = Math.max(1, Math.ceil(total / state.pageSize));
  const page = Math.min(Math.max(1, state.page), pageCount);
  return { rows: projected.slice((page - 1) * state.pageSize, page * state.pageSize), total, page, pageCount };
}
export function rowsToCsv(rows, columns) {
  const quote = value => `"${text(value).replaceAll('"', '""')}"`;
  return [columns.map(column => quote(column.label)).join(','), ...rows.map(row => columns.map(column => quote(column.value(row))).join(','))].join('\r\n');
}
function element(name, className, label) {
  const node = document.createElement(name);
  if (className) node.className = className;
  if (label != null) node.textContent = label;
  return node;
}
function button(label, variant = 'secondary') {
  const node = element('button', 'sw-button', label);
  node.type = 'button';
  node.dataset.variant = variant;
  node.dataset.size = 'compact';
  return node;
}

export function createDataTable(target, options) {
  if (!(target instanceof Element)) throw new TypeError('DataTable target must be an Element');
  if (!Array.isArray(options.columns) || !options.columns.length) throw new TypeError('DataTable requires columns');
  const ids = new Set(options.columns.map(column => column.id));
  if (ids.size !== options.columns.length) throw new TypeError('DataTable column ids must be unique');
  const copy = localeCopy(options.locale || document.documentElement.lang);
  const state = { query: text(options.query), page: options.page || 1, pageSize: options.pageSize || 20, sortId: options.sortId || '', sortDirection: options.sortDirection || 'asc', loading: Boolean(options.loading), error: options.error || '' };
  const visible = new Set(options.columns.map(column => column.id));
  const selected = new Set(Array.isArray(options.selectedKeys) ? options.selectedKeys.map(text) : []);
  let rows = Array.isArray(options.rows) ? options.rows : [];
  let disposed = false;
  target.replaceChildren();
  target.classList.add('sw-data-table');
  if (!options.embedded) target.classList.add('sw-panel');

  function keyFor(row) { return text(options.rowKey(row)); }
  function selectionChanged() { if (options.onSelectionChange) options.onSelectionChange([...selected]); }
  function render() {
    if (disposed) return;
    const columns = options.columns.filter(column => visible.has(column.id));
    const projection = projectRows(rows, columns, state);
    state.page = projection.page;
    target.replaceChildren();

    const toolbar = element('div', 'sw-data-table__toolbar');
    const search = element('input', 'sw-data-table__search');
    search.type = 'search'; search.value = state.query; search.placeholder = options.searchPlaceholder || copy.search; search.setAttribute('aria-label', copy.search);
    search.addEventListener('input', () => { state.query = search.value; state.page = 1; if (options.onQueryChange) options.onQueryChange(state.query); render(); });
    const columnWrap = element('div', 'sw-data-table__columns');
    const columnButton = button(copy.columns);
    const columnPanel = element('div', 'sw-data-table__columns-panel'); columnPanel.hidden = true;
    options.columns.filter(column => column.hideable !== false).forEach(column => {
      const label = element('label'); const checkbox = element('input'); checkbox.type = 'checkbox'; checkbox.checked = visible.has(column.id);
      checkbox.disabled = visible.size === 1 && checkbox.checked;
      checkbox.addEventListener('change', () => { checkbox.checked ? visible.add(column.id) : visible.delete(column.id); render(); });
      label.append(checkbox, document.createTextNode(column.label)); columnPanel.append(label);
    });
    columnButton.addEventListener('click', () => { columnPanel.hidden = !columnPanel.hidden; });
    columnWrap.append(columnButton, columnPanel);
    const exportButton = button(copy.export);
    exportButton.addEventListener('click', () => {
      const blob = new Blob(['\ufeff', rowsToCsv(rows, columns)], { type: 'text/csv;charset=utf-8' });
      const link = element('a'); link.href = URL.createObjectURL(blob); link.download = options.exportName || 'records.csv'; link.click(); URL.revokeObjectURL(link.href);
    });
    const pageSize = element('select', 'sw-data-table__page-size');
    pageSize.setAttribute('aria-label', options.pageSizeLabel || 'Rows per page');
    (options.pageSizes || [10, 20, 50, 100]).forEach(size => {
      const option = element('option', '', String(size)); option.value = String(size); option.selected = Number(size) === state.pageSize; pageSize.append(option);
    });
    pageSize.addEventListener('change', () => { state.pageSize = Number(pageSize.value); state.page = 1; if (options.onPageSizeChange) options.onPageSizeChange(state.pageSize); render(); });
    toolbar.append(search, pageSize, columnWrap, exportButton); target.append(toolbar);

    if (options.selectable && selected.size) {
      const bulk = element('div', 'sw-data-table__bulk', `${selected.size} ${copy.selected}`);
      if (Array.isArray(options.bulkActions)) options.bulkActions.forEach(action => { const actionButton = button(action.label, action.destructive ? 'destructive' : 'secondary'); actionButton.addEventListener('click', () => action.run([...selected])); bulk.append(actionButton); });
      target.append(bulk);
    }
    if (state.loading || state.error || !projection.rows.length) {
      target.append(element('div', 'sw-data-table__state', state.loading ? copy.loading : state.error || (state.query ? copy.empty : copy.empty)));
    } else {
      const viewport = element('div', 'sw-data-table__viewport'); const table = element('table', 'sw-table'); table.dataset.density = options.density || 'compact';
      const thead = element('thead'); const headRow = element('tr');
      if (options.selectable) {
        const th = element('th', 'sw-data-table__select-cell'); const all = element('input'); all.type = 'checkbox';
        all.checked = projection.rows.every(row => selected.has(keyFor(row))); all.setAttribute('aria-label', copy.selected);
        all.addEventListener('change', () => { projection.rows.forEach(row => all.checked ? selected.add(keyFor(row)) : selected.delete(keyFor(row))); selectionChanged(); render(); }); th.append(all); headRow.append(th);
      }
      columns.forEach(column => {
        const th = element('th'); th.dataset.align = column.align || 'start'; if (column.width) th.style.width = `${column.width}px`;
        if (column.sortable) { const sort = element('button', 'sw-data-table__sort', column.label); sort.type = 'button'; sort.setAttribute('aria-sort', state.sortId === column.id ? (state.sortDirection === 'asc' ? 'ascending' : 'descending') : 'none'); sort.addEventListener('click', () => { state.sortDirection = state.sortId === column.id && state.sortDirection === 'asc' ? 'desc' : 'asc'; state.sortId = column.id; if (options.onSortChange) options.onSortChange(state.sortId, state.sortDirection); render(); }); th.append(sort); }
        else th.textContent = column.label;
        const resizer = element('span', 'sw-data-table__resizer'); resizer.addEventListener('pointerdown', event => { const start = event.clientX; const width = th.getBoundingClientRect().width; const move = moveEvent => { th.style.width = `${Math.max(72, width + moveEvent.clientX - start)}px`; }; const stop = () => { window.removeEventListener('pointermove', move); window.removeEventListener('pointerup', stop); }; window.addEventListener('pointermove', move); window.addEventListener('pointerup', stop); }); th.append(resizer); headRow.append(th);
      });
      thead.append(headRow); table.append(thead);
      const tbody = element('tbody');
      projection.rows.forEach(row => { const tr = element('tr'); const rowKey = keyFor(row);
        if (options.selectable) { const td = element('td', 'sw-data-table__select-cell'); const checkbox = element('input'); checkbox.type = 'checkbox'; checkbox.checked = selected.has(rowKey); checkbox.setAttribute('aria-label', rowKey); checkbox.addEventListener('change', () => { checkbox.checked ? selected.add(rowKey) : selected.delete(rowKey); selectionChanged(); render(); }); td.append(checkbox); tr.append(td); }
        columns.forEach(column => {
          const td = element('td'); td.dataset.align = column.align || 'start'; if (column.mono) td.dataset.mono = 'true'; td.tabIndex = 0;
          const rawValue = column.value(row);
          const value = text(rawValue);
          const rendered = typeof column.render === 'function' ? column.render(row, rawValue) : null;
          if (rendered instanceof Node) td.append(rendered);
          else td.textContent = rendered == null ? value : text(rendered);
          td.title = column.title === false ? '' : value;
          tr.append(td);
        }); tbody.append(tr); });
      tbody.addEventListener('keydown', event => { if (!['ArrowLeft', 'ArrowRight', 'ArrowUp', 'ArrowDown'].includes(event.key)) return; const cells = [...tbody.querySelectorAll('td[tabindex="0"]')]; const current = cells.indexOf(event.target); if (current < 0) return; const stride = columns.length; const delta = event.key === 'ArrowLeft' ? -1 : event.key === 'ArrowRight' ? 1 : event.key === 'ArrowUp' ? -stride : stride; const next = cells[current + delta]; if (next) { event.preventDefault(); next.focus(); } });
      table.append(tbody); viewport.append(table); target.append(viewport);
    }
    const footer = element('div', 'sw-data-table__footer'); const summary = element('span'); summary.dataset.swPageSummary = ''; summary.textContent = `${copy.page} ${projection.page} / ${projection.pageCount}`;
    const previous = button(copy.previous); previous.disabled = projection.page <= 1; previous.addEventListener('click', () => { state.page -= 1; if (options.onPageChange) options.onPageChange(state.page); render(); });
    const next = button(copy.next); next.disabled = projection.page >= projection.pageCount; next.addEventListener('click', () => { state.page += 1; if (options.onPageChange) options.onPageChange(state.page); render(); }); footer.append(summary, previous, next); target.append(footer);
  }
  render();
  return { setRows(nextRows) { rows = Array.isArray(nextRows) ? nextRows : []; state.page = 1; render(); }, setLoading(value) { state.loading = Boolean(value); render(); }, setError(message) { state.error = text(message); state.loading = false; render(); }, getSelectedKeys() { return [...selected]; }, destroy() { disposed = true; target.replaceChildren(); target.classList.remove('sw-data-table', 'sw-panel'); } };
}
