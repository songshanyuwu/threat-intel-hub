(function () {
  'use strict';
  const labels = { CRITICAL: '严重', HIGH: '高危', MEDIUM: '中危', LOW: '低危', NONE: '无危害', UNKNOWN: '未知' };
  const levels = Object.keys(labels);
  const pageSize = 25;

  function timestamp(value) {
    let text = String(value || '').trim().replace(' ', 'T');
    if (/^\d{4}-\d{2}-\d{2}$/.test(text)) text += 'T00:00:00Z';
    else if (!/(Z|[+-]\d{2}:?\d{2})$/i.test(text)) text += 'Z';
    return Date.parse(text);
  }

  function matches(record, filters, now = Date.now()) {
    const severity = record.severity || 'UNKNOWN';
    const kinds = filters.kind ? [].concat(filters.kind) : [];
    if (kinds.length && !kinds.includes(record.kind)) return false;
    const sources = filters.source ? [].concat(filters.source) : [];
    if (sources.length) {
      const matched = sources.some(value => value === 'domestic' || value === 'overseas'
        ? record.region === value
        : value === record.source || value === record.source_id);
      if (!matched) return false;
    }
    const selected = filters.severity ? [].concat(filters.severity) : [];
    if (selected.length && !selected.includes(severity)) return false;
    if (Number(filters.days)) {
      const time = timestamp(record.time);
      if (!Number.isFinite(time) || time > now || time < now - Number(filters.days) * 86400000) return false;
    }
    const query = String(filters.query || '').trim().toLocaleLowerCase();
    const meta = record.metadata || {};
    return !query || [record.id, record.cve, record.title, record.source, record.summary, meta.advisory_id,
      ...(meta.affected_products || []), ...(meta.vendors || []), ...(meta.cwe ? [].concat(meta.cwe) : [])]
      .join(' ').toLocaleLowerCase().includes(query);
  }

  function filterRecords(records, filters, now = Date.now()) {
    return records.filter(record => matches(record, filters, now))
      .sort((a, b) => (timestamp(b.time) || 0) - (timestamp(a.time) || 0));
  }

  function relatedRecords(records) {
    const index = new Map();
    records.forEach(record => {
      const ids = [...new Set(String(record.id || '').toUpperCase().match(/\bCVE-\d{4}-\d{4,}\b/g) || [])];
      ids.forEach(id => { if (!index.has(id)) index.set(id, []); index.get(id).push(record); });
    });
    return record => {
      const ids = String(record.id || '').toUpperCase().match(/\bCVE-\d{4}-\d{4,}\b/g) || [];
      return [...new Set(ids.flatMap(id => index.get(id) || []))].filter(other => other !== record && other.source !== record.source);
    };
  }

  // 来源筛选的唯一状态是具体 source_id 集合；地区按钮只做批量全选与取消。
  function regionState(selected, members) {
    const list = members || [];
    if (!list.length) return 'none';
    const count = list.filter(id => selected.includes(id)).length;
    if (count === 0) return 'none';
    return count === list.length ? 'all' : 'partial';
  }

  function toggleRegion(selected, members) {
    const list = members || [];
    if (!list.length) return selected.slice();
    const allSelected = list.every(id => selected.includes(id));
    if (allSelected) return selected.filter(id => !list.includes(id));
    return [...new Set([...selected, ...list])];
  }

  function summarizeSources(selected, regions, labels, max = 2) {
    const names = labels || {};
    const known = new Set();
    const chips = [];
    Object.keys(regions || {}).forEach(region => {
      const members = regions[region] || [];
      members.forEach(id => known.add(id));
      const picked = members.filter(id => selected.includes(id));
      if (!picked.length) return;
      if (picked.length === members.length) {
        chips.push({ value: region, label: names[region] || region, partial: false });
      } else if (picked.length === 1) {
        chips.push({ value: picked[0], label: names[picked[0]] || picked[0], partial: true });
      } else {
        chips.push({ value: region, label: `${names[region] || region} ${picked.length}/${members.length}`, partial: true });
      }
    });
    selected.filter(id => !known.has(id)).forEach(id => {
      chips.push({ value: id, label: names[id] || id, partial: false });
    });
    return { chips: chips.slice(0, max), extra: Math.max(0, chips.length - max) };
  }

  if (typeof module !== 'undefined' && module.exports) {
    module.exports = { timestamp, matches, filterRecords, relatedRecords, regionState, toggleRegion, summarizeSources };
  }
  if (typeof document === 'undefined') return;

  async function loadRecords() {
    const inline = document.getElementById('intelligence-data');
    if (inline && inline.textContent.trim()) {
      const data = JSON.parse(inline.textContent);
      return Array.isArray(data) ? data : (data.records || []);
    }
    const response = await fetch('data/latest.json', { cache: 'no-store' });
    if (!response.ok) throw new Error('HTTP ' + response.status);
    const data = await response.json();
    return Array.isArray(data) ? data : (data.records || []);
  }

  async function init() {
    let records;
    try {
      records = await loadRecords();
    } catch (error) {
      const summary = document.getElementById('result-summary');
      if (summary) summary.textContent = '情报数据加载失败，请刷新页面重试';
      return;
    }
    const related = relatedRecords(records);
    const byId = id => document.getElementById(id);
    const search = byId('search');
    const timeButtons = Array.from(document.querySelectorAll('[data-days]'));
    const tbody = byId('vulnerability-rows');
    const create = (tag, className, text) => {
      const element = document.createElement(tag);
      if (className) element.className = className;
      if (text !== undefined) element.textContent = text;
      return element;
    };
    const sourceRoot = byId('source-multiselect');
    let regionMap = {};
    try { regionMap = JSON.parse(sourceRoot.dataset.regions || '{}'); } catch (error) { regionMap = {}; }
    const defaultSources = (regionMap.domestic || []).slice();
    const state = { days: 0, page: 1, severities: [], kinds: ['intel'], sources: defaultSources.slice() };
    const selects = [];
    const closeSelects = () => selects.forEach(select => select.open(false));

    // 通用多选弹层：选项结构为 [勾选标记][名称][可选计数]，状态由各控件自己维护。
    function setupMultiselect({ rootId, triggerId, popupId, optionsId, selectionId, clearId, emptyLabel,
                               getValues, setValues, toggleValue, renderSelection }) {
      const root = byId(rootId), trigger = byId(triggerId), popup = byId(popupId);
      const optionList = Array.from(byId(optionsId).querySelectorAll('[role=option]'));
      const selection = byId(selectionId);
      const clear = byId(clearId);
      const valuesOf = option => option.dataset.value || option.dataset.severity;
      const labelOf = option => option.dataset.label
        || ((option.querySelector('.option-label') || option).textContent || '').trim();
      const select = {
        root,
        trigger,
        optionList,
        selection,
        emptyLabel,
        labelOf,
        render() {
          renderSelection(select, getValues());
        },
        open(open, focusOption = false) {
          popup.hidden = !open;
          trigger.setAttribute('aria-expanded', String(open));
          if (open && focusOption) {
            const values = getValues();
            const target = optionList.find(option => values.includes(valuesOf(option))) || optionList[0];
            if (target) target.focus();
          }
        }
      };
      trigger.addEventListener('click', () => {
        const willOpen = popup.hidden;
        closeSelects();
        select.open(willOpen);
      });
      trigger.addEventListener('keydown', event => {
        if (event.key === 'ArrowDown' || event.key === 'ArrowUp') {
          event.preventDefault();
          closeSelects();
          select.open(true, true);
        }
      });
      optionList.forEach((option, index) => {
        option.addEventListener('click', () => {
          if (toggleValue) toggleValue(valuesOf(option), option);
          else {
            const values = getValues();
            setValues(values.includes(valuesOf(option))
              ? values.filter(item => item !== valuesOf(option))
              : [...values, valuesOf(option)]);
          }
          changed();
        });
        option.addEventListener('keydown', event => {
          const forward = event.key === 'ArrowDown' || event.key === 'ArrowRight';
          const backward = event.key === 'ArrowUp' || event.key === 'ArrowLeft';
          if (forward || backward) {
            event.preventDefault();
            optionList[(index + (forward ? 1 : -1) + optionList.length) % optionList.length].focus();
          } else if (event.key === 'Home' || event.key === 'End') {
            event.preventDefault();
            optionList[event.key === 'Home' ? 0 : optionList.length - 1].focus();
          }
        });
      });
      clear.addEventListener('click', () => { setValues([]); changed(); });
      root.addEventListener('keydown', event => {
        if (event.key === 'Escape') { event.preventDefault(); select.open(false); trigger.focus(); }
        if (event.key === 'Tab') select.open(false);
      });
      selects.push(select);
      return select;
    }

    // 逐项展示的标签渲染（类型、等级）。
    function renderListSelection(select, values, emptyLabel) {
      select.selection.replaceChildren();
      if (!values.length) select.selection.textContent = emptyLabel;
      // 标签固定按选项列表顺序展示，避免随点击顺序来回跳动。
      select.optionList.forEach(option => {
        const value = option.dataset.value || option.dataset.severity;
        const selected = values.includes(value);
        option.setAttribute('aria-selected', String(selected));
        if (selected) select.selection.append(create('span', 'selected-grade', select.labelOf(option)));
      });
    }

    setupMultiselect({
      rootId: 'kind-multiselect', triggerId: 'kind-filter', popupId: 'kind-popup',
      optionsId: 'kind-options', selectionId: 'kind-selection', clearId: 'clear-kind',
      getValues: () => state.kinds, setValues: values => { state.kinds = values; },
      renderSelection: (select, values) => renderListSelection(select, values, '全部类型')
    });

    // 来源多选：选项值是 source_id；地区按钮根据旗下成员的选中情况呈现全选/半选/未选。
    setupMultiselect({
      rootId: 'source-multiselect', triggerId: 'source-filter', popupId: 'source-popup',
      optionsId: 'source-options', selectionId: 'source-selection', clearId: 'clear-source',
      getValues: () => state.sources, setValues: values => { state.sources = values; },
      toggleValue: (value, option) => {
        if (option.classList.contains('region-option')) {
          state.sources = toggleRegion(state.sources, regionMap[value]);
        } else {
          state.sources = state.sources.includes(value)
            ? state.sources.filter(item => item !== value)
            : [...state.sources, value];
        }
      },
      renderSelection: (select, values) => {
        const labels = {};
        select.optionList.forEach(option => {
          const value = option.dataset.value;
          if (value) labels[value] = select.labelOf(option);
        });
        Object.keys(regionMap).forEach(region => {
          if (!labels[region]) labels[region] = region === 'domestic' ? '国内来源' : '国外来源';
        });
        const regions = {};
        Object.keys(regionMap).forEach(region => { regions[region] = regionMap[region]; });
        // 地区按钮：全选/半选/未选
        select.optionList.filter(option => option.classList.contains('region-option')).forEach(option => {
          const members = regionMap[option.dataset.value] || [];
          const status = regionState(values, members);
          option.setAttribute('aria-selected', String(status === 'all'));
          option.dataset.partial = String(status === 'partial');
          const picked = members.filter(id => values.includes(id)).length;
          const count = option.querySelector('.region-count');
          if (count) count.textContent = status === 'partial' ? `${picked}/${members.length}` : String(members.length);
          option.setAttribute('aria-label', `${labels[option.dataset.value] || option.dataset.value}，已选 ${picked} / ${members.length}`);
        });
        select.optionList.filter(option => !option.classList.contains('region-option')).forEach(option => {
          option.setAttribute('aria-selected', String(values.includes(option.dataset.value)));
        });
        // 输入框标签聚合：整地区全选显示地区名，部分选中显示 地区 n/m 或单个来源名。
        select.selection.replaceChildren();
        if (!values.length) {
          select.selection.textContent = '全部来源';
          return;
        }
        const summary = summarizeSources(values, regions, labels, 2);
        summary.chips.forEach(chip => {
          const tag = create('span', 'selected-grade', chip.label);
          if (chip.partial) tag.classList.add('partial');
          select.selection.append(tag);
        });
        if (summary.extra > 0) select.selection.append(create('span', 'selected-grade more', `+${summary.extra}`));
      }
    });

    setupMultiselect({
      rootId: 'severity-multiselect', triggerId: 'severity-filter', popupId: 'severity-popup',
      optionsId: 'severity-options', selectionId: 'severity-selection', clearId: 'clear-severity',
      getValues: () => state.severities, setValues: values => { state.severities = values; },
      renderSelection: (select, values) => renderListSelection(select, values, '全部等级')
    });

    document.addEventListener('click', event => {
      if (!selects.some(select => select.root.contains(event.target))) closeSelects();
    });
    const counts = Object.fromEntries(levels.map(level => [level, 0]));
    records.forEach(record => { counts[record.severity || 'UNKNOWN'] += 1; });
    const distribution = byId('severity-distribution');
    levels.forEach(level => {
      if (!counts[level]) return;
      const segment = create('span', 'distribution-' + level.toLowerCase());
      segment.style.flexGrow = String(counts[level]);
      segment.title = `${labels[level]} ${counts[level]} 条`;
      distribution.append(segment);
    });
    distribution.setAttribute('aria-label', levels.map(level => `${labels[level]} ${counts[level]} 条`).join('，'));

    function row(record) {
      const tr = create('tr');
      const id = create('td', 'cve-id', record.id || '未编号');
      const title = create('td', 'vuln-title');
      const titleText = create('div', 'title-text', record.title);
      titleText.title = record.title;
      title.append(titleText);
      const meta = record.metadata || {};
      const others = related(record);
      if (Object.keys(meta).length || others.length) {
        const details = create('details', 'intel-details');
        const sourceCount = new Set(others.map(other => other.source)).size;
        details.append(create('summary', '', '情报详情' + (sourceCount ? ` · 另 ${sourceCount} 个来源` : '')));
        const list = create('dl', 'intel-metadata');
        const field = (label, value) => {
          if (value === undefined || value === null || value === '' || (Array.isArray(value) && !value.length)) return;
          const names = { product: '产品', product_name: '产品', products: '产品', package_name: '软件包',
            package: '修复包', affected: '受影响版本', fixed: '修复版本', fixed_build: '修复构建',
            fix_state: '修复状态', description: '说明', advisory: '修复通告', url: '链接', cpe: 'CPE', impact: '影响等级',
            version: '产品版本', solution: '修复建议' };
          const readable = item => item && typeof item === 'object' ? Object.entries(item)
            .filter(([, v]) => v !== '' && v !== null && v !== undefined)
            .map(([key, v]) => `${names[key] || key}：${Array.isArray(v) ? v.join('、') : v}`).join(' · ') : String(item);
          const text = Array.isArray(value) ? value.map(readable).join('\n') : String(value);
          list.append(create('dt', '', label), create('dd', '', text));
        };
        field('摘要', String(record.summary || meta.description || '').slice(0, 800));
        field('发布方', meta.publisher);
        field('通告编号', meta.advisory_id);
        field('受影响厂商', meta.vendors);
        const cvssVersion = meta.cvss_version || (String(meta.cvss_vector || '').match(/^CVSS:([\d.]+)/) || [])[1];
        field('CVSS', meta.cvss_score === undefined || meta.cvss_score === null ? '' : `${meta.cvss_score}${cvssVersion ? ' / v' + cvssVersion : ''}`);
        field('评分向量', meta.cvss_vector);
        field('首次披露（UTC）', meta.published_at);
        field('更新（UTC）', meta.updated_at);
        field('仓库收录（UTC）', meta.collected_at);
        field('时间依据', ({ published: '首次披露', updated: '通告更新', collected: '仓库收录' })[meta.time_kind]);
        field('日期来源', meta.date_basis);
        field('受影响产品', meta.affected_products);
        field('产品状态', meta.product_status);
        field('已修复产品', meta.fixed_products);
        field('修复记录', meta.fixes);
        field('修复建议', meta.remediation);
        field('缓解措施', meta.workaround);
        field('CWE', meta.cwe);
        field('已知在野利用', typeof meta.known_exploited === 'boolean' ? (meta.known_exploited ? '来源明确标注：是' : '来源明确标注：否') : '');
        if (meta.collection_status === 'summary_only') field('采集说明', '详情暂不可用，当前仅收录官方列表或 RSS 摘要');
        details.append(list);
        if (meta.references && meta.references.length) {
          const references = create('ul', 'related-records');
          meta.references.filter(url => /^https?:\/\//i.test(url)).forEach(url => {
            const item = create('li');
            const link = create('a', '', url);
            link.href = url; link.target = '_blank'; link.rel = 'noopener noreferrer';
            item.append(link); references.append(item);
          });
          if (references.children.length) {
            details.append(create('p', 'related-heading', '参考链接'), references);
          }
        }
        if (others.length) {
          details.append(create('p', 'related-heading', '相同 CVE 的其他来源（当前展示窗口内）'));
          const links = create('ul', 'related-records');
          const seen = new Set();
          others.forEach(other => {
            const key = other.source + other.url;
            if (seen.has(key) || !/^https?:\/\//i.test(other.url)) return;
            seen.add(key);
            const item = create('li');
            const link = create('a', '', `${other.source} · ${other.id} · ${labels[other.severity || 'UNKNOWN']}`);
            link.href = other.url; link.target = '_blank'; link.rel = 'noopener noreferrer';
            item.append(link); links.append(item);
          });
          details.append(links);
        }
        title.append(details);
      }
      const grade = record.severity || 'UNKNOWN';
      const severityCell = create('td');
      severityCell.append(create('span', 'severity severity-' + grade.toLowerCase(), labels[grade] || labels.UNKNOWN));
      const sourceCell = create('td');
      sourceCell.append(create('span', 'source-name', record.source));
      const time = create('td', 'disclosed-at', record.time.slice(0, 10));
      time.title = record.time + ' UTC';
      if (meta.time_kind === 'updated') time.title += '（通告更新时间）';
      if (meta.time_kind === 'collected') time.title += '（仓库收录时间）';
      const linkCell = create('td');
      if (/^https?:\/\//i.test(record.url)) {
        const link = create('a', 'detail-link', '查看 ↗');
        link.href = record.url;
        link.target = '_blank';
        link.rel = 'noopener noreferrer';
        link.setAttribute('aria-label', `查看 ${record.id || record.title} 的原始披露`);
        linkCell.append(link);
      }
      tr.append(id, title, severityCell, sourceCell, time, linkCell);
      return tr;
    }

    function render() {
      const filtered = filterRecords(records, { kind: state.kinds, source: state.sources, severity: state.severities, days: state.days, query: search.value });
      selects.forEach(select => select.render());
      const pages = Math.max(1, Math.ceil(filtered.length / pageSize));
      state.page = Math.max(1, Math.min(state.page, pages));
      const start = (state.page - 1) * pageSize;
      const fragment = document.createDocumentFragment();
      filtered.slice(start, start + pageSize).forEach(record => fragment.append(row(record)));
      tbody.replaceChildren(fragment);
      byId('vulnerability-table').hidden = filtered.length === 0;
      byId('empty-state').hidden = filtered.length !== 0;
      byId('result-summary').textContent = `命中 ${filtered.length.toLocaleString('zh-CN')} 条 / 共 ${records.length.toLocaleString('zh-CN')} 条`;
      byId('page-summary').textContent = filtered.length ? `显示 ${start + 1}–${Math.min(start + pageSize, filtered.length)} 条 · 每页 ${pageSize} 条` : '无匹配记录';
      byId('page-number').textContent = `${state.page} / ${pages}`;
      byId('previous-page').disabled = state.page === 1;
      byId('next-page').disabled = state.page === pages;
      timeButtons.forEach(button => button.setAttribute('aria-pressed', String(Number(button.dataset.days) === state.days)));
    }

    function changed() { state.page = 1; render(); }
    function reset() {
      search.value = '';
      state.kinds = ['intel'];
      state.sources = defaultSources.slice();
      state.severities = [];
      state.days = 0;
      closeSelects();
      changed();
    }
    search.addEventListener('input', changed);
    timeButtons.forEach(button => button.addEventListener('click', () => { state.days = Number(button.dataset.days); changed(); }));
    byId('reset-filters').addEventListener('click', reset);
    byId('empty-reset').addEventListener('click', reset);
    byId('previous-page').addEventListener('click', () => { state.page -= 1; render(); });
    byId('next-page').addEventListener('click', () => { state.page += 1; render(); });
    render();
  }
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init);
  else init();
})();
