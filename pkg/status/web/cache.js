const $ = (id) => document.getElementById(id);
const PAGE_LIMIT = 50;

const fetcher = () => window.__mosdnsAuth?.authFetch || fetch;
const canWrite = () => (window.__mosdnsAuth ? Boolean(window.__mosdnsAuth.getAuthState().canWrite) : true);

function encodeTagPath(tag) {
  return encodeURIComponent(String(tag))
    .replace(/[!'()*]/g, (c) => '%' + c.charCodeAt(0).toString(16).toUpperCase())
    .replace(/%(?:24|26|2B|2C|2F|3A|3B|3D|40)/gi, (m) => decodeURIComponent(m));
}

function el(tag, cls = '', text = '') {
  const node = document.createElement(tag);
  if (cls) node.className = cls;
  if (text !== '') node.textContent = text;
  return node;
}

function icon(id) {
  const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
  svg.setAttribute('aria-hidden', 'true');
  const use = document.createElementNS('http://www.w3.org/2000/svg', 'use');
  use.setAttribute('href', '#' + id);
  svg.append(use);
  return svg;
}

function formatHitRate(hits, lazyHits, misses) {
  const total = hits + lazyHits + misses;
  if (!total) return '—';
  return (((hits + lazyHits) / total) * 100).toFixed(1) + '%';
}

function formatDuration(seconds) {
  const s = Math.max(0, Math.round(Number(seconds) || 0));
  if (s < 60) return s + 's';
  if (s < 3600) {
    const m = Math.floor(s / 60);
    const rem = s % 60;
    return rem ? m + 'm ' + rem + 's' : m + 'm';
  }
  const h = Math.floor(s / 3600);
  const m = Math.floor((s % 3600) / 60);
  return m ? h + 'h ' + m + 'm' : h + 'h';
}

async function readJsonSafe(response) {
  const ct = response.headers.get('content-type') || '';
  if (!ct.toLowerCase().includes('application/json')) return null;
  try {
    return await response.json();
  } catch {
    return null;
  }
}

let initialized = false;
let available = false;
let caches = [];
let activeTag = '';
let offset = 0;
let lastPage = null;
let entriesSeq = 0;
let toastTimer = null;
let pendingImportTag = '';
let skipNextToggle = false;
let onPurgedCallback = null;

function panel() {
  return $('caches');
}

function showToast(message, isError = false) {
  const toast = $('cacheToast');
  if (!toast) return;
  if (toastTimer) clearTimeout(toastTimer);
  toast.hidden = !message;
  toast.textContent = message;
  toast.className = 'cache-toast' + (isError ? ' bad' : ' good');
  if (message) {
    toastTimer = setTimeout(() => {
      toast.hidden = true;
    }, 5000);
  }
}

function setStatus(message, isError = false) {
  const status = $('cacheStatus');
  if (!status) return;
  status.textContent = message;
  status.className = isError ? 'bad' : '';
}

function syncWritePermissions() {
  const writable = canWrite();
  const purgeForm = $('cachePurgeForm');
  const roNotice = $('cacheReadOnlyNotice');
  const actionHead = $('cacheActionHead');
  if (purgeForm) purgeForm.hidden = !writable;
  if (roNotice) roNotice.hidden = writable;
  if (actionHead) actionHead.hidden = !writable;
}

function updateSubtitle() {
  const subtitle = $('cacheSubtitle');
  if (!subtitle) return;
  const totalEntries = caches.reduce((sum, item) => sum + (Number(item.size) || 0), 0);
  subtitle.textContent = caches.length + ' 个缓存实例 · 共 ' + totalEntries + ' 条记录';
}

function syncSelect() {
  const select = $('cacheSelect');
  if (!select) return;
  select.replaceChildren();
  for (const item of caches) {
    select.add(new Option('$' + item.tag, item.tag));
  }
  if (activeTag && caches.some((c) => c.tag === activeTag)) {
    select.value = activeTag;
  } else if (caches.length) {
    activeTag = caches[0].tag;
    select.value = activeTag;
  } else {
    activeTag = '';
  }
  select.hidden = caches.length <= 1;
}

function selectCache(tag, reload = true) {
  if (!tag || !caches.some((c) => c.tag === tag)) return;
  activeTag = tag;
  const select = $('cacheSelect');
  if (select) select.value = tag;
  offset = 0;
  renderCards();
  if (reload && panel()?.open) loadEntries();
}

function makeCardAction(label, iconId, cls, handler) {
  const btn = el('button', cls ? 'cache-btn ' + cls : 'cache-btn');
  btn.type = 'button';
  if (iconId) btn.append(icon(iconId));
  btn.append(el('span', '', label));
  btn.addEventListener('click', (ev) => {
    ev.stopPropagation();
    handler(btn);
  });
  return btn;
}

function renderCards() {
  const container = $('cacheCards');
  if (!container) return;
  syncWritePermissions();
  const writable = canWrite();
  container.replaceChildren();

  for (const c of caches) {
    const isActive = c.tag === activeTag;
    const card = el('article', 'cache-card' + (isActive ? ' active' : ''));
    card.dataset.tag = c.tag;
    if (isActive) card.dataset.active = 'true';
    card.tabIndex = 0;
    card.setAttribute('role', 'button');
    card.setAttribute('aria-pressed', String(isActive));
    card.addEventListener('click', () => {
      if (activeTag !== c.tag) selectCache(c.tag, true);
    });
    card.addEventListener('keydown', (ev) => {
      if (ev.target !== card) return;
      if (ev.key === 'Enter' || ev.key === ' ') {
        ev.preventDefault();
        if (activeTag !== c.tag) selectCache(c.tag, true);
      }
    });

    const head = el('div', 'cache-card-head');
    head.append(el('strong', 'cache-tag', '$' + c.tag));
    const badges = el('div', 'cache-badges');
    if (c.lazy_cache_ttl > 0) {
      const b = el('span', 'cache-feature lazy', '延迟缓存');
      b.title = '延迟缓存 TTL: ' + c.lazy_cache_ttl + 's';
      badges.append(b);
    }
    if (c.prefetch_enabled) {
      badges.append(el('span', 'cache-feature prefetch', '热点预热'));
    }
    if (c.dump_configured) {
      badges.append(el('span', 'cache-feature dump', '持久化'));
    }
    if (badges.childElementCount) head.append(badges);
    card.append(head);

    const cap = Math.max(1, Number(c.capacity) || 1);
    const size = Math.max(0, Number(c.size) || 0);
    const pct = Math.min(100, Math.round((size / cap) * 100));
    const usage = el('div', 'cache-usage');
    const usageMeta = el('div', 'cache-usage-meta');
    usageMeta.append(
      el('span', '', '容量使用'),
      el('strong', '', size + ' / ' + c.capacity + ' (' + pct + '%)'),
    );
    const bar = document.createElement('progress');
    bar.className = 'cache-usage-bar';
    bar.max = cap;
    bar.value = Math.min(size, cap);
    bar.setAttribute('aria-label', '$' + c.tag + ' 容量使用率 ' + pct + '%');
    usage.append(usageMeta, bar);
    card.append(usage);

    const stats = el('dl', 'cache-stats');
    const metrics = [
      ['命中', String(c.hits ?? 0)],
      ['过期命中', String(c.lazy_hits ?? 0)],
      ['未命中', String(c.misses ?? 0)],
      ['命中率', formatHitRate(c.hits || 0, c.lazy_hits || 0, c.misses || 0)],
    ];
    for (const [k, v] of metrics) {
      const item = el('div', 'cache-stat');
      item.append(el('dt', '', k), el('dd', '', v));
      stats.append(item);
    }
    card.append(stats);

    const actions = el('div', 'cache-card-actions');
    actions.append(
      makeCardAction('刷新', 'resetIcon', '', () => {
        activeTag = c.tag;
        syncSelect();
        refreshCaches();
      }),
      makeCardAction('导出快照', 'download', '', () => exportDump(c.tag)),
    );
    if (writable) {
      actions.append(
        makeCardAction('导入快照', 'upload', '', () => startImportDump(c.tag)),
        makeCardAction('清空全部', 'trash', 'danger', () => flushAllCache(c.tag)),
      );
    }
    card.append(actions);
    container.append(card);
  }
}

async function fetchOverview({ silent = false } = {}) {
  try {
    const response = await fetcher()('/api/caches', { signal: AbortSignal.timeout(8000) });
    if (!response.ok) return null;
    const data = await readJsonSafe(response);
    if (!data || !Array.isArray(data.caches)) return null;
    return data.caches;
  } catch {
    if (!silent && available) setStatus('无法读取缓存概览，请重试', true);
    return null;
  }
}

function buildEntriesUrl() {
  const params = new URLSearchParams();
  const q = $('cacheQuery')?.value.trim() || '';
  const match = $('cacheMatch')?.value || 'contains';
  const qtype = $('cacheQtype')?.value || '';
  const state = $('cacheState')?.value || 'all';
  const sort = $('cacheSort')?.value || 'hits';
  if (q) params.set('q', q);
  params.set('match', match);
  if (qtype) params.set('qtype', qtype);
  params.set('state', state);
  params.set('sort', sort);
  params.set('offset', String(offset));
  params.set('limit', String(PAGE_LIMIT));
  return '/api/caches/' + encodeTagPath(activeTag) + '/entries?' + params.toString();
}

function renderEntries(page) {
  lastPage = page;
  syncWritePermissions();
  const tbody = $('cacheRows');
  const prev = $('cachePrev');
  const next = $('cacheNext');
  const info = $('cachePageInfo');
  if (!tbody) return;

  const writable = canWrite();
  const entries = Array.isArray(page?.entries) ? page.entries : [];
  tbody.replaceChildren();

  if (!entries.length) {
    const row = tbody.insertRow();
    row.className = 'cache-empty-row';
    const cell = row.insertCell();
    cell.colSpan = writable ? 7 : 6;
    cell.textContent = page?.total === 0 ? '当前缓存暂无记录' : '没有匹配的缓存记录';
  } else {
    for (const item of entries) {
      const row = tbody.insertRow();

      const domainCell = row.insertCell();
      domainCell.className = 'cache-col-domain';
      domainCell.append(el('span', 'cache-domain-name', item.domain));
      if (item.ecs) {
        domainCell.append(el('span', 'cache-ecs', 'ECS ' + item.ecs));
      }

      const typeCell = row.insertCell();
      typeCell.dataset.label = '类型';
      const typePill = el('span', 'rr-type', item.qtype || 'TYPE' + item.qtype_code);
      typePill.dataset.type = item.qtype || '';
      typeCell.append(typePill);

      const ansCell = row.insertCell();
      ansCell.className = 'cache-col-answers';
      ansCell.dataset.label = '应答摘要';
      if (item.rcode && item.rcode !== 'NOERROR') {
        const rcodePill = el('span', 'cache-rcode', item.rcode);
        rcodePill.dataset.rcode = item.rcode;
        ansCell.append(rcodePill);
      }
      const answers = Array.isArray(item.answers) ? item.answers : [];
      if (answers.length) {
        const preview = answers.slice(0, 3).join(', ');
        const text = answers.length > 3 ? preview + ' (+' + (answers.length - 3) + ')' : preview;
        const ansSpan = el('span', 'cache-answer-text', text);
        ansSpan.title = answers.join('\n');
        ansCell.append(ansSpan);
      } else if (!item.rcode || item.rcode === 'NOERROR') {
        ansCell.append(el('span', 'cache-muted', '—'));
      }

      const ttlCell = row.insertCell();
      ttlCell.className = 'cache-col-ttl';
      ttlCell.dataset.label = 'TTL';
      if (item.stale) {
        ttlCell.textContent = '过期 (延迟剩余 ' + formatDuration(item.retain_remaining) + ')';
      } else {
        ttlCell.textContent = item.ttl + 's / ' + item.original_ttl + 's';
      }

      const hitsCell = row.insertCell();
      hitsCell.className = 'cache-col-hits';
      hitsCell.dataset.label = '命中次数';
      hitsCell.textContent = String(item.hits ?? 0);

      const stateCell = row.insertCell();
      stateCell.dataset.label = '状态';
      const statePill = el('span', 'cache-state-pill', item.stale ? '过期缓存' : '有效');
      statePill.dataset.state = item.stale ? 'stale' : 'fresh';
      stateCell.append(statePill);

      if (writable) {
        const actionCell = row.insertCell();
        actionCell.className = 'cache-col-action';
        actionCell.dataset.label = '操作';
        const purgeBtn = el('button', 'cache-row-purge', '清理');
        purgeBtn.type = 'button';
        purgeBtn.addEventListener('click', async () => {
          purgeBtn.disabled = true;
          try {
            const res = await purgeCacheDomain(activeTag, item.domain, {
              subdomains: false,
              qtype: String(item.qtype_code ?? item.qtype ?? ''),
            });
            showToast('已清理 ' + res.removed + ' 条缓存记录');
          } catch (err) {
            showToast('清理失败：' + (err?.message || '请重试'), true);
            purgeBtn.disabled = false;
          }
        });
        actionCell.append(purgeBtn);
      }
    }
  }

  const matched = Number(page?.matched) || 0;
  const limit = Number(page?.limit) || PAGE_LIMIT;
  const curOffset = Number(page?.offset) || 0;
  const totalPages = matched ? Math.ceil(matched / limit) : 0;
  const currentPage = matched ? Math.floor(curOffset / limit) + 1 : 0;

  if (info) {
    info.textContent = '第 ' + currentPage + ' / ' + totalPages + ' 页 (共 ' + matched + ' 条匹配)';
  }
  if (prev) prev.disabled = curOffset <= 0;
  if (next) next.disabled = curOffset + limit >= matched;
}

async function loadEntries() {
  if (!available || !activeTag) return;
  const seq = ++entriesSeq;
  setStatus('正在查询缓存「$' + activeTag + '」…');
  try {
    const response = await fetcher()(buildEntriesUrl(), { signal: AbortSignal.timeout(10000) });
    const data = await readJsonSafe(response);
    if (seq !== entriesSeq) return;
    if (!response.ok || !data) {
      setStatus(data?.error || '查询缓存记录失败，请重试', true);
      return;
    }
    if (data.matched > 0 && offset >= data.matched) {
      offset = Math.max(0, Math.floor((data.matched - 1) / PAGE_LIMIT) * PAGE_LIMIT);
      if (seq === entriesSeq) await loadEntries();
      return;
    }
    renderEntries(data);
    setStatus(
      '当前缓存 $' +
        data.tag +
        ' · 共 ' +
        data.total +
        ' 条，匹配 ' +
        data.matched +
        ' 条 · 更新于 ' +
        new Date().toLocaleTimeString('zh-CN'),
    );
  } catch {
    if (seq !== entriesSeq) return;
    setStatus('查询缓存记录超时或服务不可用，请重试', true);
  }
}

async function postPurge(tag, payload) {
  const response = await fetcher()('/api/caches/' + encodeTagPath(tag) + '/purge', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
    signal: AbortSignal.timeout(10000),
  });
  const data = await readJsonSafe(response);
  if (!response.ok || !data) {
    throw new Error(data?.error || 'HTTP ' + response.status);
  }
  return data;
}

async function flushAllCache(tag) {
  if (!canWrite()) return;
  if (!window.confirm('确认清空缓存「$' + tag + '」的全部记录吗？')) return;
  try {
    const data = await postPurge(tag, { all: true });
    showToast('已清空缓存「$' + tag + '」，共清理 ' + data.removed + ' 条记录');
    await refreshCaches();
    onPurgedCallback?.({ tag, all: true, removed: data.removed, flushed: data.flushed });
  } catch (err) {
    showToast('清空缓存失败：' + (err?.message || '请重试'), true);
  }
}

async function exportDump(tag) {
  showToast('正在导出快照…');
  try {
    const response = await fetcher()('/plugins/' + encodeTagPath(tag) + '/dump', {
      signal: AbortSignal.timeout(120000),
    });
    if (!response.ok) {
      const msg = (await response.text().catch(() => '')).trim();
      throw new Error(msg || 'HTTP ' + response.status);
    }
    const blob = await response.blob();
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = 'mosdns-cache-' + tag.replace(/[^a-zA-Z0-9._-]+/g, '_') + '.dump';
    document.body.append(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
    showToast('已导出缓存「$' + tag + '」快照');
  } catch (err) {
    showToast('导出快照失败：' + (err?.message || '请重试'), true);
  }
}

function startImportDump(tag) {
  if (!canWrite()) return;
  const input = $('cacheImportInput');
  if (!input) return;
  pendingImportTag = tag;
  input.value = '';
  input.click();
}

async function handleImportFile() {
  const input = $('cacheImportInput');
  const file = input?.files?.[0];
  const tag = pendingImportTag;
  pendingImportTag = '';
  if (input) input.value = '';
  if (!file || !tag) return;

  showToast('正在导入快照到「$' + tag + '」…');
  try {
    const response = await fetcher()('/plugins/' + encodeTagPath(tag) + '/load_dump', {
      method: 'POST',
      headers: { 'Content-Type': 'application/octet-stream' },
      body: file,
      signal: AbortSignal.timeout(120000),
    });
    if (!response.ok) {
      const msg = (await response.text().catch(() => '')).trim();
      throw new Error(msg || 'HTTP ' + response.status);
    }
    showToast('已向缓存「$' + tag + '」导入快照');
    await refreshCaches();
  } catch (err) {
    showToast('导入快照失败：' + (err?.message || '请检查快照文件格式'), true);
  }
}

function bindEvents() {
  const details = panel();
  if (!details) return;

  details.addEventListener('toggle', () => {
    if (skipNextToggle) {
      skipNextToggle = false;
      return;
    }
    if (details.open) refreshCaches();
  });

  $('cacheSelect')?.addEventListener('change', (ev) => {
    selectCache(ev.target.value, true);
  });

  $('cacheFilterForm')?.addEventListener('submit', (ev) => {
    ev.preventDefault();
    offset = 0;
    loadEntries();
  });

  for (const id of ['cacheMatch', 'cacheQtype', 'cacheState', 'cacheSort']) {
    $(id)?.addEventListener('change', () => {
      offset = 0;
      loadEntries();
    });
  }

  $('cacheResetBtn')?.addEventListener('click', () => {
    if ($('cacheQuery')) $('cacheQuery').value = '';
    if ($('cacheMatch')) $('cacheMatch').value = 'contains';
    if ($('cacheQtype')) $('cacheQtype').value = '';
    if ($('cacheState')) $('cacheState').value = 'all';
    if ($('cacheSort')) $('cacheSort').value = 'hits';
    offset = 0;
    loadEntries();
  });

  $('cachePurgeForm')?.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    if (!canWrite() || !activeTag) return;
    const domainInput = $('cachePurgeDomain');
    const targetDomain = domainInput?.value.trim().replace(/\.$/, '') || '';
    if (!targetDomain) {
      showToast('请输入要清理的域名', true);
      domainInput?.focus();
      return;
    }
    const subdomains = Boolean($('cachePurgeSubdomains')?.checked);
    const qtype = $('cachePurgeQtype')?.value || '';
    const btn = $('cachePurgeBtn');
    if (btn) btn.disabled = true;
    try {
      const res = await purgeCacheDomain(activeTag, targetDomain, { subdomains, qtype });
      showToast('已清理 ' + res.removed + ' 条缓存记录');
    } catch (err) {
      showToast('清理失败：' + (err?.message || '请重试'), true);
    } finally {
      if (btn) btn.disabled = false;
    }
  });

  $('cachePrev')?.addEventListener('click', () => {
    if (offset <= 0) return;
    offset = Math.max(0, offset - PAGE_LIMIT);
    loadEntries();
  });

  $('cacheNext')?.addEventListener('click', () => {
    const matched = Number(lastPage?.matched) || 0;
    if (offset + PAGE_LIMIT >= matched) return;
    offset += PAGE_LIMIT;
    loadEntries();
  });

  $('cacheImportInput')?.addEventListener('change', handleImportFile);

  window.addEventListener('mosdns-auth-changed', () => {
    syncWritePermissions();
    if (available) {
      renderCards();
      if (lastPage) renderEntries(lastPage);
    } else {
      refreshCaches({ silent: true });
    }
  });
}

export function hasCachePanel() {
  return available && caches.length > 0;
}

export function resolveCacheTag(pluginTag) {
  if (!hasCachePanel()) return null;
  if (pluginTag && caches.some((c) => c.tag === pluginTag)) return pluginTag;
  if (!pluginTag && caches.length === 1) return caches[0].tag;
  return null;
}

export async function purgeCacheDomain(tag, domain, { subdomains = false, qtype = '' } = {}) {
  const cleanDomain = String(domain || '').trim().replace(/\.$/, '');
  if (!tag || !cleanDomain) throw new Error('缺少缓存实例或域名');
  const payload = { domain: cleanDomain, subdomains: Boolean(subdomains) };
  if (qtype) payload.qtype = String(qtype);
  const res = await postPurge(tag, payload);
  await refreshCaches({ silent: true });
  onPurgedCallback?.({
    tag,
    domain: cleanDomain,
    subdomains: Boolean(subdomains),
    qtype: qtype || null,
    all: false,
    removed: res.removed,
    flushed: res.flushed,
  });
  return res;
}

export async function refreshCaches({ silent = false } = {}) {
  const list = await fetchOverview({ silent });
  const details = panel();
  if (!list || !list.length) {
    if (!available && details) details.hidden = true;
    return false;
  }
  available = true;
  caches = list;
  if (details) details.hidden = false;
  syncSelect();
  updateSubtitle();
  renderCards();
  if (details?.open && activeTag) {
    await loadEntries();
  }
  return true;
}

export async function inspectCacheDomain(domain, pluginTag) {
  if (!hasCachePanel()) return;
  const details = panel();
  if (!details) return;
  const clean = String(domain || '').trim().replace(/\.$/, '');
  if (pluginTag && caches.some((c) => c.tag === pluginTag)) {
    activeTag = pluginTag;
  } else if (!activeTag && caches.length) {
    activeTag = caches[0].tag;
  }
  syncSelect();
  renderCards();
  if ($('cacheQuery')) $('cacheQuery').value = clean;
  if ($('cacheMatch')) $('cacheMatch').value = 'exact';
  if ($('cacheQtype')) $('cacheQtype').value = '';
  if ($('cacheState')) $('cacheState').value = 'all';
  offset = 0;

  if (!details.open) {
    skipNextToggle = true;
    details.open = true;
  }
  details.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
  await refreshCaches({ silent: true });
}

export async function initCaches({ onPurged } = {}) {
  onPurgedCallback = typeof onPurged === 'function' ? onPurged : null;
  if (!initialized) {
    initialized = true;
    bindEvents();
  }
  const list = await fetchOverview({ silent: true });
  const details = panel();
  if (!list || !list.length) {
    available = false;
    caches = [];
    if (details) details.hidden = true;
    return false;
  }
  available = true;
  caches = list;
  if (details) details.hidden = false;
  syncSelect();
  updateSubtitle();
  renderCards();
  return true;
}
