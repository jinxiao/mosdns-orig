import { flow } from './flow.js';
import { initAuth, authFetch, getAuthState } from './auth.js';
import {
  hasCachePanel,
  initCaches,
  inspectCacheDomain,
  purgeCacheDomain,
  refreshCaches,
  resolveCacheTag,
} from './cache.js';

const $ = (id) => document.getElementById(id);
const canWrite = () => Boolean(getAuthState().canWrite);
const domain = $('domain'),
  entry = $('entry'),
  type = $('type'),
  run = $('run');
const only = $('only'),
  graph = $('graph'),
  summary = $('summary'),
  timeline = $('timeline');
let config,
  result,
  busy = false;
const labels = {
  match: '已执行',
  skip: '条件不符',
  error: '出错',
  hit: '命中缓存',
  lazy_hit: '命中过期缓存',
  miss: '未命中缓存',
  write: '写入缓存',
};
const icons = {
  entry: 'server',
  end: 'check',
  sequence: 'route',
  fallback: 'branch',
  cache: 'cache',
  forward: 'globe',
  accept: 'check',
  reject: 'block',
  return: 'back',
  black_hole: 'server',
  hosts: 'server',
};
const el = (tag, cls = '', text = '') => {
  const node = document.createElement(tag);
  node.className = cls;
  node.textContent = text;
  return node;
};
function protocol(e) {
  return e.type.replace(/_server$/, '').toUpperCase();
}
function ruleName(rule) {
  return [rule.action, rule.target && (rule.action ? '' : '$') + rule.target].filter(Boolean).join(' ');
}
function svg(tag, attrs) {
  const n = document.createElementNS('http://www.w3.org/2000/svg', tag);
  for (const [k, v] of Object.entries(attrs)) n.setAttribute(k, v);
  return n;
}

// Keep text measurements in sync with the labels in style.css.
const labelSize = 14;
const compact = window.matchMedia('(max-width: 680px)');
const fontFamily = getComputedStyle(graph).fontFamily;
const measure = document.createElement('canvas').getContext('2d');
function width(text, size = 15) {
  measure.font = '600 ' + size + 'px ' + fontFamily;
  return measure.measureText(text).width;
}
function shorten(text, max, size) {
  if (width(text, size) <= max) return text;
  let s = Array.from(text).slice(0, 50);
  while (s.length && width(s.join('') + '…', size) > max) s.pop();
  return s.join('') + '…';
}

// Mobile auto-darkening can recolor SVG fills independently of the text.
// Keep each label and its background together in the HTML layer.
function place(element, x, y) {
  element.style.left = x + 'px';
  element.style.top = y + 'px';
  return element;
}

const inspector = $('inspector');
$('closeInspector').onclick = () => inspector.close();
inspector.onclick = (event) => {
  if (event.target === inspector) inspector.close();
};

function showDomainRules(sets = []) {
  const container = $('domainRules');
  container.replaceChildren();
  container.hidden = !sets.length;
  for (const set of sets) {
    const group = el('div', 'rule-group');
    const heading = el('h3', '', '$' + set.tag);
    heading.append(el('span', '', set.explicit + ' 条显式域名规则'));
    group.append(heading);
    if (set.geosite?.length) {
      const tags = el('p', 'geo-tags', 'GeoSite');
      for (const tag of set.geosite) tags.append(el('span', '', tag));
      group.append(tags);
    }
    const rules = config.domainRules?.[set.tag];
    if (Array.isArray(rules) && rules.length) {
      const list = el('ol', 'rule-list');
      for (const rule of rules) {
        const item = el('li');
        if (rule) {
          const split = rule.indexOf(':');
          const code = el('code');
          code.append(el('span', 'rule-type', split < 0 ? 'domain:' : rule.slice(0, split + 1)));
          code.append(rule.slice(split + 1));
          item.append(code);
        } else {
          item.append(el('span', 'redacted', '规则内容已隐藏'));
        }
        list.append(item);
      }
      group.append(list);
    }
    container.append(group);
  }
}

function inspect(n) {
  const d = n.details;
  $('nodeName').textContent = n.title;
  $('nodeLocation').textContent = d.location;
  const fields = $('nodeFields');
  fields.replaceChildren();
  function field(label, value) {
    fields.append(el('dt', '', label), el('dd', '', value));
  }
  if (d.conditions) {
    field('匹配条件', d.conditions.join('\n'));
    field('命中后', d.action === 'drop_resp' ? '丢弃应答 · drop_resp' : d.action);
  }
  for (const [i, endpoint] of (d.endpoints || []).entries()) {
    field(endpoint.tag || '上游 #' + i, endpoint.address || '地址已隐藏');
  }
  if (d.fallback) {
    field('主分支', d.primary);
    field('备用分支', d.secondary);
    field('threshold', d.fallback.thresholdMs + ' ms');
    field('always_standby', String(d.fallback.alwaysStandby));
  }
  showDomainRules(d.sets);
  inspector.showModal();
  inspector.scrollTop = 0;
}

function drawNode(n) {
  const { x, y, w, h, kind, on, failed } = n;
  const classes = 'node ' + kind + (on ? ' active' : '') + (failed ? ' failed' : '');
  const node = place(el(n.details ? 'button' : 'div', classes), x, y);
  if (n.details) {
    node.type = 'button';
    node.setAttribute('aria-haspopup', 'dialog');
    node.onclick = () => inspect(n);
  }
  node.title = [n.hint, n.title, ...(n.notes || [])].filter(Boolean).join(' · ');
  node.style.width = w + 'px';
  node.style.height = h + 'px';
  const title = el('span', 'node-title');
  if (kind !== 'condition') {
    const icon = svg('svg', { width: 18, height: 18, 'aria-hidden': true });
    icon.append(svg('use', { href: '#' + (icons[kind] || 'branch') }));
    title.append(icon);
  }
  title.append(el('span', '', n.text));
  node.append(title);
  for (const line of n.lines) {
    node.append(el('span', line.startsWith('✓') ? 'note selected' : 'note', line));
  }
  return node;
}

function drawEdge({ from: a, to: b, on, label, via }, captions) {
  const group = svg('g', { class: 'edge' + (on ? ' active' : '') });
  const bottom = a.y + a.h / 2,
    top = b.y - b.h / 2;
  let d,
    x = a.x,
    y = bottom + 22;
  const r = 12;
  if (a.row === b.row) {
    const left = a.x + a.w / 2,
      right = b.x - b.w / 2;
    d = 'M' + left + ' ' + a.y + 'H' + right;
    x = (left + right) / 2;
    y = a.y;
  } else if (via) {
    // Early returns must pass around later rules in the same column.
    d = `M${a.x + a.w / 2} ${a.y} H${via - r} q${r} 0 ${r} ${r}
         V${top - 22 - r} q0 ${r} ${-r} ${r} H${b.x + r} q${-r} 0 ${-r} ${r} V${top}`;
  } else {
    d = 'M' + a.x + ' ' + bottom;
    if (a.x !== b.x) {
      const split = b.x > a.x;
      const bend = split ? bottom + 22 : top - 22;
      const dx = split ? r : -r;
      d += `V${bend - r} q0 ${r} ${dx} ${r} H${b.x - dx} q${dx} 0 ${dx} ${r}`;
      if (split) x = (a.x + b.x) / 2;
    }
    d += 'V' + top;
  }
  group.append(svg('path', { d, 'marker-end': 'url(#' + (on ? 'hot' : 'normal') + ')' }));
  if (label) captions.append(place(el('span', 'edge caption' + (on ? ' active' : ''), label), x, y));
  return group;
}

let drawing,
  box,
  zoom = 1;
function resize(value) {
  if (!drawing) return;
  zoom = Math.max(0.05, Math.min(2, value));
  drawing.style.transform = 'scale(' + zoom + ')';
  drawing.parentElement.style.width = box.w * zoom + 'px';
  drawing.parentElement.style.height = box.h * zoom + 'px';
  $('scale').textContent = Math.round(zoom * 100) + '%';
}
function fit(auto = false) {
  if (!drawing) return;
  const ratio = Math.min(graph.clientWidth / box.w, graph.clientHeight / box.h);
  // Keep the smallest labels readable on phones. The fit button still shows the whole graph.
  const minZoom = compact.matches ? Math.max(12 / labelSize, Math.min(0.9, graph.clientWidth / box.w)) : 0.76;
  resize(auto ? Math.max(minZoom, Math.min(1, ratio)) : Math.min(1.4, ratio));
  graph.scrollTo(0, 0);
}
$('fitView').onclick = () => fit();
$('less').onclick = () => resize(zoom / 1.18);
$('more').onclick = () => resize(zoom * 1.18);
$('scale').onclick = () => resize(1);
window.addEventListener('resize', () => fit(true));
compact.addEventListener('change', () => {
  if (config) render();
});

function render() {
  inspector.close();
  const source = config.entries[Number(entry.value)];
  if (!source) return;
  const { nodes, edges } = flow(config.plugins, source, result, only.checked);
  const columns = [],
    rows = [];
  for (const n of nodes) {
    // Split long names at the action/tag boundary on small screens.
    const split = compact.matches && width(n.title) > 125 ? n.title.indexOf(' ') : -1;
    const title = split < 0
      ? [shorten(n.title, 204)]
      : [shorten(n.title.slice(0, split), 150), shorten(n.title.slice(split + 1), 150)];
    n.text = title.join('\n');
    const notes = n.notes || [];
    n.lines = notes.slice(0, 4).map((s) => shorten(s, 206, labelSize));
    if (notes.length > 4) {
      const selected = notes.find((s) => s.startsWith('✓'));
      if (selected && !notes.slice(0, 4).includes(selected)) n.lines[3] = shorten(selected, 206, labelSize);
      n.lines.push('另有 ' + (notes.length - 4) + ' 个上游');
    }
    n.w = Math.ceil(
      Math.max(
        compact.matches ? 126 : n.kind === 'condition' ? 190 : 162,
        ...title.map((s) => width(s) + (compact.matches ? 46 : 60)),
        ...n.lines.map((s) => width(s, labelSize) + 32),
      ),
    );
    n.h = 26 + title.length * 20 + n.lines.length * 18;
    columns[n.col] = Math.max(columns[n.col] || 0, n.w);
    rows[n.row] = Math.max(rows[n.row] || 0, n.h);
  }
  function centers(sizes, gap, padding) {
    let pos = padding;
    const coords = sizes.map((s) => {
      pos += s + gap;
      return pos - gap - s / 2;
    });
    return { coords, size: pos - gap + padding };
  }
  const xs = centers(columns, compact.matches ? 48 : 92, compact.matches ? 8 : 24),
    ys = centers(rows, 44, 24);
  box = { w: xs.size, h: ys.size };
  if (edges.some((edge) => edge.detour === columns.length - 1)) box.w += 24;
  const frame = el('div', 'frame');
  drawing = el('div', result ? 'drawing traced' : 'drawing');
  drawing.style.width = box.w + 'px';
  drawing.style.height = box.h + 'px';
  drawing.setAttribute('role', 'group');
  drawing.setAttribute('aria-label', source.server + ' 解析流程');
  const links = svg('svg', { class: 'links', width: box.w, height: box.h, 'aria-hidden': true });
  drawing.append(links);
  frame.append(drawing);
  const defs = svg('defs', {});
  for (const id of ['normal', 'hot']) {
    const marker = svg('marker', {
      id,
      markerWidth: 9,
      markerHeight: 9,
      refX: 8,
      refY: 4.5,
      orient: 'auto',
      markerUnits: 'userSpaceOnUse',
    });
    marker.append(svg('path', { d: 'M0 0 9 4.5 0 9Z' }));
    defs.append(marker);
  }
  links.append(defs);
  for (const n of nodes) {
    n.x = xs.coords[n.col];
    n.y = ys.coords[n.row];
  }
  const captions = document.createDocumentFragment();
  edges.sort((a, b) => Number(a.on) - Number(b.on));
  for (const edge of edges) {
    if (edge.detour !== undefined) {
      const c = edge.detour;
      edge.via = xs.coords[c] + columns[c] / 2 + 24;
    }
    links.append(drawEdge(edge, captions));
  }
  drawing.append(captions);
  for (const n of nodes) drawing.append(drawNode(n));
  graph.replaceChildren(frame);
  fit(true);
}

$('details').onclick = () => {
  timeline.hidden = !timeline.hidden;
  $('details').setAttribute('aria-expanded', String(!timeline.hidden));
};
function resultIcon(id) {
  const icon = svg('svg', { 'aria-hidden': true });
  icon.append(svg('use', { href: '#' + id }));
  return icon;
}

const upstreams = $('upstreams');
const refresh = $('refreshUpstreams');
const upstreamHeaders = $('upstreamStats').querySelectorAll('thead th');
const healthLabels = { disabled: '未启用', healthy: '健康', unhealthy: '异常', probing: '探测中' };
function upstreamRow(up) {
  const row = el('tr');
  const name = el('th');
  name.scope = 'row';
  name.append(el('span', '', up.plugin + ' / '), up.tag || '上游 #' + up.index);
  if (up.address) name.append(el('code', '', up.address));
  const health = el('span', 'health', healthLabels[up.health] || '未知');
  health.dataset.state = up.health;
  row.append(name);
  row.insertCell().append(health);
  const values = [
    up.queries > up.failures ? up.avgLatencyMs.toFixed(2) + ' ms' : '—',
    up.queries ? (up.timeoutRate * 100).toFixed(2) + '%' : '—',
    up.timeouts, up.failures, up.queries,
  ];
  for (const [i, value] of values.entries()) {
    const cell = row.insertCell();
    cell.dataset.label = upstreamHeaders[i + 2].textContent;
    cell.textContent = value;
  }
  return row;
}

async function refreshUpstreams() {
  if (!upstreams.open || refresh.disabled) return;
  const status = $('upstreamStatus');
  refresh.disabled = true;
  status.className = '';
  status.textContent = '正在读取上游状态…';
  try {
    const response = await authFetch('/status/upstreams', { signal: AbortSignal.timeout(8000) });
    if (response.status === 401) {
      $('upstreamStats').hidden = true;
      status.textContent = '需要登录后查看上游状态';
      return;
    }
    if (!response.ok) throw Error();
    const rows = await response.json();
    $('upstreamRows').replaceChildren(...rows.map(upstreamRow));
    $('upstreamStats').hidden = !rows.length;
    status.textContent = rows.length
      ? rows.length + ' 个上游 · 更新于 ' + new Date().toLocaleTimeString('zh-CN')
      : '没有可用的上游统计';
  } catch {
    $('upstreamStats').hidden = true;
    status.className = 'bad';
    status.textContent = '无法读取上游状态，请重试';
  } finally {
    refresh.disabled = false;
  }
}
upstreams.ontoggle = refreshUpstreams;
refresh.onclick = refreshUpstreams;

function showCacheBadge(res) {
  const badge = $('cacheBadge');
  if (!badge) return;
  const source = res?.source;
  if (!source?.kind) {
    badge.hidden = true;
    badge.textContent = '';
    delete badge.dataset.state;
    return;
  }
  const suffix = source.plugin ? ' · ' + source.plugin : '';
  let text = '';
  let state = '';
  if (source.kind === 'cache') {
    text = '本地缓存命中' + suffix;
    state = 'hit';
  } else if (source.kind === 'lazy_cache') {
    text = '本地过期缓存' + suffix;
    state = 'lazy';
  } else if (source.kind === 'upstream') {
    const wrote = res.events?.some((e) => e.kind === 'cache' && e.result === 'write');
    text = wrote ? '未使用本地缓存 · 已写入缓存' : '未使用本地缓存 · 上游解析';
    state = 'miss';
  } else if (source.kind === 'local' || source.kind === 'entry') {
    text = '未使用本地缓存 · 本地规则';
    state = 'local';
  }
  badge.hidden = !text;
  badge.textContent = text;
  if (state) badge.dataset.state = state;
  else delete badge.dataset.state;
}

function showSource(source) {
  const names = { cache: '缓存命中', lazy_cache: '过期缓存', local: '本地应答', entry: '入口返回' };
  const upstream = source.kind === 'upstream';
  const label = upstream ? source.tag || '上游 #' + source.index : names[source.kind];
  summary.append(resultIcon(source.kind.includes('cache') ? 'cache' : 'server'));
  summary.append(el('span', '', upstream ? '应答上游' : '应答来源'), el('strong', '', label));
  if (source.plugin && source.plugin !== label)
    summary.append(el('span', 'source-plugin', (upstream ? '转发器 ' : '插件 ') + source.plugin));
  if (source.address) summary.append(el('code', '', source.address));

  if ((source.kind === 'cache' || source.kind === 'lazy_cache') && hasCachePanel()) {
    const cleanDomain = result.name.replace(/\.$/, '');
    const actions = el('span', 'trace-cache-actions');
    const inspectBtn = el('button', 'trace-action');
    inspectBtn.type = 'button';
    inspectBtn.append(resultIcon('search'), el('span', '', '在缓存中查看'));
    inspectBtn.onclick = () => inspectCacheDomain(cleanDomain, source.plugin);
    actions.append(inspectBtn);

    const targetTag = resolveCacheTag(source.plugin);
    if (canWrite() && targetTag) {
      const feedback = el('span', 'trace-cache-feedback');
      feedback.setAttribute('role', 'status');
      feedback.hidden = true;

      const purgeBtn = el('button', 'trace-action danger');
      purgeBtn.type = 'button';
      purgeBtn.append(resultIcon('trash'), el('span', '', '清理此域名缓存'));
      purgeBtn.onclick = async () => {
        purgeBtn.disabled = true;
        feedback.hidden = false;
        feedback.className = 'trace-cache-feedback';
        feedback.textContent = '清理中…';
        try {
          const res = await purgeCacheDomain(targetTag, cleanDomain, { subdomains: false });
          feedback.className = 'trace-cache-feedback good';
          feedback.textContent = '已清理 ' + res.removed + ' 条缓存';
        } catch (err) {
          feedback.className = 'trace-cache-feedback bad';
          feedback.textContent = '清理失败：' + (err?.message || '请重试');
        } finally {
          purgeBtn.disabled = false;
        }
      };
      actions.append(purgeBtn, feedback);
    }
    summary.append(actions);
  }
}

function showRecords(records) {
  const container = $('records');
  if (!records.length) {
    const errors = { NXDOMAIN: '域名不存在', SERVFAIL: '解析失败', REFUSED: '查询被拒绝' };
    const message = result.rcode === 'NOERROR'
      ? '应答中没有 ' + result.type + ' 记录'
      : errors[result.rcode] || '没有应答记录';
    container.append(el('p', 'no-records', message));
    return;
  }
  const table = el('table');
  table.setAttribute('aria-label', 'DNS 应答记录');
  const header = table.createTHead().insertRow();
  for (const title of ['类型', '记录名称', '记录值', 'TTL']) header.append(el('th', '', title));
  const body = table.createTBody();
  for (const record of records) {
    const row = body.insertRow();
    const badge = el('span', 'rr-type', record.type);
    badge.dataset.type = record.type;
    row.insertCell().append(badge);
    row.append(el('td', 'owner', record.name));
    const value = row.insertCell();
    value.className = 'rr-data';
    value.append(resultIcon('arrow'), el('span', 'answer', record.value));
    row.append(el('td', 'ttl', record.ttl + ' s'));
  }
  container.append(table);
}

function showResult() {
  timeline.hidden = true;
  $('details').setAttribute('aria-expanded', 'false');
  $('result').hidden = only.parentElement.hidden = !result;
  summary.replaceChildren();
  timeline.replaceChildren();
  $('records').replaceChildren();
  $('code').textContent = result?.rcode || '';
  $('code').className = result?.rcode === 'NOERROR' ? 'good' : 'bad';
  showCacheBadge(result);
  if (!result) return;
  $('question').textContent = result.name.replace(/\.$/, '') + ' · ' + result.type;
  $('elapsed').textContent = result.elapsedMs.toFixed(3) + ' ms';
  $('truncated').hidden = !result.truncated;
  showSource(result.source);
  showRecords(result.records);
  $('details').hidden = !result.events?.length;
  if (!result.events?.length) return;
  for (const [i, e] of result.events.entries()) {
    let text = e.plugin,
      state = 'match',
      label = '';
    switch (e.kind) {
      case 'rule': {
        const rule = config.plugins[e.plugin]?.rules?.[e.index];
        text += ' #' + e.index + ' · ' + (rule ? ruleName(rule) : '规则');
        label = labels[e.result];
        state = e.result;
        break;
      }
      case 'cache':
        label = e.result === 'skip' ? '跳过缓存' : labels[e.result];
        break;
      case 'upstream':
      case 'selected':
        text += ' → ' + (e.tag || '上游 #' + e.index);
        label = e.kind === 'selected' ? '采用应答' : '发起转发';
        break;
      case 'fallback':
        text += e.branch === 'primary' ? ' · 主分支' : ' · 备用分支';
        label = e.result === 'selected' ? '已采用' : '已尝试';
        break;
    }
    const step = el('div', 'step ' + state);
    step.append(
      el('small', '', String(i + 1).padStart(2, '0')),
      el('span', '', text),
      el('span', '', label),
    );
    timeline.append(step);
  }
  timeline.scrollTop = 0;
}
function error(message = '') {
  $('error').hidden = !message;
  $('error').textContent = message;
}
function clearResult() {
  result = null;
  error();
  only.checked = false;
  only.disabled = true;
  showResult();
  if (config) render();
}
function loading(on) {
  busy = on;
  for (const control of [entry, type, domain, run, $('reset')])
    control.disabled = on || !config?.entries.length;
  run.querySelector('span').textContent = on ? '追踪中…' : '开始追踪';
}
$('query').onsubmit = async (ev) => {
  ev.preventDefault();
  if (busy || !config?.entries.length) return;
  const body = JSON.stringify({ entry: Number(entry.value), type: type.value, name: domain.value.trim() });
  loading(true);
  clearResult();
  try {
    const response = await authFetch('/status/trace', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body,
      signal: AbortSignal.timeout(12000),
    });
    if (response.status === 401) {
      error();
      return;
    }
    if (!response.ok) {
      error([400, 429].includes(response.status) ? await response.text() : '无法完成追踪，请检查服务状态');
      return;
    }
    result = await response.json();
    refreshUpstreams();
    if (hasCachePanel()) refreshCaches({ silent: true });
    only.disabled = false;
    showResult();
    render();
  } catch {
    error('追踪超时或服务不可用，请重试');
  } finally {
    loading(false);
  }
};
$('reset').onclick = () => {
  domain.value = '';
  clearResult();
  domain.focus();
};
entry.onchange = type.onchange = clearResult;
domain.oninput = () => {
  if (result || !$('error').hidden) clearResult();
};
only.onchange = render;

async function loadGraph() {
  error();
  result = null;
  only.checked = false;
  only.disabled = true;
  showResult();
  $('connection').className = '';
  $('connection').textContent = '连接中';
  try {
    const response = await authFetch('/status/graph');
    if (response.status === 401) {
      $('connection').className = '';
      $('connection').textContent = getAuthState().initialized ? '待登录' : '待初始化';
      return;
    }
    if (!response.ok) throw Error();
    config = await response.json();
    upstreams.hidden = !Object.values(config.plugins).some((p) => p.type === 'forward');
    $('inspectHint').hidden = !config.details;
    entry.replaceChildren();
    const seen = new Set();
    for (const [i, e] of config.entries.entries()) {
      const label = protocol(e) + ' · ' + e.server + ' → ' + e.target;

      entry.add(new Option(seen.has(label) ? label + ' #' + i : label, String(i)));
      seen.add(label);
    }
    $('connection').className = 'online';
    $('connection').textContent = '配置已加载';
    if (!config.entries.length) {
      graph.replaceChildren(el('p', 'empty', '未找到 DNS 服务入口，请在配置中添加服务器插件。'));
    } else render();
    loading(false);
    initCaches().then((ok) => {
      if (ok && result) showResult();
    });
  } catch {
    $('connection').className = 'offline';
    $('connection').textContent = '连接失败';
    error('无法读取解析路径，请确认管理 API 可用并刷新页面。');
  }
}

async function init() {
  showResult();
  loading(false);
  const auth = await initAuth({
    onAuthenticated: () => {
      loadGraph();
    },
    onAuthChange: (authState) => {
      window.dispatchEvent(new CustomEvent('mosdns-auth-changed', { detail: authState }));
      if (authState.enabled && !authState.authenticated) {
        if (inspector.open) inspector.close();
        $('connection').className = '';
        $('connection').textContent = authState.initialized ? '待登录' : '待初始化';
      } else if (result) {
        showResult();
      }
    },
  });
  if (!auth.enabled || auth.authenticated) {
    await loadGraph();
  }
}
init();
