'use strict';

const $ = (id) => document.getElementById(id);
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
};
const icons = {
  cache: 'cache',
  forward: 'globe',
  accept: 'check',
  reject: 'block',
  return: 'arrow',
  black_hole: 'server',
  hosts: 'server',
};
const el = (tag, cls = '', text = '') => {
  const node = document.createElement(tag);
  node.className = cls;
  node.textContent = text;
  return node;
};
function icon(id) {
  const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
  const use = document.createElementNS(svg.namespaceURI, 'use');
  use.setAttribute('href', '#' + id);
  svg.setAttribute('aria-hidden', 'true');
  svg.append(use);
  return svg;
}
function protocol(e) {
  return e.type.replace(/_server$/, '').toUpperCase();
}
function ruleName(rule) {
  return [rule.action, rule.target && (rule.action ? '' : '$') + rule.target].filter(Boolean).join(' ');
}
function cap(parent, text, end = false) {
  const bar = el('div', 'cap' + (end ? ' end' : ''));
  bar.append(icon(end ? 'arrow' : 'server'), el('span', '', text));
  parent.append(bar);
}
function render() {
  const source = config.entries[Number(entry.value)];
  if (!source) return;
  graph.replaceChildren();
  const events = result?.events || [];
  const upstreams = new Map(),
    caches = new Map();
  const states = new Map(),
    attempted = new Set(),
    winners = new Set();
  const visited = new Map();
  const key = (name, i) => JSON.stringify([name, i]);
  for (const e of events) {
    if (e.kind === 'rule') {
      const k = key(e.plugin, e.index);
      const old = states.get(k);
      if (!old || e.result === 'error' || (old === 'skip' && e.result === 'match')) states.set(k, e.result);
    } else if (e.kind === 'upstream' || e.kind === 'selected') {
      const k = key(e.plugin, e.tag || e.index);
      if (!upstreams.has(k) || e.kind === 'selected') upstreams.set(k, e.kind);
    } else if (e.kind === 'cache') {
      caches.set(e.plugin, e.result === 'skip' ? '跳过缓存' : labels[e.result]);
    } else if (e.kind === 'fallback') {
      (e.result === 'selected' ? winners : attempted).add(key(e.plugin, e.branch));
    }
  }
  const filtered = only.checked && result;
  let total = 0,
    matched = 0;
  const root = el('div', result ? 'match' : '');
  cap(root, protocol(source) + '  ·  ' + source.server + '  →  ' + source.target);
  graph.append(root);

  function row(parent, title, detail, kind, state, badge, num) {
    const box = el('div', 'flow ' + state + (state === 'match' || state === 'error' ? ' active' : ''));
    const node = el('div', 'node');
    const glyph = el('div', 'icon');
    glyph.append(icon(icons[kind] || 'branch'));
    const text = el('div', 'text');
    text.append(el('div', 'title', title));
    if (detail) text.append(el('div', 'sub', detail));
    node.append(glyph, text);
    if (num !== undefined) node.append(el('small', '', '#' + num));
    if (badge) node.append(el('span', 'pill', badge));
    box.append(node);
    parent.append(box);
    return node;
  }
  function showUpstreams(node, plugin, tags, active) {
    if (!tags?.length) return;
    const list = el('div', 'upstreams');
    tags.forEach((tag, i) => {
      const state = active && upstreams.get(key(plugin, tag || i));
      if (filtered && !state) return;
      const title = tag || '上游 #' + i;
      const label = state === 'selected' ? '✓ ' + title : state ? title + ' · 已尝试' : title;
      list.append(el('span', state || '', label));
    });
    node.querySelector('.text').append(list);
  }
  // Expand each configured sequence once. Shared targets link to the same
  // rule nodes, whose state is aggregated by sequence tag and rule index.
  function expand(tag, parent, active, depth) {
    const p = config.plugins[tag];
    if (!p || !['sequence', 'fallback'].includes(p.type)) return;
    if (visited.has(tag)) {
      const link = el('button', 'link', '查看 ' + tag + ' ↗');
      link.type = 'button';
      link.onclick = () => {
        const target = visited.get(tag);
        target.scrollIntoView({ block: 'center' });
        target.classList.add('flash');
        setTimeout(() => target.classList.remove('flash'), 1200);
      };
      parent.append(link);
      return;
    }
    // A shared target may have been called through a different reference.
    active ||=
      (p.rules || []).some((_, i) => states.has(key(tag, i))) || attempted.has(key(tag, 'primary'));
    const group = el('div', 'flow groupRow' + (active ? ' active match' : ''));
    const heading = el('div', 'group');
    heading.append(icon('branch'), el('span', '', tag + ' · ' + p.type));
    visited.set(tag, heading);
    group.append(heading);
    parent.append(group);
    const children = el('div', 'nested');
    parent.append(children);

    function branch(target, on) {
      if (!['sequence', 'fallback'].includes(config.plugins[target]?.type)) return;
      const sub = el('div');
      children.append(sub);
      expand(target, sub, on, depth + 1);
      if (sub.childElementCount && depth < 3) sub.classList.add('indent');
    }
    if (p.type === 'fallback') {
      for (const side of ['primary', 'secondary']) {
        const id = key(tag, side),
          on = attempted.has(id) || winners.has(id);
        if (filtered && !on) continue;
        const target = p[side],
          kind = config.plugins[target]?.type;
        const node = row(
          children,
          target,
          (side === 'primary' ? '主分支' : '备用分支') + ' · ' + kind,
          kind,
          on ? 'match' : '',
          winners.has(id) ? '已采用' : on ? '已尝试' : result ? '未执行' : '',
        );
        showUpstreams(node, target, config.plugins[target]?.upstreams, on);
        branch(target, on);
      }
      return;
    }
    for (const [i, rule] of (p.rules || []).entries()) {
      const state = states.get(key(tag, i)) || '';
      const on = state === 'match' || state === 'error';
      total++;
      if (filtered && !on) continue;
      if (state === 'match') matched++;
      const kind = rule.target ? config.plugins[rule.target]?.type : rule.action;
      const detail = [...(rule.matches || []), rule.target && kind].filter(Boolean).join('  ·  ');
      const plugin = rule.target || tag + '.r' + i;
      const badge =
        (on && kind === 'cache' && caches.get(plugin)) || labels[state] || (result ? '未执行' : '');
      const node = row(children, ruleName(rule), detail, kind, state, badge, i);
      showUpstreams(node, plugin, rule.upstreams || config.plugins[rule.target]?.upstreams, on);
      if (rule.target) branch(rule.target, on);
    }
  }

  const target = config.plugins[source.target];
  if (['sequence', 'fallback'].includes(target?.type)) expand(source.target, graph, !!result, 0);
  else {
    const node = row(
      graph,
      source.target,
      target?.type || '插件',
      target?.type,
      result ? 'match' : '',
      result ? '已执行' : '',
    );
    showUpstreams(node, source.target, target?.upstreams, !!result);
  }
  graph.append(el('div', 'endRow' + (result ? ' active' : '')));
  const bottom = el('div', result ? 'match' : '');
  cap(bottom, result ? 'DNS 应答 · ' + result.rcode : 'DNS 应答', true);
  graph.append(bottom);
  $('count').textContent = filtered
    ? '已执行 ' + matched + ' 条'
    : total
      ? result
        ? matched + ' / ' + total + ' 条'
        : '共 ' + total + ' 条'
      : '';
}

function showResult() {
  summary.replaceChildren();
  timeline.replaceChildren();
  $('code').textContent = result?.rcode || '';
  $('code').className = result?.rcode === 'NOERROR' ? 'good' : 'bad';
  if (!result) {
    summary.append($('empty').content.cloneNode(true));
    if (busy) summary.querySelector('h3').textContent = '正在追踪…';
    return;
  }
  summary.append(el('h3', '', result.name));
  const line = el('div', 'line');
  line.append(el('span', '', type.value + ' 记录'), el('span', '', result.elapsedMs.toFixed(3) + ' ms'));
  summary.append(line);
  for (const answer of result.answers || []) summary.append(el('div', 'answer', answer));
  if (!result.answers?.length) summary.append(el('p', 'sub', '没有地址或别名记录'));
  if (result.truncated) summary.append(el('p', 'sub', '应答或追踪事件已截断'));
  if (!result.events?.length) return;
  timeline.append(el('h3', '', '执行记录'));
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
    const response = await fetch('/status/trace', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body,
      signal: AbortSignal.timeout(12000),
    });
    if (!response.ok) {
      error([400, 429].includes(response.status) ? await response.text() : '无法完成追踪，请检查服务状态');
      return;
    }
    result = await response.json();
    only.disabled = false;
    render();
  } catch {
    error('追踪超时或服务不可用，请重试');
  } finally {
    loading(false);
    showResult();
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
async function init() {
  showResult();
  loading(false);
  try {
    const response = await fetch('/status/graph');
    if (!response.ok) throw Error();
    config = await response.json();
    for (const [i, e] of config.entries.entries()) {
      entry.add(
        new Option(i + 1 + ' · ' + protocol(e) + ' / ' + e.target + ' (' + e.server + ')', String(i)),
      );
    }
    $('connection').className = 'online';
    $('connection').textContent = '配置已加载';
    if (!config.entries.length) {
      graph.append(el('p', 'empty', '未找到 DNS 服务入口，请在配置中添加服务器插件。'));
    } else render();
    loading(false);
  } catch {
    $('connection').className = 'offline';
    $('connection').textContent = '连接失败';
    error('无法读取解析路径，请确认管理 API 可用并刷新页面。');
  }
}
init();
