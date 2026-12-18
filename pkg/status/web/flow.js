// The main sequence runs down the first column. "Yes" branches expand to
// the right. Keep pending exits until the next rule (or caller) is known.
const key = (...parts) => JSON.stringify(parts);
const names = {
  cache: '查询缓存',
  forward: '转发查询',
  black_hole: '生成本地应答',
  hosts: '查询 hosts',
  accept: '返回应答',
  reject: '拒绝请求',
  return: '返回',
  sequence: '进入',
  fallback: '主备分流',
  ttl: '调整 TTL',
  query_trace: '开启追踪',
  redirect: '重定向',
  drop_resp: '丢弃应答',
};
const cacheResults = { hit: '已命中', lazy_hit: '命中过期缓存', miss: '未命中', skip: '已跳过' };

// Preserve the calling rule when a shared plugin appears in several branches.
// Only a call without a tag selection may use the full list of endpoints.
function details(rule, plugin, location) {
  const endpoints = rule.upstreams ? rule.endpoints : plugin?.endpoints;
  if (!rule.conditions && !endpoints && !plugin?.fallback) return;
  return {
    location,
    conditions: rule.conditions,
    sets: rule.domainSets,
    action: rule.action
      ? [rule.action, rule.target].filter(Boolean).join(' ')
      : ['$' + rule.target, ...(rule.upstreams || [])].join(' '),
    endpoints,
    fallback: plugin?.fallback,
    primary: plugin?.primary,
    secondary: plugin?.secondary,
  };
}

function question(matches) {
  return (
    matches
      .map((m) => {
        const [name, ...args] = m.replace(/^!/, '').split(' ');
        const subject = {
          qname: '域名',
          client_ip: '客户端 IP',
          resp_ip: '应答 IP',
          qtype: '记录类型',
          rcode: '响应码',
        }[name];
        const reverse = m.startsWith('!');
        if (name === 'has_resp') return reverse ? '尚无应答' : '已有应答';
        if (!subject) return (reverse ? '非 ' : '') + m.replace(/^!/, '');
        return subject + (reverse ? '不匹配' : '匹配') + (args.length ? ' ' + args.join(' ') : '');
      })
      .join(' 且 ') + '？'
  );
}

export function flow(plugins, source, result, only) {
  const rules = new Map(),
    caches = new Map(),
    upstreams = new Map(),
    branches = new Map();
  for (const e of result?.events || []) {
    const id = key(e.plugin, e.index);
    if (e.kind === 'rule') {
      if (!rules.has(id)) rules.set(id, new Set());
      rules.get(id).add(e.result);
    } else if (e.kind === 'cache') caches.set(e.plugin, cacheResults[e.result]);
    else if (e.kind === 'fallback') branches.set(key(e.plugin, e.branch), e.result);
    else if (e.kind === 'upstream' || e.kind === 'selected') {
      const k = key(e.plugin, e.tag || e.index);
      if (!upstreams.has(k) || e.kind === 'selected') upstreams.set(k, e.kind);
    }
  }
  const nodes = [],
    edges = [];
  const occupied = [];
  function node(row, col, incoming, data) {
    const n = { row, col, ...data };
    nodes.push(n);
    (occupied[row] ??= new Set()).add(col);
    for (const { from, on, label } of incoming) {
      if (only && !(on && n.on)) continue;
      const edge = { from, to: n, on: on && n.on, label };
      if (row > from.row + 1 && from.kind !== 'condition') {
        for (let i = from.row + 1; i < row; i++) {
          if (occupied[i]?.has(from.col)) {
            edge.detour = from.col;
            break;
          }
        }
      }
      edges.push(edge);
    }
    return n;
  }
  const exit = (from, on = from.on, label = '') => ({ from, on, label });
  const active = !!result;
  const root = node(0, 0, [], {
    kind: 'entry',
    title: source.type.replace(/_server$/, '').toUpperCase() + ' · ' + source.target,
    hint: source.server,
    on: active,
  });
  const expanded = new Set();
  // A sequence can be referenced repeatedly. Allow small repeated subtrees
  // but bound expansion even for deeply nested, highly shared configurations.
  function action(rule, plugin, row, col, incoming, on, location, failed = false, depth = 0) {
    const p = rule.target && plugins[rule.target];
    const kind = p?.type || rule.action;
    let title = names[kind] || kind || plugin;
    if (rule.target && kind) title += ' ' + plugin;
    const notes = [];
    if (kind === 'cache' && on && caches.has(plugin)) notes.push(caches.get(plugin));
    for (const [i, tag] of (rule.upstreams || p?.upstreams || []).entries()) {
      const state = on && upstreams.get(key(plugin, tag || i));
      if (!only || state)
        notes.push((state === 'selected' ? '✓ ' : state ? '尝试 ' : '') + (tag || '上游 #' + i));
    }
    const hint = location === plugin
      ? location
      : location + ' · ' + (rule.action || '') + (rule.target ? ' ' + rule.target : '');
    const n = node(row, col, incoming, {
      kind, title, hint, on, notes, failed,
      details: details(rule, p, location),
    });
    const next = [exit(n, on && !failed)];
    const block = { row, next, back: [], stop: [] };
    if (kind === 'return') return { ...block, next: [], back: next };
    if (kind === 'accept' || kind === 'reject') return { ...block, next: [], stop: next };
    if (kind !== 'sequence' && kind !== 'fallback') return block;
    if (depth >= 48 || (expanded.has(plugin) && nodes.length > 1000)) {
      n.notes.push('已折叠');
      return rule.action === 'goto' ? { ...block, next: [], stop: next } : block;
    }
    expanded.add(plugin);
    if (kind === 'fallback') {
      const ends = [];
      let branchCol = col;
      for (const side of ['primary', 'secondary']) {
        const state = on && branches.get(key(plugin, side));
        if (only && !state) continue;
        const target = p[side],
          selected = state === 'selected';
        const label =
          (side === 'primary' ? '主' : '备') + (selected ? ' · 已采用' : state ? ' · 已尝试' : '');
        const first = nodes.length;
        const b = action(
          { target },
          target,
          row + 1,
          branchCol,
          [exit(n, !!state, label)],
          !!state,
          target,
          false,
          depth + 1,
        );
        block.row = Math.max(block.row, b.row);
        for (let i = first; i < nodes.length; i++) branchCol = Math.max(branchCol, nodes[i].col + 1);
        for (const end of b.next) ends.push({ ...end, on: end.on && selected });
      }
      return { ...block, next: ends };
    }
    // A child error is also logged on its caller. The entry edge was still taken.
    const sub = sequence(plugin, row, col, [exit(n)], on, depth + 1);
    // jump resumes on return/end. goto discards the continuation. A plugin
    // reference runs an independent chain and then resumes its caller.
    const returns = [...sub.next, ...sub.back];
    if (rule.action === 'jump') return { ...sub, back: [], next: returns };
    if (rule.action === 'goto') return { ...sub, back: [], next: [], stop: [...returns, ...sub.stop] };
    return { ...sub, back: [], stop: [], next: [...returns, ...sub.stop] };
  }

  function sequence(tag, row, col, next, enabled, depth) {
    const back = [],
      stop = [];
    for (const [i, rule] of (plugins[tag].rules || []).entries()) {
      if (!next.length) break;
      const state = enabled && rules.get(key(tag, i));
      if (only && !state) continue;
      const matched = !!state && state.has('match'),
        failed = !!state && state.has('error');
      const location = tag + ' #' + i;
      let bypass = [],
        lane = col;
      row++;
      if (rule.matches?.length) {
        const check = node(row, col, next, {
          kind: 'condition',
          title: question(rule.matches),
          details: details(rule, rule.target && plugins[rule.target], location),
          hint: location + ' · ' + rule.matches.join(' && '),
          on: !!state,
          failed: failed && !matched,
        });
        if (!only || state.has('skip')) bypass.push(exit(check, !!state && state.has('skip'), '否'));
        if (only && !matched) {
          next = bypass;
          continue;
        }
        next = [exit(check, matched, '是')];
        if (only && !bypass.length) row++;
        else lane++;
      }
      const a = action(
        rule,
        rule.target || tag + '.r' + i,
        row,
        lane,
        next,
        matched,
        location,
        matched && failed,
        depth,
      );
      row = a.row;
      next = [...bypass, ...a.next];
      back.push(...a.back);
      stop.push(...a.stop);
    }
    return { row, next, back, stop };
  }
  const tag = source.target;
  const b =
    plugins[tag]?.type === 'sequence'
      ? sequence(tag, 0, 0, [exit(root)], active, 0)
      : action({ target: tag }, tag, 1, 0, [exit(root)], active, tag);
  const ends = [...b.next, ...b.back, ...b.stop.filter((e) => !['accept', 'reject'].includes(e.from.kind))];
  if (ends.length && (!only || ends.some((e) => e.on))) {
    node(b.row + 1, 0, ends, { kind: 'end', title: '结束解析', on: ends.some((e) => e.on) });
  }
  return { nodes, edges };
}
