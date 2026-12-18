// Run with node --test pkg/status/flow.test.mjs (Node 22.7+).
import test from 'node:test';
import assert from 'node:assert/strict';
import { flow } from './web/flow.js';

const source = { type: 'udp_server', server: 'udp', target: 'main' };
const seq = (...rules) => ({ type: 'sequence', rules });
const event = (index, result, plugin = 'main') => ({ kind: 'rule', index, result, plugin });
const route = (diagram) => diagram.edges.filter((e) => e.on).map((e) => [e.from.kind, e.label, e.to.kind]);

test('skipped action lights up only the false edge and bypasses the jump', () => {
  const plugins = {
    main: seq({ matches: ['qname $local'], action: 'jump', target: 'local' }, { action: 'reject' }),
    local: seq({ action: 'accept' }),
  };
  const result = { events: [event(0, 'skip'), event(1, 'match')] };
  const graph = flow(plugins, source, result, false);
  assert.deepEqual(route(graph), [
    ['entry', '', 'condition'],
    ['condition', '否', 'reject'],
  ]);
  assert.ok(graph.nodes.some((n) => n.kind === 'accept' && !n.on));
  const filtered = flow(plugins, source, result, true);
  assert.deepEqual(route(filtered), route(graph));
  assert.ok(filtered.nodes.every((n) => n.on));
});

test('jump resumes on return, goto ends, plugin references resume even on accept', () => {
  for (const [action, end, resumes] of [
    ['jump', 'return', true],
    ['jump', 'accept', false],
    ['goto', 'return', false],
    ['', 'accept', true],
  ]) {
    const plugins = {
      main: seq({ action, target: 'child' }, { action: 'forward' }),
      child: seq({ action: end }),
    };
    const { edges } = flow(plugins, source, null, false);
    assert.equal(
      edges.some((e) => e.from.kind === end && e.to.kind === 'forward'),
      resumes,
    );
  }
});

test('cache hit ends before downstream rules', () => {
  const plugins = {
    main: seq({ action: 'cache' }, { matches: ['has_resp'], action: 'accept' }, { action: 'forward' }),
  };
  const result = {
    events: [event(0, 'match'), { kind: 'cache', plugin: 'main.r0', result: 'hit' }, event(1, 'match')],
  };
  const graph = flow(plugins, source, result, true);
  assert.deepEqual(route(graph), [
    ['entry', '', 'cache'],
    ['cache', '', 'condition'],
    ['condition', '是', 'accept'],
  ]);
  assert.deepEqual(graph.nodes[1].notes, ['已命中']);
});

test('both fallback branches ran, only selected branch continues', () => {
  const plugins = {
    main: { type: 'fallback', primary: 'a', secondary: 'b' },
    a: seq({ action: 'return' }),
    b: { type: 'forward', upstreams: ['local'] },
  };
  const result = {
    events: [
      { kind: 'fallback', plugin: 'main', branch: 'primary', result: 'start' },
      event(0, 'match', 'a'),
      { kind: 'fallback', plugin: 'main', branch: 'secondary', result: 'start' },
      { kind: 'selected', plugin: 'b', tag: 'local' },
      { kind: 'fallback', plugin: 'main', branch: 'secondary', result: 'selected' },
    ],
  };
  const graph = flow(plugins, source, result, false);
  assert.deepEqual(
    graph.edges.filter((e) => e.to.kind === 'end' && e.on).map((e) => e.from.kind),
    ['forward'],
  );
  assert.deepEqual(graph.nodes.find((n) => n.kind === 'forward').notes, ['✓ local']);
});

test('matcher errors stop on the condition, action failures highlight the action', () => {
  const plugins = { main: seq({ matches: ['has_resp'], action: 'forward' }) };
  for (const matched of [false, true]) {
    const events = matched ? [event(0, 'match'), event(0, 'error')] : [event(0, 'error')];
    const g = flow(plugins, source, { events }, true);
    assert.equal(g.nodes.at(-1).kind, matched ? 'forward' : 'condition');
    assert.equal(g.nodes.at(-1).failed, true);
  }
});

test('a propagated error preserves the path into the failed child but never resumes the caller', () => {
  const plugins = {
    main: seq({ action: '', target: 'child' }, { action: 'accept' }),
    child: seq({ action: 'forward' }),
  };
  const events = [event(0, 'match'), event(0, 'match', 'child'), event(0, 'error', 'child'), event(0, 'error')];
  for (const only of [false, true]) {
    const graph = flow(plugins, source, { events }, only);
    assert.deepEqual(route(graph), [
      ['entry', '', 'sequence'],
      ['sequence', '', 'forward'],
    ]);
    assert.ok(graph.nodes.find((n) => n.kind === 'forward').failed);
    assert.ok(!graph.nodes.some((n) => n.kind === 'accept' && n.on));
  }
});

test('node details follow the calling rule without changing labels or trace routing', () => {
  const wan = { tag: 'wan', address: 'udp://192.0.2.1:53' };
  const crypt = { tag: 'crypt', address: 'udp://127.0.0.1:15353' };
  const match = { matches: ['resp_ip'], conditions: ['resp_ip 127.0.0.1/32'] };
  const plugins = {
    main: seq(
      { target: 'upstream', upstreams: ['wan'], endpoints: [wan] },
      { ...match, target: 'upstream', upstreams: ['crypt'], endpoints: [crypt] },
      { ...match, action: 'drop_resp' },
      { target: 'upstream' },
    ),
    upstream: { type: 'forward', upstreams: ['wan', 'crypt'], endpoints: [wan, crypt] },
  };
  const { nodes } = flow(plugins, source, null, false);
  const checks = nodes.filter((n) => n.kind === 'condition');
  assert.equal(checks[0].title, checks[1].title);
  assert.ok(!checks[0].title.includes('127.0.0.1'));
  assert.deepEqual(checks.map((n) => n.details.action), ['$upstream crypt', 'drop_resp']);
  assert.deepEqual(checks[0].details.endpoints, [crypt]);
  assert.deepEqual(nodes.filter((n) => n.kind === 'forward').map((n) => n.details.endpoints),
    [[wan], [crypt], [wan, crypt]]);
  const result = { events: [event(0, 'match'), event(1, 'skip'), event(2, 'match')] };
  const filtered = flow(plugins, source, result, true);
  const redacted = {
    main: seq(...plugins.main.rules.map(({ conditions, endpoints, ...rule }) => rule)),
    upstream: { type: 'forward', upstreams: ['wan', 'crypt'] },
  };
  const baseline = flow(redacted, source, result, true);
  assert.ok(baseline.nodes.every((n) => !n.details));
  assert.deepEqual(route(filtered), route(baseline));
  assert.equal(filtered.nodes.find((n) => n.kind === 'condition').details.location, 'main #1');
});
