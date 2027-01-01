use crate::{
    config, engine,
    wire::{Query, word},
};
use hickory_proto::op::Message;

fn packet() -> Vec<u8> {
    let mut q = vec![0, 42, 1, 16, 0, 1, 0, 0, 0, 0, 0, 1];
    q.extend(b"\x05local\x04test\x00\x00\x01\x00\x01");
    q.extend([0, 0, 41, 4, 208, 0, 0, 128, 0, 0, 0]);
    q
}

#[test]
fn reject_incomplete_or_ambiguous_packets() {
    let q = packet();
    for n in 0..q.len() {
        assert!(Query::parse(&q[..n]).is_none())
    }
    for (at, v) in [
        (2, 129),
        (5, 2),
        (7, 1),
        (9, 1),
        (11, 2),
        (12, 192),
        (12, 64),
        (q.len() - 1, 12),
    ] {
        let mut broken = q.clone();
        broken[at] = v;
        assert!(Query::parse(&broken).is_none());
    }
    let mut trailing = q;
    trailing.push(1);
    assert!(Query::parse(&trailing).is_none());
}

#[test]
fn truncate_at_client_limit() {
    let mut data = packet();
    data[11] = 0;
    data.truncate(data.len() - 11);
    let q = Query::parse(&data).unwrap();
    let answer = q.finish(q.local(&["192.0.2.1".parse().unwrap(); 100]).unwrap());
    assert!(answer.len() <= 512);
    let m = Message::from_vec(&answer).unwrap();
    assert!(m.truncated());
    assert_eq!(m.id(), 42);
    assert_eq!(m.answers().len(), 30);
    assert_eq!(m.queries().len(), 1);
}

#[test]
fn config_errors_are_explicit() {
    let yaml = include_str!("../examples/core.yaml");
    assert!(config::compile(yaml).is_ok());
    for (before, after) in [
        ("cache\n", "bogus\n"),
        ("round_robin", "invalid"),
        ("!has_resp", "!unsupported"),
        ("retries: 1", "retries: 4"),
        ("entry: resolve", "entry: missing"),
        ("size: 8192", "lazy_cache_ttl: invalid"),
        ("servfail_ttl: 0", "servfail_ttl: 301"),
        ("timeout_ms: 1500", "timeout_ms: 60001"),
    ] {
        assert!(
            config::compile(&yaml.replace(before, after)).is_err(),
            "{after}"
        );
    }
    assert!(config::compile(&format!("{yaml}\napi: {{http: '127.0.0.1:9091'}}")).is_ok());
}

#[test]
fn unique_metric_names() {
    let yaml = include_str!("../examples/core.yaml");
    for (exec, ok) in [
        ("metrics_collector", false),
        ("metrics_collector repeated", false),
        ("metrics_collector separate", true),
    ] {
        let config = yaml.replace(
            "      - exec: $local_cache",
            &format!("      - exec: metrics_collector repeated\n      - exec: {exec}"),
        );
        assert_eq!(config::compile(&config).is_ok(), ok);
    }
}

#[test]
fn execute_example() {
    let listener = config::compile(include_str!("../examples/core.yaml"))
        .unwrap()
        .servers
        .remove(0);
    let mut pkt = packet();
    for id in [0, 1, 254] {
        pkt[1] = id;
        let std::ops::ControlFlow::Break(wire) =
            engine::resolve(&listener, Query::parse(&pkt).unwrap())
        else {
            panic!("local and cached answers must complete inline");
        };
        assert_eq!(word(&wire, 0), u16::from(id));
        let msg = Message::from_vec(&wire).unwrap();
        assert_eq!(msg.answers().len(), 1);
        assert!(
            matches!(msg.answers()[0].data(), hickory_proto::rr::RData::A(a) if a.0.octets()==[192,0,2,1])
        );
    }
}

#[test]
fn depth_limit_counts_the_entry_sequence() {
    let mut yaml =
        String::from("plugins:\n  - {type: sequence, tag: s1, args: [{exec: reject 3}]}\n");
    for i in 2..=33 {
        yaml.push_str(&format!(
            "  - {{type: sequence, tag: s{i}, args: [{{exec: $s{}}}]}}\n",
            i - 1
        ));
    }
    for (depth, code) in [(32, 3), (33, 2)] {
        let config = format!("{yaml}  - {{type: udp_server, args: {{entry: s{depth}}}}}");
        let listener = config::compile(&config).unwrap().servers.remove(0);
        let pkt = packet();
        let std::ops::ControlFlow::Break(reply) =
            engine::resolve(&listener, Query::parse(&pkt).unwrap())
        else {
            panic!("unexpected forward");
        };
        assert_eq!(reply[3] & 15, code);
    }
}

#[test]
fn tcp_config_and_tls_checks() {
    let example = include_str!("../examples/core.yaml");
    let tcp = example.replace("udp_server", "tcp_server");
    assert!(config::compile(&tcp).unwrap().servers[0].tcp.is_some());
    for extra in [
        "cert: cert.pem",
        "key: key.pem",
        "cert: absent.pem\n      key: absent.key",
    ] {
        assert!(config::compile(&format!("{tcp}      {extra}\n")).is_err());
        assert!(config::compile(&format!("{example}      {extra}\n")).is_err());
    }
}

fn inline_reply(yaml: &str) -> Vec<u8> {
    let listener = config::compile(yaml).unwrap().servers.remove(0);
    let pkt = packet();
    let std::ops::ControlFlow::Break(reply) =
        engine::resolve(&listener, Query::parse(&pkt).unwrap())
    else {
        panic!("unexpected forward");
    };
    reply
}

#[test]
fn jump_return_accept_reject_and_goto() {
    for (call, end, expected) in [
        ("jump child", "return", 5),
        ("jump child", "mark 1", 5),
        ("jump child", "accept", 0),
        ("jump child", "reject 3", 3),
        ("jump child", "goto other", 2),
        ("goto child", "return", 0),
        ("$child", "accept", 5),
    ] {
        let yaml = format!(
            r#"plugins:
  - tag: other
    type: sequence
    args:
      - exec: reject 2
  - tag: child
    type: sequence
    args:
      - exec: black_hole 192.0.2.5
      - exec: {end}
  - tag: main
    type: sequence
    args:
      - exec: {call}
      - exec: reject 5
  - type: udp_server
    args: {{entry: main}}
"#
        );
        let reply = inline_reply(&yaml);
        assert_eq!(reply[3] & 15, expected, "{call} -> {end}");
    }
}

#[test]
fn match_and_edit_response_preserving_opt() {
    let yaml = r#"plugins:
  - tag: child
    type: sequence
    args:
      - matches: ["qclass 1", "_true", "!_false", "random 1", "!random 0"]
        exec: mark 12 45
      - matches: "mark 45 50"
        exec: black_hole 192.0.2.4
      - matches: ["rcode 0", "has_wanted_ans"]
        exec: drop_resp
      - matches: "!has_resp"
        exec: black_hole 192.0.2.5
  - tag: main
    type: sequence
    args:
      - exec: jump child
      - matches: ["mark 12", "has_wanted_ans"]
        exec: ttl 99
      - exec: ttl 100-150
  - type: udp_server
    args: {entry: main}
"#;
    let reply = inline_reply(yaml);
    let message = Message::from_vec(&reply).unwrap();
    assert_eq!(message.answers()[0].ttl(), 100);
    assert_eq!(message.answers()[0].data().to_string(), "192.0.2.5");
    assert_eq!(
        &reply[reply.len() - 11..],
        &[0, 0, 41, 4, 176, 0, 0, 128, 0, 0, 0]
    );
}

#[test]
fn truncated_response_keeps_extended_rcode() {
    let mut pkt = packet();
    let size = pkt.len() - 8;
    pkt[size..size + 2].copy_from_slice(&512u16.to_be_bytes());
    let query = Query::parse(&pkt).unwrap();
    let mut reply = query.local(&["192.0.2.1".parse().unwrap(); 80]).unwrap();
    let ext = reply.len() - 6;
    reply[ext] = 1;
    let short = query.finish(reply);
    assert_eq!(crate::records::rcode(&short), 16);
    assert_ne!(short[2] & 2, 0);
    assert_eq!(word(&short, 6), 29);
    assert_ne!(short[3] & 128, 0);
}

#[test]
fn jump_cache_retains_existing_answer_at_return_boundary() {
    for (call, expected) in [("jump child", 60), ("$child", 300)] {
        let yaml = format!(
            r#"plugins:
  - tag: shared
    type: cache
    args: {{size: 1024}}
  - tag: child
    type: sequence
    args:
      - exec: $shared
      - exec: return
  - tag: main
    type: sequence
    args:
      - exec: black_hole 192.0.2.1
      - exec: {call}
      - exec: ttl 60
  - type: udp_server
    args: {{entry: main}}
  - type: tcp_server
    args: {{entry: shared}}
"#
        );
        let servers = config::compile(&yaml).unwrap().servers;
        let pkt = packet();
        for (idx, ttl) in [(0, 60), (1, expected)] {
            let std::ops::ControlFlow::Break(wire) =
                engine::resolve(&servers[idx], Query::parse(&pkt).unwrap())
            else {
                panic!("unexpected forward");
            };
            assert_eq!(Message::from_vec(&wire).unwrap().answers()[0].ttl(), ttl);
        }
    }
}

#[test]
fn reject_conflicting_plugin_mounts() {
    let example = "plugins:\n  - {tag: x, type: cache}\n  - {tag: x/, type: reverse_lookup}\n";
    assert!(
        config::compile(example)
            .err()
            .unwrap()
            .to_string()
            .contains("duplicate plugin API mount")
    );
}

#[test]
fn reject_invalid_reload_options() {
    let yaml = include_str!("../examples/sets.yaml");
    for option in [
        "auto_reload: true",
        "manual_reload: true",
        "reload_interval: -1",
        "reload_interval: 9223372037",
    ] {
        assert!(
            config::compile(&yaml.replace("      exps:", &format!("      {option}\n      exps:")))
                .is_err()
        );
    }
}

#[test]
fn check_upstream_dial_addresses() {
    let example = include_str!("../examples/encrypted.yaml");
    assert!(config::compile(example).is_ok());
    assert!(
        config::compile(&example.replace("https://resolver.example", "https://bad..example"))
            .is_ok()
    );
    assert!(
        config::compile(&example.replace("https://resolver.example", "https://bad host")).is_err()
    );
    for bad in [
        "[]",
        "[127.0.0.1, example.test]",
        "['127.0.0.1:0', '127.0.0.2']",
        "['[::1]:123456']",
        "'127.0.0.1,'",
    ] {
        assert!(
            config::compile(&example.replace(r#"["192.0.2.1:443", "[2001:db8::1]:443"]"#, bad))
                .is_err(),
            "{bad}"
        );
    }
}

#[test]
fn scoped_upstream_rejects_ambiguous_routes() {
    let check = |addr: &str, dest: &str| {
        config::compile(&format!(
            "plugins:
  - type: forward
    args:
      socks5: 127.0.0.1:1080
      upstreams:
        - addr: '{addr}'
          dial_addr: '{dest}'"
        ))
        .is_ok()
    };
    for suffix in ["@evil.test]", "]", ":443]", ":", ":53:53"] {
        assert!(!check(
            &format!("https://[::1%25lo]{suffix}/dns-query"),
            "127.0.0.1"
        ));
    }
    assert!(!check("tcp://[fe80::1%25eth0]", ""));
    assert!(!check("tls://resolver.test", "[fe80::1%eth0]:853"));
    assert!(check("udp://[fe80::1%25eth0]", ""));
    assert!(check("https://[::1%25lo]:443/dns-query", "127.0.0.1"));
}

#[test]
fn http_config_errors() {
    let example = include_str!("../examples/http.yaml");
    assert!(config::compile(example).is_ok());
    for bad in [
        example.replace("path: /dns-query", "path: dns-query"),
        example.replace("exec: local", "exec: missing"),
        example.replace("      entries:", "      entry: local"),
        example.replace(
            "      entries:",
            "      entries:\n        - {path: /dns-query, exec: local}",
        ),
        example.replace("idle_timeout: 10", "src_ip_header: 'bad name'"),
    ] {
        assert!(config::compile(&bad).is_err());
    }
}

#[test]
fn anonymous_tags_follow_preset_and_declaration_order() {
    let plan = config::compile(
        r#"
plugins:
  - {type: cache, args: {size: 10}}
  - {type: sequence, args: [{exec: "$anonymouse_cache_1"}]}
  - {type: udp_server, args: {entry: anonymouse_sequence_2}}
"#,
    )
    .unwrap();
    assert!(plan.registry.caches.contains_key("anonymouse_cache_1"));
}

#[test]
fn forward_rejects_invalid_health_and_tag_selection() {
    let cfg = include_str!("../examples/forward.yaml");
    for invalid in [
        "interval_ms: 99",
        "interval_ms: 86400001",
        "timeout_ms: 60001",
        "failure_threshold: -1",
        "domain: leading..dot",
        "domain: example/test",
    ] {
        let yaml = cfg.replace(
            "      upstreams:",
            &format!("      health_check: {{{invalid}}}\n      upstreams:"),
        );
        assert!(config::compile(&yaml).is_err(), "{invalid}");
    }
    assert!(
        config::compile(&format!(
            "{cfg}\n  - type: sequence\n    args: [{{exec: '$upstream missing'}}]"
        ))
        .is_err()
    );
}

#[test]
fn redirect_uses_go_text_suffix_without_splitting_wire_label() {
    for extra in ["", " a b c d"] {
        let yaml = format!(
            r#"plugins:
  - tag: alias
    type: redirect
    args:
      rules: ['local.test foo\.bar.test']
  - tag: main
    type: sequence
    args:
      - exec: $alias
      - matches: qname domain:bar.test{extra}
        exec: reject 3
      - exec: reject 5
  - type: udp_server
    args: {{entry: main}}
"#
        );
        let reply = inline_reply(&yaml);
        assert_eq!(reply[3] & 15, 3);
        assert!(reply.windows(8).any(|part| part == b"\x07foo.bar"));
    }
}

#[tokio::test(start_paused = true)]
async fn fallback_does_not_adopt_standby_after_deadline() {
    let yaml = r#"plugins:
  - tag: slow
    type: sleep
    args: {duration: 6000}
  - tag: ready
    type: sequence
    args:
      - exec: black_hole 192.0.2.9
  - tag: choose
    type: fallback
    args: {primary: slow, secondary: ready, threshold: 6000, always_standby: true}
  - tag: main
    type: sequence
    args:
      - exec: cache 100
      - matches: has_resp
        exec: accept
      - exec: $choose
  - type: udp_server
    args: {entry: main}
"#;
    let listener = config::compile(yaml).unwrap().servers.remove(0);
    for _ in 0..2 {
        let pkt = packet();
        let std::ops::ControlFlow::Continue(future) =
            engine::resolve(&listener, Query::parse(&pkt).unwrap())
        else {
            panic!("late standby should never populate the cache");
        };
        assert_eq!(future.await[3] & 15, 2);
    }
}

#[tokio::test(start_paused = true)]
async fn prefer_late_reference_warms_cache_for_one_hour() {
    use std::{ops::ControlFlow, time::Duration};
    use tokio::time::{Instant, advance};
    let yaml = r#"plugins:
  - tag: main
    type: sequence
    args:
      - exec: prefer_ipv6
      - matches: qtype 28
        exec: sleep 800
      - exec: black_hole 192.0.2.1 2001:db8::1
  - type: udp_server
    args: {entry: main}
"#;
    let listener = config::compile(yaml).unwrap().servers.remove(0);
    let pkt = packet();
    let ask = || engine::resolve(&listener, Query::parse(&pkt).unwrap());
    let start = Instant::now();
    let ControlFlow::Continue(future) = ask() else {
        panic!()
    };
    assert_eq!(word(&future.await, 6), 1);
    assert!((500..550).contains(&start.elapsed().as_millis()));
    advance(Duration::from_secs(1)).await;
    tokio::task::yield_now().await;
    let ControlFlow::Break(response) = ask() else {
        panic!("expected a cache hit")
    };
    let msg = Message::from_vec(&response).unwrap();
    assert!(msg.answers().is_empty() && msg.name_servers()[0].name().is_root());
    assert!(msg.extensions().is_some());
    advance(Duration::from_secs(3601)).await;
    assert!(ask().is_continue());
}

#[test]
fn only_reachable_logging_rules_enable_request_context() {
    let plan = config::compile(
        r#"plugins:
  - tag: logs
    type: sequence
    args:
      - exec: query_summary
  - tag: plain
    type: sequence
    args:
      - exec: reject 3
  - tag: choose
    type: fallback
    args: {primary: plain, secondary: logs}
  - tag: traced
    type: sequence
    args:
      - exec: $choose
  - type: udp_server
    args: {entry: plain, listen: "127.0.0.1:5300"}
  - type: udp_server
    args: {entry: traced, listen: "127.0.0.1:5301"}
"#,
    )
    .unwrap();
    assert!(!config::logs_queries(&plan.servers[0].entry));
    assert!(config::logs_queries(&plan.servers[1].entry));
}

#[tokio::test(start_paused = true)]
async fn deadline_error_reaches_query_summary() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("query.log");
    let plan = config::compile(&format!(
        r#"log: {{file: "{}", format: json}}
plugins:
  - tag: main
    type: sequence
    args:
      - exec: query_summary
      - exec: sleep 6000
  - type: udp_server
    args: {{entry: main}}
"#,
        path.display()
    ))
    .unwrap();
    plan.logger.start().unwrap();
    let pkt = packet();
    let std::ops::ControlFlow::Continue(future) =
        engine::resolve(&plan.servers[0], Query::parse(&pkt).unwrap())
    else {
        panic!()
    };
    assert_eq!(future.await[3] & 15, 2);
    plan.logger.close().unwrap();
    let data = std::fs::read_to_string(path).unwrap();
    assert_eq!(data.matches("context deadline exceeded").count(), 2);
}

#[cfg(target_os = "linux")]
#[test]
fn abstract_listener_lengths_and_protocol() {
    let check = |kind: &str, n: usize| {
        config::compile(&format!("plugins:\n  - type: sequence\n    tag: main\n    args: [{{exec: 'reject 3'}}]\n  - type: {kind}\n    args: {{listen: '@{}', entry: main}}", "a".repeat(n))).is_ok()
    };
    assert!(check("tcp_server", 0));
    assert!(check("tcp_server", 107));
    assert!(!check("tcp_server", 108));
    assert!(!check("udp_server", 5));
}

#[tokio::test(start_paused = true)]
async fn saturated_listener_rejects_synchronously_and_releases_on_drop() {
    let yaml = r#"
plugins:
  - tag: main
    type: sequence
    args:
      - exec: sleep 500
      - exec: black_hole 192.0.2.1
  - type: udp_server
    args: {entry: main, max_concurrent: 1}
"#;
    let listener = config::compile(yaml).unwrap().servers.remove(0);
    let pkt = packet();
    let std::ops::ControlFlow::Continue(first) =
        engine::resolve(&listener, Query::parse(&pkt).unwrap())
    else {
        panic!("first query should acquire the single permit");
    };
    let std::ops::ControlFlow::Break(rejected) =
        engine::resolve(&listener, Query::parse(&pkt).unwrap())
    else {
        panic!("saturated query should fail inline without spawning");
    };
    assert_eq!(rejected[3] & 15, 2);
    drop(first);
    let std::ops::ControlFlow::Continue(resumed) =
        engine::resolve(&listener, Query::parse(&pkt).unwrap())
    else {
        panic!("dropping an unpolled query must release its permit");
    };
    assert_eq!(resumed.await[3] & 15, 0);
}

#[tokio::test]
async fn hot_domain_prefetch_refreshes_in_background_and_preserves_valid_entry_on_failure() {
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    let upstream = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = upstream.local_addr().unwrap();
    let calls = Arc::new(AtomicUsize::new(0));
    let calls_bg = calls.clone();
    let server = tokio::spawn(async move {
        let mut buf = [0u8; 512];
        loop {
            let Ok((n, peer)) = upstream.recv_from(&mut buf).await else {
                break;
            };
            let q = Query::parse(&buf[..n]).unwrap();
            let step = calls_bg.fetch_add(1, Ordering::SeqCst);
            match step {
                // Initial miss: return 192.0.2.1 with 2s TTL.
                0 => {
                    let reply = q.addresses(&["192.0.2.1".parse().unwrap()], 2).unwrap();
                    let _ = upstream.send_to(&reply, peer).await;
                }
                // First prefetch attempt: simulate upstream failure (no reply / SERVFAIL).
                1 => {
                    let reply = q.error(2);
                    let _ = upstream.send_to(&reply, peer).await;
                }
                // Second prefetch attempt: return refreshed 192.0.2.2 with 60s TTL.
                _ => {
                    let reply = q.addresses(&["192.0.2.2".parse().unwrap()], 60).unwrap();
                    let _ = upstream.send_to(&reply, peer).await;
                }
            }
        }
    });

    let yaml = format!(
        r#"
plugins:
  - tag: store
    type: cache
    args:
      size: 64
      servfail_ttl: 0
      prefetch_threshold: 2
      prefetch_window: 2
  - tag: up
    type: forward
    args:
      timeout_ms: 500
      upstreams:
        - addr: "udp://{addr}"
  - tag: main
    type: sequence
    args:
      - exec: $store
      - matches: has_resp
        exec: accept
      - exec: $up
  - type: udp_server
    args: {{entry: main}}
"#
    );
    let listener = config::compile(&yaml).unwrap().servers.remove(0);
    let pkt = packet();
    let run = || async {
        match engine::resolve(&listener, Query::parse(&pkt).unwrap()) {
            std::ops::ControlFlow::Break(reply) => reply,
            std::ops::ControlFlow::Continue(fut) => fut.await,
        }
    };

    let has_ip = |reply: &[u8], expected: &str| {
        let want: std::net::IpAddr = expected.parse().unwrap();
        crate::records::any_ip(reply, |ip| ip == want)
    };

    // Initial miss fetches 192.0.2.1.
    assert!(has_ip(&run().await, "192.0.2.1"));
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    // Hit #1 (below threshold=2): no prefetch.
    assert!(has_ip(&run().await, "192.0.2.1"));
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    // Hit #2 (meets threshold=2 inside 2s window): triggers background prefetch #1 (returns SERVFAIL, not cached).
    assert!(has_ip(&run().await, "192.0.2.1"));
    for _ in 0..30 {
        if calls.load(Ordering::SeqCst) >= 2 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    tokio::time::sleep(std::time::Duration::from_millis(30)).await;

    // Still-valid cached entry 192.0.2.1 is preserved; Hit #3 triggers prefetch #2 -> 192.0.2.2!
    assert!(has_ip(&run().await, "192.0.2.1"));
    for _ in 0..50 {
        if has_ip(&run().await, "192.0.2.2") {
            server.abort();
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(15)).await;
    }
    server.abort();
    panic!("background prefetch did not refresh cached record to 192.0.2.2");
}

#[tokio::test]
async fn cache_read_write_no_cache_and_hit_continue_isolation() {
    let make_pkt = |label: &[u8]| {
        let mut p = vec![0, 42, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, label.len() as u8];
        p.extend_from_slice(label);
        p.extend_from_slice(b"\x04test\0\0\x01\0\x01");
        p
    };
    let has_ip = |reply: &[u8], expected: &str| {
        let want: std::net::IpAddr = expected.parse().unwrap();
        crate::records::any_ip(reply, |ip| ip == want)
    };

    // 1. Read-only lookup skips writing FakeIP answers; write-only stores real answers;
    //    `no_cache` prevents deferred writeback even on regular ReadWrite caches.
    let yaml = r#"
plugins:
  - tag: real_cache
    type: cache
    args: {size: 64}
  - tag: rw_cache
    type: cache
    args: {size: 64}
  - tag: main
    type: sequence
    args:
      - matches: qname full:fake.test
        exec: cache_read $real_cache
      - matches:
          - qname full:fake.test
          - has_resp
        exec: accept
      - matches: qname full:fake.test
        exec: black_hole 198.18.0.1
      - matches: qname full:fake.test
        exec: accept
      - matches: qname full:real.test
        exec: cache_read $real_cache
      - matches:
          - qname full:real.test
          - has_resp
        exec: ttl 42
      - matches:
          - qname full:real.test
          - has_resp
        exec: accept
      - matches: qname full:real.test
        exec: black_hole 192.0.2.10
      - matches: qname full:real.test
        exec: cache_write $real_cache
      - matches: qname full:real.test
        exec: accept
      - exec: $rw_cache
      - matches: has_resp
        exec: accept
      - exec: black_hole 198.18.0.2
      - matches: resp_ip 198.18.0.0/15
        exec: no_cache
  - type: udp_server
    args: {entry: main}
"#;
    let plan = config::compile(yaml).unwrap();
    let listener = plan.servers[0].clone();
    let real_cache = plan.registry.caches["real_cache"].clone();
    let run = |pkt: &[u8]| {
        let listener = listener.clone();
        let pkt = pkt.to_vec();
        async move {
            match engine::resolve(&listener, Query::parse(&pkt).unwrap()) {
                std::ops::ControlFlow::Break(reply) => reply,
                std::ops::ControlFlow::Continue(fut) => fut.await,
            }
        }
    };

    // fake.test uses cache_read only -> never written to real_cache.
    let fake_pkt = make_pkt(b"fake");
    assert!(has_ip(&run(&fake_pkt).await, "198.18.0.1"));
    assert!(real_cache.get(&Query::parse(&fake_pkt).unwrap()).is_none());

    // real.test uses cache_read + cache_write, and on hit continues to `ttl 42`.
    let real_pkt = make_pkt(b"real");
    let first = run(&real_pkt).await;
    assert!(has_ip(&first, "192.0.2.10"));
    assert_eq!(crate::records::ttl(&first, first.len() - 10), 300);
    // Second query hits real_cache and continues to `ttl 42` before accepting.
    let second = run(&real_pkt).await;
    assert!(has_ip(&second, "192.0.2.10"));
    assert_eq!(crate::records::ttl(&second, second.len() - 10), 42);

    // nocache.test hits ReadWrite rw_cache, generates FakeIP 198.18.0.2, then `no_cache` suppresses store.
    let nc_pkt = make_pkt(b"nocache");
    assert!(has_ip(&run(&nc_pkt).await, "198.18.0.2"));
    for cache in plan.registry.caches.values() {
        assert!(cache.get(&Query::parse(&nc_pkt).unwrap()).is_none());
    }

    // Invalid cache_read / cache_write target must fail config compilation.
    assert!(config::compile(
        "plugins:\n  - tag: m\n    type: sequence\n    args: [{exec: 'cache_read $missing'}]\n  - type: udp_server\n    args: {entry: m}"
    ).is_err());
}

#[tokio::test]
async fn cache_http_api_selective_domain_flush() {
    use axum::{body::Body, http::Request};
    use http_body_util::BodyExt;
    use tower_service::Service;

    let cache = std::sync::Arc::new(
        crate::cache::Cache::new(crate::cache::Options::with_size(64)).unwrap(),
    );
    let make_q = |name: &str, qtype: u16| {
        let wire_name = domain::base::Name::<Vec<u8>>::from_chars(name.chars())
            .unwrap()
            .into_octets();
        let mut pkt = vec![0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        pkt.extend_from_slice(&wire_name);
        pkt.extend_from_slice(&qtype.to_be_bytes());
        pkt.extend_from_slice(&1u16.to_be_bytes());
        Query::parse(&pkt).unwrap().into_owned()
    };
    let a = make_q("keep.test.", 1);
    let b = make_q("drop.test.", 1);
    let b_sub = make_q("sub.drop.test.", 1);
    let ip = "192.0.2.1".parse().unwrap();
    cache.put(&a, &a.local(&[ip]).unwrap(), None);
    cache.put(&b, &b.local(&[ip]).unwrap(), None);
    cache.put(&b_sub, &b_sub.local(&[ip]).unwrap(), None);

    let mut app = crate::cache::api::router(
        std::collections::HashMap::from([("store".to_owned(), cache.clone())]),
        Default::default(),
        Default::default(),
    );

    // Invalid qtype returns 400.
    let bad = app
        .call(
            Request::builder()
                .uri("/plugins/store/flush?domain=drop.test&qtype=BOGUS")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad.status(), axum::http::StatusCode::BAD_REQUEST);

    // Selective exact purge removes only drop.test, leaving sub.drop.test and keep.test.
    let resp = app
        .call(
            Request::builder()
                .uri("/plugins/store/flush?domain=drop.test&qtype=A")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), axum::http::StatusCode::OK);
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(&body[..], b"{\"removed\":1}\n");
    assert!(cache.get(&b).is_none());
    assert!(cache.get(&b_sub).is_some());
    assert!(cache.get(&a).is_some());

    // Subdomain purge removes sub.drop.test without touching keep.test.
    let resp = app
        .call(
            Request::builder()
                .uri("/plugins/store/flush?domain=drop.test&subdomains=true")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), axum::http::StatusCode::OK);
    assert!(cache.get(&b_sub).is_none());
    assert!(cache.get(&a).is_some());

    // Plain /flush without domain still flushes everything with empty body.
    let full = app
        .call(
            Request::builder()
                .uri("/plugins/store/flush")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(full.status(), axum::http::StatusCode::OK);
    assert!(
        full.into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .is_empty()
    );
    assert!(cache.get(&a).is_none());
}

#[tokio::test]
async fn cname_follow_multihop_modes_loops_depth_flatten_and_dnssec() {
    use hickory_proto::{
        op::{Edns, Message, MessageType, OpCode, Query as HickoryQuery, ResponseCode},
        rr::{
            Name, RData, Record, RecordType,
            rdata::{A, AAAA, CNAME},
        },
    };
    use std::ops::ControlFlow::{Break, Continue};

    fn cname_rr(owner: &str, target: &str, ttl: u32) -> Record {
        Record::from_rdata(
            Name::from_ascii(owner).unwrap(),
            ttl,
            RData::CNAME(CNAME(Name::from_ascii(target).unwrap())),
        )
    }
    fn a_rr(owner: &str, ip: &str, ttl: u32) -> Record {
        Record::from_rdata(
            Name::from_ascii(owner).unwrap(),
            ttl,
            RData::A(A(ip.parse().unwrap())),
        )
    }
    fn aaaa_rr(owner: &str, ip: &str, ttl: u32) -> Record {
        Record::from_rdata(
            Name::from_ascii(owner).unwrap(),
            ttl,
            RData::AAAA(AAAA(ip.parse().unwrap())),
        )
    }

    async fn spawn_mock_dns(
        handler: impl Fn(&str, RecordType) -> (ResponseCode, Vec<Record>) + Send + Sync + 'static,
    ) -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
        let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = sock.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            while let Ok((n, peer)) = sock.recv_from(&mut buf).await {
                let req = Message::from_vec(&buf[..n]).unwrap();
                let q = &req.queries()[0];
                let qname = q.name().to_lowercase().to_utf8();
                let qtype = q.query_type();
                let (rcode, answers) = handler(&qname, qtype);
                let mut resp = Message::new();
                resp.set_id(req.id());
                resp.set_message_type(MessageType::Response);
                resp.set_op_code(OpCode::Query);
                resp.set_recursion_desired(req.recursion_desired());
                resp.set_recursion_available(true);
                resp.set_response_code(rcode);
                resp.add_query(q.clone());
                for rr in answers {
                    resp.add_answer(rr);
                }
                let wire = resp.to_vec().unwrap();
                let _ = sock.send_to(&wire, peer).await;
            }
        });
        (addr, handle)
    }

    async fn run_query(
        listener: &std::sync::Arc<crate::config::Listener>,
        name: &str,
        qtype: u16,
        dnssec: bool,
    ) -> Message {
        let mut msg = Message::new();
        msg.set_id(0x4242);
        msg.set_recursion_desired(true);
        msg.add_query(HickoryQuery::query(
            Name::from_ascii(name).unwrap(),
            RecordType::from(qtype),
        ));
        if dnssec {
            let mut edns = Edns::new();
            edns.set_max_payload(1232);
            edns.set_dnssec_ok(true);
            msg.set_edns(edns);
        }
        let wire = msg.to_vec().unwrap();
        let q = Query::parse(&wire).unwrap().into_owned();
        let reply = match crate::engine::resolve(listener, q) {
            Break(data) => data,
            Continue(fut) => fut.await,
        };
        Message::from_vec(&reply).unwrap()
    }

    // Invalid max_depth values are rejected during config compilation.
    for bad in [0, 33] {
        let yaml = format!(
            "plugins:
  - tag: target
    type: sequence
    args: [{{exec: reject 3}}]
  - tag: follow
    type: cname_follow
    args:
      exec: target
      max_depth: {bad}
"
        );
        assert!(crate::config::compile(&yaml).is_err(), "max_depth={bad}");
    }

    let (initial_addr, initial_task) = spawn_mock_dns(|qname, qtype| match (qname, qtype) {
        ("app.cn.", _) => (
            ResponseCode::NoError,
            vec![cname_rr("app.cn.", "hop1.cdn.test.", 60)],
        ),
        ("withaddr.cn.", RecordType::A) => (
            ResponseCode::NoError,
            vec![
                cname_rr("withaddr.cn.", "hop1.cdn.test.", 60),
                a_rr("hop1.cdn.test.", "192.0.2.1", 120),
            ],
        ),
        ("withaddr.cn.", RecordType::AAAA) => (
            ResponseCode::NoError,
            vec![
                cname_rr("withaddr.cn.", "hop1.cdn.test.", 60),
                aaaa_rr("hop1.cdn.test.", "2001:db8::1", 120),
            ],
        ),
        ("only.cn.", _) => (
            ResponseCode::NoError,
            vec![cname_rr("only.cn.", "hop1.cdn.test.", 50)],
        ),
        ("nodata.cn.", _) => (
            ResponseCode::NoError,
            vec![cname_rr("nodata.cn.", "empty.edge.test.", 40)],
        ),
        ("loop.cn.", _) => (
            ResponseCode::NoError,
            vec![cname_rr("loop.cn.", "loop2.test.", 60)],
        ),
        ("deep.cn.", _) => (
            ResponseCode::NoError,
            vec![cname_rr("deep.cn.", "d1.test.", 60)],
        ),
        _ => (ResponseCode::NXDomain, vec![]),
    })
    .await;

    let (target_addr, target_task) = spawn_mock_dns(|qname, qtype| match (qname, qtype) {
        ("hop1.cdn.test.", _) => (
            ResponseCode::NoError,
            vec![cname_rr("hop1.cdn.test.", "hop2.edge.test.", 30)],
        ),
        ("hop2.edge.test.", RecordType::A) => (
            ResponseCode::NoError,
            vec![a_rr("hop2.edge.test.", "203.0.113.5", 300)],
        ),
        ("hop2.edge.test.", RecordType::AAAA) => (
            ResponseCode::NoError,
            vec![aaaa_rr("hop2.edge.test.", "2001:db8:2::5", 300)],
        ),
        ("empty.edge.test.", _) => (ResponseCode::NoError, vec![]),
        ("loop2.test.", _) => (
            ResponseCode::NoError,
            vec![cname_rr("loop2.test.", "loop.cn.", 60)],
        ),
        ("d1.test.", _) => (
            ResponseCode::NoError,
            vec![cname_rr("d1.test.", "d2.test.", 60)],
        ),
        ("d2.test.", RecordType::A) => (
            ResponseCode::NoError,
            vec![a_rr("d2.test.", "203.0.113.9", 300)],
        ),
        _ => (ResponseCode::NXDomain, vec![]),
    })
    .await;

    let yaml = format!(
        r#"
plugins:
  - tag: initial_up
    type: forward
    args:
      upstreams:
        - addr: "udp://{initial_addr}"

  - tag: target_up
    type: forward
    args:
      upstreams:
        - addr: "udp://{target_addr}"

  - tag: dispatch
    type: sequence
    args:
      - exec: $target_up

  - tag: follow_any
    type: cname_follow
    args:
      exec: dispatch
      max_depth: 8
      mode: any
      flatten: false

  - tag: follow_flat
    type: cname_follow
    args:
      exec: dispatch
      max_depth: 8
      mode: any
      flatten: true

  - tag: follow_only_cname
    type: cname_follow
    args:
      exec: dispatch
      mode: only_cname

  - tag: follow_with_addr
    type: cname_follow
    args:
      exec: dispatch
      mode: with_address

  - tag: follow_shallow
    type: cname_follow
    args:
      exec: dispatch
      max_depth: 1

  - tag: entry_default
    type: sequence
    args:
      - exec: $initial_up

  - tag: entry_any
    type: sequence
    args:
      - exec: $initial_up
      - exec: $follow_any

  - tag: entry_flat
    type: sequence
    args:
      - exec: $initial_up
      - exec: $follow_flat

  - tag: entry_only_cname
    type: sequence
    args:
      - exec: $initial_up
      - exec: $follow_only_cname

  - tag: entry_with_addr
    type: sequence
    args:
      - exec: $initial_up
      - exec: $follow_with_addr

  - tag: entry_shallow
    type: sequence
    args:
      - exec: $initial_up
      - exec: $follow_shallow

  - tag: s_default
    type: udp_server
    args: {{listen: "127.0.0.1:0", entry: entry_default}}
  - tag: s_any
    type: udp_server
    args: {{listen: "127.0.0.1:0", entry: entry_any}}
  - tag: s_flat
    type: udp_server
    args: {{listen: "127.0.0.1:0", entry: entry_flat}}
  - tag: s_only
    type: udp_server
    args: {{listen: "127.0.0.1:0", entry: entry_only_cname}}
  - tag: s_with
    type: udp_server
    args: {{listen: "127.0.0.1:0", entry: entry_with_addr}}
  - tag: s_shallow
    type: udp_server
    args: {{listen: "127.0.0.1:0", entry: entry_shallow}}
"#
    );
    let plan = crate::config::compile(&yaml).unwrap();
    let by_tag = |tag: &str| plan.servers.iter().find(|s| s.tag == tag).unwrap().clone();
    let s_default = by_tag("s_default");
    let s_any = by_tag("s_any");
    let s_flat = by_tag("s_flat");
    let s_only = by_tag("s_only");
    let s_with = by_tag("s_with");
    let s_shallow = by_tag("s_shallow");

    // 0. Default without cname_follow keeps original upstream response untouched.
    let orig = run_query(&s_default, "withaddr.cn.", 1, false).await;
    assert_eq!(orig.answers().len(), 2);
    assert_eq!(
        orig.answers()[1].data(),
        &RData::A("192.0.2.1".parse().unwrap())
    );

    // 1. Multi-hop A and AAAA with default flatten=false preserve full CNAME chain.
    let a = run_query(&s_any, "app.cn.", 1, false).await;
    assert_eq!(a.response_code(), ResponseCode::NoError);
    assert_eq!(a.answers().len(), 3);
    assert_eq!(a.answers()[0].record_type(), RecordType::CNAME);
    assert_eq!(a.answers()[1].record_type(), RecordType::CNAME);
    assert_eq!(
        a.answers()[2].data(),
        &RData::A("203.0.113.5".parse().unwrap())
    );
    assert_eq!(a.answers()[2].ttl(), 300);

    let aaaa = run_query(&s_any, "app.cn.", 28, false).await;
    assert_eq!(aaaa.answers().len(), 3);
    assert_eq!(
        aaaa.answers()[2].data(),
        &RData::AAAA("2001:db8:2::5".parse().unwrap())
    );

    // Explicit CNAME query (qtype=5) is never replaced.
    let cname_q = run_query(&s_any, "app.cn.", 5, false).await;
    assert_eq!(cname_q.answers().len(), 1);
    assert_eq!(cname_q.answers()[0].record_type(), RecordType::CNAME);

    // 2. Flatten=true clamps TTL to min(60, 30, 300) = 30 for both A and AAAA.
    let flat_a = run_query(&s_flat, "app.cn.", 1, false).await;
    assert_eq!(flat_a.answers().len(), 1);
    assert_eq!(
        flat_a.answers()[0].name(),
        &Name::from_ascii("app.cn.").unwrap()
    );
    assert_eq!(
        flat_a.answers()[0].data(),
        &RData::A("203.0.113.5".parse().unwrap())
    );
    assert_eq!(flat_a.answers()[0].ttl(), 30);

    let flat_aaaa = run_query(&s_flat, "app.cn.", 28, false).await;
    assert_eq!(flat_aaaa.answers().len(), 1);
    assert_eq!(flat_aaaa.answers()[0].ttl(), 30);
    assert_eq!(
        flat_aaaa.answers()[0].data(),
        &RData::AAAA("2001:db8:2::5".parse().unwrap())
    );

    // DNSSEC DO=1 disables flattening and keeps full CNAME chain.
    let do_a = run_query(&s_flat, "app.cn.", 1, true).await;
    assert_eq!(do_a.answers().len(), 3);

    // 3. No terminal address (NODATA) keeps the CNAME chain even with flatten=true.
    let nodata = run_query(&s_flat, "nodata.cn.", 28, false).await;
    assert_eq!(nodata.response_code(), ResponseCode::NoError);
    assert_eq!(nodata.answers().len(), 1);
    assert_eq!(nodata.answers()[0].record_type(), RecordType::CNAME);

    // 4. Mode distinction:
    // only_cname follows CNAME-only, skips CNAME+address (keeps 192.0.2.1).
    let only_followed = run_query(&s_only, "only.cn.", 1, false).await;
    assert_eq!(only_followed.answers().len(), 3);
    assert_eq!(
        only_followed.answers()[2].data(),
        &RData::A("203.0.113.5".parse().unwrap())
    );
    let only_skipped = run_query(&s_only, "withaddr.cn.", 1, false).await;
    assert_eq!(only_skipped.answers().len(), 2);
    assert_eq!(
        only_skipped.answers()[1].data(),
        &RData::A("192.0.2.1".parse().unwrap())
    );

    // with_address skips CNAME-only, follows CNAME+address for both A and AAAA.
    let with_skipped = run_query(&s_with, "only.cn.", 1, false).await;
    assert_eq!(with_skipped.answers().len(), 1);
    assert_eq!(with_skipped.answers()[0].record_type(), RecordType::CNAME);

    let with_followed_a = run_query(&s_with, "withaddr.cn.", 1, false).await;
    assert_eq!(with_followed_a.answers().len(), 3);
    assert_eq!(
        with_followed_a.answers()[2].data(),
        &RData::A("203.0.113.5".parse().unwrap())
    );
    let with_followed_aaaa = run_query(&s_with, "withaddr.cn.", 28, false).await;
    assert_eq!(with_followed_aaaa.answers().len(), 3);
    assert_eq!(
        with_followed_aaaa.answers()[2].data(),
        &RData::AAAA("2001:db8:2::5".parse().unwrap())
    );

    // 5. Cross-hop loop (loop.cn -> loop2.test -> loop.cn) safely preserves original answer.
    let looped = run_query(&s_any, "loop.cn.", 1, false).await;
    assert_eq!(looped.response_code(), ResponseCode::NoError);
    assert_eq!(looped.answers().len(), 1);
    assert_eq!(looped.answers()[0].record_type(), RecordType::CNAME);

    // 6. Depth limit (max_depth=1 with 2-hop chain deep.cn -> d1.test -> d2.test) preserves original.
    let shallow = run_query(&s_shallow, "deep.cn.", 1, false).await;
    assert_eq!(shallow.answers().len(), 1);
    assert_eq!(shallow.answers()[0].record_type(), RecordType::CNAME);

    initial_task.abort();
    target_task.abort();
}
