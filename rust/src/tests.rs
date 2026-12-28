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
    assert!(m.answers().is_empty());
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
        ("size: 8192", "lazy_cache_ttl: 30"),
        ("servfail_ttl: 0", "servfail_ttl: 301"),
        ("timeout_ms: 1500", "timeout_ms: 60001"),
    ] {
        assert!(
            config::compile(&yaml.replace(before, after)).is_err(),
            "{after}"
        );
    }
    assert!(config::compile(&format!("{yaml}\napi: {{http: '127.0.0.1:9091'}}")).is_err());
}

#[test]
fn execute_example() {
    let listener = config::compile(include_str!("../examples/core.yaml"))
        .unwrap()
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
        let listener = config::compile(&config).unwrap().remove(0);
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
    assert!(config::compile(&tcp).unwrap()[0].tcp.is_some());
    for extra in [
        "cert: cert.pem",
        "key: key.pem",
        "cert: absent.pem\n      key: absent.key",
    ] {
        assert!(config::compile(&format!("{tcp}      {extra}\n")).is_err());
        assert!(config::compile(&format!("{example}      {extra}\n")).is_err());
    }
}
