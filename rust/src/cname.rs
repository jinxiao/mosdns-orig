//! Explicit CNAME-chain re-matching against a configured target sequence.
//! Bounds recursion depth, detects in-packet and cross-hop cycles, distinguishes
//! CNAME-only from terminal-address responses, and guards optional flattening
//! against TTL inflation and DNSSEC breakage.
use crate::{config::Rule, wire::Query};
use anyhow::{Result, ensure};
use hickory_proto::{
    op::{Message, ResponseCode},
    rr::{Name, RData, Record, RecordType, rdata::CNAME},
    serialize::binary::{BinDecodable, BinEncodable},
};
use serde::Deserialize;
use std::{collections::HashSet, sync::Arc};

pub const DEFAULT_MAX_DEPTH: u8 = 8;
pub const MAX_DEPTH_LIMIT: u8 = 32;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    #[default]
    Any,
    OnlyCname,
    WithAddress,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Options {
    pub exec: String,
    #[serde(default)]
    pub max_depth: Option<u8>,
    #[serde(default)]
    pub mode: Mode,
    #[serde(default)]
    pub flatten: bool,
}

pub struct Follow {
    pub exec: Arc<Vec<Rule>>,
    pub max_depth: usize,
    pub mode: Mode,
    pub flatten: bool,
}

impl Follow {
    pub fn new(options: Options, exec: Arc<Vec<Rule>>) -> Result<Self> {
        let max_depth = options.max_depth.unwrap_or(DEFAULT_MAX_DEPTH);
        ensure!(
            (1..=MAX_DEPTH_LIMIT).contains(&max_depth),
            "cname_follow max_depth must be between 1 and {MAX_DEPTH_LIMIT}"
        );
        Ok(Self {
            exec,
            max_depth: usize::from(max_depth),
            mode: options.mode,
            flatten: options.flatten,
        })
    }
}

pub(crate) enum ChainStep {
    NoCname,
    Loop,
    DepthExceeded,
    Chain(ChainInfo),
}

pub(crate) struct ChainInfo {
    pub cnames: Vec<Record>,
    pub terminal: Name,
    pub terminal_wire: Vec<u8>,
    pub has_terminal_address: bool,
    pub has_terminal_non_cname: bool,
    pub dnssec_protected: bool,
}

pub(crate) fn wire_lower(name: &Name) -> Option<Vec<u8>> {
    name.to_lowercase().to_bytes().ok()
}

pub(crate) fn is_dnssec_protected(q: &Query, wire: &[u8], msg: &Message) -> bool {
    if q.dnssec() || wire.get(3).is_some_and(|&b| b & 0x20 != 0) || !msg.signature().is_empty() {
        return true;
    }
    msg.answers()
        .iter()
        .chain(msg.name_servers())
        .chain(msg.additionals())
        .any(|rr| matches!(u16::from(rr.record_type()), 24 | 46 | 47 | 50 | 249 | 250))
}

pub(crate) fn extract_chain(
    q: &Query,
    wire: &[u8],
    start_name: &Name,
    visited: &mut HashSet<Vec<u8>>,
    hops_used: usize,
    max_depth: usize,
) -> Option<ChainStep> {
    let msg = crate::wire::decode_message(wire).ok()?;
    let rcode = msg.response_code();
    if !matches!(rcode, ResponseCode::NoError | ResponseCode::NXDomain) {
        return Some(ChainStep::NoCname);
    }
    let dnssec_protected = is_dnssec_protected(q, wire, &msg);
    let mut cnames = Vec::new();
    let mut current = start_name.clone();
    while let Some(record) = msg
        .answers()
        .iter()
        .find(|rr| rr.name() == &current && matches!(rr.data(), RData::CNAME(_)))
    {
        let RData::CNAME(CNAME(target)) = record.data() else {
            unreachable!();
        };
        let target_wire = wire_lower(target)?;
        if visited.contains(&target_wire) {
            return Some(ChainStep::Loop);
        }
        if hops_used + cnames.len() >= max_depth {
            return Some(ChainStep::DepthExceeded);
        }
        visited.insert(target_wire);
        cnames.push(record.clone());
        current = target.clone();
    }
    if cnames.is_empty() {
        return Some(ChainStep::NoCname);
    }
    let terminal_wire = current.to_bytes().ok()?;
    let mut has_terminal_address = false;
    let mut has_terminal_non_cname = false;
    for rr in msg.answers() {
        if rr.name() != &current {
            continue;
        }
        match rr.record_type() {
            RecordType::A | RecordType::AAAA => {
                has_terminal_address = true;
                has_terminal_non_cname = true;
            }
            RecordType::CNAME | RecordType::RRSIG => {}
            _ => {
                has_terminal_non_cname = true;
            }
        }
    }
    Some(ChainStep::Chain(ChainInfo {
        cnames,
        terminal: current,
        terminal_wire,
        has_terminal_address,
        has_terminal_non_cname,
        dnssec_protected,
    }))
}

pub(crate) fn should_follow_initial(mode: Mode, info: &ChainInfo) -> bool {
    match mode {
        Mode::Any => true,
        Mode::OnlyCname => !info.has_terminal_non_cname,
        Mode::WithAddress => info.has_terminal_address,
    }
}

pub(crate) struct Assembled {
    pub wire: Vec<u8>,
    pub flattened: bool,
}

pub(crate) fn assemble(
    original_q: &Query,
    original_name: &Name,
    accumulated_cnames: &[Record],
    terminal_wire: &[u8],
    final_owner: &Name,
    flatten: bool,
    dnssec_seen: bool,
) -> Option<Assembled> {
    let mut msg = crate::wire::decode_message(terminal_wire).ok()?;
    let dnssec = dnssec_seen || is_dnssec_protected(original_q, terminal_wire, &msg);
    for question in msg.queries_mut() {
        question.set_name(original_name.clone());
    }
    let mut flattened = false;
    if flatten && !dnssec && msg.response_code() == ResponseCode::NoError {
        // Walk any trailing CNAMEs still inside the terminal response so
        // flattening clamps TTL across the complete chain.
        let mut effective_owner = final_owner.clone();
        let mut min_cname_ttl = accumulated_cnames
            .iter()
            .map(Record::ttl)
            .min()
            .unwrap_or(u32::MAX);
        let mut seen = HashSet::new();
        if let Some(w) = wire_lower(&effective_owner) {
            seen.insert(w);
        }
        while let Some(record) = msg
            .answers()
            .iter()
            .find(|rr| rr.name() == &effective_owner && matches!(rr.data(), RData::CNAME(_)))
        {
            let RData::CNAME(CNAME(target)) = record.data() else {
                unreachable!();
            };
            let Some(w) = wire_lower(target) else {
                break;
            };
            if !seen.insert(w) {
                break;
            }
            min_cname_ttl = min_cname_ttl.min(record.ttl());
            effective_owner = target.clone();
        }
        let mut flat_answers = Vec::new();
        for rr in msg.answers() {
            if rr.name() == &effective_owner
                && !matches!(rr.record_type(), RecordType::CNAME | RecordType::RRSIG)
            {
                let mut cloned = rr.clone();
                cloned.set_name(original_name.clone());
                cloned.set_ttl(cloned.ttl().min(min_cname_ttl));
                flat_answers.push(cloned);
            }
        }
        // Only flatten when terminal non-CNAME records actually exist.
        // Never drop CNAMEs on NODATA / CNAME-only responses.
        if !flat_answers.is_empty() {
            *msg.answers_mut() = flat_answers;
            flattened = true;
        }
    }
    if !flattened {
        let mut combined = Vec::with_capacity(accumulated_cnames.len() + msg.answers().len());
        combined.extend(accumulated_cnames.iter().cloned());
        combined.extend(msg.answers().iter().cloned());
        *msg.answers_mut() = combined;
    }
    let wire = original_q.encode_restored(terminal_wire, msg, None)?;
    Some(Assembled { wire, flattened })
}

pub(crate) fn original_name(q: &Query) -> Option<Name> {
    Name::from_bytes(q.name()).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::{
        op::{MessageType, OpCode, Query as HickoryQuery},
        rr::rdata::{A, AAAA},
    };
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn make_query(name: &str, qtype: u16, dnssec: bool) -> Query<'static> {
        let mut msg = Message::new();
        msg.set_id(0x1234);
        msg.set_recursion_desired(true);
        msg.add_query(HickoryQuery::query(
            Name::from_ascii(name).unwrap(),
            RecordType::from(qtype),
        ));
        if dnssec {
            let mut edns = hickory_proto::op::Edns::new();
            edns.set_max_payload(1232);
            edns.set_dnssec_ok(true);
            msg.set_edns(edns);
        }
        let wire = msg.to_vec().unwrap();
        Query::parse(&wire).unwrap().into_owned()
    }

    fn make_reply(
        qname: &str,
        qtype: u16,
        rcode: ResponseCode,
        answers: Vec<Record>,
        ad: bool,
    ) -> Vec<u8> {
        let mut msg = Message::new();
        msg.set_id(0x1234);
        msg.set_message_type(MessageType::Response);
        msg.set_op_code(OpCode::Query);
        msg.set_recursion_desired(true);
        msg.set_recursion_available(true);
        msg.set_authentic_data(ad);
        msg.set_response_code(rcode);
        msg.add_query(HickoryQuery::query(
            Name::from_ascii(qname).unwrap(),
            RecordType::from(qtype),
        ));
        for rr in answers {
            msg.add_answer(rr);
        }
        msg.to_vec().unwrap()
    }

    fn cname_rr(owner: &str, target: &str, ttl: u32) -> Record {
        Record::from_rdata(
            Name::from_ascii(owner).unwrap(),
            ttl,
            RData::CNAME(CNAME(Name::from_ascii(target).unwrap())),
        )
    }

    fn a_rr(owner: &str, ip: Ipv4Addr, ttl: u32) -> Record {
        Record::from_rdata(Name::from_ascii(owner).unwrap(), ttl, RData::A(A(ip)))
    }

    fn aaaa_rr(owner: &str, ip: Ipv6Addr, ttl: u32) -> Record {
        Record::from_rdata(Name::from_ascii(owner).unwrap(), ttl, RData::AAAA(AAAA(ip)))
    }

    #[test]
    fn extract_detects_multihop_loops_depth_and_modes() {
        let q = make_query("a.example.", 1, false);
        let start = original_name(&q).unwrap();

        // Multi-hop CNAME-only (out-of-order in packet).
        let reply = make_reply(
            "a.example.",
            1,
            ResponseCode::NoError,
            vec![
                cname_rr("b.example.", "c.example.", 40),
                cname_rr("A.EXAMPLE.", "b.example.", 60),
            ],
            false,
        );
        let mut visited = HashSet::from([wire_lower(&start).unwrap()]);
        let ChainStep::Chain(info) = extract_chain(&q, &reply, &start, &mut visited, 0, 8).unwrap()
        else {
            panic!("expected chain");
        };
        assert_eq!(info.cnames.len(), 2);
        assert_eq!(info.terminal, Name::from_ascii("c.example.").unwrap());
        assert!(!info.has_terminal_address);
        assert!(!info.has_terminal_non_cname);
        assert!(should_follow_initial(Mode::Any, &info));
        assert!(should_follow_initial(Mode::OnlyCname, &info));
        assert!(!should_follow_initial(Mode::WithAddress, &info));

        // Depth limit exceeded (2 hops > max_depth 1).
        let mut visited = HashSet::from([wire_lower(&start).unwrap()]);
        assert!(matches!(
            extract_chain(&q, &reply, &start, &mut visited, 0, 1).unwrap(),
            ChainStep::DepthExceeded
        ));

        // In-packet CNAME loop a -> b -> a.
        let loop_reply = make_reply(
            "a.example.",
            1,
            ResponseCode::NoError,
            vec![
                cname_rr("a.example.", "b.example.", 60),
                cname_rr("b.example.", "a.example.", 60),
            ],
            false,
        );
        let mut visited = HashSet::from([wire_lower(&start).unwrap()]);
        assert!(matches!(
            extract_chain(&q, &loop_reply, &start, &mut visited, 0, 8).unwrap(),
            ChainStep::Loop
        ));

        // CNAME + AAAA distinguishes only_cname from with_address.
        let q6 = make_query("a.example.", 28, false);
        let v6_reply = make_reply(
            "a.example.",
            28,
            ResponseCode::NoError,
            vec![
                cname_rr("a.example.", "b.example.", 60),
                aaaa_rr("b.example.", "2001:db8::1".parse().unwrap(), 120),
            ],
            false,
        );
        let mut visited = HashSet::from([wire_lower(&start).unwrap()]);
        let ChainStep::Chain(info6) =
            extract_chain(&q6, &v6_reply, &start, &mut visited, 0, 8).unwrap()
        else {
            panic!("expected chain");
        };
        assert!(info6.has_terminal_address);
        assert!(!should_follow_initial(Mode::OnlyCname, &info6));
        assert!(should_follow_initial(Mode::WithAddress, &info6));
    }

    #[test]
    fn assemble_flattens_with_min_ttl_and_protects_dnssec_and_nodata() {
        let q = make_query("a.example.", 1, false);
        let orig = original_name(&q).unwrap();
        let target = Name::from_ascii("c.example.").unwrap();
        let chain = vec![
            cname_rr("a.example.", "b.example.", 90),
            cname_rr("b.example.", "c.example.", 25),
        ];
        let term = make_reply(
            "c.example.",
            1,
            ResponseCode::NoError,
            vec![a_rr("c.example.", "203.0.113.5".parse().unwrap(), 300)],
            false,
        );

        // Default (flatten=false) keeps full CNAME chain and original TTLs.
        let kept = assemble(&q, &orig, &chain, &term, &target, false, false).unwrap();
        assert!(!kept.flattened);
        let msg = Message::from_vec(&kept.wire).unwrap();
        assert_eq!(msg.queries()[0].name(), &orig);
        assert_eq!(msg.answers().len(), 3);
        assert_eq!(msg.answers()[2].ttl(), 300);

        // flatten=true rewrites owner to orig and clamps TTL to min(90, 25, 300) = 25.
        let flat = assemble(&q, &orig, &chain, &term, &target, true, false).unwrap();
        assert!(flat.flattened);
        let msg = Message::from_vec(&flat.wire).unwrap();
        assert_eq!(msg.answers().len(), 1);
        assert_eq!(msg.answers()[0].name(), &orig);
        assert_eq!(msg.answers()[0].ttl(), 25);

        // DNSSEC DO=1 skips flattening even when flatten=true.
        let q_do = make_query("a.example.", 1, true);
        let no_flat_do = assemble(&q_do, &orig, &chain, &term, &target, true, false).unwrap();
        assert!(!no_flat_do.flattened);
        assert_eq!(
            Message::from_vec(&no_flat_do.wire).unwrap().answers().len(),
            3
        );

        // AD=1 on terminal response skips flattening.
        let term_ad = make_reply(
            "c.example.",
            1,
            ResponseCode::NoError,
            vec![a_rr("c.example.", "203.0.113.5".parse().unwrap(), 300)],
            true,
        );
        let no_flat_ad = assemble(&q, &orig, &chain, &term_ad, &target, true, false).unwrap();
        assert!(!no_flat_ad.flattened);
        assert_eq!(
            Message::from_vec(&no_flat_ad.wire).unwrap().answers().len(),
            3
        );

        // NODATA terminal response never drops CNAME chain even when flatten=true.
        let nodata = make_reply("c.example.", 1, ResponseCode::NoError, vec![], false);
        let kept_nodata = assemble(&q, &orig, &chain, &nodata, &target, true, false).unwrap();
        assert!(!kept_nodata.flattened);
        assert_eq!(
            Message::from_vec(&kept_nodata.wire)
                .unwrap()
                .answers()
                .len(),
            2
        );
    }
}
