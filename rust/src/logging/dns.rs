//! The debug_print action reports the message at the current rule. An OPT
//! on an internal response holds the extended RCODE, not the client OPT.
use crate::{records, wire::word};
use domain::{
    base::{ParsedRecord, Question},
    rdata::ZoneRecordData,
};
use octseq::parse::Parser;
use std::fmt::Write;

pub(super) fn message(wire: &[u8], id: u16) -> Option<String> {
    if wire.len() < 12 || word(wire, 4) != 1 {
        return None;
    }
    let flags = word(wire, 2);
    let response = flags & 0x8000 != 0;
    let opcode = (flags >> 11) & 15;
    let verb = match opcode {
        0 => "QUERY",
        1 => "IQUERY",
        2 => "STATUS",
        4 => "NOTIFY",
        5 => "UPDATE",
        _ => "",
    };
    let code = records::rcode(wire);
    let status = match code {
        0..=11 | 16..=23 => records::rcode_text(code),
        _ => "".into(),
    };
    let mut out = format!(";; opcode: {verb}, status: {status}, id: {id}\n;; flags:");
    for (bit, label) in [
        (15, " qr"),
        (10, " aa"),
        (9, " tc"),
        (8, " rd"),
        (7, " ra"),
        (6, " z"),
        (5, " ad"),
        (4, " cd"),
    ] {
        if flags & (1 << bit) != 0 {
            out.push_str(label);
        }
    }
    let ar = word(wire, 10);
    let (an, ns) = (word(wire, 6), word(wire, 8));
    let opt = (ar > 0).then(|| records::options(wire)).flatten();
    // The normalized OPT is always last. It is a pseudosection on the
    // outgoing query and is detached from the in-memory reply.
    let records_ar = ar - u16::from(opt.is_some());
    let visible_ar = if response { records_ar } else { ar };
    let (q, a, n, question, answer) = if opcode == 5 {
        ("ZONE", "PREREQ", "UPDATE", "ZONE", "PREREQUISITE")
    } else {
        ("QUERY", "ANSWER", "AUTHORITY", "QUESTION", "ANSWER")
    };
    writeln!(
        out,
        "; {q}: 1, {a}: {an}, {n}: {ns}, ADDITIONAL: {visible_ar}"
    )
    .ok()?;
    if !response && let Some(range) = opt {
        let p = range.start;
        write!(
            out,
            "\n;; OPT PSEUDOSECTION:\n; EDNS: version {}; flags:",
            wire[p - 5]
        )
        .ok()?;
        if wire[p - 4] & 128 != 0 {
            out.push_str(" do");
        }
        writeln!(out, "; udp: {}", word(wire, p - 8)).ok()?;
        options(&mut out, &wire[range])?;
    }
    let mut src = Parser::from_ref(wire);
    src.advance(12).ok()?;
    let question_rr = Question::parse(&mut src).ok()?;
    writeln!(
        out,
        "\n;; {question} SECTION:\n;{}.\t{}\t {}",
        question_rr.qname(),
        question_rr.qclass(),
        question_rr.qtype()
    )
    .ok()?;
    for (count, label) in [(an, answer), (ns, n), (records_ar, "ADDITIONAL")] {
        if count == 0 {
            continue;
        }
        writeln!(out, "\n;; {label} SECTION:").ok()?;
        for _ in 0..count {
            let rr = ParsedRecord::parse(&mut src).ok()?;
            if rr.rtype().to_int() == 41 {
                return None;
            }
            let record = rr.to_record::<ZoneRecordData<_, _>>().ok()??;
            writeln!(
                out,
                "{}.\t{}\t{}\t{}\t{}",
                record.owner(),
                record.ttl().as_secs(),
                record.class(),
                record.rtype(),
                record.data()
            )
            .ok()?;
        }
    }
    Some(out)
}

fn options(out: &mut String, mut bytes: &[u8]) -> Option<()> {
    while !bytes.is_empty() {
        if bytes.len() < 4 {
            return None;
        }
        let code = word(bytes, 0);
        let n = usize::from(word(bytes, 2));
        let value = bytes.get(4..4 + n)?;
        bytes = &bytes[4 + n..];
        match code {
            8 if n >= 4 => {
                let data = &value[4..];
                let mut addr = [0u8; 16];
                let len = data.len().min(16);
                addr[..len].copy_from_slice(&data[..len]);
                out.push_str("; SUBNET: ");
                if word(value, 0) == 2 {
                    write!(out, "[{}]", std::net::Ipv6Addr::from(addr)).ok()?;
                } else {
                    write!(
                        out,
                        "{}",
                        std::net::Ipv4Addr::new(addr[0], addr[1], addr[2], addr[3])
                    )
                    .ok()?;
                }
                writeln!(out, "/{}/{}", value[2], value[3]).ok()?;
            }
            _ => {
                match code {
                    10 => out.push_str("; COOKIE: "),
                    12 => out.push_str("; PADDING: "),
                    3 => out.push_str("; NSID: "),
                    65001..=65534 => write!(out, "; LOCAL OPT: {code}:0x").ok()?,
                    _ => write!(out, "; OPT {code}: 0x").ok()?,
                }
                for byte in value {
                    if code == 12 {
                        write!(out, "{byte:02X}").ok()?;
                    } else {
                        write!(out, "{byte:02x}").ok()?;
                    }
                }
                if code == 3 {
                    out.push_str("  ");
                    for &b in value {
                        write!(out, "({})", char::from(b)).ok()?;
                    }
                }
                out.push('\n');
            }
        }
    }
    Some(())
}
