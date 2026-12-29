//! The debug_print action reports the message at the current rule. An OPT
//! on an internal response holds the extended RCODE, not the client OPT.
mod rdata;
use crate::{records, wire::word, zone::Spelling};
use domain::{
    base::{ParsedRecord, Question},
    rdata::ZoneRecordData,
};
use octseq::parse::Parser;
use std::fmt::Write;

pub(super) fn message(
    wire: &[u8],
    id: u16,
    spellings: Option<&crate::zone::Spellings>,
) -> Option<Vec<u8>> {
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
        "\n;; {question} SECTION:\n;{}\t{}\t {}",
        absolute(question_rr.qname()),
        class_name(question_rr.qclass().to_int()),
        type_name(question_rr.qtype().to_int())
    )
    .ok()?;
    let mut raw = Vec::new();
    let mut saved = spellings.into_iter().flatten().peekable();
    let mut ordinal = 0;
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
            let end = src.pos();
            let data = &wire[end - usize::from(rr.rdlen())..end];
            let kind = rr.rtype().to_int();
            if kind == 10 {
                out.push(';');
            }
            write!(out, "{}\t{}\t", absolute(&rr.owner()), rr.ttl().as_secs()).ok()?;
            if kind == 10 {
                // NULL has no presentation encoding. Keep the octets until
                // the logger quotes the entire field for its output format.
                write!(out, "{}\tNULL\t", class_name(rr.class().to_int())).ok()?;
                raw.extend_from_slice(out.as_bytes());
                out.clear();
                raw.extend_from_slice(data);
                raw.push(b'\n');
                continue;
            }
            // A redirect may prepend CNAMEs and drop records
            // from the tail. Count only the original RRset.
            let spelling = if label == answer
                && matches!(
                    kind,
                    13 | 19 | 20 | 50 | 52 | 53 | 55 | 63..=65 | 256 | 257 | 260
                ) {
                let hint = saved.next_if(|(i, _)| *i == ordinal);
                ordinal += 1;
                hint.map(|(_, text)| text)
            } else {
                None
            };
            // debug_print runs before client packing. Materialize missing
            // fixed fields in local storage only; cached bytes and original
            // compression offsets must remain unchanged.
            let missing = (response || label == "ADDITIONAL")
                .then(|| crate::wire::extra::missing_fields(kind, data))
                .flatten();
            let mut padded = Vec::new();
            let data = if let Some(n @ 1..) = missing {
                padded.extend_from_slice(data);
                padded.resize(data.len() + n, 0);
                padded.as_slice()
            } else {
                data
            };
            if (missing.is_some() || (!response && label == "ADDITIONAL"))
                && let Some(text) = rdata::empty_extra(kind, data)
            {
                writeln!(
                    out,
                    "{}\t{}\t{text}",
                    class_name(rr.class().to_int()),
                    type_name(kind)
                )
                .ok()?;
                continue;
            }
            if missing.is_some() && matches!(kind, 15 | 18 | 21 | 26 | 33 | 35 | 36 | 64 | 65 | 107)
            {
                write!(
                    out,
                    "{}\t{}\t",
                    class_name(rr.class().to_int()),
                    type_name(kind)
                )
                .ok()?;
                rdata::missing_name(&mut out, kind, data)?;
                out.push('\n');
                continue;
            }
            // The presentation parser requires a full ZONEMD digest
            // and payloads after nonzero length fields. A wire record
            // can end at the preceding field boundary in Go.
            // A five-byte NSEC3 additional has already acquired a zero
            // HashLength octet. That octet is not the missing salt.
            let no_salt = !response && kind == 50 && data.len() == 6 && data[4] != 0;
            if (response || label == "ADDITIONAL")
                && (no_salt
                    || kind == 63 && data.len() >= 6
                    || kind == 45 && data.len() >= 3
                    || kind == 55 && data.len() == 4
                    || matches!(kind, 50 | 51) && (missing.is_some() || data.len() == 5))
            {
                write!(
                    out,
                    "{}\t{}\t",
                    class_name(rr.class().to_int()),
                    type_name(kind)
                )
                .ok()?;
                match kind {
                    50 | 51 => {
                        write!(out, "{} {} {} ", data[0], data[1], word(data, 2)).ok()?;
                        if !no_salt && rr.rdlen() > 5 && data[4] != 0 {
                            rdata::hex(&mut out, data.get(5..5 + usize::from(data[4]))?, true);
                        } else {
                            out.push('-');
                        }
                        if kind == 50 {
                            out.push(' ');
                        }
                    }
                    55 => write!(out, "{}  ", data[1]).ok()?,
                    _ => {
                        rdata::special(&mut out, kind, data, spelling)?;
                    }
                }
                out.push('\n');
                continue;
            }
            if kind == 257 {
                write!(out, "{}\tCAA\t", class_name(rr.class().to_int())).ok()?;
                rdata::caa(&mut out, data, spelling)?;
                out.push('\n');
                continue;
            }
            let record = if padded.is_empty() {
                rr.to_record::<ZoneRecordData<_, _>>().ok()??
            } else {
                use domain::base::{Record, rdata::ParseRecordData};
                let mut input = Parser::from_ref(data);
                let value = ZoneRecordData::parse_rdata(rr.rtype(), &mut input).ok()??;
                Record::new(rr.owner(), rr.class(), rr.ttl(), value)
            };
            if crate::wire::opaque_type(kind) && matches!(record.data(), ZoneRecordData::Unknown(_))
            {
                write!(
                    out,
                    "CLASS{}\tTYPE{kind}\t\\# {} ",
                    rr.class().to_int(),
                    data.len()
                )
                .ok()?;
                rdata::hex(&mut out, data, false);
            } else {
                write!(
                    out,
                    "{}\t{}\t",
                    class_name(record.class().to_int()),
                    type_name(kind)
                )
                .ok()?;
                match record.data() {
                    // Use Go's escaping for embedded names too, including
                    // names decoded from compression pointers.
                    ZoneRecordData::Ns(v) => write!(out, "{}", absolute(v.nsdname())).ok()?,
                    ZoneRecordData::Md(v) => write!(out, "{}", absolute(v.madname())).ok()?,
                    ZoneRecordData::Mf(v) => write!(out, "{}", absolute(v.madname())).ok()?,
                    ZoneRecordData::Cname(v) => write!(out, "{}", absolute(v.cname())).ok()?,
                    ZoneRecordData::Mb(v) => write!(out, "{}", absolute(v.madname())).ok()?,
                    ZoneRecordData::Mg(v) => write!(out, "{}", absolute(v.madname())).ok()?,
                    ZoneRecordData::Mr(v) => write!(out, "{}", absolute(v.newname())).ok()?,
                    ZoneRecordData::Ptr(v) => write!(out, "{}", absolute(v.ptrdname())).ok()?,
                    ZoneRecordData::Dname(v) => write!(out, "{}", absolute(v.dname())).ok()?,
                    ZoneRecordData::Minfo(v) => {
                        write!(out, "{} {}", absolute(v.rmailbx()), absolute(v.emailbx())).ok()?
                    }
                    ZoneRecordData::Rp(v) => {
                        write!(out, "{} {}", absolute(v.mbox()), absolute(v.txt())).ok()?
                    }
                    ZoneRecordData::Mx(v) => {
                        write!(out, "{} {}", v.preference(), absolute(v.exchange())).ok()?
                    }
                    ZoneRecordData::Soa(v) => write!(
                        out,
                        "{} {} {} {} {} {} {}",
                        absolute(v.mname()),
                        absolute(v.rname()),
                        v.serial(),
                        v.refresh().as_secs(),
                        v.retry().as_secs(),
                        v.expire().as_secs(),
                        v.minimum().as_secs()
                    )
                    .ok()?,
                    ZoneRecordData::Naptr(v) => write!(
                        out,
                        "{} {} {} {} {} {}",
                        v.order(),
                        v.preference(),
                        v.flags().display_quoted(),
                        v.services().display_quoted(),
                        v.regexp().display_quoted(),
                        absolute(v.replacement())
                    )
                    .ok()?,
                    ZoneRecordData::Srv(v) => write!(
                        out,
                        "{} {} {} {}",
                        v.priority(),
                        v.weight(),
                        v.port(),
                        absolute(v.target())
                    )
                    .ok()?,
                    ZoneRecordData::Nsec(v) => {
                        write!(out, "{}", absolute(v.next_name())).ok()?;
                        rdata::bitmap(&mut out, v.types().as_slice())?;
                    }
                    ZoneRecordData::Nsec3(v) => {
                        write!(
                            out,
                            "{} {} {} {} ",
                            v.hash_algorithm(),
                            v.flags(),
                            v.iterations(),
                            v.salt()
                        )
                        .ok()?;
                        let start = out.len();
                        write!(out, "{}", v.next_owner()).ok()?;
                        if let Some(Spelling::CaseMask(mask)) = spelling {
                            for (i, flags) in mask.iter().enumerate() {
                                for bit in 0..8 {
                                    if flags & (1 << bit) != 0 {
                                        let pos = start + i * 8 + bit;
                                        if let Some(digit) = out.get_mut(pos..=pos) {
                                            digit.make_ascii_lowercase();
                                        }
                                    }
                                }
                            }
                        }
                        rdata::bitmap(&mut out, v.types().as_slice())?;
                    }
                    ZoneRecordData::Svcb(v) => rdata::binding(
                        &mut out,
                        v.priority(),
                        v.target(),
                        v.params().as_slice(),
                        spelling,
                    )?,
                    ZoneRecordData::Https(v) => rdata::binding(
                        &mut out,
                        v.priority(),
                        v.target(),
                        v.params().as_slice(),
                        spelling,
                    )?,
                    v => {
                        if !rdata::special(&mut out, kind, data, spelling)? {
                            write!(out, "{v}").ok()?;
                        }
                    }
                }
            }
            out.push('\n');
        }
    }
    if raw.is_empty() {
        return Some(out.into_bytes());
    }
    raw.extend_from_slice(out.as_bytes());
    Some(raw)
}

// Go avoids ambiguous mnemonics such as ANY, which is also a type.
fn class_name(class: u16) -> impl std::fmt::Display {
    std::fmt::from_fn(move |f| match class {
        1 => f.write_str("IN"),
        2 => f.write_str("CS"),
        3 => f.write_str("CH"),
        4 => f.write_str("HS"),
        254 => f.write_str("NONE"),
        _ => write!(f, "CLASS{class}"),
    })
}

fn type_name(kind: u16) -> impl std::fmt::Display {
    std::fmt::from_fn(move |f| match crate::wire::type_mnemonic(kind) {
        Some(name) => f.write_str(name),
        None => write!(f, "TYPE{kind}"),
    })
}

fn absolute(name: &impl domain::base::ToName) -> impl std::fmt::Display {
    std::fmt::from_fn(move |out| {
        for (index, label) in name.iter_labels().enumerate() {
            if label.is_root() {
                break;
            }
            if index != 0 {
                out.write_char('.')?;
            }
            crate::wire::write_label(out, label.as_slice())?;
        }
        out.write_char('.')
    })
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
            1 if n >= 18 => {
                let id = u64::from_be_bytes(value[6..14].try_into().ok()?);
                writeln!(
                    out,
                    "; LONG LIVED QUERIES: {} {} {} {id} {}",
                    word(value, 0),
                    word(value, 2),
                    word(value, 4),
                    records::ttl(value, 14)
                )
                .ok()?;
            }
            2 if matches!(n, 4 | 8) => {
                let key = if n == 8 { records::ttl(value, 4) } else { 0 };
                writeln!(out, "; UPDATE LEASE: {} {key}", records::ttl(value, 0)).ok()?;
            }
            4 => writeln!(out, "; ESU: {}", String::from_utf8_lossy(value)).ok()?,
            5..=7 => {
                out.push_str(match code {
                    5 => "; DNSSEC ALGORITHM UNDERSTOOD: ",
                    6 => "; DS HASH UNDERSTOOD: ",
                    _ => "; NSEC3 HASH UNDERSTOOD: ",
                });
                for &id in value {
                    match algorithm(code, id) {
                        Some(name) => write!(out, " {name}"),
                        None => write!(out, " {id}"),
                    }
                    .ok()?;
                }
                out.push('\n');
            }
            8 if n >= 4 => {
                let data = &value[4..];
                let mut addr = [0u8; 16];
                let len = data.len().min(16);
                addr[..len].copy_from_slice(&data[..len]);
                out.push_str("; SUBNET: ");
                if word(value, 0) == 2 {
                    let ip = std::net::Ipv6Addr::from(addr);
                    match ip.to_ipv4_mapped() {
                        Some(v4) => write!(out, "{v4}"),
                        None => write!(out, "[{ip}]"),
                    }
                    .ok()?;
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
            9 if n == 0 => out.push_str("; EXPIRE: \n"),
            9 if n >= 4 => writeln!(out, "; EXPIRE: {}", records::ttl(value, 0)).ok()?,
            11 if matches!(n, 0 | 2) => {
                let timeout = if n == 0 { 0 } else { word(value, 0) };
                out.push_str("; KEEPALIVE: use tcp keep-alive, timeout ");
                if timeout == 0 {
                    out.push_str("omitted\n");
                } else {
                    // Go multiplies the uint16 value before formatting it.
                    writeln!(out, "{}ms", timeout.wrapping_mul(100)).ok()?;
                }
            }
            15 if n >= 2 => {
                let id = word(value, 0);
                write!(out, "; EDE: {id}").ok()?;
                if let Some(name) = EXTENDED_ERRORS.get(usize::from(id)) {
                    write!(out, " ({name})").ok()?;
                }
                writeln!(out, ": ({})", String::from_utf8_lossy(&value[2..])).ok()?;
            }
            18 => {
                let name = domain::base::Name::from_octets(value).ok()?;
                writeln!(out, "; REPORT-CHANNEL: {}", absolute(&name)).ok()?;
            }
            19 if n >= 2 => writeln!(
                out,
                "; ZONEVERSION: {}",
                String::from_utf8_lossy(&value[2..])
            )
            .ok()?,
            _ => {
                match code {
                    10 => out.push_str("; COOKIE: "),
                    12 => out.push_str("; PADDING: "),
                    3 => out.push_str("; NSID: "),
                    _ => write!(out, "; LOCAL OPT: {code}:0x").ok()?,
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

// miekg/dns renders these RFC 6975 option values by name, preserving
// unknown IDs as decimal numbers and the original order.
fn algorithm(code: u16, id: u8) -> Option<&'static str> {
    if code == 5 {
        records::ALGORITHMS
            .iter()
            .find_map(|&(value, name)| (value == id).then_some(name))
    } else {
        Some(match id {
            1 => "SHA1",
            2 => "SHA256",
            3 => "GOST94",
            4 => "SHA384",
            5 => "SHA512",
            _ => return None,
        })
    }
}

const EXTENDED_ERRORS: [&str; 31] = [
    "Other",
    "Unsupported DNSKEY Algorithm",
    "Unsupported DS Digest Type",
    "Stale Answer",
    "Forged Answer",
    "DNSSEC Indeterminate",
    "DNSSEC Bogus",
    "Signature Expired",
    "Signature Not Yet Valid",
    "DNSKEY Missing",
    "RRSIGs Missing",
    "No Zone Key Bit Set",
    "NSEC Missing",
    "Cached Error",
    "Not Ready",
    "Blocked",
    "Censored",
    "Filtered",
    "Prohibited",
    "Stale NXDOMAIN Answer",
    "Not Authoritative",
    "Not Supported",
    "No Reachable Authority",
    "Network Error",
    "Invalid Data",
    "Signature Expired Before Valid",
    "Too Early",
    "Unsupported NSEC3 Iterations Value",
    "Unable To Conform To Policy",
    "Synthesized",
    "Invalid Query Type",
];

#[test]
fn null_octets_end_at_rdlength() {
    let mut wire = b"\0\x01\x81\x80\0\x01\0\x02\0\0\0\0\x04test\0\0\x0a\0\x01".to_vec();
    wire.extend_from_slice(b"\xc0\x0c\0\x0a\0\x01\0\0\0\x0c\0\x03a\n\xff");
    wire.extend_from_slice(b"\xc0\x0c\0\x01\0\x01\0\0\0\x0c\0\x04\xc0\0\x02\x01");
    let dump = message(&wire, 1, None).unwrap();
    assert!(dump.ends_with(b";test.\t12\tIN\tNULL\ta\n\xff\ntest.\t12\tIN\tA\t192.0.2.1\n"));
    wire.pop();
    assert!(message(&wire, 1, None).is_none());
}

#[test]
fn truncated_redirect_keeps_original_rrset_indices() {
    use crate::{redirect, wire::Query};
    let raw = b"\0\x01\x01\0\0\x01\0\0\0\0\0\x01\x04from\x04test\0\0\x35\0\x01\0\0\x29\x04\xd0\0\0\0\0\0\0";
    let q = Query::parse(raw).unwrap();
    let target = q.renamed(b"\x01x\0").unwrap();
    let rr = [192, 12, 0, 53, 0, 1, 0, 0, 0, 30, 0, 4, 3, 1, 1, 0xaa];
    let mut records = rr.repeat(4093);
    records[31] = 0xbb;
    *records.last_mut().unwrap() = 0xcc;
    let packet = target.records(4093, &records);
    let restored = redirect::restore(&packet, &q, &target, None).unwrap();
    assert!((3..4094).contains(&word(&restored, 6)));
    let spellings = vec![
        (0, Spelling::CaseMask(Box::new([1]))),
        (1, Spelling::CaseMask(Box::new([2]))),
        (4092, Spelling::CaseMask(Box::new([1]))),
    ];
    let text = String::from_utf8(message(&restored, 1, Some(&spellings)).unwrap()).unwrap();
    let mut certs = text
        .lines()
        .filter_map(|l| l.split_once("\tSMIMEA\t").map(|(_, v)| v));
    assert_eq!(certs.next(), Some("3 1 1 Aa"));
    assert_eq!(certs.next(), Some("3 1 1 bB"));
    assert!(certs.all(|v| v == "3 1 1 aa"));
}
