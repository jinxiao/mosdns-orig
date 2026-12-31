//! Walk validated responses without expanding compressed owner names. Offsets
//! remain valid when actions change TTLs, since they never change record sizes.
use crate::wire::word;
use anyhow::Result;

pub(crate) fn after_name(data: &[u8], mut p: usize) -> Option<usize> {
    loop {
        match *data.get(p)? {
            0 => return Some(p + 1),
            n @ 1..=63 => p += 1 + n as usize,
            192..=255 => return Some(p + 2),
            _ => return None,
        }
    }
}

struct Record {
    kind: u16,
    class: u16,
    ttl: usize,
}

struct Cursor {
    pos: usize,
    remaining: usize,
}

impl Cursor {
    fn new(b: &[u8], answers_only: bool) -> Option<Self> {
        let pos = after_name(b, 12)? + 4;
        let mut remaining = word(b, 6) as usize;
        if !answers_only {
            remaining += word(b, 8) as usize + word(b, 10) as usize;
        }
        Some(Self { pos, remaining })
    }

    fn next(&mut self, b: &[u8]) -> Option<Record> {
        self.remaining = self.remaining.checked_sub(1)?;
        let p = after_name(b, self.pos)?;
        let head = b.get(p..p + 10)?;
        self.pos = p + 10 + word(head, 8) as usize;
        (self.pos <= b.len()).then(|| Record {
            kind: word(head, 0),
            class: word(head, 2),
            ttl: p + 4,
        })
    }
}

// Go estimates decoded lengths from padded base64 text. This changes
// the UDP cutoff by up to two bytes without changing the payload.
fn base64_padding(size: usize) -> usize {
    size.div_ceil(3) * 3 - size
}

// IPSECKEY uses len(GatewayHost)+1 rather than domainNameLen.
// Count the escapes in the absolute presentation name. A literal root
// has one presentation character plus the extra byte charged by Go.
fn gateway_size(data: &[u8], start: usize) -> Option<(usize, usize)> {
    let mut pos = start;
    let mut extra = 0;
    loop {
        let len = usize::from(*data.get(pos)?);
        pos += 1;
        if len == 0 {
            return Some((pos, extra + usize::from(pos == start + 1)));
        }
        if len > 63 {
            return None;
        }
        for b in data.get(pos..pos + len)? {
            extra += match b {
                b'.' | b' ' | b'\'' | b'@' | b';' | b'(' | b')' | b'"' | b'\\' => 1,
                32..=126 => 0,
                _ => 3,
            };
        }
        pos += len;
    }
}

// Estimate the space beyond the wire length charged by Go. Character
// strings use their escaped spelling. NAPTR's final name isn't a string.
pub(crate) fn rdata_overhead(kind: u16, data: &[u8]) -> usize {
    let (mut fields, count) = match kind {
        13 | 16 | 19 | 20 | 27 | 56 | 99 | 100 | 258 | 261 => (data, usize::MAX),
        // SIG and RRSIG carry an uncompressed signer before the signature.
        24 | 46 => {
            return after_name(data, 18)
                .map_or(0, |end| base64_padding(data.len().saturating_sub(end)));
        }
        25 | 48 | 57 | 60 => return base64_padding(data.len().saturating_sub(4)),
        37 => return base64_padding(data.len().saturating_sub(5)),
        45 if data.len() > 3 => {
            let (end, extra) = match data[1] {
                1 => (7, 0),
                2 => (19, 0),
                3 => gateway_size(data, 3).unwrap_or((data.len(), 0)),
                _ => (3, 0),
            };
            return extra + base64_padding(data.len().saturating_sub(end));
        }
        260 if data.len() > 2 && data[1] == 3 => {
            return gateway_size(data, 2).map_or(0, |(_, extra)| extra);
        }
        49 | 61 => return base64_padding(data.len()),
        // HIP includes the public key length but may end at the header.
        55 if data.len() > 4 => return base64_padding(usize::from(word(data, 2))),
        35 if data.len() >= 4 => (&data[4..], 3),
        // CAA tags use unpackString. The value is an octet string and
        // does not expand when read from a DNS message.
        257 if data.len() >= 2 => (&data[1..], 1),
        _ => return 0,
    };
    let mut extra = usize::from(
        kind == 20
            && data
                .first()
                .is_some_and(|&n| usize::from(n) + 1 == data.len()),
    );
    for _ in 0..count {
        let Some((&len, rest)) = fields.split_first() else {
            break;
        };
        let Some((text, rest)) = rest.split_at_checked(usize::from(len)) else {
            break;
        };
        // At most 255 octets, each adding at most three bytes. A u16
        // sum lets the compiler count several characters per instruction.
        let escaped = text
            .iter()
            .map(|&b| {
                let control = !(32..=126).contains(&b);
                3 * u16::from(control) + u16::from(matches!(b, b'"' | b'\\'))
            })
            .sum::<u16>();
        extra += usize::from(escaped);
        fields = rest;
    }
    extra
}

// Go's packOctetString checks the original byte count before decoding
// escapes. Run on the retained records for replies and the full snapshot
// for cache exports. Local text sources fit the zone parser's 255 octets.
pub(crate) fn oversized_octets(data: &[u8]) -> bool {
    // Header, root question, root RR header, flags and empty CAA tag.
    if data.len() <= 12 + 5 + 11 + 2 + 1025 {
        return false;
    }
    let Some(mut cursor) = Cursor::new(data, false) else {
        return false;
    };
    while let Some(rr) = cursor.next(data) {
        let body = &data[rr.ttl + 6..cursor.pos];
        let prefix = match rr.kind {
            256 => 4,
            257 if body.len() >= 2 => 2 + usize::from(body[1]),
            _ => continue,
        };
        if body.len() > prefix + 1025 {
            return true;
        }
    }
    false
}

// Each arbitrary RRset has one type. The only records added ahead
// of it are aliases, and truncation can only remove a suffix.
pub(crate) fn oversized_string(
    spellings: Option<&crate::zone::Spellings>,
) -> Option<(u16, &'static str)> {
    spellings?.iter().find_map(|(i, spelling)| {
        let len = match spelling {
            crate::zone::Spelling::X25 {
                address,
                oversized: true,
            } => address.len(),
            crate::zone::Spelling::OversizedPair {
                second,
                second_extra,
                ..
            } => second.len() + second_extra,
            _ => return None,
        };
        // miekg/dns checks its source buffer before the decoded length.
        let reason = if len > 1025 {
            "dns: buffer size too small"
        } else {
            "dns: string exceeded 255 bytes in txt"
        };
        Some((*i, reason))
    })
}

pub(crate) fn retained_string(data: &[u8], mut ordinal: u16) -> bool {
    let Some(mut cursor) = Cursor::new(data, true) else {
        return true;
    };
    while cursor.remaining != 0 {
        let Some(rr) = cursor.next(data) else {
            return true;
        };
        if matches!(rr.kind, 13 | 19 | 20) {
            if ordinal == 0 {
                return true;
            }
            ordinal -= 1;
        }
    }
    false
}

// The native writer and Hickory only emit backward compression pointers.
// Keep a prefix of complete records and the final response OPT, if present.
pub fn truncate(
    data: &mut Vec<u8>,
    limit: usize,
    edns: bool,
    spellings: Option<&crate::zone::Spellings>,
) -> Option<()> {
    let mut cursor = Cursor::new(data, false)?;
    let opt_len = if edns { 11 } else { 0 };
    let end = data.len().checked_sub(opt_len)?;
    if edns && data.get(end..end + 3)? != [0, 0, 41] {
        return None;
    }
    let mut keep = cursor.pos;
    let mut extra = 0;
    let mut saved = spellings.into_iter().flatten().peekable();
    let mut ordinal = 0;
    let mut counts = [0u16; 3];
    'records: for (idx, n) in counts.iter_mut().enumerate() {
        for _ in 0..word(data, 6 + idx * 2) {
            let rr = cursor.next(data)?;
            if rr.kind == 41 || cursor.pos + opt_len + extra > limit {
                break 'records;
            }
            // A redirect may prepend CNAMEs to a local RRset.
            let spelling = if idx == 0 && rr.kind != 5 {
                let hint = saved.next_if(|(i, _)| *i == ordinal);
                ordinal += 1;
                hint
            } else {
                None
            };
            extra += match spelling {
                Some((_, crate::zone::Spelling::StringOverhead(n))) => *n,
                Some((_, crate::zone::Spelling::LocalCaa { tag, value })) if rr.kind == 257 => {
                    (2 + tag.len() + value.len()).saturating_sub(cursor.pos - (rr.ttl + 6))
                }
                Some((
                    _,
                    crate::zone::Spelling::OversizedPair {
                        second,
                        first_extra,
                        second_extra,
                    },
                )) if matches!(rr.kind, 13 | 20) => first_extra + second.len() + second_extra,
                Some((_, crate::zone::Spelling::X25 { address, .. })) if rr.kind == 19 => {
                    (1 + address.len()).saturating_sub(cursor.pos - (rr.ttl + 6))
                }
                Some((_, crate::zone::Spelling::Uri(target))) if rr.kind == 256 => {
                    (4 + target.len()).saturating_sub(cursor.pos - (rr.ttl + 6))
                }
                _ => rdata_overhead(rr.kind, &data[rr.ttl + 6..cursor.pos]),
            };
            if cursor.pos + opt_len + extra > limit {
                break 'records;
            }
            *n += 1;
            keep = cursor.pos;
        }
    }
    if keep == end {
        return Some(());
    }
    if edns {
        data.copy_within(end.., keep);
        counts[2] += 1;
    }
    data.truncate(keep + opt_len);
    for (dst, n) in data[6..12].as_chunks_mut::<2>().0.iter_mut().zip(counts) {
        dst.copy_from_slice(&n.to_be_bytes());
    }
    data[2] |= 2;
    Some(())
}

pub fn has_answer(data: &[u8], kind: u16, class: u16) -> bool {
    matches_answer(data, |r| r.kind == kind && r.class == class)
}

pub fn has_type(data: &[u8], kind: u16) -> bool {
    matches_answer(data, |r| r.kind == kind)
}

fn matches_answer(data: &[u8], matches: impl Fn(&Record) -> bool) -> bool {
    let Some(mut c) = Cursor::new(data, true) else {
        return false;
    };
    while let Some(r) = c.next(data) {
        if matches(&r) {
            return true;
        }
    }
    false
}

impl Cursor {
    fn address(&mut self, data: &[u8]) -> Option<(std::net::IpAddr, usize)> {
        while let Some(record) = self.next(data) {
            let rdata = &data[record.ttl + 6..self.pos];
            let ip = match (record.kind, rdata.len()) {
                (1, 4) => std::net::IpAddr::from(<[u8; 4]>::try_from(rdata).unwrap()),
                (28, 16) => std::net::IpAddr::from(<[u8; 16]>::try_from(rdata).unwrap()),
                _ => continue,
            };
            return Some((ip, record.ttl));
        }
        None
    }
}

pub fn any_ip(data: &[u8], mut accept: impl FnMut(std::net::IpAddr) -> bool) -> bool {
    let Some(mut cursor) = Cursor::new(data, true) else {
        return false;
    };
    while let Some((ip, _)) = cursor.address(data) {
        if accept(ip) {
            return true;
        }
    }
    false
}

fn cname_target<'b>(
    data: &[u8],
    start: usize,
    end: usize,
    buf: &'b mut [u8; 255],
) -> Option<std::borrow::Cow<'b, str>> {
    let mut pos = start;
    let mut wire_len = 0usize;
    let mut pointers = 0usize;
    let mut consumed_end = None;
    let mut used = 0usize;
    let mut escaped: Option<String> = None;
    loop {
        match *data.get(pos)? {
            0 => {
                if consumed_end.unwrap_or(pos + 1) != end {
                    return None;
                }
                return Some(match escaped {
                    Some(s) => std::borrow::Cow::Owned(s),
                    None => std::borrow::Cow::Borrowed(std::str::from_utf8(&buf[..used]).ok()?),
                });
            }
            n @ 1..=63 => {
                let len = usize::from(n);
                let next = pos + 1 + len;
                let label = data.get(pos + 1..next)?;
                wire_len += 1 + len;
                if wire_len >= 255 {
                    return None;
                }
                if let Some(out) = &mut escaped {
                    crate::wire::push_label(out, label);
                } else if label
                    .iter()
                    .any(|&b| !b.is_ascii_graphic() || crate::wire::special(b))
                {
                    let mut out = String::with_capacity(used + len + 8);
                    if used != 0 {
                        out.push_str(std::str::from_utf8(&buf[..used]).ok()?);
                    }
                    crate::wire::push_label(&mut out, label);
                    escaped = Some(out);
                } else {
                    if used != 0 {
                        buf[used] = b'.';
                        used += 1;
                    }
                    buf[used..used + len].copy_from_slice(label);
                    buf[used..used + len].make_ascii_lowercase();
                    used += len;
                }
                pos = next;
            }
            b @ 192..=255 => {
                let low = *data.get(pos + 1)?;
                pointers += 1;
                if pointers > 126 {
                    return None;
                }
                consumed_end.get_or_insert(pos + 2);
                pos = usize::from(u16::from_be_bytes([b & 63, low]));
            }
            _ => return None,
        }
    }
}

pub fn any_cname(
    data: &[u8],
    aliases: &crate::redirect::Aliases,
    mut accept: impl FnMut(&str) -> bool,
) -> bool {
    if data.len() < 12 || word(data, 6) == 0 {
        return false;
    }
    let Some(mut cursor) = Cursor::new(data, true) else {
        return false;
    };
    let mut buf = [0u8; 255];
    let mut index = 0usize;
    while let Some(record) = cursor.next(data) {
        let i = index;
        index += 1;
        if record.kind != 5 {
            continue;
        }
        if let Some(text) = aliases.get(i) {
            if accept(text) {
                return true;
            }
            continue;
        }
        let Some(target) = cname_target(data, record.ttl + 6, cursor.pos, &mut buf) else {
            return false;
        };
        if accept(target.as_ref()) {
            return true;
        }
    }
    false
}

pub fn visit_addresses(data: &mut [u8], mut visit: impl FnMut(std::net::IpAddr, &mut u32)) {
    let Some(mut cursor) = Cursor::new(data, true) else {
        return;
    };
    while let Some((ip, pos)) = cursor.address(data) {
        let mut value = ttl(data, pos);
        visit(ip, &mut value);
        data[pos..pos + 4].copy_from_slice(&value.to_be_bytes());
    }
}

pub fn rcode(data: &[u8]) -> u16 {
    let low = u16::from(data[3] & 15);
    if word(data, 10) != 0
        && let Some(mut c) = Cursor::new(data, false)
    {
        while let Some(r) = c.next(data) {
            if r.kind == 41 {
                return low | (u16::from(data[r.ttl]) << 4);
            }
        }
    }
    low
}

// Read the original option stream to retain ordering, duplicate codes and
// unknown option payloads when explicitly requested by a rule.
pub fn options(data: &[u8]) -> Option<std::ops::Range<usize>> {
    let mut cursor = Cursor::new(data, false)?;
    while let Some(r) = cursor.next(data) {
        if r.kind == 41 && cursor.remaining < usize::from(word(data, 10)) {
            return Some(r.ttl + 6..cursor.pos);
        }
    }
    None
}

// Cacheable DNS messages fit in 16 bits. Keep the common case on the
// stack while validating a response before committing it to the cache.
pub type Offsets = smallvec::SmallVec<[u16; 8]>;

pub fn offsets(b: &[u8]) -> Option<(Offsets, bool)> {
    let mut opt = false;
    let mut cursor = Cursor::new(b, false)?;
    let mut result = Offsets::new();
    while cursor.remaining > 0 {
        let record = cursor.next(b)?;
        if record.kind != 41 {
            result.push(u16::try_from(record.ttl).ok()?);
        } else {
            if b[record.ttl] != 0
                || cursor.remaining != 0
                || word(b, 10) == 0
                || cursor.pos != record.ttl + 6
                || record.ttl < 5
                || b[record.ttl - 5] != 0
            {
                return None;
            }
            opt = true;
        }
    }
    (cursor.pos == b.len()).then_some((result, opt))
}

pub fn ttl(wire: &[u8], i: usize) -> u32 {
    u32::from_be_bytes(wire[i..i + 4].try_into().unwrap())
}

#[derive(Clone, Copy)]
pub struct Ttl {
    min: u32,
    max: u32,
}

impl Ttl {
    pub fn parse(s: &str) -> Result<Self> {
        // Go uses ParseUint, which does not accept a leading plus.
        anyhow::ensure!(!s.contains('+'), "invalid unsigned TTL");
        let (low, high) = s.split_once('-').unwrap_or((s, s));
        Ok(Self {
            min: low.parse()?,
            max: high.parse()?,
        })
    }

    pub fn apply(self, wire: &mut [u8]) {
        let Some(mut cursor) = Cursor::new(wire, false) else {
            return;
        };
        while let Some(r) = cursor.next(wire) {
            if r.kind == 41 {
                continue;
            }
            let mut value = ttl(wire, r.ttl).max(self.min);
            if self.max > 0 {
                value = value.min(self.max);
            }
            wire[r.ttl..r.ttl + 4].copy_from_slice(&value.to_be_bytes());
        }
    }
}

// Keep the same mnemonic as miekg/dns for shared codes (16 is BADSIG).
pub fn rcode_text(code: u16) -> std::borrow::Cow<'static, str> {
    std::borrow::Cow::Borrowed(match code {
        0 => "NOERROR",
        1 => "FORMERR",
        2 => "SERVFAIL",
        3 => "NXDOMAIN",
        4 => "NOTIMP",
        5 => "REFUSED",
        6 => "YXDOMAIN",
        7 => "YXRRSET",
        8 => "NXRRSET",
        9 => "NOTAUTH",
        10 => "NOTZONE",
        11 => "DSOTYPENI",
        16 => "BADSIG",
        17 => "BADKEY",
        18 => "BADTIME",
        19 => "BADMODE",
        20 => "BADNAME",
        21 => "BADALG",
        22 => "BADTRUNC",
        23 => "BADCOOKIE",
        _ => return std::borrow::Cow::Owned(code.to_string()),
    })
}

pub const ALGORITHMS: &[(u8, &str)] = &[
    (1, "RSAMD5"),
    (2, "DH"),
    (3, "DSA"),
    (5, "RSASHA1"),
    (6, "DSA-NSEC3-SHA1"),
    (7, "RSASHA1-NSEC3-SHA1"),
    (8, "RSASHA256"),
    (10, "RSASHA512"),
    (12, "ECC-GOST"),
    (13, "ECDSAP256SHA256"),
    (14, "ECDSAP384SHA384"),
    (15, "ED25519"),
    (16, "ED448"),
    (252, "INDIRECT"),
    (253, "PRIVATEDNS"),
    (254, "PRIVATEOID"),
];

pub const CERT_TYPES: &[(u16, &str)] = &[
    (1, "PKIX"),
    (2, "SPKI"),
    (3, "PGP"),
    (4, "IPIX"),
    (5, "ISPKI"),
    (6, "IPGP"),
    (7, "ACPKIX"),
    (8, "IACPKIX"),
    (253, "URI"),
    (254, "OID"),
];

#[test]
fn string_budget_matches_bytewise_count() {
    for start in 0..=u8::MAX {
        let mut data = vec![0];
        let mut expected = 0;
        for n in 0..=u8::MAX {
            data[0] = n;
            assert_eq!(rdata_overhead(16, &data), expected);
            let byte = start.wrapping_add(n);
            data.push(byte);
            expected += match byte {
                b'"' | b'\\' => 1,
                32..=126 => 0,
                _ => 3,
            };
        }
    }
    let mut segment = vec![255];
    segment.extend([0; 255]);
    assert_eq!(rdata_overhead(16, &segment.repeat(255)), 255 * 255 * 3);
}
