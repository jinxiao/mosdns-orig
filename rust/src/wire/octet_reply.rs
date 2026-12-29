//! Go's final packer supplies an omitted ISDN subaddress. Its legacy CAA
//! value escaping is opt-in because it changes certificate policy text.
use super::extra::{compact_bitmap, type_bitmap};
use super::{Query, escaped_octets, word};
use std::{borrow::Cow, sync::LazyLock};

pub(super) static GO_CAA: LazyLock<bool> =
    LazyLock::new(|| std::env::var_os("MOSDNS_GO_CAA").is_some_and(|v| v == "1"));

// Cache entries carry the original DO bit in the key, without an OPT.
// A snapshot must fit with its optional ECS record and remain readable.
pub(crate) fn pack_snapshot(
    data: &[u8],
    spellings: Option<&crate::zone::Spellings>,
    dnssec: bool,
    limit: usize,
) -> Option<Vec<u8>> {
    if data.len() < 17 || word(data, 4) != 1 {
        return None;
    }
    let start = crate::records::after_name(data, 12)? + 4;
    let packed = pack_ordinary(
        data,
        start,
        &[],
        Destination::Snapshot { dnssec },
        spellings,
    )?;
    if packed.len() > limit {
        return None;
    }
    let parsed = super::decode_message(&packed).ok()?;
    super::valid_response_records(&parsed).then_some(packed)
}

// miekg/dns budgets a byte per absent domain, two per empty
// type bitmap and two more for NSEC3 salt/hash.
fn missing_overhead(kind: u16, body: &[u8]) -> usize {
    match kind {
        2..=5 | 7..=9 | 12 | 15 | 18 | 21 | 23 | 33 | 35 | 36 | 39 | 64 | 65 | 107 => 1,
        6 | 14 | 17 | 26 | 58 | 62 => 2,
        30 | 47 => 3,
        // Go reserves a gateway even when the wire record ends just
        // before it. The high discovery bit is part of AMTRELAY's type.
        45 | 260 => match body.get(1) {
            Some(1) => 4,
            Some(2) => 16,
            Some(3) => 1,
            _ => 0,
        },
        // Go budgets the unpadded base32hex text of the next owner
        // instead of the binary length. Both length octets cost an
        // additional byte and an empty type bitmap costs another two.
        50 => {
            let (next, bitmap) = super::extra::nsec3_tail(body).unwrap_or_default();
            2 + (next.len() * 8).div_ceil(5) - next.len() + 2 * usize::from(bitmap.is_empty())
        }
        _ => 0,
    }
}

impl Query<'_> {
    // Inspect the actual answer types, not just the question. In
    // particular, an A or AAAA answer can precede a short SOA. Keep
    // ordinary address sets and single, complete answers on the fast path.
    pub(super) fn may_need_defaults(&self, data: &[u8]) -> bool {
        if word(data, 8) != 0 || word(data, 10) > u16::from(self.edns) {
            return true;
        }
        let count = usize::from(word(data, 6));
        if count == 0 {
            return false;
        }
        let Some(head) = data.get(self.end..self.end + 12) else {
            return true;
        };
        if head[..2] != [192, 12] {
            return true;
        }
        let kind = word(head, 2);
        if count == 1 {
            let size = usize::from(word(head, 10));
            return size <= 2
                || matches!(kind, 13 | 20 | 27 | 30 | 33 | 35 | 45 | 47 | 50 | 62 | 256)
                || super::extra::fixed_padding(kind, size).is_some();
        }
        let stride = match kind {
            1 => 16,
            28 => 28,
            _ => return true,
        };
        let end = self.end + count * stride;
        data.len() != end + usize::from(self.edns) * 11
            || data[self.end..end]
                .chunks_exact(stride)
                .any(|rr| rr[..4] != head[..4] || usize::from(word(rr, 10)) != stride - 12)
    }

    // Go emits zero-valued fixed fields for empty RDATA. Keep original
    // bytes for cache reads and redirects: the padded form may still lack
    // a mandatory name (MX or SOA). Validate the whole answer even when
    // only a prefix fits. No retained name can depend on moved offsets.
    #[cold]
    pub(super) fn pack_defaults(
        &self,
        data: &[u8],
        limit: usize,
        spellings: Option<&crate::zone::Spellings>,
    ) -> Option<Vec<u8>> {
        // All opcodes use the same field writer. TC describes the
        // original response, not a partial field in a retained RR.
        if data[2] & 0x78 != self.raw[2] & 0x78 || !self.matches_question(data) {
            return None;
        }
        // DO asks for DNSSEC data. It does not authenticate an unsigned
        // answer. Preserve the flag and still check every RR for signatures.
        let mut opt = *b"\0\0\x29\x04\xb0\0\0\0\0\0\0";
        let tail = if self.edns {
            // The high eight bits of RCODE belong to the reply, not the
            // request. Require a normalized, empty OPT in every other field.
            opt[5] = *data.get(data.len().checked_sub(6)?)?;
            opt[7] = if self.dnssec { 0x80 } else { 0 };
            opt.as_slice()
        } else {
            &[]
        };
        let destination = if self.limit == usize::from(u16::MAX) {
            Destination::Stream(limit)
        } else {
            Destination::Udp(limit)
        };
        pack_ordinary(data, self.end, tail, destination, spellings)
    }
}

enum Destination {
    Udp(usize),
    Stream(usize),
    Snapshot { dnssec: bool },
}

#[cold]
fn pack_ordinary(
    data: &[u8],
    start: usize,
    tail: &[u8],
    destination: Destination,
    spellings: Option<&crate::zone::Spellings>,
) -> Option<Vec<u8>> {
    let limit = match destination {
        Destination::Udp(n) | Destination::Stream(n) => n,
        Destination::Snapshot { .. } => usize::from(u16::MAX),
    };
    let udp = matches!(destination, Destination::Udp(_));
    let ordinary =
        |code| code != 46 && (super::extra::empty_len(code).is_some() || super::opaque_type(code));
    let answers = usize::from(word(data, 6));
    let authority = usize::from(word(data, 8));
    let additional = usize::from(word(data, 10)).checked_sub(usize::from(!tail.is_empty()))?;
    let count = answers + authority + additional;
    let qtype = word(data.get(..start)?, start - 4);
    if !ordinary(qtype)
        || count == 0
        || word(data, 2) & 0x8020 != 0x8000
        || (spellings.is_some() && qtype != 256)
    {
        return None;
    }
    let dnssec = match destination {
        Destination::Snapshot { dnssec } => dnssec,
        _ => tail.get(7).is_some_and(|flags| flags & 0x80 != 0),
    };
    let mut budget = limit.checked_sub(start + tail.len())?;
    let mut pos = start;
    let mut keep = 0;
    let mut edits = Vec::new();
    let mut special = false;
    let mut saved = spellings.into_iter().flatten().peekable();
    let mut ordinal = 0;
    for i in 0..count {
        let start = pos;
        let fields = crate::records::after_name(data, pos)?;
        let head = data.get(fields..fields + 10)?;
        let code = word(head, 0);
        // Even a signature beyond the truncation point excludes
        // the whole packet. RFC 3597 fields stay opaque.
        if !ordinary(code) {
            return None;
        }
        let offset = fields + 10;
        pos = offset + usize::from(word(head, 8));
        let original = data.get(offset..pos)?;
        // A redirect prepends CNAMEs before the original RRset.
        let local = if i < answers && code != 5 {
            let spelling = saved.next_if(|(n, _)| *n == ordinal);
            ordinal += 1;
            spelling
        } else {
            None
        };
        let has_bitmap = match code {
            30 | 47 => !original.is_empty(),
            50 | 62 => original.len() >= 6,
            _ => false,
        };
        let compact = if has_bitmap {
            compact_bitmap(original, type_bitmap(code, original)?)?
        } else {
            Cow::Borrowed(original)
        };
        let body = compact.as_ref();
        let missing = super::extra::missing_fields(code, body);
        // The empty SOA's 20 default bytes cannot be unpacked as two
        // names followed by five integers. Retain its readable wire form.
        let mut padding = if matches!(destination, Destination::Snapshot { .. })
            && code == 6
            && body.is_empty()
        {
            0
        } else {
            missing.unwrap_or(0)
        };
        let isdn = code == 20 && !body.is_empty();
        if isdn {
            if !super::extra::strings(20, body) {
                return None;
            }
            padding = usize::from(usize::from(body[0]) + 1 == body.len());
        }
        let mut cost = offset - start + body.len();
        // rdata_overhead already includes an absent ISDN length.
        if !udp || !isdn {
            cost += padding;
        }
        if udp {
            cost += crate::records::rdata_overhead(code, body);
            let extra = if missing.is_some() || code == 50 {
                missing_overhead(code, body)
            } else if has_bitmap && type_bitmap(code, body)?.is_empty() {
                // An empty bitmap without an omitted domain.
                2
            } else {
                0
            };
            cost += extra;
            special |= extra != 0;
        }
        // The wire URI target is serialized once, AFTER charging the
        // original length against the UDP limit. Local text was decoded
        // already, and is budgeted according to its source spelling.
        let target = if code == 256 && body.len() >= 4 {
            if let Some((_, crate::zone::Spelling::Uri(source))) = local {
                if udp {
                    cost += source.len().saturating_sub(body.len() - 4);
                }
                None
            } else if !dnssec && body[4..].contains(&b'\\') {
                Some(&body[4..])
            } else {
                None
            }
        } else {
            None
        };
        let rewrite = padding != 0 || matches!(compact, Cow::Owned(_)) || target.is_some();
        if i == keep && cost <= budget {
            budget -= cost;
            keep += 1;
            if let Some(raw) = target {
                if raw.len() > 1025 {
                    return None;
                }
                let mut bytes = body[..4].to_vec();
                bytes.extend(escaped_octets(raw).map(|(byte, _)| byte));
                edits.push((i, bytes));
            } else if rewrite {
                let mut bytes = compact.into_owned();
                bytes.resize(bytes.len() + padding, 0);
                edits.push((i, bytes));
            }
        }
        special |= rewrite;
    }
    if data.get(pos..)? != tail
        || (keep < count && !udp)
        || (edits.is_empty() && (keep == count || !special))
    {
        return None;
    }

    // The original is the validated output of our own writer. Re-emit
    // all names if an earlier RDATA grows: pointers in later owners and
    // in complete RRs (e.g. MX exchanges) may need new offsets.
    use hickory_proto::rr::{RData, rdata::NULL};
    let mut parts = super::decode_message(data).ok()?.into_parts();
    if !parts.sig0.is_empty()
        || parts.answers.len() != answers
        || parts.name_servers.len() != authority
        || parts.additionals.len() != additional
    {
        return None;
    }
    // Go consumes a single prefix across Answer, Authority and
    // Additional, reserving the final OPT separately.
    let mut kept = keep;
    let mut sections = [
        &mut parts.answers,
        &mut parts.name_servers,
        &mut parts.additionals,
    ];
    let lengths = sections.each_mut().map(|section| {
        section.truncate(kept);
        kept -= section.len();
        section.len()
    });
    if keep < count {
        parts.header.set_truncated(true);
    }
    for (i, bytes) in edits {
        let rr = if i < answers {
            sections[0].get_mut(i)?
        } else if i < answers + authority {
            sections[1].get_mut(i - answers)?
        } else {
            sections[2].get_mut(i - answers - authority)?
        };
        rr.set_data(RData::Unknown {
            code: rr.record_type(),
            rdata: NULL::with(bytes),
        });
    }
    let packed = super::encode_reply(&mut parts.into(), data).ok()?;
    (packed.len() <= limit
        && usize::from(word(&packed, 6)) == lengths[0]
        && usize::from(word(&packed, 8)) == lengths[1]
        && usize::from(word(&packed, 10)) == lengths[2] + usize::from(!tail.is_empty())
        && packed.ends_with(tail))
    .then_some(packed)
}

impl Query<'_> {
    // Only rewrite complete unsigned IN RRsets with owners pointing at the
    // question. Later records cannot depend on offsets in an earlier RDATA.
    // Failure anywhere, including a mixed or signed answer, keeps all bytes.
    #[cold]
    pub(super) fn pack_caa(
        &self,
        data: &[u8],
        limit: usize,
        spellings: Option<&crate::zone::Spellings>,
    ) -> Option<Vec<u8>> {
        let kind = self.qtype();
        if self.dnssec
            || self.qclass() != 1
            || word(data, 2) & 0x7a2f != 0
            || word(data, 8) != 0
            || word(data, 10) != u16::from(self.edns)
            || kind != 257
            || !data.contains(&b'\\')
        {
            return None;
        }
        let owner = &[192, 12][..];
        let mut pos = self.end;
        let mut out = Vec::new();
        let mut copied = 0;
        let mut saved = spellings.into_iter().flatten().peekable();
        for ordinal in 0..word(data, 6) {
            let header = data.get(pos..)?.strip_prefix(owner)?.get(..10)?;
            if word(header, 0) != kind || word(header, 2) != 1 {
                return None;
            }
            let size = usize::from(word(header, 8));
            let offset = pos + owner.len() + 8;
            pos = offset + 2 + size;
            let body = data.get(offset + 2..pos)?;
            let local = saved.next_if(|(i, _)| *i == ordinal);
            if matches!(local, Some((_, crate::zone::Spelling::LocalCaa { .. }))) {
                continue;
            }
            let (prefix, raw) = body.split_at_checked(2 + usize::from(*body.get(1)?))?;
            if raw.len() > 1025 {
                return None;
            }
            if !raw.contains(&b'\\') {
                continue;
            }
            out.extend_from_slice(&data[copied..offset]);
            let len_at = out.len();
            out.extend_from_slice(&[0, 0]);
            out.extend_from_slice(prefix);
            out.extend(escaped_octets(raw).map(|(b, _)| b));
            let len = (out.len() - len_at - 2) as u16;
            out[len_at..len_at + 2].copy_from_slice(&len.to_be_bytes());
            copied = pos;
        }
        let tail = data.get(pos..)?;
        if copied == 0
            || (self.edns && tail != b"\0\0\x29\x04\xb0\0\0\0\0\0\0")
            || (!self.edns && !tail.is_empty())
        {
            return None;
        }
        out.extend_from_slice(&data[copied..]);
        (out.len() <= limit).then_some(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_fields_are_atomic_and_budgeted() {
        let raw = b"\0\x01\x01\0\0\x01\0\0\0\0\0\0\x04test\0\0\x06\0\x01";
        let query = Query::parse(raw).unwrap();
        let rr = b"\xc0\x0c\0\x06\0\x01\0\0\0\x3c\0\0";
        let reply = query.records(16, &rr.repeat(16));
        let packed = query.finish(reply.clone());
        assert_eq!(packed.len(), query.end + 14 * 32);
        assert_eq!(word(&packed, 6), 14);
        assert_eq!(word(&packed, query.end + 10), 20);
        assert_eq!(packed[2] & 2, 2);
        let mut reserved = reply.clone();
        reserved[3] |= 0x40;
        let mut expected = packed.clone();
        expected[3] |= 0x40;
        assert_eq!(query.finish(reserved), expected);
        let mut truncated = query.records(1, rr);
        truncated[2] |= 2;
        let padded = query.finish(truncated);
        assert_eq!(padded[2] & 2, 2);
        assert_eq!(padded.len(), raw.len() + 32);
        for flag in [0x20, 0x800] {
            let mut copy = reply.clone();
            copy[2..4].copy_from_slice(&(word(&reply, 2) | flag).to_be_bytes());
            assert_eq!(query.finish(copy.clone()), copy);
        }
        for kind in [24u16, 46, 249, 250] {
            let mut mixed = reply.clone();
            let n = mixed.len();
            mixed[n - 10..n - 8].copy_from_slice(&kind.to_be_bytes());
            assert_eq!(query.finish(mixed.clone()), mixed);
        }
        let huge = query.records(2048, &rr.repeat(2048));
        assert_eq!(query.finish(huge), packed);
        let mut client = raw.to_vec();
        client[11] = 1;
        client.extend_from_slice(b"\0\0\x29\x04\xb0\0\0\x80\0\0\0");
        let dnssec = Query::parse(&client).unwrap();
        let padded = dnssec.finish(dnssec.records(1, rr));
        assert_eq!(padded.len(), raw.len() + 32 + 11);
        assert_eq!(&padded[padded.len() - 11..], &client[raw.len()..]);
        let mut signed = dnssec.records(2, &rr.repeat(2));
        signed[query.end + rr.len() + 3] = 46;
        assert_eq!(dnssec.finish(signed.clone()), signed);
        client[29] = 0;
        let plain = Query::parse(&client).unwrap();
        assert_eq!(
            plain.finish(plain.records(1, rr)).len(),
            raw.len() + 32 + 11
        );
    }

    #[test]
    fn only_fold_case_in_the_question_name() {
        let raw = b"\0\x01\x01\0\0\x01\0\0\0\0\0\0\x04test\0\0\x41\0\x41";
        let query = Query::parse(raw).unwrap();
        let rr = b"\xc0\x0c\0\x41\0\x41\0\0\0\x3c\0\0";
        let mut reply = query.records(1, rr);
        reply[13] = b'T';
        assert_eq!(query.finish(reply.clone()).len(), reply.len() + 2);
        for offset in [query.end - 3, query.end - 1] {
            let mut other = reply.clone();
            other[offset] = 0x61;
            assert!(query.pack_defaults(&other, 512, None).is_none());
        }
    }

    #[test]
    fn check_later_sections_before_padding_or_truncating() {
        let raw = b"\0\x01\x01\0\0\x01\0\0\0\0\0\0\x04test\0\0\x01\0\x01";
        let query = Query::parse(raw).unwrap();
        let rr = b"\xc0\x0c\0\x06\0\x01\0\0\0\x3c\0\0";
        let mut reply = query.records(0, &rr.repeat(16));
        reply[9] = 15;
        reply[11] = 1;
        let packed = query.finish(reply.clone());
        assert_eq!(packed[6..12], [0, 0, 0, 14, 0, 0]);
        assert_eq!(packed[2] & 2, 2);
        assert_eq!(packed.len(), query.end + 14 * 32);
        for (kind, class) in [(24u16, 1u16), (46, 1), (249, 1), (250, 1), (46, 3)] {
            let mut mixed = reply.clone();
            let n = mixed.len();
            mixed[n - 10..n - 8].copy_from_slice(&kind.to_be_bytes());
            mixed[n - 8..n - 6].copy_from_slice(&class.to_be_bytes());
            assert_eq!(query.finish(mixed.clone()), mixed);
        }
    }

    #[test]
    fn do_not_compact_authenticated_or_signed_bitmap_answers() {
        let raw = b"\0\x01\x01\0\0\x01\0\0\0\0\0\0\x04test\0\0\x32\0\x01";
        let query = Query::parse(raw).unwrap();
        let rr = b"\xc0\x0c\0\x32\0\x01\0\0\0\x3c\0\x0a\x01\0\0\x01\0\0\0\x02\x40\0";
        let mut reply = query.records(1, rr);
        assert!(query.finish(reply.clone()).ends_with(b"\0\x01\x40"));
        reply[3] |= 0x20;
        assert_eq!(query.finish(reply.clone()), reply);

        let sig = b"\xc0\x0c\0\x2e\0\x01\0\0\0\x3c\0\0";
        let signed = query.records(2, &[rr.as_slice(), sig].concat());
        assert_eq!(query.finish(signed.clone()), signed);
        let invalid = b"\0\x02\x40\0\x01\x04\x80";
        assert!(compact_bitmap(invalid, invalid).is_none());
    }

    #[test]
    fn uri_packing_is_atomic_and_skips_authenticated_data() {
        let raw = b"\0\x01\x01\0\0\x01\0\0\0\0\0\0\x04test\0\x01\0\0\x01";
        let q = Query::parse(raw).unwrap();
        let rr = b"\xc0\x0c\x01\0\0\x01\0\0\0\x3c\0\x08\0\x5c\0\x01\\097";
        let reply = q.records(1, rr);
        let snapshot = |packet: &[u8]| pack_snapshot(packet, None, false, 16384);
        assert!(snapshot(&reply).unwrap().ends_with(b"\0\x05\0\x5c\0\x01a"));
        // An oversized suffix outside the UDP budget does not prevent
        // the retained target from being decoded.
        let mut long = rr.repeat(2);
        long[rr.len() + 10..rr.len() + 12].copy_from_slice(&1030u16.to_be_bytes());
        long.extend([b'x'; 1022]);
        let short = q.finish(q.records(2, &long));
        assert_eq!(word(&short, 6), 1);
        assert_ne!(short[2] & 2, 0);
        assert!(short.ends_with(b"\0\x05\0\x5c\0\x01a"));
        let mut ad = reply.clone();
        ad[3] |= 0x20;
        assert!(snapshot(&ad).is_none());
        let mut client = raw.to_vec();
        client[11] = 1;
        client.extend_from_slice(b"\0\0\x29\x04\xb0\0\0\x80\0\0\0");
        let dnssec = Query::parse(&client).unwrap();
        let original = dnssec.records(1, rr);
        assert!(
            dnssec
                .finish(original)
                .ends_with(&[rr.as_slice(), &client[22..]].concat())
        );
        assert!(snapshot(&dnssec.records(1, rr)).is_none());
        // Padding is independent of backslashes in non-string fields.
        let short = b"\xc0\x0c\0\x14\0\x01\0\0\0\x5c\0\x02\x01x";
        let padded = b"\xc0\x0c\0\x14\0\x01\0\0\0\x5c\0\x03\x01x\0";
        let one = q.records(1, short);
        assert!(pack_snapshot(&one, None, false, one.len()).is_none());
        assert!(snapshot(&one).unwrap().ends_with(padded));
        let mixed = q.records(2, &[short.as_slice(), rr].concat());
        let packed = snapshot(&mixed).unwrap();
        assert!(packed[22..].starts_with(padded));
        assert!(packed.ends_with(b"\0\x05\0\x5c\0\x01a"));
        let secure = pack_snapshot(&mixed, None, true, 16384).unwrap();
        assert!(secure[22..].starts_with(padded));
        assert!(secure.ends_with(rr));
        let soa = b"\xc0\x0c\0\x06\0\x01\0\0\0\x5c\0\0";
        let mixed = q.records(2, &[soa.as_slice(), short].concat());
        let packed = snapshot(&mixed).unwrap();
        assert!(packed[22..].starts_with(soa));
        assert!(packed.ends_with(padded));
        for kind in [24u16, 46, 249, 250] {
            let mut records = rr.repeat(32);
            let offset = rr.len() * 31 + 2;
            records[offset..offset + 2].copy_from_slice(&kind.to_be_bytes());
            assert!(q.finish(q.records(32, &records))[22..].starts_with(rr));
        }
        for kind in [1u16, 24, 46, 250, 257] {
            let mut records = rr.repeat(2);
            records[rr.len() + 2..rr.len() + 4].copy_from_slice(&kind.to_be_bytes());
            assert!(snapshot(&q.records(2, &records)).is_none());
        }
    }

    #[test]
    fn octet_limits_and_malformed_isdn() {
        let raw = b"\0\x01\x01\0\0\x01\0\0\0\0\0\0\x04test\0\x01\x01\0\x01";
        let query = Query::parse(raw).unwrap();
        for n in [1025u16, 1026] {
            let mut rr = b"\xc0\x0c\x01\x01\0\x01\0\0\0\x3c".to_vec();
            rr.extend((7 + n).to_be_bytes());
            rr.extend_from_slice(b"\0\x05issue\\097");
            rr.resize(19 + usize::from(n), b'x');
            let reply = query.records(1, &rr);
            assert_eq!(query.pack_caa(&reply, 1200, None).is_some(), n == 1025);
        }
        let raw = b"\0\x01\x01\0\0\x01\0\0\0\0\0\0\x04test\0\0\x14\0\x01";
        let query = Query::parse(raw).unwrap();
        let rr = b"\xc0\x0c\0\x14\0\x01\0\0\0\x3c\0\x02\x01a";
        for invalid in [[3, b'b'], [0, 2]] {
            let mut records = rr.repeat(2);
            records[rr.len() + 12..].copy_from_slice(&invalid);
            let reply = query.records(2, &records);
            assert!(query.pack_defaults(&reply, 512, None).is_none());
        }
    }

    #[test]
    fn pad_isdn_with_response_options() {
        let raw =
            b"\0\x01\x01\0\0\x01\0\0\0\0\0\x01\x04test\0\0\x14\0\x01\0\0\x29\x02\0\0\0\0\0\0\0";
        let query = Query::parse(raw).unwrap();
        let rr = b"\xc0\x0c\0\x14\0\x01\0\0\0\x3c\0\x02\x01a";
        let reply = query.records(1, rr);
        let plain = query.finish_with_options(reply.clone(), &[], None).unwrap();
        assert_eq!(plain.len(), reply.len() + 1);
        for n in [1u16, 500] {
            let mut opt = vec![0, 12];
            opt.extend(n.to_be_bytes());
            opt.resize(4 + usize::from(n), 0);
            let out = query
                .finish_with_options(reply.clone(), &opt, None)
                .unwrap();
            assert_eq!(out[2] & 2 != 0, n == 500);
            let mut expected = rr.to_vec();
            expected[11] += 1;
            expected.push(0);
            assert_eq!(&out[query.end..query.end + expected.len()], expected);
            if n == 1 {
                assert!(out.ends_with(&opt));
            }
        }
    }

    #[test]
    fn keep_entire_signed_or_mixed_rrset() {
        let raw = b"\0\x01\x01\0\0\x01\0\0\0\0\0\0\x04test\0\x01\x01\0\x01";
        let query = Query::parse(raw).unwrap();
        let rr = b"\xc0\x0c\x01\x01\0\x01\0\0\0\x3c\0\x0b\0\x05issue\\097";
        let single = query.records(1, rr);
        assert!(
            query
                .pack_caa(&single, 512, None)
                .unwrap()
                .ends_with(b"issuea")
        );
        for kind in [1u16, 5, 24, 46, 250] {
            let mut records = rr.repeat(2);
            records[rr.len() + 2..rr.len() + 4].copy_from_slice(&kind.to_be_bytes());
            let reply = query.records(2, &records);
            assert!(query.pack_caa(&reply, 512, None).is_none());
        }
        for flag in [2, 0x20, 0x200, 0x800] {
            let mut reply = single.clone();
            reply[2..4].copy_from_slice(&(word(&single, 2) | flag).to_be_bytes());
            assert!(query.pack_caa(&reply, 512, None).is_none());
        }
    }
}
