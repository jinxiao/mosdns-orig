//! Go's final packer supplies an omitted ISDN subaddress. Its legacy CAA
//! value escaping is opt-in because it changes certificate policy text.
use super::{Query, escaped_octets, word};
use std::sync::LazyLock;

pub(super) static GO_CAA: LazyLock<bool> =
    LazyLock::new(|| std::env::var_os("MOSDNS_GO_CAA").is_some_and(|v| v == "1"));

// Go's URI target is a raw octet string in memory. Apply its escape
// decoding once when serializing for the client or a cache snapshot.
// Only called for validated URI replies without a client DO flag.
// Re-encode names so any pointers following a shorter target stay valid.
#[cold]
pub(crate) fn pack_uri(data: &[u8], spellings: Option<&crate::zone::Spellings>) -> Option<Vec<u8>> {
    use hickory_proto::rr::{DNSClass, RData, rdata::NULL};
    if !data.contains(&b'\\')
        || word(data, 2) & 0xfa6f != 0x8000
        || word(data, 8) != 0
        || word(data, 10) > 1
        || (word(data, 10) == 1 && !data.ends_with(b"\0\0\x29\x04\xb0\0\0\0\0\0\0"))
    {
        return None;
    }
    let mut msg = super::decode_message(data).ok()?;
    if !msg.signature().is_empty() || !msg.additionals().is_empty() {
        return None;
    }
    let [question] = msg.queries() else {
        return None;
    };
    if u16::from(question.query_type()) != 256 || question.query_class() != DNSClass::IN {
        return None;
    }
    let mut changed = false;
    let mut saved = spellings.into_iter().flatten().peekable();
    let mut ordinal = 0;
    for record in msg.answers_mut() {
        if record.dns_class() != DNSClass::IN {
            return None;
        }
        match record.data_mut() {
            RData::CNAME(_) => (),
            RData::Unknown { code, rdata } if u16::from(*code) == 256 => {
                // Text targets were unescaped by the zone scanner. A
                // sibling RFC 3597 record still carries the original wire
                // bytes. Ignore any CNAME prepended by a redirect.
                let local = saved.next_if(|(i, _)| *i == ordinal);
                ordinal += 1;
                if matches!(local, Some((_, crate::zone::Spelling::Uri(_)))) {
                    continue;
                }
                let (prefix, raw) = rdata.anything().split_at_checked(4)?;
                if raw.len() > 1025 {
                    return None;
                }
                if raw.contains(&b'\\') {
                    let mut body = prefix.to_vec();
                    body.extend(escaped_octets(raw).map(|(b, _)| b));
                    *rdata = NULL::with(body);
                    changed = true;
                }
            }
            _ => return None,
        }
    }
    if !changed {
        return None;
    }
    let packed = super::encode_reply(&mut msg).ok()?;
    (packed.len() <= data.len() && packed[4..12] == data[4..12]).then_some(packed)
}

// miekg/dns budgets a byte per absent domain, two per empty
// type bitmap and two more for NSEC3 salt/hash.
fn missing_overhead(kind: u16) -> usize {
    match kind {
        2..=5 | 7..=9 | 12 | 15 | 18 | 21 | 23 | 33 | 35 | 36 | 39 | 64 | 65 | 107 => 1,
        6 | 14 | 17 | 26 | 58 | 62 => 2,
        30 | 47 => 3,
        50 => 4,
        _ => 0,
    }
}

impl Query<'_> {
    // Go emits zero-valued fixed fields for empty RDATA. Keep original
    // bytes for cache reads and redirects: the padded form may still lack
    // a mandatory name (MX or SOA). Validate the whole answer even when
    // only a prefix fits. No retained name can depend on moved offsets.
    #[cold]
    pub(super) fn pack_defaults(
        &self,
        data: &[u8],
        limit: usize,
        pad_isdn: bool,
    ) -> Option<Vec<u8>> {
        let kind = self.qtype();
        super::extra::empty_len(kind)?;
        let answers = usize::from(word(data, 6));
        let authority = usize::from(word(data, 8));
        let additional = usize::from(word(data, 10)).checked_sub(usize::from(self.edns))?;
        let count = answers + authority + additional;
        if kind == 46
            || count == 0
            || self.dnssec
            || self.raw[2] & 0x78 != 0
            // NOERROR and NXDOMAIN responses may both carry a negative
            // answer with an SOA in the authority section.
            || !matches!(word(data, 2) & 0xfa6f, 0x8000 | 0x8003)
            || !self.matches_question(data)
        {
            return None;
        }
        let tail = if self.edns {
            b"\0\0\x29\x04\xb0\0\0\0\0\0\0".as_slice()
        } else {
            &[]
        };
        let udp = self.limit != usize::from(u16::MAX);
        let mut budget = limit.checked_sub(self.end + tail.len())?;
        let mut pos = self.end;
        let mut keep = 0;
        let mut edits = Vec::new();
        let mut special = false;
        let mut terminal = false;
        for i in 0..count {
            let start = pos;
            let fields = crate::records::after_name(data, pos)?;
            let head = data.get(fields..fields + 10)?;
            let code = word(head, 0);
            // The allowlist excludes SIG, TSIG, TKEY and opaque private
            // types. Never trim a signed suffix before checking it.
            super::extra::empty_len(code)?;
            if code == 46 || word(head, 2) != self.qclass() {
                return None;
            }
            let offset = fields + 10;
            pos = offset + usize::from(word(head, 8));
            let body = data.get(offset..pos)?;
            if i < answers {
                if code == 5 && !body.is_empty() && !terminal {
                    // A redirect can prepend one or more aliases.
                    if crate::records::after_name(data, offset)? != pos {
                        return None;
                    }
                } else {
                    if kind != 255 && code != kind {
                        return None;
                    }
                    terminal = true;
                }
            }
            let missing = super::extra::missing_fields(code, body);
            let mut padding = missing.unwrap_or(0);
            let isdn = code == 20 && !body.is_empty();
            if isdn {
                if !super::extra::strings(20, body) {
                    return None;
                }
                padding = usize::from(pad_isdn && usize::from(body[0]) + 1 == body.len());
            }
            let mut cost = pos - start;
            // string_overhead already includes an absent ISDN length.
            if !udp || !isdn {
                cost += padding;
            }
            if udp {
                cost += crate::records::string_overhead(code, body);
                if missing.is_some() {
                    let extra = missing_overhead(code);
                    cost += extra;
                    special |= extra != 0;
                }
            }
            if i == keep && cost <= budget {
                budget -= cost;
                keep += 1;
                if padding != 0 {
                    edits.push((i, body, padding));
                }
            }
            special |= padding != 0;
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
        for (i, body, padding) in edits {
            let rr = if i < answers {
                sections[0].get_mut(i)?
            } else if i < answers + authority {
                sections[1].get_mut(i - answers)?
            } else {
                sections[2].get_mut(i - answers - authority)?
            };
            let mut bytes = body.to_vec();
            bytes.resize(body.len() + padding, 0);
            rr.set_data(RData::Unknown {
                code: rr.record_type(),
                rdata: NULL::with(bytes),
            });
        }
        let packed = super::encode_reply(&mut parts.into()).ok()?;
        (packed.len() <= limit
            && usize::from(word(&packed, 6)) == lengths[0]
            && usize::from(word(&packed, 8)) == lengths[1]
            && usize::from(word(&packed, 10)) == lengths[2] + usize::from(self.edns)
            && packed.ends_with(tail))
        .then_some(packed)
    }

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
            || word(data, 2) & 0x7a6f != 0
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
        for flag in [2, 0x20, 0x200, 0x800] {
            let mut copy = reply.clone();
            copy[2..4].copy_from_slice(&(word(&reply, 2) | flag).to_be_bytes());
            assert_eq!(query.finish(copy.clone()), copy);
        }
        for kind in [1u16, 5, 24, 46, 250] {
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
        assert!(
            dnssec
                .pack_defaults(&dnssec.records(1, rr), 1200, true)
                .is_none()
        );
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
            assert!(query.pack_defaults(&other, 512, true).is_none());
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
        for (kind, class) in [
            (24u16, 1u16),
            (46, 1),
            (249, 1),
            (250, 1),
            (65001, 1),
            (6, 3),
        ] {
            let mut mixed = reply.clone();
            let n = mixed.len();
            mixed[n - 10..n - 8].copy_from_slice(&kind.to_be_bytes());
            mixed[n - 8..n - 6].copy_from_slice(&class.to_be_bytes());
            assert_eq!(query.finish(mixed.clone()), mixed);
        }
    }

    #[test]
    fn uri_packing_is_atomic_and_skips_authenticated_data() {
        let raw = b"\0\x01\x01\0\0\x01\0\0\0\0\0\0\x04test\0\x01\0\0\x01";
        let q = Query::parse(raw).unwrap();
        let rr = b"\xc0\x0c\x01\0\0\x01\0\0\0\x3c\0\x08\0\x5c\0\x01\\097";
        let reply = q.records(1, rr);
        assert!(
            pack_uri(&reply, None)
                .unwrap()
                .ends_with(b"\0\x05\0\x5c\0\x01a")
        );
        let mut ad = reply.clone();
        ad[3] |= 0x20;
        assert!(pack_uri(&ad, None).is_none());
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
        assert!(pack_uri(&dnssec.records(1, rr), None).is_none());
        for kind in [1u16, 24, 46, 250, 257] {
            let mut records = rr.repeat(2);
            records[rr.len() + 2..rr.len() + 4].copy_from_slice(&kind.to_be_bytes());
            assert!(pack_uri(&q.records(2, &records), None).is_none());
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
            assert!(query.pack_defaults(&reply, 512, true).is_none());
        }
    }

    #[test]
    fn preserve_octets_with_response_options() {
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
            assert_eq!(&out[query.end..query.end + rr.len()], rr);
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
