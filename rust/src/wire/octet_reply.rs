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

impl Query<'_> {
    // Only rewrite complete unsigned IN RRsets with owners pointing at the
    // question. Later records cannot depend on offsets in an earlier RDATA.
    // Failure anywhere, including a mixed or signed answer, keeps all bytes.
    #[cold]
    pub(super) fn pack_octets(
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
            || (kind == 257 && !data.contains(&b'\\'))
        {
            return None;
        }
        let mut pos = self.end;
        let mut out = Vec::new();
        let mut copied = 0;
        let mut saved = spellings.into_iter().flatten().peekable();
        for ordinal in 0..word(data, 6) {
            let header = data.get(pos..pos + 12)?;
            if header[..2] != [192, 12] || word(header, 2) != kind || word(header, 4) != 1 {
                return None;
            }
            let size = usize::from(word(header, 10));
            let offset = pos + 10;
            pos += 12 + size;
            let body = data.get(offset + 2..pos)?;
            match kind {
                20 => {
                    let sub = body.get(1 + usize::from(*body.first()?)..)?;
                    if let Some((&n, value)) = sub.split_first() {
                        if value.len() != usize::from(n) {
                            return None;
                        }
                        continue;
                    }
                    out.extend_from_slice(&data[copied..offset]);
                    out.extend_from_slice(&((size + 1) as u16).to_be_bytes());
                    out.extend_from_slice(body);
                    out.push(0);
                }
                257 => {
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
                }
                _ => continue,
            }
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
            assert_eq!(query.pack_octets(&reply, 1200, None).is_some(), n == 1025);
        }
        let raw = b"\0\x01\x01\0\0\x01\0\0\0\0\0\0\x04test\0\0\x14\0\x01";
        let query = Query::parse(raw).unwrap();
        let rr = b"\xc0\x0c\0\x14\0\x01\0\0\0\x3c\0\x02\x01a";
        for invalid in [[3, b'b'], [0, 2]] {
            let mut records = rr.repeat(2);
            records[rr.len() + 12..].copy_from_slice(&invalid);
            let reply = query.records(2, &records);
            assert!(query.pack_octets(&reply, 512, None).is_none());
        }
    }

    #[test]
    fn preserve_octets_with_response_options() {
        let raw =
            b"\0\x01\x01\0\0\x01\0\0\0\0\0\x01\x04test\0\0\x14\0\x01\0\0\x29\x02\0\0\0\0\0\0\0";
        let query = Query::parse(raw).unwrap();
        let rr = b"\xc0\x0c\0\x14\0\x01\0\0\0\x3c\0\x02\x01a";
        let reply = query.records(1, rr);
        let plain = query.finish_with_options(reply.clone(), &[], None);
        assert_eq!(plain.len(), reply.len() + 1);
        for n in [1u16, 500] {
            let mut opt = vec![0, 12];
            opt.extend(n.to_be_bytes());
            opt.resize(4 + usize::from(n), 0);
            let out = query.finish_with_options(reply.clone(), &opt, None);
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
                .pack_octets(&single, 512, None)
                .unwrap()
                .ends_with(b"issuea")
        );
        for kind in [1u16, 5, 24, 46, 250] {
            let mut records = rr.repeat(2);
            records[rr.len() + 2..rr.len() + 4].copy_from_slice(&kind.to_be_bytes());
            let reply = query.records(2, &records);
            assert!(query.pack_octets(&reply, 512, None).is_none());
        }
        for flag in [2, 0x20, 0x200, 0x800] {
            let mut reply = single.clone();
            reply[2..4].copy_from_slice(&(word(&single, 2) | flag).to_be_bytes());
            assert!(query.pack_octets(&reply, 512, None).is_none());
        }
    }
}
