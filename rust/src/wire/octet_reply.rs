//! Go's final packer supplies an omitted ISDN subaddress. Its legacy CAA
//! value escaping is opt-in because it changes certificate policy text.
use super::{Query, escaped_octets, word};
use std::sync::LazyLock;

pub(super) static GO_CAA: LazyLock<bool> =
    LazyLock::new(|| std::env::var_os("MOSDNS_GO_CAA").is_some_and(|v| v == "1"));

impl Query<'_> {
    // Only rewrite complete unsigned IN RRsets with owners pointing at the
    // question. Later records cannot depend on offsets in an earlier RDATA.
    // Failure anywhere, including a mixed or signed answer, keeps all bytes.
    #[cold]
    pub(super) fn pack_octets(&self, data: &[u8], limit: usize) -> Option<Vec<u8>> {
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
        for _ in 0..word(data, 6) {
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
    fn octet_limits_and_malformed_isdn() {
        let raw = b"\0\x01\x01\0\0\x01\0\0\0\0\0\0\x04test\0\x01\x01\0\x01";
        let query = Query::parse(raw).unwrap();
        for n in [1025u16, 1026] {
            let mut rr = b"\xc0\x0c\x01\x01\0\x01\0\0\0\x3c".to_vec();
            rr.extend((7 + n).to_be_bytes());
            rr.extend_from_slice(b"\0\x05issue\\097");
            rr.resize(19 + usize::from(n), b'x');
            let reply = query.records(1, &rr);
            assert_eq!(query.pack_octets(&reply, 1200).is_some(), n == 1025);
        }
        let raw = b"\0\x01\x01\0\0\x01\0\0\0\0\0\0\x04test\0\0\x14\0\x01";
        let query = Query::parse(raw).unwrap();
        let rr = b"\xc0\x0c\0\x14\0\x01\0\0\0\x3c\0\x02\x01a";
        for invalid in [[3, b'b'], [0, 2]] {
            let mut records = rr.repeat(2);
            records[rr.len() + 12..].copy_from_slice(&invalid);
            let reply = query.records(2, &records);
            assert!(query.pack_octets(&reply, 512).is_none());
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
                .pack_octets(&single, 512)
                .unwrap()
                .ends_with(b"issuea")
        );
        for kind in [1u16, 5, 24, 46, 250] {
            let mut records = rr.repeat(2);
            records[rr.len() + 2..rr.len() + 4].copy_from_slice(&kind.to_be_bytes());
            let reply = query.records(2, &records);
            assert!(query.pack_octets(&reply, 512).is_none());
        }
        for flag in [2, 0x20, 0x200, 0x800] {
            let mut reply = single.clone();
            reply[2..4].copy_from_slice(&(word(&single, 2) | flag).to_be_bytes());
            assert!(query.pack_octets(&reply, 512).is_none());
        }
    }
}
