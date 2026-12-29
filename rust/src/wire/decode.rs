//! A DNS forwarder treats CAA tags, NAPTR flags and ALPN identifiers as octets.
//! Go relays these even outside Hickory's accepted character set.
//! Keep Hickory's normal message decoder on the common path.
use super::word;
use hickory_proto::{
    ProtoError,
    op::{Header, Message, MessageParts, MessageType},
    rr::{
        DNSClass, Name, RData, Record, RecordType,
        rdata::{NAPTR, NULL},
    },
    serialize::binary::{BinDecodable, BinDecoder},
};

pub(crate) fn decode_message(data: &[u8]) -> Result<Message, ProtoError> {
    // Bound header-controlled allocations before either decoder allocates.
    // A question needs at least five bytes and a record needs eleven.
    if data.len() < 12
        || data.len() > u16::MAX as usize
        || 12
            + 5 * usize::from(word(data, 4))
            + 11 * (usize::from(word(data, 6))
                + usize::from(word(data, 8))
                + usize::from(word(data, 10)))
            > data.len()
    {
        return Err("invalid DNS message length".into());
    }
    let msg = Message::from_vec(data).or_else(|err| retry(data).ok_or(err))?;
    if msg.message_type() == MessageType::Response
        && msg
            .answers()
            .iter()
            .chain(msg.name_servers())
            .chain(msg.additionals())
            .any(super::legacy::legacy_name)
    {
        return super::legacy::expand_legacy(data, msg)
            .ok_or_else(|| "invalid legacy DNS name".into());
    }
    Ok(msg)
}

#[cold]
fn retry(data: &[u8]) -> Option<Message> {
    let mut src = BinDecoder::new(data);
    let mut header = Header::read(&mut src).ok()?;
    if header.message_type() != MessageType::Response || header.query_count() != 1 {
        return None;
    }
    let queries = Message::read_queries(&mut src, 1).ok()?;
    let mut recovered = false;
    let mut edns = None;
    let mut section = |count: u16, additional: bool| {
        let mut records = Vec::with_capacity(usize::from(count));
        for _ in 0..count {
            let start = src.index();
            let record = match Record::read(&mut src) {
                Ok(record) => record,
                Err(_) => {
                    src = src.clone(start as u16);
                    recovered = true;
                    read_octets(&mut src)?
                }
            };
            match u16::from(record.record_type()) {
                // Exclude all SIG, TKEY and TSIG records from this fallback.
                24 | 249 | 250 => return None,
                41 if additional && edns.is_none() => {
                    edns = Some(hickory_proto::op::Edns::from(&record))
                }
                41 => return None,
                _ => records.push(record),
            }
        }
        Some(records)
    };
    let answers = section(header.answer_count(), false)?;
    let name_servers = section(header.name_server_count(), false)?;
    let additionals = section(header.additional_count(), true)?;
    if !recovered || !src.is_empty() {
        return None;
    }
    if let Some(opt) = &edns {
        header.merge_response_code(opt.rcode_high());
    }
    Some(
        MessageParts {
            header,
            queries,
            answers,
            name_servers,
            additionals,
            edns,
            sig0: Vec::new(),
        }
        .into(),
    )
}

fn read_octets(src: &mut BinDecoder<'_>) -> Option<Record> {
    let owner = Name::read(src).ok()?;
    let kind = RecordType::read(src).ok()?;
    let class = DNSClass::read(src).ok()?;
    let ttl = src.read_u32().ok()?.unverified();
    let size = usize::from(src.read_u16().ok()?.unverified());
    if size > src.len() {
        return None;
    }
    let short = matches!(
        u16::from(kind),
        13 | 15 | 33 | 35 | 37 | 44 | 52 | 62 | 64 | 65
    ) && size != 0
        && super::extra::missing_fields(
            kind.into(),
            src.clone(src.index() as u16)
                .read_slice(size)
                .ok()?
                .unverified(),
        )
        .is_some();
    let value = match kind {
        // A complete prefix with no name cannot contain any name
        // pointers. Defer padding to the unsigned client writer.
        // A five-byte CERT header need not include a certificate.
        // The remaining octets are opaque even for an unknown type.
        _ if short || (u16::from(kind) == 37 && size >= 5) => RData::Unknown {
            code: kind,
            rdata: NULL::with(src.read_slice(size).ok()?.unverified().to_vec()),
        },
        // Go also forwards reserved CSYNC flags. Check the window
        // boundaries before retaining the original flag and bitmap bytes.
        RecordType::CSYNC if size >= 6 => {
            let body = src.read_slice(size).ok()?.unverified();
            super::extra::windows(&body[6..], |_, _| {})?;
            RData::Unknown {
                code: kind,
                rdata: NULL::with(body.to_vec()),
            }
        }
        RecordType::CAA => {
            // A forwarding resolver need not recognize an issuer property.
            // Keep flags, tag and value verbatim. These fields cannot contain
            // DNS name pointers, but the length octet must fit this RDATA.
            let body = src.read_slice(size).ok()?.unverified();
            // A lone flags byte ends on a field boundary. Preserve it
            // until client packing so authenticated bytes stay intact.
            if size != 1 {
                super::extra::caa_fields(body)?;
            }
            RData::Unknown {
                code: kind,
                rdata: NULL::with(body.to_vec()),
            }
        }
        RecordType::NAPTR => read_naptr(src, size)?,
        RecordType::SVCB | RecordType::HTTPS => {
            let body = src.read_slice(size).ok()?.unverified();
            binding(body, true)?;
            // The target is literal, and service parameter values cannot
            // contain DNS name pointers. A redirect cannot invalidate them.
            RData::Unknown {
                code: kind,
                rdata: NULL::with(body.to_vec()),
            }
        }
        _ => return None,
    };
    let mut record = Record::from_rdata(owner, ttl, value);
    record.set_dns_class(class);
    Some(record)
}

// Validate the entire service binding before relaying it unchanged. Only
// the cold decoder retry needs to prove ALPN caused the original failure.
pub(super) fn binding(body: &[u8], binary_only: bool) -> Option<()> {
    let mut src = octseq::parse::Parser::from_ref(body);
    src.advance(2).ok()?;
    domain::base::Name::parse(&mut src).ok()?;
    let mut last = None;
    let mut binary = false;
    while src.remaining() != 0 {
        let key = src.parse_u16_be().ok()?;
        if key == u16::MAX || last.is_some_and(|prev| prev >= key) {
            return None;
        }
        last = Some(key);
        let len = usize::from(src.parse_u16_be().ok()?);
        let value = src.parse_octets(len).ok()?;
        match key {
            0 => {
                if len == 0 || !len.is_multiple_of(2) {
                    return None;
                }
                let mut previous = 0;
                for &pair in value.as_chunks::<2>().0 {
                    let code = u16::from_be_bytes(pair);
                    if code <= previous || code == u16::MAX {
                        return None;
                    }
                    previous = code;
                }
            }
            1 => {
                let mut ids = value;
                while let Some((&n, tail)) = ids.split_first() {
                    if n == 0 {
                        return None;
                    }
                    let (id, rest) = tail.split_at_checked(usize::from(n))?;
                    if binary_only && std::str::from_utf8(id).is_err() {
                        binary = true;
                    }
                    ids = rest;
                }
                if len == 0 {
                    return None;
                }
            }
            2 | 8 if len != 0 => return None,
            3 if len != 2 => return None,
            4 if len == 0 || !len.is_multiple_of(4) => return None,
            6 if len == 0 || !len.is_multiple_of(16) => return None,
            _ => {}
        }
    }
    (!binary_only || binary).then_some(())
}

fn read_naptr(src: &mut BinDecoder<'_>, size: usize) -> Option<RData> {
    let end = src.index() + size;
    if size < 8 {
        return None;
    }
    let order = src.read_u16().ok()?.unverified();
    let preference = src.read_u16().ok()?.unverified();
    fn field<'a>(src: &mut BinDecoder<'a>, end: usize) -> Option<&'a [u8]> {
        let size = usize::from(src.read_u8().ok()?.unverified());
        if src.index() + size >= end {
            return None;
        }
        Some(src.read_slice(size).ok()?.unverified())
    }
    let flags = field(src, end)?;
    if flags.iter().all(u8::is_ascii_alphanumeric) {
        return None;
    }
    let service = field(src, end)?;
    let regexp = field(src, end)?;
    // Name::read expands any valid backward pointer before a redirect can
    // change its offset. No raw pointers survive in the new record.
    let replacement = Name::read(src).ok()?;
    if src.index() != end {
        return None;
    }
    let naptr = NAPTR::new(
        order,
        preference,
        flags.into(),
        service.into(),
        regexp.into(),
        replacement,
    );
    Some(RData::NAPTR(naptr))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_compression_preserves_full_stream_frames() {
        let mut packet = b"\0\x01\x81\xc0\0\x01\x0f\xa0\0\0\0\0\x04test\0\0\x0e\0\x01".to_vec();
        packet.extend_from_slice(
            &b"\xc0\x0c\0\x0e\0\x01\0\0\0\x3c\0\x04\xc0\x0c\xc0\x0c".repeat(4000),
        );
        let mut message = decode_message(&packet).unwrap();
        // Fully expanded, the frame would exceed 65,535 bytes.
        let wire = super::super::encode_reply(&mut message, &packet).unwrap();
        assert_eq!(wire.len(), packet.len());
        assert_eq!(wire, packet);
    }

    #[test]
    fn legacy_pointers_are_expanded_in_the_original_packet() {
        use hickory_proto::serialize::binary::BinEncodable;
        let base = b"\0\x01\x81\x80\0\x01\0\x01\0\0\0\x01\x02Ns\x04test\0\0\xff\0\x01";
        let target = b"\x02Ns\x04test\0";
        let make = |kind: u16, body: &[u8]| {
            let mut packet = base.to_vec();
            packet.extend_from_slice(&[192, 12]);
            packet.extend(kind.to_be_bytes());
            packet.extend_from_slice(b"\0\x01\0\0\0\x3c");
            packet.extend((body.len() as u16).to_be_bytes());
            packet.extend_from_slice(body);
            packet.extend_from_slice(b"\0\0\x29\x04\xb0\0\0\0\0\0\0");
            packet
        };
        for kind in [3, 4, 7, 8, 9, 14, 17, 18, 21, 23, 26, 36, 39, 58, 107] {
            let mut body = Vec::new();
            if matches!(kind, 18 | 21 | 26 | 36 | 107) {
                body.extend_from_slice(&[0, 7]);
            }
            let mut expected = body.clone();
            body.extend_from_slice(&[192, 12]);
            expected.extend_from_slice(target);
            if matches!(kind, 14 | 17 | 26 | 58) {
                body.extend_from_slice(&[192, 15]);
                expected.extend_from_slice(&target[3..]);
            }
            let msg = decode_message(&make(kind, &body)).unwrap();
            assert_eq!(
                msg.answers()[0].data().to_bytes().unwrap(),
                expected,
                "{kind}"
            );
            // Do not consume the following OPT's owner as a pointer byte.
            body.pop();
            assert!(decode_message(&make(kind, &body)).is_err(), "{kind}");
        }
        for invalid in [&[192, 12, 0][..], &[192, 255], &[3, b'x'], &[192, 36]] {
            assert!(decode_message(&make(3, invalid)).is_err());
        }
    }

    #[test]
    fn binding_retry_requires_binary_ids_and_complete_fields() {
        let body = b"\0\x01\x02Mx\0\0\x01\0\x05\x02h2\x01\xff";
        assert!(binding(body, true).is_some());
        for end in 0..body.len() {
            assert!(binding(&body[..end], true).is_none());
        }
        let mut ordinary = body.to_vec();
        *ordinary.last_mut().unwrap() = b'A';
        assert!(binding(&ordinary, true).is_none());
        for tail in [
            b"\0".as_slice(),
            b"\0\x01\0\x02\x01a",
            b"\0\x02\0\x01x",
            b"\0\x03\0\x03abc",
            b"\0\x04\0\x03abc",
            b"\0\x06\0\x04abcd",
            b"\0\x08\0\x01x",
            b"\xff\xff\0\0",
        ] {
            assert!(binding(&[body.as_slice(), tail].concat(), true).is_none());
        }
        for prefix in [
            b"\0\x01\xc0\x0c".as_slice(),
            b"\0\x01\0\0\0\0\x04\0\x03\0\x01",
            b"\0\x01\0\0\0\0\x04\0\x01\0\x01",
            b"\0\x01\0\0\0\0\x01\x01",
        ] {
            assert!(binding(&[prefix, &body[6..]].concat(), true).is_none());
        }
        for value in [b"\0\x01\xff".as_slice(), b"\x01\xff\x02x"] {
            let mut invalid = body[..8].to_vec();
            invalid.extend((value.len() as u16).to_be_bytes());
            invalid.extend(value);
            assert!(binding(&invalid, true).is_none());
        }
    }

    #[test]
    fn caa_tags_are_bounded_by_their_record() {
        let mut data = b"\0\x01\x81\x80\0\x01\0\x01\0\0\0\x01\x01A\0\x01\x01\0\x01".to_vec();
        data.extend_from_slice(b"\xc0\x0c\x01\x01\0\x01\0\0\0\x3c\0\x05\x80\x03x-y");
        let end = data.len();
        data.extend_from_slice(b"\0\0\x29\x04\xb0\0\0\0\0\0\0");
        assert_eq!(decode_message(&data).unwrap().to_vec().unwrap(), data);
        for n in [4, 5, 15, 255] {
            data[end - 4] = n;
            assert!(decode_message(&data).is_err());
        }
    }

    #[test]
    fn only_flags_are_relaxed() {
        let mut data = b"\0\x01\x81\x80\0\x01\0\x01\0\0\0\0\x01A\0\0\x23\0\x01".to_vec();
        let body = b"\0\x01\0\x02\x01!\x03sip\0\x01X\0";
        data.extend_from_slice(b"\xc0\x0c\0\x23\0\x01\0\0\0\x3c");
        let size = data.len();
        data.extend_from_slice(&(body.len() as u16).to_be_bytes());
        data.extend_from_slice(body);
        let parsed = decode_message(&data).unwrap();
        assert_eq!(parsed.to_vec().unwrap(), data);
        for end in 0..data.len() {
            assert!(decode_message(&data[..end]).is_err());
        }
        let mut extra = data.clone();
        extra.push(0);
        assert!(decode_message(&extra).is_err());
        for i in [
            4,
            6,
            8,
            10,
            size,
            size + 2 + 4,
            size + 2 + 6,
            size + 2 + 10,
            size + 2 + 11,
        ] {
            let mut short = data.clone();
            short[i] = 255;
            assert!(decode_message(&short).is_err(), "offset {i}");
        }
        let opt = b"\0\0\x29\x04\xb0\x01\0\0\0\0\0";
        let mut extended = data.clone();
        extended[11] = 1;
        extended.extend_from_slice(opt);
        assert_eq!(
            u16::from(decode_message(&extended).unwrap().response_code()),
            16
        );
        extended[11] = 2;
        extended.extend_from_slice(opt);
        assert!(decode_message(&extended).is_err());
        for kind in [24, 249, 250] {
            let mut other = data.clone();
            other[11] = 1;
            other.extend_from_slice(&[0, 0, kind, 0, 1, 0, 0, 0, 0, 0, 0]);
            assert!(decode_message(&other).is_err());
        }
    }
}
