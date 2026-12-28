//! A forwarder does not interpret NAPTR flags. Go relays them as a DNS
//! character string, including flags outside Hickory's application alphabet.
//! Keep Hickory's normal message decoder on the common path.
use super::word;
use hickory_proto::{
    ProtoError,
    op::{Header, Message, MessageParts, MessageType},
    rr::{DNSClass, Name, RData, Record, RecordType, rdata::NAPTR},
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
    Message::from_vec(data).or_else(|err| retry(data).ok_or(err))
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
                    read_naptr(&mut src)?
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

fn read_naptr(src: &mut BinDecoder<'_>) -> Option<Record> {
    let owner = Name::read(src).ok()?;
    if RecordType::read(src).ok()? != RecordType::NAPTR {
        return None;
    }
    let class = DNSClass::read(src).ok()?;
    let ttl = src.read_u32().ok()?.unverified();
    let size = usize::from(src.read_u16().ok()?.unverified());
    let end = src.index() + size;
    if size > src.len() || size < 8 {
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
    let mut record = Record::from_rdata(owner, ttl, RData::NAPTR(naptr));
    record.set_dns_class(class);
    Some(record)
}

#[cfg(test)]
mod tests {
    use super::*;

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
