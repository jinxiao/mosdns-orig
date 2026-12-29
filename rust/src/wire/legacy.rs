//! Relocate domain names that Hickory treats as opaque.
use super::word;
use hickory_proto::{
    ProtoError,
    op::Message,
    rr::{Name, RData, Record, rdata::NULL},
    serialize::binary::{BinDecodable, BinDecoder, BinEncodable, BinEncoder},
};

pub(super) fn legacy_name(record: &Record) -> bool {
    matches!(record.data(), RData::Unknown { code, .. }
        if matches!(u16::from(*code), 3 | 4 | 7..=9 | 14 | 17 | 18 | 21 | 23 | 26 | 30 | 36 | 39 | 45 | 47 | 55 | 58 | 107 | 260))
}

// Hickory carries these names as opaque RDATA. Resolve them in the
// original packet before a redirect, cache restore or field expansion
// moves their targets. Limit the decoder to the record end, but keep
// the preceding packet available for backward compression pointers.
#[cold]
pub(super) fn expand_legacy(data: &[u8], msg: Message) -> Option<Message> {
    use crate::records::after_name;
    let mut parts = msg.into_parts();
    let mut pos = 12;
    for _ in &parts.queries {
        pos = after_name(data, pos)? + 4;
    }
    let mut records = parts
        .answers
        .iter_mut()
        .chain(&mut parts.name_servers)
        .chain(&mut parts.additionals);
    for _ in
        0..usize::from(word(data, 6)) + usize::from(word(data, 8)) + usize::from(word(data, 10))
    {
        let fields = after_name(data, pos)?;
        let head = data.get(fields..fields + 10)?;
        let kind = word(head, 0);
        let start = fields + 10;
        pos = start + usize::from(word(head, 8));
        let body = data.get(start..pos)?;
        if kind == 41 {
            continue;
        }
        let rr = records.next()?;
        if u16::from(rr.record_type()) != kind {
            return None;
        }
        if !legacy_name(rr) {
            continue;
        }
        let flat = if matches!(kind, 45 | 260) {
            match super::extra::gateway(kind, &data[..pos], start).ok()? {
                std::borrow::Cow::Borrowed(_) => continue,
                std::borrow::Cow::Owned(flat) => flat,
            }
        } else {
            expand_body(kind, &data[..pos], start)?
        };
        if flat != body {
            rr.set_data(RData::Unknown {
                code: rr.record_type(),
                rdata: NULL::with(flat),
            });
        }
    }
    if records.next().is_some() {
        return None;
    }
    Some(parts.into())
}

// Walk compressed names without recursion. The consumed wire range
// ends at the first pointer, even when the pointed-to name is compressed.
// Keep following malformed pointers only within Go's bounded diagnostic
// limit, so loops report the pointer limit instead of overflowing the stack.
pub(crate) fn walk_name(
    packet: &[u8],
    mut pos: usize,
    mut emit: impl FnMut(&[u8]),
) -> Result<usize, &'static str> {
    const SHORT: &str = "buffer size too small";
    let mut end = None;
    let mut length = 0;
    let mut pointers = 0;
    let mut start = pos;
    let mut backwards = true;
    loop {
        match *packet.get(pos).ok_or(SHORT)? {
            0 => {
                if !backwards {
                    return Err("bad rdata");
                }
                emit(&[0]);
                return Ok(end.unwrap_or(pos + 1));
            }
            b @ 1..=63 => {
                let next = pos + 1 + usize::from(b);
                let label = packet.get(pos..next).ok_or(SHORT)?;
                length += label.len();
                if length >= 255 {
                    return Err("domain name exceeded 255 wire-format octets");
                }
                emit(label);
                pos = next;
            }
            64..=191 => return Err("bad rdata"),
            b => {
                let low = *packet.get(pos + 1).ok_or(SHORT)?;
                pointers += 1;
                if pointers > 126 {
                    return Err("too many compression pointers");
                }
                end.get_or_insert(pos + 2);
                pos = usize::from(u16::from_be_bytes([b & 63, low]));
                backwards &= pos < start;
                start = pos;
            }
        }
    }
}

// 'packet' ends at the RDATA boundary. Retain any fixed prefix,
// then expand only the names defined by this record's wire format.
pub(super) fn expand_body(kind: u16, packet: &[u8], start: usize) -> Option<Vec<u8>> {
    let body = packet.get(start..)?;
    let prefix = match kind {
        18 | 21 | 26 | 36 | 107 => 2,
        // A missing HIT and key at the header boundary are valid.
        // Once either payload starts, both lengths must fit.
        55 if body.len() <= 4 => {
            return super::extra::valid_fields(55, body).then(|| body.to_vec());
        }
        55 => 4 + usize::from(body[0]) + usize::from(word(body, 2)),
        _ => 0,
    };
    let mut flat = body.get(..prefix)?.to_vec();
    let mut pos = start + prefix;
    let names = match kind {
        14 | 17 | 26 | 58 => 2,
        55 => packet.len() - pos, // At least one byte per rendezvous server.
        _ => 1,
    };
    for _ in 0..names {
        if pos == packet.len() {
            break;
        }
        pos = walk_name(packet, pos, |label| flat.extend_from_slice(label)).ok()?;
        if flat.len() > usize::from(u16::MAX) {
            return None;
        }
    }
    if matches!(kind, 30 | 47) {
        let bitmap = packet.get(pos..)?;
        super::extra::windows(bitmap, |_, _| {})?;
        flat.extend_from_slice(bitmap);
    } else if pos != packet.len() {
        return None;
    }
    Some(flat)
}

// The six RFC 1035 formats below allow compression, including both
// names in MINFO. Use the final message's encoder table, never any
// offset from the upstream packet. All other types use Hickory's writer.
pub(super) fn compressible(code: u16) -> bool {
    matches!(code, 3 | 4 | 7..=9 | 14)
}

struct Output<'a>(&'a Record);

impl BinEncodable for Output<'_> {
    fn emit(&self, dst: &mut BinEncoder<'_>) -> Result<(), ProtoError> {
        let rr = self.0;
        let RData::Unknown { code, rdata } = rr.data() else {
            return rr.emit(dst);
        };
        if !compressible((*code).into()) {
            return rr.emit(dst);
        }
        rr.name().emit(dst)?;
        code.emit(dst)?;
        rr.dns_class().emit(dst)?;
        dst.emit_u32(rr.ttl())?;
        let size = dst.place::<u16>()?;
        let mut src = BinDecoder::new(rdata.anything());
        for _ in 0..if u16::from(*code) == 14 { 2 } else { 1 } {
            if src.is_empty() {
                break;
            }
            Name::read(&mut src)?.emit(dst)?;
        }
        if !src.is_empty() {
            return Err("invalid legacy name length".into());
        }
        let n = dst.len_since_place(&size);
        size.replace(dst, n as u16)
    }
}

#[cold]
pub(super) fn encode(msg: &Message) -> Result<Vec<u8>, ProtoError> {
    fn section(records: &[Record]) -> Vec<Output<'_>> {
        records.iter().map(Output).collect()
    }
    let mut wire = Vec::new();
    let mut dst = BinEncoder::new(&mut wire);
    hickory_proto::op::message::emit_message_parts(
        msg.header(),
        &mut msg.queries().iter(),
        &mut section(msg.answers()).iter(),
        &mut section(msg.name_servers()).iter(),
        &mut section(msg.additionals()).iter(),
        msg.extensions().as_ref(),
        msg.signature(),
        &mut dst,
    )?;
    Ok(wire)
}
