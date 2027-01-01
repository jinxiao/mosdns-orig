//! Single-question DNS codec. Only emit pointers into our literal question.
//! Validate simple answer sets in place. Decode other replies with Hickory.
mod decode;
pub(crate) mod extra;
mod legacy;
mod octet_reply;
pub(crate) use decode::decode_message;
use hickory_proto::op::{Edns, Message, MessageType, OpCode};
pub(crate) use legacy::walk_name;
pub(crate) use octet_reply::pack_snapshot;
use std::{borrow::Cow, net::IpAddr};

pub fn word(b: &[u8], at: usize) -> u16 {
    u16::from_be_bytes([b[at], b[at + 1]])
}

#[derive(Clone)]
pub struct Reply {
    pub options: Option<std::sync::Arc<[u8]>>,
    pub data: Vec<u8>,
    pub cacheable: bool,
    pub rcode: u16,
}

#[derive(Debug)]
pub struct PackError {
    pub rcode: u16,
    pub reason: &'static str,
}

pub struct Meta {
    pub server_name: String,
    pub url_path: Vec<u8>,
}

#[derive(Clone)]
pub struct Query<'a> {
    raw: Cow<'a, [u8]>,
    end: usize,
    limit: usize,
    edns: bool,
    dnssec: bool,
    probe: bool,
    outgoing: Option<std::sync::Arc<Vec<u8>>>,
    rewrites: u8,
    pub spelling: Option<std::sync::Arc<str>>,
    pub client: Option<IpAddr>,
    pub meta: Option<std::sync::Arc<Meta>>,
}

fn complete_reply(wire: &[u8], message: &Message) -> bool {
    usize::from(word(wire, 6)) == message.answers().len()
        && usize::from(word(wire, 8)) == message.name_servers().len()
        && usize::from(word(wire, 10))
            == message.additionals().len()
                + usize::from(message.extensions().is_some())
                + message.signature().len()
}

// A fresh encoder has no prior names to compress against. This keeps
// SVCB and HTTPS targets literal (RFC 9460) and preserves the original
// casing of SRV targets. Never copy pointers from the incoming wire.
pub(crate) fn encode_reply(
    message: &mut Message,
    source: &[u8],
) -> Result<Vec<u8>, hickory_proto::ProtoError> {
    use hickory_proto::{
        rr::{RData, Record, RecordType, rdata::NULL},
        serialize::binary::BinEncodable,
    };
    fn preserve(records: &mut [Record]) -> Result<bool, hickory_proto::ProtoError> {
        let mut legacy = false;
        for record in records {
            let (code, bytes) = match record.data() {
                RData::SRV(srv) if srv.target().iter().flatten().any(u8::is_ascii_uppercase) => {
                    (RecordType::SRV, srv.to_bytes()?)
                }
                RData::Unknown { code, .. } => {
                    legacy |= legacy::compressible((*code).into());
                    continue;
                }
                RData::HTTPS(v) => (RecordType::HTTPS, v.to_bytes()?),
                RData::SVCB(v) => (RecordType::SVCB, v.to_bytes()?),
                _ => continue,
            };
            record.set_data(RData::Unknown {
                code,
                rdata: NULL::with(bytes),
            });
        }
        Ok(legacy)
    }
    let mut legacy = preserve(message.answers_mut())?;
    legacy |= preserve(message.name_servers_mut())?;
    legacy |= preserve(message.additionals_mut())?;
    let mut wire = if legacy {
        legacy::encode(message)?
    } else {
        message.to_vec()?
    };
    // Name expansion or an added CNAME can exceed the 16-bit frame.
    // Never pass a shortened message to the ordinary record packer if
    // the missing suffix could have carried a signature or transaction.
    if !complete_reply(&wire, message)
        && (!message.signature().is_empty()
            || message
                .answers()
                .iter()
                .chain(message.name_servers())
                .chain(message.additionals())
                .any(|rr| matches!(u16::from(rr.record_type()), 24 | 46 | 249 | 250)))
    {
        return Err("truncated signed or transaction response".into());
    }
    // Hickory has no field for Z. Go retains it when re-encoding an
    // upstream response, even after a redirect or snapshot restore.
    wire[3] |= source[3] & 0x40;
    Ok(wire)
}

// Only accept complete, uncompressed RRsets pointing to the exact question.
// Any other layout goes through the normal message decoder.
fn literal_answers(mut records: &[u8], count: usize, fields: &[u8]) -> Option<()> {
    let kind = word(fields, 0);
    for _ in 0..count {
        let head = records.get(..12)?;
        if head[..2] != [192, 12] || &head[2..6] != fields {
            return None;
        }
        let (body, rest) = records[12..].split_at_checked(usize::from(word(head, 10)))?;
        match kind {
            16 => {
                if !extra::strings(kind, body) {
                    return None;
                }
            }
            64 | 65 => decode::binding(body, false)?,
            33 | 35 => {
                let target = if kind == 33 {
                    body.get(6..)?
                } else {
                    let mut value = body.get(4..)?;
                    for _ in 0..3 {
                        value = value.get(1 + usize::from(*value.first()?)..)?;
                    }
                    value
                };
                domain::base::Name::from_slice(target).ok()?;
            }
            _ => return None,
        }
        records = rest;
    }
    records.is_empty().then_some(())
}

pub type UpstreamBuf = smallvec::SmallVec<[u8; 320]>;

fn opt_bytes(dnssec: bool) -> [u8; 11] {
    [
        0,
        0,
        41,
        4,
        176,
        0,
        0,
        if dnssec { 128 } else { 0 },
        0,
        0,
        0,
    ]
}

fn opt(out: &mut Vec<u8>, dnssec: bool) {
    out.extend_from_slice(&opt_bytes(dnssec));
    out[11] = 1;
}

trait PacketBuf {
    fn push_slice(&mut self, bytes: &[u8]);
    fn as_mut_bytes(&mut self) -> &mut [u8];
}

impl PacketBuf for Vec<u8> {
    fn push_slice(&mut self, bytes: &[u8]) {
        self.extend_from_slice(bytes);
    }
    fn as_mut_bytes(&mut self) -> &mut [u8] {
        self
    }
}

impl PacketBuf for UpstreamBuf {
    fn push_slice(&mut self, bytes: &[u8]) {
        self.extend_from_slice(bytes);
    }
    fn as_mut_bytes(&mut self) -> &mut [u8] {
        self
    }
}

pub(crate) fn special(b: u8) -> bool {
    matches!(b, b'.' | b' ' | 39 | b'@' | b';' | b'(' | b')' | b'"' | 92)
}

pub fn push_label(name: &mut String, label: &[u8]) {
    let start = name.len();
    push_literal(name, label);
    name[start..].make_ascii_lowercase();
}

pub fn push_literal(name: &mut String, label: &[u8]) {
    if !name.is_empty() {
        name.push('.');
    }
    write_label(name, label).unwrap();
}

pub(crate) fn write_label(name: &mut impl std::fmt::Write, label: &[u8]) -> std::fmt::Result {
    for &b in label {
        if special(b) {
            name.write_char('\\')?;
            name.write_char(char::from(b))?;
        } else if !b.is_ascii_graphic() {
            write!(name, "\\{b:03}")?;
        } else {
            name.write_char(char::from(b))?;
        }
    }
    Ok(())
}

// Go uses RFC 3597 encoding for every gap in its registry. The data is
// opaque even when another registry assigns a mnemonic to the type.
fn unassigned_type(kind: u16) -> bool {
    matches!(kind, 11 | 22 | 38 | 40 | 54 | 66..=98 | 110..=127 | 129..=248 | 259 | 262..=32767 | 32770..=65534)
}

// A name in TypeToString does not imply an RR decoder in TypeToRR.
// These eight types keep their question mnemonics but carry RFC 3597 data.
pub(crate) fn opaque_type(kind: u16) -> bool {
    matches!(kind, 0 | 34 | 103 | 251..=254 | 65535) || unassigned_type(kind)
}

// Logging follows the Go registry, which differs from the zone parser's.
pub(crate) fn type_mnemonic(kind: u16) -> Option<&'static str> {
    match kind {
        0 => Some("None"),
        23 => Some("NSAP-PTR"),
        65535 => Some("Reserved"),
        _ if unassigned_type(kind) => None,
        _ => domain::base::iana::Rtype::from_int(kind).to_mnemonic_str(),
    }
}

// Decode DNS escapes in zone text and Go URI and CAA octet fields. Only
// presentation text needs to retain the distinction of an escaped dot.
pub fn escaped_octets(mut data: &[u8]) -> impl Iterator<Item = (u8, bool)> {
    std::iter::from_fn(move || next_octet(&mut data))
}

pub(crate) fn next_octet(data: &mut &[u8]) -> Option<(u8, bool)> {
    let (&first, tail) = data.split_first()?;
    *data = tail;
    if first != b'\\' {
        return Some((first, false));
    }
    if let Some(digits) = data.get(..3).filter(|v| v.iter().all(u8::is_ascii_digit)) {
        let n = digits
            .iter()
            .fold(0u16, |n, b| n * 10 + u16::from(b - b'0'));
        *data = &data[3..];
        return Some((n as u8, false));
    }
    let (&next, tail) = data.split_first()?;
    *data = tail;
    Some((next, next == b'.'))
}

impl Query<'static> {
    pub fn forwarded_octets(&self) -> Result<Option<Self>, &'static str> {
        if !self.has_extra() {
            return Ok(None);
        }
        self.repack_octets()
    }

    // The sole additional has already been validated, with its owner
    // expanded. Repack once before racing the transports. Keep the original
    // question for debug_print, local replies and subsequent rule calls.
    #[cold]
    fn repack_octets(&self) -> Result<Option<Self>, &'static str> {
        use domain::base::ParsedRecord;
        use octseq::parse::Parser;
        let mut src = Parser::from_ref(self.raw.as_ref());
        src.advance(self.end)
            .map_err(|_| "missing additional record")?;
        let rr = ParsedRecord::parse(&mut src).map_err(|_| "invalid additional record")?;
        let offset = src.pos() - usize::from(rr.rdlen());
        // Only the final octet string is escaped. Preserve both URI
        // integers or the entire CAA flags, tag length and tag.
        let prefix = match rr.rtype().to_int() {
            256 => 4,
            257 => 2 + usize::from(*self.raw.get(offset + 1).ok_or("missing CAA tag length")?),
            _ => return Ok(None),
        };
        let value = self
            .raw
            .get(offset + prefix..)
            .ok_or("short octet record")?;
        if value.len() > 1025 {
            return Err("octet string exceeds packing limit");
        }
        if !value.contains(&b'\\') {
            return Ok(None);
        }
        let mut q = self.clone();
        let packet = q.raw.to_mut();
        packet.truncate(offset + prefix);
        packet.extend(escaped_octets(value).map(|(byte, _)| byte));
        let len = (packet.len() - offset) as u16;
        packet[offset - 2..offset].copy_from_slice(&len.to_be_bytes());
        Ok(Some(q))
    }
}

// Decode a single ordinary additional RR with the original compression
// context. Store it without pointers so a later redirect can move it safely.
// RFC 3597 types carry opaque, compression-free RDATA. Never rewrite a
// signed transaction.
#[cold]
fn ordinary_additional(packet: &[u8], end: usize, allow_trailing: bool) -> Option<Cow<'_, [u8]>> {
    use domain::{
        base::{ParsedRecord, ToName, rdata::ComposeRecordData},
        rdata::ZoneRecordData,
    };
    use octseq::parse::Parser;
    let mut decoder = Parser::from_ref(packet);
    decoder.advance(end).ok()?;
    let rr = ParsedRecord::parse(&mut decoder).ok()?;
    if allow_trailing && decoder.remaining() != 0 {
        // Reparse the record against the declared frame so no name
        // pointer can reference discarded bytes. Only retry once.
        return ordinary_additional(&packet[..packet.len() - decoder.remaining()], end, false);
    }
    let kind = rr.rtype().to_int();
    if decoder.remaining() != 0
        || matches!(kind, 41 | 249 | 250)
        || (kind == 255 && rr.rdlen() != 0)
    {
        return None;
    }
    // SIG(0) authenticates the transaction and cannot survive a rewrite.
    // A SIG for a nonzero RR type covers a record set, independent of the
    // question. Validate the signer name before moving that record.
    let data = &packet[packet.len() - usize::from(rr.rdlen())..];
    if kind == 24 && !extra::rrset_sig(data) {
        return None;
    }
    if rr.rdlen() == 0 && !opaque_type(kind) {
        let len = extra::empty_len(kind)?;
        let mut out = Vec::with_capacity(end + 255 + 10 + len);
        out.extend_from_slice(&packet[..end]);
        rr.owner().compose(&mut out).ok()?;
        // Preserve the original type, class and TTL even for NONE and ANY.
        out.extend_from_slice(&packet[packet.len() - 10..packet.len() - 2]);
        out.extend_from_slice(&(len as u16).to_be_bytes());
        out.resize(out.len() + len, 0);
        return Some(Cow::Owned(out));
    }
    // Handle complete field boundaries before asking a zone parser
    // that requires every field. A nonempty partial integer, name or
    // string must still fail validation.
    let replacement = if matches!(kind, 256 | 257) {
        Some(extra::octet_data(kind, data)?)
    } else if let Some(n) = extra::missing_fields(kind, data) {
        let mut body = Cow::Borrowed(data);
        if n != 0 {
            body.to_mut().resize(data.len() + n, 0);
        }
        Some(body)
    } else if matches!((kind, data.len()), (51, 5) | (55, 4) | (63, 6..)) {
        // At the exact end of a length field, Go permits an absent
        // payload. ZONEMD's digest has no length field on the wire.
        Some(Cow::Borrowed(data))
    } else if matches!(kind, 45 | 260) {
        Some(extra::gateway(kind, packet, packet.len() - data.len()).ok()?)
    } else if matches!(kind, 18 | 21 | 23 | 26 | 36 | 55 | 58 | 107) {
        Some(Cow::Owned(legacy::expand_body(
            kind,
            packet,
            packet.len() - data.len(),
        )?))
    } else if matches!(kind, 30 | 47 | 50 | 62) {
        Some(extra::additional_bitmap(kind, packet, data)?)
    } else {
        None
    };
    if let Some(body) = replacement {
        let mut out = Vec::with_capacity(packet.len());
        out.extend_from_slice(&packet[..end]);
        rr.owner().compose(&mut out).ok()?;
        let start = packet.len() - data.len() - 10;
        out.extend_from_slice(&packet[start..start + 8]);
        out.extend_from_slice(&(body.len() as u16).to_be_bytes());
        out.extend_from_slice(&body);
        return (out.len() + 11 <= usize::from(u16::MAX)).then_some(Cow::Owned(out));
    }
    let record = rr.to_record::<ZoneRecordData<_, _>>().ok()??;
    // Transparent data must be relocatable or opaque to the reference decoder.
    let opaque = matches!(record.data(), ZoneRecordData::Unknown(_));
    let normalized = if opaque
        && kind != 24
        && !opaque_type(kind)
        && let Cow::Owned(bytes) = extra::normalize(kind, data)?
    {
        Some(bytes)
    } else {
        None
    };
    // These RDATA formats have no DNS name compression. Without an
    // owner pointer the validated record is already safe to move, so
    // local answers can keep borrowing even large opaque payloads.
    // A pointer-only owner can resolve to a flat name elsewhere in
    // the packet. Require its literal bytes at the actual RR boundary.
    if normalized.is_none()
        && (opaque || matches!(kind, 1 | 16 | 28))
        && rr
            .owner()
            .as_flat_slice()
            .is_some_and(|owner| packet[end..].starts_with(owner))
    {
        return (packet.len() + 11 <= usize::from(u16::MAX)).then_some(Cow::Borrowed(packet));
    }
    let mut out = Vec::with_capacity(packet.len());
    out.extend_from_slice(&packet[..end]);
    rr.owner().compose(&mut out).ok()?;
    rr.rtype().compose(&mut out).ok()?;
    rr.class().compose(&mut out).ok()?;
    rr.ttl().compose(&mut out).ok()?;
    // Compression expansion can overflow the 16-bit RDLENGTH. Check
    // the actual emitted length before storing it in the RR header.
    let offset = out.len();
    out.extend_from_slice(&[0, 0]);
    if let Some(bytes) = normalized {
        out.extend_from_slice(&bytes);
    } else {
        record.data().compose_rdata(&mut out).ok()?;
    }
    if out.len() + 11 > usize::from(u16::MAX) {
        return None;
    }
    let len = (out.len() - offset - 2) as u16;
    out[offset..offset + 2].copy_from_slice(&len.to_be_bytes());
    Some(Cow::Owned(out))
}

impl<'a> Query<'a> {
    pub fn parse(b: &'a [u8]) -> Option<Self> {
        Self::parse_frame(b, false)
    }

    // Like dns.Msg.Unpack, consume only the sections declared by the client.
    // Trim before caching, forwarding, or interpreting any EDNS options.
    // Internally generated probe queries still require exact sizes.
    pub fn parse_client(b: &'a [u8]) -> Option<Self> {
        Self::parse_frame(b, true)
    }

    fn parse_frame(b: &'a [u8], allow_trailing: bool) -> Option<Self> {
        // Like the Go entry handler, accept single-question requests,
        // including non-QUERY opcodes, but no answer or authority RRs. A first
        // QNAME cannot legitimately reference an earlier name in the packet.
        if b.len() < 17 || b[2] & 0x80 != 0 || b[4..10] != [0, 1, 0, 0, 0, 0] || word(b, 10) > 1 {
            return None;
        }
        let mut p = 12;
        loop {
            let n = *b.get(p)? as usize;
            if n > 63 {
                return None;
            }
            p += n + 1;
            if p > 267 {
                return None;
            }
            if n == 0 {
                break;
            }
        }
        let end = p + 4;
        let tail = b.get(end..)?;
        let edns = b[11] != 0 && tail.starts_with(&[0, 0, 41]);
        let raw;
        let mut limit = 512;
        let mut dnssec = false;
        if edns {
            if tail.len() < 11 {
                return None;
            }
            let size = 11 + usize::from(word(tail, 9));
            if !allow_trailing && tail.len() != size {
                return None;
            }
            let tail = tail.get(..size)?;
            raw = Cow::Borrowed(&b[..end + size]);
            limit = limit.max(word(tail, 3) as usize).min(65507);
            dnssec = tail[7] & 128 != 0;
            if !crate::edns::valid(&tail[11..]) {
                return None;
            }
        } else if b[11] != 0 {
            raw = ordinary_additional(b, end, allow_trailing)?;
        } else {
            if !allow_trailing && !tail.is_empty() {
                return None;
            }
            raw = Cow::Borrowed(&b[..end]);
        }
        Some(Self {
            raw,
            end,
            limit,
            edns,
            dnssec,
            probe: false,
            rewrites: 0,
            outgoing: None,
            spelling: None,
            client: None,
            meta: None,
        })
    }
    pub fn parse_stream(b: &'a [u8]) -> Option<Self> {
        // OPT advertises UDP capacity only. TCP frames have a 16-bit length.
        Some(Self {
            limit: u16::MAX as usize,
            ..Self::parse_client(b)?
        })
    }
    pub fn into_owned(self) -> Query<'static> {
        Query {
            raw: Cow::Owned(self.raw.into_owned()),
            ..self
        }
    }
    pub fn renamed(&self, name: &[u8]) -> Option<Query<'static>> {
        // Nested redirects retain the previous packet until the chain
        // unwinds. Charge at least 8 KiB per level to bound both depth and
        // memory, including unusually large EDNS options.
        let cost = self.raw.len().div_ceil(8192) as u8;
        if self.rewrites + cost > 32 {
            return None;
        }
        let mut packet = Vec::with_capacity(self.raw.len() - self.name().len() + name.len());
        packet.extend_from_slice(&self.raw[..12]);
        packet.extend_from_slice(name);
        packet.extend_from_slice(&self.raw[self.end - 4..]);
        if packet.len() + usize::from(self.has_extra()) * 11 > usize::from(u16::MAX) {
            return None;
        }
        Some(Query {
            raw: Cow::Owned(packet),
            end: 12 + name.len() + 4,
            client: self.client,
            meta: self.meta.clone(),
            limit: self.limit,
            edns: self.edns,
            dnssec: self.dnssec,
            probe: self.probe,
            rewrites: self.rewrites + cost,
            outgoing: None,
            spelling: None,
        })
    }

    pub fn matches_question(&self, reply: &[u8]) -> bool {
        reply.get(12..self.end).is_some_and(|question| {
            let n = self.end - 16;
            question[..n].eq_ignore_ascii_case(self.name())
                && question[n..] == self.raw[self.end - 4..self.end]
        }) && word(reply, 4) == 1
    }

    pub fn encode_restored(
        &self,
        source: &[u8],
        mut message: Message,
        spellings: Option<&crate::zone::Spellings>,
    ) -> Option<Vec<u8>> {
        let data = encode_reply(&mut message, source).ok()?;
        if complete_reply(&data, &message) {
            return Some(data);
        }
        // Adding an alias can exceed the DNS frame length. Do not send a
        // partial stream response, or let an omitted OPT discard UDP answers.
        if self.limit == usize::from(u16::MAX) {
            return None;
        }
        if message.extensions().is_none() {
            return Some(data);
        }
        *message.extensions_mut() = None;
        message.set_truncated(true);
        let mut data = encode_reply(&mut message, source).ok()?;
        crate::records::truncate(&mut data, self.limit - 11, false, spellings)?;
        let count = word(&data, 10) + 1;
        opt(&mut data, self.dnssec);
        data[10..12].copy_from_slice(&count.to_be_bytes());
        let ext = data.len() - 6;
        data[ext] = (u16::from(message.response_code()) >> 4) as u8;
        Some(data)
    }

    pub fn edns(&self) -> bool {
        self.edns
    }
    pub fn dnssec(&self) -> bool {
        self.dnssec
    }
    pub fn client_options(&self) -> &[u8] {
        if self.edns {
            &self.raw[self.end + 11..]
        } else {
            &[]
        }
    }

    pub fn sending(&self, options: &std::sync::Arc<Vec<u8>>) -> Option<Query<'static>> {
        if self.upstream_end() + 11 + options.len() > u16::MAX as usize {
            return None;
        }
        let mut q = self.clone().into_owned();
        q.outgoing = Some(options.clone());
        Some(q)
    }

    // Ignore only the client ID. Keep the original OPT and the outgoing
    // options separate so forwarded subnets can never share an answer.
    pub fn flight_key(&self) -> (&[u8], Option<&[u8]>) {
        (&self.raw[2..], self.outgoing.as_deref().map(Vec::as_slice))
    }
    // Same partitions as the Go v3 cache. Keep the literal wire name on
    // the hot path. Conversion to text is only needed when dumping.
    #[inline]
    pub fn cache_key<'b>(
        &self,
        dst: &'b mut [u8; 278],
        partition: crate::edns::Partition,
    ) -> Option<&'b [u8]> {
        // The v3 key has no space for other flags or extended RCODEs.
        // Never mix those upstream requests with ordinary cached queries.
        if self.spelling.is_some()
            || self.has_extra()
            || word(&self.raw, 2) & !0x0130 != 0
            || (self.edns && self.raw[self.end + 5] != 0)
        {
            return None;
        }
        let subnet = partition.bytes();
        if self.edns
            && subnet.is_empty()
            && crate::edns::first_subnet(self.client_options()).is_some()
        {
            // Never let an unprocessed client subnet use the plain cache.
            return None;
        }
        dst[0] = ((self.raw[3] & 32) >> 5)
            | ((self.raw[3] & 16) >> 3)
            | (u8::from(self.dnssec) << 2)
            | ((self.raw[2] & 1) << 3);
        dst[1..5].copy_from_slice(&self.raw[self.end - 4..self.end]);
        let start = 5 + subnet.len();
        if !subnet.is_empty() {
            dst[0] |= 16;
            dst[5..start].copy_from_slice(subnet);
        }
        let end = start + self.name().len();
        dst[start..end].copy_from_slice(self.name());
        Some(&dst[..end])
    }

    pub fn cache_opt(&self, out: &mut Vec<u8>) {
        if self.edns {
            let count = word(out, 10) + 1;
            opt(out, self.dnssec);
            out[10..12].copy_from_slice(&count.to_be_bytes());
        }
    }

    pub fn with_type(&self, kind: u16) -> Query<'static> {
        let mut q = self.clone().into_owned();
        q.raw.to_mut()[self.end - 4..self.end - 2].copy_from_slice(&kind.to_be_bytes());
        q
    }
    fn has_extra(&self) -> bool {
        !self.edns && self.raw.len() > self.end
    }
    fn upstream_end(&self) -> usize {
        if self.edns { self.end } else { self.raw.len() }
    }
    pub fn uses_address_state(&self) -> bool {
        self.raw[2] & 0x78 == 0 && !self.has_extra()
    }

    pub fn qtype(&self) -> u16 {
        word(&self.raw, self.end - 4)
    }
    pub fn qclass(&self) -> u16 {
        word(&self.raw, self.end - 2)
    }
    pub fn name(&self) -> &[u8] {
        &self.raw[12..self.end - 4]
    }
    // Convert a validated QNAME without treating a literal dot inside a
    // binary label as a separator between labels.
    pub fn dotted<'b>(&'b self, buf: &'b mut [u8; 255]) -> Option<&'b str> {
        if let Some(name) = &self.spelling {
            return Some(name);
        }
        let mut wire = self.name();
        let mut used = 0;
        while wire[0] != 0 {
            let n = wire[0] as usize;
            let label = &wire[1..=n];
            if label.iter().any(|&b| !b.is_ascii_graphic() || special(b)) {
                return None;
            }
            if used != 0 {
                buf[used] = b'.';
                used += 1;
            }
            buf[used..used + n].copy_from_slice(label);
            used += n;
            wire = &wire[1 + n..];
        }
        buf[..used].make_ascii_lowercase();
        std::str::from_utf8(&buf[..used]).ok()
    }
    pub fn escaped_name(&self) -> String {
        let mut wire = self.name();
        let mut name = String::new();
        while wire[0] != 0 {
            let n = wire[0] as usize;
            push_label(&mut name, &wire[1..=n]);
            wire = &wire[1 + n..];
        }
        name
    }

    pub fn probe(packet: &[u8]) -> Option<Query<'static>> {
        let mut q = Query::parse(packet)?.into_owned();
        q.probe = true;
        Some(q)
    }

    pub fn id(&self) -> u16 {
        word(&self.raw, 0)
    }
    pub fn debug_packet(&self, options: Option<&std::sync::Arc<Vec<u8>>>) -> Vec<u8> {
        match options {
            Some(options) => self
                .sending(options)
                .map(|q| q.packet(self.id()))
                .unwrap_or_default(),
            None => self.packet(self.id()),
        }
    }
    pub fn upstream(&self) -> Vec<u8> {
        self.packet(rand::random())
    }
    pub fn upstream_buf(&self) -> UpstreamBuf {
        self.upstream_buf_with_id(rand::random())
    }
    pub fn upstream_buf_with_id(&self, id: u16) -> UpstreamBuf {
        let end = self.upstream_end();
        let mut out =
            UpstreamBuf::with_capacity(end + 11 + self.outgoing.as_deref().map_or(0, Vec::len));
        out.extend_from_slice(&self.raw[..end]);
        self.finish_packet(&mut out, end, id);
        out
    }
    fn packet(&self, id: u16) -> Vec<u8> {
        let end = self.upstream_end();
        let mut out = Vec::with_capacity(end + 11 + self.outgoing.as_deref().map_or(0, Vec::len));
        out.extend_from_slice(&self.raw[..end]);
        self.finish_packet(&mut out, end, id);
        out
    }
    fn finish_packet<B: PacketBuf>(&self, out: &mut B, end: usize, id: u16) {
        out.as_mut_bytes()[..2].copy_from_slice(&id.to_be_bytes());
        if !self.probe {
            out.push_slice(&opt_bytes(self.dnssec));
            let bytes = out.as_mut_bytes();
            bytes[11] = 1 + u8::from(end != self.end);
            // Go replaces the client OPT with a version-zero OPT. The high
            // RCODE bits belong to the message, so packing restores them.
            if self.edns {
                bytes[end + 5] = self.raw[end + 5];
            }
            if let Some(options) = &self.outgoing {
                bytes[end + 9..].copy_from_slice(&(options.len() as u16).to_be_bytes());
                out.push_slice(options);
            }
        }
    }
    fn header(&self, code: u8) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.end + 40);
        out.extend(&self.raw[..self.end]);
        // dns.Msg.SetReply echoes RD and CD only for standard queries.
        let opcode = out[2] & 0x78;
        if opcode == 0 {
            out[2] = 128 | (out[2] & 1);
            out[3] = 128 | (out[3] & 16) | code;
        } else {
            out[2] = 128 | opcode;
            out[3] = 128 | code;
        }
        out[11] = 0;
        out
    }
    pub fn error(&self, code: u16) -> Vec<u8> {
        let mut out = self.header((code & 15) as u8);
        if self.edns || code > 15 {
            opt(&mut out, self.dnssec);
            let ext = out.len() - 6;
            out[ext] = (code >> 4) as u8;
        }
        out
    }
    pub fn records(&self, count: u16, records: &[u8]) -> Vec<u8> {
        let mut out = self.header(0);
        out[6..8].copy_from_slice(&count.to_be_bytes());
        out.reserve(records.len() + 11);
        out.extend_from_slice(records);
        if self.edns {
            opt(&mut out, self.dnssec);
        }
        out
    }

    pub fn no_data(&self) -> Vec<u8> {
        self.empty_reply(&[192, 12])
    }

    pub fn blocked(&self) -> Vec<u8> {
        // GenEmptyReply uses the root as SOA owner for one question.
        self.empty_reply(&[0])
    }

    fn empty_reply(&self, owner: &[u8]) -> Vec<u8> {
        // Same synthetic authority record as dnsutils.FakeSOA.
        let mut out = self.header(0);
        out[9] = 1;
        let ns = b"\x07fake-ns\x06mosdns\x04fake\x04root\0";
        let mbox = b"\x09fake-mbox\x06mosdns\x04fake\x04root\0";
        out.extend_from_slice(owner);
        out.extend([
            0,
            6,
            0,
            1,
            0,
            0,
            1,
            44,
            0,
            (ns.len() + mbox.len() + 20) as u8,
        ]);
        out.extend(ns);
        out.extend(mbox);
        for value in [2021110400u32, 1800, 900, 604800, 86400] {
            out.extend(value.to_be_bytes());
        }
        if self.edns {
            opt(&mut out, self.dnssec);
        }
        out
    }

    pub fn local(&self, ips: &[IpAddr]) -> Option<Vec<u8>> {
        self.addresses(ips, 300)
    }
    pub fn addresses(&self, ips: &[IpAddr], ttl: u32) -> Option<Vec<u8>> {
        let mut out = self.header(0);
        let mut count = 0u16;
        for ip in ips {
            let v4;
            let v6;
            let data = match (self.qtype(), ip) {
                (1, IpAddr::V4(a)) => {
                    v4 = a.octets();
                    v4.as_slice()
                }
                (28, IpAddr::V6(a)) => {
                    v6 = a.octets();
                    v6.as_slice()
                }
                _ => continue,
            };
            out.extend([192, 12, 0, self.qtype() as u8, 0, 1]);
            out.extend(ttl.to_be_bytes());
            out.extend([0, data.len() as u8]);
            out.extend(data);
            count += 1;
            // Cache complete RRsets before applying the client transport limit.
            if out.len() > self.limit.max(crate::cache::MAX_WIRE) {
                break;
            }
        }
        if count == 0 {
            return None;
        }
        out[6..8].copy_from_slice(&count.to_be_bytes());
        if self.edns {
            opt(&mut out, self.dnssec)
        }
        Some(out)
    }
    pub fn finish_with_options(
        &self,
        out: Vec<u8>,
        options: &[u8],
        spellings: Option<&crate::zone::Spellings>,
    ) -> Result<Vec<u8>, PackError> {
        if options.is_empty() || !self.edns {
            return self.finish_limit(out, self.limit, spellings);
        }
        if self.limit == usize::from(u16::MAX) && out.len() + options.len() > self.limit {
            return Ok(self.error(2));
        }
        if self.end + 11 + options.len() > self.limit {
            let mut out = self.finish_limit(out, self.limit, spellings)?;
            out[2] |= 2;
            return Ok(out);
        }
        // Reserve the client-facing options once, before walking any records.
        let mut out = self.finish_limit(out, self.limit - options.len(), spellings)?;
        let end = out.len();
        if end < 11 || out[end - 11..end - 8] != [0, 0, 41] || word(&out, end - 2) != 0 {
            return Ok(self.error(2));
        }
        out[end - 2..].copy_from_slice(&(options.len() as u16).to_be_bytes());
        out.extend_from_slice(options);
        Ok(out)
    }

    pub fn finish_diagnostic(
        &self,
        mut out: Vec<u8>,
        spellings: Option<&crate::zone::Spellings>,
    ) -> Vec<u8> {
        // Status traces inspect the in-memory result. Stream listeners
        // have no UDP budget and never run the client message packer here.
        if self.limit == usize::from(u16::MAX) {
            return out;
        }
        if crate::records::rcode(&out) <= 15 {
            return self
                .finish_limit(out, self.limit, spellings)
                .unwrap_or_default();
        }
        // The diagnostic entry has no client OPT. Its synthetic 11-byte
        // OPT carries the in-memory extended rcode, outside the UDP budget.
        if self.needs_budget(out.len(), self.limit + 11)
            && crate::records::truncate(&mut out, self.limit + 11, true, spellings).is_none()
        {
            return self.error(2);
        }
        out
    }

    // The longest DNS character-string escape uses four bytes. Small
    // answers need no record walk and stream transports use wire size only.
    fn needs_budget(&self, size: usize, limit: usize) -> bool {
        size > limit || (self.limit != usize::from(u16::MAX) && size > limit / 4)
    }

    #[cfg(test)]
    pub fn finish(&self, out: Vec<u8>) -> Vec<u8> {
        self.finish_limit(out, self.limit, None).unwrap_or_default()
    }

    fn finish_limit(
        &self,
        mut out: Vec<u8>,
        limit: usize,
        spellings: Option<&crate::zone::Spellings>,
    ) -> Result<Vec<u8>, PackError> {
        // Match the Go entry handler: this server provides recursion even
        // when the selected upstream omits RA.
        // Keep extended errors available to matchers and health checks.
        // Go cannot pack an extended rcode without a client OPT.
        if !self.edns && word(&out, 10) != 0 {
            let rcode = crate::records::rcode(&out);
            if rcode > 15 {
                return Err(PackError {
                    rcode,
                    reason: "dns: bad extended rcode",
                });
            }
        }
        out[3] |= 128;
        if (spellings.is_none()
            || self.qtype() == 256
            || (self.qtype() == 257 && *octet_reply::GO_CAA))
            && self.may_need_defaults(&out)
            && let Some(packed) = self.pack_defaults(&out, limit, spellings)
        {
            out = packed;
        }
        // Oversized local strings are kept outside the wire buffer.
        // Charge their source length even for a tiny UDP packet. Stream
        // transports pack every answer and never truncate to a UDP budget.
        let oversized = crate::records::oversized_string(spellings);
        if (self.needs_budget(out.len(), limit)
            || (oversized.is_some() && self.limit != usize::from(u16::MAX)))
            && crate::records::truncate(&mut out, limit, self.edns, spellings).is_none()
        {
            let mut short = self.error((out[3] & 15).into());
            short[2] = out[2] | 2;
            short[3] = out[3];
            if self.edns {
                let ext = short.len() - 6;
                short[ext] = (crate::records::rcode(&out) >> 4) as u8;
            }
            return Ok(short);
        }
        if let Some((i, reason)) = oversized
            && crate::records::retained_string(&out, i)
        {
            return Err(PackError {
                rcode: crate::records::rcode(&out),
                reason,
            });
        }
        if crate::records::oversized_octets(&out) {
            return Err(PackError {
                rcode: crate::records::rcode(&out),
                reason: "dns: buffer size too small",
            });
        }
        out[..2].copy_from_slice(&self.raw[..2]);
        Ok(out)
    }
    pub fn validate(&self, data: &[u8], sent: &[u8]) -> Option<Reply> {
        self.validate_id(data, word(sent, 0))
    }

    pub fn validate_id(&self, data: &[u8], id: u16) -> Option<Reply> {
        if data.len() < 12
            || id.to_be_bytes() != data[..2]
            || word(data, 4) != 1
            || data[2] & 128 == 0
        {
            return None;
        }
        if data[2] & 0x78 != self.raw[2] & 0x78 {
            return None;
        }
        self.simple_reply(data).or_else(|| self.decode(data, id))
    }

    // Common case: an exact echo and an IN RRset pointing to that question.
    // Validate every embedded name before copying it in place.
    // No unexamined records, variable-length options or trailing bytes may
    // reach the cache via this path.
    fn simple_reply(&self, data: &[u8]) -> Option<Reply> {
        let width = match self.qtype() {
            1 => 4,
            28 => 16,
            16 | 33 | 35 | 64 | 65 => 0,
            _ => return None,
        };
        let count = usize::from(word(data, 6));
        // A root owner re-encodes as one zero byte, shorter than a
        // pointer. Let the decoder compact it before applying UDP limits.
        if count == 0
            || self.end == 17
            || self.qclass() != 1
            || data[2] & 0x7a != 0
            || data[3] & 0x0f != 0
            || word(data, 8) != 0
            || word(data, 10) > 1
            || data.get(12..self.end)? != &self.raw[12..self.end]
        {
            return None;
        }
        let end = data.len().checked_sub(usize::from(data[11]) * 11)?;
        // A server may omit OPT even though the client requested EDNS.
        // Let the full encoder handle truncation if restoring it would
        // exceed a DNS frame, including on stream transports.
        if data.len() > u16::MAX as usize || (self.edns && end > u16::MAX as usize - 11) {
            return None;
        }
        let tail = &data[end..];
        if data[11] == 1 && (tail[..3] != [0, 0, 41] || tail[5..7] != [0, 0] || word(tail, 9) != 0)
        {
            return None;
        }
        let fields = &self.raw[self.end - 4..self.end];
        let records = data.get(self.end..end)?;
        if width == 0 {
            literal_answers(records, count, fields)?;
        } else {
            if records.len() != count * (12 + width) {
                return None;
            }
            for rr in records.chunks_exact(12 + width) {
                if rr[..2] != [192, 12] || &rr[2..6] != fields || usize::from(word(rr, 10)) != width
                {
                    return None;
                }
            }
        }
        let mut out = Vec::with_capacity(end + 11);
        out.extend_from_slice(&data[..end]);
        out[11] = 0;
        if self.edns {
            opt(&mut out, self.dnssec);
        }
        Some(Reply {
            data: out,
            rcode: 0,
            options: None,
            cacheable: true,
        })
    }

    fn decode(&self, data: &[u8], id: u16) -> Option<Reply> {
        let mut m = crate::edns::decode(data)?;
        if m.message_type() != MessageType::Response
            || m.queries().len() != 1
            || !m.signature().is_empty()
        {
            return None;
        }
        // Exact echoes have already been decoded above. Keep Hickory's
        // semantic comparison for legal case changes and other encodings.
        if data.get(12..self.end) != Some(&self.raw[12..self.end])
            && m.queries() != crate::edns::decode(&self.upstream_buf_with_id(id))?.queries()
        {
            return None;
        }
        if !valid_response_records(&m) {
            return None;
        }
        let rcode = u16::from(m.response_code());
        // An upstream may supply ECS even for a plain query. Remember it
        // before replacing upstream OPT with the client's OPT.
        let options = if m.extensions().is_some() {
            let raw = data.get(crate::records::options(data)?)?;
            if !crate::edns::valid(raw) {
                return None;
            }
            (!raw.is_empty()).then(|| std::sync::Arc::<[u8]>::from(raw))
        } else {
            None
        };
        *m.extensions_mut() = (self.edns || rcode > 15).then(|| {
            let mut opt = Edns::new();
            opt.set_dnssec_ok(self.dnssec).set_max_payload(1200);
            opt
        });
        Some(Reply {
            data: encode_reply(&mut m, data).ok()?,
            options,
            cacheable: m.op_code() == OpCode::Query && rcode <= 15,
            rcode,
        })
    }
}

// Apply the same checks to network responses and restored snapshots.
pub(crate) fn valid_response_records(m: &Message) -> bool {
    // Hickory treats these types as opaque. Reject a partial
    // integer or an overlong character string before caching.
    for record in m
        .answers()
        .iter()
        .chain(m.name_servers())
        .chain(m.additionals())
    {
        if let hickory_proto::rr::RData::CSYNC(csync) = record.data() {
            // Hickory retains the original windows but accepts a trailing
            // partial window or a repeated window number.
            use hickory_proto::serialize::binary::BinEncodable;
            if !csync
                .to_bytes()
                .is_ok_and(|data| extra::valid_fields(62, &data))
            {
                return false;
            }
        } else if let hickory_proto::rr::RData::Unknown { code, rdata } = record.data() {
            let body = rdata.anything();
            let kind = u16::from(*code);
            match kind {
                20 if !body.is_empty() && !extra::strings(20, body) => return false,
                27 => {
                    if extra::missing_fields(kind, body).is_none() {
                        return false;
                    }
                }
                256 if matches!(body.len(), 1 | 3) => return false,
                _ if !extra::valid_fields(kind, body) => return false,
                _ => (),
            }
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extra_rr_redirect_and_bounds() {
        let question = b"\0\x01\x01\0\0\x01\0\0\0\0\0\x01\x01A\0\0\x01\0\x01";
        // CNAME owner and target both point into the original question.
        let rr = b"\xc0\x0c\0\x05\0\x01\0\0\0\x3c\0\x02\xc0\x0c";
        let packet = [question.as_slice(), rr].concat();
        for n in question.len()..packet.len() {
            assert!(Query::parse(&packet[..n]).is_none());
        }
        let q = Query::parse(&packet).unwrap();
        assert!(!q.edns() && !q.uses_address_state());
        assert!(q.cache_key(&mut [0; 278], Default::default()).is_none());
        let next = q.renamed(b"\x03new\0").unwrap();
        let options = std::sync::Arc::new(vec![0, 3, 0, 0]);
        let sent = next.sending(&options).unwrap().upstream();
        assert_eq!(word(&sent, 10), 2);
        assert_eq!(&sent[21..37], b"\x01A\0\0\x05\0\x01\0\0\0\x3c\0\x03\x01A\0");
        assert_eq!(&sent[37..], b"\0\0\x29\x04\xb0\0\0\0\0\0\x04\0\x03\0\0");
        assert!(
            next.sending(&std::sync::Arc::new(vec![0; 65535 - 32]))
                .is_none()
        );
        let mut bad = packet.clone();
        bad.push(0);
        assert!(Query::parse(&bad).is_none());
        for kind in [24, 41, 249, 250, 255] {
            let mut bad = packet.clone();
            bad[21..23].copy_from_slice(&u16::to_be_bytes(kind));
            assert!(Query::parse(&bad).is_none());
        }
        let mut bad = packet;
        bad[20] = 19;
        assert!(Query::parse(&bad).is_none());
    }

    #[test]
    #[ignore = "requires the stable Go toolchain"]
    fn opaque_type_registry_against_go() {
        let result = std::process::Command::new("go")
            .args(["run", "-mod=readonly", "./tests/testdata/rrtypes"])
            .output()
            .unwrap();
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        let (known, names, decoders): (
            Vec<u16>,
            std::collections::BTreeMap<u16, String>,
            Vec<u16>,
        ) = serde_json::from_slice(&result.stdout).unwrap();
        // Exercise one arbitrary answer per registered type, excluding
        // reserved values, OPT, transaction records and QTYPE-only codes.
        let samples: std::collections::BTreeMap<u16, String> =
            serde_json::from_str(include_str!("../tests/testdata/zone.json")).unwrap();
        let expected: Vec<_> = known
            .iter()
            .copied()
            .filter(|kind| !matches!(kind, 0 | 41 | 249..=255 | 65535))
            .collect();
        assert_eq!(samples.keys().copied().collect::<Vec<_>>(), expected);

        for kind in 0..=u16::MAX {
            let expected = known.binary_search(&kind).is_err();
            assert_eq!(unassigned_type(kind), expected, "type {kind}");
            assert_eq!(
                opaque_type(kind),
                decoders.binary_search(&kind).is_err(),
                "decoder {kind}"
            );
            assert_eq!(
                type_mnemonic(kind),
                names.get(&kind).map(String::as_str),
                "mnemonic {kind}"
            );
        }
    }

    #[test]
    fn uncompressed_owner_still_normalizes_additional_data() {
        let original = b"\x01A\0";
        for (kind, raw, expected) in [
            (20u16, &b"\x01a"[..], &b"\x01a\0"[..]),
            (18, &[0, 1, 192, 12], &[0, 1, 1, b'A', 0]),
            (26, &[0, 1, 0, 192, 12], &[0, 1, 0, 1, b'A', 0]),
            (55, &[0, 2, 0, 0, 192, 12], &[0, 2, 0, 0, 1, b'A', 0]),
            (58, &[0], &[0]),
            (21, &[0, 1], &[0, 1]),
            (25, &[0; 3], &[0; 4]),
            (27, &[0, 0], &[0; 3]),
            (37, &[0; 4], &[0; 5]),
            (53, &[0; 1], &[0; 3]),
            (53, &[0; 2], &[0; 3]),
            (55, &[1, 2, 255, 255], &[1, 2, 255, 255]),
            (30, &[192, 12, 0, 2, 64, 0], &[1, b'A', 0, 0, 1, 64]),
            (260, &[42], &[42, 0]),
            (260, &[0, 4], &[0, 4]),
            (260, &[42, 129], &[42, 129]),
            (42, &[0, 1, 23, 3, 192, 0, 3], &[0, 1, 23, 3, 192, 0, 2]),
            (42, &[0, 1, 24, 4, 192, 0, 2, 1], &[0, 1, 24, 3, 192, 0, 2]),
        ] {
            let mut packet = b"\0\x01\x01\0\0\x01\0\0\0\0\0\x01\x01A\0\0\x01\0\x01".to_vec();
            packet.extend(original);
            packet.extend(kind.to_be_bytes());
            packet.extend([0, 1, 0, 0, 0, 60, 0, raw.len() as u8]);
            packet.extend(raw);
            let q = Query::parse(&packet).unwrap();
            let rr = &q.raw[q.end..];
            assert_eq!(&rr[..3], original);
            assert_eq!(usize::from(word(rr, 11)), expected.len());
            assert_eq!(&rr[13..], expected);
        }
    }

    #[test]
    fn additional_sig_must_cover_a_record_set() {
        let packet = |covered: u16, suffix: &[u8]| {
            let mut packet = b"\0\x01\x01\0\0\x01\0\0\0\0\0\x01\x01A\0\0\x01\0\x01\xc0\x0c\0\x18\0\x01\0\0\0\x3c".to_vec();
            packet.extend((18 + suffix.len() as u16).to_be_bytes());
            packet.extend(covered.to_be_bytes());
            packet.extend([8, 1, 0, 0, 0, 60, 0, 0, 0, 4, 0, 0, 0, 2, 0, 1]);
            packet.extend(suffix);
            packet
        };
        for tail in [b"".as_slice(), b"\x03a", b"\x01a\0", b"\xc0\x0cabc"] {
            assert!(Query::parse(&packet(1, tail)).is_none());
        }
        for tail in [b"\0abc".as_slice(), b"\x01a\0abc"] {
            assert!(Query::parse(&packet(0, tail)).is_none());
            assert!(Query::parse(&packet(1, tail)).is_some());
        }
    }

    #[test]
    fn flat_additional_rejects_broken_fields() {
        for (kind, data) in [
            (18u16, &[0, 1, 192, 255][..]),
            (19, &[0, 0]),
            (20, &[0, 0, 0]),
            (21, &[0]),
            (23, &[1, b'a', 0, 0]),
            (25, &[0; 1]),
            (26, &[0, 1, 0, 192, 255]),
            (27, &[0, 1]),
            (29, &[0; 15]),
            (30, &[0, 1, 1, 128, 1, 1, 128]),
            (37, &[0; 3]),
            (42, &[0, 1, 33, 0]),
            (42, &[0, 2, 64, 0x82, 1]),
            (42, &[0, 1, 16, 2, 1, 0]),
            (47, &[192, 31]),
            (47, &[0, 0, 1]),
            (50, &[1, 0, 0, 0, 2, 0]),
            (50, &[1, 0, 0, 0, 0, 2, 0]),
            (50, &[1, 0, 0, 0, 0, 0, 0, 0]),
            (51, &[1, 0, 0, 0, 2, 0]),
            (55, &[1, 2, 255, 255, 0]),
            (55, &[0, 2, 0, 0, 192, 255]),
            (58, &[0, 1]),
            (62, &[0, 0, 0, 0, 0, 0, 0, 32, 1]),
            (99, b"\x03abc\x01"),
            (99, b"\x01"),
            (108, &[0; 5]),
            (108, &[0; 7]),
            (109, &[0; 7]),
            (109, &[0; 9]),
            (128, &[0]),
            (256, &[0; 3]),
            (256, &[0]),
            (257, &[0, 2, 65]),
            (45, &[0, 1, 1, 127]),
            (45, &[0, 2, 1, 127]),
            (45, &[0, 3, 1, 192, 255]),
            (260, &[0, 0x83, 192, 12]),
            (260, &[0, 1, 127, 0, 0]),
            (260, &[0, 4, 0]),
            (260, &[42, 129, 192, 0, 2, 1]),
            (260, &[42, 131, 0]),
        ] {
            let mut packet =
                b"\0\x01\x01\0\0\x01\0\0\0\0\0\x01\x01A\0\0\x01\0\x01\xc0\x0c".to_vec();
            packet.extend(kind.to_be_bytes());
            packet.extend([0, 1, 0, 0, 0, 60, 0, data.len() as u8]);
            packet.extend(data);
            assert!(Query::parse(&packet).is_none(), "{kind} {data:?}");
        }
    }

    #[test]
    fn client_discards_only_undeclared_bytes() {
        let mut packet = b"\0\x01\x01\0\0\x01\0\0\0\0\0\0\x01A\0\0\x01\0\x01".to_vec();
        let opt = [0, 0, 41, 4, 208, 0, 0, 0, 0, 0, 4, 0, 12, 0, 0];
        let extra = [192, 12, 0, 1, 0, 1, 0, 0, 0, 5, 0, 4, 1, 2, 3, 4];
        for record in [&[][..], &opt, &extra] {
            packet.truncate(19);
            packet[11] = u8::from(!record.is_empty());
            packet.extend_from_slice(record);
            for length in 0..packet.len() {
                assert!(Query::parse_client(&packet[..length]).is_none());
            }
            let expected = Query::parse(&packet).unwrap().into_owned();
            packet.extend_from_slice(b"discard-this-data");
            assert!(Query::parse(&packet).is_none());
            for q in [Query::parse_client(&packet), Query::parse_stream(&packet)] {
                let q = q.unwrap();
                assert_eq!(q.raw, expected.raw);
                assert_eq!(q.client_options(), expected.client_options());
                assert_eq!(q.flight_key(), expected.flight_key());
                assert_eq!(
                    q.cache_key(&mut [0; 278], Default::default()),
                    expected.cache_key(&mut [0; 278], Default::default())
                );
            }
        }
        // An owner pointer into a trailing label must not make that label
        // part of the declared frame.
        packet.truncate(19);
        packet.extend_from_slice(&extra);
        packet[20] = packet.len() as u8;
        packet.extend_from_slice(b"\x01b\0");
        assert!(Query::parse_client(&packet).is_none());
    }

    #[test]
    fn empty_additional_data_still_checks_type_and_frame() {
        for kind in [
            0u16, 11, 22, 24, 38, 40, 41, 54, 249, 250, 251, 252, 253, 254, 255, 65535, 6, 99,
        ] {
            let mut packet = b"\0\x01\x01\0\0\x01\0\0\0\0\0\x01\x01A\0\0\x01\0\x01\x01b\0".to_vec();
            packet.extend(kind.to_be_bytes());
            packet.extend([0, 1, 0, 0, 0, 60, 0, 0]);
            assert_eq!(
                Query::parse(&packet).is_some(),
                matches!(
                    kind,
                    0 | 6 | 11 | 22 | 38 | 40 | 54 | 99 | 251..=255 | 65535
                )
            );
            packet.push(0);
            assert!(Query::parse(&packet).is_none());
            packet.pop();
            *packet.last_mut().unwrap() = 1;
            assert!(Query::parse(&packet).is_none());
        }
    }

    #[test]
    fn unknown_rr_is_opaque_across_renames() {
        for kind in [
            11u16, 22, 38, 40, 54, 66, 98, 110, 127, 129, 248, 259, 262, 32767, 32770, 65000,
            65280, 65534,
        ] {
            for opcode in 0..16 {
                let mut question = b"\0\x01\x01\0\0\x01\0\0\0\0\0\x01\x01A\0\0\x01\0\x01".to_vec();
                question[2] |= opcode << 3;
                for data in [b"".as_slice(), b"\xc0\x0c", b"\xff\x01abc"] {
                    let mut record = b"\xff\x00\0\x01\0\0\0\x3c\0\0".to_vec();
                    record[..2].copy_from_slice(&kind.to_be_bytes());
                    record[9] = data.len() as u8;
                    record.extend_from_slice(data);
                    let flat = [question.as_slice(), b"\x01A\0", &record].concat();
                    let borrowed = Query::parse(&flat).unwrap();
                    assert!(matches!(borrowed.raw, Cow::Borrowed(_)));
                    let wire = [question.as_slice(), b"\xc0\x0c", &record].concat();
                    let q = Query::parse(&wire).unwrap();
                    assert_eq!(q.raw, borrowed.raw);
                    assert!(matches!(q.raw, Cow::Owned(_)));
                    let suffix = [question.as_slice(), b"\x01b\xc0\x0c", &record].concat();
                    let nested = Query::parse(&suffix).unwrap();
                    assert_eq!(&nested.raw[question.len()..][..5], b"\x01b\x01A\0");
                    assert!(!q.uses_address_state());
                    assert!(q.cache_key(&mut [0; 278], Default::default()).is_none());
                    let renamed = q.renamed(b"\x03new\0").unwrap();
                    let packet = renamed.upstream();
                    assert_eq!(&packet[21..24], b"\x01A\0");
                    assert_eq!(&packet[24..packet.len() - 11], record);
                    assert_eq!(word(&packet, 10), 2);
                    assert_eq!(packet[2], question[2]);
                    assert!(Query::parse(&wire[..wire.len() - 1]).is_none());
                }
            }
        }
    }

    #[test]
    fn opcode_must_match_and_never_reuse_cache() {
        let mut question = vec![0, 1, 1, 0x10, 0, 1, 0, 0, 0, 0, 0, 0, 1, 97, 0, 0, 1, 0, 1];
        for opcode in 1..=15 {
            question[2] = (opcode << 3) | 1;
            let query = Query::parse(&question).unwrap();
            assert!(query.cache_key(&mut [0; 278], Default::default()).is_none());
            let mut data = query.local(&["192.0.2.1".parse().unwrap()]).unwrap();
            let reply = query.validate(&data, &question).unwrap();
            assert_eq!(&reply.data[2..4], &[0x80 | (opcode << 3), 0x80]);
            assert!(!reply.cacheable);
            data[2] &= !0x78;
            assert!(query.validate(&data, &question).is_none());
            let mut standard = question.clone();
            standard[2] = 1;
            data[2] |= opcode << 3;
            assert!(
                Query::parse(&standard)
                    .unwrap()
                    .validate(&data, &standard)
                    .is_none()
            );
            let mut invalid = question.clone();
            for index in [7, 9] {
                invalid[index] = 1;
                assert!(Query::parse(&invalid).is_none());
                invalid[index] = 0;
            }
        }
    }

    #[test]
    fn nonstandard_query_fields_bypass_cache() {
        let mut raw = vec![0, 1, 1, 0x30, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 1];
        opt(&mut raw, true);
        let keyed = |b: &[u8]| {
            Query::parse(b)
                .unwrap()
                .cache_key(&mut [0; 278], crate::edns::Partition::default())
                .is_some()
        };
        assert!(keyed(&raw));
        for (index, mask) in [(2, 2), (2, 4), (3, 0x40), (3, 0x80), (3, 1), (22, 1)] {
            raw[index] ^= mask;
            assert!(!keyed(&raw));
            raw[index] ^= mask;
        }
        // The upstream OPT is normalized to version zero.
        raw[23] = 1;
        assert!(keyed(&raw));
    }

    #[test]
    fn root_owners_fit_within_udp_limit() {
        let raw = [0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 1];
        let q = Query::parse(&raw).unwrap();
        let data = q
            .addresses(&["192.0.2.1".parse().unwrap(); 31], 600)
            .unwrap();
        assert_eq!(data.len(), 513);
        assert!(q.simple_reply(&data).is_none());
        let out = q.finish(q.validate(&data, &raw).unwrap().data);
        assert_eq!(out.len(), 482);
        assert_eq!(word(&out, 6), 31);
        assert_eq!(out[2] & 2, 0);
    }

    #[test]
    fn reserve_response_options_before_budgeting_strings() {
        let mut raw = b"\0\x01\x01\0\0\x01\0\0\0\0\0\0\x04test\0\0\x10\0\x01".to_vec();
        opt(&mut raw, false);
        raw[25..27].copy_from_slice(&512u16.to_be_bytes());
        let query = Query::parse(&raw).unwrap();
        // 22 bytes of header and question + 12-byte answer header +
        // one length octet + 115 four-byte escapes + an 11-byte OPT = 506.
        let mut rr = vec![192, 12, 0, 16, 0, 1, 0, 0, 0, 60, 0, 116, 115];
        rr.extend([0; 115]);
        let answer = query.records(1, &rr);
        for (option, count) in [
            (&[0, 12, 0, 2, 0, 0][..], 1),
            (&[0, 12, 0, 3, 0, 0, 0][..], 0),
        ] {
            let reply = query
                .finish_with_options(answer.clone(), option, None)
                .unwrap();
            assert_eq!(word(&reply, 6), count);
            assert_eq!(reply[2] & 2 != 0, count == 0);
            assert_eq!(&reply[crate::records::options(&reply).unwrap()], option);
        }
        let stream = Query::parse_stream(&raw).unwrap();
        assert_eq!(
            word(
                &stream
                    .finish_with_options(answer, &[0, 12, 0, 3, 0, 0, 0], None)
                    .unwrap(),
                6
            ),
            1
        );
    }

    #[test]
    fn client_opt_must_fit_the_dns_frame() {
        let mut raw = vec![0, 23, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 1, b'X', 0, 0, 16, 0, 1];
        let question = Query::parse_stream(&raw).unwrap().into_owned();
        opt(&mut raw, true);
        let client = Query::parse_stream(&raw).unwrap();
        for end in [65524usize, 65525, 65535] {
            let size = end - 19 - 12;
            let mut rr = vec![192, 12, 0, 16, 0, 1, 0, 0, 0, 60];
            rr.extend_from_slice(&(size as u16).to_be_bytes());
            // Complete 255-byte strings followed by a shorter final string.
            rr.resize(12 + size, 255);
            rr[12 + size / 256 * 256] = (size % 256 - 1) as u8;
            let packet = question.records(1, &rr);
            assert_eq!(packet.len(), end);
            assert_eq!(question.simple_reply(&packet).unwrap().data, packet);
            assert_eq!(client.simple_reply(&packet).is_some(), end <= 65524);
            let accepted = client.validate(&packet, &raw).unwrap();
            let decoded = client.decode(&packet, word(&raw, 0)).unwrap();
            assert_eq!(accepted.data, decoded.data);
            assert!(accepted.data.len() <= u16::MAX as usize);
        }
    }

    #[test]
    fn literal_replies_match_full_decoder() {
        for (kind, body) in [
            (16, b"\0\x03abc\x02\xc0\x0c".as_slice()),
            (33, b"\0\x01\0\x02\0\x35\x04HoSt\0"),
            (35, b"\0\x01\0\x02\x01s\x03sip\0\x04HoSt\0"),
            (35, b"\0\x01\0\x02\x02!\xff\0\0\0"),
            (64, b"\0\0\x04HoSt\x01X\0"),
            (65, b"\0\x01\0\0\x01\0\x06\x02h2\x02h3\0\x03\0\x02\x01\xbb"),
            (64, b"\0\x01\0\0\x01\0\x03\x02\xff\x80\0\x02\0\0"),
            (
                65,
                b"\0\x01\x01X\0\0\0\0\x02\0\x01\0\x01\0\x03\x02h3\xff\0\0\x02hi",
            ),
        ] {
            for edns in [false, true] {
                let mut raw = vec![
                    0, 23, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 1, b'X', 0, 0, kind, 0, 1,
                ];
                if edns {
                    opt(&mut raw, true);
                }
                let q = Query::parse(&raw).unwrap();
                let mut rr = vec![192, 12, 0, kind, 0, 1, 0, 0, 0, 60, 0, body.len() as u8];
                rr.extend_from_slice(body);
                let mut data = q.records(3, &rr.repeat(3));
                let direct = q.simple_reply(&data).unwrap();
                assert_eq!(direct.data, q.decode(&data, word(&raw, 0)).unwrap().data);
                for i in 2..data.len() {
                    for mask in [1, 128, 255] {
                        data[i] ^= mask;
                        if word(&data, 4) == 1
                            && data[2] & 128 != 0
                            && let Some(direct) = q.simple_reply(&data)
                        {
                            let decoded = q.decode(&data, word(&raw, 0)).unwrap();
                            assert_eq!(direct.data, decoded.data, "type {kind} at {i} mask {mask}");
                            assert!(decoded.cacheable && decoded.options.is_none());
                            assert_eq!(decoded.rcode, 0);
                        }
                        data[i] ^= mask;
                    }
                }
                for end in 12..data.len() {
                    assert!(q.simple_reply(&data[..end]).is_none());
                }
                data.push(0);
                assert!(q.simple_reply(&data).is_none());
            }
        }
    }

    #[test]
    fn address_path_matches_full_decoder() {
        for (kind, ip) in [(1, "192.0.2.4"), (28, "2001:db8::4")] {
            for edns in [false, true] {
                let mut raw = vec![
                    0, 23, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 1, b'X', 0, 0, kind, 0, 1,
                ];
                if edns {
                    opt(&mut raw, true);
                }
                let q = Query::parse(&raw).unwrap();
                let mut data = q.addresses(&[ip.parse().unwrap(); 3], 600).unwrap();
                // Try every byte position, including lengths, pointers, and
                // question bytes. All accepted packets must round-trip.
                for i in 2..data.len() {
                    for mask in [0, 1, 128, 255] {
                        data[i] ^= mask;
                        if word(&data, 4) == 1
                            && data[2] & 128 != 0
                            && let Some(direct) = q.simple_reply(&data)
                        {
                            let decoded = q.decode(&data, word(&raw, 0)).unwrap();
                            assert_eq!(direct.data, decoded.data, "at {i} mask {mask}");
                            assert!(decoded.cacheable);
                            assert_eq!(decoded.rcode, 0);
                        }
                        data[i] ^= mask;
                    }
                }
                assert!(q.simple_reply(&data).is_some());
                for end in 12..data.len() {
                    assert!(q.simple_reply(&data[..end]).is_none());
                }
                data.push(0);
                assert!(q.simple_reply(&data).is_none());
            }
        }
    }
}
