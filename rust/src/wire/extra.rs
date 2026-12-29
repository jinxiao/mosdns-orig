//! Additional records that domain stores as Unknown. Only accept data that
//! can move intact when a redirect changes the offsets in the DNS message.
//! Expand legacy names in the original packet before moving any data.
use super::word;
use octseq::parse::Parser;
use std::borrow::Cow;

// With RDLENGTH zero, Go skips unpacking the fields. Packing the
// resulting zero-valued RR writes its fixed-width fields and length
// octets, but no domain names or variable data. This table covers only
// the ordinary RR types accepted by the additional-record path.
pub(crate) fn empty_len(kind: u16) -> Option<usize> {
    Some(match kind {
        1..=5
        | 7..=10
        | 12
        | 14
        | 16
        | 17
        | 23
        | 28
        | 30..=32
        | 39
        | 42
        | 47
        | 49
        | 56
        | 58
        | 61
        | 99
        | 128
        | 255
        | 258
        | 261 => 0,
        19 | 100 => 1,
        13 | 15 | 18 | 20 | 21 | 26 | 36 | 44 | 64 | 65 | 105 | 107 | 257 | 260 => 2,
        27 | 45 | 52 | 53 => 3,
        25 | 43 | 48 | 55 | 57 | 59 | 60 | 101 | 102 | 256 | 32768 | 32769 => 4,
        37 | 51 => 5,
        33 | 50 | 62 | 63 | 108 => 6,
        35 => 7,
        109 => 8,
        104 | 106 => 10,
        29 => 16,
        46 => 18,
        6 => 20,
        _ => return None,
    })
}

// An unsigned response may stop after a complete integer. Keep the
// received bytes until client packing. In particular L32's missing
// locator emits no bytes, whereas NID and L64 emit an eight-byte zero.
pub(super) fn fixed_padding(kind: u16, size: usize) -> Option<usize> {
    let end = match (kind, size) {
        (25 | 43 | 48 | 57 | 59 | 60 | 32768 | 32769, 2 | 3) => 4,
        (29, 1..=4 | 8 | 12) => 16,
        (37, 2 | 4) => 5,
        (44 | 260, 1) => 2,
        (45 | 52 | 53, 1 | 2) => 3,
        (50, 1 | 2 | 4 | 5) => 6,
        (51, 1 | 2 | 4) => 5,
        (55, 1 | 2) => 4,
        (62, 4) | (63, 4 | 5) => 6,
        (104 | 106, 2) => 10,
        (105, 2) => 2,
        _ => return None,
    };
    Some(end - size)
}

// Return the actual next-owner octets and the type bitmap. Go accepts
// EOF directly after HashLength, but never partway through a nonempty
// payload. At this point a full salt and HashLength must be present.
pub(super) fn nsec3_tail(body: &[u8]) -> Option<(&[u8], &[u8])> {
    let pos = 5 + usize::from(*body.get(4)?);
    let (&n, rest) = body.get(pos..)?.split_first()?;
    if rest.is_empty() {
        return Some((&[], &[]));
    }
    rest.split_at_checked(usize::from(n))
}

// Hickory stores several fixed-format records as opaque RDATA. Do not
// accept a partial integer as a complete field or cache those bytes.
pub(crate) fn valid_fields(kind: u16, body: &[u8]) -> bool {
    let size = body.len();
    if size == 0 {
        return true;
    }
    let complete = match kind {
        50 if size > 5 => {
            nsec3_tail(body).is_some_and(|(_, bitmap)| windows(bitmap, |_, _| {}).is_some())
        }
        62 if size > 6 => windows(&body[6..], |_, _| {}).is_some(),
        51 if size > 5 => size == 5 + usize::from(body[4]),
        29 => size == 16,
        101 | 102 => size == 4,
        104 | 106 => size == 10,
        105 | 108 => size == 6,
        109 => size == 8,
        25 | 37 | 43..=45 | 48 | 50..=53 | 55 | 57 | 59 | 60 | 62 | 63 | 260 | 32768 | 32769 => {
            empty_len(kind).is_some_and(|end| size >= end)
        }
        _ => return true,
    };
    complete || fixed_padding(kind, size).is_some()
}

// A short miekg/dns record may end *between* fields, never halfway
// through an integer, character string or domain. Return the number of
// zero octets emitted for absent fields. An absent name emits no bytes.
// None means that the complete type-specific decoder must handle it.
pub(crate) fn missing_fields(kind: u16, body: &[u8]) -> Option<usize> {
    if body.is_empty() {
        return empty_len(kind);
    }
    let (mut fields, mut remaining) = match (kind, body.len()) {
        (15 | 18 | 21 | 26 | 36 | 64 | 65 | 107, 2) => return Some(0),
        (33, 2 | 4 | 6) => return Some(6 - body.len()),
        (35, 2) => return Some(5),
        (35, 4..) => (&body[4..], 3),
        (13, _) => (body, 2),
        (27, _) => (body, 3),
        (45, 3) | (260, 2) => return Some(0),
        (50, 6..) if body.len() == 6 + usize::from(body[4]) => return Some(0),
        (256, 2) => return Some(2),
        (257, 1) => return Some(1),
        _ => return fixed_padding(kind, body.len()),
    };
    while let Some(&n) = fields.first() {
        if remaining == 0 {
            return None;
        }
        fields = fields.get(1 + usize::from(n)..)?;
        remaining -= 1;
    }
    Some(remaining)
}

// Forwarders do not need to recognize the property name. Bound both
// fields by this record, with no interpretation of the policy value.
pub(crate) fn caa_fields(data: &[u8]) -> Option<(&[u8], &[u8])> {
    data.get(2..)?.split_at_checked(usize::from(data[1]))
}

// miekg/dns stops at a field boundary and fills any missing fields
// with zeroes on output. It never accepts a partial integer or tag.
pub(crate) fn octet_data(kind: u16, data: &[u8]) -> Option<Cow<'_, [u8]>> {
    match kind {
        256 if data.len() >= 4 => return Some(Cow::Borrowed(data)),
        257 if data.len() >= 2 => {
            caa_fields(data)?;
            return Some(Cow::Borrowed(data));
        }
        256 if matches!(data.len(), 0 | 2) => (),
        257 => (),
        _ => return None,
    }
    let mut full = data.to_vec();
    full.resize(empty_len(kind)?, 0);
    Some(Cow::Owned(full))
}

pub(super) fn rrset_sig(data: &[u8]) -> bool {
    let Some(rest) = data.get(18..) else {
        return false;
    };
    let mut src = Parser::from_ref(rest);
    word(data, 0) != 0 && domain::base::Name::parse(&mut src).is_ok() && src.remaining() != 0
}

// A sole additional RR is repacked before forwarding or redirection.
// An absent name emits no bytes. A present next name may use a pointer
// into the original question and must be resolved before moving the RR.
pub(super) fn additional_bitmap<'a>(
    kind: u16,
    packet: &[u8],
    data: &'a [u8],
) -> Option<Cow<'a, [u8]>> {
    if matches!(kind, 30 | 47) {
        let body = super::legacy::expand_body(kind, packet, packet.len() - data.len())?;
        let bitmap = type_bitmap(kind, &body)?;
        return Some(Cow::Owned(match compact_bitmap(&body, bitmap)? {
            Cow::Borrowed(_) => body,
            Cow::Owned(bytes) => bytes,
        }));
    }
    compact_bitmap(data, type_bitmap(kind, data)?)
}

pub(super) fn normalize(kind: u16, data: &[u8]) -> Option<Cow<'_, [u8]>> {
    let valid = match kind {
        10 => true,
        31 | 32 | 49 => !data.is_empty(),
        19 | 20 | 27 | 56 | 99 | 100 | 258 | 261 => strings(kind, data),
        25 | 57 | 32768 | 32769 => data.len() >= 4,
        29 => data.len() == 16,
        37 => data.len() >= 5,
        42 => return prefixes(data),
        53 => data.len() >= 3,
        101 | 102 => data.len() == 4,
        104 | 106 => data.len() == 10,
        105 | 108 => data.len() == 6,
        109 => data.len() == 8,
        128 => data.is_empty(),
        _ => false,
    };
    if !valid {
        return None;
    }
    if kind == 20 && usize::from(data[0]) + 1 == data.len() {
        // Go always writes a subaddress, including an absent one.
        let mut full = Vec::with_capacity(data.len() + 1);
        full.extend_from_slice(data);
        full.push(0);
        return Some(Cow::Owned(full));
    }
    Some(Cow::Borrowed(data))
}

pub(super) fn strings(kind: u16, mut data: &[u8]) -> bool {
    let mut n = 0;
    while let Some(&len) = data.first() {
        let Some(rest) = data.get(1 + usize::from(len)..) else {
            return false;
        };
        n += 1;
        data = rest;
    }
    match kind {
        19 | 100 => n == 1,
        20 => matches!(n, 1 | 2),
        27 => n == 3,
        _ => n > 0,
    }
}

// IPSECKEY and AMTRELAY share the gateway format. Only IPSECKEY
// can carry bytes after the gateway. Go uses the whole relay type
// (including its discovery bit) for decoding.
pub(crate) fn gateway(
    kind: u16,
    packet: &[u8],
    start: usize,
) -> Result<Cow<'_, [u8]>, &'static str> {
    let data = packet.get(start..).ok_or("bad rdlength")?;
    let prefix = if kind == 45 { 3 } else { 2 };
    if data.len() <= prefix {
        return Ok(Cow::Borrowed(data));
    }
    let width = match data[1] {
        1 => 4,
        2 => 16,
        3 => {
            let mut flat = data[..prefix].to_vec();
            let end = super::walk_name(packet, start + prefix, |s| flat.extend_from_slice(s))?;
            if kind == 260 && end != packet.len() {
                return Err("bad rdlength");
            }
            flat.extend_from_slice(&packet[end..]);
            if flat.len() > usize::from(u16::MAX) {
                return Err("bad rdlength");
            }
            return Ok(Cow::Owned(flat));
        }
        _ => 0,
    };
    if data.len() < prefix + width {
        return Err(if width == 4 {
            "overflow unpacking a"
        } else {
            "overflow unpacking aaaa"
        });
    }
    if kind == 260 && data.len() != prefix + width {
        return Err("bad rdlength");
    }
    Ok(Cow::Borrowed(data))
}

// Go's AMTRELAY unpacker stops after the type if the record ends
// there. Only the unflagged gateway types consume more bytes. A packet
// must consume the entire RR, while zone text in generic form need not.
pub(crate) fn amtrelay_len(data: &[u8]) -> Option<usize> {
    if data.len() <= 2 {
        return Some(data.len());
    }
    let mut src = Parser::from_ref(data);
    src.advance(2).ok()?;
    match data[1] {
        1 => src.advance(4).ok()?,
        2 => src.advance(16).ok()?,
        3 => {
            domain::base::Name::parse(&mut src).ok()?;
        }
        _ => {}
    }
    Some(src.pos())
}

fn prefixes(input: &[u8]) -> Option<Cow<'_, [u8]>> {
    let mut data = input;
    let mut out = None;
    while !data.is_empty() {
        let header = data.get(..4)?;
        let width = match word(header, 0) {
            1 => 4,
            2 => 16,
            _ => return None,
        };
        let len = header[3] & 127;
        if header[2] > width * 8 || len > width {
            return None;
        }
        let (addr, rest) = data[4..].split_at_checked(usize::from(len))?;
        if addr.last() == Some(&0) {
            return None;
        }
        // Match Go's packer: mask host bits, then omit trailing zeroes.
        let bits = header[2];
        let mut network = [0u8; 16];
        let mut size = addr.len().min(usize::from(bits.div_ceil(8)));
        network[..size].copy_from_slice(&addr[..size]);
        if bits % 8 != 0 {
            network[usize::from(bits / 8)] &= 0xff << (8 - bits % 8);
        }
        while size != 0 && network[size - 1] == 0 {
            size -= 1;
        }
        let canonical = &network[..size];
        if canonical != addr || out.is_some() {
            let bytes = out.get_or_insert_with(|| {
                let mut bytes = Vec::with_capacity(input.len());
                bytes.extend_from_slice(&input[..input.len() - data.len()]);
                bytes
            });
            bytes.extend_from_slice(&header[..3]);
            bytes.push((header[3] & 128) | size as u8);
            bytes.extend_from_slice(canonical);
        }
        data = rest;
    }
    Some(out.map_or(Cow::Borrowed(input), Cow::Owned))
}

// Go stores the set of types rather than each bitmap's wire width.
// Return the bitmap after the fixed/literal prefix. Never move an
// opaque name pointer when the surrounding packet is re-encoded.
pub(super) fn type_bitmap(kind: u16, body: &[u8]) -> Option<&[u8]> {
    match kind {
        30 | 47 => {
            let mut src = octseq::parse::Parser::from_ref(body);
            domain::base::Name::parse(&mut src).ok()?;
            body.get(src.pos()..)
        }
        50 => Some(nsec3_tail(body)?.1),
        62 => body.get(6..),
        _ => None,
    }
}

// Allocate only after finding the first redundant octet. Invalid
// windows do not produce partially rewritten record data.
pub(super) fn compact_bitmap<'a>(body: &'a [u8], bitmap: &[u8]) -> Option<Cow<'a, [u8]>> {
    let mut start = body.len() - bitmap.len();
    let mut out = None;
    windows(bitmap, |number, block| {
        if out.is_some() || block.last() == Some(&0) {
            let dst = out.get_or_insert_with(|| body[..start].to_vec());
            if let Some(last) = block.iter().rposition(|&b| b != 0) {
                dst.extend([number, (last + 1) as u8]);
                dst.extend_from_slice(&block[..=last]);
            }
        }
        start += 2 + block.len();
    })?;
    Some(out.map_or(Cow::Borrowed(body), Cow::Owned))
}

// The same window framing is used by NSEC, NSEC3, NXT and CSYNC. A
// strictly increasing window number also bounds the expanded list.
pub(crate) fn windows(data: &[u8], visit: impl FnMut(u8, &[u8])) -> Option<()> {
    bitmap_windows(data, visit).ok()
}

pub(crate) fn bitmap_windows(
    mut data: &[u8],
    mut visit: impl FnMut(u8, &[u8]),
) -> Result<(), &'static str> {
    let mut previous = None;
    while !data.is_empty() {
        let header = data.get(..2).ok_or("overflow unpacking NSEC(3)")?;
        let len = usize::from(header[1]);
        if previous.is_some_and(|window| window >= header[0]) {
            return Err("out of order NSEC(3) block in type bitmap");
        }
        if len == 0 {
            return Err("empty NSEC(3) block in type bitmap");
        }
        if len > 32 {
            return Err("NSEC(3) block too long in type bitmap");
        }
        previous = Some(header[0]);
        let (block, tail) = data[2..]
            .split_at_checked(len)
            .ok_or("overflowing NSEC(3) block in type bitmap")?;
        visit(header[0], block);
        data = tail;
    }
    Ok(())
}
