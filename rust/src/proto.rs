//! Minimal safe Protobuf wire encoder/decoder for GeoSite/GeoIP, cache v3
//! dumps, and Go trace v2 varints.
use anyhow::{Context, Result, bail};

const MAX_GROUP_DEPTH: u8 = 100;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum WireType {
    Varint = 0,
    SixtyFourBit = 1,
    LengthDelimited = 2,
    StartGroup = 3,
    EndGroup = 4,
    ThirtyTwoBit = 5,
}

pub fn encode_varint(mut value: u64, out: &mut Vec<u8>) {
    loop {
        if value < 0x80 {
            out.push(value as u8);
            return;
        }
        out.push(((value & 0x7F) | 0x80) as u8);
        value >>= 7;
    }
}

pub fn encode_tag(tag: u32, wire_type: WireType, out: &mut Vec<u8>) {
    encode_varint((u64::from(tag) << 3) | u64::from(wire_type as u8), out);
}

pub fn encode_bytes_field(tag: u32, value: &[u8], out: &mut Vec<u8>) {
    if !value.is_empty() {
        encode_tag(tag, WireType::LengthDelimited, out);
        encode_varint(value.len() as u64, out);
        out.extend_from_slice(value);
    }
}

pub fn encode_int64_field(tag: u32, value: i64, out: &mut Vec<u8>) {
    if value != 0 {
        encode_tag(tag, WireType::Varint, out);
        encode_varint(value as u64, out);
    }
}

pub fn encode_message_field(tag: u32, encoded: &[u8], out: &mut Vec<u8>) {
    encode_tag(tag, WireType::LengthDelimited, out);
    encode_varint(encoded.len() as u64, out);
    out.extend_from_slice(encoded);
}

pub fn decode_varint(buf: &mut &[u8]) -> Result<u64> {
    let bytes = *buf;
    if let Some(&first) = bytes.first()
        && first < 0x80
    {
        *buf = &bytes[1..];
        return Ok(u64::from(first));
    }
    let mut value = 0u64;
    for (i, &byte) in bytes.iter().take(10).enumerate() {
        if i == 9 && byte > 1 {
            bail!("invalid varint");
        }
        value |= u64::from(byte & 0x7F) << (i * 7);
        if byte < 0x80 {
            *buf = &bytes[i + 1..];
            return Ok(value);
        }
    }
    bail!("truncated varint")
}

pub fn decode_length_delimiter(buf: &mut &[u8]) -> Result<usize> {
    let len = decode_varint(buf)?;
    usize::try_from(len).context("length delimiter exceeds usize")
}

pub fn decode_bytes<'a>(buf: &mut &'a [u8]) -> Result<&'a [u8]> {
    let len = decode_length_delimiter(buf)?;
    let (value, rest) = buf.split_at_checked(len).context("truncated bytes field")?;
    *buf = rest;
    Ok(value)
}

pub fn decode_key(buf: &mut &[u8]) -> Result<(u32, WireType)> {
    let key = decode_varint(buf)?;
    if key > u64::from(u32::MAX) {
        bail!("invalid field key");
    }
    let tag = (key >> 3) as u32;
    if tag == 0 {
        bail!("invalid zero field tag");
    }
    let wire_type = match key & 7 {
        0 => WireType::Varint,
        1 => WireType::SixtyFourBit,
        2 => WireType::LengthDelimited,
        3 => WireType::StartGroup,
        4 => WireType::EndGroup,
        5 => WireType::ThirtyTwoBit,
        _ => bail!("invalid wire type"),
    };
    Ok((tag, wire_type))
}

pub fn skip_field(wire_type: WireType, tag: u32, buf: &mut &[u8], depth: u8) -> Result<()> {
    match wire_type {
        WireType::Varint => {
            decode_varint(buf)?;
            Ok(())
        }
        WireType::SixtyFourBit => {
            let (_, rest) = buf.split_at_checked(8).context("truncated 64-bit field")?;
            *buf = rest;
            Ok(())
        }
        WireType::LengthDelimited => {
            decode_bytes(buf)?;
            Ok(())
        }
        WireType::StartGroup => {
            if depth >= MAX_GROUP_DEPTH {
                bail!("protobuf group recursion limit exceeded");
            }
            loop {
                let (inner_tag, inner_ty) = decode_key(buf)?;
                if inner_ty == WireType::EndGroup {
                    if inner_tag != tag {
                        bail!("mismatched end group tag");
                    }
                    return Ok(());
                }
                skip_field(inner_ty, inner_tag, buf, depth + 1)?;
            }
        }
        WireType::EndGroup => bail!("unexpected end group"),
        WireType::ThirtyTwoBit => {
            let (_, rest) = buf.split_at_checked(4).context("truncated 32-bit field")?;
            *buf = rest;
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn varint_round_trip_and_limits() {
        for value in [
            0u64,
            1,
            127,
            128,
            16_383,
            16_384,
            u64::from(u32::MAX),
            i64::MAX as u64,
            (-1i64) as u64,
            u64::MAX,
        ] {
            let mut buf = Vec::new();
            encode_varint(value, &mut buf);
            let mut slice = buf.as_slice();
            assert_eq!(decode_varint(&mut slice).unwrap(), value);
            assert!(slice.is_empty());
        }
        // Reject overflow (>64 bits) and truncated varints.
        assert!(decode_varint(&mut &[0x80u8; 10][..]).is_err());
        assert!(
            decode_varint(&mut &[0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x02][..])
                .is_err()
        );
        assert!(decode_varint(&mut &[0x80u8][..]).is_err());
        assert!(decode_varint(&mut &[][..]).is_err());
    }

    #[test]
    fn key_and_group_skipping() {
        // Reject tag 0 and invalid wire types 6/7.
        assert!(decode_key(&mut &[0x00u8][..]).is_err());
        assert!(decode_key(&mut &[0x06u8][..]).is_err());
        assert!(decode_key(&mut &[0x0eu8][..]).is_err());

        // StartGroup(tag=2) { varint(tag=1)=42, 32bit(tag=3), 64bit(tag=4), bytes(tag=5)="hi" } EndGroup(tag=2)
        let mut buf = Vec::new();
        encode_tag(2, WireType::StartGroup, &mut buf);
        encode_tag(1, WireType::Varint, &mut buf);
        encode_varint(42, &mut buf);
        encode_tag(3, WireType::ThirtyTwoBit, &mut buf);
        buf.extend_from_slice(&[1, 2, 3, 4]);
        encode_tag(4, WireType::SixtyFourBit, &mut buf);
        buf.extend_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
        encode_bytes_field(5, b"hi", &mut buf);
        encode_tag(2, WireType::EndGroup, &mut buf);
        encode_int64_field(6, -99, &mut buf);

        let mut slice = buf.as_slice();
        let (tag, ty) = decode_key(&mut slice).unwrap();
        assert_eq!((tag, ty), (2, WireType::StartGroup));
        skip_field(ty, tag, &mut slice, 0).unwrap();
        let (tag, ty) = decode_key(&mut slice).unwrap();
        assert_eq!((tag, ty), (6, WireType::Varint));
        assert_eq!(decode_varint(&mut slice).unwrap() as i64, -99);
        assert!(slice.is_empty());

        // Unmatched EndGroup and mismatched EndGroup tag fail.
        assert!(skip_field(WireType::EndGroup, 2, &mut &[][..], 0).is_err());
        let mut bad = Vec::new();
        encode_tag(3, WireType::EndGroup, &mut bad);
        assert!(skip_field(WireType::StartGroup, 2, &mut bad.as_slice(), 0).is_err());
    }
}
