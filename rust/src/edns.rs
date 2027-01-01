//! Keep the client's options, outgoing options, upstream reply and client-
//! facing reply separate. Only recursive rules explicitly copy between them.
use crate::wire::{Query, word};
use anyhow::{Result, ensure};
use serde::Deserialize;
use std::{net::IpAddr, sync::Arc};

const ECS: u16 = 8;

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Handler {
    forward: bool,
    send: bool,
    #[serde(deserialize_with = "preset")]
    preset: Option<IpAddr>,
    mask4: u8,
    mask6: u8,
}

fn preset<'de, D: serde::Deserializer<'de>>(de: D) -> Result<Option<IpAddr>, D::Error> {
    Option::<String>::deserialize(de)?
        .filter(|s| !s.is_empty())
        .map(|s| s.parse().map_err(serde::de::Error::custom))
        .transpose()
}

impl Handler {
    pub fn new(mut args: Self) -> Result<Self> {
        ensure!(args.mask4 <= 32 && args.mask6 <= 128, "invalid ECS mask");
        if args.mask4 == 0 {
            args.mask4 = 24;
        }
        if args.mask6 == 0 {
            args.mask6 = 48;
        }
        Ok(args)
    }

    pub fn legacy(words: &[&str]) -> Result<Self> {
        Self::new(Self {
            preset: words
                .first()
                .map(|s| s.split('/').next().unwrap().parse())
                .transpose()?,
            ..Self::default()
        })
    }
}

pub enum Rule {
    Codes(Vec<u16>),
    Subnet(Handler),
}

#[derive(Default, Clone)]
pub struct State(Option<Box<Options>>);

#[derive(Default, Clone)]
struct Options {
    outgoing: Arc<Vec<u8>>,
    upstream: Option<Arc<[u8]>>,
    response: Vec<u8>,
}

// Slices include their four-byte headers. All input streams are checked
// once at the packet boundary, including zero-length options.
fn items(mut bytes: &[u8]) -> impl Iterator<Item = &[u8]> {
    std::iter::from_fn(move || {
        if bytes.is_empty() {
            return None;
        }
        let (part, rest) = bytes.split_at(4 + usize::from(word(bytes, 2)));
        bytes = rest;
        Some(part)
    })
}

pub fn valid(mut bytes: &[u8]) -> bool {
    while !bytes.is_empty() {
        if bytes.len() < 4 {
            return false;
        }
        let n = 4 + usize::from(word(bytes, 2));
        let Some(tail) = bytes.get(n..) else {
            return false;
        };
        let len = n - 4;
        let ok = match word(bytes, 0) {
            1 => len >= 18,
            2 => matches!(len, 4 | 8),
            ECS if len >= 4 => match word(bytes, 4) {
                0 => bytes[6] == 0,
                1 => bytes[6] <= 32 && bytes[7] <= 32,
                2 => bytes[6] <= 128 && bytes[7] <= 128,
                _ => false,
            },
            ECS => false,
            9 => len == 0 || len >= 4,
            11 => matches!(len, 0 | 2),
            15 | 19 => len >= 2,
            18 => domain::base::Name::from_octets(&bytes[4..n]).is_ok(),
            _ => true,
        };
        if !ok {
            return false;
        }
        bytes = tail;
    }
    true
}

pub fn first_subnet(bytes: &[u8]) -> Option<&[u8]> {
    items(bytes).find(|o| word(o, 0) == ECS)
}

// miekg/dns accepts subnet payloads shorter or longer than the prefix.
// Repack on both legs so extra bytes and host bits can never escape.
fn append(out: &mut Vec<u8>, part: &[u8]) -> Option<()> {
    // Go re-encodes structured options when packing the message. It
    // drops extra LLQ/EXPIRE octets, zero key leases and zero timeouts.
    let n = match word(part, 0) {
        ECS => return add_network(out, part[5], &part[8..], part[6], part[7]),
        1 => 18,
        2 if part.len() == 12 && part[8..] == [0; 4] => 4,
        9 if part.len() > 4 => 4,
        11 if part[4..] == [0; 2] => 0,
        _ => part.len() - 4,
    };
    if out.len() + 4 + n > u16::MAX as usize {
        return None;
    }
    if n == part.len() - 4 {
        out.extend_from_slice(part);
    } else {
        out.extend_from_slice(&part[..2]);
        out.extend_from_slice(&(n as u16).to_be_bytes());
        out.extend_from_slice(&part[4..4 + n]);
    }
    Some(())
}

fn add_network(out: &mut Vec<u8>, family: u8, ip: &[u8], bits: u8, scope: u8) -> Option<()> {
    let len = usize::from(bits.div_ceil(8));
    let end = out.len() + 8 + len;
    if end > u16::MAX as usize {
        return None;
    }
    out.extend_from_slice(&[0, 8, 0, 4 + len as u8, 0, family, bits, scope]);
    out.extend_from_slice(&ip[..len.min(ip.len())]);
    out.resize(end, 0);
    if !bits.is_multiple_of(8) {
        *out.last_mut()? &= 0xff << (8 - bits % 8);
    }
    Some(())
}

// The DNS decoder accepts only families 1/2 with full prefix bytes. Decode
// exceptional, already validated ECS as opaque data at the same offsets.
// The original option stream remains authoritative and is repacked above.
pub fn decode(data: &[u8]) -> Option<hickory_proto::op::Message> {
    if let Ok(msg) = crate::wire::decode_message(data) {
        return Some(msg);
    }
    let range = crate::records::options(data)?;
    let raw = data.get(range.clone())?;
    if !valid(raw) {
        return None;
    }
    let mut copy = std::borrow::Cow::Borrowed(data);
    let mut pos = range.start;
    for part in items(raw) {
        if word(part, 0) == ECS
            && (part[5] == 0 || part.len() < 8 + usize::from(part[6].div_ceil(8)))
        {
            copy.to_mut()[pos..pos + 2].copy_from_slice(&65000u16.to_be_bytes());
        }
        pos += part.len();
    }
    match copy {
        std::borrow::Cow::Owned(wire) => crate::wire::decode_message(&wire).ok(),
        _ => None,
    }
}

impl State {
    pub fn outgoing(&self) -> Option<&Arc<Vec<u8>>> {
        self.0
            .as_ref()
            .map(|o| &o.outgoing)
            .filter(|v| !v.is_empty())
    }

    pub fn has_subnet(&self) -> bool {
        self.outgoing().and_then(|out| first_subnet(out)).is_some()
    }

    pub fn set_upstream(&mut self, data: Option<Arc<[u8]>>) {
        if self.0.is_some() || data.is_some() {
            self.0.get_or_insert_with(Box::default).upstream = data;
        }
    }

    pub fn response(&self) -> &[u8] {
        self.0.as_ref().map_or(&[], |o| &o.response)
    }

    pub fn adopt(&mut self, other: Self) -> bool {
        let compatible = self
            .partition()
            .is_some_and(|p| other.partition() == Some(p));
        if let Some(other) = other.0 {
            let own = self.0.get_or_insert_with(Box::default);
            own.upstream = other.upstream;
            own.response = other.response;
        }
        compatible
    }

    // Return whether an enclosing callback should echo upstream options.
    pub fn enter(&mut self, q: &Query, rule: &Rule) -> Option<bool> {
        let client = q.client_options();
        match rule {
            Rule::Codes(codes) => {
                if !q.edns() || codes.is_empty() {
                    return Some(false);
                }
                let opts = self.0.get_or_insert_with(Box::default);
                for part in items(client).filter(|o| codes.binary_search(&word(o, 0)).is_ok()) {
                    append(Arc::make_mut(&mut opts.outgoing), part)?;
                }
                Some(true)
            }
            Rule::Subnet(h) => {
                if q.qclass() != 1 || self.has_subnet() {
                    return Some(false);
                }
                if h.forward
                    && let Some(part) = first_subnet(client)
                {
                    let opts = self.0.get_or_insert_with(Box::default);
                    append(Arc::make_mut(&mut opts.outgoing), part)?;
                    return Some(true);
                }
                if let Some(ip) = h.preset.or(q.client.filter(|_| h.send)) {
                    let out = Arc::make_mut(&mut self.0.get_or_insert_with(Box::default).outgoing);
                    match ip.to_canonical() {
                        IpAddr::V4(v) => add_network(out, 1, &v.octets(), h.mask4, 0)?,
                        IpAddr::V6(v) => add_network(out, 2, &v.octets(), h.mask6, 0)?,
                    }
                }
                Some(false)
            }
        }
    }

    pub fn leave(&mut self, rule: &Rule) -> Option<()> {
        let Some(opts) = &mut self.0 else {
            return Some(());
        };
        let Some(upstream) = &opts.upstream else {
            return Some(());
        };
        match rule {
            Rule::Codes(codes) => {
                for part in items(upstream).filter(|o| codes.binary_search(&word(o, 0)).is_ok()) {
                    append(&mut opts.response, part)?;
                }
            }
            Rule::Subnet(_) => {
                if let Some(part) = first_subnet(upstream) {
                    append(&mut opts.response, part)?;
                }
            }
        }
        Some(())
    }
}

// Go v3 keys store family, source length and just the masked network bytes.
// A zero family here means no ECS. A wire family of zero is never cached.
#[derive(Clone, Copy, Default, Eq, PartialEq)]
pub struct Partition([u8; 18]);

impl Partition {
    pub fn bytes(&self) -> &[u8] {
        if self.0[0] == 0 {
            &[]
        } else {
            &self.0[..2 + usize::from(self.0[1].div_ceil(8))]
        }
    }

    pub fn display_subnet(&self) -> Option<String> {
        match self.0[0] {
            1 => {
                let ip = std::net::Ipv4Addr::from([self.0[2], self.0[3], self.0[4], self.0[5]]);
                Some(format!("{ip}/{}", self.0[1]))
            }
            2 => {
                let octets: [u8; 16] = self.0[2..18].try_into().unwrap();
                let ip = std::net::Ipv6Addr::from(octets);
                Some(format!("{ip}/{}", self.0[1]))
            }
            _ => None,
        }
    }

    fn parse(raw: &[u8], query: bool) -> Option<Self> {
        let mut part = Self::default();
        for ecs in items(raw).filter(|p| word(p, 0) == ECS) {
            if part.0[0] != 0 || ecs[5] == 0 || (query && ecs[7] != 0) {
                return None;
            }
            part.0[..2].copy_from_slice(&ecs[5..7]);
            let len = usize::from(ecs[6].div_ceil(8));
            let n = len.min(ecs.len() - 8);
            part.0[2..2 + n].copy_from_slice(&ecs[8..8 + n]);
            if !ecs[6].is_multiple_of(8) {
                part.0[1 + len] &= 0xff << (8 - ecs[6] % 8);
            }
        }
        Some(part)
    }

    pub fn from_key(key: &[u8]) -> Option<Self> {
        let mut part = Self::default();
        if *key.first()? & 16 != 0 {
            let max = match *key.get(5)? {
                1 => 32,
                2 => 128,
                _ => return None,
            };
            let bits = *key.get(6)?;
            if bits > max {
                return None;
            }
            let len = 2 + usize::from(bits.div_ceil(8));
            part.0[..len].copy_from_slice(key.get(5..5 + len)?);
            if !bits.is_multiple_of(8) && part.0[len - 1] & (0xff >> (bits % 8)) != 0 {
                return None;
            }
        }
        Some(part)
    }

    // Distinguish an absent upstream ECS from an ambiguous or mismatched
    // subnet. Keep the original scope for enclosing handlers on cache hits.
    pub fn scope(&self, raw: &[u8]) -> Option<Option<Arc<[u8]>>> {
        if raw.is_empty() {
            return Some(None);
        }
        if !valid(raw) {
            return None;
        }
        let Some(ecs) = first_subnet(raw) else {
            return Some(None);
        };
        if Self::parse(raw, false)? != *self {
            return None;
        }
        let mut option = Vec::with_capacity(24);
        append(&mut option, ecs)?;
        Some(Some(option.into()))
    }
}

impl State {
    pub fn partition(&self) -> Option<Partition> {
        match self.outgoing() {
            Some(raw) => Partition::parse(raw, true),
            None => Some(Partition::default()),
        }
    }

    pub fn upstream(&self) -> &[u8] {
        self.0
            .as_ref()
            .and_then(|o| o.upstream.as_deref())
            .unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_known_options_and_masks() {
        for code in [1u16, 2, 8, 9, 11, 15, 18, 19] {
            assert!(!valid(&[0, code as u8, 0, 1, 1]));
        }
        for [family, bits, scope] in [
            [0, 1, 0],
            [1, 33, 0],
            [1, 0, 33],
            [2, 129, 0],
            [2, 0, 129],
            [3, 0, 0],
        ] {
            assert!(!valid(&[0, 8, 0, 4, 0, family, bits, scope]));
        }
    }

    #[test]
    fn normalize_both_legs_and_stream_limit() {
        let bare =
            b"\0\x01\x01\0\0\x01\0\0\0\0\0\x01\x04test\0\0\x01\0\x01\0\0\x29\x04\xd0\0\0\0\0";
        for (body, expected) in [
            (
                &[0, 1, 24, 0, 192, 0, 2, 99][..],
                &[0, 1, 24, 0, 192, 0, 2][..],
            ),
            (
                &[0, 1, 25, 0, 192, 0, 2, 255],
                &[0, 1, 25, 0, 192, 0, 2, 128],
            ),
            (&[0, 0, 0, 0], &[0, 0, 0, 0]),
            (&[0, 2, 17, 0, 32, 1], &[0, 2, 17, 0, 32, 1, 0]),
        ] {
            let mut packet = bare.to_vec();
            packet.extend_from_slice(&[0, body.len() as u8 + 4, 0, 8, 0, body.len() as u8]);
            packet.extend_from_slice(body);
            let q = Query::parse_stream(&packet).unwrap();
            let mut answer = packet.clone();
            answer[2] |= 128;
            answer[13] = b'T'; // Case-insensitive echo with legacy ECS.
            let reply = q.validate(&answer, &packet).unwrap();
            for rule in [
                Rule::Codes(vec![8]),
                Rule::Subnet(Handler {
                    forward: true,
                    ..Default::default()
                }),
            ] {
                let mut state = State::default();
                assert_eq!(state.enter(&q, &rule), Some(true));
                assert_eq!(&state.outgoing().unwrap()[4..], expected);
                state.set_upstream(reply.options.clone());
                state.leave(&rule).unwrap();
                assert_eq!(&state.response()[4..], expected);
            }
            let oversized = q
                .finish_with_options(q.error(0), &vec![0; 65520], None)
                .unwrap();
            assert_eq!(oversized[3] & 15, 2);
            assert_eq!(oversized[2] & 2, 0);
        }
    }
}
