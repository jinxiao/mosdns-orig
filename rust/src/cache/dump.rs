//! Go mosdns_cache_v3. The gzip stream contains length-prefixed protobuf
//! blocks. Never publish a partially written file or a partially read dump.
use super::{Cache, CachedWire, Entry, MAX_WIRE, Partition};
use crate::contention::Mutex;
use crate::proto::{self, WireType};
use crate::{
    records::offsets,
    wire::{push_literal, word},
};
use anyhow::{Context, Result, ensure};
use flate2::{Compression, GzBuilder, GzHeader, bufread::GzDecoder};
use hickory_proto::op::{MessageType, OpCode};
use lru::LruCache;
use std::{
    fs::File,
    io::{self, BufRead, BufReader, Read, Write},
    path::{Path, PathBuf},
    sync::{
        Arc, Weak,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tempfile::NamedTempFile;

const NAME: &str = "mosdns_cache_v3";
const MAX_BLOCK: usize = 1 << 20;

// Only this error type is safe to return to a client. In particular, don't
// expose filesystem errors, internal decoder details, or arbitrary filenames.
#[derive(Debug)]
pub(super) struct InvalidDump(pub(super) String);

impl std::fmt::Display for InvalidDump {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for InvalidDump {}

fn oversized(h: &GzHeader) -> bool {
    [h.filename(), h.comment()]
        .into_iter()
        .flatten()
        .any(|s| s.len() >= 512)
}

// A block may span gzip members. Check every header before exposing its
// payload, but only the first member carries the required version.
struct Members<R>(Option<GzDecoder<R>>);

impl<R: BufRead> Read for Members<R> {
    fn read(&mut self, dst: &mut [u8]) -> io::Result<usize> {
        while let Some(gz) = &mut self.0 {
            let n = gz.read(dst)?;
            if n != 0 || dst.is_empty() {
                return Ok(n);
            }
            if gz.get_mut().fill_buf()?.is_empty() {
                self.0 = None;
                break;
            }
            let next = GzDecoder::new(self.0.take().unwrap().into_inner());
            if next.header().is_some_and(oversized) {
                return Err(io::ErrorKind::InvalidInput.into());
            }
            self.0 = Some(next);
        }
        Ok(0)
    }
}

fn decoder<R: BufRead>(mut reader: R) -> Result<Members<R>> {
    if reader.fill_buf()?.is_empty() {
        return Err(InvalidDump("failed to read gzip header, EOF".into()).into());
    }
    let mut gz = GzDecoder::new(reader);
    let Some(header) = gz.header() else {
        let detail = match gz.read(&mut [0]) {
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => "unexpected EOF",
            _ => "gzip: invalid header",
        };
        return Err(InvalidDump(format!("failed to read gzip header, {detail}")).into());
    };
    let name = header.filename().unwrap_or_default();
    if oversized(header) {
        return Err(InvalidDump("failed to read gzip header, gzip: invalid header".into()).into());
    }
    if name != NAME.as_bytes() {
        // RFC 1952 encodes FNAME as Latin-1. Bound the diagnostic and
        // keep control characters out of the server log.
        let name = if !name.iter().any(|&c| char::from(c).is_control()) {
            name.iter().copied().map(char::from).collect::<String>()
        } else {
            "<invalid>".into()
        };
        return Err(InvalidDump(format!(
            "invalid or old cache dump, header is {name}, want {NAME}"
        ))
        .into());
    }
    Ok(Members(Some(gz)))
}

// EOF is normal only on a block boundary. Distinguish missing data from a
// short read, including when the gzip trailer is incomplete.
fn read_part(reader: &mut impl Read, mut dst: &mut [u8], header: bool) -> Result<bool> {
    let mut started = false;
    while !dst.is_empty() {
        let detail = match reader.read(dst) {
            Ok(0) if !started && header => return Ok(false),
            Ok(0) if !started => "EOF",
            Ok(0) => "unexpected EOF",
            Ok(n) => {
                started = true;
                dst = &mut dst[n..];
                continue;
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => "unexpected EOF",
            Err(e) if e.kind() == io::ErrorKind::InvalidInput => {
                if e.to_string().contains("checksum") {
                    "gzip: invalid checksum"
                } else {
                    "gzip: invalid header"
                }
            }
            Err(e) => return Err(e.into()),
        };
        let part = if header { "header" } else { "data" };
        return Err(InvalidDump(format!("failed to read block {part}, {detail}")).into());
    }
    Ok(true)
}

#[derive(Clone, Default)]
struct Cached {
    key: Vec<u8>,
    msg: Vec<u8>,
    expires: i64,
    fresh: i64,
    saved: i64,
}

impl Cached {
    fn encode_into(&self, out: &mut Vec<u8>) {
        proto::encode_bytes_field(1, &self.key, out);
        proto::encode_bytes_field(2, &self.msg, out);
        proto::encode_int64_field(3, self.expires, out);
        proto::encode_int64_field(4, self.fresh, out);
        proto::encode_int64_field(5, self.saved, out);
    }

    fn decode(mut buf: &[u8]) -> Result<Self> {
        let mut out = Self::default();
        while !buf.is_empty() {
            let (tag, ty) = proto::decode_key(&mut buf)?;
            match (tag, ty) {
                (1, WireType::LengthDelimited) => out.key = proto::decode_bytes(&mut buf)?.to_vec(),
                (2, WireType::LengthDelimited) => out.msg = proto::decode_bytes(&mut buf)?.to_vec(),
                (3, WireType::Varint) => out.expires = proto::decode_varint(&mut buf)? as i64,
                (4, WireType::Varint) => out.fresh = proto::decode_varint(&mut buf)? as i64,
                (5, WireType::Varint) => out.saved = proto::decode_varint(&mut buf)? as i64,
                (1..=5, _) => anyhow::bail!("unexpected wire type for cached field {tag}"),
                (_, _) => proto::skip_field(ty, tag, &mut buf, 0)?,
            }
        }
        Ok(out)
    }
}

#[derive(Default)]
struct Block {
    entries: Vec<Cached>,
}

impl Block {
    fn encode_to_vec(&self) -> Vec<u8> {
        let mut out = Vec::new();
        let mut entry_buf = Vec::new();
        for entry in &self.entries {
            entry_buf.clear();
            entry.encode_into(&mut entry_buf);
            proto::encode_message_field(1, &entry_buf, &mut out);
        }
        out
    }

    fn decode(mut buf: &[u8]) -> Result<Self> {
        let mut entries = Vec::new();
        while !buf.is_empty() {
            let (tag, ty) = proto::decode_key(&mut buf)?;
            match (tag, ty) {
                (1, WireType::LengthDelimited) => {
                    let raw = proto::decode_bytes(&mut buf)?;
                    entries.push(Cached::decode(raw)?);
                }
                (1, _) => anyhow::bail!("unexpected wire type for block entries"),
                (_, _) => proto::skip_field(ty, tag, &mut buf, 0)?,
            }
        }
        Ok(Self { entries })
    }
}

pub(super) struct FileOptions {
    path: PathBuf,
    interval: Duration,
    changes: AtomicU64,
    writer: Mutex<()>,
}

impl FileOptions {
    pub fn new(path: String, interval: i64) -> Result<Option<Self>> {
        if path.is_empty() {
            return Ok(None);
        }
        let ns = crate::config::seconds_ns(if interval <= 0 { 600 } else { interval });
        // Go's ticker panics on a nonpositive period. Reject it at setup.
        ensure!(ns > 0, "invalid cache dump_interval");
        Ok(Some(Self {
            path: path.into(),
            interval: Duration::from_nanos(ns as u64),
            changes: AtomicU64::new(0),
            writer: Mutex::new(()),
        }))
    }
    pub fn changed(&self) {
        self.changes.fetch_add(1, Ordering::Relaxed);
    }
}

fn dump_key(key: &[u8]) -> Vec<u8> {
    let mut name = String::new();
    let start = 5 + Partition::from_key(key)
        .expect("validated cache key")
        .bytes()
        .len();
    let mut labels = &key[start..];
    while labels[0] != 0 {
        let n = labels[0] as usize;
        push_literal(&mut name, &labels[1..=n]);
        labels = &labels[1 + n..];
    }
    name.push('.');
    let mut out = Vec::with_capacity(start + name.len());
    out.extend_from_slice(&key[..start]);
    out.extend_from_slice(name.as_bytes());
    out
}

pub(super) struct Limited<W>(pub W, pub u64);

impl<W: Write> Write for Limited<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.len() as u64 > self.1 {
            return Err(io::Error::other("cache dump exceeds transfer limit"));
        }
        let n = self.0.write(buf)?;
        self.1 -= n as u64;
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}

// Only static labels and reasons are exposed over HTTP. Use the same
// field checks as the upstream decoder, even for expired dump entries.
#[cold]
fn field_error(kind: u16, msg: &[u8], start: usize) -> Option<String> {
    use crate::wire::extra;
    let body = msg.get(start..)?;
    if matches!(kind, 45 | 260) {
        let detail = extra::gateway(kind, msg, start).err()?;
        if detail == "bad rdlength" {
            return Some("dns: bad rdlength".into());
        }
        let record = if kind == 45 { "IPSECKEY" } else { "AMTRELAY" };
        return Some(format!("{record}.GatewayHost: dns: {detail}"));
    }
    if kind == 55 && body.len() > 4 {
        let hit_end = 4 + usize::from(body[0]);
        if hit_end > body.len() {
            return Some("dns: overflow unpacking hex".into());
        }
        let names = hit_end + usize::from(word(body, 2));
        if names > body.len() {
            return Some("dns: overflow unpacking base64".into());
        }
        let mut pos = start + names;
        while pos < msg.len() {
            match crate::wire::walk_name(msg, pos, |_| {}) {
                Ok(next) => pos = next,
                Err(detail) => return Some(format!("HIP.RendezvousServers: dns: {detail}")),
            }
        }
        return None;
    }
    if matches!(kind, 30 | 47) && !body.is_empty() {
        let record = if kind == 30 { "NXT" } else { "NSEC" };
        // Keep the original pointer base, but never read past this RR.
        let next = match crate::wire::walk_name(msg, start, |_| {}) {
            Ok(next) => next,
            Err(detail) => return Some(format!("{record}.NextDomain: dns: {detail}")),
        };
        let err = extra::bitmap_windows(msg.get(next..)?, |_, _| {}).err()?;
        return Some(format!("{record}.TypeBitMap: dns: {err}"));
    }
    if extra::valid_fields(kind, body) {
        return None;
    }
    let (field, ty) = match (kind, body.len()) {
        (25, 1) => ("KEY.Flags", "uint16"),
        (29, 5..=7) => ("LOC.Latitude", "uint32"),
        (29, 9..=11) => ("LOC.Longitude", "uint32"),
        (29, 13..=15) => ("LOC.Altitude", "uint32"),
        (37, 1) => ("CERT.Type", "uint16"),
        (37, 3) => ("CERT.KeyTag", "uint16"),
        (43, 1) => ("DS.KeyTag", "uint16"),
        (48, 1) => ("DNSKEY.Flags", "uint16"),
        (50, 3) => ("NSEC3.Iterations", "uint16"),
        (51, 3) => ("NSEC3PARAM.Iterations", "uint16"),
        (50 | 51, n @ 6..) if n < 5 + usize::from(body[4]) => {
            return Some("dns: overflow unpacking hex".into());
        }
        (50, n @ 6..) => {
            let pos = 5 + usize::from(body[4]);
            if n == pos {
                ("NSEC3.HashLength", "uint8")
            } else {
                let end = pos + 1 + usize::from(body[pos]);
                let Some(bitmap) = body.get(end..) else {
                    return Some("dns: overflow unpacking base32".into());
                };
                let err = extra::bitmap_windows(bitmap, |_, _| {}).err()?;
                return Some(format!("NSEC3.TypeBitMap: dns: {err}"));
            }
        }
        (55, 3) => ("HIP.PublicKeyLength", "uint16"),
        (57, 1) => ("RKEY.Flags", "uint16"),
        (59, 1) => ("CDS.KeyTag", "uint16"),
        (60, 1) => ("CDNSKEY.Flags", "uint16"),
        (62, 1..=3) => ("CSYNC.Serial", "uint32"),
        (62, 5) => ("CSYNC.Flags", "uint16"),
        (62, 7..) => {
            let err = extra::bitmap_windows(&body[6..], |_, _| {}).err()?;
            return Some(format!("CSYNC.TypeBitMap: dns: {err}"));
        }
        (63, 1..=3) => ("ZONEMD.Serial", "uint32"),
        (101, 1..=3) => ("UID.Uid", "uint32"),
        (102, 1..=3) => ("GID.Gid", "uint32"),
        (104, 1) => ("NID.Preference", "uint16"),
        (104, 3..=9) => ("NID.NodeID", "uint64"),
        (105, 1) => ("L32.Preference", "uint16"),
        (105, 3..=5) => ("L32.Locator32", "a"),
        (106, 1) => ("L64.Preference", "uint16"),
        (106, 3..=9) => ("L64.Locator64", "uint64"),
        (108, 1..=5) => ("EUI48.Address", "uint64 as uint48"),
        (109, 1..=7) => ("EUI64.Address", "uint64"),
        (32768, 1) => ("TA.KeyTag", "uint16"),
        (32769, 1) => ("DLV.KeyTag", "uint16"),
        _ => return Some("dns: bad rdlength".into()),
    };
    Some(format!("{field}: dns: overflow unpacking {ty}"))
}

fn first_field_error(msg: &[u8], mut pos: usize) -> Option<String> {
    for _ in 0..[6, 8, 10]
        .iter()
        .map(|&i| usize::from(word(msg, i)))
        .sum::<usize>()
    {
        let start = crate::records::after_name(msg, pos)?;
        let head = msg.get(start..start + 10)?;
        pos = start + 10 + usize::from(word(head, 8));
        if let Some(detail) = field_error(word(head, 0), msg.get(..pos)?, start + 10) {
            return Some(detail);
        }
    }
    None
}

// Called only after the normal decoder rejects an entry. Go also accepts
// header-only messages and questions ending exactly after a name or type.
// These can never supply a usable cached answer.
#[cold]
fn check_incomplete_message(msg: &[u8]) -> Result<()> {
    use hickory_proto::{
        rr::Name,
        serialize::binary::{BinDecodable, BinDecoder},
    };
    if msg.len() == 12 {
        return Ok(());
    }
    let mut input = BinDecoder::new(msg);
    input.read_slice(12)?;
    for index in 0..word(msg, 4) {
        let start = input.index();
        if Name::read(&mut input).is_err() {
            let detail = crate::wire::walk_name(msg, start, |_| {})
                .err()
                .unwrap_or("bad rdata");
            return Err(InvalidDump(format!(
                "failed to decode dns msg, bad question name: dns: {detail}"
            ))
            .into());
        }
        for field in ["qtype", "qclass"] {
            if input.is_empty() && index + 1 == word(msg, 4) && msg[6..12] == [0; 6] {
                return Ok(());
            }
            if input.read_u16().is_err() {
                return Err(InvalidDump(format!(
                    "failed to decode dns msg, bad question {field}: dns: overflow unpacking uint16"
                ))
                .into());
            }
        }
    }
    let detail = first_field_error(msg, input.index()).unwrap_or_else(|| "dns: bad rdata".into());
    Err(InvalidDump(format!("failed to decode dns msg, {detail}")).into())
}

fn write_block(writer: &mut impl Write, block: &mut Block) -> Result<()> {
    let bytes = block.encode_to_vec();
    ensure!(bytes.len() <= MAX_BLOCK, "oversized cache block");
    writer.write_all(&(bytes.len() as u64).to_be_bytes())?;
    writer.write_all(&bytes)?;
    block.entries.clear();
    Ok(())
}

impl Cache {
    pub fn path(&self) -> Option<&Path> {
        self.file.as_ref().map(|opts| opts.path.as_path())
    }

    pub fn restore(&self) -> Result<()> {
        let Some(path) = self.path() else {
            return Ok(());
        };
        match File::open(path) {
            Ok(file) => self.read_dump(BufReader::new(file), u64::MAX),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e.into()),
        }
    }

    pub async fn periodic(self: Arc<Self>) -> io::Result<()> {
        let opts = self.file.as_ref().unwrap();
        let mut ticks = tokio::time::interval(opts.interval);
        ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        ticks.tick().await;
        loop {
            ticks.tick().await;
            if opts.changes.load(Ordering::Relaxed) < 1024 {
                continue;
            }
            let cache = self.clone();
            if let Err(e) = tokio::task::spawn_blocking(move || cache.save()).await? {
                diagnostic!("periodic cache dump failed: {e:#}");
            }
        }
    }

    pub fn save(&self) -> Result<()> {
        let Some(opts) = &self.file else {
            return Ok(());
        };
        let _writer = opts.writer.lock().unwrap();
        let before = opts.changes.load(Ordering::Relaxed);
        let mut temp = NamedTempFile::new_in(opts.path.parent().unwrap_or(Path::new(".")))?;
        self.write_dump(&mut temp, u64::MAX)?;
        temp.as_file().sync_all()?;
        temp.persist(&opts.path)?;
        opts.changes.fetch_sub(before, Ordering::Relaxed);
        Ok(())
    }

    pub(super) fn write_dump(&self, dest: impl Write, budget: u64) -> Result<()> {
        let encoder = GzBuilder::new()
            .filename(NAME)
            .write(dest, Compression::fast());
        let mut encoder = Limited(encoder, budget);
        let mut block = Block::default();
        let mut size = 0;
        for shard in &self.shards {
            // Copy lightweight references under the lock, never compress or
            // touch the filesystem while blocking a lookup.
            let snapshot: Vec<_> = shard
                .lock()
                .unwrap()
                .iter()
                .rev()
                .map(|(k, e)| {
                    (
                        k.clone(),
                        e.wire.clone(),
                        e.spellings.clone(),
                        e.scope.clone(),
                        e.saved,
                        Duration::from_nanos(e.retain_ns),
                    )
                })
                .collect();
            // Sample in reverse order to read_dump so rounding down to Unix
            // seconds does not shave a second off each restore/save cycle.
            let mono = Instant::now();
            let wall = SystemTime::now().duration_since(UNIX_EPOCH)?;
            for (key, msg, spellings, scope, saved, retain) in snapshot {
                let age = mono.saturating_duration_since(saved);
                if age >= retain {
                    continue;
                }
                if let Some((_, reason)) = crate::records::oversized_string(spellings.as_deref()) {
                    return Err(InvalidDump(format!("failed to pack msg, {reason}")).into());
                }
                if crate::records::oversized_octets(msg.message()) {
                    return Err(InvalidDump(
                        "failed to pack msg, dns: buffer size too small".into(),
                    )
                    .into());
                }
                let stored = wall.saturating_sub(age);
                let saved = stored.as_secs() as i64;
                let key = dump_key(&key);
                let lifetime = msg.lifetime;
                let room = super::wire_budget(scope.as_deref());
                let packed = crate::wire::pack_snapshot(msg.message(), spellings.as_deref(), room);
                let mut msg = packed.unwrap_or_else(|| msg.message().to_vec());
                if let Some(scope) = scope {
                    let count = word(&msg, 10) + 1;
                    msg[10..12].copy_from_slice(&count.to_be_bytes());
                    msg.extend_from_slice(&[0, 0, 41, 4, 208, 0, 0, 0, 0]);
                    msg.extend_from_slice(&(scope.len() as u16).to_be_bytes());
                    msg.extend_from_slice(&scope);
                }
                let n = key.len() + msg.len() + 66;
                if block.entries.len() == 128 || size + n > MAX_BLOCK {
                    write_block(&mut encoder, &mut block)?;
                    size = 0;
                }
                size += n;
                block.entries.push(Cached {
                    key,
                    msg,
                    saved,
                    fresh: saved + i64::from(lifetime),
                    expires: (stored + retain).as_secs() as i64,
                });
            }
        }
        if !block.entries.is_empty() {
            write_block(&mut encoder, &mut block)?;
        }
        encoder.0.finish()?.flush()?;
        Ok(())
    }

    fn parse_entry(&self, e: Cached, wall: i64, mono: Instant) -> Result<Option<(Vec<u8>, Entry)>> {
        // Go decodes the DNS header even for expired or unkeyed entries.
        if e.msg.len() < 12 {
            let field = [
                "id",
                "bits",
                "question count",
                "answer count",
                "ns count",
                "extra count",
            ][e.msg.len() / 2];
            return Err(InvalidDump(format!(
                "failed to decode dns msg, bad header {field}: dns: overflow unpacking uint16"
            ))
            .into());
        }
        if e.msg.len() > MAX_WIRE {
            return Ok(None);
        }
        let Some(mut msg) = crate::wire::decode_message(&e.msg)
            .ok()
            .filter(crate::wire::valid_response_records)
        else {
            check_incomplete_message(&e.msg)?;
            return Ok(None);
        };
        if e.expires <= wall || e.key.len() < 6 || e.key[0] & !31 != 0 {
            return Ok(None);
        }
        let Some(partition) = Partition::from_key(&e.key) else {
            return Ok(None);
        };
        let scope = if msg.extensions_mut().take().is_some() {
            let Some(range) = crate::records::options(&e.msg) else {
                return Ok(None);
            };
            let raw = &e.msg[range];
            let Some(Some(scope)) = partition.scope(raw) else {
                return Ok(None);
            };
            if scope.as_ref() != raw {
                return Ok(None);
            }
            Some(scope)
        } else {
            None
        };
        if msg.message_type() != MessageType::Response
            || msg.op_code() != OpCode::Query
            || msg.truncated()
            || msg.queries().len() != 1
            || !msg.signature().is_empty()
            || (e.key[0] & 8 != 0) != msg.recursion_desired()
        {
            return Ok(None);
        }
        let q = &msg.queries()[0];
        if word(&e.key, 1) != u16::from(q.query_type())
            || word(&e.key, 3) != u16::from(q.query_class())
        {
            return Ok(None);
        }
        // The key retains the client's exact case. Upstreams may change
        // case while echoing an otherwise identical DNS question.
        let start = 5 + partition.bytes().len();
        let mut key = e.key[..start].to_vec();
        let Ok(text) = std::str::from_utf8(&e.key[start..]) else {
            return Ok(None);
        };
        let Ok(name) = domain::base::Name::<Vec<u8>>::from_chars(text.chars()) else {
            return Ok(None);
        };
        key.extend_from_slice(&name.into_octets());
        if dump_key(&key) != e.key {
            return Ok(None);
        }
        let mut wire_name = &key[start..];
        for label in q.name().iter() {
            if wire_name[0] as usize != label.len()
                || !wire_name[1..=label.len()].eq_ignore_ascii_case(label)
            {
                return Ok(None);
            }
            wire_name = &wire_name[1 + label.len()..];
        }
        if wire_name != [0] {
            return Ok(None);
        }
        let mut fresh = e.fresh;
        let mut expires = e.expires;
        let policy = match u16::from(msg.response_code()) {
            0 => None,
            2 => Some((self.fail, self.explicit_fail)),
            3 => Some((self.nx, self.explicit_nx)),
            _ => return Ok(None),
        };
        if let Some((ttl, explicit)) = policy {
            if ttl == 0 || (explicit && e.saved == 0) {
                return Ok(None);
            }
            if e.saved != 0 {
                fresh = fresh.min(e.saved.saturating_add(ttl.into()));
            }
            expires = expires.min(fresh);
        }
        if self.lazy_ns.is_none() || msg.answers().is_empty() {
            expires = expires.min(fresh);
        }
        if expires <= wall || e.saved < 0 || e.saved > wall || fresh <= e.saved {
            return Ok(None);
        }
        let lifetime = u32::try_from(fresh - e.saved)?;
        // Both timestamps are floored separately. A positive Go duration
        // just below i64::MAX nanoseconds can round up to 9_223_372_037s.
        let seconds = (expires - e.saved) as u64;
        ensure!(
            seconds <= (i64::MAX as u64).div_ceil(1_000_000_000),
            "invalid cache duration"
        );
        let retain_ns = seconds * 1_000_000_000;
        let saved = mono
            .checked_sub(Duration::from_secs((wall - e.saved) as u64))
            .context("invalid cache time")?;
        let wire = crate::wire::encode_reply(&mut msg, &e.msg)?;
        if wire.len() > super::wire_budget(scope.as_deref()) || wire[2] & 2 != 0 {
            return Ok(None);
        }
        let (ttls, _) = offsets(&wire).context("invalid cache record")?;
        Ok(Some((
            key,
            Entry {
                scope,
                wire: CachedWire::new(&wire, &ttls, lifetime, false),
                // The Go v3 dump contains only serialized DNS record data.
                spellings: None,
                saved,
                retain_ns,
                hits: 0,
                refresh: Weak::new(),
            },
        )))
    }

    pub(super) fn read_dump(&self, reader: impl BufRead, budget: u64) -> Result<()> {
        let mut gz = decoder(reader)?.take(budget);
        let precise = SystemTime::now().duration_since(UNIX_EPOCH)?;
        let wall = precise.as_secs().try_into()?;
        let mono = Instant::now() - Duration::from_nanos(precise.subsec_nanos().into());
        let mut staged: Vec<_> = self
            .shards
            .iter()
            .map(|s| {
                let mut entries = LruCache::unbounded();
                entries.resize(s.lock().unwrap().cap());
                entries
            })
            .collect();
        let mut bytes = Vec::new();
        loop {
            let mut len = [0; 8];
            if !read_part(&mut gz, &mut len, true)? {
                break;
            }
            let size = u64::from_be_bytes(len);
            if size > MAX_BLOCK as u64 {
                return Err(
                    InvalidDump(format!("invalid header, block length is big, {size}")).into(),
                );
            }
            bytes.resize(size as usize, 0);
            read_part(&mut gz, &mut bytes, false)?;
            let block = Block::decode(bytes.as_slice()).map_err(|_| {
                InvalidDump(
                    "failed to decode block data, proto: cannot parse invalid wire-format data"
                        .into(),
                )
            })?;
            for entry in block.entries {
                if let Some((key, entry)) = self.parse_entry(entry, wall, mono)? {
                    staged[self.index(&key)].put(key.into_boxed_slice(), entry);
                }
            }
        }
        ensure!(gz.limit() > 0, "uncompressed cache dump exceeds budget");
        // Validation has finished. Keep live imports from monopolizing
        // a shard and drop evicted packets outside its critical section.
        let mut retired = Vec::with_capacity(128);
        for (shard, mut loaded) in self.shards.iter().zip(staged) {
            while !loaded.is_empty() {
                let mut locked = shard.lock().unwrap();
                for _ in 0..loaded.len().min(128) {
                    let (key, entry) = loaded.pop_lru().unwrap();
                    if let Some(evicted) = locked.push(key, entry) {
                        retired.push(evicted);
                    }
                }
                drop(locked);
                retired.clear();
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{cache::Options, wire::Query};

    #[test]
    fn validate_ecs_partition_and_dump_scope() {
        let cache = Cache::new(Options::default()).unwrap();
        let q = Query::parse(b"\0\x01\x01\0\0\x01\0\0\0\0\0\0\x04test\0\0\x01\0\x01").unwrap();
        let mut msg = q.local(&["192.0.2.5".parse().unwrap()]).unwrap();
        msg[11] = 1;
        msg.extend_from_slice(&[
            0, 0, 41, 4, 208, 0, 0, 0, 0, 0, 12, 0, 8, 0, 8, 0, 1, 25, 16, 192, 0, 2, 128,
        ]);
        let mut key = vec![24, 0, 1, 0, 1, 1, 25, 192, 0, 2, 128];
        key.extend_from_slice(b"test.");
        let entry = Cached {
            key,
            msg,
            expires: 1300,
            saved: 1000,
            fresh: 1300,
        };
        let parse = |e| cache.parse_entry(e, 1001, Instant::now()).unwrap();
        assert!(parse(entry.clone()).is_some());
        for (i, byte) in [(5, 3), (6, 33), (6, 127), (9, 1), (10, 129)] {
            let mut bad = entry.clone();
            bad.key[i] = byte;
            assert!(parse(bad).is_none());
        }
        let mut plain = entry;
        plain.key[0] &= !16;
        plain.key.drain(5..11);
        assert!(parse(plain).is_none());
    }

    #[test]
    fn restored_srv_reserves_room_for_ecs_after_expanding_the_target() {
        let cache = Cache::new(Options::default()).unwrap();
        let q = Query::parse(b"\0\x01\x01\0\0\x01\0\0\0\0\0\0\x04Test\0\0\x21\0\x01").unwrap();
        let opt = [
            0, 0, 41, 4, 208, 0, 0, 0, 0, 0, 12, 0, 8, 0, 8, 0, 1, 25, 16, 192, 0, 2, 128,
        ];
        let mut key = vec![24, 0, 33, 0, 1, 1, 25, 192, 0, 2, 128];
        key.extend_from_slice(b"Test.");
        // The two-byte pointer to Test. becomes a six-byte literal on restore.
        for room in [4, 3, 0] {
            let mut data = b"\xc0\x0c\0\x21\0\x01\0\0\0\x78\0\x08\0\0\0\0\0\x35\xc0\x0c".to_vec();
            data.extend_from_slice(b"\xc0\x0c\xff\0\0\x01\0\0\0\x78");
            let pad = MAX_WIRE - room - opt.len() - 22 - data.len() - 2;
            data.extend_from_slice(&(pad as u16).to_be_bytes());
            data.resize(data.len() + pad, 1);
            let mut msg = q.records(2, &data);
            msg[11] = 1;
            msg.extend_from_slice(&opt);
            assert_eq!(msg.len(), MAX_WIRE - room);
            let cached = Cached {
                key: key.clone(),
                msg,
                expires: 1120,
                saved: 1000,
                fresh: 1120,
            };
            let parsed = cache.parse_entry(cached, 1001, Instant::now()).unwrap();
            if room == 4 {
                let (_, entry) = parsed.unwrap();
                assert_eq!(entry.wire.message().len() + opt.len(), MAX_WIRE);
                assert_eq!(entry.scope.as_deref(), Some(&opt[11..]));
            } else {
                assert!(parsed.is_none(), "remaining room: {room}");
            }
        }
    }

    #[test]
    fn reject_partial_integers_in_restored_records() {
        let cache = Cache::new(Options::default()).unwrap();
        let raw = b"\0\x01\x01\0\0\x01\0\0\0\0\0\0\x04test\0\0\x19\0\x01";
        let q = Query::parse(raw).unwrap();
        for n in 0..=4 {
            let mut rr = b"\xc0\x0c\0\x19\0\x01\0\0\0\x78\0".to_vec();
            rr.push(n);
            rr.resize(rr.len() + usize::from(n), 1);
            let entry = Cached {
                key: b"\x08\0\x19\0\x01test.".to_vec(),
                msg: q.records(1, &rr),
                expires: 1120,
                saved: 1000,
                fresh: 1120,
            };
            let restored = cache.parse_entry(entry, 1001, Instant::now());
            if n == 1 {
                let error = restored.err().unwrap();
                assert_eq!(
                    error.to_string(),
                    "failed to decode dns msg, KEY.Flags: dns: overflow unpacking uint16"
                );
            } else {
                assert!(restored.unwrap().is_some());
            }
        }
    }

    #[test]
    fn oversized_x25_cannot_replace_a_valid_snapshot() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cache.gz");
        let cache = Cache::new(Options {
            dump_file: path.to_str().unwrap().into(),
            ..Options::default()
        })
        .unwrap();
        let packet =
            b"\0\x01\x01\0\0\x01\0\0\0\0\0\x01\x04test\0\0\x13\0\x01\0\0\x29\x02\0\0\0\0\0\0\0";
        let q = Query::parse(packet).unwrap();
        for n in [255, 256] {
            let opts = serde_json::from_value(serde_json::json!({
                "rules": [format!("test. 120 IN X25 {}", "x".repeat(n))]
            }))
            .unwrap();
            let zone = crate::zone::Zone::new(opts).unwrap();
            let (data, spelling) = zone.answer(&q).unwrap();
            cache.store(
                &q,
                &data,
                None,
                Partition::default(),
                &[],
                spelling.as_ref(),
            );
            if n == 255 {
                cache.save().unwrap();
            }
        }
        let before = std::fs::read(&path).unwrap();
        assert!(cache.save().is_err());
        assert_eq!(std::fs::read(path).unwrap(), before);
        let hit = cache.get(&q).unwrap();
        let spelling = hit.spellings.as_deref();
        // A retained value fails packing with or without options. If
        // options leave too little room, drop the X25 and retain OPT.
        for len in [0, 4, 512] {
            assert!(
                q.finish_with_options(hit.data.clone(), &vec![0; len], spelling)
                    .is_err()
            );
        }
        let options = vec![0; 256];
        let truncated = q.finish_with_options(hit.data, &options, spelling).unwrap();
        assert_eq!(truncated[2] & 2, 2);
        assert_eq!(&truncated[6..12], &[0, 0, 0, 0, 0, 1]);
        assert_eq!(truncated.len(), packet.len() + options.len());
        assert!(truncated.ends_with(&options));
    }

    #[test]
    fn wide_retention_round_trip_and_wrapped_dump_period() {
        let cache = Cache::new(Options {
            lazy_cache_ttl: 1 << 32,
            dump_file: "unused".into(),
            dump_interval: 18_446_744_074,
            ..Options::default()
        })
        .unwrap();
        assert_eq!(
            cache.file.as_ref().unwrap().interval,
            Duration::from_nanos(290_448_384)
        );
        assert!(FileOptions::new("unused".into(), 9_223_372_037).is_err());
        let packet = [0, 42, 1, 16, 0, 1, 0, 0, 0, 0, 0, 0, 1, b'a', 0, 0, 1, 0, 1];
        let q = Query::parse(&packet).unwrap();
        cache.put(&q, &q.local(&["192.0.2.1".parse().unwrap()]).unwrap(), None);
        let mut bytes = Vec::new();
        cache.write_dump(&mut bytes, u64::MAX).unwrap();
        let other = Cache::new(Options {
            lazy_cache_ttl: 60,
            ..Options::default()
        })
        .unwrap();
        other.read_dump(&bytes[..], u64::MAX).unwrap();
        let mut buf = [0; 278];
        let key = q.cache_key(&mut buf, Partition::default()).unwrap();
        let shard = other.shard(key).lock().unwrap();
        let entry = shard.peek(key).unwrap();
        assert_eq!(entry.retain_ns, (1_u64 << 32) * 1_000_000_000);
        assert_eq!(entry.wire.lifetime, 300);
        drop(shard);

        let mut rounded = Cached {
            key: dump_key(key),
            msg: q.local(&["192.0.2.1".parse().unwrap()]).unwrap(),
            saved: 1000,
            fresh: 1300,
            expires: 1000 + 9_223_372_037,
        };
        let (_, entry) = cache
            .parse_entry(rounded.clone(), 1001, Instant::now())
            .unwrap()
            .unwrap();
        assert_eq!(entry.retain_ns, 9_223_372_037_000_000_000);
        rounded.expires += 1;
        assert!(cache.parse_entry(rounded, 1001, Instant::now()).is_err());
    }

    #[test]
    fn invalid_dump_does_not_publish_prefix() {
        let cache = Cache::new(Options::default()).unwrap();
        let packet = [0, 42, 1, 16, 0, 1, 0, 0, 0, 0, 0, 0, 1, b'a', 0, 0, 1, 0, 1];
        let q = Query::parse(&packet).unwrap();
        let original = q.local(&["192.0.2.1".parse().unwrap()]).unwrap();
        cache.put(&q, &original, None);
        let mut bytes = Vec::new();
        assert!(cache.write_dump(Vec::new(), 8).is_err());
        assert!(cache.write_dump(Limited(Vec::new(), 4), u64::MAX).is_err());
        cache.write_dump(&mut bytes, u64::MAX).unwrap();
        let other = Cache::new(Options::default()).unwrap();
        assert!(
            other
                .read_dump(&bytes[..bytes.len() - 2], u64::MAX)
                .is_err()
        );
        assert!(other.get(&q).is_none());
        // A second block with a truncated question must roll back the
        // staged, otherwise usable first block even if the bad entry expired.
        let mut broken = GzBuilder::new()
            .filename(NAME)
            .write(bytes.clone(), Compression::fast());
        let mut block = Block {
            entries: vec![Cached {
                msg: b"\0\0\0\0\0\x01\0\0\0\0\0\0\x03".to_vec(),
                ..Cached::default()
            }],
        };
        write_block(&mut broken, &mut block).unwrap();
        let broken = broken.finish().unwrap();
        let error = other.read_dump(&broken[..], u64::MAX).unwrap_err();
        assert!(error.to_string().contains("bad question name"));
        assert!(other.get(&q).is_none());
        let mut long_header = GzBuilder::new()
            .comment(vec![b'a'; 512])
            .write(bytes.clone(), Compression::fast());
        long_header.write_all(&0u64.to_be_bytes()).unwrap();
        let error = other
            .read_dump(&long_header.finish().unwrap()[..], u64::MAX)
            .unwrap_err();
        assert!(error.to_string().contains("gzip: invalid header"));
        assert!(other.get(&q).is_none());
        let mut corrupt = bytes.clone();
        corrupt.extend_from_slice(b"trailing junk");
        assert!(other.read_dump(&corrupt[..], u64::MAX).is_err());
        assert!(other.get(&q).is_none());
        let mut large = GzBuilder::new()
            .filename(NAME)
            .write(Vec::new(), Compression::fast());
        large
            .write_all(&((MAX_BLOCK + 1) as u64).to_be_bytes())
            .unwrap();
        assert!(
            other
                .read_dump(large.finish().unwrap().as_slice(), u64::MAX)
                .is_err()
        );
        assert!(other.read_dump(&bytes[..], 8).is_err());
        assert!(other.get(&q).is_none());
        other.read_dump(&bytes[..], u64::MAX).unwrap();
        let mut restored = other.get(&q).unwrap().data;
        let pos = usize::from(offsets(&original).unwrap().0[0]);
        let ttl = crate::records::ttl;
        assert!((299..=300).contains(&ttl(&restored, pos)));
        restored[pos..pos + 4].copy_from_slice(&original[pos..pos + 4]);
        assert_eq!(restored, original);
    }

    #[test]
    fn disabled_lazy_cache_does_not_serve_expired_dump() {
        let packet = [0, 42, 1, 16, 0, 1, 0, 0, 0, 0, 0, 0, 1, b'a', 0, 0, 1, 0, 1];
        let q = Query::parse(&packet).unwrap();
        let cache = Cache::new(Options {
            lazy_cache_ttl: -1,
            ..Options::default()
        })
        .unwrap();
        let mut entry = Cached {
            key: dump_key(q.cache_key(&mut [0; 278], Partition::default()).unwrap()),
            msg: q.addresses(&["192.0.2.1".parse().unwrap()], 1).unwrap(),
            expires: 1300,
            saved: 1000,
            fresh: 1001,
        };
        let wall = 1002;
        let time = Instant::now();
        assert!(
            cache
                .parse_entry(entry.clone(), wall, time)
                .unwrap()
                .is_none()
        );
        entry.fresh = 1100;
        assert!(
            cache
                .parse_entry(entry.clone(), wall, time)
                .unwrap()
                .is_some()
        );
        entry.key[5] = b'b';
        assert!(cache.parse_entry(entry, wall, time).unwrap().is_none());
    }
}
