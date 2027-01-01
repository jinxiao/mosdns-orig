//! Linux nfnetlink (linux/netfilter/{nfnetlink,nf_tables,ipset/ip_set}.h).
//! Only GETSET, element insertion, and optional element refresh are supported.
//! Do not create, flush or delete sets. Attribute headers are native-endian,
//! payloads are network order.
use super::{Destination, Sets};
use anyhow::{Context, Result, bail, ensure};
use nix::sys::socket::{
    self, AddressFamily, MsgFlags, NetlinkAddr, SockFlag, SockProtocol, SockType,
};
use std::{
    net::IpAddr,
    os::fd::{AsRawFd, OwnedFd},
    time::{Duration, Instant},
};
use tokio::sync::oneshot::Sender;

const REQUEST: u16 = 1;
const ACK: u16 = 4;
const CAPPED: u16 = 0x100; // NLM_F_CAPPED on NLMSG_ERROR replies
const CREATE: u16 = 0x400;
const NESTED: u16 = 0x8000;
const NETWORK: u16 = 0x4000;

const IPSET_ADD: u16 = (6 << 8) | 9;
const IPSET_ATTR_FLAGS: u16 = 6;
const IPSET_ATTR_TIMEOUT: u16 = 6;
const IPSET_FLAG_EXIST: u32 = 1;

const NFT_NEWSET: u16 = (10 << 8) | 9;
const NFT_GETSET: u16 = (10 << 8) | 10;
const NFT_NEWSETELEM: u16 = (10 << 8) | 12;
const NFT_DELSETELEM: u16 = (10 << 8) | 14;
const NFT_DESTROYSETELEM: u16 = (10 << 8) | 30;

const NFT_SET_ANONYMOUS: u32 = 0x1;
const NFT_SET_CONSTANT: u32 = 0x2;
const NFT_SET_INTERVAL: u32 = 0x4;
const NFT_SET_TIMEOUT: u32 = 0x10;
const NFT_SET_CONCAT: u32 = 0x80;

const NFTA_SET_FLAGS: u16 = 3;
const NFTA_SET_KEY_TYPE: u16 = 4;
const NFTA_SET_KEY_LEN: u16 = 5;
const NFTA_SET_TIMEOUT: u16 = 11;

const NFTA_SET_ELEM_KEY: u16 = 1;
const NFTA_SET_ELEM_FLAGS: u16 = 3;
const NFTA_SET_ELEM_TIMEOUT: u16 = 4;
const NFT_SET_ELEM_INTERVAL_END: u32 = 1;

const BEGIN: u16 = 16;
const END: u16 = 17;
const ERROR: u16 = 2;

const ENOENT: i32 = -2;
const EEXIST: i32 = -17;
const EINVAL: i32 = -22;
const EOPNOTSUPP: i32 = -95;
const IPSET_ERR_EXIST: i32 = -4103;
const IPSET_ERR_TIMEOUT: i32 = -4107;

fn attr(out: &mut Vec<u8>, kind: u16, data: &[u8]) {
    // All payloads are bounded by the name and element batch limits.
    out.extend_from_slice(
        &u16::try_from(4 + data.len())
            .expect("bounded netlink attribute")
            .to_ne_bytes(),
    );
    out.extend_from_slice(&kind.to_ne_bytes());
    out.extend_from_slice(data);
    out.resize(out.len().next_multiple_of(4), 0);
}
fn name(out: &mut Vec<u8>, kind: u16, s: &str) {
    let mut value = s.as_bytes().to_vec();
    value.push(0);
    attr(out, kind, &value);
}
fn message(out: &mut Vec<u8>, kind: u16, flags: u16, seq: u32, family: u8, data: &[u8]) {
    out.extend_from_slice(&(20 + data.len() as u32).to_ne_bytes());
    out.extend_from_slice(&kind.to_ne_bytes());
    out.extend_from_slice(&(REQUEST | flags).to_ne_bytes());
    out.extend_from_slice(&seq.to_ne_bytes());
    out.extend_from_slice(&[0; 4]);
    let resource = if matches!(kind, BEGIN | END) { 10 } else { 0 };
    out.extend_from_slice(&[family, 0, 0, resource]);
    out.extend_from_slice(data);
}
fn ip_attr(out: &mut Vec<u8>, kind: u16, ip: IpAddr) {
    match ip {
        IpAddr::V4(v) => attr(out, kind, &v.octets()),
        IpAddr::V6(v) => attr(out, kind, &v.octets()),
    }
}

fn ipset(dst: &Destination, ip: IpAddr, seq: u32, include_timeout: bool) -> Vec<u8> {
    let mut body = vec![];
    attr(&mut body, 1, &[6]); // IPSET_PROTOCOL
    name(&mut body, 2, &dst.set);
    if dst.policy.refresh {
        attr(
            &mut body,
            NETWORK | IPSET_ATTR_FLAGS,
            &IPSET_FLAG_EXIST.to_be_bytes(),
        );
    }
    let mut data = vec![];
    let mut addr = vec![];
    ip_attr(&mut addr, NETWORK | if ip.is_ipv4() { 1 } else { 2 }, ip);
    attr(&mut data, NESTED | 1, &addr);
    if dst.mask != 0 {
        attr(&mut data, 3, &[dst.mask]);
    }
    if include_timeout && let Some(secs) = dst.policy.timeout_secs {
        attr(&mut data, NETWORK | IPSET_ATTR_TIMEOUT, &secs.to_be_bytes());
    }
    attr(&mut data, NETWORK | 9, &[0; 4]);
    attr(&mut body, NESTED | 7, &data);
    let mut out = vec![];
    message(&mut out, IPSET_ADD, ACK, seq, 2, &body);
    out
}

fn identifiers(dst: &Destination) -> Vec<u8> {
    let mut data = vec![];
    name(&mut data, 1, &dst.table);
    name(&mut data, 2, &dst.set);
    data
}

fn element(list: &mut Vec<u8>, index: u16, key: IpAddr, end: bool, timeout_ms: Option<u64>) {
    let mut elem = vec![];
    if end {
        attr(
            &mut elem,
            NFTA_SET_ELEM_FLAGS,
            &NFT_SET_ELEM_INTERVAL_END.to_be_bytes(),
        );
    } else if let Some(ms) = timeout_ms {
        attr(&mut elem, NFTA_SET_ELEM_TIMEOUT, &ms.to_be_bytes());
    }
    let mut data = vec![];
    ip_attr(&mut data, 1, key);
    attr(&mut elem, NESTED | NFTA_SET_ELEM_KEY, &data);
    attr(list, NESTED | index, &elem);
}

fn dedup_ips(ips: &[IpAddr], mask: u8, use_prefix: bool) -> Result<Vec<IpAddr>> {
    let mut out = Vec::with_capacity(ips.len());
    if !use_prefix || mask == 0 {
        for &ip in ips {
            if !out.contains(&ip) {
                out.push(ip);
            }
        }
        return Ok(out);
    }
    let mut seen = Vec::with_capacity(ips.len());
    for &ip in ips {
        let net = ipnet::IpNet::new(ip, mask)?.trunc();
        if !seen.contains(&net) {
            seen.push(net);
            out.push(ip);
        }
    }
    Ok(out)
}

fn nft_elem_list_body(
    dst: &Destination,
    ips: &[IpAddr],
    interval: bool,
    timeout_ms: Option<u64>,
) -> Result<Vec<u8>> {
    // Keep each address family atomic. A set element list must fit one
    // 16-bit attribute, including its four-byte header.
    ensure!(ips.len() <= 65535 / 16, "oversized netfilter batch");
    let mut elems = vec![];
    let mut index = 1;
    for &ip in ips {
        if !interval {
            element(&mut elems, index, ip, false, timeout_ms);
            index += 1;
            continue;
        }
        let net = ipnet::IpNet::new(ip, dst.mask)?;
        element(&mut elems, index, net.network(), false, timeout_ms);
        index += 1;
        let end = match net.broadcast() {
            IpAddr::V4(a) => u32::from(a).checked_add(1).map(|x| IpAddr::V4(x.into())),
            IpAddr::V6(a) => u128::from(a).checked_add(1).map(|x| IpAddr::V6(x.into())),
        };
        if let Some(end) = end {
            element(&mut elems, index, end, true, None);
            index += 1;
        }
    }
    ensure!(
        elems.len() <= 65535 - 4,
        "oversized NFTA_SET_ELEM_LIST_ELEMENTS"
    );
    let mut body = identifiers(dst);
    attr(&mut body, NESTED | 3, &elems);
    Ok(body)
}

fn nft_batch(
    dst: &Destination,
    ips: &[IpAddr],
    interval: bool,
    timeout_ms: Option<u64>,
    seq: u32,
) -> Result<Vec<u8>> {
    let body = nft_elem_list_body(dst, ips, interval, timeout_ms)?;
    let mut out = vec![];
    message(&mut out, BEGIN, 0, seq, 0, &[]);
    message(
        &mut out,
        NFT_NEWSETELEM,
        CREATE | ACK,
        seq.wrapping_add(1),
        dst.family,
        &body,
    );
    message(&mut out, END, 0, seq.wrapping_add(2), 0, &[]);
    Ok(out)
}

fn nft_delete_batch(
    dst: &Destination,
    ips: &[IpAddr],
    interval: bool,
    seq: u32,
) -> Result<Vec<u8>> {
    let body = nft_elem_list_body(dst, ips, interval, None)?;
    let mut out = vec![];
    message(&mut out, BEGIN, 0, seq, 0, &[]);
    message(
        &mut out,
        NFT_DELSETELEM,
        ACK,
        seq.wrapping_add(1),
        dst.family,
        &body,
    );
    message(&mut out, END, 0, seq.wrapping_add(2), 0, &[]);
    Ok(out)
}

fn nft_refresh_batch(
    dst: &Destination,
    ips: &[IpAddr],
    interval: bool,
    timeout_ms: Option<u64>,
    seq: u32,
) -> Result<Vec<u8>> {
    let del_body = nft_elem_list_body(dst, ips, interval, None)?;
    let add_body = nft_elem_list_body(dst, ips, interval, timeout_ms)?;
    let mut out = vec![];
    message(&mut out, BEGIN, 0, seq, 0, &[]);
    message(
        &mut out,
        NFT_DESTROYSETELEM,
        0,
        seq.wrapping_add(1),
        dst.family,
        &del_body,
    );
    message(
        &mut out,
        NFT_NEWSETELEM,
        CREATE | ACK,
        seq.wrapping_add(2),
        dst.family,
        &add_body,
    );
    message(&mut out, END, 0, seq.wrapping_add(3), 0, &[]);
    Ok(out)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct SetMeta {
    interval: bool,
    has_timeout: bool,
}

fn set_metadata(mut attributes: &[u8], width: usize) -> Result<SetMeta> {
    // nf_tables omits NFTA_SET_FLAGS on ordinary sets when flags == 0.
    let mut flags = 0u32;
    let mut keylen = None;
    let mut key_type = None;
    let mut default_timeout_ms = None;
    while !attributes.is_empty() {
        ensure!(attributes.len() >= 4, "short nft attribute");
        let len = u16::from_ne_bytes(attributes[..2].try_into()?) as usize;
        let ty = u16::from_ne_bytes(attributes[2..4].try_into()?) & 0x3fff;
        ensure!(
            len >= 4 && len.next_multiple_of(4) <= attributes.len(),
            "bad nft attribute"
        );
        match ty {
            NFTA_SET_FLAGS => flags = u32::from_be_bytes(attributes[4..len].try_into()?),
            NFTA_SET_KEY_TYPE => {
                key_type = Some(u32::from_be_bytes(attributes[4..len].try_into()?))
            }
            NFTA_SET_KEY_LEN => keylen = Some(u32::from_be_bytes(attributes[4..len].try_into()?)),
            NFTA_SET_TIMEOUT => {
                default_timeout_ms = Some(u64::from_be_bytes(attributes[4..len].try_into()?))
            }
            _ => {}
        }
        attributes = &attributes[len.next_multiple_of(4)..];
    }
    ensure!(
        keylen == Some(width as u32) && matches!((width, key_type), (4, Some(7)) | (16, Some(8))),
        "address family does not match set"
    );
    ensure!(flags & NFT_SET_ANONYMOUS == 0, "anonymous set");
    ensure!(flags & NFT_SET_CONSTANT == 0, "constant set");
    ensure!(
        flags & NFT_SET_CONCAT == 0,
        "concatenated set is unsupported"
    );
    Ok(SetMeta {
        interval: flags & NFT_SET_INTERVAL != 0,
        has_timeout: flags & NFT_SET_TIMEOUT != 0 || default_timeout_ms.is_some(),
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AckStatus {
    Ok,
    AlreadyExists,
    NotFound,
    TimeoutUnsupported,
    OpUnsupported,
    KernelError(i32),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Reply {
    Set(SetMeta),
    Ack(AckStatus),
}

#[derive(Clone, Copy)]
enum Expected {
    Set(usize),
    Ack(u16),
    BatchRefresh { destroy_seq: u32, add_seq: u32 },
}

fn classify_errno(op: u16, errno: i32) -> AckStatus {
    match errno {
        0 => AckStatus::Ok,
        EEXIST => AckStatus::AlreadyExists,
        IPSET_ERR_EXIST if op == IPSET_ADD => AckStatus::AlreadyExists,
        IPSET_ERR_TIMEOUT if op == IPSET_ADD => AckStatus::TimeoutUnsupported,
        ENOENT if matches!(op, NFT_DELSETELEM | NFT_DESTROYSETELEM) => AckStatus::NotFound,
        EOPNOTSUPP | EINVAL if op == NFT_DESTROYSETELEM => AckStatus::OpUnsupported,
        other => AckStatus::KernelError(other),
    }
}

fn response(packet: &[u8], seq: u32, expected: Expected, request: &[u8]) -> Result<Reply> {
    ensure!(packet.len() >= 20, "short netfilter response");
    let len = u32::from_ne_bytes(packet[..4].try_into()?) as usize;
    ensure!((20..=packet.len()).contains(&len), "invalid netlink length");
    let ty = u16::from_ne_bytes(packet[4..6].try_into()?);
    let id = u32::from_ne_bytes(packet[8..12].try_into()?);
    let (expected_op, expected_seq) = match expected {
        Expected::Set(_) => {
            ensure!(id == seq, "unexpected netlink sequence");
            if ty == ERROR {
                let errno = i32::from_ne_bytes(packet[16..20].try_into()?);
                if errno != 0 {
                    bail!("netfilter rejected request ({errno})");
                }
                bail!("missing nft set data");
            }
            ensure!(ty == NFT_NEWSET, "unexpected netfilter response");
            let Expected::Set(width) = expected else {
                unreachable!();
            };
            return Ok(Reply::Set(set_metadata(&packet[20..len], width)?));
        }
        Expected::Ack(op) => {
            ensure!(id == seq, "unexpected netlink sequence");
            (op, seq)
        }
        Expected::BatchRefresh {
            destroy_seq,
            add_seq,
        } => {
            if id == destroy_seq {
                (NFT_DESTROYSETELEM, destroy_seq)
            } else if id == add_seq {
                (NFT_NEWSETELEM, add_seq)
            } else {
                bail!("unexpected netlink sequence");
            }
        }
    };
    ensure!(ty == ERROR, "missing netlink acknowledgement");
    let errno = i32::from_ne_bytes(packet[16..20].try_into()?);
    ensure!(errno <= 0, "netfilter rejected request ({errno})");
    ensure!(len >= 36, "short netlink acknowledgement");
    let echo = &packet[20..36];
    ensure!(
        u32::from_ne_bytes(echo[..4].try_into()?) >= 20
            && u16::from_ne_bytes(echo[4..6].try_into()?) == expected_op
            && u32::from_ne_bytes(echo[8..12].try_into()?) == expected_seq,
        "unexpected netlink acknowledgement"
    );
    if errno < 0 && expected_op == IPSET_ADD {
        // NLMSG_ERROR echoes the rejected request unless the kernel
        // explicitly capped the reply to the original header.
        let flags = u16::from_ne_bytes(packet[6..8].try_into()?);
        let original = if flags & CAPPED != 0 {
            request.get(..16).context("short netlink request")?
        } else {
            request
        };
        ensure!(
            packet[20..len] == *original,
            "incomplete or mismatched netlink error"
        );
    }
    Ok(Reply::Ack(classify_errno(expected_op, errno)))
}

pub(super) struct Gate {
    pub sender: Sender<()>,
    pub deadline: Instant,
}
impl Gate {
    pub fn check(&self) -> Result<()> {
        ensure!(
            !self.sender.is_closed() && Instant::now() < self.deadline,
            "netfilter update canceled or timed out"
        );
        Ok(())
    }
}

pub(super) struct Session {
    socket: OwnedFd,
    buf: Vec<u8>,
    seq: u32,
    cached: [Option<(Instant, SetMeta)>; 2],
    ipset_no_timeout: [Option<Instant>; 2],
    nft_destroy_unsupported: bool,
}
impl Session {
    pub(super) fn open() -> Result<Self> {
        let socket = socket::socket(
            AddressFamily::Netlink,
            SockType::Raw,
            SockFlag::SOCK_CLOEXEC,
            SockProtocol::NetlinkNetFilter,
        )?;
        socket::bind(socket.as_raw_fd(), &NetlinkAddr::new(0, 0))?;
        let timeout = nix::sys::time::TimeVal::new(0, 500_000);
        socket::setsockopt(&socket, socket::sockopt::ReceiveTimeout, &timeout)?;
        socket::setsockopt(&socket, socket::sockopt::SendTimeout, &timeout)?;
        Ok(Self {
            socket,
            buf: vec![0; 8192],
            seq: 1,
            cached: [None; 2],
            ipset_no_timeout: [None; 2],
            nft_destroy_unsupported: false,
        })
    }
    fn exchange(
        &mut self,
        request: &[u8],
        seq: u32,
        expected: Expected,
        alive: &Gate,
    ) -> Result<Reply> {
        self.seq = self.seq.wrapping_add(4);
        let fd = self.socket.as_raw_fd();
        alive.check()?;
        let sent = socket::sendto(fd, request, &NetlinkAddr::new(0, 0), MsgFlags::empty())?;
        ensure!(sent == request.len(), "short netfilter send");
        let (n, from) = socket::recvfrom::<NetlinkAddr>(fd, &mut self.buf)?;
        ensure!(
            from.is_some_and(|src| src.pid() == 0 && src.groups() == 0),
            "non-kernel netlink response"
        );
        response(&self.buf[..n], seq, expected, request).context(match expected {
            Expected::Ack(IPSET_ADD) => "add ipset element",
            Expected::Ack(NFT_DELSETELEM) => "delete nftables elements",
            Expected::Ack(_) | Expected::BatchRefresh { .. } => "add nftables elements",
            Expected::Set(_) => "query nftables set",
        })
    }
    fn metadata(&mut self, dst: &Destination, v6: bool, alive: &Gate) -> Result<SetMeta> {
        let i = usize::from(v6);
        if let Some((at, meta)) = self.cached[i]
            && at.elapsed() < Duration::from_secs(1)
        {
            return Ok(meta);
        }
        let mut packet = vec![];
        let seq = self.seq;
        message(
            &mut packet,
            NFT_GETSET,
            0,
            seq,
            dst.family,
            &identifiers(dst),
        );
        let Reply::Set(meta) =
            self.exchange(&packet, seq, Expected::Set(if v6 { 16 } else { 4 }), alive)?
        else {
            bail!("missing nft set data");
        };
        self.cached[i] = Some((Instant::now(), meta));
        Ok(meta)
    }

    fn update_ipset(
        &mut self,
        dst: &Destination,
        ips: &[IpAddr],
        v6: bool,
        alive: &Gate,
    ) -> Result<()> {
        // The Go client checks length on use, before constructing
        // a request, and never truncates to a different set name.
        ensure!(dst.set.len() <= 32, "ipset name too long");
        let deduped = dedup_ips(ips, dst.mask, dst.mask != 0)?;
        let idx = usize::from(v6);
        for &ip in &deduped {
            let mut include_timeout = dst.policy.timeout_secs.is_some()
                && self.ipset_no_timeout[idx]
                    .is_none_or(|at| at.elapsed() >= Duration::from_secs(5));
            let mut retried = false;
            loop {
                let seq = self.seq;
                let packet = ipset(dst, ip, seq, include_timeout);
                let Reply::Ack(status) =
                    self.exchange(&packet, seq, Expected::Ack(IPSET_ADD), alive)?
                else {
                    bail!("missing ipset acknowledgement");
                };
                match status {
                    AckStatus::Ok | AckStatus::AlreadyExists => break,
                    AckStatus::TimeoutUnsupported if include_timeout && !retried => {
                        self.ipset_no_timeout[idx] = Some(Instant::now());
                        include_timeout = false;
                        retried = true;
                        continue;
                    }
                    AckStatus::KernelError(_) | AckStatus::TimeoutUnsupported => {
                        let errno = match status {
                            AckStatus::KernelError(e) => e,
                            _ => IPSET_ERR_TIMEOUT,
                        };
                        // Go's ipset plugin reports only send errors. Drain and validate
                        // our acknowledgements, but don't discard a DNS answer because
                        // the kernel rejected an already submitted ipset operation.
                        static WARN: std::sync::Once = std::sync::Once::new();
                        WARN.call_once(|| {
                            diagnostic!(
                                "warning: kernel rejected ipset update ({errno}), continuing DNS processing"
                            )
                        });
                        break;
                    }
                    AckStatus::NotFound | AckStatus::OpUnsupported => break,
                }
            }
        }
        Ok(())
    }

    fn update_nftset(
        &mut self,
        dst: &Destination,
        ips: &[IpAddr],
        v6: bool,
        alive: &Gate,
    ) -> Result<()> {
        let meta = self.metadata(dst, v6, alive)?;
        let deduped = dedup_ips(ips, dst.mask, meta.interval)?;
        // Only send per-element timeout on sets created with timeout support.
        let timeout_ms = meta
            .has_timeout
            .then(|| dst.policy.timeout_secs.map(|s| u64::from(s) * 1000))
            .flatten();

        if dst.policy.refresh && meta.has_timeout {
            if !self.nft_destroy_unsupported {
                let seq = self.seq;
                let packet = nft_refresh_batch(dst, &deduped, meta.interval, timeout_ms, seq)?;
                let Reply::Ack(status) = self.exchange(
                    &packet,
                    seq,
                    Expected::BatchRefresh {
                        destroy_seq: seq.wrapping_add(1),
                        add_seq: seq.wrapping_add(2),
                    },
                    alive,
                )?
                else {
                    bail!("missing nftables acknowledgement");
                };
                match status {
                    AckStatus::Ok | AckStatus::AlreadyExists => return Ok(()),
                    AckStatus::OpUnsupported => {
                        self.nft_destroy_unsupported = true;
                    }
                    AckStatus::KernelError(errno) => {
                        bail!("netfilter rejected request ({errno})");
                    }
                    AckStatus::NotFound | AckStatus::TimeoutUnsupported => {}
                }
            }
            // Fallback for kernels without NFT_MSG_DESTROYSETELEM: delete each
            // existing element individually (ignoring -ENOENT), then insert batch.
            for &ip in &deduped {
                let seq = self.seq;
                let del = nft_delete_batch(dst, &[ip], meta.interval, seq)?;
                let Reply::Ack(status) = self.exchange(
                    &del,
                    seq.wrapping_add(1),
                    Expected::Ack(NFT_DELSETELEM),
                    alive,
                )?
                else {
                    bail!("missing nftables delete acknowledgement");
                };
                match status {
                    AckStatus::Ok | AckStatus::NotFound => {}
                    AckStatus::KernelError(errno) => {
                        bail!("netfilter rejected delete request ({errno})");
                    }
                    _ => {}
                }
            }
        }

        let seq = self.seq;
        let packet = nft_batch(dst, &deduped, meta.interval, timeout_ms, seq)?;
        let Reply::Ack(status) = self.exchange(
            &packet,
            seq.wrapping_add(1),
            Expected::Ack(NFT_NEWSETELEM),
            alive,
        )?
        else {
            bail!("missing nftables acknowledgement");
        };
        match status {
            AckStatus::Ok | AckStatus::AlreadyExists => Ok(()),
            AckStatus::KernelError(errno) => bail!("netfilter rejected request ({errno})"),
            _ => Ok(()),
        }
    }

    pub(super) fn update(&mut self, sets: &Sets, ips: &[IpAddr], alive: &Gate) -> Result<()> {
        for (v6, dst) in [(false, &sets.v4), (true, &sets.v6)] {
            let Some(dst) = dst else { continue };
            let family: Vec<_> = ips
                .iter()
                .copied()
                .filter(|ip| ip.is_ipv6() == v6)
                .collect();
            if family.is_empty() {
                continue;
            }
            if dst.family == 0 {
                self.update_ipset(dst, &family, v6, alive)?;
            } else {
                self.update_nftset(dst, &family, v6, alive)?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn u16_at(b: &[u8], pos: usize) -> u16 {
        u16::from_ne_bytes(b[pos..pos + 2].try_into().unwrap())
    }
    fn attrs(mut b: &[u8]) -> Vec<(u16, &[u8])> {
        let mut result = vec![];
        while !b.is_empty() {
            let n = usize::from(u16_at(b, 0));
            result.push((u16_at(b, 2), &b[4..n]));
            b = &b[n.next_multiple_of(4)..];
        }
        result
    }
    #[test]
    fn ipset_protocol_and_address_families() {
        let sets = Sets::parse("ipset", &["dns,inet,24", "dns6,inet6,64"]).unwrap();
        for (ip, kind, mask) in [("192.0.2.129", 1, 24), ("2001:db8::99", 2, 64)] {
            let ip: IpAddr = ip.parse().unwrap();
            let dst = sets.target(ip).unwrap();
            let packet = ipset(dst, ip, 27, false);
            assert_eq!(u16_at(&packet, 4), 0x609);
            assert_eq!(u16_at(&packet, 6), 5);
            let fields = attrs(&packet[20..]);
            assert_eq!(fields[0], (1, &[6u8][..]));
            assert_eq!(fields[1].1, format!("{}\0", dst.set).as_bytes());
            assert_eq!(fields[2].0, 0x8007);
            let data = attrs(fields[2].1);
            let addr = attrs(data[0].1);
            assert_eq!(addr[0].0, 0x4000 | kind);
            match ip {
                IpAddr::V4(ip) => assert_eq!(addr[0].1, ip.octets()),
                IpAddr::V6(ip) => assert_eq!(addr[0].1, ip.octets()),
            }
            assert_eq!(data[1], (3, &[mask][..]));
        }
    }
    #[test]
    fn ipset_refresh_flag_and_timeout_fallback() {
        let sets = Sets::parse("ipset", &["dns,inet,24,timeout=300"]).unwrap();
        let ip: IpAddr = "192.0.2.129".parse().unwrap();
        let dst = sets.target(ip).unwrap();

        let with_timeout = ipset(dst, ip, 10, true);
        let fields = attrs(&with_timeout[20..]);
        assert!(
            fields
                .iter()
                .any(|&(k, v)| k == (NETWORK | IPSET_ATTR_FLAGS) && v == 1u32.to_be_bytes())
        );
        let data = attrs(fields.iter().find(|&&(k, _)| k == (NESTED | 7)).unwrap().1);
        assert!(
            data.iter()
                .any(|&(k, v)| k == (NETWORK | IPSET_ATTR_TIMEOUT) && v == 300u32.to_be_bytes())
        );

        let without_timeout = ipset(dst, ip, 14, false);
        let fields2 = attrs(&without_timeout[20..]);
        assert!(
            fields2
                .iter()
                .any(|&(k, v)| k == (NETWORK | IPSET_ATTR_FLAGS) && v == 1u32.to_be_bytes())
        );
        let data2 = attrs(fields2.iter().find(|&&(k, _)| k == (NESTED | 7)).unwrap().1);
        assert!(
            data2
                .iter()
                .all(|&(k, _)| k != (NETWORK | IPSET_ATTR_TIMEOUT))
        );
    }
    #[test]
    fn out_of_range_ipset_mask_omits_cidr() {
        let sets = Sets::parse("ipset", &["a,inet,33", "b,inet6,-1"]).unwrap();
        for ip in ["192.0.2.47", "2001:db8::47"] {
            let ip: IpAddr = ip.parse().unwrap();
            let packet = ipset(sets.target(ip).unwrap(), ip, 27, false);
            let fields = attrs(&packet[20..]);
            let payload = attrs(fields[2].1);
            assert_eq!(payload.len(), 2);
            assert!(payload.iter().all(|(kind, _)| *kind != 3));
        }
    }
    #[test]
    fn nft_host_interval_timeout_and_refresh_batch() {
        let sets = Sets::parse(
            "nftset",
            &[
                "inet,table,dns,ipv4_addr,24,timeout=120",
                "inet,table,dns6,ipv6_addr,64,refresh",
            ],
        )
        .unwrap();
        let v4: IpAddr = "192.0.2.77".parse().unwrap();
        let end: IpAddr = "ffff:ffff:ffff:ffff::3".parse().unwrap();
        for (ip, interval, count, timeout) in [
            (v4, false, 1, Some(120_000u64)),
            (v4, true, 2, Some(120_000u64)),
            (end, true, 1, None),
        ] {
            let packet = nft_batch(sets.target(ip).unwrap(), &[ip], interval, timeout, 1).unwrap();
            assert_eq!(u16_at(&packet, 4), 16);
            assert_eq!(u16_at(&packet, 24), 0xa0c);
            assert_eq!(u16_at(&packet, 26), 0x405);
            assert_eq!(u16_at(&packet, packet.len() - 16), 17);
            let body = attrs(&packet[40..packet.len() - 20]);
            let elems = attrs(body[2].1);
            assert_eq!(elems.len(), count);
            let first_attrs = attrs(elems[0].1);
            if let Some(ms) = timeout {
                assert!(
                    first_attrs
                        .iter()
                        .any(|&(k, v)| k == NFTA_SET_ELEM_TIMEOUT && v == ms.to_be_bytes())
                );
            } else {
                assert!(first_attrs.iter().all(|&(k, _)| k != NFTA_SET_ELEM_TIMEOUT));
            }
            let key = attrs(
                first_attrs
                    .iter()
                    .find(|&&(k, _)| k == (NESTED | NFTA_SET_ELEM_KEY))
                    .unwrap()
                    .1,
            )[0]
            .1;
            if ip == end {
                assert_eq!(
                    key,
                    [
                        255, 255, 255, 255, 255, 255, 255, 255, 0, 0, 0, 0, 0, 0, 0, 0
                    ]
                );
            } else if interval {
                assert_eq!(key, [192, 0, 2, 0]);
                let last = attrs(elems[1].1);
                assert_eq!(last[0].1, [0, 0, 0, 1]);
                assert!(last.iter().all(|&(k, _)| k != NFTA_SET_ELEM_TIMEOUT));
                assert_eq!(attrs(last[1].1)[0].1, [192, 0, 3, 0]);
            } else {
                assert_eq!(key, [192, 0, 2, 77]);
            }
        }

        // Prefix deduplication avoids self-conflicting interval entries within one answer.
        let ips = vec![
            "192.0.2.10".parse().unwrap(),
            "192.0.2.20".parse().unwrap(),
            "198.51.100.1".parse().unwrap(),
        ];
        assert_eq!(dedup_ips(&ips, 24, true).unwrap().len(), 2);

        // Atomic refresh batch contains BEGIN + DESTROYSETELEM + NEWSETELEM + END.
        let batch =
            nft_refresh_batch(sets.v4.as_ref().unwrap(), &[v4], true, Some(120_000), 10).unwrap();
        assert_eq!(u16_at(&batch, 4), BEGIN);
        assert_eq!(u16_at(&batch, 24), NFT_DESTROYSETELEM);
        let destroy_len = u32::from_ne_bytes(batch[20..24].try_into().unwrap()) as usize;
        assert_eq!(u16_at(&batch, 20 + destroy_len + 4), NFT_NEWSETELEM);
        assert_eq!(u16_at(&batch, batch.len() - 16), END);
    }
    #[test]
    fn validate_kernel_metadata_and_acks() {
        let mut data = vec![];
        attr(
            &mut data,
            NFTA_SET_FLAGS,
            &(NFT_SET_INTERVAL | NFT_SET_TIMEOUT).to_be_bytes(),
        );
        attr(&mut data, NFTA_SET_KEY_TYPE, &8u32.to_be_bytes());
        attr(&mut data, NFTA_SET_KEY_LEN, &16u32.to_be_bytes());
        attr(&mut data, NFTA_SET_TIMEOUT, &60_000u64.to_be_bytes());
        let meta = set_metadata(&data, 16).unwrap();
        assert_eq!(
            meta,
            SetMeta {
                interval: true,
                has_timeout: true,
            }
        );
        assert!(set_metadata(&data[8..], 4).is_err());

        // Concatenated and constant sets are explicitly rejected.
        for bad_flag in [NFT_SET_ANONYMOUS, NFT_SET_CONSTANT, NFT_SET_CONCAT] {
            let mut bad = vec![];
            attr(&mut bad, NFTA_SET_FLAGS, &bad_flag.to_be_bytes());
            attr(&mut bad, NFTA_SET_KEY_TYPE, &7u32.to_be_bytes());
            attr(&mut bad, NFTA_SET_KEY_LEN, &4u32.to_be_bytes());
            assert!(set_metadata(&bad, 4).is_err());
        }

        let mut packet = vec![];
        message(&mut packet, NFT_NEWSET, 0, 4, 1, &data);
        assert_eq!(
            response(&packet, 4, Expected::Set(16), &[]).unwrap(),
            Reply::Set(meta)
        );
        assert!(response(&packet, 4, Expected::Set(4), &[]).is_err());
        assert!(response(&packet, 5, Expected::Set(16), &[]).is_err());
        for end in 0..packet.len() {
            assert!(response(&packet[..end], 4, Expected::Set(16), &[]).is_err());
        }

        // Distinguish AlreadyExists / TimeoutUnsupported / KernelError on IPSET_ADD.
        packet.clear();
        let mut sent = vec![];
        message(&mut sent, IPSET_ADD, ACK, 5, 2, &[]);
        message(&mut packet, ERROR, 0, 5, 0, &sent[..16]);
        let expected = Expected::Ack(IPSET_ADD);
        assert_eq!(
            response(&packet, 5, expected, &sent).unwrap(),
            Reply::Ack(AckStatus::Ok)
        );
        assert!(response(&packet, 5, Expected::Ack(NFT_NEWSETELEM), &sent).is_err());
        for end in 20..36 {
            let mut partial = packet[..end].to_vec();
            partial[..4].copy_from_slice(&(end as u32).to_ne_bytes());
            assert!(response(&partial, 5, expected, &sent).is_err());
        }
        packet[16..20].copy_from_slice(&(-1i32).to_ne_bytes());
        assert!(response(&packet, 5, expected, &sent).is_err());
        packet[6..8].copy_from_slice(&CAPPED.to_ne_bytes());
        assert_eq!(
            response(&packet, 5, expected, &sent).unwrap(),
            Reply::Ack(AckStatus::KernelError(-1))
        );

        packet.clear();
        message(&mut packet, ERROR, 0, 5, 0, &sent);
        packet[16..20].copy_from_slice(&IPSET_ERR_EXIST.to_ne_bytes());
        assert_eq!(
            response(&packet, 5, expected, &sent).unwrap(),
            Reply::Ack(AckStatus::AlreadyExists)
        );
        packet[16..20].copy_from_slice(&IPSET_ERR_TIMEOUT.to_ne_bytes());
        assert_eq!(
            response(&packet, 5, expected, &sent).unwrap(),
            Reply::Ack(AckStatus::TimeoutUnsupported)
        );
        packet[16..20].copy_from_slice(&ENOENT.to_ne_bytes());
        assert_eq!(
            response(&packet, 5, expected, &sent).unwrap(),
            Reply::Ack(AckStatus::KernelError(ENOENT))
        );

        // Distinguish AlreadyExists (-EEXIST) from real errors (-ENOENT) on NFT_NEWSETELEM.
        let mut nft_sent = vec![];
        message(&mut nft_sent, NFT_NEWSETELEM, CREATE | ACK, 11, 1, &[]);
        packet.clear();
        message(&mut packet, ERROR, 0, 11, 0, &nft_sent);
        packet[16..20].copy_from_slice(&EEXIST.to_ne_bytes());
        assert_eq!(
            response(&packet, 11, Expected::Ack(NFT_NEWSETELEM), &nft_sent).unwrap(),
            Reply::Ack(AckStatus::AlreadyExists)
        );
        packet[16..20].copy_from_slice(&ENOENT.to_ne_bytes());
        assert_eq!(
            response(&packet, 11, Expected::Ack(NFT_NEWSETELEM), &nft_sent).unwrap(),
            Reply::Ack(AckStatus::KernelError(ENOENT))
        );

        // Refresh batch accepts OpUnsupported on DESTROYSETELEM and Ok/AlreadyExists on NEWSETELEM.
        let mut destroy_sent = vec![];
        message(&mut destroy_sent, NFT_DESTROYSETELEM, 0, 21, 1, &[]);
        packet.clear();
        message(&mut packet, ERROR, 0, 21, 0, &destroy_sent);
        packet[16..20].copy_from_slice(&EOPNOTSUPP.to_ne_bytes());
        assert_eq!(
            response(
                &packet,
                20,
                Expected::BatchRefresh {
                    destroy_seq: 21,
                    add_seq: 22,
                },
                &[]
            )
            .unwrap(),
            Reply::Ack(AckStatus::OpUnsupported)
        );
    }
    #[test]
    fn single_transaction_or_no_request() {
        let sets = Sets::parse("nftset", &["inet,table,dns,ipv4_addr,24"]).unwrap();
        let dst = sets.v4.as_ref().unwrap();
        let ips = vec!["192.0.2.1".parse().unwrap(); 2000];
        let packet = nft_batch(dst, &ips[..513], true, None, 3).unwrap();
        let body = attrs(&packet[40..packet.len() - 20]);
        assert_eq!(attrs(body[2].1).len(), 1026);
        assert!(nft_batch(dst, &ips, true, None, 3).is_err());
        let (sender, guard) = tokio::sync::oneshot::channel();
        let mut gate = Gate {
            sender,
            deadline: Instant::now(),
        };
        assert!(gate.check().is_err());
        gate.deadline += Duration::from_secs(10);
        assert!(gate.check().is_ok());
        drop(guard);
        assert!(gate.check().is_err());
    }
}
