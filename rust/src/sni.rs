//! Preserve the spelling of SNI for case-sensitive string_exp rules. Rustls
//! normalizes the name. Use only a spelling equivalent to the validated name.
use std::{io, sync::Arc};
use tls_parser::{
    SNIType, TlsExtension, TlsMessage, TlsMessageHandshake, parse_tls_extension_sni,
    parse_tls_message_handshake, parse_tls_raw_record,
};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_rustls::{LazyConfigAcceptor, StartHandshake, TlsAcceptor, server::TlsStream};
use tokio_util::io::InspectReader;

use crate::wire::{Meta, word};

fn original(mut wire: &[u8], normalized: &str) -> Option<String> {
    let mut joined = Vec::new();
    loop {
        let (rest, record) = parse_tls_raw_record(wire).ok()?;
        wire = rest;
        joined.extend_from_slice(record.data);
        if joined.len() >= 4 {
            let size = u32::from_be_bytes([0, joined[1], joined[2], joined[3]]) as usize;
            if joined.len() >= 4 + size {
                return original_hello(&joined, normalized);
            }
        }
    }
}

pub(crate) fn original_hello(joined: &[u8], normalized: &str) -> Option<String> {
    let hello = parse_tls_message_handshake(joined).ok()?.1;
    let TlsMessage::Handshake(TlsMessageHandshake::ClientHello(hello)) = hello else {
        return None;
    };
    let mut exts = hello.ext?;
    while exts.len() >= 4 {
        if word(exts, 0) == 0 {
            let (_, TlsExtension::SNI(names)) = parse_tls_extension_sni(exts).ok()? else {
                return None;
            };
            let (_, bytes) = names.iter().find(|(kind, _)| *kind == SNIType::HostName)?;
            if bytes.eq_ignore_ascii_case(normalized.as_bytes()) {
                return Some(std::str::from_utf8(bytes).ok()?.to_owned());
            }
            return None;
        }
        exts = exts.get(4 + word(exts, 2) as usize..)?;
    }
    None
}

pub async fn accept<S: AsyncRead + AsyncWrite + Unpin>(
    tls: &TlsAcceptor,
    stream: S,
) -> io::Result<(TlsStream<S>, Option<Arc<Meta>>)> {
    let mut wire = Vec::new();
    let reader = InspectReader::new(stream, |data| {
        let n = data.len().min(65536 - wire.len());
        wire.extend_from_slice(&data[..n]);
    });
    let start = LazyConfigAcceptor::new(Default::default(), reader).await?;
    let start = StartHandshake::from_parts(start.accepted, start.io.into_inner());
    let stream = start.into_stream(tls.config().clone()).await?;
    let meta = if let Some(name) = stream.get_ref().1.server_name() {
        let server_name = original(&wire, name).ok_or(io::ErrorKind::InvalidData)?;
        Some(Arc::new(Meta {
            server_name,
            url_path: String::new(),
        }))
    } else {
        None
    };
    Ok((stream, meta))
}
