//! Preserve the spelling of SNI for case-sensitive string_exp rules. Rustls
//! normalizes the name. Use only a spelling equivalent to the validated name.
use crate::wire::{Meta, word};
use std::{io, sync::Arc};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_rustls::{LazyConfigAcceptor, StartHandshake, TlsAcceptor, server::TlsStream};
use tokio_util::io::InspectReader;

fn original(mut wire: &[u8], normalized: &str) -> Option<String> {
    let mut joined = Vec::new();
    while wire.len() >= 5 {
        // ContentType::Handshake = 22 (RFC 5246 / RFC 8446).
        if wire[0] != 22 {
            return None;
        }
        let record_len = usize::from(word(wire, 3));
        let payload = wire.get(5..5 + record_len)?;
        wire = &wire[5 + record_len..];
        joined.extend_from_slice(payload);
        if joined.len() >= 4 {
            let size = u32::from_be_bytes([0, joined[1], joined[2], joined[3]]) as usize;
            if joined.len() >= 4 + size {
                return original_hello(&joined[..4 + size], normalized);
            }
        }
    }
    None
}

pub(crate) fn original_hello(joined: &[u8], normalized: &str) -> Option<String> {
    // HandshakeType::ClientHello = 1, 24-bit body length.
    if *joined.first()? != 1 || joined.len() < 4 {
        return None;
    }
    let body_len = u32::from_be_bytes([0, joined[1], joined[2], joined[3]]) as usize;
    let body = joined.get(4..4 + body_len)?;
    // Skip legacy_version (2) + random (32).
    let rest = body.get(34..)?;
    // Skip legacy_session_id (1 + len).
    let sid_len = usize::from(*rest.first()?);
    let rest = rest.get(1 + sid_len..)?;
    // Skip cipher_suites (2 + len).
    if rest.len() < 2 {
        return None;
    }
    let cs_len = usize::from(word(rest, 0));
    let rest = rest.get(2 + cs_len..)?;
    // Skip legacy_compression_methods (1 + len).
    let cm_len = usize::from(*rest.first()?);
    let rest = rest.get(1 + cm_len..)?;
    // Extensions (2 + len).
    if rest.len() < 2 {
        return None;
    }
    let exts_len = usize::from(word(rest, 0));
    let mut exts = rest.get(2..2 + exts_len)?;
    while exts.len() >= 4 {
        let ext_type = word(exts, 0);
        let ext_len = usize::from(word(exts, 2));
        let ext_body = exts.get(4..4 + ext_len)?;
        if ext_type == 0 {
            // RFC 6066 server_name extension: uint16 list_len + entries.
            if ext_body.len() < 2 {
                return None;
            }
            let list_len = usize::from(word(ext_body, 0));
            let mut list = ext_body.get(2..2 + list_len)?;
            while list.len() >= 3 {
                let kind = list[0];
                let name_len = usize::from(word(list, 1));
                let bytes = list.get(3..3 + name_len)?;
                if kind == 0 {
                    if bytes.eq_ignore_ascii_case(normalized.as_bytes()) {
                        return Some(std::str::from_utf8(bytes).ok()?.to_owned());
                    }
                    return None;
                }
                list = &list[3 + name_len..];
            }
            return None;
        }
        exts = &exts[4 + ext_len..];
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
            url_path: Vec::new(),
        }))
    } else {
        None
    };
    Ok((stream, meta))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn client_hello(sni: Option<&str>) -> Vec<u8> {
        let mut body = vec![0x03, 0x03]; // TLS 1.2 legacy_version
        body.extend_from_slice(&[0u8; 32]); // random
        body.push(0); // session_id len
        body.extend_from_slice(&[0, 2, 0x13, 0x01]); // cipher_suites
        body.extend_from_slice(&[1, 0]); // compression_methods
        let mut exts = Vec::new();
        // Dummy non-SNI extension first (supported_versions = 43)
        exts.extend_from_slice(&[0, 43, 0, 3, 2, 0x03, 0x04]);
        if let Some(name) = sni {
            let mut list = Vec::new();
            list.push(0); // HostName
            list.extend_from_slice(&(name.len() as u16).to_be_bytes());
            list.extend_from_slice(name.as_bytes());
            let mut ext = Vec::new();
            ext.extend_from_slice(&(list.len() as u16).to_be_bytes());
            ext.extend_from_slice(&list);
            exts.extend_from_slice(&0u16.to_be_bytes());
            exts.extend_from_slice(&(ext.len() as u16).to_be_bytes());
            exts.extend_from_slice(&ext);
        }
        body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        body.extend_from_slice(&exts);
        let len = body.len() as u32;
        let mut hs = vec![1, (len >> 16) as u8, (len >> 8) as u8, len as u8];
        hs.extend_from_slice(&body);
        hs
    }

    fn tls_records(hs: &[u8], split_at: usize) -> Vec<u8> {
        let mut out = Vec::new();
        for chunk in [&hs[..split_at], &hs[split_at..]] {
            if chunk.is_empty() {
                continue;
            }
            out.extend_from_slice(&[22, 3, 1]);
            out.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
            out.extend_from_slice(chunk);
        }
        out
    }

    #[test]
    fn extracts_original_case_sni_across_fragmented_records() {
        let hs = client_hello(Some("DoT.Example.Test"));
        assert_eq!(
            original_hello(&hs, "dot.example.test").as_deref(),
            Some("DoT.Example.Test")
        );
        assert_eq!(original_hello(&hs, "other.example.test"), None);

        let fragmented = tls_records(&hs, 17);
        assert_eq!(
            original(&fragmented, "dot.example.test").as_deref(),
            Some("DoT.Example.Test")
        );

        let no_sni = client_hello(None);
        assert_eq!(original_hello(&no_sni, "dot.example.test"), None);
        for cut in 0..hs.len() {
            assert_eq!(original_hello(&hs[..cut], "dot.example.test"), None);
        }
    }
}
