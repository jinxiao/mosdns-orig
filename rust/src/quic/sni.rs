//! The QUIC TLS backend receives a reassembled handshake without TLS records.
//! Capture only the first ClientHello for string_exp. All authentication,
//! transport parameters and packet protection remain with Quinn and rustls.
use quinn_proto::{
    ConnectionId, Side, TransportError,
    crypto::{
        self, ExportKeyingMaterialError, HeaderKey, KeyPair, Keys, PacketKey, UnsupportedVersion,
        rustls::HandshakeData,
    },
    transport_parameters::TransportParameters,
};
use std::{any::Any, sync::Arc};

pub(super) struct Preserve(pub Arc<dyn crypto::ServerConfig>);
impl crypto::ServerConfig for Preserve {
    fn initial_keys(
        &self,
        version: u32,
        dst_cid: &ConnectionId,
    ) -> Result<Keys, UnsupportedVersion> {
        self.0.initial_keys(version, dst_cid)
    }
    fn retry_tag(&self, version: u32, orig_dst_cid: &ConnectionId, packet: &[u8]) -> [u8; 16] {
        self.0.retry_tag(version, orig_dst_cid, packet)
    }
    fn start_session(
        self: Arc<Self>,
        version: u32,
        params: &TransportParameters,
    ) -> Box<dyn crypto::Session> {
        Box::new(Session {
            tls: self.0.clone().start_session(version, params),
            hello: Some(vec![]),
            spelling: None,
        })
    }
}

struct Session {
    tls: Box<dyn crypto::Session>,
    hello: Option<Vec<u8>>,
    spelling: Option<String>,
}
impl crypto::Session for Session {
    fn read_handshake(&mut self, buf: &[u8]) -> Result<bool, TransportError> {
        let ready = self.tls.read_handshake(buf)?;
        if let Some(hello) = &mut self.hello {
            hello.extend_from_slice(&buf[..buf.len().min(65536 - hello.len())]);
            if ready || hello.len() == 65536 {
                if let Some(data) = self
                    .tls
                    .handshake_data()
                    .and_then(|d| d.downcast::<HandshakeData>().ok())
                    && let Some(name) = &data.server_name
                {
                    self.spelling = crate::sni::original_hello(hello, name);
                }
                self.hello = None;
            }
        }
        Ok(ready)
    }
    fn handshake_data(&self) -> Option<Box<dyn Any>> {
        let mut data = self.tls.handshake_data()?;
        if let Some(info) = data.downcast_mut::<HandshakeData>()
            && let Some(name) = &self.spelling
            && info
                .server_name
                .as_ref()
                .is_some_and(|s| s.eq_ignore_ascii_case(name))
        {
            info.server_name = Some(name.clone());
        }
        Some(data)
    }
    fn initial_keys(&self, dst_cid: &ConnectionId, side: Side) -> Keys {
        self.tls.initial_keys(dst_cid, side)
    }
    fn peer_identity(&self) -> Option<Box<dyn Any>> {
        self.tls.peer_identity()
    }
    fn early_crypto(&self) -> Option<(Box<dyn HeaderKey>, Box<dyn PacketKey>)> {
        self.tls.early_crypto()
    }
    fn early_data_accepted(&self) -> Option<bool> {
        self.tls.early_data_accepted()
    }
    fn is_handshaking(&self) -> bool {
        self.tls.is_handshaking()
    }
    fn transport_parameters(&self) -> Result<Option<TransportParameters>, TransportError> {
        self.tls.transport_parameters()
    }
    fn write_handshake(&mut self, buf: &mut Vec<u8>) -> Option<Keys> {
        self.tls.write_handshake(buf)
    }
    fn next_1rtt_keys(&mut self) -> Option<KeyPair<Box<dyn PacketKey>>> {
        self.tls.next_1rtt_keys()
    }
    fn is_valid_retry(&self, orig_dst_cid: &ConnectionId, header: &[u8], payload: &[u8]) -> bool {
        self.tls.is_valid_retry(orig_dst_cid, header, payload)
    }
    fn export_keying_material(
        &self,
        output: &mut [u8],
        label: &[u8],
        context: &[u8],
    ) -> Result<(), ExportKeyingMaterialError> {
        self.tls.export_keying_material(output, label, context)
    }
}
