//! Bounded diagnostics for untrusted upstream failures. Never log a URL,
//! response body or raw transport error text.
use std::{error::Error, io};

#[derive(Clone, Copy, Debug)]
pub(crate) enum Fault {
    Timeout,
    Invalid,
    Http(u16),
    Certificate,
    Connection(io::ErrorKind),
    Other,
}

impl Fault {
    pub fn category(self) -> &'static str {
        if matches!(self, Self::Timeout) {
            super::TIMEOUT
        } else {
            super::FAILED
        }
    }

    pub fn description(self) -> String {
        use io::ErrorKind as K;
        match self {
            Self::Http(status) => return format!("HTTP status {status}"),
            Self::Timeout => "timeout",
            Self::Invalid => "invalid DNS message",
            Self::Certificate => "TLS certificate verification failed",
            Self::Connection(K::ConnectionRefused) => "connection refused",
            Self::Connection(K::ConnectionReset) => "connection reset by peer",
            Self::Connection(K::NetworkUnreachable) => "network is unreachable",
            Self::Connection(K::HostUnreachable) => "no route to host",
            Self::Connection(K::BrokenPipe) => "broken pipe",
            Self::Connection(K::UnexpectedEof) => "unexpected EOF",
            _ => "upstream transport failure",
        }
        .to_owned()
    }

    pub fn from_source(err: &(dyn Error + 'static)) -> Self {
        use tokio_rustls::rustls::Error as TlsError;
        let mut source = Some(err);
        let mut fallback = Self::Other;
        while let Some(e) = source {
            if e.is::<tokio::time::error::Elapsed>() {
                return Self::Timeout;
            }
            if matches!(
                e.downcast_ref::<TlsError>(),
                Some(TlsError::InvalidCertificate(_) | TlsError::NoCertificatesPresented)
            ) {
                return Self::Certificate;
            }
            source = if let Some(io) = e.downcast_ref::<io::Error>() {
                if io.kind() == io::ErrorKind::TimedOut {
                    return Self::Timeout;
                }
                fallback = Self::Connection(io.kind());
                // io::Error::source skips the wrapped error itself.
                io.get_ref().map(|cause| cause as &(dyn Error + 'static))
            } else {
                e.source()
            };
        }
        fallback
    }
}

impl From<io::Error> for Fault {
    fn from(err: io::Error) -> Self {
        Self::from_source(&err)
    }
}
