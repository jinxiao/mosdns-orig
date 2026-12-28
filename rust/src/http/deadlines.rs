//! Observe read progress only. Hyper handles all HTTP framing and validation.
use std::{collections::VecDeque, time::Duration};
use tokio::time::Instant;

#[derive(Default)]
pub(super) struct Headers {
    received: u64,
    body_end: u64,
    ends: VecDeque<u64>,
    newline: bool,
    chunked: bool,
}

impl Headers {
    // A read can include the next partial request. Remember empty-line
    // offsets, not header contents. Exclude the body size supplied by
    // Hyper, including any apparent delimiters inside a DNS packet.
    pub fn read(&mut self, data: &[u8]) {
        for &byte in data {
            self.received += 1;
            if self.received <= self.body_end {
                self.newline = false;
                continue;
            }
            if byte == b'\n' && self.newline {
                // Keep at most one HTTP/1 read buffer's worth of offsets.
                if self.ends.len() == 8192 {
                    self.ends.pop_front();
                }
                self.ends.push_back(self.received);
            }
            if byte != b'\r' {
                self.newline = byte == b'\n';
            }
        }
    }

    pub fn request(&mut self, length: Option<u64>) {
        self.chunked = length.is_none();
        // A chunked body may have shared its last read with another
        // complete header. Never count a trailing fragment as consumed.
        let end = self.ends.pop_front().unwrap_or(self.body_end);
        self.body_end = end.saturating_add(length.unwrap_or_default());
        while self.ends.front().is_some_and(|n| *n <= self.body_end) {
            self.ends.pop_front();
        }
    }

    pub fn buffered(&mut self) -> bool {
        if self.chunked {
            // A complete chunked upload terminates with an empty trailer
            // line. Only the bytes following it could start a new header.
            self.body_end = self.ends.back().copied().unwrap_or(self.body_end);
            self.ends.clear();
        }
        self.received > self.body_end
    }
}

#[derive(Default)]
pub(super) struct Preface {
    seen: usize,
    length: usize,
    settings: bool,
}

impl Preface {
    pub fn deadline() -> Instant {
        Instant::now() + Duration::from_secs(10)
    }

    // The HTTP/2 client connection preface has 24 fixed octets followed
    // by a SETTINGS frame. Its first three bytes encode the payload length.
    pub fn read(&mut self, data: &[u8], deadline: &mut Option<Instant>) -> bool {
        let before = self.seen;
        for (i, &b) in data.iter().enumerate().take(28usize.saturating_sub(before)) {
            match before + i {
                24..=26 => self.length = self.length * 256 + usize::from(b),
                27 => self.settings = b == 4,
                _ => {}
            }
        }
        self.seen += data.len();
        if self.seen >= 28 && !self.settings {
            // A later frame cannot retroactively complete the preface.
            *deadline = Some(Instant::now());
            true
        } else if self.seen >= 24 + 9 + self.length {
            *deadline = None;
            true
        } else if before < 24 && self.seen >= 24 {
            *deadline = Some(Instant::now() + Duration::from_secs(2));
            true
        } else {
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn fragmented_settings_cannot_extend_deadlines() {
        let now = Instant::now();
        let mut deadline = Some(Preface::deadline());
        let mut p = Preface::default();
        assert!(!p.read(&[0; 23], &mut deadline));
        assert_eq!(deadline, Some(now + Duration::from_secs(10)));
        assert!(p.read(&[0, 0, 0], &mut deadline));
        tokio::time::advance(Duration::from_secs(1)).await;
        assert!(!p.read(&[6, 4, 0, 0, 0, 0, 0], &mut deadline));
        assert_eq!(deadline, Some(now + Duration::from_secs(2)));
        assert!(p.read(&[0; 6], &mut deadline));
        assert_eq!(deadline, None);
    }

    #[tokio::test(start_paused = true)]
    async fn first_frame_must_be_settings() {
        let mut p = Preface::default();
        let mut deadline = Some(Preface::deadline());
        assert!(p.read(&[0; 27], &mut deadline));
        assert!(p.read(&[6, 0, 0, 0, 0, 0], &mut deadline));
        assert_eq!(deadline, Some(Instant::now()));
        assert!(p.read(&[0, 0, 0, 4, 0, 0, 0, 0, 0], &mut deadline));
        assert_eq!(deadline, Some(Instant::now()));
    }

    #[test]
    fn partial_header_after_chunked_pipeline() {
        let mut h = Headers::default();
        h.read(b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n");
        h.read(b"OPTIONS * HTTP/1.1\r\nHost: test\r\n\r\nGET /dns-query");
        h.request(None);
        assert!(h.buffered());
        h.request(Some(0));
        assert!(h.buffered());
        h.read(b" HTTP/1.1\r\nHost: test\r\n\r\n");
        h.request(Some(0));
        assert!(!h.buffered());
    }

    #[test]
    fn partial_header_after_two_chunked_requests() {
        let mut h = Headers::default();
        let request = b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n";
        h.read(&[request.as_slice(), request, b"GET / HTTP/1.1\r\n"].concat());
        for _ in 0..2 {
            h.request(None);
            assert!(h.buffered());
        }
    }

    #[test]
    fn buffered_header_after_dns_body() {
        let mut h = Headers::default();
        h.read(b"POST / HTTP/1.1\r\n\r");
        h.read(b"\n\r\n\r\nGET / HTTP/1.1\r\n\r\n");
        h.request(Some(4));
        assert!(h.buffered());
        h.request(Some(0));
        assert!(!h.buffered());
    }
}
