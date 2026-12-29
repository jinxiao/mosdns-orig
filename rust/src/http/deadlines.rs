//! Track read progress. Hyper validates headers and determines message lengths.
use std::time::Duration;
use tokio::time::Instant;

#[derive(Default)]
pub(super) struct Headers {
    line: super::line::Line,
    remaining: u64,
    started: bool,
    leading: usize,
    after_post: bool,
    newline: bool,
    chunked: bool,
    reused: bool,
    buffered: usize,
}

impl Headers {
    pub fn receive(&mut self, data: &mut [u8]) -> usize {
        // Skip exactly the fixed-length body reported by Hyper. Never
        // infer a length from empty lines (including leading blank lines).
        let skip = self.remaining.min(data.len() as u64) as usize;
        self.remaining -= skip as u64;
        let mut n = data.len();
        // In a chunked upload a previous delimiter could have been
        // payload. Only the run after the final delimiter counts.
        if self.chunked && n != 0 {
            self.leading = 0;
        }
        for (i, byte) in data[skip..].iter_mut().enumerate() {
            let b = *byte;
            // Hyper skips leading empty lines. Send them together without
            // repeatedly rescanning a growing prefix or crossing a body.
            if !self.started && !self.chunked {
                if matches!(b, b'\r' | b'\n') {
                    // net/http counts standalone CR too. Hyper only
                    // accepts CRLF or LF. Normalize known prefix bytes,
                    // never header, body or chunk framing bytes.
                    *byte = b'\n';
                    self.leading = self.leading.saturating_add(1);
                    continue;
                }
                self.started = true;
            }
            if b == b'\n' && self.newline {
                n = skip + i + 1;
                // A chunked payload can contain arbitrary runs of CR/LF.
                // Only coalesce LF. A standalone CR following the
                // final delimiter needs handling after body_complete.
                if self.chunked {
                    self.leading = data[n..].iter().take_while(|&&b| b == b'\n').count();
                    n += self.leading;
                }
                break;
            }
            if b != b'\r' {
                self.newline = b == b'\n';
            }
        }
        if !self.chunked {
            self.line.inspect(&mut data[skip..n]);
            self.buffered = self.buffered.saturating_add(n - skip);
        }
        n
    }

    // Called only after Hyper has parsed and validated a complete header.
    pub fn start(
        &mut self,
        length: Option<u64>,
        target: &str,
        post: bool,
    ) -> Result<Option<String>, ()> {
        // Like net/http, tolerate up to four extra CR or LF bytes
        // immediately after a POST, including across fragmented reads.
        let excessive = self.excess_leading();
        self.leading = 0;
        self.after_post = post;
        self.remaining = length.unwrap_or_default();
        self.chunked = length.is_none();
        self.reused = true;
        self.buffered = 0;
        self.started = false;
        self.newline = false;
        let original = self.line.finish(target)?;
        if excessive {
            return Err(());
        }
        Ok(original)
    }

    pub fn body_complete(&mut self) {
        self.newline = false;
        self.chunked = false;
        self.buffered = self.leading;
    }

    pub fn buffered(&self) -> bool {
        // net/http waits under the idle timeout for Peek(4) on reuse.
        self.buffered >= if self.reused { 4 } else { 1 }
    }

    fn excess_leading(&self) -> bool {
        self.leading > if self.after_post { 4 } else { 0 }
    }

    pub fn incomplete_line(&self) -> bool {
        self.buffered() && (self.excess_leading() || self.started && self.line.incomplete())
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

    fn consume(h: &mut Headers, data: &mut [u8]) {
        let mut used = 0;
        while used < data.len() {
            let n = h.receive(&mut data[used..]);
            assert!(n > 0);
            used += n;
        }
    }

    #[test]
    fn partial_header_after_chunked_pipeline() {
        let mut h = Headers::default();
        for _ in 0..2 {
            consume(
                &mut h,
                &mut b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec(),
            );
            h.start(None, "/", true).unwrap();
            let mut body = *b"5\r\n /#<>\r\n0\r\n\r\n";
            consume(&mut h, &mut body);
            assert_eq!(&body, b"5\r\n /#<>\r\n0\r\n\r\n");
            h.body_complete();
        }
        consume(&mut h, &mut b"GET /dns-".to_vec());
        assert!(h.buffered());
        consume(&mut h, &mut b"query HTTP/1.1\r\n\r\n".to_vec());
        assert!(h.start(Some(0), "/dns-query", false).unwrap().is_none());
        assert!(!h.buffered());
    }

    #[test]
    fn leading_newlines_do_not_split_a_header() {
        let mut h = Headers::default();
        let mut bytes = vec![b'\n'; 8000];
        bytes.extend_from_slice(b"POST / HTTP/1.1\r\nContent-Length: 4\r\n\r\n\r\n\r\n");
        assert_eq!(h.receive(&mut bytes), bytes.len() - 4);
        assert!(h.start(Some(4), "/", true).is_err());
        let tail = bytes.len() - 4;
        assert_eq!(h.receive(&mut bytes[tail..]), 4);
        assert!(!h.buffered());
    }

    #[test]
    fn chunked_newlines_are_consumed_in_one_read() {
        let mut h = Headers::default();
        h.start(None, "/", true).unwrap();
        let mut data = [b'\n'; 8192];
        assert_eq!(h.receive(&mut data), data.len());
    }

    #[test]
    fn post_prefix_after_chunked_body() {
        let data = b"4\r\n\r\r\n\n\r\n0\r\nX-Last: x\r\n\r\n";
        for split in 0..=data.len() {
            let mut h = Headers::default();
            h.start(None, "/", true).unwrap();
            let mut before = data[..split].to_vec();
            consume(&mut h, &mut before);
            assert_eq!(&before, &data[..split]);
            let mut rest = data[split..].to_vec();
            rest.extend_from_slice(b"\n\r\r\nGET / HTTP/1.1\r\n\r\n");
            let mut used = 0;
            while used < data.len() - split {
                used += h.receive(&mut rest[used..]);
            }
            assert_eq!(&rest[..data.len() - split], &data[split..]);
            h.body_complete();
            consume(&mut h, &mut rest[used..]);
            assert_eq!(
                &rest[data.len() - split..],
                b"\n\n\n\nGET / HTTP/1.1\r\n\r\n"
            );
            assert!(h.start(Some(0), "/", false).unwrap().is_none());
        }
    }

    #[test]
    fn buffered_header_after_dns_body() {
        let data = b"\r\n\r\nPOST / HTTP/1.1\r\nContent-Length: 9\r\n\r\n";
        for split in 0..=data.len() {
            let mut h = Headers::default();
            consume(&mut h, &mut data[..split].to_vec());
            consume(&mut h, &mut data[split..].to_vec());
            assert!(h.start(Some(9), "/", true).is_err());
            let mut buffer = *b"X /#<\r\n\r\nGET /<b>?x=# HTTP/1.1\r\n\r\n";
            consume(&mut h, &mut buffer);
            assert_eq!(&buffer[..9], b"X /#<\r\n\r\n");
            assert!(h.buffered());
            assert_eq!(
                h.start(Some(0), "/~b~?x=~", false).unwrap().as_deref(),
                Some("/<b>?x=#")
            );
            assert!(!h.buffered());
        }
    }
}
