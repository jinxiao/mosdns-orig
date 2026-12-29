//! Adapt a few printable origin-form target bytes which net/http accepts
//! but http::Uri rejects. Never change request length or delimiters. Only
//! the application sees the restored target. Hyper owns all framing.
use std::{
    io,
    pin::Pin,
    task::{Context, Poll, ready},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

pub(super) struct Inspect<S, F> {
    stream: S,
    inspect: F,
    pending: bytes::BytesMut,
    unflushed: bool,
}

impl<S, F> Inspect<S, F> {
    // A deadline can fire while a prior response is still being written.
    // Never append a parse error in the middle of such a response.
    pub fn unflushed(&self) -> bool {
        self.unflushed
    }

    pub fn new(stream: S, inspect: F) -> Self {
        Self {
            stream,
            inspect,
            pending: bytes::BytesMut::new(),
            unflushed: false,
        }
    }
}

impl<S: AsyncRead + Unpin, F: FnMut(&mut [u8]) -> usize + Unpin> AsyncRead for Inspect<S, F> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let start = buf.filled().len();
        // Do not give Hyper any part of the next request until it has
        // determined the current request's body length. Delay a suffix of
        // at most one read buffer, without interpreting its contents.
        if !self.pending.is_empty() {
            use bytes::Buf;
            let this = self.as_mut().get_mut();
            let limit = buf.remaining().min(this.pending.len());
            let n = (this.inspect)(&mut this.pending[..limit]);
            buf.put_slice(&this.pending[..n]);
            this.pending.advance(n);
            return Poll::Ready(Ok(()));
        }
        ready!(Pin::new(&mut self.stream).poll_read(cx, buf))?;
        let data = &mut buf.filled_mut()[start..];
        let n = (self.inspect)(data);
        if n < data.len() {
            self.pending.extend_from_slice(&data[n..]);
        }
        buf.set_filled(start + n);
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncWrite + Unpin, F: Unpin> AsyncWrite for Inspect<S, F> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.unflushed = true;
        Pin::new(&mut self.stream).poll_write(cx, data)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(Pin::new(&mut self.stream).poll_flush(cx))?;
        self.unflushed = false;
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }
    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        self.unflushed = true;
        Pin::new(&mut self.stream).poll_write_vectored(cx, bufs)
    }
}

#[derive(Default)]
enum State {
    #[default]
    Method,
    Target(usize),
    OtherTarget,
    Version(usize),
    Cr,
    Done,
}

#[derive(Default)]
pub(super) struct Line {
    state: State,
    // For timeout responses only. Do not retain the URI or query.
    in_query: bool,
    hex_left: u8,
    malformed: bool,
    // Save the original suffix only once per affected request. This is
    // bounded by the header limit and released immediately after parsing.
    suffix: Vec<u8>,
}

impl Line {
    // A timed-out read with partial data delivers the last line to
    // net/http. Even a complete HTTP/1.x followed by a lone CR is invalid.
    // Only classify partial lines. Hyper parses all completed requests.
    pub fn incomplete(&self) -> bool {
        self.malformed
            || self.hex_left != 0
            || !matches!(self.state, State::Done | State::Version(8))
    }

    pub fn inspect(&mut self, bytes: &mut [u8]) {
        for b in bytes {
            match &mut self.state {
                State::Method if *b == b' ' => self.state = State::Target(0),
                State::Method => (),
                State::Target(_) | State::OtherTarget if *b == b' ' => {
                    self.state = State::Version(0)
                }
                State::Target(0) if *b != b'/' => self.state = State::OtherTarget,
                State::OtherTarget => (),
                State::Version(8) if *b == b'\r' => self.state = State::Cr,
                State::Version(8) | State::Cr if *b == b'\n' => self.state = State::Done,
                State::Version(n) if *n < 8 => {
                    let expected = b"HTTP/0.0"[*n];
                    self.malformed |= if expected == b'0' {
                        !b.is_ascii_digit()
                    } else {
                        *b != expected
                    };
                    *n += 1;
                }
                State::Version(_) | State::Cr => {
                    self.malformed = true;
                    self.state = State::Done;
                }
                State::Target(pos) => {
                    if *b < b' ' {
                        self.malformed = true;
                        self.state = State::Done;
                        break;
                    }
                    if !self.in_query {
                        if self.hex_left > 0 {
                            self.malformed |= !b.is_ascii_hexdigit();
                            self.hex_left -= 1;
                        } else if *b == b'%' {
                            self.hex_left = 2;
                        } else if *b == b'?' {
                            self.in_query = true;
                        }
                    }
                    let special = matches!(*b, b'<' | b'>' | b'#' | b'\\' | b'"' | b'`');
                    if special || !self.suffix.is_empty() {
                        self.suffix.push(*b);
                    }
                    if special {
                        *b = b'~';
                    }
                    *pos += 1;
                }
                State::Done => break,
            }
        }
    }

    pub fn finish(&mut self, target: &str) -> Result<Option<String>, ()> {
        let Self { suffix, state, .. } = std::mem::take(self);
        if suffix.is_empty() {
            return Ok(None);
        }
        let State::Done = state else { return Err(()) };
        let start = target.len().checked_sub(suffix.len()).ok_or(())?;
        let prefix = target.get(..start).ok_or(())?;
        if !target[start..].starts_with('~') {
            return Err(());
        }
        let mut original = String::with_capacity(target.len());
        original.push_str(prefix);
        original.push_str(std::str::from_utf8(&suffix).map_err(|_| ())?);
        Ok(Some(original))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn partial_line_timeouts_at_every_split() {
        let mut line = Line::default();
        for (data, bad) in [
            ("GET /dns\r", true),
            ("GET /dns\r\n", true),
            ("GET /dns HTTP/1.1\r", true),
            ("GET /dns HTTP/1.\r\n", true),
            ("GET /x%0 HTTP/1.1", true),
            ("GET /x%zz HTTP/1.1\r\n", true),
            ("GET /x%FF?bad=% HTTP/1.1\r\n", false),
            ("GET /x%20 HTTP/1.1", false),
            ("OPTIONS * HTTP/1.1\r\n", false),
        ] {
            for split in 0..=data.len() {
                let mut bytes = data.as_bytes().to_vec();
                line.inspect(&mut bytes[..split]);
                line.inspect(&mut bytes[split..]);
                assert_eq!(line.incomplete(), bad, "{data:?} at {split}");
                line.finish("").unwrap();
            }
        }
    }
}
