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
}

impl<S, F> Inspect<S, F> {
    pub fn new(stream: S, inspect: F) -> Self {
        Self {
            stream,
            inspect,
            pending: bytes::BytesMut::new(),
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
        Pin::new(&mut self.stream).poll_write(cx, data)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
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
        Pin::new(&mut self.stream).poll_write_vectored(cx, bufs)
    }
}

#[derive(Default)]
enum State {
    #[default]
    Method,
    Target(usize),
    Done,
}

#[derive(Default)]
pub(super) struct Line {
    state: State,
    // Save the original suffix only once per affected request. This is
    // bounded by the header limit and released immediately after parsing.
    suffix: Vec<u8>,
}

impl Line {
    pub fn inspect(&mut self, bytes: &mut [u8]) {
        for b in bytes {
            match &mut self.state {
                State::Method if *b == b' ' => self.state = State::Target(0),
                State::Method => (),
                State::Target(pos) => {
                    if *b <= b' ' || (*pos == 0 && *b != b'/') {
                        self.state = State::Done;
                        break;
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
        let suffix = std::mem::take(&mut self.suffix);
        let state = std::mem::take(&mut self.state);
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
