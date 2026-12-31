//! Per-request diagnostics, allocated only for listeners using query logs.
//! Rule labels never include executable arguments or upstream URLs.
use super::{Level, Logger};
use crate::{records, wire::Query};
use serde_json::{Value, json};
use std::sync::{
    Arc,
    atomic::{AtomicU32, Ordering},
};
use tokio::time::Instant;

pub struct Label {
    pub sequence: Arc<str>,
    pub index: usize,
    pub exec: String,
    pub logger: String,
}

impl Label {
    pub fn plugin(&self) -> &str {
        self.exec.strip_prefix('$').unwrap_or(&self.logger)
    }
}

#[derive(Clone)]
pub struct Context {
    pub id: u32,
    pub since: Instant,
    pub logger: Arc<Logger>,
    pub trace: Option<Arc<Trace>>,
    pub source: Option<Box<Value>>,
}

pub struct Trace {
    recorder: Option<Arc<crate::status::Recorder>>,
    fields: Value,
    logger: Arc<Logger>,
    tag: String,
}

impl Trace {
    pub fn recording(&self) -> bool {
        self.recorder.is_some()
    }

    pub fn event(&self, msg: &'static str, mut fields: Value) {
        if let Some(recorder) = &self.recorder {
            recorder.event(msg, fields);
            return;
        }
        fields
            .as_object_mut()
            .unwrap()
            .extend(self.fields.as_object().unwrap().clone());
        self.logger.emit(Level::Info, &self.tag, msg, fields);
    }

    pub fn rule(&self, label: &Label, result: &str, matcher: Option<usize>) {
        // Direct executable entries have no corresponding sequence rule.
        if label.sequence.is_empty() {
            return;
        }
        let mut data = json!({"sequence":label.sequence.as_ref(), "exec":label.exec, "rule":label.index, "result":result});
        if let Some(i) = matcher {
            data["matcher"] = json!(i);
        }
        self.event("trace rule", data);
    }
}

impl Context {
    pub fn new(logger: &Arc<Logger>, since: Instant) -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(1);
        Self {
            id: NEXT.fetch_add(1, Ordering::Relaxed),
            since,
            logger: logger.clone(),
            trace: None,
            source: None,
        }
    }

    pub fn record(&mut self, recorder: Arc<crate::status::Recorder>) {
        self.trace = Some(Arc::new(Trace {
            recorder: Some(recorder),
            logger: self.logger.clone(),
            tag: String::new(),
            fields: Value::Null,
        }));
    }
    pub fn fields(&self, q: &Query) -> Value {
        let mut name = String::new();
        if let Some(spelling) = &q.spelling {
            name.push_str(spelling);
        } else {
            let mut src = q.name();
            while src[0] != 0 {
                let n = src[0] as usize;
                crate::wire::push_literal(&mut name, &src[1..=n]);
                src = &src[1 + n..];
            }
        }
        name.push('.');
        let mut data =
            json!({"uqid": self.id, "qname":name, "qtype":q.qtype(), "qclass":q.qclass()});
        if let Some(ip) = q.client {
            data["client"] = json!(ip);
        }
        data
    }

    pub fn enable(&mut self, label: &Label, q: &Query) {
        if self.trace.is_none() && self.logger.enabled(Level::Info) {
            self.trace = Some(Arc::new(Trace {
                recorder: None,
                logger: self.logger.clone(),
                tag: label.logger.clone(),
                fields: self.fields(q),
            }));
        }
    }

    pub fn summary(&self, q: &Query, reply: Option<&[u8]>, err: Option<&str>) -> Value {
        let mut data = self.fields(q);
        data["elapsed"] = self.logger.elapsed(self.since.elapsed());
        if let Some(answer) = reply {
            data["rcode"] = json!(records::rcode(answer));
        }
        if let Some(e) = err {
            data["error"] = json!(e);
        }
        data
    }

    pub fn emit_summary(
        &self,
        tag: &str,
        msg: &str,
        q: &Query,
        reply: Option<&[u8]>,
        err: Option<&str>,
    ) {
        if !self.logger.enabled(Level::Info) {
            return;
        }
        let mut buf = [0u8; 256];
        let qname = qname_literal(q, &mut buf);
        let summary = super::format::Summary {
            id: self.id,
            client: q.client,
            qname: qname.as_ref(),
            qtype: q.qtype(),
            qclass: q.qclass(),
            rcode: reply.map(records::rcode),
            elapsed: self.since.elapsed(),
            error: err,
        };
        self.logger.emit_summary(tag, msg, &summary);
    }

    pub fn debug(
        &self,
        label: &Label,
        msg: &str,
        q: &Query,
        request: &[u8],
        reply: Option<&[u8]>,
        spellings: Option<&crate::zone::Spellings>,
    ) {
        if !self.logger.enabled(Level::Info) {
            return;
        }
        for (key, wire, spellings) in [
            ("query", Some(request), None),
            ("response", reply, spellings),
        ] {
            let Some(wire) = wire else { continue };
            let mut fields = self.summary(q, reply, None);
            let id = q.id();
            let bytes = super::dns::message(wire, id, spellings)
                .unwrap_or_else(|| b"invalid DNS message".to_vec());
            let text = match String::from_utf8(bytes) {
                Ok(s) => s,
                Err(e) => {
                    let raw = e.as_bytes();
                    self.logger
                        .emit_binary_packet(&label.logger, msg, &fields, key, raw);
                    continue;
                }
            };
            fields[key] = Value::String(text);
            self.logger.emit(Level::Info, &label.logger, msg, fields);
        }
    }
}

fn qname_literal<'b>(q: &Query, buf: &'b mut [u8; 256]) -> std::borrow::Cow<'b, str> {
    if let Some(spelling) = &q.spelling {
        if spelling.len() < buf.len() {
            let n = spelling.len();
            buf[..n].copy_from_slice(spelling.as_bytes());
            buf[n] = b'.';
            return std::borrow::Cow::Borrowed(std::str::from_utf8(&buf[..n + 1]).unwrap());
        }
        let mut name = String::with_capacity(spelling.len() + 1);
        name.push_str(spelling);
        name.push('.');
        return std::borrow::Cow::Owned(name);
    }
    let mut src = q.name();
    let mut used = 0usize;
    while src[0] != 0 {
        let n = src[0] as usize;
        let label = &src[1..=n];
        if label
            .iter()
            .any(|&b| !b.is_ascii_graphic() || crate::wire::special(b))
        {
            let mut name = String::with_capacity(used + src.len() + 8);
            if used != 0 {
                name.push_str(std::str::from_utf8(&buf[..used]).unwrap());
            }
            while src[0] != 0 {
                let n = src[0] as usize;
                crate::wire::push_literal(&mut name, &src[1..=n]);
                src = &src[1 + n..];
            }
            name.push('.');
            return std::borrow::Cow::Owned(name);
        }
        if used != 0 {
            buf[used] = b'.';
            used += 1;
        }
        buf[used..used + n].copy_from_slice(label);
        used += n;
        src = &src[1 + n..];
    }
    buf[used] = b'.';
    std::borrow::Cow::Borrowed(std::str::from_utf8(&buf[..used + 1]).unwrap())
}
