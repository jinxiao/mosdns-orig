//! Successful startup is reported only after every listener is ready.
//! Save names in include order, never the plugin arguments.
use super::{Level, Logger};
use crate::config::Listener;
use serde_json::json;
use std::{net::SocketAddr, sync::Arc};

pub enum Startup {
    Include(String),
    Plugin { tag: String, kind: String },
}

impl Logger {
    pub fn startup(
        &self,
        dir: &str,
        file: &str,
        events: Vec<Startup>,
        servers: &[Arc<Listener>],
        actual: Vec<Option<SocketAddr>>,
    ) -> Vec<String> {
        if !self.enabled(Level::Info) {
            return vec![];
        }
        if !dir.is_empty() {
            self.event(
                Level::Info,
                "",
                "working directory changed",
                || json!({"path": dir}),
            );
        }
        self.event(
            Level::Info,
            "",
            "main config loaded",
            || json!({"file": file}),
        );
        let mut listeners = servers.iter().zip(actual).peekable();
        let mut closing = Vec::new();
        for event in events {
            match event {
                Startup::Include(path) => {
                    self.event(Level::Info, "", "load config", || json!({"file": path}))
                }
                Startup::Plugin { tag, kind } => {
                    self.event(
                        Level::Info,
                        "",
                        "loading plugin",
                        || json!({"tag":tag, "type":kind}),
                    );
                    if let Some((server, addr)) = listeners.next_if(|(s, _)| s.tag == tag) {
                        self.listener_ready(server, addr, &tag);
                        closing.push(tag);
                    } else if matches!(
                        kind.as_str(),
                        "sequence"
                            | "forward"
                            | "cache"
                            | "rate_limiter"
                            | "domain_set"
                            | "ip_set"
                            | "reverse_lookup"
                    ) {
                        // Match Go plugins implementing io.Closer. Inline actions
                        // are owned by the sequence, without a separate tag.
                        closing.push(tag);
                    }
                }
            }
        }
        // Dotenv expansion suppresses the configuration inventory.
        for (s, addr) in listeners {
            self.listener_ready(s, addr, "");
        }
        self.event(Level::Info, "", "all plugins are loaded", || json!({}));
        closing
    }

    fn listener_ready(&self, s: &Listener, endpoint: Option<SocketAddr>, tag: &str) {
        let addr = match endpoint {
            Some(bound) => bound.to_string(),
            None if tag.is_empty() => "<redacted>".to_owned(),
            None => s.addr.to_string(),
        };
        let msg = if s.quic.is_some() {
            "quic server started"
        } else if s.http.is_some() {
            "http server started"
        } else if let Some(tcp) = &s.tcp {
            self.event(
                Level::Info,
                tag,
                "tcp server started",
                || json!({"addr":addr,"tls":tcp.is_tls()}),
            );
            return;
        } else {
            "udp server started"
        };
        self.event(Level::Info, tag, msg, || json!({"addr":addr}));
    }
}
