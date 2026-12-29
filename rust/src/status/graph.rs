//! Build an allowlisted projection while compiling rules. Never serialize a
//! plugin config: paths, match arguments and resolver URLs may contain secrets.
use super::{Entry, Service};
use crate::{
    config::{Listener, Rule},
    forward::Forward,
};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    sync::Arc,
};
use tokio::sync::Semaphore;

pub struct Builder {
    details: bool,
    nodes: HashMap<String, Value>,
    sets: HashMap<String, (Value, Vec<String>)>,
    entries: Vec<Entry>,
    forwards: BTreeMap<String, Arc<Forward>>,
}

pub fn address(raw: &str) -> String {
    let (scheme, rest) = raw.split_once("://").unwrap_or(("udp", raw));
    let scheme = scheme.to_ascii_lowercase();
    let scheme = scheme.as_str();
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let Ok(authority) = crate::forward::host_authority(authority) else {
        return String::new();
    };
    // Only called after the DNS dial target has passed host/port validation.
    if !matches!(
        scheme,
        "udp" | "tcp" | "tcp+pipeline" | "tls" | "tls+pipeline" | "https" | "doq" | "quic" | "h3"
    ) || authority.is_empty()
        || authority.contains(['@', '%', '\\'])
    {
        return String::new();
    }
    format!("{scheme}://{authority}")
}

fn display(exp: &str) -> String {
    let (kind, p) = exp.split_once(':').unwrap_or(("domain", exp));
    if !matches!(kind, "domain" | "full" | "keyword" | "regexp")
        || p.is_empty()
        || p.contains(":\\")
        || p.starts_with("\\\\")
    {
        return String::new();
    }
    static SAFE: std::sync::LazyLock<regex::Regex> =
        std::sync::LazyLock::new(|| regex::Regex::new(r"^[\pL\p{Nd}\pM._-]$").unwrap());
    if p.chars().all(|c| {
        SAFE.is_match(c.encode_utf8(&mut [0; 4]))
            || (kind == "regexp" && r"\^$*+?()[]{}|,:".contains(c))
    }) {
        exp.into()
    } else {
        String::new()
    }
}

fn label(term: &str, details: bool) -> String {
    let (invert, kind, args) = crate::config::matcher_parts(term);
    let mut result = String::new();
    if invert {
        result.push('!');
    }
    if let Some(tag) = kind.strip_prefix('$') {
        result.push('$');
        result.push_str(tag.trim());
        return result;
    }
    result.push_str(kind);
    for arg in args.split_whitespace() {
        let safe = match kind {
            "qname" | "cname" => arg.starts_with('$'),
            "resp_ip" | "client_ip" | "ptr_ip" => {
                arg.starts_with('$')
                    || (details
                        && (arg.parse::<std::net::IpAddr>().is_ok()
                            || arg.parse::<ipnet::IpNet>().is_ok()))
            }
            "qtype" | "rcode" | "qclass" => arg.bytes().all(|b| b.is_ascii_digit()),
            _ => false,
        };
        if safe {
            result.push(' ');
            result.push_str(arg);
        }
    }
    result
}

impl Builder {
    pub fn new(details: bool) -> Self {
        Self {
            details,
            nodes: Default::default(),
            sets: Default::default(),
            entries: vec![],
            forwards: Default::default(),
        }
    }
    pub fn plugin(&mut self, tag: &str, kind: &str) {
        self.nodes.insert(tag.into(), json!({"type":kind}));
    }
    pub fn domains(&mut self, tag: &str, exps: &[String], sources: &[crate::geo::Source]) {
        if !self.details {
            return;
        }
        let mut set = json!({"tag":tag,"explicit":exps.len()});
        let tags: Vec<_> = sources
            .iter()
            .flat_map(|s| &s.tags)
            .filter(|s| !s.contains(['/', '\\', ':', '?', '#']))
            .collect();
        if !tags.is_empty() {
            set["geosite"] = json!(tags);
        }
        self.sets
            .insert(tag.into(), (set, exps.iter().map(|e| display(e)).collect()));
    }
    pub fn fallback(
        &mut self,
        tag: &str,
        primary: &str,
        secondary: &str,
        f: &crate::config::Fallback,
    ) {
        let node = self.nodes.get_mut(tag).unwrap();
        node["primary"] = json!(primary);
        node["secondary"] = json!(secondary);
        if self.details {
            node["fallback"] =
                json!({"thresholdMs":f.threshold.as_millis(),"alwaysStandby":f.always_standby});
        }
    }
    pub fn forward(&mut self, tag: &str, forward: Arc<Forward>) {
        let node = self.nodes.get_mut(tag).unwrap();
        node["upstreams"] = json!(
            forward
                .endpoints()
                .map(|(name, _)| name)
                .collect::<Vec<_>>()
        );
        if self.details {
            node["endpoints"] = Value::Array(
                forward
                    .endpoints()
                    .map(|(name, address)| {
                        let mut e = json!({"address":address});
                        if !name.is_empty() {
                            e["tag"] = json!(name);
                        }
                        e
                    })
                    .collect(),
            );
        }
        self.forwards.insert(tag.into(), forward);
    }
    pub fn rule(&mut self, sequence: &str, words: &[&str], terms: &[String]) {
        let (action, args) = (words[0], &words[1..]);
        let mut r = json!({"action":action});
        if let Some(tag) = action.strip_prefix('$') {
            let tag = tag.trim();
            r["action"] = json!("");
            r["target"] = json!(tag);
            if !args.is_empty() && self.forwards.contains_key(tag) {
                r["upstreams"] = json!(args);
                if self.details {
                    let endpoints = self.nodes[tag]["endpoints"].as_array().unwrap();
                    r["endpoints"] = Value::Array(
                        args.iter()
                            .filter_map(|a| endpoints.iter().find(|e| e["tag"] == *a).cloned())
                            .collect(),
                    );
                }
            }
        } else if matches!(action, "jump" | "goto") {
            r["target"] = json!(args[0]);
        } else if action == "forward" {
            r["upstreams"] = json!(vec![""; args.len()]);
            if self.details {
                r["endpoints"] =
                    Value::Array(args.iter().map(|a| json!({"address":address(a)})).collect());
            }
        }
        if !terms.is_empty() {
            r["matches"] = json!(terms.iter().map(|s| label(s, false)).collect::<Vec<_>>());
            if self.details {
                r["conditions"] = json!(terms.iter().map(|s| label(s, true)).collect::<Vec<_>>());
                let mut sets = vec![];
                for term in terms {
                    let (_, kind, args) = crate::config::matcher_parts(term);
                    if matches!(kind, "qname" | "cname") {
                        for tag in args
                            .split_whitespace()
                            .filter_map(|arg| arg.strip_prefix('$'))
                        {
                            if let Some((set, _)) = self.sets.get(tag) {
                                sets.push(set.clone());
                            }
                        }
                    }
                }
                if !sets.is_empty() {
                    r["domainSets"] = Value::Array(sets);
                }
            }
        }
        let node = self.nodes.get_mut(sequence).unwrap();
        if node["rules"].is_null() {
            node["rules"] = json!([]);
        }
        node["rules"].as_array_mut().unwrap().push(r);
    }
    pub fn entry(
        &mut self,
        listener: &Arc<Listener>,
        target: &str,
        path: &str,
        rules: Arc<Vec<Rule>>,
    ) {
        self.entries.push(Entry {
            listener: listener.clone(),
            target: target.into(),
            path: path.into(),
            rules,
        });
    }
    pub fn build(mut self) -> Service {
        let entries:Vec<_>=self.entries.iter().map(|e|json!({"server":e.listener.tag,"type":self.nodes[&e.listener.tag]["type"],"target":e.target})).collect();
        let mut pending: Vec<_> = self
            .entries
            .iter()
            .map(|e| (e.target.as_str(), None))
            .collect();
        let mut visible: HashMap<&str, Option<HashSet<&str>>> = HashMap::new();
        let mut domain_rules = BTreeMap::new();
        while let Some((tag, selection)) = pending.pop() {
            if let Some(previous) = visible.get_mut(tag) {
                if let Some(tags) = previous {
                    if let Some(selected) = selection {
                        tags.extend(selected);
                    } else {
                        *previous = None;
                    }
                }
                continue;
            }
            visible.insert(tag, selection);
            let Some(node) = self.nodes.get(tag) else {
                continue;
            };
            for field in ["primary", "secondary"] {
                if let Some(next) = node[field].as_str() {
                    pending.push((next, None));
                }
            }
            for rule in node["rules"].as_array().into_iter().flatten() {
                for set in rule["domainSets"].as_array().into_iter().flatten() {
                    let name = set["tag"].as_str().unwrap();
                    let (_, rules) = &self.sets[name];
                    if !rules.is_empty() {
                        domain_rules.insert(name, rules);
                    }
                }
                if let Some(next) = rule["target"].as_str() {
                    pending.push((
                        next,
                        rule["upstreams"]
                            .as_array()
                            .map(|v| v.iter().filter_map(Value::as_str).collect()),
                    ));
                }
            }
        }
        let mut groups = vec![];
        for (tag, f) in self.forwards {
            if let Some(selection) = visible.get(tag.as_str()) {
                let indices = f
                    .endpoints()
                    .enumerate()
                    .filter_map(|(i, (name, _))| {
                        selection
                            .as_ref()
                            .is_none_or(|s| s.contains(name))
                            .then_some(i)
                    })
                    .collect();
                groups.push((tag, f, indices));
            }
        }
        let mut nodes = BTreeMap::new();
        for (tag, selected) in visible {
            let mut node = self
                .nodes
                .get(tag)
                .cloned()
                .unwrap_or_else(|| json!({"type":""}));
            if selected.is_some() {
                node.as_object_mut().unwrap().remove("endpoints");
            }
            nodes.insert(tag, node);
        }
        let mut graph = json!({"entries":entries,"plugins":nodes});
        if self.details {
            graph["details"] = json!(true);
        }
        if !domain_rules.is_empty() {
            graph["domainRules"] = json!(domain_rules);
        }
        Service {
            graph: graph.to_string().into(),
            entries: std::mem::take(&mut self.entries),
            details: self.details,
            groups,
            slots: Semaphore::new(4),
        }
    }
}
