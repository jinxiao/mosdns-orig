//! Compile domain and address lists once. Resolve nested set references at
//! construction time, sharing each distinct index across all consumers.
use crate::case::lower;
use crate::regexp::Patterns;
use crate::{
    geo::Source,
    records,
    reload::{Options, Registry, Snapshot},
    wire::Query,
};
use aho_corasick::AhoCorasick;
use anyhow::{Context, Result, bail, ensure};
use hickory_proto::rr::RData;
use ipnet::IpNet;
use serde::Deserialize;
use std::{
    collections::{HashMap, HashSet},
    fs,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    sync::Arc,
};

// Go decodes a null element of []string as the empty string.
// An empty file path is skipped, but an empty expression matches all
// domains. Keep the distinction between a null element and a null list.
fn set_strings<'de, D: serde::Deserializer<'de>>(de: D) -> Result<Vec<String>, D::Error> {
    Ok(Vec::<Option<String>>::deserialize(de)?
        .into_iter()
        .map(Option::unwrap_or_default)
        .collect())
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DomainOptions {
    #[serde(deserialize_with = "set_strings")]
    pub(crate) exps: Vec<String>,
    sets: Vec<String>,
    #[serde(deserialize_with = "set_strings")]
    files: Vec<String>,
    auto_reload: bool,
    manual_reload: bool,
    reload_interval: u64,
    pub(crate) geosite: Vec<Source>,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct IpOptions {
    ips: Vec<String>,
    sets: Vec<String>,
    #[serde(deserialize_with = "set_strings")]
    files: Vec<String>,
    auto_reload: bool,
    manual_reload: bool,
    reload_interval: u64,
    geoip: Vec<Source>,
}

pub fn lines(paths: &[String], mut add: impl FnMut(&str) -> Result<()>) -> Result<()> {
    for path in paths {
        let text = fs::read_to_string(path).with_context(|| format!("read {path}"))?;
        for (n, line) in text.lines().enumerate() {
            let trimmed = line.split('#').next().unwrap().trim();
            if !trimmed.is_empty() {
                add(trimmed).with_context(|| format!("{path} line {}", n + 1))?;
            }
        }
    }
    Ok(())
}

#[derive(Default)]
struct Builder {
    check: bool,
    full: HashSet<String>,
    domains: HashSet<String>,
    keywords: Vec<String>,
    regex: Vec<String>,
}

pub fn normalized(raw: &str) -> String {
    lower(raw.strip_suffix('.').unwrap_or(raw)).into_owned()
}

pub fn domain_key(raw: &str) -> String {
    // Go normalizes once, then the reverse label scanner trims one more
    // trailing dot. A remaining empty label must not become a wildcard.
    let name = raw.strip_suffix('.').unwrap_or(raw);
    let name = name.strip_suffix('.').unwrap_or(name);
    if name == "." {
        return name.to_owned();
    }
    lower(name.strip_prefix('.').unwrap_or(name)).into_owned()
}

// Go's MixMatcher uses the plugin default when the kind is absent
// or empty. The pattern itself can be empty, including after a colon.
pub(crate) fn expression<'a>(expr: &'a str, default: &'static str) -> (&'a str, &'a str) {
    match expr.split_once(':') {
        None => (default, expr),
        Some(("", raw)) => (default, raw),
        Some(parts) => parts,
    }
}

impl Builder {
    fn add(&mut self, kind: &str, raw: &str) -> Result<()> {
        match kind {
            // A literal needs no further validation. Offline
            // checks never query it. Still compile keywords and regexps.
            "domain" | "full" if self.check => {}
            "domain" => {
                self.domains.insert(domain_key(raw));
            }
            "full" => {
                self.full.insert(normalized(raw));
            }
            "keyword" => self.keywords.push(normalized(raw)),
            "regexp" => self.regex.push(raw.to_owned()),
            _ => bail!("unsupported domain expression {kind}"),
        }
        Ok(())
    }
    fn parse(&mut self, expr: &str) -> Result<()> {
        let (kind, raw) = expression(expr, "domain");
        self.add(kind, raw)
    }
}

struct Domains {
    full: HashSet<String>,
    domains: HashSet<String>,
    keywords: Option<AhoCorasick>,
    regex: Patterns,
}

pub fn suffixes(name: &str) -> impl Iterator<Item = &str> {
    // main's ReverseDomainScanner operates on normalized presentation text.
    // It trims one final dot, then treats every dot as a separator, including
    // the dot in a DNS escape. Keep the backslash in the preceding component.
    let name = name.strip_suffix('.').unwrap_or(name);
    std::iter::successors(Some(name), |suffix| {
        (!suffix.is_empty()).then(|| suffix.split_once('.').map_or("", |(_, next)| next))
    })
}

impl Domains {
    fn matches(&self, name: &str) -> bool {
        if self.full.contains(name)
            || (!self.domains.is_empty() && suffixes(name).any(|s| self.domains.contains(s)))
        {
            return true;
        }
        self.keywords.as_ref().is_some_and(|m| m.is_match(name)) || self.regex.is_match(name)
    }
}

pub struct Names(Vec<Arc<Snapshot<Domains>>>);
pub struct Networks(Vec<Arc<Snapshot<IpIndex>>>);

struct IpIndex {
    text: Vec<IpNet>,
    geo: Vec<IpNet>,
}

fn aggregate(nets: Vec<IpNet>) -> Vec<IpNet> {
    let mut index = IpNet::aggregate(&nets);
    index.sort_unstable_by_key(|net| net.network());
    index
}

fn contains(index: &[IpNet], ip: IpAddr) -> bool {
    let n = index.partition_point(|net| net.network() <= ip);
    n != 0 && index[n - 1].contains(&ip)
}

#[derive(Default)]
pub struct Sets {
    check: bool,
    names: HashMap<String, Names>,
    networks: HashMap<String, Networks>,
}

fn append<T>(out: &mut Vec<Arc<T>>, items: &[Arc<T>]) {
    for item in items {
        if !out.iter().any(|s| Arc::ptr_eq(s, item)) {
            out.push(item.clone());
        }
    }
}

fn split(args: &[&str], values: &mut Vec<String>, files: &mut Vec<String>, sets: &mut Vec<String>) {
    for value in args {
        if let Some(tag) = value.strip_prefix('$') {
            sets.push(tag.to_owned());
        } else if let Some(path) = value.strip_prefix('&') {
            files.push(path.to_owned());
        } else {
            values.push((*value).to_owned());
        }
    }
}

impl Sets {
    pub fn new(check: bool) -> Self {
        Self {
            check,
            ..Self::default()
        }
    }

    fn names(&self, tag: &str, mut args: DomainOptions, registry: &mut Registry) -> Result<Names> {
        let mut group = Vec::new();
        for tag in &args.sets {
            append(
                &mut group,
                &self
                    .names
                    .get(tag)
                    .with_context(|| format!("unknown domain set {tag}"))?
                    .0,
            );
        }
        args.files.retain(|f| !f.is_empty());
        if args.files.is_empty()
            && args.exps.is_empty()
            && args.geosite.is_empty()
            && !args.auto_reload
            && !args.manual_reload
            && args.reload_interval == 0
        {
            return Ok(Names(group));
        }
        let files = args
            .files
            .iter()
            .chain(args.geosite.iter().map(|s| &s.file))
            .cloned()
            .collect();
        let opts = Options {
            auto: args.auto_reload,
            manual: args.manual_reload,
            seconds: args.reload_interval,
        };
        let check = self.check;
        group.push(registry.register(tag, opts, files, move || {
            let mut rules = Builder {
                check,
                ..Builder::default()
            };
            for e in &args.exps {
                rules.parse(e)?;
            }
            lines(&args.files, |line| {
                ensure!(
                    !line.contains(char::is_whitespace),
                    "unexpected whitespace in domain expression"
                );
                rules.parse(line)
            })?;
            for src in &args.geosite {
                // Offline validation still decodes every selected record
                // and compiles regexps, but needs no lookup indexes.
                src.sites(|kind, value| {
                    if !check || kind == "regexp" {
                        rules.add(kind, value)?;
                    }
                    Ok(())
                })?;
            }
            let regex = crate::regexp::compile_domains(rules.regex, &mut rules.full)?;
            Ok(Domains {
                full: rules.full,
                domains: rules.domains,
                keywords: (!rules.keywords.is_empty())
                    .then(|| AhoCorasick::new(rules.keywords))
                    .transpose()?,
                regex,
            })
        })?);
        Ok(Names(group))
    }

    fn nets(&self, tag: &str, mut args: IpOptions, registry: &mut Registry) -> Result<Networks> {
        let mut group = Vec::new();
        for tag in &args.sets {
            append(
                &mut group,
                &self
                    .networks
                    .get(tag)
                    .with_context(|| format!("unknown IP set {tag}"))?
                    .0,
            );
        }
        args.files.retain(|f| !f.is_empty());
        if args.files.is_empty()
            && args.ips.is_empty()
            && args.geoip.is_empty()
            && !args.auto_reload
            && !args.manual_reload
            && args.reload_interval == 0
        {
            return Ok(Networks(group));
        }
        let files = args
            .files
            .iter()
            .chain(args.geoip.iter().map(|s| &s.file))
            .cloned()
            .collect();
        let opts = Options {
            auto: args.auto_reload,
            manual: args.manual_reload,
            seconds: args.reload_interval,
        };
        let check = self.check;
        group.push(registry.register(tag, opts, files, move || {
            let mut nets = Vec::new();
            let mut add = |value: &str| -> Result<()> {
                let net = if value.contains('/') {
                    value.parse::<IpNet>()?
                } else {
                    IpNet::from(value.parse::<IpAddr>()?)
                };
                // Text lists in Go use IPv4-mapped IPv6. GeoIP keeps address
                // families separate, even for a catch-all IPv6 prefix.
                let net = match net {
                    IpNet::V4(v4) => {
                        IpNet::new(v4.addr().to_ipv6_mapped().into(), v4.prefix_len() + 96)?
                    }
                    IpNet::V6(_) => net,
                };
                nets.push(net.trunc());
                Ok(())
            };
            for ip in &args.ips {
                add(ip)?;
            }
            lines(&args.files, |line| {
                add(line.split_whitespace().next().unwrap())
            })?;
            let mut geo = Vec::new();
            for src in &args.geoip {
                src.networks(|net| {
                    if !check {
                        geo.push(net);
                    }
                })?;
            }
            Ok(IpIndex {
                text: aggregate(nets),
                geo: aggregate(geo),
            })
        })?);
        Ok(Networks(group))
    }

    pub fn add_domains(
        &mut self,
        tag: String,
        args: DomainOptions,
        registry: &mut Registry,
    ) -> Result<()> {
        let names = self.names(&tag, args, registry)?;
        self.names.insert(tag, names);
        Ok(())
    }
    pub fn add_ips(&mut self, tag: String, args: IpOptions, registry: &mut Registry) -> Result<()> {
        let nets = self.nets(&tag, args, registry)?;
        self.networks.insert(tag, nets);
        Ok(())
    }
    pub fn domains(&self, args: &[&str]) -> Result<Names> {
        let mut o = DomainOptions::default();
        split(args, &mut o.exps, &mut o.files, &mut o.sets);
        self.names("", o, &mut Registry::default())
    }
    pub fn ips(&self, args: &[&str]) -> Result<Networks> {
        let mut o = IpOptions::default();
        split(args, &mut o.ips, &mut o.files, &mut o.sets);
        self.nets("", o, &mut Registry::default())
    }
}

impl Names {
    pub fn matches(&self, name: &str) -> bool {
        self.0.iter().any(|m| m.with(|set| set.matches(name)))
    }

    pub fn query(&self, q: &Query) -> bool {
        let mut buf = [0; 255];
        match q.dotted(&mut buf) {
            Some(name) => self.matches(name),
            None => self.matches(&q.escaped_name()),
        }
    }

    pub fn cname(&self, data: &[u8], aliases: &crate::redirect::Aliases) -> bool {
        crate::wire::decode_message(data).is_ok_and(|msg| {
            msg.answers().iter().enumerate().any(|(i, r)| {
                if let RData::CNAME(name) = r.data() {
                    if let Some(text) = aliases.get(i) {
                        return self.matches(text);
                    }
                    let mut target = String::new();
                    for label in name.iter() {
                        crate::wire::push_label(&mut target, label);
                    }
                    self.matches(&target)
                } else {
                    false
                }
            })
        })
    }
}

impl Networks {
    pub fn matches(&self, ip: IpAddr) -> bool {
        let mapped = match ip {
            IpAddr::V4(v4) => v4.to_ipv6_mapped().into(),
            other => other,
        };
        self.0.iter().any(|set| {
            set.with(|index| {
                contains(&index.text, mapped) || contains(&index.geo, ip.to_canonical())
            })
        })
    }

    pub fn response(&self, data: &[u8]) -> bool {
        records::any_ip(data, |ip| self.matches(ip))
    }

    pub fn ptr(&self, q: &Query) -> bool {
        ptr_addr(q).is_some_and(|ip| self.matches(ip))
    }
}

pub fn ptr_addr(q: &Query) -> Option<IpAddr> {
    if q.qtype() != 12
        || !(q.name().ends_with(b"\x07in-addr\x04arpa\0")
            || q.name().ends_with(b"\x03ip6\x04arpa\0"))
    {
        return None;
    }
    q.dotted(&mut [0; 255]).and_then(reverse)
}

fn reverse(name: &str) -> Option<IpAddr> {
    if let Some(labels) = name.strip_suffix(".in-addr.arpa") {
        let mut labels = labels.rsplit('.');
        let mut ip = [0; 4];
        for b in &mut ip {
            let digits = labels.next()?;
            if !digits.bytes().all(|c| c.is_ascii_digit()) {
                return None;
            }
            *b = digits.parse().ok()?;
        }
        return Some(Ipv4Addr::from(ip).into());
    }
    let mut labels = name.strip_suffix(".ip6.arpa")?.rsplit('.');
    let mut ip = 0u128;
    for _ in 0..32 {
        let nibble = labels.next()?;
        if nibble.len() != 1 {
            return None;
        }
        ip = (ip << 4) | u128::from_str_radix(nibble, 16).ok()?;
    }
    Some(Ipv6Addr::from(ip).into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn offline_rules_validate_literals_without_indexing_them() {
        for check in [false, true] {
            let mut rules = Builder {
                check,
                ..Builder::default()
            };
            for bad in ["unknown:x", "FULL:", "bogus:"] {
                assert!(rules.parse(bad).is_err(), "{bad}");
            }
            for good in [
                "Example.",
                "domain:Example.",
                "full:DNS.",
                "keyword:WORD",
                "regexp:abc",
            ] {
                rules.parse(good).unwrap();
            }
            assert_eq!(rules.full.is_empty(), check);
            assert_eq!(rules.domains.is_empty(), check);
            if !check {
                assert!(rules.full.contains("dns"));
                assert!(rules.domains.contains("example"));
            }
            assert_eq!(rules.keywords, ["word"]);
            assert_eq!(rules.regex, ["abc"]);
            let names = Sets::new(check).domains(&["full:x", "domain:y"]).unwrap();
            assert_eq!(names.matches("x"), !check);
            assert_eq!(names.matches("a.y"), !check);
            assert!(Sets::new(check).domains(&["full:x", "regexp:("]).is_err());
        }
    }
}
