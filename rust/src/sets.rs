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
use hashbrown::{DefaultHashBuilder, HashTable};
use ipnet::IpNet;
use serde::Deserialize;
use std::{
    borrow::Cow,
    collections::HashMap,
    fs,
    hash::BuildHasher,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    sync::{Arc, Mutex},
};

// An empty file path is skipped, but an empty expression matches all domains.
#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DomainOptions {
    #[serde(deserialize_with = "crate::config::strings_with_nulls")]
    pub(crate) exps: Vec<String>,
    sets: Vec<String>,
    #[serde(deserialize_with = "crate::config::strings_with_nulls")]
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
    #[serde(deserialize_with = "crate::config::strings_with_nulls")]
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

// Compact hash table referencing strings stored contiguously in a shared byte
// arena. Keeps each slot to 8 bytes with zero per-domain heap allocations.
struct StringTable {
    hasher: DefaultHashBuilder,
    table: HashTable<(u32, u32)>,
    min_len: usize,
    max_len: usize,
    label_mask: u64,
}

impl Default for StringTable {
    fn default() -> Self {
        Self {
            hasher: DefaultHashBuilder::default(),
            table: HashTable::new(),
            min_len: usize::MAX,
            max_len: 0,
            label_mask: 0,
        }
    }
}

#[inline]
fn arena_bytes(arena: &[u8], (off, len): (u32, u32)) -> &[u8] {
    let start = off as usize;
    &arena[start..start + len as usize]
}

#[inline]
fn arena_str(arena: &[u8], entry: (u32, u32)) -> &str {
    std::str::from_utf8(arena_bytes(arena, entry)).expect("arena stores valid UTF-8")
}

impl StringTable {
    fn with_capacity(cap: usize) -> Self {
        Self {
            table: HashTable::with_capacity(cap),
            ..Self::default()
        }
    }

    fn is_empty(&self) -> bool {
        self.table.is_empty()
    }

    fn reserve(&mut self, arena: &[u8], additional: usize) {
        let hasher = &self.hasher;
        self.table.reserve(additional, |&entry| {
            hasher.hash_one(arena_bytes(arena, entry))
        });
    }

    fn shrink_to_fit(&mut self, arena: &[u8]) {
        let hasher = &self.hasher;
        self.table
            .shrink_to_fit(|&entry| hasher.hash_one(arena_bytes(arena, entry)));
    }

    fn insert_unique_unchecked(&mut self, arena: &mut Vec<u8>, value: &str) -> Result<()> {
        let bytes = value.as_bytes();
        let hash = self.hasher.hash_one(bytes);
        let off = u32::try_from(arena.len()).context("domain set arena exceeds 4 GiB")?;
        let len = u32::try_from(bytes.len()).context("domain rule exceeds 4 GiB")?;
        arena.extend_from_slice(bytes);
        let hasher = &self.hasher;
        self.table.insert_unique(hash, (off, len), |&entry| {
            hasher.hash_one(arena_bytes(arena, entry))
        });
        self.min_len = self.min_len.min(bytes.len());
        self.max_len = self.max_len.max(bytes.len());
        let dots = bytes.iter().filter(|&&b| b == b'.').count();
        self.label_mask |= 1u64 << dots.min(63);
        Ok(())
    }

    fn insert(&mut self, arena: &mut Vec<u8>, value: &str) -> Result<bool> {
        let bytes = value.as_bytes();
        let hash = self.hasher.hash_one(bytes);
        if self
            .table
            .find(hash, |&entry| arena_bytes(arena, entry) == bytes)
            .is_some()
        {
            return Ok(false);
        }
        let off = u32::try_from(arena.len()).context("domain set arena exceeds 4 GiB")?;
        let len = u32::try_from(bytes.len()).context("domain rule exceeds 4 GiB")?;
        arena.extend_from_slice(bytes);
        let hasher = &self.hasher;
        self.table.insert_unique(hash, (off, len), |&entry| {
            hasher.hash_one(arena_bytes(arena, entry))
        });
        self.min_len = self.min_len.min(bytes.len());
        self.max_len = self.max_len.max(bytes.len());
        let dots = bytes.iter().filter(|&&b| b == b'.').count();
        self.label_mask |= 1u64 << dots.min(63);
        Ok(true)
    }

    #[inline]
    fn contains_bytes(&self, arena: &[u8], bytes: &[u8]) -> bool {
        let hash = self.hasher.hash_one(bytes);
        self.table
            .find(hash, |&entry| arena_bytes(arena, entry) == bytes)
            .is_some()
    }

    #[inline]
    fn contains(&self, arena: &[u8], value: &str) -> bool {
        let bytes = value.as_bytes();
        bytes.len() >= self.min_len
            && bytes.len() <= self.max_len
            && self.contains_bytes(arena, bytes)
    }

    fn matches_domain(&self, arena: &[u8], name: &str) -> bool {
        if self.table.is_empty() {
            return false;
        }
        let mut cur = name.strip_suffix('.').unwrap_or(name);
        if cur.is_empty() || cur.len() < self.min_len {
            return false;
        }
        let mut dots = cur.bytes().filter(|&b| b == b'.').count();
        loop {
            if cur.len() < self.min_len {
                return false;
            }
            if cur.len() <= self.max_len
                && (self.label_mask & (1u64 << dots.min(63))) != 0
                && self.contains_bytes(arena, cur.as_bytes())
            {
                return true;
            }
            match cur.split_once('.') {
                Some((_, next)) if !next.is_empty() => {
                    cur = next;
                    dots -= 1;
                }
                _ => return false,
            }
        }
    }
}

fn has_parent_domain(domains: &StringTable, arena: &[u8], name: &str) -> bool {
    let mut dots = name.bytes().filter(|&b| b == b'.').count();
    if dots == 0 {
        return false;
    }
    let lower_mask = if dots >= 64 {
        u64::MAX
    } else {
        (1u64 << dots) - 1
    };
    if (domains.label_mask & lower_mask) == 0 {
        return false;
    }
    let mut rest = name;
    while let Some((_, next)) = rest.split_once('.') {
        if next.is_empty() || next.len() < domains.min_len {
            return false;
        }
        dots -= 1;
        if next.len() <= domains.max_len
            && (domains.label_mask & (1u64 << dots.min(63))) != 0
            && domains.contains_bytes(arena, next.as_bytes())
        {
            return true;
        }
        rest = next;
    }
    false
}

#[derive(Default)]
struct Builder {
    check: bool,
    arena: Vec<u8>,
    full: StringTable,
    domains: StringTable,
    keywords: Vec<String>,
    regex: Vec<String>,
}

fn normalized_cow(raw: &str) -> Cow<'_, str> {
    lower(raw.strip_suffix('.').unwrap_or(raw))
}

fn domain_key_cow(raw: &str) -> Cow<'_, str> {
    // Go normalizes once, then the reverse label scanner trims one more
    // trailing dot. A remaining empty label must not become a wildcard.
    let name = raw.strip_suffix('.').unwrap_or(raw);
    let name = name.strip_suffix('.').unwrap_or(name);
    if name == "." {
        return Cow::Borrowed(name);
    }
    lower(name.strip_prefix('.').unwrap_or(name))
}

pub fn normalized(raw: &str) -> String {
    normalized_cow(raw).into_owned()
}

pub fn domain_key(raw: &str) -> String {
    domain_key_cow(raw).into_owned()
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
    fn reserve_bytes(&mut self, bytes: usize) {
        if self.check || bytes == 0 {
            return;
        }
        self.arena.reserve(bytes * 2 / 3);
        self.domains.reserve(&self.arena, bytes / 32);
    }

    fn add(&mut self, kind: &str, raw: &str) -> Result<()> {
        match kind {
            // A literal needs no further validation. Offline
            // checks never query it. Still compile keywords and regexps.
            "domain" | "full" if self.check => {}
            "domain" => {
                let key = domain_key_cow(raw);
                self.domains.insert(&mut self.arena, key.as_ref())?;
            }
            "full" => {
                let key = normalized_cow(raw);
                self.full.insert(&mut self.arena, key.as_ref())?;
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

    fn finish(mut self) -> Result<Domains> {
        let check = self.check;
        let regex = crate::regexp::compile_domains(self.regex, |name| {
            if !check {
                self.full.insert(&mut self.arena, name)?;
            }
            Ok(())
        })?;
        let keywords = if self.keywords.is_empty() {
            None
        } else {
            let mut seen = hashbrown::HashSet::with_capacity(self.keywords.len());
            let unique: Vec<&str> = self
                .keywords
                .iter()
                .map(String::as_str)
                .filter(|&k| seen.insert(k))
                .collect();
            Some(AhoCorasick::new(unique)?)
        };
        if self.domains.contains(&self.arena, "") {
            return Ok(Domains {
                match_all: true,
                arena: Box::default(),
                full: StringTable::default(),
                domains: StringTable::default(),
                keywords: None,
                regex: Patterns::default(),
            });
        }
        // Drop domain/full entries already subsumed by a shorter parent in
        // `domains` in a single pass, shrinking memory and hash load with
        // identical matching semantics.
        let (arena, full, domains) = if !self.domains.is_empty() {
            let mut kept_domains = Vec::with_capacity(self.domains.table.len());
            let mut kept_full = Vec::with_capacity(self.full.table.len());
            let mut kept_bytes = 0usize;
            let can_subsume_domains =
                self.domains.label_mask.count_ones() > 1 || (self.domains.label_mask >> 63) != 0;
            if can_subsume_domains {
                for &entry in &self.domains.table {
                    let text = arena_str(&self.arena, entry);
                    if !has_parent_domain(&self.domains, &self.arena, text) {
                        kept_domains.push(entry);
                        kept_bytes += text.len();
                    }
                }
            } else {
                kept_domains.extend(self.domains.table.iter().copied());
                kept_bytes += kept_domains
                    .iter()
                    .map(|&(_, len)| len as usize)
                    .sum::<usize>();
            }
            for &entry in &self.full.table {
                let text = arena_str(&self.arena, entry);
                if !self.domains.matches_domain(&self.arena, text) {
                    kept_full.push(entry);
                    kept_bytes += text.len();
                }
            }
            if kept_domains.len() == self.domains.table.len()
                && kept_full.len() == self.full.table.len()
            {
                if self.domains.table.capacity() > self.domains.table.len() * 2 {
                    self.domains.shrink_to_fit(&self.arena);
                }
                if self.full.table.capacity() > self.full.table.len() * 2 {
                    self.full.shrink_to_fit(&self.arena);
                }
                (self.arena.into_boxed_slice(), self.full, self.domains)
            } else {
                let mut arena = Vec::with_capacity(kept_bytes);
                let mut domains = StringTable::with_capacity(kept_domains.len());
                let mut full = StringTable::with_capacity(kept_full.len());
                for entry in kept_domains {
                    domains.insert_unique_unchecked(&mut arena, arena_str(&self.arena, entry))?;
                }
                for entry in kept_full {
                    full.insert_unique_unchecked(&mut arena, arena_str(&self.arena, entry))?;
                }
                (arena.into_boxed_slice(), full, domains)
            }
        } else {
            if self.full.table.capacity() > self.full.table.len() * 2 {
                self.full.shrink_to_fit(&self.arena);
            }
            (self.arena.into_boxed_slice(), self.full, self.domains)
        };
        Ok(Domains {
            match_all: false,
            arena,
            full,
            domains,
            keywords,
            regex,
        })
    }
}

struct Domains {
    match_all: bool,
    arena: Box<[u8]>,
    full: StringTable,
    domains: StringTable,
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
        if self.match_all
            || self.full.contains(&self.arena, name)
            || self.domains.matches_domain(&self.arena, name)
        {
            return true;
        }
        self.keywords.as_ref().is_some_and(|m| m.is_match(name)) || self.regex.is_match(name)
    }
}

pub struct Names(Vec<Arc<Snapshot<Domains>>>);
pub struct Networks(Vec<Arc<Snapshot<IpIndex>>>);

const V4_MAPPED_START: u128 = 0x0000_0000_0000_0000_0000_ffff_0000_0000;
const V4_MAPPED_END: u128 = 0x0000_0000_0000_0000_0000_ffff_ffff_ffff;

struct IpIndex {
    v4: Vec<(u32, u32)>,
    v6: Vec<(u128, u128)>,
}

fn merge_ranges<T: Ord + Copy>(
    mut ranges: Vec<(T, T)>,
    max: T,
    succ: impl Fn(T) -> T,
) -> Vec<(T, T)> {
    ranges.sort_unstable_by_key(|&(start, _)| start);
    let mut merged: Vec<(T, T)> = Vec::new();
    for (start, end) in ranges {
        if let Some(last) = merged.last_mut()
            && (last.1 == max || start <= succ(last.1))
        {
            if end > last.1 {
                last.1 = end;
            }
        } else {
            merged.push((start, end));
        }
    }
    merged.shrink_to_fit();
    merged
}

fn contains_range<T: Ord + Copy>(ranges: &[(T, T)], value: T) -> bool {
    let n = ranges.partition_point(|&(start, _)| start <= value);
    n != 0 && value <= ranges[n - 1].1
}

#[derive(Default)]
pub struct Sets {
    check: bool,
    names: HashMap<String, Names>,
    networks: HashMap<String, Networks>,
    // Shared across domain_set / ip_set plugins during startup, then dropped
    // with `Sets` so no directory index stays resident in memory.
    geo: Arc<Mutex<crate::geo::IndexCache>>,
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
        let geo_cache = Arc::downgrade(&self.geo);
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
            if !args.geosite.is_empty() {
                let shared = geo_cache.upgrade();
                let mut local = (shared.is_none() && args.geosite.len() > 1)
                    .then(crate::geo::IndexCache::default);
                let mut guard = shared.as_ref().map(|c| c.lock().unwrap());
                for src in &args.geosite {
                    let cache = guard.as_deref_mut().or(local.as_mut());
                    // Offline validation still decodes every selected record
                    // and compiles regexps, but needs no lookup indexes.
                    src.sites_with(cache, |item| match item {
                        crate::geo::SiteItem::Hint(bytes) => {
                            rules.reserve_bytes(bytes);
                            Ok(())
                        }
                        crate::geo::SiteItem::Rule(kind, value) => {
                            if !check || kind == "regexp" {
                                rules.add(kind, value)?;
                            }
                            Ok(())
                        }
                    })?;
                }
            }
            rules.finish()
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
        let geo_cache = Arc::downgrade(&self.geo);
        group.push(registry.register(tag, opts, files, move || {
            let mut v4 = Vec::new();
            let mut v6 = Vec::new();
            let mut add_text = |value: &str| -> Result<()> {
                let net = if value.contains('/') {
                    value.parse::<IpNet>()?
                } else {
                    IpNet::from(value.parse::<IpAddr>()?)
                };
                if check {
                    return Ok(());
                }
                // Text lists in Go use IPv4-mapped IPv6, so an IPv6 text prefix
                // overlapping ::ffff:0:0/96 (including ::/0) also matches IPv4.
                match net {
                    IpNet::V4(net) => {
                        v4.push((u32::from(net.network()), u32::from(net.broadcast())));
                    }
                    IpNet::V6(net) => {
                        let start = u128::from(net.network());
                        let end = u128::from(net.broadcast());
                        if start <= V4_MAPPED_END && end >= V4_MAPPED_START {
                            let lo = (start.max(V4_MAPPED_START) - V4_MAPPED_START) as u32;
                            let hi = (end.min(V4_MAPPED_END) - V4_MAPPED_START) as u32;
                            v4.push((lo, hi));
                        }
                        v6.push((start, end));
                    }
                }
                Ok(())
            };
            for ip in &args.ips {
                add_text(ip)?;
            }
            lines(&args.files, |line| {
                add_text(line.split_whitespace().next().unwrap())
            })?;
            if !args.geoip.is_empty() {
                let shared = geo_cache.upgrade();
                let mut local = (shared.is_none() && args.geoip.len() > 1)
                    .then(crate::geo::IndexCache::default);
                let mut guard = shared.as_ref().map(|c| c.lock().unwrap());
                for src in &args.geoip {
                    let cache = guard.as_deref_mut().or(local.as_mut());
                    src.networks_with(cache, |item| match item {
                        crate::geo::NetItem::Hint(bytes) => {
                            if !check {
                                v4.reserve(bytes / 12);
                            }
                        }
                        crate::geo::NetItem::Net(net) => {
                            if !check {
                                // GeoIP keeps address families separate, even for a catch-all IPv6 prefix.
                                match net {
                                    IpNet::V4(net) => {
                                        v4.push((
                                            u32::from(net.network()),
                                            u32::from(net.broadcast()),
                                        ));
                                    }
                                    IpNet::V6(net) => {
                                        v6.push((
                                            u128::from(net.network()),
                                            u128::from(net.broadcast()),
                                        ));
                                    }
                                }
                            }
                        }
                    })?;
                }
            }
            Ok(IpIndex {
                v4: merge_ranges(v4, u32::MAX, |n| n + 1),
                v6: merge_ranges(v6, u128::MAX, |n| n + 1),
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
        records::any_cname(data, aliases, |target| self.matches(target))
    }
}

impl Networks {
    pub fn matches(&self, ip: IpAddr) -> bool {
        match ip.to_canonical() {
            IpAddr::V4(v4) => {
                let value = u32::from(v4);
                self.0
                    .iter()
                    .any(|set| set.with(|index| contains_range(&index.v4, value)))
            }
            IpAddr::V6(v6) => {
                let value = u128::from(v6);
                self.0
                    .iter()
                    .any(|set| set.with(|index| contains_range(&index.v6, value)))
            }
        }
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
                assert!(rules.full.contains(&rules.arena, "dns"));
                assert!(rules.domains.contains(&rules.arena, "example"));
            }
            assert_eq!(rules.keywords, ["word"]);
            assert_eq!(rules.regex, ["abc"]);
            let names = Sets::new(check).domains(&["full:x", "domain:y"]).unwrap();
            assert_eq!(names.matches("x"), !check);
            assert_eq!(names.matches("a.y"), !check);
            assert!(Sets::new(check).domains(&["full:x", "regexp:("]).is_err());
        }
    }

    #[test]
    fn split_ip_index_matches_ipv4_ipv6_and_mapped_prefixes() {
        let sets = Sets::new(false);
        let nets = sets
            .ips(&[
                "192.0.2.0/25",
                "192.0.2.128/25",
                "::ffff:10.0.0.0/104",
                "2001:db8::/32",
                "255.255.255.255/32",
            ])
            .unwrap();
        for addr in [
            "192.0.2.0",
            "192.0.2.127",
            "192.0.2.128",
            "192.0.2.255",
            "::ffff:192.0.2.42",
            "10.1.2.3",
            "::ffff:10.255.255.255",
            "2001:db8::1",
            "255.255.255.255",
        ] {
            assert!(nets.matches(addr.parse().unwrap()), "{addr} should match");
        }
        for addr in [
            "0.0.0.0",
            "192.0.1.255",
            "192.0.3.0",
            "11.0.0.1",
            "::ffff:11.0.0.1",
            "2001:db9::1",
            "::1",
            "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
        ] {
            assert!(
                !nets.matches(addr.parse().unwrap()),
                "{addr} should not match"
            );
        }

        // Catch-all ::/0 in a text list covers IPv4 via IPv4-mapped IPv6.
        let all_text = sets.ips(&["::/0"]).unwrap();
        assert!(all_text.matches("1.2.3.4".parse().unwrap()));
        assert!(all_text.matches("::ffff:1.2.3.4".parse().unwrap()));
        assert!(all_text.matches("2001:db8::1".parse().unwrap()));

        // Catch-all 0.0.0.0/0 matches IPv4 and IPv4-mapped IPv6, not native IPv6.
        let all_v4 = sets.ips(&["0.0.0.0/0"]).unwrap();
        assert!(all_v4.matches("0.0.0.0".parse().unwrap()));
        assert!(all_v4.matches("255.255.255.255".parse().unwrap()));
        assert!(all_v4.matches("::ffff:8.8.8.8".parse().unwrap()));
        assert!(!all_v4.matches("2001:db8::1".parse().unwrap()));
    }

    #[test]
    fn wire_cname_scanner_matches_compressed_escaped_and_aliased_targets() {
        // Question: www.example.test. (offset 12..30, "example.test." at offset 16)
        // Answer 0: A 1.2.3.4 (non-CNAME before CNAME)
        // Answer 1: CNAME pointing to "CDN.example.test." using compression pointer -> 16
        // Answer 2: CNAME with escaped label "a.b" + pointer -> 16 ("a\.b.example.test")
        // Answer 3: CNAME pointing to root "."
        let mut msg = vec![
            0x12, 0x34, 0x81, 0x80, 0, 1, 0, 4, 0, 0, 0, 0, // header (qd=1, an=4)
            3, b'w', b'w', b'w', 7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 4, b't', b'e', b's',
            b't', 0, // qname (12..30)
            0, 1, 0, 1, // A IN
        ];
        // Answer 0: A 1.2.3.4
        msg.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 1, 2, 3, 4]);
        // Answer 1: CNAME -> 3,"CDN", ptr(16)
        msg.extend_from_slice(&[
            0xc0, 12, 0, 5, 0, 1, 0, 0, 0, 60, 0, 6, 3, b'C', b'D', b'N', 0xc0, 16,
        ]);
        // Answer 2: CNAME -> 3,"a.b", ptr(16)
        msg.extend_from_slice(&[
            0xc0, 12, 0, 5, 0, 1, 0, 0, 0, 60, 0, 6, 3, b'a', b'.', b'b', 0xc0, 16,
        ]);
        // Answer 3: CNAME -> root (0)
        msg.extend_from_slice(&[0xc0, 12, 0, 5, 0, 1, 0, 0, 0, 60, 0, 1, 0]);

        let sets = Sets::new(false);
        let empty = crate::redirect::Aliases::default();
        assert!(
            sets.domains(&["full:cdn.example.test"])
                .unwrap()
                .cname(&msg, &empty)
        );
        assert!(
            sets.domains(&["full:a\\.b.example.test"])
                .unwrap()
                .cname(&msg, &empty)
        );
        assert!(sets.domains(&["full:"]).unwrap().cname(&msg, &empty));
        assert!(
            !sets
                .domains(&["full:miss.example.test"])
                .unwrap()
                .cname(&msg, &empty)
        );

        // Aliases override at index 1 replaces "cdn.example.test" with "override.test".
        let mut aliases = crate::redirect::Aliases::default();
        aliases.prepend(Some(&Arc::from("override.test")));
        aliases.prepend(None);
        assert!(
            sets.domains(&["full:override.test"])
                .unwrap()
                .cname(&msg, &aliases)
        );
        assert!(
            !sets
                .domains(&["full:cdn.example.test"])
                .unwrap()
                .cname(&msg, &aliases)
        );

        // Pointer loop in CNAME RDATA safely returns false.
        let mut bad = msg[..34].to_vec();
        bad[7] = 1;
        let rdata_offset = bad.len() + 12;
        bad.extend_from_slice(&[
            0xc0,
            12,
            0,
            5,
            0,
            1,
            0,
            0,
            0,
            60,
            0,
            2,
            0xc0 | ((rdata_offset >> 8) as u8),
            (rdata_offset & 0xff) as u8,
        ]);
        assert!(!sets.domains(&["domain:test"]).unwrap().cname(&bad, &empty));
    }

    #[test]
    fn arena_subsumption_and_label_pruning() {
        let mut rules = Builder::default();
        for expr in [
            "domain:example.test",
            "domain:sub.example.test",
            "domain:deep.sub.example.test",
            "full:www.example.test",
            "full:exact.only",
            r"regexp:^Mixed\.example\.test$",
            r"regexp:^Example\.test$",
            "keyword:dup",
            "keyword:DUP",
        ] {
            rules.parse(expr).unwrap();
        }
        let compiled = rules.finish().unwrap();
        // Child domains and entries whose suffix matches `example.test` are pruned.
        assert_eq!(compiled.domains.table.len(), 1);
        // `exact.only` and case-sensitive `Example.test` remain in `full`.
        assert_eq!(compiled.full.table.len(), 2);
        for hit in [
            "example.test",
            "sub.example.test",
            "a.b.c.sub.example.test",
            "www.example.test",
            "exact.only",
            "Mixed.example.test",
            "Example.test",
            "has-dup-inside.org",
        ] {
            assert!(compiled.matches(hit), "{hit} should match");
        }
        for miss in ["test", "other.test", "mixed.only", "sub.exact.only", ""] {
            assert!(!compiled.matches(miss), "{miss} should not match");
        }

        // Empty domain rule turns into O(1) match_all without keeping tables.
        let mut all = Builder::default();
        all.parse("domain:").unwrap();
        all.parse("full:unused.test").unwrap();
        let all = all.finish().unwrap();
        assert!(all.match_all);
        assert!(all.arena.is_empty());
        assert!(all.matches("anything.test"));
        assert!(all.matches(""));

        // Deep domain (> 64 dots) must still match without shifting overflow.
        let deep = format!("{}leaf", "a.".repeat(70));
        let deep_set = Sets::new(false)
            .domains(&[&format!("domain:{deep}")])
            .unwrap();
        assert!(deep_set.matches(&deep));
        assert!(deep_set.matches(&format!("x.{deep}")));
        assert!(!deep_set.matches(&format!("{}leaf", "a.".repeat(69))));
    }

    #[test]
    fn shared_geosite_index_cache_across_sets() {
        fn field(tag: u8, data: &[u8]) -> Vec<u8> {
            let mut out = vec![tag * 8 + 2];
            let mut n = data.len();
            while n >= 128 {
                out.push(128 | (n as u8 & 127));
                n >>= 7;
            }
            out.push(n as u8);
            out.extend_from_slice(data);
            out
        }
        let cn_rule = [
            vec![8, 2],
            field(2, b"cn.example"),
            field(3, &field(1, b"cn")),
        ]
        .concat();
        let ads_rule = [
            vec![8, 2],
            field(2, b"ads.example"),
            field(3, &field(1, b"ads")),
        ]
        .concat();
        let g1 = [field(1, b"CN"), field(2, &cn_rule), field(2, &ads_rule)].concat();
        let g2 = [
            field(1, b"GOOGLE"),
            field(2, &[vec![8, 3], field(2, b"www.google.test")].concat()),
        ]
        .concat();
        let dat = [field(1, &g1), field(1, &g2)].concat();

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("geosite.dat");
        fs::write(&path, &dat).unwrap();
        let file = path.to_string_lossy().into_owned();

        let mut sets = Sets::new(false);
        let mut reg = Registry::default();
        sets.add_domains(
            "cn".into(),
            DomainOptions {
                geosite: vec![Source {
                    file: file.clone(),
                    tags: vec!["cn@!ads".into()],
                }],
                ..Default::default()
            },
            &mut reg,
        )
        .unwrap();
        sets.add_domains(
            "google".into(),
            DomainOptions {
                geosite: vec![Source {
                    file,
                    tags: vec!["google".into()],
                }],
                ..Default::default()
            },
            &mut reg,
        )
        .unwrap();
        assert!(sets.names["cn"].matches("sub.cn.example"));
        assert!(!sets.names["cn"].matches("ads.example"));
        assert!(sets.names["google"].matches("www.google.test"));
        assert!(!sets.names["google"].matches("sub.www.google.test"));
    }
}
