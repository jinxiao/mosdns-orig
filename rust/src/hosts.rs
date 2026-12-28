//! Domain-to-value lookup with the precedence used by Go's MixMatcher.
use crate::{
    sets::{lines, suffixes},
    wire::Query,
};
use aho_corasick::AhoCorasick;
use anyhow::{Result, bail, ensure};
use regex::RegexSet;
use serde::Deserialize;
use std::{collections::HashMap, net::IpAddr};

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Options {
    entries: Vec<String>,
    files: Vec<String>,
}

pub struct Table<T> {
    full: HashMap<String, T>,
    domains: HashMap<String, T>,
    patterns: RegexSet,
    values: Vec<T>,
    keywords: Option<AhoCorasick>,
    keyword_values: Vec<T>,
}

pub type Hosts = Table<Vec<IpAddr>>;

impl<T> Table<T> {
    pub fn load(
        entries: &[String],
        files: &[String],
        parse: impl Fn(&[&str]) -> Result<T>,
    ) -> Result<Self> {
        let mut full = HashMap::new();
        let mut domains = HashMap::new();
        let mut regex = HashMap::new();
        let mut keywords = HashMap::new();
        let mut add = |line: &str| {
            let words: Vec<_> = line.split_whitespace().collect();
            let Some((expr, args)) = words.split_first() else {
                bail!("empty rule")
            };
            let (kind, text) = expr.split_once(':').unwrap_or(("full", expr));
            ensure!(!text.is_empty(), "empty name");
            let value = parse(args)?;
            let name = || text.strip_suffix('.').unwrap_or(text).to_ascii_lowercase();
            match kind {
                "full" => full.insert(name(), value),
                "domain" => domains.insert(crate::sets::domain_key(text), value),
                "keyword" => keywords.insert(name(), value),
                "regexp" => regex.insert(text.to_owned(), value),
                _ => bail!("invalid matcher {kind}"),
            };
            Ok(())
        };
        for entry in entries {
            add(entry)?;
        }
        lines(files, add)?;
        let (exprs, values): (Vec<_>, Vec<_>) = regex.into_iter().unzip();
        let (words, keyword_values): (Vec<_>, Vec<_>) = keywords.into_iter().unzip();
        Ok(Self {
            full,
            domains,
            patterns: crate::regexp::compile(exprs)?,
            values,
            keywords: (!words.is_empty())
                .then(|| AhoCorasick::new(words))
                .transpose()?,
            keyword_values,
        })
    }

    fn lookup(&self, name: &str) -> Option<&T> {
        if let Some(hit) = self.full.get(name) {
            return Some(hit);
        }
        if !self.domains.is_empty()
            && let Some(hit) = suffixes(name).find_map(|suffix| self.domains.get(suffix))
        {
            return Some(hit);
        }
        if !self.values.is_empty() && self.patterns.is_match(name) {
            if self.values.len() == 1 {
                return self.values.first();
            }
            return self
                .patterns
                .matches(name)
                .iter()
                .next()
                .map(|id| &self.values[id]);
        }
        self.keywords
            .as_ref()?
            .find(name)
            .map(|m| &self.keyword_values[m.pattern().as_usize()])
    }

    pub fn find(&self, q: &Query) -> Option<&T> {
        let mut buf = [0; 255];
        match q.dotted(&mut buf) {
            Some(name) => self.lookup(name),
            None => self.lookup(&q.escaped_name()),
        }
    }
}

impl Hosts {
    pub fn new(opts: Options) -> Result<Self> {
        Self::load(&opts.entries, &opts.files, |args| {
            Ok(args.iter().map(|ip| ip.parse()).collect::<Result<_, _>>()?)
        })
    }

    pub fn answer(&self, q: &Query) -> Option<Vec<u8>> {
        if q.qclass() != 1 || !matches!(q.qtype(), 1 | 28) {
            return None;
        }
        let ips = self.find(q)?;
        if ips.is_empty() {
            return None;
        }
        Some(q.addresses(ips, 10).unwrap_or_else(|| q.no_data()))
    }
}
