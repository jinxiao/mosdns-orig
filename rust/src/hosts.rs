//! Domain-to-value lookup with the precedence used by Go's MixMatcher.
use crate::regexp::Patterns;
use crate::{
    sets::{domain_key, expression, lines, normalized, suffixes},
    wire::Query,
};
use aho_corasick::AhoCorasick;
use anyhow::{Result, bail};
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
    patterns: Patterns,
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
        // Keep compilation and shard boundaries stable across check, start
        // and reload. Repeated keys replace the value at the first index.
        let mut regex_index: HashMap<String, usize> = HashMap::new();
        let mut exprs = Vec::new();
        let mut values = Vec::new();
        let mut keywords = HashMap::new();
        let mut add = |line: &str| {
            let words: Vec<_> = line.split_whitespace().collect();
            let Some((expr, args)) = words.split_first() else {
                bail!("empty rule")
            };
            let (kind, text) = expression(expr, "full");
            let value = parse(args)?;
            match kind {
                "full" => {
                    full.insert(normalized(text), value);
                }
                "domain" => {
                    domains.insert(domain_key(text), value);
                }
                "keyword" => {
                    keywords.insert(normalized(text), value);
                }
                "regexp" => {
                    if let Some(&idx) = regex_index.get(text) {
                        values[idx] = value;
                    } else {
                        let idx = exprs.len();
                        regex_index.insert(text.to_owned(), idx);
                        exprs.push(text.to_owned());
                        values.push(value);
                    }
                }
                _ => bail!("invalid matcher {kind}"),
            }
            Ok(())
        };
        for entry in entries {
            add(entry)?;
        }
        lines(files, add)?;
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
        if let Some(id) = self.patterns.first_match(name) {
            return Some(&self.values[id]);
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn regexp_values_follow_first_insertion_with_last_value() {
        let entries = [
            r"regexp:^foo first",
            r"regexp:[.]test$ suffix",
            r"regexp:^foo updated",
            r"full:foo.test exact",
            r"domain:sub.test domain",
            r"keyword:foo keyword",
        ]
        .map(String::from);
        let table = Table::load(&entries, &[], |args| Ok(args[0].to_owned())).unwrap();
        assert_eq!(table.values, ["updated", "suffix"]);
        for (name, value) in [
            ("fooz.test", "updated"),
            ("foo.test", "exact"),
            ("foo.sub.test", "domain"),
            ("bar.test", "suffix"),
            ("afoo", "keyword"),
        ] {
            assert_eq!(table.lookup(name).map(String::as_str), Some(value));
        }
    }
}
