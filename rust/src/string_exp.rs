use crate::regexp::Patterns;
use crate::wire::Query;
use anyhow::{Result, bail};
use std::collections::HashSet;

enum Source {
    Server,
    Path,
    Env(String),
}

enum Operator {
    Empty,
    Equal(HashSet<String>),
    Prefix(Vec<String>),
    Suffix(Vec<String>),
    Contains(Vec<String>),
    Regex(Patterns),
}

pub struct Expression(Source, Operator);

impl Expression {
    pub fn new(source: &str, op: &str, args: &[&str]) -> Result<Self> {
        let src = match source {
            "server_name" => Source::Server,
            "url_path" => Source::Path,
            env if env.starts_with('$') => {
                Source::Env(std::env::var(&env[1..]).unwrap_or_default())
            }
            _ => bail!("invalid string_exp source"),
        };
        let strings = || args.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let op = match op {
            "zl" => Operator::Empty,
            "eq" => Operator::Equal(strings().into_iter().collect()),
            "prefix" => Operator::Prefix(strings()),
            "suffix" => Operator::Suffix(strings()),
            "contains" => Operator::Contains(strings()),
            "regexp" => Operator::Regex(crate::regexp::compile(args)?),
            _ => bail!("invalid string_exp operator"),
        };
        Ok(Self(src, op))
    }

    pub fn needs_sni(&self) -> bool {
        matches!(self.0, Source::Server)
    }

    pub fn matches(&self, q: &Query) -> bool {
        let s = match &self.0 {
            Source::Server => q.meta.as_ref().map_or("", |m| m.server_name.as_str()),
            Source::Path => {
                let path = q.meta.as_ref().map_or(&[][..], |m| &m.url_path);
                match std::str::from_utf8(path) {
                    Ok(s) => s,
                    Err(_) => return self.opaque_path(path),
                }
            }
            Source::Env(s) => s.as_str(),
        };
        match &self.1 {
            Operator::Empty => s.is_empty(),
            Operator::Equal(values) => values.contains(s),
            Operator::Prefix(values) => values.iter().any(|v| s.starts_with(v)),
            Operator::Suffix(values) => values.iter().any(|v| s.ends_with(v)),
            Operator::Contains(values) => values.iter().any(|v| s.contains(v)),
            Operator::Regex(re) => re.is_match(s),
        }
    }

    // Go's string operations preserve arbitrary URL bytes. Only regexp
    // decodes runes, consuming one byte per invalid encoding.
    fn opaque_path(&self, path: &[u8]) -> bool {
        match &self.1 {
            Operator::Empty | Operator::Equal(_) => false,
            Operator::Prefix(values) => values.iter().any(|v| path.starts_with(v.as_bytes())),
            Operator::Suffix(values) => values.iter().any(|v| path.ends_with(v.as_bytes())),
            Operator::Contains(values) => path
                .utf8_chunks()
                .any(|chunk| values.iter().any(|v| chunk.valid().contains(v))),
            Operator::Regex(re) => {
                let mut text = String::with_capacity(path.len());
                for chunk in path.utf8_chunks() {
                    text.push_str(chunk.valid());
                    text.extend(std::iter::repeat_n(
                        char::REPLACEMENT_CHARACTER,
                        chunk.invalid().len(),
                    ));
                }
                re.is_match(&text)
            }
        }
    }
}
