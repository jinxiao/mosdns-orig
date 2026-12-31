//! Method, host and segment patterns accepted by Go's HTTP ServeMux.
//! Check for ambiguous intersections once, before opening any listeners.
use super::{Entry, Rule, clean, valid_encoding};
use anyhow::{Result, ensure};
use hyper::{Method, StatusCode};
use percent_encoding::percent_decode_str;
use std::{
    borrow::Cow,
    collections::{BTreeSet, HashMap, HashSet},
    sync::{Arc, LazyLock},
};

#[derive(PartialEq, Eq)]
enum Segment {
    Literal(Vec<u8>),
    Single,
    Tail,
}

impl Segment {
    // ServeMux checks conflicts against the literal empty segment but
    // stores it in the same routing node as a single-segment wildcard.
    fn rank(&self) -> u8 {
        match self {
            Self::Tail => 0,
            Self::Single => 1,
            Self::Literal(s) if s.is_empty() => 1,
            Self::Literal(_) => 2,
        }
    }
}

struct Pattern {
    method: String,
    host: String,
    path: Vec<Segment>,
    rules: Arc<Vec<Rule>>,
}

impl Pattern {
    fn parse(raw: &str, rules: Arc<Vec<Rule>>) -> Result<Self> {
        let (method, rest) = raw
            .split_once([' ', '\t'])
            .map_or(("", raw), |(m, r)| (m, r.trim_start_matches([' ', '\t'])));
        ensure!(
            method.is_empty() || Method::from_bytes(method.as_bytes()).is_ok(),
            "invalid HTTP method"
        );
        let (host, path) = raw_path(rest)?;
        ensure!(!host.contains('{'), "invalid HTTP host");
        ensure!(
            method.is_empty() || method == "CONNECT" || clean(path) == path,
            "unclean HTTP path"
        );
        let mut parts = Vec::new();
        let mut names = HashSet::new();
        let mut iter = path[1..].split('/').peekable();
        while let Some(s) = iter.next() {
            let last = iter.peek().is_none();
            let part = if s.is_empty() {
                if last {
                    Segment::Tail
                } else {
                    Segment::Literal(Vec::new())
                }
            } else if s == "{$}" && last {
                Segment::Literal(b"/".to_vec())
            } else if s.contains('{') {
                let Some(name) = s.strip_prefix('{').and_then(|v| v.strip_suffix('}')) else {
                    anyhow::bail!("invalid wildcard segment");
                };
                let tail = name.strip_suffix("...");
                let name = tail.unwrap_or(name);
                static IDENT: LazyLock<regex::Regex> =
                    LazyLock::new(|| regex::Regex::new(r"\A[\p{L}_][\p{L}\p{Nd}_]*\z").unwrap());
                ensure!(
                    IDENT.is_match(name) && names.insert(name),
                    "invalid or repeated wildcard name"
                );
                if tail.is_some() {
                    ensure!(last, "remainder wildcard must be final");
                    Segment::Tail
                } else {
                    Segment::Single
                }
            } else {
                Segment::Literal(if valid_encoding(s) {
                    percent_decode_str(s).collect()
                } else {
                    s.as_bytes().to_vec()
                })
            };
            parts.push(part);
        }
        Ok(Self {
            method: method.into(),
            host: host.into(),
            path: parts,
            rules,
        })
    }

    // Overlap is legal only if one pattern is strictly more specific.
    // Host-restricted patterns take priority over host-independent ones.
    fn conflicts(&self, other: &Self) -> bool {
        use Segment::*;
        if self.host != other.host {
            return false;
        }
        let (mut narrower, mut broader) = match (self.method.as_str(), other.method.as_str()) {
            (a, b) if a == b => (false, false),
            ("", _) | ("GET", "HEAD") => (false, true),
            (_, "") | ("HEAD", "GET") => (true, false),
            _ => return false,
        };
        if self.path.len() < other.path.len() && self.path.last() != Some(&Tail)
            || self.path.len() > other.path.len() && other.path.last() != Some(&Tail)
        {
            return false;
        }
        if self.method == other.method
            && self.path.last() != Some(&Tail)
            && self.path.len() == other.path.len()
            && self
                .path
                .iter()
                .zip(&other.path)
                .all(|(a, b)| a == b || a.rank() == 1 && b.rank() == 1)
        {
            return true;
        }
        for (left, right) in self.path.iter().zip(&other.path) {
            match (left, right) {
                (a, b) if a == b => (),
                (Tail, _) => broader = true,
                (_, Tail) => narrower = true,
                (Single, Literal(s)) if s != b"/" => broader = true,
                (Literal(s), Single) if s != b"/" => narrower = true,
                _ => return false,
            }
        }
        narrower == broader
    }

    fn priority(&self, other: &Self) -> std::cmp::Ordering {
        let rank = |p: &Self| {
            (
                !p.host.is_empty(),
                match p.method.as_str() {
                    "" => 0,
                    "GET" => 1,
                    _ => 2,
                },
            )
        };
        rank(self).cmp(&rank(other)).then_with(|| {
            self.path
                .iter()
                .map(Segment::rank)
                .cmp(other.path.iter().map(Segment::rank))
        })
    }

    fn matches(&self, host: &str, path: &[Cow<'_, [u8]>]) -> bool {
        (self.host.is_empty() || self.host == host)
            && (self.path.len() == path.len()
                || self.path.len() < path.len() && self.path.last() == Some(&Segment::Tail))
            && self.path.iter().zip(path).all(|(seg, s)| match seg {
                Segment::Literal(v) if v.is_empty() => s.as_ref() != b"/",
                Segment::Literal(v) => v.as_slice() == s.as_ref(),
                Segment::Single => s.as_ref() != b"/",
                Segment::Tail => true,
            })
    }
}

fn raw_path(rest: &str) -> Result<(&str, &str)> {
    let pos = rest
        .find('/')
        .ok_or_else(|| anyhow::anyhow!("HTTP pattern requires a path"))?;
    Ok(rest.split_at(pos))
}

// Disjoint first literals cannot conflict. For a request only the matching
// bucket and the patterns beginning with a wildcard can be relevant.
#[derive(Default)]
pub(super) struct Index {
    literals: HashMap<Vec<u8>, Vec<Pattern>>,
    wildcards: Vec<Pattern>,
}

impl Index {
    pub(super) fn is_empty(&self) -> bool {
        self.literals.is_empty() && self.wildcards.is_empty()
    }
}

pub(super) fn compile(
    entries: Vec<Entry>,
    resolve: impl Fn(&str) -> Result<Arc<Vec<Rule>>>,
) -> Result<Index> {
    let mut index = Index::default();
    for entry in entries {
        let p = Pattern::parse(&entry.path, resolve(&entry.exec)?)?;
        let conflicts = |prev: &Pattern| p.conflicts(prev);
        ensure!(
            !index.wildcards.iter().any(conflicts),
            "conflicting HTTP patterns"
        );
        if let Segment::Literal(key) = &p.path[0]
            && !key.is_empty()
        {
            let bucket = index.literals.entry(key.clone()).or_default();
            ensure!(!bucket.iter().any(conflicts), "conflicting HTTP patterns");
            bucket.push(p);
        } else {
            ensure!(
                !index.literals.values().flatten().any(conflicts),
                "conflicting HTTP patterns"
            );
            index.wildcards.push(p);
        }
    }
    for bucket in index
        .literals
        .values_mut()
        .chain(std::iter::once(&mut index.wildcards))
    {
        // ServeMux replaces a remainder wildcard if a later pattern
        // reaches that same node through an empty path segment.
        bucket.reverse();
        bucket.sort_by(|a, b| b.priority(a));
    }
    Ok(index)
}

pub(super) enum Choice<'a> {
    Rules(&'a Arc<Vec<Rule>>),
    Redirect,
    Missing(String),
}

pub(super) fn select<'a>(
    index: &'a Index,
    method: &Method,
    host: &str,
    path: &str,
) -> Result<Choice<'a>, StatusCode> {
    let mut parts: Vec<Cow<'_, [u8]>> = Vec::new();
    let bad = StatusCode::BAD_REQUEST;
    for s in path.strip_prefix('/').ok_or(bad)?.split('/') {
        parts.push(percent_decode_str(s).into());
    }
    let slash = path.ends_with('/');
    if slash {
        *parts.last_mut().unwrap() = Cow::Borrowed(b"/");
    }
    let groups = [
        index
            .literals
            .get(parts[0].as_ref())
            .map_or(&[][..], Vec::as_slice),
        &index.wildcards,
    ];
    let find = |parts: &[Cow<'_, [u8]>]| {
        groups
            .into_iter()
            .filter_map(|group| {
                group.iter().find(|p| {
                    (p.method.is_empty()
                        || p.method == method.as_str()
                        || *method == Method::HEAD && p.method == "GET")
                        && p.matches(host, parts)
                })
            })
            .max_by(|a, b| a.priority(b))
    };
    let found = find(&parts);
    if !slash && found.is_none_or(|p| p.path.last() == Some(&Segment::Tail)) {
        parts.push(Cow::Borrowed(b"/"));
        if find(&parts).is_some_and(|p| p.path.len() == parts.len()) {
            return Ok(Choice::Redirect);
        }
        parts.pop();
    }
    if let Some(p) = found {
        return Ok(Choice::Rules(&p.rules));
    }
    let mut allowed = BTreeSet::new();
    let mut collect = |parts: &[Cow<'_, [u8]>]| {
        for p in groups.into_iter().flatten() {
            if !p.method.is_empty() && p.matches(host, parts) {
                allowed.insert(p.method.as_str());
                if p.method == "GET" {
                    allowed.insert("HEAD");
                }
            }
        }
    };
    collect(&parts);
    if !slash {
        parts.push(Cow::Borrowed(b"/"));
        collect(&parts);
    }
    Ok(Choice::Missing(
        allowed.into_iter().collect::<Vec<_>>().join(", "),
    ))
}
