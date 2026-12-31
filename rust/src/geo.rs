//! Load selected V2Ray/Xray GeoSiteList and GeoIPList groups. Decode the
//! country code first so unselected groups never allocate rule collections.
use crate::case::{lower, lower_into};
use anyhow::{Context, Result, bail, ensure};
use hashbrown::HashMap;
use ipnet::IpNet;
use prost::encoding::{DecodeContext, WireType, decode_key, skip_field};
use serde::Deserialize;
use smallvec::SmallVec;
use std::{
    borrow::Cow,
    fs::File,
    net::IpAddr,
    os::unix::fs::{FileExt, MetadataExt},
    time::SystemTime,
};

const READ_WINDOW: usize = 64 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Source {
    pub file: String,
    pub(crate) tags: Vec<String>,
}

#[derive(PartialEq, Eq)]
struct FileKey {
    dev: u64,
    ino: u64,
    size: u64,
    modified: SystemTime,
}

impl FileKey {
    fn from_file(file: &File) -> Result<Self> {
        let meta = file.metadata()?;
        Ok(Self {
            dev: meta.dev(),
            ino: meta.ino(),
            size: meta.len(),
            modified: meta.modified()?,
        })
    }
}

struct FileIndex {
    groups: HashMap<Box<str>, Vec<(u64, usize)>>,
}

#[derive(Default)]
pub struct IndexCache {
    files: HashMap<String, (FileKey, FileIndex)>,
}

impl IndexCache {
    fn get(&self, path: &str, key: &FileKey) -> Option<&FileIndex> {
        self.files
            .get(path)
            .filter(|(cached_key, _)| cached_key == key)
            .map(|(_, index)| index)
    }

    fn insert(&mut self, path: &str, key: FileKey, index: FileIndex) {
        self.files.insert(path.to_owned(), (key, index));
    }
}

// Inspect each occurrence before accepting the last value. Using derived
// messages here would both allocate per rule and hide invalid earlier values.
enum Field<'a> {
    Bytes(&'a [u8]),
    Number(u64),
    Other,
}

impl<'a> Field<'a> {
    fn bytes(self) -> Result<&'a [u8]> {
        match self {
            Self::Bytes(value) => Ok(value),
            _ => bail!("expected byte field"),
        }
    }

    fn text(self) -> Result<&'a str> {
        let value = self.bytes()?;
        ensure!(!value.is_empty(), "empty text field");
        Ok(std::str::from_utf8(value)?)
    }

    fn number(self) -> Result<u64> {
        match self {
            Self::Number(value) => Ok(value),
            _ => bail!("expected varint field"),
        }
    }
}

fn fields<'a>(
    mut data: &'a [u8],
    mut visit: impl FnMut(u32, Field<'a>) -> Result<()>,
) -> Result<()> {
    while !data.is_empty() {
        // Most groups consist of a stream of short, length-delimited
        // rules in field 2. Both the tag and length fit in one byte.
        if let [0x12, n @ 0..=127, rest @ ..] = data {
            let (value, tail) = rest
                .split_at_checked(usize::from(*n))
                .context("truncated field")?;
            visit(2, Field::Bytes(value))?;
            data = tail;
            continue;
        }
        let (tag, ty) = decode_key(&mut data)?;
        let field = match ty {
            WireType::LengthDelimited => {
                let n = prost::decode_length_delimiter(&mut data)?;
                let (value, rest) = data.split_at_checked(n).context("truncated field")?;
                data = rest;
                Field::Bytes(value)
            }
            WireType::Varint => Field::Number(prost::encoding::decode_varint(&mut data)?),
            _ => {
                skip_field(ty, tag, &mut data, DecodeContext::default())?;
                Field::Other
            }
        };
        visit(tag, field)?;
    }
    Ok(())
}

// Both reordered country codes and attribute keys use field 1.
fn name(data: &[u8]) -> Result<&str> {
    let mut name = None;
    fields(data, |tag, field| {
        if tag == 1 {
            name = Some(field.text()?);
        }
        Ok(())
    })?;
    name.context("missing name")
}

struct Selector {
    tag: String,
    attributes: Vec<(bool, String)>,
    matched: bool,
}

// Every matching selector must be marked, including overlapping filters.
fn selected(selectors: &mut [Selector], attrs: &[Cow<'_, str>]) -> bool {
    let mut any = false;
    for sel in selectors {
        if sel
            .attributes
            .iter()
            .all(|(neg, key)| attrs.iter().any(|attr| attr == key) != *neg)
        {
            sel.matched = true;
            any = true;
        }
    }
    any
}

fn leading_code<'a>(head: &'a [u8], buf: &'a mut [u8; 64]) -> Option<Cow<'a, str>> {
    let mut bytes = head.strip_prefix(&[10])?;
    let n = prost::decode_length_delimiter(&mut bytes).ok()?;
    let code = std::str::from_utf8(bytes.get(..n)?).ok()?;
    (!code.is_empty()).then(|| lower_into(code, buf))
}

pub enum SiteItem<'a> {
    Hint(usize),
    Rule(&'a str, &'a str),
}

pub enum NetItem {
    Hint(usize),
    Net(IpNet),
}

enum VisitItem<'a> {
    Hint(usize),
    Rule(&'a [u8]),
}

impl Source {
    fn parse_selectors(&self, sites: bool) -> Result<HashMap<String, Vec<Selector>>> {
        ensure!(
            !self.tags.is_empty() && !self.file.is_empty(),
            "file and tags required"
        );
        let mut wanted = HashMap::<String, Vec<Selector>>::new();
        for tag in &self.tags {
            let mut parts = tag.split('@');
            let group = lower(parts.next().unwrap()).into_owned();
            ensure!(
                !group.is_empty() && !tag.contains([' ', '\t', '\n', '\r']),
                "invalid tag {tag}"
            );
            let mut attributes = Vec::new();
            for part in parts {
                ensure!(sites, "GeoIP does not support attribute selectors");
                let key = part.strip_prefix('!').unwrap_or(part);
                ensure!(
                    !key.is_empty() && !key.starts_with('!'),
                    "invalid attribute in {tag}"
                );
                attributes.push((part.starts_with('!'), lower(key).into_owned()));
            }
            wanted.entry(group).or_default().push(Selector {
                tag: tag.clone(),
                attributes,
                matched: false,
            });
        }
        Ok(wanted)
    }

    fn visit_with(
        &self,
        sites: bool,
        cache: Option<&mut IndexCache>,
        mut add: impl FnMut(VisitItem<'_>, &mut [Selector]) -> Result<()>,
    ) -> Result<()> {
        let mut wanted = self.parse_selectors(sites)?;
        let file = File::open(&self.file).with_context(|| format!("read {}", self.file))?;
        let key = FileKey::from_file(&file)?;
        if let Some(index) = cache.as_deref().and_then(|c| c.get(&self.file, &key)) {
            let total: usize = wanted
                .keys()
                .filter_map(|code| index.groups.get(code.as_str()))
                .flat_map(|spans| spans.iter())
                .map(|&(_, len)| len)
                .sum();
            if total != 0 {
                add(VisitItem::Hint(total), &mut [])?;
            }
            let mut entry = Vec::new();
            for (code, selectors) in &mut wanted {
                let Some(spans) = index.groups.get(code.as_str()) else {
                    continue;
                };
                for &(start, len) in spans {
                    entry.resize(len, 0);
                    file.read_exact_at(&mut entry, start)?;
                    fields(&entry, |tag, field| {
                        match tag {
                            2 => add(VisitItem::Rule(field.bytes()?), selectors)
                                .with_context(|| format!("group {code}"))?,
                            3 if !sites => {
                                ensure!(field.number()? == 0, "unsupported inverse_match in {code}")
                            }
                            _ => {}
                        }
                        Ok(())
                    })?;
                }
            }
        } else {
            let size = key.size;
            let mut buf = vec![0u8; READ_WINDOW];
            let mut offset = 0;
            let mut window: &[u8] = &[];
            let mut entry = Vec::new();
            let mut code_buf = [0u8; 64];
            let mut groups = cache
                .is_some()
                .then(HashMap::<Box<str>, Vec<(u64, usize)>>::new);
            let mut group_count = 0usize;
            while offset < size {
                if window.len() < 128 {
                    let n = (size - offset).min(buf.len() as u64) as usize;
                    file.read_exact_at(&mut buf[..n], offset)?;
                    window = &buf[..n];
                }
                let before = window.len();
                ensure!(
                    prost::encoding::decode_varint(&mut window)? == 10,
                    "invalid list field"
                );
                let len = prost::decode_length_delimiter(&mut window)?;
                offset += (before - window.len()) as u64;
                ensure!(
                    len <= i32::MAX as usize && len as u64 <= size - offset,
                    "invalid group length"
                );
                let (head, rest) = window.split_at(len.min(window.len()));
                window = rest;
                let start = offset;
                offset += len as u64;
                group_count += 1;
                let leading = leading_code(head, &mut code_buf);
                if let Some(code) = leading.as_deref() {
                    if let Some(index) = &mut groups {
                        if let Some(spans) = index.get_mut(code) {
                            spans.push((start, len));
                        } else {
                            index.insert(Box::from(code), vec![(start, len)]);
                        }
                    }
                    if !wanted.contains_key(code) {
                        continue;
                    }
                }
                let raw = if head.len() == len {
                    head
                } else {
                    entry.resize(len, 0);
                    entry[..head.len()].copy_from_slice(head);
                    file.read_exact_at(&mut entry[head.len()..], start + head.len() as u64)?;
                    entry.as_slice()
                };
                let code = match leading {
                    Some(code) => code,
                    None => {
                        let code = lower_into(name(raw)?, &mut code_buf);
                        ensure!(!code.is_empty(), "missing country code");
                        if let Some(index) = &mut groups {
                            if let Some(spans) = index.get_mut(code.as_ref()) {
                                spans.push((start, len));
                            } else {
                                index.insert(Box::from(code.as_ref()), vec![(start, len)]);
                            }
                        }
                        code
                    }
                };
                let Some(selectors) = wanted.get_mut(code.as_ref()) else {
                    continue;
                };
                add(VisitItem::Hint(raw.len()), selectors)?;
                // Visit each rule in place. Avoid a Vec per record and an
                // additional copy of the entire selected group.
                fields(raw, |tag, field| {
                    match tag {
                        2 => add(VisitItem::Rule(field.bytes()?), selectors)
                            .with_context(|| format!("group {code}"))?,
                        3 if !sites => {
                            ensure!(field.number()? == 0, "unsupported inverse_match in {code}")
                        }
                        _ => {}
                    }
                    Ok(())
                })?;
            }
            if let (Some(cache), Some(groups)) = (cache, groups)
                && group_count > 1
            {
                cache.insert(&self.file, key, FileIndex { groups });
            }
        }
        for selector in wanted.values().flatten() {
            ensure!(
                selector.matched,
                "no rules matched {} in {}",
                selector.tag,
                self.file
            );
        }
        Ok(())
    }

    pub fn sites_with(
        &self,
        cache: Option<&mut IndexCache>,
        mut add: impl FnMut(SiteItem<'_>) -> Result<()>,
    ) -> Result<()> {
        self.visit_with(true, cache, |item, selectors| {
            let rule = match item {
                VisitItem::Hint(bytes) => return add(SiteItem::Hint(bytes)),
                VisitItem::Rule(rule) => rule,
            };
            const KINDS: [&str; 4] = ["keyword", "regexp", "domain", "full"];
            let needs_attrs = selectors.iter().any(|s| !s.attributes.is_empty());
            // A single type and value in canonical order cannot hide
            // duplicate fields. Keep extensions and attributes on the
            // general path, even if a selector would exclude this rule.
            if let [8, kind @ 0..=3, 0x12, n @ 1..=127, bytes @ ..] = rule
                && usize::from(*n) == bytes.len()
            {
                let value = std::str::from_utf8(bytes)?;
                ensure!(
                    *kind == 1 || bytes.iter().any(|b| *b != b'.'),
                    "empty domain"
                );
                if !needs_attrs {
                    for s in selectors {
                        s.matched = true;
                    }
                    add(SiteItem::Rule(KINDS[usize::from(*kind)], value))?;
                } else if selected(selectors, &[]) {
                    add(SiteItem::Rule(KINDS[usize::from(*kind)], value))?;
                }
                return Ok(());
            }
            let mut kind = KINDS[0];
            let mut value = "";
            let mut attrs = SmallVec::<[Cow<'_, str>; 4]>::new();
            fields(rule, |tag, field| {
                match tag {
                    1 => {
                        let index = usize::try_from(field.number()?)?;
                        kind = *KINDS.get(index).context("invalid GeoSite rule type")?;
                    }
                    2 => value = field.text()?,
                    3 => {
                        let key = name(field.bytes()?)?;
                        if needs_attrs {
                            attrs.push(lower(key));
                        }
                    }
                    _ => {}
                }
                Ok(())
            })?;
            ensure!(
                !value.is_empty() && (kind == "regexp" || !value.trim_matches('.').is_empty()),
                "empty domain"
            );
            if !needs_attrs {
                for s in selectors {
                    s.matched = true;
                }
                add(SiteItem::Rule(kind, value))?;
            } else if selected(selectors, &attrs) {
                add(SiteItem::Rule(kind, value))?;
            }
            Ok(())
        })
    }

    pub fn networks_with(
        &self,
        cache: Option<&mut IndexCache>,
        mut add: impl FnMut(NetItem),
    ) -> Result<()> {
        self.visit_with(false, cache, |item, selectors| {
            let rule = match item {
                VisitItem::Hint(bytes) => {
                    add(NetItem::Hint(bytes));
                    return Ok(());
                }
                VisitItem::Rule(rule) => rule,
            };
            let mut address = None;
            let mut prefix = 0;
            fields(rule, |tag, field| {
                match tag {
                    1 => {
                        let bytes = field.bytes()?;
                        address = Some(match bytes.len() {
                            4 => IpAddr::from(<[u8; 4]>::try_from(bytes)?),
                            16 => IpAddr::from(<[u8; 16]>::try_from(bytes)?),
                            _ => bail!("invalid GeoIP address"),
                        });
                    }
                    2 => prefix = field.number()?,
                    _ => {}
                }
                Ok(())
            })?;
            let ip = address.context("missing GeoIP address")?;
            add(NetItem::Net(IpNet::new(ip, prefix.try_into()?)?.trunc()));
            for s in selectors {
                s.matched = true;
            }
            Ok(())
        })
    }
}
