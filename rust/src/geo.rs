//! Load selected V2Ray/Xray GeoSiteList and GeoIPList groups. Decode the
//! country code first so unselected groups never allocate rule collections.
use crate::sets::lower;
use anyhow::{Context, Result, bail, ensure};
use ipnet::IpNet;
use prost::encoding::{DecodeContext, WireType, decode_key, skip_field};
use serde::Deserialize;
use std::{collections::HashMap, fs::File, net::IpAddr, os::unix::fs::FileExt};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Source {
    pub file: String,
    pub(crate) tags: Vec<String>,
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
fn selected(selectors: &mut [Selector], attrs: &[std::borrow::Cow<'_, str>]) -> bool {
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

fn leading_code(head: &[u8]) -> Option<String> {
    let mut bytes = head.strip_prefix(&[10])?;
    let n = prost::decode_length_delimiter(&mut bytes).ok()?;
    let code = std::str::from_utf8(bytes.get(..n)?).ok()?;
    (!code.is_empty()).then(|| lower(code).into_owned())
}

impl Source {
    fn visit(
        &self,
        sites: bool,
        mut add: impl FnMut(&[u8], &mut [Selector]) -> Result<()>,
    ) -> Result<()> {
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
        let file = File::open(&self.file).with_context(|| format!("read {}", self.file))?;
        let size = file.metadata()?.len();
        let mut buf = [0; 4096];
        let mut offset = 0;
        let mut window: &[u8] = &[];
        let mut entry = Vec::new();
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
            let code = leading_code(head);
            if code.as_ref().is_some_and(|key| !wanted.contains_key(key)) {
                continue;
            }
            let entry = if head.len() == len {
                head
            } else {
                entry.resize(len, 0);
                entry[..head.len()].copy_from_slice(head);
                file.read_exact_at(&mut entry[head.len()..], start + head.len() as u64)?;
                entry.as_slice()
            };
            let code = match code {
                Some(code) => code,
                None => lower(name(entry)?).into_owned(),
            };
            ensure!(!code.is_empty(), "missing country code");
            let Some(selectors) = wanted.get_mut(&code) else {
                continue;
            };
            // Visit each rule in place. Avoid a Vec per record and an
            // additional copy of the entire selected group.
            fields(entry, |tag, field| {
                match tag {
                    2 => add(field.bytes()?, selectors).with_context(|| format!("group {code}"))?,
                    3 if !sites => {
                        ensure!(field.number()? == 0, "unsupported inverse_match in {code}")
                    }
                    _ => {}
                }
                Ok(())
            })?;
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

    pub fn sites(&self, mut add: impl FnMut(&str, &str) -> Result<()>) -> Result<()> {
        self.visit(true, |rule, selectors| {
            const KINDS: [&str; 4] = ["keyword", "regexp", "domain", "full"];
            // A single type and value in canonical order cannot hide
            // duplicate fields. Keep extensions and attributes on the
            // general path, even if a selector would exclude this rule.
            if let [8, kind @ (0 | 2 | 3), 0x12, n @ 1..=127, bytes @ ..] = rule
                && usize::from(*n) == bytes.len()
            {
                let value = std::str::from_utf8(bytes)?;
                ensure!(bytes.iter().any(|b| *b != b'.'), "empty domain");
                if selected(selectors, &[]) {
                    add(KINDS[usize::from(*kind)], value)?;
                }
                return Ok(());
            }
            let mut kind = KINDS[0];
            let mut value = "";
            let mut attrs = Vec::new();
            fields(rule, |tag, field| {
                match tag {
                    1 => {
                        let index = usize::try_from(field.number()?)?;
                        kind = *KINDS.get(index).context("invalid GeoSite rule type")?;
                    }
                    2 => value = field.text()?,
                    3 => attrs.push(lower(name(field.bytes()?)?)),
                    _ => {}
                }
                Ok(())
            })?;
            ensure!(
                !value.is_empty() && (kind == "regexp" || !value.trim_matches('.').is_empty()),
                "empty domain"
            );
            if selected(selectors, &attrs) {
                add(kind, value)?;
            }
            Ok(())
        })
    }

    pub fn networks(&self, mut add: impl FnMut(IpNet)) -> Result<()> {
        self.visit(false, |rule, selectors| {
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
            add(IpNet::new(ip, prefix.try_into()?)?.trunc());
            for s in selectors {
                s.matched = true;
            }
            Ok(())
        })
    }
}
