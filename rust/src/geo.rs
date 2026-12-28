//! Load selected V2Ray/Xray GeoSiteList and GeoIPList groups. Decode the
//! country code first so unselected groups never allocate rule collections.
use anyhow::{Context, Result, bail, ensure};
use ipnet::IpNet;
use prost::{
    Message,
    encoding::{DecodeContext, WireType, decode_key, skip_field},
};
use serde::Deserialize;
use std::{collections::HashMap, fs::File, net::IpAddr, os::unix::fs::FileExt};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Source {
    pub file: String,
    pub(crate) tags: Vec<String>,
}

#[derive(Message)]
struct Code {
    #[prost(string, tag = "1")]
    name: String,
}

#[derive(Message)]
struct Attribute {
    #[prost(string, tag = "1")]
    key: String,
}

#[derive(Message)]
struct Site {
    #[prost(uint64, tag = "1")]
    kind: u64,
    #[prost(string, tag = "2")]
    value: String,
    #[prost(message, repeated, tag = "3")]
    attributes: Vec<Attribute>,
}

#[derive(Message)]
struct Network {
    #[prost(bytes = "vec", tag = "1")]
    address: Vec<u8>,
    #[prost(uint64, tag = "2")]
    prefix: u64,
}

struct Selector {
    tag: String,
    attributes: Vec<(bool, String)>,
    matched: bool,
}

fn leading_code(head: &[u8]) -> Option<String> {
    let mut bytes = head.strip_prefix(&[10])?;
    let n = prost::decode_length_delimiter(&mut bytes).ok()?;
    let code = std::str::from_utf8(bytes.get(..n)?).ok()?;
    (!code.is_empty()).then(|| code.to_lowercase())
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
            let group = parts.next().unwrap().to_lowercase();
            ensure!(
                !group.is_empty() && !tag.contains(char::is_whitespace),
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
                attributes.push((part.starts_with('!'), key.to_lowercase()));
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
                None => Code::decode(entry)?.name.to_lowercase(),
            };
            ensure!(!code.is_empty(), "missing country code");
            let Some(selectors) = wanted.get_mut(&code) else {
                continue;
            };
            // Visit each rule in place. Avoid a Vec per record and an
            // additional copy of the entire selected group.
            let mut fields = entry;
            while !fields.is_empty() {
                let (tag, ty) = decode_key(&mut fields)?;
                match tag {
                    2 => {
                        ensure!(ty == WireType::LengthDelimited, "invalid rule field");
                        let n = prost::decode_length_delimiter(&mut fields)?;
                        let (rule, rest) = fields.split_at_checked(n).context("truncated rule")?;
                        fields = rest;
                        add(rule, selectors).with_context(|| format!("group {code}"))?;
                    }
                    3 if !sites => {
                        ensure!(
                            ty == WireType::Varint
                                && prost::encoding::decode_varint(&mut fields)? == 0,
                            "unsupported inverse_match in {code}"
                        );
                    }
                    _ => skip_field(ty, tag, &mut fields, DecodeContext::default())?,
                }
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

    pub fn sites(&self, mut add: impl FnMut(&str, &str) -> Result<()>) -> Result<()> {
        self.visit(true, |rule, selectors| {
            let site = Site::decode(rule)?;
            let kind = match site.kind {
                0 => "keyword",
                1 => "regexp",
                2 => "domain",
                3 => "full",
                _ => bail!("invalid GeoSite rule type"),
            };
            ensure!(
                !site.value.is_empty()
                    && (kind == "regexp" || !site.value.trim_matches('.').is_empty()),
                "empty domain"
            );
            let mut attrs = Vec::new();
            for attr in site.attributes {
                ensure!(!attr.key.is_empty(), "empty attribute key");
                attrs.push(attr.key.to_lowercase());
            }
            let mut selected = false;
            for sel in selectors {
                if sel
                    .attributes
                    .iter()
                    .all(|(neg, key)| attrs.contains(key) != *neg)
                {
                    sel.matched = true;
                    selected = true;
                }
            }
            if selected {
                add(kind, &site.value)?;
            }
            Ok(())
        })
    }

    pub fn networks(&self, nets: &mut Vec<IpNet>) -> Result<()> {
        self.visit(false, |rule, selectors| {
            let net = Network::decode(rule)?;
            let ip = match net.address.len() {
                4 => IpAddr::from(<[u8; 4]>::try_from(net.address.as_slice())?),
                16 => IpAddr::from(<[u8; 16]>::try_from(net.address.as_slice())?),
                _ => bail!("invalid GeoIP address"),
            };
            nets.push(IpNet::new(ip, net.prefix.try_into()?)?.trunc());
            for s in selectors {
                s.matched = true;
            }
            Ok(())
        })
    }
}
