//! Rewrite the question only inside the downstream chain, then restore
//! the client-facing question and prepend the alias on the way back out.
use crate::{hosts::Table, wire::Query};
use anyhow::{Result, ensure};
use hickory_proto::{
    rr::{Name, RData, Record, rdata::CNAME},
    serialize::binary::BinDecodable,
};
use serde::Deserialize;
use std::sync::Arc;

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Options {
    #[serde(deserialize_with = "crate::config::string_list")]
    rules: Vec<String>,
    #[serde(deserialize_with = "crate::config::string_list")]
    files: Vec<String>,
}

pub struct Target {
    pub name: Vec<u8>,
    pub spelling: Option<Arc<str>>,
}

pub struct Redirect(Table<Target>);

// Go retains the textual spelling of generated aliases until serialization.
// Only escaped targets need extra matcher metadata.
#[derive(Clone, Default)]
pub struct Aliases(Option<Arc<Vec<Alias>>>);
type Alias = (usize, Arc<str>);

impl Aliases {
    pub fn prepend(&mut self, target: Option<&Arc<str>>) {
        if self.0.is_none() && target.is_none() {
            return;
        }
        let names = Arc::make_mut(self.0.get_or_insert_with(Arc::default));
        for (i, _) in names.iter_mut() {
            *i += 1;
        }
        if let Some(name) = target {
            names.push((0, name.clone()));
        }
    }

    pub fn get(&self, index: usize) -> Option<&str> {
        self.0
            .as_ref()?
            .iter()
            .find(|(i, _)| *i == index)
            .map(|(_, name)| name.as_ref())
    }
}

impl Redirect {
    pub fn new(o: Options) -> Result<Self> {
        let table = Table::load(&o.rules, &o.files, |fields| {
            ensure!(
                fields.len() == 1,
                "redirect needs a pattern and a destination"
            );
            let target = domain::base::Name::<Vec<u8>>::from_chars(fields[0].chars())?;
            Ok(Target {
                name: target.into_octets(),
                spelling: fields[0].contains('\\').then(|| {
                    Arc::from(
                        fields[0]
                            .strip_suffix('.')
                            .filter(|s| {
                                s.as_bytes()
                                    .iter()
                                    .rev()
                                    .take_while(|&&b| b == 92)
                                    .count()
                                    .is_multiple_of(2)
                            })
                            .unwrap_or(fields[0])
                            .to_ascii_lowercase(),
                    )
                }),
            })
        })?;
        Ok(Self(table))
    }

    pub fn target(&self, q: &Query) -> Option<&Target> {
        if q.qclass() != 1 {
            return None;
        }
        self.0.find(q)
    }
}

pub fn restore(
    reply: &[u8],
    original: &Query,
    redirected: &Query,
    spellings: Option<&crate::zone::Spellings>,
) -> Option<Vec<u8>> {
    let mut message = crate::wire::decode_message(reply).ok()?;
    let name = Name::from_bytes(original.name()).ok()?;
    let target = Name::from_bytes(redirected.name()).ok()?;
    for question in message.queries_mut() {
        if question.name() == &target {
            question.set_name(name.clone());
        }
    }
    message
        .answers_mut()
        .insert(0, Record::from_rdata(name, 1, RData::CNAME(CNAME(target))));
    original.encode_restored(reply, message, spellings)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cache::{Cache, Options};

    #[test]
    fn escaped_final_dot_is_part_of_the_label() {
        let src = Query::parse(b"\0\x01\x01\0\0\x01\0\0\0\0\0\0\x04from\0\0\x01\0\x01").unwrap();
        for value in [r"foo\.", r"foo\.."] {
            let redirect = Redirect::new(super::Options {
                rules: vec![format!("from {value}")],
                ..Default::default()
            })
            .unwrap();
            let target = redirect.target(&src).unwrap();
            assert_eq!(target.spelling.as_deref(), Some(r"foo\."));
            assert_eq!(target.name, b"\x04foo.\0");
        }
    }

    #[test]
    fn reject_unrelated_answers_and_excessive_nesting() {
        let src = Query::parse(b"\0\x01\x01\0\0\x01\0\0\0\0\0\0\x04from\0\0\x01\0\x01").unwrap();
        let mut dst = src.renamed(b"\x02to\x02xx\0").unwrap();
        let cache = Cache::new(Options::default()).unwrap();
        cache.put(
            &dst,
            &src.addresses(&["192.0.2.1".parse().unwrap()], 30).unwrap(),
            None,
        );
        assert!(cache.get(&dst).is_none());
        for _ in 1..32 {
            dst = dst.renamed(b"\x01x\0").unwrap();
        }
        assert!(dst.renamed(b"\x01x\0").is_none());
    }

    #[test]
    fn oversized_alias_preserves_udp_records_and_opt() {
        let raw=b"\0\x01\x01\0\0\x01\0\0\0\0\0\x01\x04from\x04test\0\0\x01\0\x01\0\0\x29\x04\xd0\0\0\0\0\0\0";
        let q = Query::parse(raw).unwrap();
        let x = q.renamed(b"\x01x\0").unwrap();
        let rr = [192, 12, 0, 1, 0, 1, 0, 0, 0, 30, 0, 4, 192, 0, 2, 1];
        let packet = x.records(4093, &rr.repeat(4093));
        let data = q.finish(restore(&packet, &q, &x, None).unwrap());
        assert!(data.len() <= 1232);
        let msg = hickory_proto::op::Message::from_vec(&data).unwrap();
        assert!(msg.truncated() && msg.answers().len() > 1 && msg.extensions().is_some());
        let stream = Query::parse_stream(raw).unwrap();
        assert!(restore(&packet, &stream, &x, None).is_none());
    }
}
