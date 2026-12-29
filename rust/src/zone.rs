//! The arbitrary plugin matches exact (name, type, class) questions.
//! Compile record data once, preserving order and per-record TTLs.
mod empty;
mod extra;
mod source;
use crate::wire::{Query, word};
use anyhow::{Context, Result, bail, ensure};
use domain::zonefile::inplace::{Entry, Zonefile};
use domain::{
    base::{ParseRecordData, Question, StaticCompressor, rdata::ComposeRecordData},
    rdata::ZoneRecordData,
};
use octseq::parse::Parser;
use serde::Deserialize;
use std::{collections::HashMap, fs::File, sync::Arc};

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Options {
    #[serde(deserialize_with = "crate::config::strings_with_nulls")]
    rules: Vec<String>,
    #[serde(deserialize_with = "crate::config::string_list")]
    files: Vec<String>,
}

pub enum Spelling {
    StringOverhead(usize),
    LocalCaa {
        tag: Box<str>,
        value: Box<str>,
    },
    // The Go text parser retains the gateway for debug_print even when
    // its wire encoder emits only precedence and the discovery/type byte.
    AmtRelay(Box<[u8]>),
    Binding {
        keys: Box<[u16]>,
        mandatory: Box<[u16]>,
    },
    // One bit per hex or base32 digit. Always render the value from the wire.
    CaseMask(Box<[u8]>),
    Uri(Box<str>),
    // HINFO and ISDN join all chunks after the first with spaces.
    // A joined value can exceed 255 bytes even if every chunk fits.
    OversizedPair {
        second: Box<[u8]>,
        first_extra: usize,
        second_extra: usize,
    },
    // A local X25 field can exceed the one-octet wire length. Keep the
    // text for logging and UDP budgeting, even if it cannot be packed.
    X25 {
        address: Box<str>,
        oversized: bool,
    },
}
// Sparse, ordered indices within a single arbitrary RRset.
pub type Spellings = Vec<(u16, Spelling)>;

struct Builder {
    wire: StaticCompressor<Vec<u8>>,
    count: u16,
    spellings: Spellings,
}

type Builders = HashMap<Vec<u8>, Builder>;

struct Records {
    data: Box<[u8]>,
    count: u16,
    spellings: Option<Arc<Spellings>>,
}

#[derive(Default)]
pub struct Zone(HashMap<Vec<u8>, Records>);

impl Zone {
    pub fn new(opts: Options) -> Result<Self> {
        let mut zone = Builders::new();
        for (i, rule) in opts.rules.iter().enumerate() {
            source::parse(rule.as_bytes(), &mut zone)
                .with_context(|| format!("read arbitrary rule {i}"))?;
        }
        for file in opts.files {
            let input = File::open(&file).with_context(|| format!("open {file}"))?;
            source::parse(std::io::BufReader::new(input), &mut zone)
                .with_context(|| format!("parse {file}"))?;
        }
        Ok(Self(
            zone.into_iter()
                .map(|(key, builder)| {
                    let data = builder.wire.as_target()[12 + key.len()..].into();
                    (
                        key,
                        Records {
                            data,
                            count: builder.count,
                            spellings: (!builder.spellings.is_empty())
                                .then(|| Arc::new(builder.spellings)),
                        },
                    )
                })
                .collect(),
        ))
    }

    fn load(zone: &mut Builders, parser: &mut Zonefile, spelling: Option<Spelling>) -> Result<()> {
        Self::load_records(zone, parser, spelling, None, None)
    }

    fn load_records(
        zone: &mut Builders,
        parser: &mut Zonefile,
        spelling: Option<Spelling>,
        mut empty_type: Option<u16>,
        lookup: Option<&domain::base::Name<Vec<u8>>>,
    ) -> Result<()> {
        let mut wire = Vec::new();
        while let Some(entry) = parser.next_entry()? {
            let Entry::Record(record) = entry else {
                bail!("$INCLUDE is disabled in arbitrary zone files");
            };
            let question = Question::new(record.owner(), record.rtype(), record.class());
            wire.clear();
            let folded = lookup.map(|name| Question::new(name, record.rtype(), record.class()));
            if let Some(key) = &folded {
                key.compose(&mut wire)?;
            } else {
                question.compose(&mut wire)?;
            }
            let n = wire.len() - 4;
            ensure!(
                !matches!(word(&wire, n), 41 | 250),
                "OPT and TSIG cannot be answers"
            );
            wire[..n].make_ascii_lowercase();
            // RFC 3597 hex form can also represent known types. Reparse in
            // isolation and reject truncated, padded or compressed encodings.
            let mut padded = None;
            if let ZoneRecordData::Unknown(raw) = record.data() {
                let data: &[u8] = raw.data().as_ref();
                if let Some(code) = empty_type.take() {
                    // Only source::parse can supply a synthesized empty
                    // record. Ordinary raw records always go through validation.
                    ensure!(
                        record.rtype().to_int() == code && data.is_empty(),
                        "expected empty record"
                    );
                    padded = Some(empty::data(code));
                } else if matches!(record.rtype().to_int(), 256 | 257) {
                    if let std::borrow::Cow::Owned(body) =
                        crate::wire::extra::octet_data(record.rtype().to_int(), data)
                            .context("invalid octet record")?
                    {
                        padded = Some(body);
                    }
                } else {
                    let mut src = Parser::from_ref(data);
                    let parsed = ZoneRecordData::parse_rdata(record.rtype(), &mut src)?
                        .context("invalid record type")?;
                    let mut normalized = Vec::new();
                    parsed.compose_rdata(&mut normalized)?;
                    ensure!(
                        src.remaining() == 0 && normalized == data,
                        "invalid raw record"
                    );
                }
            }
            let builder = match zone.entry(wire.clone()) {
                std::collections::hash_map::Entry::Occupied(o) => o.into_mut(),
                std::collections::hash_map::Entry::Vacant(v) => {
                    let mut builder = StaticCompressor::new(vec![0; 12]);
                    if let Some(key) = &folded {
                        key.compose(&mut builder)?;
                    } else {
                        question.compose(&mut builder)?;
                    }
                    v.insert(Builder {
                        wire: builder,
                        count: 0,
                        spellings: vec![],
                    })
                }
            };
            if let Some(body) = padded {
                use domain::base::{Record, rdata::UnknownRecordData};
                let raw = UnknownRecordData::from_octets(record.rtype(), body)?;
                Record::new(record.owner(), record.class(), record.ttl(), raw)
                    .compose(&mut builder.wire)?;
            } else if let ZoneRecordData::Unknown(raw) = record.data()
                && record.rtype().to_int() == 260
            {
                use domain::base::{Record, rdata::UnknownRecordData};
                let data: &[u8] = raw.data().as_ref();
                let n =
                    crate::wire::extra::amtrelay_len(data).context("invalid AMTRELAY gateway")?;
                let short = [data.first().copied().unwrap_or(0), 0];
                let body = if n < 2 { &short[..] } else { &data[..n] };
                let raw = UnknownRecordData::from_octets(record.rtype(), body)?;
                Record::new(record.owner(), record.class(), record.ttl(), raw)
                    .compose(&mut builder.wire)?;
            } else {
                record.compose(&mut builder.wire)?;
            }
            ensure!(
                builder.wire.as_target().len() + 11 <= usize::from(u16::MAX),
                "zone response exceeds DNS frame limit"
            );
            builder.count += 1;
        }
        ensure!(empty_type.is_none(), "missing empty record");
        if let Some(spelling) = spelling {
            let rr = zone.get_mut(&wire).context("missing zone record")?;
            rr.spellings.push((rr.count - 1, spelling));
        }
        Ok(())
    }

    pub fn answer(&self, q: &Query) -> Option<(Vec<u8>, Option<Arc<Spellings>>)> {
        let mut key = [0; 259];
        let n = q.name().len();
        key[..n].copy_from_slice(q.name());
        key[..n].make_ascii_lowercase();
        key[n..n + 2].copy_from_slice(&q.qtype().to_be_bytes());
        key[n + 2..n + 4].copy_from_slice(&q.qclass().to_be_bytes());
        let rr = self.0.get(&key[..n + 4])?;
        Some((q.records(rr.count, &rr.data), rr.spellings.clone()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::op::Message;

    #[test]
    fn caa_property_fields() {
        let parse = |body: &str| {
            Zone::new(Options {
                rules: vec![format!("example. 60 IN CAA {body}")],
                files: vec![],
            })
        };
        for bad in [
            r#"0 "issue" "ca.test""#,
            r#"0 issue "a" "b""#,
            "0 issue",
            "256 issue x",
            r"\# 3 000261",
        ] {
            assert!(parse(bad).is_err(), "{bad}");
        }
        for n in [255, 256] {
            assert_eq!(
                parse(&format!("0 issue {}", "x".repeat(n))).is_ok(),
                n == 255
            );
            assert_eq!(parse(&format!("0 {} x", "x".repeat(n))).is_ok(), n == 255);
        }
        let zone = parse(r#"128 x-vendor "ca.example; x=\\097""#).unwrap();
        let q = Query::parse(b"\0\x01\x01\0\0\x01\0\0\0\0\0\0\x07example\0\x01\x01\0\x01").unwrap();
        let (wire, saved) = zone.answer(&q).unwrap();
        assert!(saved.is_some());
        assert!(wire.ends_with(b"\x80\x08x-vendorca.example; x=\\097"));
    }

    #[test]
    fn read_zone_and_keep_record_order() {
        let zone = Zone::new(Options {
            rules: vec![
                "$ORIGIN example.\n$TTL 90\nLocal IN A 192.0.2.1\n  60 IN A 192.0.2.2\n  IN TXT \"a;b\" \"test\"".into(),
                "local.example. MX 10 mail.example.".into(),
            ],
            files: vec![]
        }).unwrap();
        let mut question = vec![0, 5, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        question.extend_from_slice(b"\x05lOcal\x07example\x00\x00\x01\x00\x01");
        let pos = question.len() - 3;
        for (kind, ttls) in [(1, vec![90, 60]), (15, vec![3600]), (16, vec![90])] {
            question[pos] = kind;
            let q = Query::parse(&question).unwrap();
            let data = zone.answer(&q).unwrap().0;
            let response = Message::from_vec(&data).unwrap();
            let records = response.answers();
            assert_eq!(records.iter().map(|r| r.ttl()).collect::<Vec<_>>(), ttls);
            assert_eq!(u16::from(records[0].record_type()), u16::from(kind));
            if kind == 16 {
                assert!(data.ends_with(b"\x03a;b\x04test"));
            }
        }
        question[pos] = 28;
        assert!(zone.answer(&Query::parse(&question).unwrap()).is_none());
    }

    #[test]
    fn quoted_zone_comments_and_line_breaks() {
        let zone = Zone::new(Options {
            rules: vec!["example. TXT \"first\nsecond;third\" ; end".into()],
            files: vec![],
        })
        .unwrap();
        let q = Query::parse(
            b"\x00\x01\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x00\x00\x10\x00\x01",
        )
        .unwrap();
        assert!(zone.answer(&q).unwrap().0.ends_with(b"first\nsecond;third"));
    }

    #[test]
    fn soa_timer_fields_accept_time_units() {
        let zone=Zone::new(Options{
            rules:vec!["example. IN 1h SOA ns.example. hostmaster.example. ( 42 1h ; refresh\n 15m 1w 5m )".into()],
            files:vec![],
        }).unwrap();
        let q = Query::parse(
            b"\x00\x01\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x00\x00\x06\x00\x01",
        )
        .unwrap();
        let data = zone.answer(&q).unwrap().0;
        let msg = Message::from_vec(&data).unwrap();
        assert_eq!(msg.answers()[0].ttl(), 3600);
        let expected = [42u32, 3600, 900, 604800, 300]
            .into_iter()
            .flat_map(u32::to_be_bytes)
            .collect::<Vec<_>>();
        assert!(data.ends_with(&expected));
    }

    #[test]
    fn compress_zone_names_before_truncating() {
        for (qname, kind, records, count) in [
            (b"\0".as_slice(), 1, vec![". IN A 192.0.2.1".into(); 31], 31),
            (
                b"\x01x\x07example\0".as_slice(),
                2,
                (0..20)
                    .map(|i| format!("x.example. NS ns{i:02}.example."))
                    .collect(),
                20,
            ),
        ] {
            let zone = Zone::new(Options {
                rules: records,
                files: vec![],
            })
            .unwrap();
            let mut raw = vec![0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
            raw.extend_from_slice(qname);
            raw.extend_from_slice(&[0, kind, 0, 1]);
            let q = Query::parse(&raw).unwrap();
            let reply = q.finish(zone.answer(&q).unwrap().0);
            let msg = Message::from_vec(&reply).unwrap();
            assert_eq!(msg.answers().len(), count);
            assert!(!msg.truncated());
        }
    }

    #[test]
    fn reject_invalid_or_indirect_zone_data() {
        for rule in [
            "$INCLUDE /tmp/example",
            "invalid A 192.0.2.1",
            "bad. A bad",
            r"x. IN A \# 1 ff",
            "x. A 192.0.2.1 trailing",
            "x. UID 4294967296",
            "x. GID -1",
            "x. X25 1234 extra",
            "x. NSAP-PTR @",
            "x. GPOS NaN 0 1",
            "x. LOC 91 N 0 E 10m",
            "x. LOC 0 N 181 W 1m",
            "x. LOC 10 30 60 N 10 E 1m",
            "x. LOC 10 N 5 E 50m 90000000.01m",
            "x. LOC 0 N 180 W 0m .001m",
            "x. LOC 0 N 180 W 0m 999999999999999999999999999m",
            "x. HIP 1 123 YWJj",
            "x. EID xyz",
            "x. NIMLOC 123",
            "x. AMTRELAY 0 3 0 .",
            r"x. TYPE260 \# 3 2a0101",
            "x. AMTRELAY 0 1 1 ::1",
            "x. AMTRELAY 0 0 130 192.0.2.1",
            "x. AMTRELAY 0 0 1 ::1",
            "x. AMTRELAY 0 0 2 ::ffff:192.0.2.1",
            "x. MX 10 @",
            "$ORIGIN .\nx. IPSECKEY 10 0 0 @",
            "x. APL 1:192.0.2.8/24",
            "x. APL !1:2001:db8::/32",
            "x. APL 1:192.0.2.0/33",
            "x. CERT UNKNOWN 0 0 YWJj",
            "x. CERT PKIX 0 256 YWJj",
            "x. DHCID ###",
            "x. L64 65536 0000:1111:2222:3333",
            "x. NID 1 1234:567:abcd:ef00",
            "x. L32 10 2001:db8::1",
            "x. EUI48 00-11-22-33-44-ff-ff",
            "x. EUI64 00:11:22:33:44:55:66:77",
            r#"x. URI 10 20 "two" "targets""#,
            r"x. PX 2 \# 2 c00c",
        ] {
            assert!(
                Zone::new(Options {
                    rules: vec![rule.into()],
                    files: vec![]
                })
                .is_err(),
                "{rule}"
            );
        }
    }
}
