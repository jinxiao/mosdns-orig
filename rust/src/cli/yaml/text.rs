//! Reuse the first parser pass for large text-only rule lists. Discard
//! this candidate as soon as any node needs YAML type or alias resolution.
use super::{Event, ScalarStyle, Value};
use serde_yaml_ng::Mapping;

enum Frame {
    Map(Mapping, Option<Value>),
    List(Vec<Value>),
}

#[derive(Default)]
pub(super) struct Text {
    frames: Vec<Frame>,
    root: Option<Value>,
}

impl Text {
    pub(super) fn push(&mut self, event: &Event<'_>) -> bool {
        let node = match event {
            Event::StreamStart { .. }
            | Event::DocumentStart { version: None, .. }
            | Event::DocumentEnd { .. } => return true,
            Event::MappingStart {
                anchor_id: 0,
                tag: None,
                ..
            } => {
                self.frames.push(Frame::Map(Mapping::new(), None));
                return true;
            }
            Event::SequenceStart {
                anchor_id: 0,
                tag: None,
                ..
            } => {
                self.frames.push(Frame::List(Vec::new()));
                return true;
            }
            Event::MappingEnd { .. } | Event::SequenceEnd { .. } => match self.frames.pop() {
                Some(Frame::Map(map, None)) => Value::Mapping(map),
                Some(Frame::List(list)) => Value::Sequence(list),
                _ => return false,
            },
            Event::Scalar {
                anchor_id: 0,
                tag: None,
                value,
                style,
                ..
            } => {
                match style {
                    ScalarStyle::SingleQuoted { .. } | ScalarStyle::DoubleQuoted { .. } => {}
                    ScalarStyle::Plain {
                        implicit: false, ..
                    } if value
                        .as_bytes()
                        .first()
                        .is_some_and(u8::is_ascii_alphabetic)
                        && ![
                            "true", "false", "null", "inf", "nan", "infinity", "yes", "no", "on",
                            "off", "y", "n",
                        ]
                        .iter()
                        .any(|s| value.eq_ignore_ascii_case(s)) => {}
                    _ => return false,
                }
                Value::String(value.to_string())
            }
            _ => return false,
        };
        match self.frames.last_mut() {
            Some(Frame::Map(map, key)) => {
                if let Some(k) = key.take() {
                    return map.insert(k, node).is_none();
                }
                *key = Some(node);
            }
            Some(Frame::List(list)) => list.push(node),
            None => return self.root.replace(node).is_none(),
        }
        true
    }

    pub(super) fn finish(self) -> Option<Value> {
        self.root
            .filter(|root| self.frames.is_empty() && root.is_mapping())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::yaml::{Parser, parse};

    fn build(data: &str) -> Option<Value> {
        let mut tree = Text::default();
        for event in Parser::new_from_str(data) {
            let (ev, _) = event.unwrap();
            if !tree.push(&ev) {
                return None;
            }
            if matches!(ev, Event::DocumentEnd { .. }) {
                break;
            }
        }
        tree.finish()
    }

    #[test]
    fn text_or_full_resolution() {
        let plain = "plugins: [{tag: local, type: hosts, args: {entries: [test, 'true', \"\\u0061\", '<<']}}]\n";
        assert_eq!(build(plain).unwrap(), parse(plain, "json").unwrap());
        for tail in [
            "true",
            "NULL",
            "08",
            "2026-01-01",
            "!!str data",
            "&anchor [a]",
            "[&a x,*a]",
            "{dup: x, dup: y}",
            "{<<: {a: b}}",
            "~",
            "",
        ] {
            let small = format!("head: text\ntail: {tail}\n");
            let data = format!("# {}\n{small}", "text".repeat(8192));
            assert!(build(&data).is_none(), "{tail}");
            assert_eq!(parse(&data, "").ok(), parse(&small, "").ok(), "{tail}");
        }
        let deep = format!(
            "head: {}\ntail: {}word{}\n",
            "text".repeat(8192),
            "[".repeat(70),
            "]".repeat(70)
        );
        assert!(parse(&deep, "").is_err());
    }
}
