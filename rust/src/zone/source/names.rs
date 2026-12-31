//! Go indexes local answers by the lowercased presentation name. A
//! differently escaped spelling may decode to the same labels without
//! matching the presentation spelling of any question.
use super::{next_field, scanner_name};
use anyhow::{Result, ensure};
use domain::base::Name;
use std::borrow::Cow;

fn absolute<'a>(name: &'a str, origin: &'a str) -> Cow<'a, str> {
    if name == "@" {
        return Cow::Borrowed(origin);
    }
    if let Some(stem) = name.strip_suffix('.')
        && (stem.len() - stem.trim_end_matches('\\').len()).is_multiple_of(2)
    {
        return Cow::Borrowed(name);
    }
    if origin == "." {
        Cow::Owned(format!("{name}."))
    } else {
        Cow::Owned(format!("{name}.{origin}"))
    }
}

fn matchable(name: &str) -> bool {
    if !name.is_ascii() {
        return false;
    }
    if name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'*'))
    {
        return true;
    }
    let mut canonical = String::with_capacity(name.len());
    let mut rest = name.as_bytes();
    while !rest.is_empty() {
        if rest[0] == b'.' {
            canonical.push('.');
            rest = &rest[1..];
        } else {
            let Some((octet, _)) = crate::wire::next_octet(&mut rest) else {
                return false;
            };
            crate::wire::write_label(&mut canonical, &[octet]).unwrap();
        }
    }
    canonical == name
}

pub(super) struct Names {
    origin: String,
    pub(super) lookup: Option<Name<Vec<u8>>>,
    owner: Option<bool>,
}

impl Names {
    pub(super) fn new() -> Self {
        Self {
            origin: String::new(),
            lookup: None,
            owner: None,
        }
    }

    pub(super) fn child(&self) -> Self {
        Self {
            origin: self.origin.clone(),
            lookup: None,
            owner: None,
        }
    }

    pub(super) fn prepare<'a>(&mut self, line: &'a str) -> Result<(Cow<'a, str>, bool)> {
        let mut fields = line;
        let Some(first) = next_field(&mut fields) else {
            return Ok((Cow::Borrowed(line), true));
        };
        if line.starts_with([' ', '\t']) {
            // Before any explicit owner the empty string is not the
            // root. Validate it with a temporary owner and discard it.
            return Ok(match self.owner {
                Some(keep) => (Cow::Borrowed(line), keep),
                None => (Cow::Owned(format!(".{line}")), false),
            });
        }
        let (name, keep) = if first.eq_ignore_ascii_case("$ORIGIN") {
            let Some(value) = next_field(&mut fields) else {
                return Ok((Cow::Borrowed(line), true));
            };
            if value == "@" {
                ensure!(
                    !self.origin.is_empty() && fields.trim().is_empty(),
                    "invalid origin reference"
                );
                return Ok((Cow::Borrowed(""), true));
            }
            self.origin = absolute(value, &self.origin).into_owned();
            (value, true)
        } else if first.starts_with('$') {
            return Ok((Cow::Borrowed(line), true));
        } else {
            let full = absolute(first, &self.origin);
            // Go lowercases the original text before lookup. These two
            // non-ASCII scalars lowercase to ASCII. The response still
            // uses the original name, including its original byte length.
            let folded = if full.is_ascii() {
                None
            } else {
                Some(full.replace('K', "k").replace('İ', "i"))
            };
            let keep = matchable(folded.as_deref().unwrap_or(&full));
            self.lookup = if keep && let Some(key) = folded {
                Some(key.parse()?)
            } else {
                None
            };
            self.owner = Some(keep);
            (first, keep)
        };
        let normalized = match scanner_name(name)? {
            Cow::Borrowed(_) => Cow::Borrowed(line),
            Cow::Owned(text) => {
                let pos = line.len() - fields.len() - name.len();
                Cow::Owned(format!("{}{text}{fields}", &line[..pos]))
            }
        };
        Ok((normalized, keep))
    }
}
