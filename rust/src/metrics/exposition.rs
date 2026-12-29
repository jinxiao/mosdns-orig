//! Match the formats offered by promhttp.HandlerFor with default options.
use axum::{
    http::{HeaderMap, header},
    response::{IntoResponse, Response},
};
use prometheus::{Encoder, ProtobufEncoder, TextEncoder, proto::MetricFamily};
use std::io::Write;

#[derive(Clone, Copy)]
enum Format {
    Plain(&'static str),
    Binary,
    Text,
    Compact,
}
impl Format {
    fn content_type(self, escaping: &str) -> String {
        let media = match self {
            Self::Plain(v) => format!("text/plain; version={v}; charset=utf-8"),
            Self::Binary => prometheus::PROTOBUF_FORMAT.to_owned(),
            Self::Text | Self::Compact => {
                let encoding = if matches!(self, Self::Text) {
                    "text"
                } else {
                    "compact-text"
                };
                prometheus::PROTOBUF_FORMAT.replace("delimited", encoding)
            }
        };
        format!("{media}; escaping={escaping}")
    }

    fn encode(self, families: &[MetricFamily], data: &mut impl Write) -> anyhow::Result<()> {
        match self {
            Self::Plain(_) => TextEncoder::new().encode(families, data)?,
            Self::Binary => ProtobufEncoder::new().encode(families, data)?,
            Self::Text | Self::Compact => {
                for family in families {
                    let line = super::created::print(family, matches!(self, Self::Text))?;
                    writeln!(data, "{}", line.trim_end())?;
                    if matches!(self, Self::Text) {
                        writeln!(data)?;
                    }
                }
            }
        }
        Ok(())
    }
}

// expfmt defaults to 0.0.4, even when the only offer is OpenMetrics.
// Names are fixed ASCII identifiers in our registry. The escaping scheme
// affects their advertised representation, never the label values.
fn negotiate(accept: &str) -> (Format, &str) {
    // goautoneg ranks by quality OR specificity (the comparison isn't
    // transitive). Reproduce Go's insertion order for ordinary short lists,
    // without allowing quadratic work on arbitrarily long headers.
    let mut choices = Vec::new();
    for clause in accept.split(',') {
        let mut parts = clause.trim_matches(' ').split(';');
        let media = parts.next().unwrap().trim_matches(' ');
        let Some((ty, sub)) = media
            .split_once('/')
            .or_else(|| (media == "*").then_some(("*", "*")))
        else {
            continue;
        };
        let (ty, sub) = (ty.trim_matches(' '), sub.trim_matches(' '));
        let (mut version, mut proto, mut encoding, mut escaping) = ("", "", "", "");
        let mut q = 1.0_f32;
        for part in parts {
            let Some((key, value)) = part.split_once('=') else {
                continue;
            };
            if value.is_empty() || value.contains('=') {
                continue;
            }
            match key.trim_matches(' ') {
                "q" => q = value.parse().unwrap_or(0.0),
                "version" => version = value.trim_matches(' '),
                "proto" => proto = value.trim_matches(' '),
                "encoding" => encoding = value.trim_matches(' '),
                "escaping" => escaping = value.trim_matches(' '),
                _ => (),
            }
        }
        let fmt = if matches!(ty, "*" | "application")
            && matches!(sub, "*" | "vnd.google.protobuf")
            && proto == "io.prometheus.client.MetricFamily"
            && matches!(encoding, "delimited" | "text" | "compact-text")
        {
            Some(match encoding {
                "delimited" => Format::Binary,
                "text" => Format::Text,
                _ => Format::Compact,
            })
        } else if matches!(ty, "*" | "text") && matches!(sub, "*" | "plain") {
            match version {
                "" if ty == "text" && sub == "plain" => Some(Format::Plain("0.0.4")),
                "0.0.4" => Some(Format::Plain("0.0.4")),
                "1.0.0" => Some(Format::Plain("1.0.0")),
                _ => None,
            }
        } else {
            None
        };
        let escaping = match escaping {
            "allow-utf-8" | "dots" | "values" => escaping,
            _ => "underscores",
        };
        let rank = (q, ty != "*", sub != "*");
        choices.push((rank, fmt.map(|f| (f, escaping))));
    }
    if choices.len() <= 12 {
        for i in 1..choices.len() {
            for j in (1..=i).rev() {
                let (q, ty, sub) = choices[j].0;
                let (prev_q, prev_ty, prev_sub) = choices[j - 1].0;
                if q > prev_q || (ty && !prev_ty) || (sub && !prev_sub) {
                    choices.swap(j, j - 1);
                } else {
                    break;
                }
            }
        }
    } else {
        choices
            .sort_by(|(a, _), (b, _)| b.0.total_cmp(&a.0).then(b.1.cmp(&a.1)).then(b.2.cmp(&a.2)));
    }
    choices
        .into_iter()
        .find_map(|(_, fmt)| fmt)
        .unwrap_or((Format::Plain("0.0.4"), "underscores"))
}

// The Go build offers identity before gzip. A wildcard or equal quality
// therefore favors identity. Parse each field separately, as promhttp does.
fn gzip(headers: &HeaderMap) -> bool {
    let (mut identity, mut gzip) = (0.0_f64, 0.0_f64);
    for value in headers.get_all(header::ACCEPT_ENCODING) {
        let Ok(line) = value.to_str() else { continue };
        for clause in line.split(',') {
            let clause = clause.trim_matches([' ', '\t']);
            let end = clause
                .find(|c: char| !c.is_ascii_alphanumeric() && !"!#$%&'*+-.^_`|~/".contains(c))
                .unwrap_or(clause.len());
            if end == 0 {
                break;
            }
            let (name, rest) = clause.split_at(end);
            let mut rest = rest.trim_start();
            let mut q = 1.0;
            if let Some(params) = rest.strip_prefix(';') {
                let Some(value) = params.trim_start().strip_prefix("q=") else {
                    break;
                };
                if !value.starts_with(['0', '1']) {
                    break;
                }
                let n = if let Some(frac) = value[1..].strip_prefix('.') {
                    2 + frac.bytes().take_while(u8::is_ascii_digit).count()
                } else {
                    1
                };
                q = value[..n].parse().unwrap_or(0.0);
                rest = value[n..].trim_start();
            }
            match name {
                "identity" | "*" => identity = identity.max(q),
                "gzip" => gzip = gzip.max(q),
                _ => (),
            }
            if !rest.is_empty() {
                break;
            }
        }
    }
    gzip > identity
}

pub(super) fn render(headers: &HeaderMap, families: &[MetricFamily]) -> anyhow::Result<Response> {
    let (format, escaping) = negotiate(
        headers
            .get(header::ACCEPT)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default(),
    );
    let compressed = gzip(headers);
    let mut body = Vec::new();
    if compressed {
        let mut encoder = flate2::write::GzEncoder::new(&mut body, flate2::Compression::fast());
        format.encode(families, &mut encoder)?;
        encoder.finish()?;
    } else {
        format.encode(families, &mut body)?;
    }
    let mut response = body.into_response();
    let h = response.headers_mut();
    h.insert(header::CONTENT_TYPE, format.content_type(escaping).parse()?);
    h.append(header::VARY, header::HeaderValue::from_static("Accept"));
    h.append(
        header::VARY,
        header::HeaderValue::from_static("Accept-Encoding"),
    );
    if compressed {
        h.insert(
            header::CONTENT_ENCODING,
            header::HeaderValue::from_static("gzip"),
        );
    }
    Ok(response)
}
