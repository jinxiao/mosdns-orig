//! Match the formats offered by promhttp.HandlerFor with default options.
mod order;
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
            Self::Plain(_) => plain(families, data)?,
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

// Keep prometheus's escaping and histogram layout. Its text encoder prints
// floats in fixed notation, while expfmt uses strconv's shortest %g form.
// Reuse scratch space across families, including when streaming into gzip.
fn plain(families: &[MetricFamily], data: &mut impl Write) -> anyhow::Result<()> {
    let encoder = TextEncoder::new();
    let mut text = String::new();
    let mut number = String::new();
    for family in families {
        text.clear();
        encoder.encode_utf8(std::slice::from_ref(family), &mut text)?;
        let mut written = 0;
        let mut offset = 0;
        for line in text.split_inclusive('\n') {
            let start = offset;
            offset += line.len();
            let Some((prefix, value)) = sample_value(line) else {
                continue;
            };
            // Most counters and buckets are already short decimal integers.
            if value.len() <= 6 && value.bytes().all(|c| c.is_ascii_digit()) {
                continue;
            }
            let value_f64 = value.parse::<f64>()?;
            number.clear();
            if value_f64 == 0. {
                number.push('0');
            } else {
                crate::scalar::float(&mut number, value_f64);
            }
            if number != value {
                let pos = start + prefix.len();
                data.write_all(&text.as_bytes()[written..pos])?;
                data.write_all(number.as_bytes())?;
                written = pos + value.len();
            }
        }
        data.write_all(&text.as_bytes()[written..])?;
    }
    Ok(())
}

// A label value may itself contain spaces and closing braces. The final
// closing brace always belongs to the label set. Leave timestamps alone.
fn sample_value(line: &str) -> Option<(&str, &str)> {
    if line.starts_with('#') {
        return None;
    }
    let end = line.rfind("} ").map(|i| i + 1).or_else(|| line.find(' '))?;
    let (prefix, fields) = line.split_at(end + 1);
    Some((prefix, fields.split_ascii_whitespace().next()?))
}

fn second(tail: &str, delimiter: char) -> Option<&str> {
    match tail.split_once(delimiter) {
        Some((field, "")) => Some(field),
        None if !tail.is_empty() => Some(tail),
        _ => None,
    }
}

// expfmt defaults to 0.0.4, even when the only offer is OpenMetrics.
// Names are fixed ASCII identifiers in our registry. The escaping scheme
// affects their advertised representation, never the label values.
fn negotiate(accept: &str) -> (Format, &str) {
    let mut choices = Vec::new();
    for clause in accept.split(',') {
        let mut parts = clause.trim_matches(' ').split(';');
        let media = parts.next().unwrap();
        // goautoneg consumes at most two fields. A single trailing
        // separator leaves an empty remainder, which it accepts.
        let (ty, tail) = media.split_once('/').unwrap_or((media, ""));
        let ty = ty.trim_matches(' ');
        let sub = match second(tail, '/') {
            Some(sub) => sub.trim_matches(' '),
            None if tail.is_empty() && ty == "*" => "*",
            None => continue,
        };
        let (mut version, mut proto, mut encoding, mut escaping) = ("", "", "", "");
        let mut q = 1.0_f32;
        for part in parts {
            let Some((key, value)) = part.split_once('=') else {
                continue;
            };
            let Some(value) = second(value, '=') else {
                continue;
            };
            match key.trim_matches(' ') {
                "q" => q = crate::scalar::float32(value).unwrap_or(0.0),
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
        choices.push(order::Offer {
            quality: q,
            specific_type: ty != "*",
            specific_subtype: sub != "*",
            format: fmt.map(|f| (f, escaping)),
        });
    }
    crate::go_sort::order(&mut choices);
    choices
        .into_iter()
        .find_map(|choice| choice.format)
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

#[cfg(test)]
mod tests {
    use super::*;
    use prometheus::{GaugeVec, Opts, core::Collector};

    #[test]
    fn plain_sample_numbers() {
        let gauges = GaugeVec::new(Opts::new("sample", "Includes 1000000"), &["name"]).unwrap();
        let mut expected = vec![];
        for (i, (n, text)) in [
            (0.0001, "0.0001"),
            (0.00001, "1e-05"),
            (999999., "999999"),
            (1e6, "1e+06"),
            (1.25e10, "1.25e+10"),
            (-0., "0"),
            (f64::INFINITY, "+Inf"),
            (f64::NEG_INFINITY, "-Inf"),
            (f64::NAN, "NaN"),
            (u64::MAX as f64, "1.8446744073709552e+19"),
        ]
        .into_iter()
        .enumerate()
        {
            let name = format!("a }} 1000000 {i}");
            gauges.with_label_values(&[&name]).set(n);
            expected.push(format!("sample{{name=\"{name}\"}} {text} 1234567890"));
        }
        let mut families = gauges.collect();
        for metric in &mut families[0].metric {
            metric.set_timestamp_ms(1234567890);
        }
        let mut buf = Vec::new();
        plain(&families, &mut buf).unwrap();
        let output = String::from_utf8(buf).unwrap();
        let mut lines = output.lines();
        assert_eq!(lines.next(), Some("# HELP sample Includes 1000000"));
        assert_eq!(lines.next(), Some("# TYPE sample gauge"));
        let mut samples: Vec<_> = lines.collect();
        samples.sort_unstable();
        assert_eq!(samples, expected);
    }
}
