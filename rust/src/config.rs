//! Compile supported YAML to immutable, ordered rules before binding any port.
//! Unknown fields must never silently disable policy or change the upstream.
use crate::{
    cache::{self, Cache},
    forward::Forward,
    marks::Marks,
    records::{self, Ttl},
    sets::{Names, Networks, Sets},
    wire::Query,
};
use anyhow::{Context, Result, bail, ensure};
use serde::Deserialize;
use serde_yaml_ng::{Value, from_value};
use std::{
    collections::{HashMap, HashSet},
    net::IpAddr,
    sync::Arc,
    time::Duration,
};
use tokio::sync::Semaphore;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    #[serde(default)]
    log: crate::logging::Config,
    #[serde(default)]
    api: crate::reload::Api,
    #[serde(default, deserialize_with = "includes")]
    include: Vec<String>,
    #[serde(default)]
    plugins: Vec<Plugin>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Plugin {
    #[serde(default)]
    tag: String,
    #[serde(rename = "type")]
    kind: String,
    #[serde(default = "default_args")]
    args: Value,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Server {
    entry: Option<String>,
    entries: Option<Vec<crate::http::Entry>>,
    src_ip_header: Option<String>,
    #[serde(default)]
    listen: String,
    #[serde(default)]
    max_concurrent: usize,
    #[serde(default)]
    idle_timeout: Option<i64>,
    #[serde(default)]
    cert: Option<String>,
    #[serde(default)]
    key: Option<String>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Step {
    #[serde(default)]
    matches: Option<Conditions>,
    exec: String,
}
#[derive(Deserialize)]
#[serde(untagged)]
enum Conditions {
    One(String),
    Many(Vec<String>),
}

// Go multiplies in signed nanoseconds before deciding whether to use
// the plugin default. Keep fractional milliseconds after an overflow.
fn plugin_delay(ms: i64) -> Option<Duration> {
    let ns = ms.wrapping_mul(1_000_000);
    (ns > 0).then(|| Duration::from_nanos(ns as u64))
}

// Keep the Go time.Duration conversion separate from each plugin's
// policy for a wrapped negative or zero result.
pub(crate) fn seconds_ns(seconds: i64) -> i64 {
    seconds.wrapping_mul(1_000_000_000)
}

// Both listener and upstream options are signed seconds in Go. Convert
// before selecting the default, so a wrapped positive delay is retained.
pub(crate) fn idle_timeout(seconds: i64, default_seconds: u64) -> Duration {
    match seconds_ns(seconds) {
        ns if ns > 0 => Duration::from_nanos(ns as u64),
        _ => Duration::from_secs(default_seconds),
    }
}

#[test]
fn plugin_delay_wraps_before_applying_defaults() {
    for (ms, ns) in [
        (500, 500_000_000),
        (9_223_372_036_854, 9_223_372_036_854_000_000),
        (18_446_744_073_710, 448_384),
        (-18_446_744_073_670, 39_551_616),
    ] {
        assert_eq!(plugin_delay(ms), Some(Duration::from_nanos(ns)));
    }
    for ms in [0, -1, 9_223_372_036_855, i64::MIN, i64::MAX] {
        assert_eq!(plugin_delay(ms), None);
    }
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Sleep {
    duration: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FallbackOptions {
    primary: String,
    secondary: String,
    #[serde(default)]
    threshold: i64,
    #[serde(default)]
    always_standby: bool,
}

pub struct Fallback {
    pub primary: Arc<Vec<Rule>>,
    pub secondary: Arc<Vec<Rule>>,
    pub threshold: Duration,
    pub always_standby: bool,
}

mod address;
mod codes;
mod decode;
pub use address::Address;
use codes::Codes;

pub struct Listener {
    pub addr: Address,
    pub tcp: Option<crate::tcp::Options>,
    pub quic: Option<crate::quic::Server>,
    pub entry: Arc<Vec<Rule>>,
    pub permits: Semaphore,
    pub logger: Arc<crate::logging::Logger>,
    pub tag: String,
    pub needs_sni: bool,
    pub http: Option<crate::http::Routes>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum CacheMode {
    ReadWrite,
    ReadOnly,
    WriteOnly,
}

#[derive(Clone)]
pub enum Action {
    Netfilter(Arc<crate::netfilter::Sets>),
    Metrics(Arc<crate::metrics::Sequence>),
    Trace,
    Summary(Arc<str>),
    Debug(Arc<str>),
    Edns(Arc<crate::edns::Rule>),
    Prefer(Arc<crate::selector::Selector>),
    Fallback(Arc<Fallback>),
    CnameFollow(Arc<crate::cname::Follow>),
    Redirect(Arc<crate::redirect::Redirect>),
    Reverse(Arc<crate::reverse::Reverse>),
    Arbitrary(Arc<crate::zone::Zone>),
    Cache(Arc<Cache>, CacheMode),
    NoCache,
    Forward(Arc<Forward>),
    Local(Vec<IpAddr>),
    Hosts(Arc<crate::hosts::Hosts>),
    Sleep(Duration),
    Reject(u16),
    Accept,
    Return,
    Jump(Arc<Vec<Rule>>),
    Goto(Arc<Vec<Rule>>),
    DropResponse,
    Mark(Marks),
    Ttl(Ttl),
    Call(Arc<Vec<Rule>>),
}

enum Test {
    Rate(Arc<crate::limiter::Limiter>),
    HasResponse,
    HasWantedAnswer,
    Constant(bool),
    StringExp(Box<crate::string_exp::Expression>),
    Random(f64),
    Class(Codes),
    Rcode(Codes),
    Mark(Marks),
    Type(Codes),
    Names(Vec<(bool, Vec<u8>)>),
    Domains(Names),
    Cname(Names),
    Client(Networks),
    Response(Networks),
    Ptr(Networks),
}
// Plugins can only refer to earlier entries. Cache the transitive query-log
// requirement once per chain so unrelated listeners and HTTP paths stay cheap.
impl Action {
    fn logs_queries(&self) -> bool {
        match self {
            Self::Trace | Self::Summary(_) | Self::Debug(_) => true,
            Self::Call(rules) | Self::Jump(rules) | Self::Goto(rules) => logs_queries(rules),
            Self::Fallback(f) => logs_queries(&f.primary) || logs_queries(&f.secondary),
            Self::CnameFollow(f) => logs_queries(&f.exec),
            _ => false,
        }
    }
}
pub fn logs_queries(rules: &[Rule]) -> bool {
    rules.first().is_some_and(|r| r.chain_logs)
}

// Only a leading, unconditional cache followed by a guaranteed accept
// can finish a hit before entering the rule interpreter. Leave chains
// with query logging to the usual path, including background refreshes.
pub fn entry_cache(rules: &[Rule]) -> Option<&Arc<Cache>> {
    let [first, second, ..] = rules else {
        return None;
    };
    let Action::Cache(cache, CacheMode::ReadWrite) = &first.action else {
        return None;
    };
    (!first.chain_logs && first.tests.is_empty() && second.accepts_hit()).then_some(cache)
}

pub struct Rule {
    chain_logs: bool,
    pub label: Arc<crate::logging::query::Label>,
    tests: Vec<(bool, Test)>,
    pub action: Action,
}
impl Rule {
    // Do not evaluate matchers speculatively: e.g. a rate limiter can
    // change state. Only these guards always accept a cached answer.
    pub fn accepts_hit(&self) -> bool {
        matches!(self.action, Action::Accept)
            && matches!(self.tests.as_slice(), [] | [(false, Test::HasResponse)])
    }

    pub fn failed_match(
        &self,
        q: &Query,
        answer: Option<&[u8]>,
        marks: &Marks,
        aliases: &crate::redirect::Aliases,
    ) -> Option<usize> {
        self.tests.iter().position(|(invert, t)| {
            let yes = match t {
                Test::Rate(limiter) => q.client.is_none_or(|ip| limiter.allow(ip)),
                Test::HasResponse => answer.is_some(),
                Test::HasWantedAnswer => {
                    answer.is_some_and(|b| records::has_answer(b, q.qtype(), q.qclass()))
                }
                Test::Class(values) => values.contains(q.qclass()),
                Test::Rcode(values) => answer.is_some_and(|b| values.contains(records::rcode(b))),
                Test::Constant(v) => *v,
                Test::StringExp(expr) => expr.matches(q),
                Test::Random(p) => rand::random::<f64>() < *p,
                Test::Mark(values) => marks.intersects(values),
                Test::Type(values) => values.contains(q.qtype()),
                Test::Domains(names) => names.query(q),
                Test::Cname(names) => answer.is_some_and(|a| names.cname(a, aliases)),
                Test::Client(nets) => q.client.is_some_and(|ip| nets.matches(ip)),
                Test::Response(nets) => answer.is_some_and(|a| nets.response(a)),
                Test::Ptr(nets) => nets.ptr(q),
                Test::Names(names) => names.iter().any(|(exact, suffix)| {
                    if let Some(text) = &q.spelling {
                        return match_text(text, suffix, *exact);
                    }
                    let mut name = q.name();
                    while !exact && name.len() > suffix.len() {
                        let next = &name[1 + name[0] as usize..];
                        // A literal '.' inside this label can precede the
                        // suffix in the Go text matcher. Only construct text
                        // if the candidate isn't already a wire boundary.
                        if next.len() < suffix.len() && name[name.len() - suffix.len()] == b'.' {
                            return match_text(&q.escaped_name(), suffix, false);
                        }
                        name = next;
                    }
                    name.eq_ignore_ascii_case(suffix)
                }),
            };
            yes == *invert
        })
    }
}

#[cold]
fn match_text(text: &str, mut suffix: &[u8], exact: bool) -> bool {
    let mut literal = String::new();
    while suffix[0] != 0 {
        let n = usize::from(suffix[0]);
        crate::wire::push_label(&mut literal, &suffix[1..=n]);
        suffix = &suffix[1 + n..];
    }
    if exact {
        text == literal
    } else {
        crate::sets::suffixes(text).any(|s| s == literal)
    }
}

fn domain(s: &str) -> Result<(bool, Vec<u8>)> {
    let exact = s.starts_with("full:");
    let s = s
        .strip_prefix("full:")
        .or_else(|| s.strip_prefix("domain:"))
        .unwrap_or(s);
    ensure!(!s.is_empty(), "empty domain");
    let mut wire = Vec::new();
    if s != "." {
        for label in s.strip_suffix('.').unwrap_or(s).split('.') {
            ensure!(
                (1..=63).contains(&label.len())
                    && label
                        .bytes()
                        .all(|c| c.is_ascii_alphanumeric() || b"-_".contains(&c)),
                "unsupported domain expression"
            );
            wire.push(label.len() as u8);
            wire.extend(label.as_bytes());
        }
    }
    wire.push(0);
    ensure!(wire.len() <= 255, "domain too long");
    Ok((exact, wire))
}
fn unsigned_numbers<T: std::str::FromStr>(args: &[&str]) -> Result<Vec<T>>
where
    T::Err: std::error::Error + Send + Sync + 'static,
{
    ensure!(
        !args.iter().any(|s| s.starts_with('+')),
        "invalid unsigned number"
    );
    Ok(args.iter().map(|s| s.parse()).collect::<Result<_, _>>()?)
}

// Sequence names and arguments are separated by the first ASCII
// space. Most plugins then split their own arguments on any whitespace.
fn rule_parts(text: &str) -> (&str, &str) {
    let text = text.trim();
    let (name, args) = text.split_once(' ').unwrap_or((text, ""));
    (name, args.trim())
}

pub(crate) fn matcher_parts(text: &str) -> (bool, &str, &str) {
    let text = text.trim();
    let inverted = text.strip_prefix('!');
    let (name, args) = rule_parts(inverted.unwrap_or(text));
    (inverted.is_some(), name, args)
}

fn condition(s: &str, sets: &Sets, registry: &crate::reload::Registry) -> Result<(bool, Test)> {
    let (inv, kind, args) = matcher_parts(s);
    let words: Vec<_> = std::iter::once(kind)
        .chain(args.split_whitespace())
        .collect();
    let test = match words.as_slice() {
        [tag, ..] if tag.starts_with('$') => Test::Rate(
            registry
                .limiters
                .get(tag[1..].trim())
                .context("unknown named matcher")?
                .clone(),
        ),
        ["has_resp", ..] => Test::HasResponse,
        ["has_wanted_ans", ..] => Test::HasWantedAnswer,
        ["_true", ..] => Test::Constant(true),
        ["_false", ..] => Test::Constant(false),
        ["string_exp", source, op, args @ ..] => Test::StringExp(Box::new(
            crate::string_exp::Expression::new(source, op, args)?,
        )),
        ["random", text] => {
            let p = decode::parse_float(text)?;
            // Both rand implementations produce a value in [0, 1).
            if p.is_nan() || p <= 0.0 {
                Test::Constant(false)
            } else if p >= 1.0 {
                Test::Constant(true)
            } else {
                Test::Random(p)
            }
        }
        ["env", key] => Test::Constant(std::env::var_os(key).is_some()),
        ["env", key, value] => Test::Constant(std::env::var(key).as_deref() == Ok(*value)),
        ["qtype", v @ ..] => Test::Type(Codes::parse(v)?),
        ["qclass", v @ ..] => Test::Class(Codes::parse(v)?),
        ["rcode", v @ ..] => Test::Rcode(Codes::parse(v)?),
        ["mark", v @ ..] => Test::Mark(unsigned_numbers(v)?.into()),
        ["qname", v @ ..] => {
            // Keep the direct wire comparison for a few simple literals.
            if v.len() <= 4
                && let Ok(literals) = v.iter().map(|s| domain(s)).collect::<Result<_>>()
            {
                Test::Names(literals)
            } else {
                Test::Domains(sets.domains(v)?)
            }
        }
        ["cname", v @ ..] => Test::Cname(sets.domains(v)?),
        ["client_ip", v @ ..] => Test::Client(sets.ips(v)?),
        ["resp_ip", v @ ..] => Test::Response(sets.ips(v)?),
        ["ptr_ip", v @ ..] => Test::Ptr(sets.ips(v)?),
        _ => bail!("unsupported matcher"),
    };
    Ok((inv, test))
}

fn step(
    s: Step,
    sequence: &Arc<str>,
    index: usize,
    plugins: &HashMap<String, Action>,
    sets: &Sets,
    registry: &mut crate::reload::Registry,
    check: bool,
) -> Result<Rule> {
    let terms = match s.matches {
        None => vec![],
        Some(Conditions::One(t)) => vec![t],
        Some(Conditions::Many(v)) => v,
    };
    let tests = terms
        .iter()
        .map(|x| condition(x, sets, registry))
        .collect::<Result<_>>()?;
    let (kind, args) = rule_parts(&s.exec);
    let mut words = vec![kind];
    if matches!(kind, "jump" | "goto") {
        // The complete argument is the target, including internal spaces.
        words.push(args);
    } else {
        words.extend(args.split_whitespace());
    }
    let action = match words.as_slice() {
        [tag, args @ ..] if tag.starts_with('$') => {
            match plugins
                .get(tag[1..].trim())
                .context("unknown executable tag")?
            {
                Action::Forward(up) => Action::Forward(Arc::new(up.select(args)?)),
                // Only forward implements QuickConfigureExec in main.
                action => action.clone(),
            }
        }
        ["metrics_collector", ..] => Action::Metrics(Arc::new(crate::metrics::Sequence::new(
            &registry.metrics,
            args,
        )?)),
        [kind @ ("ipset" | "nftset"), args @ ..] => {
            Action::Netfilter(Arc::new(crate::netfilter::Sets::parse(kind, args)?))
        }
        ["query_trace"] => Action::Trace,
        [kind @ ("query_summary" | "debug_print"), ..] => {
            let title = args;
            match *kind {
                "query_summary" => Action::Summary(Arc::from(if title.is_empty() {
                    "query summary"
                } else {
                    title
                })),
                _ => Action::Debug(Arc::from(if title.is_empty() {
                    "debug print"
                } else {
                    title
                })),
            }
        }
        ["sleep", ms] => {
            Action::Sleep(plugin_delay(ms.parse::<isize>()? as i64).unwrap_or_default())
        }
        ["forward_edns0opt", args @ ..] => {
            let mut codes = unsigned_numbers(args)?;
            codes.sort_unstable();
            codes.dedup();
            Action::Edns(Arc::new(crate::edns::Rule::Codes(codes)))
        }
        ["ecs", args @ ..] => Action::Edns(Arc::new(crate::edns::Rule::Subnet(
            crate::edns::Handler::legacy(args)?,
        ))),
        ["prefer_ipv4", ..] => Action::Prefer(Arc::new(crate::selector::Selector::new(1))),
        ["prefer_ipv6", ..] => Action::Prefer(Arc::new(crate::selector::Selector::new(28))),
        ["accept", ..] => Action::Accept,
        ["return", ..] => Action::Return,
        ["drop_resp", ..] => Action::DropResponse,
        ["no_cache", ..] => Action::NoCache,
        [op @ ("cache_read" | "cache_write"), target] => {
            let name = target.strip_prefix('$').unwrap_or(target).trim();
            let Some(Action::Cache(cache, _)) = plugins.get(name) else {
                bail!("unknown cache {name}");
            };
            let mode = if *op == "cache_read" {
                CacheMode::ReadOnly
            } else {
                CacheMode::WriteOnly
            };
            Action::Cache(cache.clone(), mode)
        }
        ["mark", v @ ..] => Action::Mark(unsigned_numbers(v)?.into()),
        ["ttl", v] => Action::Ttl(Ttl::parse(v)?),
        [op @ ("jump" | "goto"), tag] => {
            let Some(Action::Call(chain)) = plugins.get(*tag) else {
                bail!("unknown sequence {tag}");
            };
            if *op == "jump" {
                Action::Jump(chain.clone())
            } else {
                Action::Goto(chain.clone())
            }
        }
        ["reject"] => Action::Reject(5),
        ["reject", code] => {
            let c = u16::try_from(code.parse::<isize>()?)?;
            ensure!(c <= 4095, "invalid reject rcode");
            Action::Reject(c)
        }
        ["black_hole", ips @ ..] => {
            Action::Local(ips.iter().map(|v| v.parse()).collect::<Result<_, _>>()?)
        }
        ["cache", args @ ..] if args.len() <= 1 => {
            let size = args
                .first()
                .map(|v| v.parse::<isize>())
                .transpose()?
                .unwrap_or(0) as i64;
            Action::Cache(
                Arc::new(Cache::new(cache::Options::with_size(size))?),
                CacheMode::ReadWrite,
            )
        }
        ["forward", ups @ ..] => Action::Forward(Arc::new(Forward::inline(ups, check)?)),
        _ => bail!("unsupported sequence action"),
    };
    if let Some(status) = &mut registry.status {
        status.rule(sequence, &words, &terms);
    }
    let label = Arc::new(crate::logging::query::Label {
        sequence: sequence.clone(),
        index,
        exec: match kind.strip_prefix('$') {
            Some(tag) => format!("${}", tag.trim()),
            None => kind.to_owned(),
        },
        logger: format!("{sequence}.r{index}"),
    });
    Ok(Rule {
        chain_logs: false,
        label,
        tests,
        action,
    })
}

pub struct Plan {
    pub startup: Vec<crate::logging::Startup>,
    pub logger: Arc<crate::logging::Logger>,
    pub snapshots: Vec<Arc<Cache>>,
    pub servers: Vec<Arc<Listener>>,
    pub registry: crate::reload::Registry,
    pub api: crate::reload::Api,
    pub api_log_addr: Option<String>,
}

fn includes<'de, D: serde::Deserializer<'de>>(de: D) -> std::result::Result<Vec<String>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Paths {
        List(Vec<Option<String>>),
        Text(String),
    }
    Ok(match Paths::deserialize(de)? {
        // A null element becomes the zero value of a Go string. Unlike
        // an empty scalar, an empty element requests default discovery.
        Paths::List(v) => v.into_iter().map(Option::unwrap_or_default).collect(),
        Paths::Text(s) if s.is_empty() => vec![],
        Paths::Text(s) => s.split(',').map(str::to_owned).collect(),
    })
}

// Go assigns the zero value of string to a null list element. Keep
// every element in place: list length can determine how it is validated.
pub(crate) fn strings_with_nulls<'de, D: serde::Deserializer<'de>>(
    de: D,
) -> Result<Vec<String>, D::Error> {
    Ok(Vec::<Option<String>>::deserialize(de)?
        .into_iter()
        .map(Option::unwrap_or_default)
        .collect())
}

pub fn string_list<'de, D: serde::Deserializer<'de>>(
    de: D,
) -> std::result::Result<Vec<String>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Values {
        List(Vec<String>),
        One(String),
    }
    Ok(match Values::deserialize(de)? {
        Values::List(v) => v,
        Values::One(s) => vec![s],
    })
}

fn default_args() -> Value {
    Value::Mapping(Default::default())
}

// Includes resolve against the process working directory, just like rule
// files. Only the root file supplies the server-wide log and API options.
fn expand(
    cfg: &mut Config,
    depth: usize,
    plugins: &mut Vec<Plugin>,
    startup: &mut Vec<crate::logging::Startup>,
    tags: &mut HashSet<String>,
    sensitive: &mut bool,
) -> Result<()> {
    ensure!(depth <= 8, "maximum include depth reached");
    for requested in &cfg.include {
        let path = crate::cli::config_path(requested);
        *sensitive |= crate::cli::is_dotenv(path);
        let mut child = decode::decode(crate::cli::read(path)?)?;
        let file = if requested.is_empty() {
            std::env::current_dir()?
                .join(path)
                .to_string_lossy()
                .into_owned()
        } else {
            requested.clone()
        };
        startup.push(crate::logging::Startup::Include(file));
        expand(&mut child, depth + 1, plugins, startup, tags, sensitive)
            .with_context(|| format!("include {path}"))?;
    }
    for mut plugin in cfg.plugins.drain(..) {
        if plugin.tag.is_empty() {
            // Preserve the spelling and numbering used by coremain.newPlugin.
            plugin.tag = format!("anonymouse_{}_{}", plugin.kind, tags.len());
        }
        ensure!(
            tags.insert(plugin.tag.clone()),
            "duplicate plugin tag {}",
            plugin.tag
        );
        startup.push(crate::logging::Startup::Plugin {
            tag: plugin.tag.clone(),
            kind: plugin.kind.clone(),
        });
        plugins.push(plugin);
    }
    Ok(())
}

pub fn load(path: &str, check: bool) -> Result<Plan> {
    // An expanded value may become a plugin argument or a path. Keep
    // downstream errors from echoing it, including across nested includes.
    let mut sensitive = crate::cli::is_dotenv(path);
    let raw = crate::cli::read(path)?;
    let result = decode::decode(raw).and_then(|cfg| build(cfg, &mut sensitive, check));
    if sensitive {
        result.map_err(|_| anyhow::anyhow!("invalid configuration containing dotenv data"))
    } else {
        result
    }
}

#[cfg(test)]
pub fn compile(yaml: &str) -> Result<Plan> {
    build(decode::decode(crate::cli::yaml(yaml)?)?, &mut false, false)
}

fn build(mut cfg: Config, sensitive: &mut bool, check: bool) -> Result<Plan> {
    let mut ordered = Vec::new();
    let mut startup = Vec::new();
    expand(
        &mut cfg,
        0,
        &mut ordered,
        &mut startup,
        &mut HashSet::from(["_sleep_500ms".to_owned()]),
        sensitive,
    )?;
    let mut snapshots = Vec::new();
    let mut paths = HashSet::new();
    let mut registry = if check {
        crate::reload::Registry::offline(&cfg.api)
    } else {
        crate::reload::Registry::new(&cfg.api)?
    };
    let logger = Arc::new(cfg.log.prepare()?);
    let mut plugins = HashMap::from([(
        "_sleep_500ms".to_owned(),
        Action::Sleep(Duration::from_millis(500)),
    )]);
    let mut sets = Sets::new(check);
    let mut servers = Vec::new();
    let mut needs_sni = false;
    let mut addresses = HashSet::new();
    for plugin in ordered {
        let Plugin { tag, kind, args } = plugin;
        if let Some(status) = &mut registry.status {
            status.plugin(&tag, &kind);
        }
        let resolve = |tag: &str| -> Result<_> {
            Ok(match plugins.get(tag).context("unknown entry tag")? {
                Action::Call(rules) => rules.clone(),
                a => Arc::new(vec![Rule {
                    chain_logs: a.logs_queries(),
                    label: Arc::new(crate::logging::query::Label {
                        sequence: Arc::from(""),
                        index: 0,
                        exec: format!("${tag}"),
                        logger: tag.to_owned(),
                    }),
                    tests: vec![],
                    action: a.clone(),
                }]),
            })
        };
        let action = match kind.as_str() {
            "rate_limiter" => {
                let limit = crate::limiter::Limiter::new(from_value(args)?)?;
                registry.limiters.insert(tag, Arc::new(limit));
                continue;
            }
            "domain_set" => {
                let opts: crate::sets::DomainOptions = from_value(args)?;
                if let Some(status) = &mut registry.status {
                    status.domains(&tag, &opts.exps, &opts.geosite);
                }
                sets.add_domains(tag, opts, &mut registry)?;
                continue;
            }
            "ip_set" => {
                sets.add_ips(tag, from_value(args)?, &mut registry)?;
                continue;
            }
            "arbitrary" => Action::Arbitrary(Arc::new(crate::zone::Zone::new(from_value(args)?)?)),
            "hosts" => Action::Hosts(Arc::new(crate::hosts::Hosts::new(from_value(args)?)?)),
            "sleep" => Action::Sleep(
                plugin_delay(from_value::<Sleep>(args)?.duration as i64).unwrap_or_default(),
            ),
            "redirect" => {
                Action::Redirect(Arc::new(crate::redirect::Redirect::new(from_value(args)?)?))
            }
            "reverse_lookup" => {
                let reverse = Arc::new(crate::reverse::Reverse::new(from_value(args)?)?);
                registry.reverse.insert(tag.clone(), reverse.clone());
                Action::Reverse(reverse)
            }
            "cache" => {
                let mut cache = Cache::new(from_value(args)?)?;
                if cfg.api.enabled() {
                    cache.stats = Some(crate::metrics::CacheStats::new(
                        &registry.metrics,
                        &tag,
                        cache.prefetch_enabled(),
                    )?);
                }
                let cache = Arc::new(cache);
                if let Some(path) = cache.path() {
                    ensure!(paths.insert(path.to_owned()), "duplicate cache dump path");
                    snapshots.push(cache.clone());
                }
                registry.caches.insert(tag.clone(), cache.clone());
                Action::Cache(cache, CacheMode::ReadWrite)
            }
            "forward" => Action::Forward(Arc::new(Forward::new(
                from_value(args)?,
                Some(&logger),
                cfg.api.enabled().then_some((
                    &registry.metrics,
                    tag.as_str(),
                    registry.status.is_some(),
                )),
                check,
            )?)),
            "ecs_handler" => Action::Edns(Arc::new(crate::edns::Rule::Subnet(
                crate::edns::Handler::new(from_value(args)?)?,
            ))),
            "fallback" => {
                let f: FallbackOptions = from_value(args)?;
                let fallback = Fallback {
                    primary: resolve(&f.primary)?,
                    secondary: resolve(&f.secondary)?,
                    threshold: plugin_delay(f.threshold).unwrap_or(Duration::from_millis(500)),
                    always_standby: f.always_standby,
                };
                if let Some(status) = &mut registry.status {
                    status.fallback(&tag, &f.primary, &f.secondary, &fallback);
                }
                Action::Fallback(Arc::new(fallback))
            }
            "cname_follow" => {
                let opts: crate::cname::Options = from_value(args)?;
                let exec = resolve(&opts.exec)?;
                Action::CnameFollow(Arc::new(crate::cname::Follow::new(opts, exec)?))
            }
            "sequence" => {
                let steps: Vec<Step> = from_value(args)?;
                let sequence = Arc::<str>::from(tag.as_str());
                let mut rules = steps
                    .into_iter()
                    .enumerate()
                    .map(|(i, s)| step(s, &sequence, i, &plugins, &sets, &mut registry, check))
                    .collect::<Result<Vec<_>>>()?;
                let chain_logs = rules.iter().any(|rule| rule.action.logs_queries());
                for rule in &mut rules {
                    rule.chain_logs = chain_logs;
                    if let Action::Cache(cache, CacheMode::ReadWrite) = &rule.action
                        && rule.label.exec == "cache"
                    {
                        registry.inline_caches.push(cache.clone());
                    }
                    if let Action::Prefer(selector) = &rule.action {
                        registry.selectors.push(selector.clone());
                    }
                }
                needs_sni |= rules
                    .iter()
                    .flat_map(|r| &r.tests)
                    .any(|(_, t)| matches!(t, Test::StringExp(e) if e.needs_sni()));
                Action::Call(Arc::new(rules))
            }
            "udp_server" | "tcp_server" | "http_server" | "quic_server" => {
                let is_http = kind == "http_server";
                // Check key presence before Option turns explicit null into
                // None. Go rejects fields outside the listener's own schema.
                if let Some(fields) = args.as_mapping() {
                    if is_http {
                        ensure!(
                            !fields.contains_key("entry"),
                            "http_server does not support entry"
                        );
                    } else {
                        ensure!(
                            !fields.contains_key("entries")
                                && !fields.contains_key("src_ip_header"),
                            "HTTP options require http_server"
                        );
                    }
                    if kind == "udp_server" {
                        ensure!(
                            !["idle_timeout", "cert", "key"]
                                .iter()
                                .any(|k| fields.contains_key(*k)),
                            "TCP options on udp_server"
                        );
                    }
                }
                let s: Server = from_value(args)?;
                let quic = if kind == "quic_server" {
                    Some(crate::quic::Server::new(
                        idle_timeout(s.idle_timeout.unwrap_or_default(), 30),
                        s.cert.as_deref().unwrap_or_default(),
                        s.key.as_deref().unwrap_or_default(),
                        needs_sni,
                    )?)
                } else {
                    None
                };
                let tcp = if quic.is_some() {
                    None
                } else if kind != "udp_server" {
                    Some(crate::tcp::Options::new(
                        s.idle_timeout.unwrap_or_default(),
                        s.cert.as_deref().unwrap_or_default(),
                        s.key.as_deref().unwrap_or_default(),
                        is_http,
                    )?)
                } else {
                    None
                };
                let listen = match s.listen.as_str() {
                    "" if is_http || quic.is_some() => ":0",
                    "" => "127.0.0.1:53",
                    value => value,
                };
                let addr = Address::parse(listen, tcp.is_some())?;
                ensure!(
                    addr.ephemeral() || addresses.insert((tcp.is_some(), addr.clone())),
                    "duplicate listener"
                );
                let mut bindings = Vec::new();
                if registry.status.is_some() {
                    if let Some(target) = &s.entry {
                        bindings.push((target.clone(), String::new()));
                    }
                    for e in s.entries.iter().flatten() {
                        bindings.push((e.exec.clone(), e.path.clone()));
                    }
                }
                let (entry, http) = if is_http {
                    let routes = crate::http::Routes::new(
                        s.entries.unwrap_or_default(),
                        s.src_ip_header.as_deref().unwrap_or_default(),
                        resolve,
                    )?;
                    (Arc::new(Vec::new()), Some(routes))
                } else {
                    (resolve(&s.entry.context("missing entry")?)?, None)
                };
                let max = if s.max_concurrent == 0 {
                    4096
                } else {
                    s.max_concurrent
                };
                ensure!(max <= Semaphore::MAX_PERMITS, "max_concurrent too large");
                let listener = Arc::new(Listener {
                    addr,
                    tcp,
                    quic,
                    entry,
                    permits: Semaphore::new(max),
                    tag,
                    logger: logger.clone(),
                    needs_sni,
                    http,
                });
                if let Some(status) = &mut registry.status {
                    for (target, path) in bindings {
                        status.entry(&listener, &target, &path, resolve(&target)?);
                    }
                }
                servers.push(listener);
                continue;
            }
            _ => bail!("unsupported plugin {kind}"),
        };
        if let Some(status) = &mut registry.status
            && let Action::Forward(f) = &action
        {
            status.forward(&tag, f.clone());
        }
        plugins.insert(tag, action);
    }

    // Do not log paths or plugin names obtained from environment variables.
    if *sensitive {
        startup.clear();
    }
    registry.validate_mounts()?;
    Ok(Plan {
        startup,
        logger,
        snapshots,
        servers,
        registry,
        // Keep the configured spelling for the lifecycle log. If any
        // dotenv source was expanded, report only the bound endpoint.
        api_log_addr: (!*sensitive && cfg.api.enabled()).then(|| cfg.api.http.clone()),
        api: cfg.api,
    })
}
