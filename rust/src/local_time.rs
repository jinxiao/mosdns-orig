//! Match Go's Unix time.Local for configuration and log timestamps.
//! Read TZ once. In particular, TZ denotes a zone name or file, not a
//! POSIX transition rule to interpret when there is no matching zone.
use jiff::tz::TimeZone;
use std::{env, sync::LazyLock};

pub(crate) fn zone() -> &'static TimeZone {
    static LOCAL: LazyLock<TimeZone> = LazyLock::new(|| load().unwrap_or(TimeZone::UTC));
    &LOCAL
}

fn load() -> Option<TimeZone> {
    let tz = match env::var("TZ") {
        Err(env::VarError::NotPresent) => return TimeZone::try_system().ok(),
        Err(env::VarError::NotUnicode(_)) => return None,
        Ok(tz) => tz,
    };
    let name = tz.strip_prefix(':').unwrap_or(&tz);
    if name.is_empty() || name == "UTC" {
        return Some(TimeZone::UTC);
    }
    if name.starts_with('/') {
        return TimeZone::try_system().ok();
    }
    if let Ok(zone) = TimeZone::get(name)
        && zone.iana_name() == Some(name)
    {
        return Some(zone);
    }
    // Some Linux packages ship the IANA link records but omit backward
    // compatibility symlinks (e.g. US/Eastern) from the zoneinfo tree.
    let data = std::fs::read_to_string("/usr/share/zoneinfo/tzdata.zi").ok()?;
    data.lines().find_map(|line| {
        let mut fields = line.split_ascii_whitespace();
        if !matches!(fields.next()?, "L" | "Link") {
            return None;
        }
        let target = fields.next()?;
        if fields.next()? == name {
            TimeZone::get(target).ok()
        } else {
            None
        }
    })
}
