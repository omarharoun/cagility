//! Port of internal/compat: component/version -> group support matrix.
use serde::{Deserialize, Serialize};
use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::sync::OnceLock;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    Supported,
    Unsupported,
    Unknown,
}

impl Status {
    pub fn as_str(self) -> &'static str {
        match self {
            Status::Supported => "supported",
            Status::Unsupported => "unsupported",
            Status::Unknown => "unknown",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CheckResult {
    pub component: String,
    pub version: String,
    pub group: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub constraint: String,
    pub status: Status,
    pub reason: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CompatFile {
    components: BTreeMap<String, ComponentEntry>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ComponentEntry {
    #[serde(default)]
    groups: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Version {
    pub major: u64,
    pub minor: u64,
    pub patch: u64,
    pub pre: String,
}

impl std::fmt::Display for Version {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)?;
        if !self.pre.is_empty() {
            write!(f, "-{}", self.pre)?;
        }
        Ok(())
    }
}

fn strict_uint(s: &str) -> Result<u64, String> {
    if s.is_empty() {
        return Err("empty numeric component".into());
    }
    if !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("non-digit character in {s:?}"));
    }
    s.parse().map_err(|e| format!("{e}"))
}

fn split_inline_pre(s: &str) -> Result<(u64, String), String> {
    if s.is_empty() {
        return Err("empty numeric component".into());
    }
    let idx = s.bytes().take_while(|b| b.is_ascii_digit()).count();
    if idx == 0 {
        return Err(format!("missing numeric prefix in {s:?}"));
    }
    let num: u64 = s[..idx].parse().map_err(|e| format!("{e}"))?;
    if idx == s.len() {
        return Ok((num, String::new()));
    }
    let suffix = &s[idx..];
    let lower = suffix.to_lowercase();
    if !lower.starts_with("alpha") && !lower.starts_with("beta") && !lower.starts_with("rc") {
        return Err(format!("unexpected suffix {suffix:?} in {s:?}"));
    }
    Ok((num, suffix.to_string()))
}

pub fn parse_version(raw: &str) -> Result<Version, String> {
    let mut s = raw.trim();
    if s.is_empty() {
        return Err("empty version".into());
    }
    if let Some(idx) = s.find('+') {
        s = &s[..idx];
        if s.is_empty() {
            return Err(format!("invalid version {raw:?}"));
        }
    }
    let b = s.as_bytes();
    if b.len() > 2 && s[..2].eq_ignore_ascii_case("go") && b[2].is_ascii_digit() {
        s = &s[2..];
    } else if b.len() > 1 && (b[0] == b'v' || b[0] == b'V') && b[1].is_ascii_digit() {
        s = &s[1..];
    }
    let mut pre = String::new();
    if let Some(idx) = s.find('-') {
        pre = s[idx + 1..].to_string();
        s = &s[..idx];
        if pre.is_empty() || s.is_empty() {
            return Err(format!("invalid prerelease in version {raw:?}"));
        }
    }
    let parts: Vec<&str> = s.split('.').collect();
    if parts.len() < 2 || parts.len() > 3 {
        return Err(format!("version {raw:?} must have major.minor[.patch]"));
    }
    let major = strict_uint(parts[0]).map_err(|e| format!("invalid major version in {raw:?}: {e}"))?;
    let (minor, patch);
    let mut take_pre = |inline: String| -> Result<(), String> {
        if !inline.is_empty() {
            if !pre.is_empty() {
                return Err(format!("invalid version {raw:?}"));
            }
            pre = inline;
        }
        Ok(())
    };
    if parts.len() == 2 {
        let (m, inline) = split_inline_pre(parts[1]).map_err(|e| format!("invalid minor version in {raw:?}: {e}"))?;
        take_pre(inline)?;
        minor = m;
        patch = 0;
    } else {
        minor = strict_uint(parts[1]).map_err(|e| format!("invalid minor version in {raw:?}: {e}"))?;
        let (p, inline) = split_inline_pre(parts[2]).map_err(|e| format!("invalid patch version in {raw:?}: {e}"))?;
        take_pre(inline)?;
        patch = p;
    }
    Ok(Version { major, minor, patch, pre })
}

fn compare_pre(a: &str, b: &str) -> Ordering {
    let ap: Vec<&str> = a.split('.').collect();
    let bp: Vec<&str> = b.split('.').collect();
    for (x, y) in ap.iter().zip(bp.iter()) {
        if x == y {
            continue;
        }
        return match (strict_uint(x), strict_uint(y)) {
            (Ok(i), Ok(j)) => i.cmp(&j),
            (Ok(_), Err(_)) => Ordering::Less,
            (Err(_), Ok(_)) => Ordering::Greater,
            _ => x.cmp(y),
        };
    }
    ap.len().cmp(&bp.len())
}

pub fn compare(a: &Version, b: &Version) -> Ordering {
    (a.major, a.minor, a.patch).cmp(&(b.major, b.minor, b.patch)).then_with(|| {
        match (a.pre.is_empty(), b.pre.is_empty()) {
            _ if a.pre == b.pre => Ordering::Equal,
            (true, _) => Ordering::Greater,
            (_, true) => Ordering::Less,
            _ => compare_pre(&a.pre, &b.pre),
        }
    })
}

#[derive(Debug, Clone)]
struct Constraint {
    raw: String,
    clauses: Vec<(&'static str, Version)>,
}

const OPS: [&str; 6] = [">=", "<=", "!=", ">", "<", "="];

fn parse_constraint(raw: &str) -> Result<Constraint, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("empty version constraint".into());
    }
    let mut clauses = Vec::new();
    for p in trimmed.split(',') {
        let token = p.trim();
        if token.is_empty() {
            return Err(format!("empty clause in constraint {raw:?}"));
        }
        let (op, rest) = OPS
            .iter()
            .find_map(|op| token.strip_prefix(op).map(|r| (*op, r.trim())))
            .unwrap_or(("=", token));
        let ver = parse_version(rest).map_err(|e| format!("invalid constraint {raw:?}: {e}"))?;
        clauses.push((op, ver));
    }
    Ok(Constraint { raw: trimmed.to_string(), clauses })
}

impl Constraint {
    fn matches(&self, v: &Version) -> bool {
        self.clauses.iter().all(|(op, cv)| {
            let c = compare(v, cv);
            match *op {
                ">=" => c != Ordering::Less,
                "<=" => c != Ordering::Greater,
                ">" => c == Ordering::Greater,
                "<" => c == Ordering::Less,
                "!=" => c != Ordering::Equal,
                _ => c == Ordering::Equal,
            }
        })
    }
}

pub struct Registry {
    // component -> lower(group) -> (canonical group, constraint)
    components: BTreeMap<String, BTreeMap<String, (String, Constraint)>>,
}

impl Registry {
    pub fn load(data: &str) -> Result<Self, String> {
        let file: CompatFile = serde_yaml_ng::from_str(data).map_err(|e| format!("parse compat registry: {e}"))?;
        if file.components.is_empty() {
            return Err("compat registry contains no components".into());
        }
        let mut components = BTreeMap::new();
        for (name, entry) in file.components {
            let key = name.trim().to_lowercase();
            if key.is_empty() {
                return Err("compat registry contains empty component name".into());
            }
            if components.contains_key(&key) {
                return Err(format!("duplicate component {name:?} in compat registry"));
            }
            if entry.groups.is_empty() {
                return Err(format!("component {name:?} has no group constraints"));
            }
            let mut gm = BTreeMap::new();
            for (group, raw) in entry.groups {
                let g = group.trim().to_string();
                if g.is_empty() {
                    return Err(format!("component {name:?} contains empty group name"));
                }
                if gm.contains_key(&g.to_lowercase()) {
                    return Err(format!("component {name:?} contains duplicate group {group:?}"));
                }
                let c = parse_constraint(&raw).map_err(|e| format!("component {name:?} group {group:?}: {e}"))?;
                gm.insert(g.to_lowercase(), (g, c));
            }
            components.insert(key, gm);
        }
        Ok(Registry { components })
    }

    pub fn check(&self, component: &str, version: &str, group: &str) -> CheckResult {
        let comp = component.trim();
        let ver = version.trim().to_string();
        let grp = group.trim();
        let key = comp.to_lowercase();
        let mut res = CheckResult {
            component: key.clone(),
            version: ver.clone(),
            group: grp.to_string(),
            constraint: String::new(),
            status: Status::Unknown,
            reason: String::new(),
        };
        let Some(gm) = self.components.get(&key) else {
            res.reason = format!("unknown component {comp:?}");
            return res;
        };
        let Some((canon, c)) = gm.get(&grp.to_lowercase()) else {
            res.reason = format!("unknown key-exchange group {grp:?} for component {key}");
            return res;
        };
        res.group = canon.clone();
        res.constraint = c.raw.clone();
        match parse_version(&ver) {
            Err(_) => res.reason = format!("unrecognized version {ver:?} for component {key}"),
            Ok(v) if c.matches(&v) => {
                res.status = Status::Supported;
                res.reason = format!("{key} {v} satisfies {} for {canon}", c.raw);
            }
            Ok(v) => {
                res.status = Status::Unsupported;
                res.reason = format!("{key} {v} does not satisfy {} for {canon}", c.raw);
            }
        }
        res
    }
}

pub fn default_registry() -> &'static Registry {
    static REG: OnceLock<Registry> = OnceLock::new();
    REG.get_or_init(|| Registry::load(include_str!("data/compat.yaml")).expect("embedded compat.yaml"))
}

pub fn check(component: &str, version: &str, group: &str) -> CheckResult {
    default_registry().check(component, version, group)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn versions() {
        assert_eq!(parse_version("go1.24.1").unwrap().to_string(), "1.24.1");
        assert_eq!(parse_version("v3.5").unwrap().to_string(), "3.5.0");
        assert_eq!(parse_version("1.0.2rc1").unwrap().pre, "rc1");
        assert_eq!(check("openssl", "3.5.0", "x25519mlkem768").status, Status::Supported);
        assert_eq!(check("openssl", "3.4.1", "X25519MLKEM768").status, Status::Unsupported);
        assert_eq!(check("openssl", "", "X25519MLKEM768").status, Status::Unknown);
    }
}
