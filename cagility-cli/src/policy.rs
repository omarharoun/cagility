//! Port of internal/policy: schema, loader and deterministic evaluator.
use crate::groups::{self, Group};
use crate::model::*;
use chrono::{DateTime, NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};

pub const API_VERSION: &str = "cagility.io/v1alpha1";
pub const KIND: &str = "Policy";
pub const PASSING_HYBRID_REASON: &str = "server selects hybrid for PQ-capable clients";

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Policy {
    #[serde(default)]
    pub api_version: String,
    #[serde(default)]
    pub kind: String,
    #[serde(default)]
    pub metadata: Metadata,
    #[serde(default)]
    pub spec: Spec,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Metadata {
    #[serde(default)]
    pub name: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Spec {
    #[serde(default)]
    pub selector: Selector,
    #[serde(default)]
    pub rules: Vec<Rule>,
    #[serde(default)]
    pub waivers: Vec<Waiver>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Selector {
    #[serde(default)]
    pub namespaces: Vec<String>,
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub require: Requirement,
    #[serde(default)]
    pub severity: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Requirement {
    #[serde(default)]
    pub key_exchange: String,
    #[serde(default)]
    pub tls_min_version: String,
    #[serde(default)]
    pub allowed_groups: Option<Vec<String>>,
    #[serde(default)]
    pub denied_groups: Option<Vec<String>>,
    /// Not in Go v0.5.0: a cagility profile name, or the path of a cagility `policy.toml`
    /// (relative to the working directory). Expanded at load time into the conditions above.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub profile: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Waiver {
    #[serde(default)]
    pub rule: String,
    #[serde(default)]
    pub target: String,
    #[serde(default)]
    pub reason: String,
    #[serde(default)]
    pub expires: String,
}

pub fn load_file(path: &str) -> Result<Vec<Policy>, String> {
    let data = std::fs::read_to_string(path).map_err(|e| format!("read policy file {path}: {e}"))?;
    load(&data).map_err(|e| format!("load policy file {path}: {e}"))
}

pub fn load(data: &str) -> Result<Vec<Policy>, String> {
    let mut out = Vec::new();
    for (i, doc) in serde_yaml_ng::Deserializer::from_str(data).enumerate() {
        let idx = i + 1;
        let v = serde_yaml_ng::Value::deserialize(doc).map_err(|e| format!("decode policy YAML document {idx}: {e}"))?;
        if v.is_null() {
            continue;
        }
        let mut p: Policy = serde_yaml_ng::from_value(v).map_err(|e| format!("parse policy document {idx}: {e}"))?;
        for r in &mut p.spec.rules {
            expand_profile(&mut r.require).map_err(|e| format!("validate policy document {idx}: rule {:?}: {e}", r.id))?;
        }
        validate(&p).map_err(|e| format!("validate policy document {idx}: {e}"))?;
        out.push(p);
    }
    if out.is_empty() {
        return Err("no policy documents found".into());
    }
    let mut seen = HashSet::new();
    for p in &out {
        if !seen.insert(p.metadata.name.clone()) {
            return Err(format!("duplicate policy metadata.name {:?}", p.metadata.name));
        }
    }
    Ok(out)
}

pub fn validate(p: &Policy) -> Result<(), String> {
    if p.api_version.trim().is_empty() {
        return Err("apiVersion is required".into());
    }
    if p.api_version != API_VERSION {
        return Err(format!("unsupported apiVersion {:?} (expected {API_VERSION:?})", p.api_version));
    }
    if p.kind.trim().is_empty() {
        return Err("kind is required".into());
    }
    if p.kind != KIND {
        return Err(format!("unsupported kind {:?} (expected {KIND:?})", p.kind));
    }
    if p.metadata.name.trim().is_empty() {
        return Err("metadata.name is required".into());
    }
    for (i, ns) in p.spec.selector.namespaces.iter().enumerate() {
        if ns.trim().is_empty() {
            return Err(format!("spec.selector.namespaces[{i}] must not be empty"));
        }
    }
    if p.spec.selector.labels.keys().any(|k| k.trim().is_empty()) {
        return Err("spec.selector.labels key must not be empty".into());
    }
    if p.spec.rules.is_empty() {
        return Err("spec.rules must contain at least one rule".into());
    }
    let mut seen = HashSet::new();
    for (i, r) in p.spec.rules.iter().enumerate() {
        if r.id.trim().is_empty() {
            return Err(format!("spec.rules[{i}].id is required"));
        }
        if !seen.insert(&r.id) {
            return Err(format!("duplicate rule id {:?} in policy {:?}", r.id, p.metadata.name));
        }
        validate_requirement(&r.require).map_err(|e| format!("rule {:?}: {e}", r.id))?;
    }
    for (i, w) in p.spec.waivers.iter().enumerate() {
        validate_waiver(w).map_err(|e| format!("spec.waivers[{i}]: {e}"))?;
    }
    Ok(())
}

/// Turns `profile:` into the groups, key exchange and TLS floor that profile enforces, so the
/// verify policy checks exactly what services running that profile offer.
fn expand_profile(r: &mut Requirement) -> Result<(), String> {
    let spec = r.profile.trim();
    if spec.is_empty() {
        return Ok(());
    }
    if r.allowed_groups.is_some() || !r.key_exchange.is_empty() || !r.tls_min_version.is_empty() {
        return Err("profile cannot be combined with keyExchange, tlsMinVersion or allowedGroups".into());
    }
    let name = if cagility::PROFILES.contains(&spec) {
        spec.to_string()
    } else {
        let text = std::fs::read_to_string(spec).map_err(|e| format!("profile {spec:?} is not one of {:?} and cannot be read as a cagility policy file: {e}", cagility::PROFILES))?;
        let t: toml::Table = toml::from_str(&text).map_err(|e| format!("parse cagility policy file {spec}: {e}"))?;
        t.get("profile").and_then(|v| v.as_str()).unwrap_or(cagility::DEFAULT_PROFILE).to_string()
    };
    let pol = cagility::Policy::named(&name).map_err(|e| e.to_string())?;
    // Groups the probe never offers (P-384, pure ML-KEM) can't be negotiated in a scan, so
    // leaving them out of the allow-list changes no verdict.
    let known: Vec<Group> = pol.group_codepoints().into_iter().map(groups::lookup).filter(|g| g.1).map(|g| g.0).collect();
    if known.is_empty() {
        return Err(format!("profile {name:?} uses only groups that cagility verify cannot probe"));
    }
    if known[0].hybrid {
        r.key_exchange = "hybrid".into();
    }
    if !pol.protocol_names().contains(&"TLSv1.2") {
        r.tls_min_version = "1.3".into();
    }
    r.allowed_groups = Some(known.into_iter().map(|g| g.name).collect());
    Ok(())
}

fn validate_requirement(r: &Requirement) -> Result<(), String> {
    let nonempty = |v: &Option<Vec<String>>| v.as_ref().is_some_and(|v| !v.is_empty());
    if r.key_exchange.is_empty() && r.tls_min_version.is_empty() && !nonempty(&r.allowed_groups) && !nonempty(&r.denied_groups) {
        return Err("require must specify at least one rule condition".into());
    }
    if !r.key_exchange.is_empty() && r.key_exchange != "hybrid" && r.key_exchange != "classical-allowed" {
        return Err(format!(
            "invalid keyExchange {:?} (expected \"hybrid\" or \"classical-allowed\")",
            r.key_exchange
        ));
    }
    if !r.tls_min_version.is_empty() {
        parse_tls_version(&r.tls_min_version).map_err(|e| format!("invalid tlsMinVersion {:?}: {e}", r.tls_min_version))?;
    }
    for (name, list) in [("allowedGroups", &r.allowed_groups), ("deniedGroups", &r.denied_groups)] {
        if let Some(list) = list {
            if list.is_empty() {
                return Err(format!("{name} must not be empty when specified"));
            }
            for e in list {
                resolve_group_spec(e).map_err(|err| format!("invalid {name} entry {e:?}: {err}"))?;
            }
        }
    }
    Ok(())
}

fn validate_waiver(w: &Waiver) -> Result<(), String> {
    for (v, n) in [(&w.rule, "rule"), (&w.target, "target"), (&w.reason, "reason"), (&w.expires, "expires")] {
        if v.trim().is_empty() {
            return Err(format!("{n} is required"));
        }
    }
    parse_expiry(&w.expires).map_err(|e| format!("invalid expires {:?}: {e}", w.expires))?;
    Ok(())
}

fn parse_expiry(raw: &str) -> Result<NaiveDate, String> {
    let t = raw.trim();
    if t.len() != 10 {
        return Err("expected YYYY-MM-DD format".into());
    }
    NaiveDate::parse_from_str(t, "%Y-%m-%d").map_err(|e| format!("expected YYYY-MM-DD format: {e}"))
}

pub fn parse_tls_version(raw: &str) -> Result<u16, String> {
    match raw.trim() {
        "1.0" => Ok(0x0301),
        "1.1" => Ok(0x0302),
        "1.2" => Ok(0x0303),
        "1.3" => Ok(0x0304),
        _ => Err("unsupported TLS version (expected 1.0, 1.1, 1.2, or 1.3)".into()),
    }
}

pub fn resolve_group_spec(raw: &str) -> Result<Group, String> {
    let t = raw.trim();
    if t.is_empty() {
        return Err("group specification must not be empty".into());
    }
    if let Some(g) = groups::lookup_by_name(t) {
        return Ok(g);
    }
    if let Some(h) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        let v = u16::from_str_radix(h, 16).map_err(|e| format!("invalid hex group codepoint: {e}"))?;
        return Ok(groups::lookup(v).0);
    }
    if !t.is_empty() && t.bytes().all(|b| b.is_ascii_digit()) {
        let v: u16 = t.parse().map_err(|e| format!("invalid decimal group codepoint: {e}"))?;
        return Ok(groups::lookup(v).0);
    }
    Err("unknown TLS key-exchange group".into())
}

impl Selector {
    pub fn matches(&self, t: &Target) -> bool {
        (self.namespaces.is_empty() || self.namespaces.contains(&t.namespace))
            && self.labels.iter().all(|(k, v)| t.labels.get(k) == Some(v))
    }
    pub fn specificity(&self) -> usize {
        self.labels.len() + usize::from(!self.namespaces.is_empty())
    }
}

pub fn select_policy<'a>(policies: &'a [Policy], t: &Target) -> Option<&'a Policy> {
    let mut best: Option<&Policy> = None;
    for p in policies.iter().filter(|p| p.spec.selector.matches(t)) {
        let s = p.spec.selector.specificity();
        best = match best {
            Some(b) if !(s > b.spec.selector.specificity()
                || (s == b.spec.selector.specificity() && p.metadata.name < b.metadata.name)) => Some(b),
            _ => Some(p),
        };
    }
    best
}

pub fn evaluate(policies: &[Policy], obs: &[Observation], now: DateTime<Utc>) -> Result<Vec<Finding>, String> {
    for (i, p) in policies.iter().enumerate() {
        validate(p).map_err(|e| format!("policy {i} ({:?}): {e}", p.metadata.name))?;
    }
    let mut results: Vec<(String, Finding)> = Vec::new();
    for o in obs.iter().filter(|o| o.probe_mode == ProbeMode::PqOffered) {
        let Some(pol) = select_policy(policies, &o.target) else { continue };
        for rule in &pol.spec.rules {
            let (status, reason) = evaluate_rule(o, rule, &pol.spec.waivers, now);
            results.push((
                o.target.canonical_key(),
                Finding {
                    id: compute_finding_id(&o.id, &pol.metadata.name, &rule.id),
                    observation_id: o.id.clone(),
                    policy_id: pol.metadata.name.clone(),
                    rule_id: rule.id.clone(),
                    status,
                    severity: rule.severity.clone(),
                    reason,
                    remediation_ref: String::new(),
                },
            ));
        }
    }
    results.sort_by(|(ka, a), (kb, b)| {
        ka.cmp(kb)
            .then(a.observation_id.cmp(&b.observation_id))
            .then(a.policy_id.cmp(&b.policy_id))
            .then(a.rule_id.cmp(&b.rule_id))
            .then(a.id.cmp(&b.id))
    });
    Ok(results.into_iter().map(|(_, f)| f).collect())
}

fn evaluate_rule(o: &Observation, rule: &Rule, waivers: &[Waiver], now: DateTime<Utc>) -> (FindingStatus, String) {
    if !matches!(o.outcome, Outcome::NegotiatedHybrid | Outcome::NegotiatedClassical) {
        let reason = match o.outcome {
            Outcome::Unreachable => "target is unreachable; cryptographic posture is unknown",
            Outcome::HandshakeFailed => "TLS handshake failed; cryptographic posture is unknown",
            _ => "probe did not determine a TLS key-exchange group; posture is unknown",
        };
        return (FindingStatus::Unknown, reason.into());
    }
    let (status, reason) = evaluate_requirement(o, &rule.require);
    if status != FindingStatus::Fail {
        return (status, reason);
    }
    let today = now.date_naive();
    let mut active: Option<&Waiver> = None;
    let mut expired: Option<String> = None;
    for w in waivers {
        if w.rule != rule.id || !waiver_matches(&o.target, &w.target) {
            continue;
        }
        let Ok(exp) = parse_expiry(&w.expires) else { continue };
        // The expiry day itself is still covered (exclusive end = next midnight UTC).
        if today <= exp {
            active.get_or_insert(w);
        } else {
            expired = Some(w.expires.trim().to_string());
        }
    }
    if let Some(w) = active {
        return (FindingStatus::Waived, format!("{reason}; waived until {}: {}", w.expires, w.reason));
    }
    if let Some(d) = expired {
        return (FindingStatus::Fail, format!("{reason} (waiver expired on {d})"));
    }
    (FindingStatus::Fail, reason)
}

fn evaluate_requirement(o: &Observation, r: &Requirement) -> (FindingStatus, String) {
    let mut pass = Vec::new();
    let checks: [Option<(FindingStatus, String)>; 4] = [
        (!r.key_exchange.is_empty()).then(|| eval_key_exchange(o, &r.key_exchange)),
        (!r.tls_min_version.is_empty()).then(|| eval_tls_min(o, &r.tls_min_version)),
        r.allowed_groups.as_ref().filter(|l| !l.is_empty()).map(|l| eval_groups(o, l, true)),
        r.denied_groups.as_ref().filter(|l| !l.is_empty()).map(|l| eval_groups(o, l, false)),
    ];
    for (status, reason) in checks.into_iter().flatten() {
        if status != FindingStatus::Pass {
            return (status, reason);
        }
        pass.push(reason);
    }
    (FindingStatus::Pass, pass.join("; "))
}

fn resolve_obs_group(ng: &Option<NegotiatedGroup>) -> Option<Group> {
    let ng = ng.as_ref()?;
    [ng.codepoint.trim(), ng.name.trim()]
        .into_iter()
        .filter(|s| !s.is_empty())
        .find_map(|s| resolve_group_spec(s).ok())
}

fn format_obs_group(ng: &Option<NegotiatedGroup>) -> String {
    let Some(ng) = ng else { return "unknown".into() };
    match (ng.name.trim(), ng.codepoint.trim()) {
        ("", "") => "unknown".into(),
        (n, "") => n.into(),
        ("", c) => c.into(),
        (n, c) => format!("{n} ({c})"),
    }
}

fn eval_key_exchange(o: &Observation, mode: &str) -> (FindingStatus, String) {
    if let Some(g) = resolve_obs_group(&o.negotiated_group) {
        if o.outcome == Outcome::NegotiatedHybrid && !g.hybrid {
            return (
                FindingStatus::Unknown,
                format!("observation outcome {:?} conflicts with classical group {}", o.outcome.as_str(), g.name),
            );
        }
    }
    let hybrid = o.outcome == Outcome::NegotiatedHybrid;
    match mode {
        _ if hybrid && (mode == "hybrid" || mode == "classical-allowed") => (FindingStatus::Pass, PASSING_HYBRID_REASON.into()),
        "hybrid" => (
            FindingStatus::Fail,
            format!("server negotiated classical group {} instead of a hybrid group", format_obs_group(&o.negotiated_group)),
        ),
        "classical-allowed" => (
            FindingStatus::Pass,
            format!("server negotiated classical group {}, which is permitted by policy", format_obs_group(&o.negotiated_group)),
        ),
        _ => (FindingStatus::Unknown, format!("unsupported keyExchange requirement {mode:?}")),
    }
}

fn eval_tls_min(o: &Observation, min: &str) -> (FindingStatus, String) {
    let Ok(want) = parse_tls_version(min) else {
        return (FindingStatus::Unknown, format!("invalid policy tlsMinVersion {min:?}"));
    };
    if o.tls_version.trim().is_empty() {
        return (FindingStatus::Unknown, "observation did not report a TLS version".into());
    }
    let Ok(got) = parse_tls_version(&o.tls_version) else {
        return (FindingStatus::Unknown, format!("observation reported unrecognized TLS version {:?}", o.tls_version));
    };
    if got >= want {
        (FindingStatus::Pass, format!("negotiated TLS {} meets minimum version {min}", o.tls_version))
    } else {
        (FindingStatus::Fail, format!("negotiated TLS {} is below minimum version {min}", o.tls_version))
    }
}

fn eval_groups(o: &Observation, list: &[String], allowed: bool) -> (FindingStatus, String) {
    let Some(g) = resolve_obs_group(&o.negotiated_group) else {
        return (FindingStatus::Unknown, "observation did not report a valid negotiated group".into());
    };
    let field = if allowed { "allowedGroups" } else { "deniedGroups" };
    let mut set = HashSet::new();
    for e in list {
        match resolve_group_spec(e) {
            Ok(r) => set.insert(r.codepoint),
            Err(_) => return (FindingStatus::Unknown, format!("invalid {field} entry {e:?}")),
        };
    }
    let found = set.contains(&g.codepoint);
    match (allowed, found) {
        (true, true) if g.hybrid => (FindingStatus::Pass, format!("{PASSING_HYBRID_REASON} ({} {} is in allowedGroups)", g.name, g.hex)),
        (true, true) => (FindingStatus::Pass, format!("negotiated group {} ({}) is in allowedGroups", g.name, g.hex)),
        (true, false) => (FindingStatus::Fail, format!("negotiated group {} ({}) is not in allowedGroups", g.name, g.hex)),
        (false, true) => (FindingStatus::Fail, format!("negotiated group {} ({}) is denied by policy", g.name, g.hex)),
        (false, false) => (FindingStatus::Pass, format!("negotiated group {} ({}) is not in deniedGroups", g.name, g.hex)),
    }
}

fn waiver_matches(t: &Target, want: &str) -> bool {
    let want = want.trim();
    if want.is_empty() {
        return false;
    }
    let mut c = vec![t.address(), t.display_name()];
    if !t.service.is_empty() {
        c.push(t.service.clone());
        if t.port > 0 {
            c.push(format!("{}:{}", t.service, t.port));
        }
        if !t.namespace.is_empty() {
            c.push(format!("{}.{}.svc", t.service, t.namespace));
        }
    }
    c.iter().any(|x| x.eq_ignore_ascii_case(want))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(require: &str) -> Result<Requirement, String> {
        let doc = format!("apiVersion: {API_VERSION}\nkind: Policy\nmetadata: {{name: p}}\nspec:\n  rules:\n  - id: r\n    require: {require}\n");
        load(&doc).map(|mut p| p.remove(0).spec.rules.remove(0).require)
    }

    #[test]
    fn profile_expands_to_its_groups() {
        let r = rule("{profile: hybrid-strict}").unwrap();
        assert_eq!(r.allowed_groups.unwrap(), ["X25519MLKEM768", "SecP256r1MLKEM768"]);
        assert_eq!((r.key_exchange.as_str(), r.tls_min_version.as_str()), ("hybrid", "1.3"));
        let r = rule("{profile: classic}").unwrap();
        assert_eq!((r.key_exchange.as_str(), r.tls_min_version.as_str()), ("", ""));

        let f = std::env::temp_dir().join(format!("cagility-policy-{}.toml", std::process::id()));
        std::fs::write(&f, "profile = \"hybrid\"\n").unwrap();
        let r = rule(&format!("{{profile: {:?}}}", f.to_str().unwrap())).unwrap();
        std::fs::remove_file(&f).unwrap();
        assert_eq!(r.allowed_groups.unwrap(), ["X25519MLKEM768", "SecP256r1MLKEM768", "X25519", "P-256"]);

        assert!(rule("{profile: hybrid, keyExchange: hybrid}").unwrap_err().contains("cannot be combined"));
        assert!(rule("{profile: pq-only}").unwrap_err().contains("cannot probe"));
        assert!(rule("{profile: /nonexistent.toml}").is_err());
    }
}
