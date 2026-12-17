use super::*;
use serde::Serialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet};

pub const RULE_POLICY_VIOLATION: &str = "cagility/policy-violation";
pub const RULE_VERIFICATION_UNKNOWN: &str = "cagility/verification-unknown";
pub const RULE_CLIENTHELLO: &str = "cagility/clienthello-size-issue";
pub const RULE_TLS13: &str = "cagility/tls13-not-supported";

pub struct Options {
    pub tool_version: String,
    pub artifact_uri: String,
}

#[derive(Serialize)]
struct Msg {
    text: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifResult {
    rule_id: &'static str,
    level: &'static str,
    message: Msg,
    locations: Vec<Location>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    partial_fingerprints: BTreeMap<String, String>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    properties: BTreeMap<String, Value>,
}

fn rule_order(id: &str) -> usize {
    [RULE_POLICY_VIOLATION, RULE_VERIFICATION_UNKNOWN, RULE_CLIENTHELLO, RULE_TLS13]
        .iter()
        .position(|r| *r == id)
        .unwrap_or(4)
}

fn fingerprint(parts: &[&str]) -> String {
    hex::encode(Sha256::digest(parts.join("|").as_bytes()))
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Location {
    physical_location: Physical,
    logical_locations: Vec<Logical>,
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Physical {
    artifact_location: Uri,
    region: Region,
}
#[derive(Serialize)]
struct Uri {
    uri: String,
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Region {
    start_line: i64,
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Logical {
    name: String,
    fully_qualified_name: String,
    kind: &'static str,
}

fn locations(uri: &str, target: &str) -> Vec<Location> {
    vec![Location {
        physical_location: Physical { artifact_location: Uri { uri: uri.into() }, region: Region { start_line: 1 } },
        logical_locations: vec![Logical { name: target.into(), fully_qualified_name: target.into(), kind: "endpoint" }],
    }]
}

fn path_clean(p: &str) -> String {
    // path.Clean for slash-separated relative paths.
    let mut parts: Vec<&str> = Vec::new();
    for seg in p.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                if parts.last().is_some_and(|l| *l != "..") {
                    parts.pop();
                } else {
                    parts.push("..");
                }
            }
            s => parts.push(s),
        }
    }
    if parts.is_empty() { ".".into() } else { parts.join("/") }
}

pub fn normalize_artifact_uri(raw: &str) -> String {
    let t = raw.trim();
    if t.is_empty() || t == "-" {
        return "targets.yaml".into();
    }
    let slashed = t.replace('\\', "/");
    if std::path::Path::new(t).is_absolute() || slashed.starts_with('/') || slashed.starts_with("../") || slashed == ".." {
        let base = slashed.trim_end_matches('/').rsplit('/').next().unwrap_or("");
        if base.is_empty() || base == "." {
            return "targets.yaml".into();
        }
        return base.into();
    }
    let cleaned = path_clean(&slashed);
    if cleaned == "." || cleaned.is_empty() || cleaned.starts_with("../") || cleaned == ".." {
        return "targets.yaml".into();
    }
    cleaned
}

fn attach_obs(props: &mut BTreeMap<String, Value>, o: &Observation) {
    props.insert("probeMode".into(), json!(o.probe_mode.as_str()));
    props.insert("outcome".into(), json!(o.outcome.as_str()));
    if o.negotiated_group.as_ref().is_some_and(|g| !g.name.is_empty()) {
        props.insert("negotiatedGroup".into(), json!(format_group(&o.negotiated_group)));
    }
    if !o.target.namespace.is_empty() {
        props.insert("namespace".into(), json!(o.target.namespace));
    }
    if !o.target.service.is_empty() {
        props.insert("service".into(), json!(o.target.service));
    }
}

fn policy_message(f: &Finding, target: &str) -> String {
    let reason = clean_single_line(&f.reason);
    let prefix = if !f.policy_id.is_empty() && !f.rule_id.is_empty() {
        format!("[{}/{}] ", f.policy_id, f.rule_id)
    } else if !f.rule_id.is_empty() {
        format!("[{}] ", f.rule_id)
    } else {
        String::new()
    };
    if !reason.is_empty() {
        return prefix + &reason;
    }
    format!("{prefix}Policy evaluation for {target} returned status {}.", f.status.as_str())
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Rule {
    id: &'static str,
    name: &'static str,
    short_description: Msg,
    full_description: Msg,
    help: Msg,
    default_configuration: Level,
    properties: Value,
}
#[derive(Serialize)]
struct Level {
    level: &'static str,
}

fn rules() -> Vec<Rule> {
    let rule = |id: &'static str, name: &'static str, short: &str, full: &str, help: &str, level: &'static str, tags: &[&str], precision: &str| Rule {
        id,
        name,
        short_description: Msg { text: short.into() },
        full_description: Msg { text: full.into() },
        help: Msg { text: help.into() },
        default_configuration: Level { level },
        properties: json!({"precision": precision, "tags": tags}),
    };
    vec![
        rule(RULE_POLICY_VIOLATION, "PolicyViolation",
            "TLS endpoint failed post-quantum key-exchange policy evaluation",
            "The probed TLS 1.3 endpoint did not satisfy an active cagility policy rule.",
            "Update the endpoint TLS 1.3 key-exchange configuration so the server selects hybrid for PQ-capable clients, or record a time-bounded policy waiver.",
            "error", &["cryptography", "tls", "post-quantum", "policy"], "high"),
        rule(RULE_VERIFICATION_UNKNOWN, "VerificationUnknown",
            "TLS key-exchange posture could not be verified",
            "The verifier could not complete a TLS 1.3 handshake or could not identify the negotiated key-exchange group. Unknown results are never rounded up.",
            "Check endpoint reachability, SNI, and TLS 1.3 availability, then re-run cagility verify.",
            "warning", &["cryptography", "tls", "post-quantum"], "high"),
        rule(RULE_CLIENTHELLO, "ClientHelloSizeIssue",
            "Possible ClientHello size or middlebox intolerance",
            "The endpoint failed a TLS handshake when hybrid post-quantum groups were offered (pq-offered) while succeeding in classical-only mode.",
            "Inspect load balancers, firewalls, and TLS proxies along the path for ClientHello record size or fragmentation limits.",
            "warning", &["cryptography", "tls", "post-quantum", "diagnostics"], "medium"),
        rule(RULE_TLS13, "TLS13NotSupported",
            "Endpoint does not support TLS 1.3",
            "The server did not negotiate TLS 1.3. Hybrid post-quantum key exchange verified by cagility requires TLS 1.3.",
            "Enable TLS 1.3 on the server or gateway before configuring hybrid post-quantum key-exchange groups.",
            "warning", &["cryptography", "tls", "post-quantum", "diagnostics"], "high"),
    ]
}

pub fn write(obs: &[Observation], findings: &[Finding], opts: &Options) -> String {
    let mut so = obs.to_vec();
    sort_observations(&mut so);
    let mut sf = findings.to_vec();
    sort_findings(&mut sf);
    let by_id: HashMap<&str, &Observation> = so.iter().map(|o| (o.id.as_str(), o)).collect();
    let uri = normalize_artifact_uri(&opts.artifact_uri);
    let mut results: Vec<SarifResult> = Vec::new();
    let mut unknown_covered = HashSet::new();
    for f in &sf {
        let (rule, level) = match f.status {
            FindingStatus::Fail => (RULE_POLICY_VIOLATION, "error"),
            FindingStatus::Unknown => {
                unknown_covered.insert(f.observation_id.clone());
                (RULE_VERIFICATION_UNKNOWN, "warning")
            }
            _ => continue,
        };
        let o = by_id.get(f.observation_id.as_str());
        let target = match o {
            Some(o) => o.target.display_name(),
            None if !f.observation_id.is_empty() => f.observation_id.clone(),
            None => "unknown-target".into(),
        };
        let mut props: BTreeMap<String, Value> = [
            ("findingId", &f.id),
            ("observationId", &f.observation_id),
            ("policyId", &f.policy_id),
            ("ruleId", &f.rule_id),
            ("severity", &f.severity),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_string(), json!(v)))
        .collect();
        props.insert("status".into(), json!(f.status.as_str()));
        if let Some(o) = o {
            attach_obs(&mut props, o);
        }
        results.push(SarifResult {
            rule_id: rule,
            level,
            message: Msg { text: policy_message(f, &target) },
            locations: locations(&uri, &target),
            partial_fingerprints: [(
                "primaryLocationLineHash".to_string(),
                fingerprint(&[rule, &target, &f.policy_id, &f.rule_id]),
            )]
            .into(),
            properties: props,
        });
    }
    let mut seen_flags = HashSet::new();
    for o in &so {
        let target = o.target.display_name();
        if o.probe_mode == ProbeMode::PqOffered
            && !unknown_covered.contains(&o.id)
            && matches!(o.outcome, Outcome::Unknown | Outcome::HandshakeFailed | Outcome::Unreachable)
        {
            let clean = clean_single_line(&o.error);
            let msg = if clean.is_empty() {
                format!("TLS verification for {target} ({}) ended with outcome {}.", o.probe_mode, o.outcome.as_str())
            } else {
                format!("TLS verification for {target} ({}) ended with outcome {}: {clean}", o.probe_mode, o.outcome.as_str())
            };
            let mut props = BTreeMap::from([("observationId".to_string(), json!(o.id))]);
            attach_obs(&mut props, o);
            results.push(SarifResult {
                rule_id: RULE_VERIFICATION_UNKNOWN,
                level: "warning",
                message: Msg { text: msg },
                locations: locations(&uri, &target),
                partial_fingerprints: [(
                    "primaryLocationLineHash".to_string(),
                    fingerprint(&[RULE_VERIFICATION_UNKNOWN, &target, o.probe_mode.as_str(), o.outcome.as_str()]),
                )]
                .into(),
                properties: props,
            });
        }
        let mut flags = o.flags.clone();
        flags.sort();
        for fl in &flags {
            let key = format!("{}|{fl}", o.target.canonical_key());
            if seen_flags.contains(&key) {
                continue;
            }
            let (rule, text) = match fl.as_str() {
                FLAG_POSSIBLE_CLIENTHELLO_SIZE_ISSUE => (RULE_CLIENTHELLO, format!("Target {target} failed TLS handshake when offering hybrid post-quantum groups (pq-offered) but succeeded in classical-only mode; inspect middleboxes or firewalls for ClientHello size limits.")),
                FLAG_TLS13_NOT_SUPPORTED => (RULE_TLS13, format!("Target {target} does not appear to support TLS 1.3; post-quantum hybrid key exchange requires TLS 1.3.")),
                _ => continue,
            };
            seen_flags.insert(key);
            let mut props = BTreeMap::from([("observationId".to_string(), json!(o.id)), ("flag".to_string(), json!(fl))]);
            attach_obs(&mut props, o);
            results.push(SarifResult {
                rule_id: rule,
                level: "warning",
                message: Msg { text },
                locations: locations(&uri, &target),
                partial_fingerprints: [("primaryLocationLineHash".to_string(), fingerprint(&[rule, &target, fl]))].into(),
                properties: props,
            });
        }
    }
    let first_loc = |r: &SarifResult| r.locations[0].logical_locations[0].fully_qualified_name.clone();
    results.sort_by(|a, b| {
        rule_order(a.rule_id)
            .cmp(&rule_order(b.rule_id))
            .then(a.rule_id.cmp(b.rule_id))
            .then(first_loc(a).cmp(&first_loc(b)))
            .then(a.level.cmp(b.level))
            .then(a.message.text.cmp(&b.message.text))
            .then(a.partial_fingerprints.get("primaryLocationLineHash").cmp(&b.partial_fingerprints.get("primaryLocationLineHash")))
    });
    let driver = Driver {
        name: "cagility",
        version: opts.tool_version.trim().to_string(),
        information_uri: "https://github.com/omarharoun/cagility",
        rules: rules(),
    };
    let log = Log {
        schema: "https://json.schemastore.org/sarif-2.1.0.json",
        version: "2.1.0",
        runs: vec![Run {
            tool: Tool { driver },
            results,
            properties: RunProps { note: FIXED_HYBRID_WORDING, summary: summary_counts(&so, &sf) },
        }],
    };
    gojson::marshal_indent(&log) + "\n"
}

#[derive(Serialize)]
struct Log {
    #[serde(rename = "$schema")]
    schema: &'static str,
    version: &'static str,
    runs: Vec<Run>,
}

#[derive(Serialize)]
struct Tool {
    driver: Driver,
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Driver {
    name: &'static str,
    #[serde(skip_serializing_if = "String::is_empty")]
    version: String,
    information_uri: &'static str,
    rules: Vec<Rule>,
}
#[derive(Serialize)]
struct Run {
    tool: Tool,
    results: Vec<SarifResult>,
    properties: RunProps,
}

#[derive(Serialize)]
struct RunProps {
    note: &'static str,
    summary: SummaryCounts,
}
