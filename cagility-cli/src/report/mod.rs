//! Port of internal/report.
pub mod markdown;
pub mod redact;
pub mod sarif;
pub mod tabwriter;

use crate::gojson;
use crate::model::*;
use std::collections::HashMap;

pub const FIXED_HYBRID_WORDING: &str = "server selects hybrid for PQ-capable clients";

pub fn exit_code(obs: &[Observation], findings: &[Finding], strict: bool) -> i32 {
    if findings.iter().any(|f| f.status == FindingStatus::Fail) {
        return 1;
    }
    if strict {
        if findings.iter().any(|f| f.status == FindingStatus::Unknown) {
            return 2;
        }
        if obs.iter().any(|o| {
            o.probe_mode == ProbeMode::PqOffered
                && matches!(o.outcome, Outcome::Unknown | Outcome::HandshakeFailed | Outcome::Unreachable)
        }) {
            return 2;
        }
    }
    0
}

fn cmp_targets(a: &Target, b: &Target) -> std::cmp::Ordering {
    a.host
        .to_lowercase()
        .cmp(&b.host.to_lowercase())
        .then(a.port.cmp(&b.port))
        .then(a.sni.to_lowercase().cmp(&b.sni.to_lowercase()))
        .then(a.namespace.to_lowercase().cmp(&b.namespace.to_lowercase()))
        .then(a.service.to_lowercase().cmp(&b.service.to_lowercase()))
}

pub fn sort_observations(obs: &mut [Observation]) {
    obs.sort_by(|a, b| {
        cmp_targets(&a.target, &b.target)
            .then(a.probe_mode.order().cmp(&b.probe_mode.order()))
            .then(a.probe_mode.as_str().cmp(b.probe_mode.as_str()))
            .then(a.id.cmp(&b.id))
    });
}

pub fn sort_findings(f: &mut [Finding]) {
    f.sort_by(|a, b| {
        a.observation_id
            .cmp(&b.observation_id)
            .then(a.policy_id.cmp(&b.policy_id))
            .then(a.rule_id.cmp(&b.rule_id))
            .then(a.id.cmp(&b.id))
    });
}

pub fn observations_jsonl(obs: &[Observation]) -> String {
    let mut sorted = obs.to_vec();
    sort_observations(&mut sorted);
    sorted.iter().map(|o| gojson::marshal(o) + "\n").collect()
}

pub fn findings_json(findings: &[Finding]) -> String {
    let mut sorted = findings.to_vec();
    sort_findings(&mut sorted);
    gojson::marshal_indent(&sorted) + "\n"
}

pub(crate) fn summarize_policy_status(findings: &[Finding]) -> HashMap<String, FindingStatus> {
    let rank = |s: FindingStatus| match s {
        FindingStatus::Pass => 1,
        FindingStatus::Waived => 2,
        FindingStatus::Unknown => 3,
        FindingStatus::Fail => 4,
    };
    let mut best: HashMap<String, FindingStatus> = HashMap::new();
    for f in findings {
        let e = best.entry(f.observation_id.clone()).or_insert(f.status);
        if rank(f.status) > rank(*e) {
            *e = f.status;
        }
    }
    best
}

pub(crate) fn format_group(g: &Option<NegotiatedGroup>) -> String {
    match g {
        Some(g) if !g.name.is_empty() => {
            if g.codepoint.is_empty() { g.name.clone() } else { format!("{} ({})", g.name, g.codepoint) }
        }
        _ => "-".into(),
    }
}

pub(crate) fn clean_single_line(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

pub(crate) fn format_notes(o: &Observation) -> String {
    let mut parts = Vec::new();
    if o.outcome == Outcome::NegotiatedHybrid {
        parts.push(FIXED_HYBRID_WORDING.to_string());
    }
    if !o.flags.is_empty() {
        let mut f = o.flags.clone();
        f.sort();
        parts.push(f.join(", "));
    }
    if !o.error.is_empty() {
        parts.push(clean_single_line(&o.error));
    }
    if parts.is_empty() { "-".into() } else { parts.join("; ") }
}

pub(crate) fn dash(s: &str) -> String {
    if s.is_empty() { "-".into() } else { s.to_string() }
}

pub fn summary_table(obs: &[Observation], findings: &[Finding]) -> String {
    let mut sorted = obs.to_vec();
    sort_observations(&mut sorted);
    let status = summarize_policy_status(findings);
    let mut t = String::from("TARGET\tMODE\tOUTCOME\tGROUP\tCERT\tPOLICY\tNOTES\n");
    for o in &sorted {
        t.push_str(&format!(
            "{}\t{}\t{}\t{}\t{}\t{}\t{}\n",
            o.target.display_name(),
            o.probe_mode,
            o.outcome.as_str(),
            format_group(&o.negotiated_group),
            dash(&o.cert_algorithm),
            status.get(&o.id).map(|s| s.as_str()).unwrap_or("-"),
            format_notes(o)
        ));
    }
    let mut out = tabwriter::format(&t, 0, 2);
    out.push_str(&format!("\nNote: {FIXED_HYBRID_WORDING}.\n"));
    out
}

#[derive(Debug, Default, Clone, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SummaryCounts {
    pub endpoints: usize,
    pub observations: usize,
    pub negotiated_hybrid: usize,
    pub negotiated_classical: usize,
    pub handshake_failed: usize,
    pub unreachable: usize,
    pub unknown: usize,
    pub policy_pass: usize,
    pub policy_fail: usize,
    pub policy_waived: usize,
    pub policy_unknown: usize,
}

pub fn summary_counts(obs: &[Observation], findings: &[Finding]) -> SummaryCounts {
    let mut c = SummaryCounts { observations: obs.len(), ..Default::default() };
    let mut primary: HashMap<String, &Observation> = HashMap::new();
    for o in obs {
        let key = o.target.canonical_key();
        match primary.get(&key) {
            Some(cur) if !(cur.probe_mode != ProbeMode::PqOffered && o.probe_mode == ProbeMode::PqOffered) => {}
            _ => {
                primary.insert(key, o);
            }
        }
    }
    c.endpoints = primary.len();
    for o in primary.values() {
        match o.outcome {
            Outcome::NegotiatedHybrid => c.negotiated_hybrid += 1,
            Outcome::NegotiatedClassical => c.negotiated_classical += 1,
            Outcome::HandshakeFailed => c.handshake_failed += 1,
            Outcome::Unreachable => c.unreachable += 1,
            Outcome::Unknown => c.unknown += 1,
        }
    }
    for f in findings {
        match f.status {
            FindingStatus::Pass => c.policy_pass += 1,
            FindingStatus::Fail => c.policy_fail += 1,
            FindingStatus::Waived => c.policy_waived += 1,
            FindingStatus::Unknown => c.policy_unknown += 1,
        }
    }
    c
}
