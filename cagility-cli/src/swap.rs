//! Port of internal/swap: simulate retiring a key-exchange group from the client offer.
use crate::groups::{self, Group};
use crate::model::*;
use crate::report::tabwriter;
use chrono::{DateTime, Utc};
use rustls::crypto::SupportedKxGroup;
use rustls::crypto::aws_lc_rs::kx_group;
use serde::Serialize;

pub const FIXED_HYBRID_WORDING: &str = "server selects hybrid for PQ-capable clients";

#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Summary {
    pub total: usize,
    pub will_succeed: usize,
    pub will_fail: usize,
    pub unknown: usize,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SwapResult {
    pub target: Target,
    pub outcome: &'static str,
    pub probe_outcome: Outcome,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub negotiated_group: Option<NegotiatedGroup>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub tls_version: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub cipher_suite: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub observation_id: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub error: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Report {
    pub retired_group: Group,
    pub baseline_curves: Vec<String>,
    pub offered_curves: Vec<String>,
    #[serde(with = "crate::gojson::gotime")]
    pub generated_at: DateTime<Utc>,
    pub summary: Summary,
    pub results: Vec<SwapResult>,
}

fn baseline() -> Vec<&'static dyn SupportedKxGroup> {
    vec![kx_group::X25519MLKEM768, kx_group::X25519, kx_group::SECP256R1]
}

fn codepoint(g: &&'static dyn SupportedKxGroup) -> u16 {
    u16::from(g.name())
}

pub fn resolve_group(raw: &str) -> Result<Group, String> {
    let t = raw.trim();
    if t.is_empty() {
        return Err("retired group must not be empty".into());
    }
    if let Some(g) = groups::lookup_by_name(t) {
        return Ok(g);
    }
    if t.eq_ignore_ascii_case("CurveP256") {
        if let (g, true) = groups::lookup(23) {
            return Ok(g);
        }
    }
    if let Ok(cp) = t.parse::<u16>() {
        return match groups::lookup(cp) {
            (g, true) => Ok(g),
            _ => Err(format!("unknown retired group codepoint {cp}")),
        };
    }
    Err(format!("unknown retired group {t:?}"))
}

pub fn simulate(
    targets: &[Target],
    retire: &str,
    namespaces: &[String],
    concurrency: usize,
    popts: &crate::probe::Options,
) -> Result<Report, String> {
    let retired = resolve_group(retire)?;
    let base = baseline();
    let offered: Vec<_> = base.iter().copied().filter(|g| codepoint(g) != retired.codepoint).collect();
    if offered.is_empty() {
        return Err(format!("no curves remain after retiring {} ({})", retired.name, retired.hex));
    }
    let names = |v: &[&'static dyn SupportedKxGroup]| v.iter().map(|g| groups::lookup(codepoint(g)).0.name).collect();
    let obs = crate::runner::run(targets, &[ProbeMode::PqOffered], namespaces, concurrency, |t, m| {
        crate::probe::run_with_groups(t, m, offered.clone(), popts)
    })
    .map_err(|(_, errs)| format!("run swap simulation probes: {}", errs.join("\n")))?;
    let mut summary = Summary::default();
    let mut results: Vec<SwapResult> = obs
        .into_iter()
        .map(|o| {
            let outcome = match o.outcome {
                Outcome::NegotiatedHybrid | Outcome::NegotiatedClassical => "will-succeed",
                Outcome::HandshakeFailed => "will-fail",
                _ => "unknown",
            };
            summary.total += 1;
            match outcome {
                "will-succeed" => summary.will_succeed += 1,
                "will-fail" => summary.will_fail += 1,
                _ => summary.unknown += 1,
            }
            SwapResult {
                target: o.target,
                outcome,
                probe_outcome: o.outcome,
                negotiated_group: o.negotiated_group,
                tls_version: o.tls_version,
                cipher_suite: o.cipher_suite,
                observation_id: o.id,
                error: o.error,
            }
        })
        .collect();
    sort_results(&mut results);
    Ok(Report {
        retired_group: retired,
        baseline_curves: names(&base),
        offered_curves: names(&offered),
        generated_at: (popts.now)(),
        summary,
        results,
    })
}

pub fn sort_results(r: &mut [SwapResult]) {
    r.sort_by_cached_key(|x| x.target.canonical_key());
}

pub fn format_json(r: &Report) -> String {
    crate::gojson::marshal_indent(r) + "\n"
}

pub fn summary_table(r: &Report) -> String {
    let mut t = String::from("TARGET\tSIMULATION\tPROBE_OUTCOME\tFALLBACK_GROUP\tNOTES\n");
    for res in &r.results {
        let group = match &res.negotiated_group {
            Some(g) if !g.name.is_empty() && !g.codepoint.is_empty() => format!("{} ({})", g.name, g.codepoint),
            Some(g) if !g.name.is_empty() => g.name.clone(),
            _ => "-".into(),
        };
        let mut notes = Vec::new();
        if res.probe_outcome == Outcome::NegotiatedHybrid {
            notes.push(FIXED_HYBRID_WORDING.to_string());
        }
        if !res.error.is_empty() {
            notes.push(res.error.split_whitespace().collect::<Vec<_>>().join(" "));
        }
        let notes = if notes.is_empty() { "-".into() } else { notes.join("; ") };
        t += &format!(
            "{}\t{}\t{}\t{}\t{}\n",
            res.target.display_name(),
            res.outcome,
            res.probe_outcome.as_str(),
            group,
            notes
        );
    }
    let s = &r.summary;
    format!(
        "Swap simulation retiring {} ({}); offered curves: {}\n{}\nSummary: total={} will-succeed={} will-fail={} unknown={}\nNote: {}.\n",
        r.retired_group.name,
        r.retired_group.hex,
        r.offered_curves.join(", "),
        tabwriter::format(&t, 0, 2),
        s.total,
        s.will_succeed,
        s.will_fail,
        s.unknown,
        FIXED_HYBRID_WORDING
    )
}
