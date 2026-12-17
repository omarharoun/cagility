//! Port of internal/assess: classify CBOM assets against the cited registry.
pub mod registry;
pub mod report;

use crate::cdx::{Bom, Component};
pub use registry::{Registry, Status, default_registry};
use registry::property_values;
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet, VecDeque};

pub const FIXED_NOTE: &str = "Note: server selects hybrid for PQ-capable clients; CBOM assessment classifies listed algorithms by standard and does not assert endpoint immunity.";

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum FailThreshold {
    Deprecated,
    QuantumVulnerable,
    None,
}

pub fn parse_fail_threshold(raw: &str) -> Result<FailThreshold, String> {
    match raw.trim().to_lowercase().as_str() {
        "" | "deprecated" => Ok(FailThreshold::Deprecated),
        "quantum-vulnerable" => Ok(FailThreshold::QuantumVulnerable),
        "none" => Ok(FailThreshold::None),
        _ => Err(format!("unsupported --fail-on {raw:?}: expected deprecated, quantum-vulnerable, or none")),
    }
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Location {
    pub file: String,
    #[serde(skip_serializing_if = "is_zero")]
    pub line: i64,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub symbol: String,
}

fn is_zero(n: &i64) -> bool {
    *n == 0
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AssetAssessment {
    pub bom_ref: String,
    pub name: String,
    pub asset_type: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub primitive: String,
    pub family: String,
    pub status: Status,
    pub citation: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub migration_target: String,
    pub rationale: String,
    pub source: String,
    pub observed_on_wire: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub services: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub locations: Vec<Location>,
}

#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Summary {
    pub total: usize,
    pub deprecated_classical: usize,
    pub quantum_vulnerable: usize,
    pub unknown: usize,
    pub classical_adequate: usize,
    pub pq_hybrid_or_standardized: usize,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Report {
    #[serde(skip_serializing_if = "String::is_empty")]
    pub tool_version: String,
    pub cbom_spec_version: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub input_source: String,
    pub summary: Summary,
    pub assessments: Vec<AssetAssessment>,
    pub note: String,
}

pub fn evaluate_json(data: &str, tool_version: &str, input_source: &str) -> Result<Report, String> {
    let bom = crate::importer::load_cbom(data)?;
    Ok(evaluate_bom(&bom, default_registry(), tool_version, input_source))
}

pub fn evaluate_bom(bom: &Bom, reg: &Registry, tool_version: &str, input_source: &str) -> Report {
    let graph = build_service_graph(bom);
    let live = bom_looks_live(bom);
    let mut out: Vec<AssetAssessment> = bom
        .components
        .iter()
        .flatten()
        .filter(|c| c.kind == "cryptographic-asset" || c.crypto_properties.is_some())
        .map(|c| assess_component(reg, c, &graph, live))
        .collect();
    out.sort_by(|a, b| {
        (a.status.rank(), a.name.to_lowercase(), &a.bom_ref).cmp(&(b.status.rank(), b.name.to_lowercase(), &b.bom_ref))
    });
    Report {
        tool_version: tool_version.trim().into(),
        cbom_spec_version: bom.spec_version.clone(),
        input_source: input_source.trim().into(),
        summary: summarize(&out),
        assessments: out,
        note: FIXED_NOTE.into(),
    }
}

pub fn exit_code(r: &Report, fail_on: FailThreshold, strict: bool) -> i32 {
    let s = &r.summary;
    let fail = match fail_on {
        FailThreshold::Deprecated => s.deprecated_classical > 0,
        FailThreshold::QuantumVulnerable => s.deprecated_classical > 0 || s.quantum_vulnerable > 0,
        FailThreshold::None => false,
    };
    if fail {
        1
    } else if strict && s.unknown > 0 {
        2
    } else {
        0
    }
}

fn assess_component(reg: &Registry, c: &Component, graph: &BTreeMap<String, Vec<String>>, live: bool) -> AssetAssessment {
    let cls = reg.classify_component(c);
    let mut asset_type = "unknown".to_string();
    let mut primitive = String::new();
    if let Some(cp) = &c.crypto_properties {
        if !cp.asset_type.trim().is_empty() {
            asset_type = cp.asset_type.clone();
        }
        if let Some(ap) = &cp.algorithm_properties {
            primitive = ap.primitive.clone();
        }
    }
    let (source, observed_on_wire) = resolve_source(c, live);
    let name = if c.name.trim().is_empty() { c.bom_ref.clone() } else { c.name.trim().to_string() };
    AssetAssessment {
        bom_ref: c.bom_ref.clone(),
        name,
        asset_type,
        primitive,
        family: cls.family,
        status: cls.status,
        citation: cls.citation,
        migration_target: cls.migration_target,
        rationale: cls.rationale,
        source: source.into(),
        observed_on_wire,
        services: graph.get(&c.bom_ref).cloned().unwrap_or_default(),
        locations: extract_locations(c),
    }
}

fn summarize(a: &[AssetAssessment]) -> Summary {
    let mut s = Summary { total: a.len(), ..Default::default() };
    for x in a {
        *match x.status {
            Status::DeprecatedClassical => &mut s.deprecated_classical,
            Status::QuantumVulnerable => &mut s.quantum_vulnerable,
            Status::Unknown => &mut s.unknown,
            Status::ClassicalAdequate => &mut s.classical_adequate,
            Status::PqHybridOrStandardized => &mut s.pq_hybrid_or_standardized,
        } += 1;
    }
    s
}

fn resolve_source(c: &Component, default_live: bool) -> (&'static str, bool) {
    let (mut live, mut imported) = (false, false);
    for s in property_values(&c.properties, "cagility:source") {
        match s.to_lowercase().as_str() {
            "live" => live = true,
            "cbomkit" | "imported" => imported = true,
            "merged" => (live, imported) = (true, true),
            _ => {}
        }
    }
    let live_role = !property_values(&c.properties, "cagility:assetRole").is_empty()
        || !property_values(&c.properties, "cagility:groupCodepoint").is_empty();
    let wire = live_role || is_wire_observable(c);
    match () {
        _ if live && imported => ("merged", wire),
        _ if live => ("live", wire),
        _ if imported => ("cbomkit", false),
        _ if default_live || live_role => ("live", wire),
        _ => ("external", false),
    }
}

fn is_wire_observable(c: &Component) -> bool {
    c.crypto_properties.as_ref().is_some_and(|cp| cp.asset_type == "algorithm" || cp.asset_type == "protocol")
}

fn bom_looks_live(bom: &Bom) -> bool {
    bom.metadata
        .as_ref()
        .and_then(|m| m.tools.as_ref())
        .and_then(|t| t.components.as_ref())
        .is_some_and(|cs| cs.iter().any(|c| c.name.trim().eq_ignore_ascii_case("cagility")))
}

fn extract_locations(c: &Component) -> Vec<Location> {
    let set: BTreeSet<Location> = c
        .evidence
        .iter()
        .flat_map(|e| e.occurrences.iter().flatten())
        .map(|o| Location { file: o.location.trim().into(), line: o.line.unwrap_or(0), symbol: o.symbol.trim().into() })
        .filter(|l| !(l.file.is_empty() && l.symbol.is_empty() && l.line == 0))
        .collect();
    set.into_iter().collect()
}

fn build_service_graph(bom: &Bom) -> BTreeMap<String, Vec<String>> {
    let names: BTreeMap<&str, String> = bom
        .services
        .iter()
        .flatten()
        .filter(|s| !s.bom_ref.is_empty())
        .map(|s| (s.bom_ref.as_str(), if s.name.trim().is_empty() { s.bom_ref.clone() } else { s.name.trim().into() }))
        .collect();
    let mut out = BTreeMap::new();
    let Some(deps) = bom.dependencies.as_ref().filter(|_| !names.is_empty()) else {
        return out;
    };
    let mut adj: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for d in deps {
        if let (false, Some(on)) = (d.r#ref.is_empty(), &d.depends_on) {
            adj.entry(d.r#ref.as_str()).or_default().extend(on.iter().map(|s| s.as_str()));
        }
    }
    let mut ref_services: BTreeMap<&str, BTreeSet<String>> = BTreeMap::new();
    for (sref, sname) in &names {
        let mut visited = BTreeSet::from([*sref]);
        let mut q = VecDeque::from([*sref]);
        while let Some(cur) = q.pop_front() {
            for next in adj.get(cur).into_iter().flatten().copied().filter(|n| !n.is_empty()) {
                ref_services.entry(next).or_default().insert(sname.clone());
                if visited.insert(next) {
                    q.push_back(next);
                }
            }
        }
    }
    for (r, set) in ref_services {
        out.insert(r.to_string(), set.into_iter().collect());
    }
    out
}
