//! Port of assess/report.go: table, JSON, Markdown and SARIF renderings.
use super::*;
use crate::gojson;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

pub fn format_json(r: &Report) -> String {
    gojson::marshal_indent(r) + "\n"
}

pub fn format_table(r: &Report) -> String {
    let mut t = String::from("ASSET\tTYPE\tSTATUS\tCITATION\tMIGRATION\tLOCATIONS\n");
    for a in &r.assessments {
        t += &format!(
            "{}\t{}\t{}\t{}\t{}\t{}\n",
            a.name,
            a.asset_type,
            a.status.as_str(),
            a.citation,
            dash(&a.migration_target),
            locations_summary(a)
        );
    }
    let s = &r.summary;
    crate::report::tabwriter::format(&t, 0, 2)
        + &format!(
            "\nSummary: total={} deprecated-classical={} quantum-vulnerable={} unknown={} classical-adequate={} pq-hybrid-or-standardized={}\n{}\n",
            s.total, s.deprecated_classical, s.quantum_vulnerable, s.unknown, s.classical_adequate, s.pq_hybrid_or_standardized, r.note
        )
}

pub fn format_markdown(r: &Report) -> String {
    let mut b = String::from("# cagility CBOM Algorithm Assessment\n\n");
    if !r.input_source.is_empty() {
        b += &format!("- **Input CBOM:** `{}` (CycloneDX `{}`)\n\n", esc(&r.input_source), esc(&r.cbom_spec_version));
    } else {
        b += &format!("- **CBOM SpecVersion:** CycloneDX `{}`\n\n", esc(&r.cbom_spec_version));
    }
    let s = &r.summary;
    b += "## Overview\n\n| Classification | Count |\n| --- | ---: |\n";
    b += &format!("| Total cryptographic assets | {} |\n", s.total);
    b += &format!("| `deprecated-classical` | {} |\n", s.deprecated_classical);
    b += &format!("| `quantum-vulnerable` | {} |\n", s.quantum_vulnerable);
    b += &format!("| `unknown` | {} |\n", s.unknown);
    b += &format!("| `classical-adequate` | {} |\n", s.classical_adequate);
    b += &format!("| `pq-hybrid-or-standardized` | {} |\n\n", s.pq_hybrid_or_standardized);
    b += "## Assets\n\n";
    if r.assessments.is_empty() {
        b += "No cryptographic assets found in CBOM.\n\n";
    } else {
        b += "| Asset | Type | Status | Citation | Migration Target | Context |\n| --- | --- | --- | --- | --- | --- |\n";
        for a in &r.assessments {
            b += &format!(
                "| `{}` | {} | `{}` | {} | {} | {} |\n",
                esc(&a.name),
                esc(&a.asset_type),
                a.status.as_str(),
                esc(&a.citation),
                esc(&dash(&a.migration_target)),
                esc(&locations_summary(a))
            );
        }
        b += "\n";
    }
    b + &r.note + "\n"
}

pub fn format_sarif(r: &Report) -> String {
    let fallback = sanitize_artifact_uri(&r.input_source);
    let mut results = Vec::new();
    for a in &r.assessments {
        let (rule, level) = match a.status {
            Status::DeprecatedClassical => ("cagility/assess-deprecated-classical", "error"),
            Status::QuantumVulnerable => ("cagility/assess-quantum-vulnerable", "warning"),
            Status::Unknown => ("cagility/assess-unknown", "warning"),
            _ => continue,
        };
        let mut msg = format!(
            "CBOM asset {:?} ({}) classified as {} ({}): {}",
            a.name,
            a.asset_type,
            a.status.as_str(),
            a.citation,
            a.rationale
        );
        if !a.migration_target.is_empty() {
            msg += &format!(" Recommended target: {}.", a.migration_target);
        }
        let (mut uri, mut line) = (fallback.clone(), 1);
        if let Some(l) = a.locations.first().filter(|l| !l.file.is_empty()) {
            uri = sanitize_artifact_uri(&l.file);
            if l.line > 0 {
                line = l.line;
            }
        }
        let fp = hex::encode(Sha256::digest(format!("{rule}|{}|{}|{uri}|{line}|", a.bom_ref, a.name).as_bytes()))[..16].to_string();
        let mut props = serde_json::Map::new();
        props.insert("status".into(), json!(a.status.as_str()));
        props.insert("citation".into(), json!(a.citation));
        props.insert("source".into(), json!(a.source));
        if !a.services.is_empty() {
            props.insert("services".into(), json!(a.services));
        }
        results.push(Res {
            rule_id: rule,
            level,
            message: Msg { text: msg },
            locations: vec![Loc {
                physical_location: Phys { artifact_location: Art { uri }, region: Region { start_line: line } },
                logical_locations: vec![Logical {
                    name: a.name.clone(),
                    fully_qualified_name: a.bom_ref.clone(),
                    kind: "cryptographic-asset",
                }],
            }],
            partial_fingerprints: json!({"primaryLocationLineHash": fp}),
            properties: Value::Object(props),
        });
    }
    let rule = |id, name, short: &str, full: &str, help: &str, level| Rule {
        id,
        name,
        short_description: Msg { text: short.into() },
        full_description: Msg { text: full.into() },
        help: Msg { text: help.into() },
        default_configuration: Lvl { level },
    };
    let log = Log {
        schema: "https://json.schemastore.org/sarif-2.1.0.json",
        version: "2.1.0",
        runs: vec![Run {
            tool: Tool {
                driver: Driver {
                    name: "cagility",
                    version: r.tool_version.clone(),
                    information_uri: "https://github.com/omarharoun/cagility",
                    rules: vec![
                        rule("cagility/assess-deprecated-classical", "DeprecatedClassicalCryptography",
                            "CBOM lists a deprecated classical algorithm or protocol.",
                            "Algorithm or protocol is disallowed under current NIST SP 800-131A / RFC 8996 guidance (e.g. MD5, SHA-1, RC4, 3DES, RSA < 2048-bit, TLS 1.0/1.1).",
                            "Replace deprecated algorithms with approved post-quantum or 256-bit classical primitives.", "error"),
                        rule("cagility/assess-quantum-vulnerable", "QuantumVulnerableCryptography",
                            "CBOM lists a quantum-vulnerable public-key algorithm or TLS 1.2 protocol.",
                            "Classical asymmetric cryptography (RSA, ECDSA, EdDSA, ECDH, DH) is vulnerable to cryptographically relevant quantum computers under NIST IR 8547 and CNSA 2.0 timelines.",
                            "Plan migration to standardized ML-KEM / hybrid X25519MLKEM768 key exchange and ML-DSA signatures.", "warning"),
                        rule("cagility/assess-unknown", "UnrecognizedCryptographicAsset",
                            "CBOM contains an unrecognized cryptographic asset.",
                            "The asset could not be matched to the embedded algorithm registry and fails closed as unknown.",
                            "Inspect the component name and cryptoProperties in the CBOM to verify what algorithm is deployed.", "warning"),
                    ],
                },
            },
            results,
            properties: RunProps { note: r.note.clone(), summary: r.summary.clone() },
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
struct Run {
    tool: Tool,
    results: Vec<Res>,
    properties: RunProps,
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
#[serde(rename_all = "camelCase")]
struct Rule {
    id: &'static str,
    name: &'static str,
    short_description: Msg,
    full_description: Msg,
    help: Msg,
    default_configuration: Lvl,
}
#[derive(Serialize)]
struct Lvl {
    level: &'static str,
}
#[derive(Serialize)]
struct Msg {
    text: String,
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Res {
    rule_id: &'static str,
    level: &'static str,
    message: Msg,
    locations: Vec<Loc>,
    partial_fingerprints: Value,
    properties: Value,
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Loc {
    physical_location: Phys,
    logical_locations: Vec<Logical>,
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Phys {
    artifact_location: Art,
    region: Region,
}
#[derive(Serialize)]
struct Art {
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
#[derive(Serialize)]
struct RunProps {
    note: String,
    summary: Summary,
}

pub fn sanitize_artifact_uri(raw: &str) -> String {
    let t = raw.trim();
    if t.is_empty() || t == "-" || t == "stdin" {
        return "cbom.json".into();
    }
    let mut s = t;
    while let Some(r) = s.strip_prefix("./") {
        s = r;
    }
    while let Some(r) = s.strip_prefix("../") {
        s = r;
    }
    let s = s.strip_prefix('/').unwrap_or(s);
    let c = crate::cli::clean_path(s);
    if c == "." || c.is_empty() || c.starts_with("..") { "cbom.json".into() } else { c }
}

fn locations_summary(a: &AssetAssessment) -> String {
    let mut parts = Vec::new();
    if let Some(f) = a.locations.first() {
        if f.line > 0 {
            parts.push(format!("{}:{}", f.file, f.line));
        } else if !f.file.is_empty() {
            parts.push(f.file.clone());
        }
        if a.locations.len() > 1 {
            parts.push(format!("+{} more", a.locations.len() - 1));
        }
    }
    if !a.services.is_empty() {
        parts.push(format!("svc:{}", a.services.join(",")));
    }
    if parts.is_empty() { "-".into() } else { parts.join(" ") }
}

fn dash(s: &str) -> String {
    if s.trim().is_empty() { "-".into() } else { s.into() }
}

fn esc(s: &str) -> String {
    s.replace("\r\n", " ").replace('\n', " ").replace('|', "\\|")
}
