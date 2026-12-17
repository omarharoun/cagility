//! Port of internal/cbom: deterministic CycloneDX 1.7 CBOM from observations, plus validation.
use crate::cdx::*;
use crate::gojson;
use crate::groups;
use crate::model::*;
use crate::report;
use chrono::{DateTime, Utc};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

pub struct EmitOptions<'a> {
    pub tool_version: String,
    pub serial_number: String,
    pub timestamp: Option<DateTime<Utc>>,
    pub redactor: Option<&'a report::redact::Redactor>,
}

impl Default for EmitOptions<'_> {
    fn default() -> Self {
        EmitOptions { tool_version: String::new(), serial_number: String::new(), timestamp: None, redactor: None }
    }
}

pub fn emit(obs: &[Observation], opts: &EmitOptions) -> String {
    gojson::encode_indent_noescape(&build(obs, opts))
}

fn short_hash(raw: &str, n: usize) -> String {
    hex::encode(&Sha256::digest(raw.as_bytes())[..n])
}

pub fn sanitize_ref(s: &str) -> String {
    let mut b = String::new();
    let mut prev_dash = false;
    for c in s.trim().chars() {
        if c.is_ascii_alphanumeric() || c == '.' || c == '_' || c == '-' {
            b.push(c);
            prev_dash = false;
        } else if !prev_dash && !b.is_empty() {
            b.push('-');
            prev_dash = true;
        }
    }
    let out = b.trim_matches('-');
    if out.is_empty() { "item".into() } else { out.into() }
}

pub fn protocol_ref(v: &str) -> String {
    format!("crypto:protocol:tls:{}", sanitize_ref(v))
}

pub fn group_ref(g: &NegotiatedGroup) -> String {
    let label = sanitize_ref(&g.name);
    if g.codepoint.is_empty() {
        format!("crypto:algorithm:group:{label}-{}", short_hash(&g.name, 4))
    } else {
        format!("crypto:algorithm:group:{label}-{}", sanitize_ref(&g.codepoint))
    }
}

pub fn cert_ref(alg: &str) -> String {
    format!("crypto:algorithm:cert:{}-{}", sanitize_ref(alg), short_hash(alg, 4))
}

#[derive(Default)]
struct ProtoAccum {
    version: String,
    suites: BTreeMap<String, BTreeSet<String>>,
    alg_refs: BTreeSet<String>,
}

pub fn build(obs: &[Observation], opts: &EmitOptions) -> Bom {
    let mut work: Vec<Observation> = match opts.redactor {
        Some(r) => r.redact_observations(obs),
        None => obs.to_vec(),
    };
    report::sort_observations(&mut work);

    let mut order: Vec<String> = Vec::new();
    let mut endpoints: BTreeMap<String, (String, Vec<&Observation>)> = BTreeMap::new();
    let mut protocols: BTreeMap<String, ProtoAccum> = BTreeMap::new();
    let mut group_algs: BTreeMap<String, NegotiatedGroup> = BTreeMap::new();
    let mut cert_algs: BTreeMap<String, String> = BTreeMap::new();
    let mut svc_deps: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut all_algs: BTreeSet<String> = BTreeSet::new();

    for o in &work {
        let key = o.target.canonical_key();
        let ep = endpoints.entry(key.clone()).or_insert_with(|| {
            order.push(key.clone());
            (format!("service:{}", short_hash(&key, 8)), vec![])
        });
        ep.1.push(o);
        let ep_ref = ep.0.clone();
        let deps = svc_deps.entry(ep_ref).or_default();
        let mut alg_refs = Vec::new();
        let mut group_name = String::new();
        if let Some(g) = o.negotiated_group.as_ref().filter(|g| !g.name.is_empty()) {
            let r = group_ref(g);
            group_algs.insert(r.clone(), g.clone());
            all_algs.insert(r.clone());
            alg_refs.push(r);
            group_name = g.name.clone();
        }
        if !o.cert_algorithm.is_empty() {
            let r = cert_ref(&o.cert_algorithm);
            cert_algs.insert(r.clone(), o.cert_algorithm.clone());
            all_algs.insert(r.clone());
            alg_refs.push(r);
        }
        if !o.tls_version.is_empty() {
            let pref = protocol_ref(&o.tls_version);
            let pa = protocols.entry(pref.clone()).or_insert_with(|| ProtoAccum { version: o.tls_version.clone(), ..Default::default() });
            if !o.cipher_suite.is_empty() {
                let set = pa.suites.entry(o.cipher_suite.clone()).or_default();
                if !group_name.is_empty() {
                    set.insert(group_name);
                }
            }
            pa.alg_refs.extend(alg_refs);
            deps.insert(pref);
        } else {
            deps.extend(alg_refs);
        }
    }

    let dep = |r: &str, set: &BTreeSet<String>| Dependency {
        r#ref: r.into(),
        depends_on: (!set.is_empty()).then(|| set.iter().cloned().collect()),
        provides: None,
    };
    let mut services = Vec::new();
    let mut dependencies = Vec::new();
    for key in &order {
        let (r, eobs) = &endpoints[key];
        services.push(build_service(r, eobs));
        dependencies.push(dep(r, &svc_deps[r]));
    }
    let mut components = Vec::new();
    for (r, pa) in &protocols {
        let suites: Vec<CipherSuite> = pa
            .suites
            .iter()
            .map(|(name, gs)| CipherSuite {
                name: name.clone(),
                tls_groups: (!gs.is_empty()).then(|| gs.iter().cloned().collect()),
                ..Default::default()
            })
            .collect();
        components.push(Component {
            bom_ref: r.clone(),
            kind: "cryptographic-asset".into(),
            name: format!("TLS {}", pa.version),
            version: pa.version.clone(),
            crypto_properties: Some(CryptoProperties {
                asset_type: "protocol".into(),
                protocol_properties: Some(ProtocolProperties {
                    kind: "tls".into(),
                    version: pa.version.clone(),
                    cipher_suites: (!suites.is_empty()).then_some(suites),
                    ..Default::default()
                }),
                ..Default::default()
            }),
            ..Default::default()
        });
        dependencies.push(dep(r, &pa.alg_refs));
    }
    for (r, g) in &group_algs {
        components.push(build_group_component(r, g));
    }
    for (r, a) in &cert_algs {
        components.push(Component {
            bom_ref: r.clone(),
            kind: "cryptographic-asset".into(),
            name: a.clone(),
            properties: Some(vec![Property::new("cagility:assetRole", "certificate-signature")]),
            crypto_properties: Some(CryptoProperties {
                asset_type: "algorithm".into(),
                algorithm_properties: Some(classify_cert_algorithm(a)),
                ..Default::default()
            }),
            ..Default::default()
        });
    }
    for a in &all_algs {
        dependencies.push(Dependency { r#ref: a.clone(), ..Default::default() });
    }

    let mut bom = Bom::new();
    let ts = opts.timestamp.or_else(|| work.iter().map(|o| o.observed_at).max());
    bom.metadata = Some(Metadata {
        timestamp: ts.filter(|t| *t != gojson::zero_time()).map(|t| gojson::format_time_secs(&t)).unwrap_or_default(),
        tools: Some(ToolsChoice {
            components: Some(vec![Component {
                kind: "application".into(),
                name: "cagility".into(),
                version: opts.tool_version.clone(),
                ..Default::default()
            }]),
            ..Default::default()
        }),
        ..Default::default()
    });
    bom.services = (!services.is_empty()).then_some(services);
    bom.components = (!components.is_empty()).then_some(components);
    bom.dependencies = (!dependencies.is_empty()).then_some(dependencies);
    bom.serial_number = if opts.serial_number.is_empty() { serial_number(&work) } else { opts.serial_number.clone() };
    bom
}

fn build_service(r: &str, obs: &[&Observation]) -> Service {
    let t = &obs[0].target;
    let primary = obs.iter().find(|o| o.probe_mode == ProbeMode::PqOffered).unwrap_or(&obs[0]);
    let mut props = Vec::new();
    for (k, v) in [("cagility:namespace", &t.namespace), ("cagility:service", &t.service), ("cagility:sni", &t.sni)] {
        if !v.is_empty() {
            props.push(Property::new(k, v.as_str()));
        }
    }
    props.push(Property::new("cagility:outcome", primary.outcome.as_str()));
    props.push(Property::new("cagility:probeMode", primary.probe_mode.as_str()));
    if primary.outcome == Outcome::NegotiatedHybrid {
        props.push(Property::new("cagility:note", report::FIXED_HYBRID_WORDING));
    }
    if obs.len() > 1 {
        for o in obs {
            props.push(Property::new(&format!("cagility:probeOutcome:{}", o.probe_mode), o.outcome.as_str()));
        }
    }
    let flags: BTreeSet<&String> = obs.iter().flat_map(|o| o.flags.iter()).filter(|f| !f.is_empty()).collect();
    for f in flags {
        props.push(Property::new("cagility:flag", f.as_str()));
    }
    if !primary.error.is_empty() {
        props.push(Property::new("cagility:error", report::clean_single_line(&primary.error)));
    }
    Service {
        bom_ref: r.into(),
        name: t.display_name(),
        endpoints: (!t.host.is_empty() && t.port > 0).then(|| vec![format!("tls://{}", t.address())]),
        properties: Some(props),
        ..Default::default()
    }
}

fn classical_metadata(name: &str) -> Option<(&'static str, &'static str)> {
    match name.trim().to_lowercase().as_str() {
        "x25519" => Some(("ECDH", "other/Curve25519")),
        "p-256" | "curvep256" | "secp256r1" => Some(("ECDH", "nist/P-256")),
        "p-384" | "curvep384" | "secp384r1" => Some(("ECDH", "nist/P-384")),
        "p-521" | "curvep521" | "secp521r1" => Some(("ECDH", "nist/P-521")),
        _ => None,
    }
}

fn build_group_component(r: &str, ng: &NegotiatedGroup) -> Component {
    let reg = [&ng.codepoint, &ng.name].into_iter().filter(|s| !s.is_empty()).find_map(|s| groups::lookup_by_name(s));
    let mut alg = AlgorithmProperties::default();
    let mut props = vec![Property::new("cagility:assetRole", "key-exchange")];
    if !ng.codepoint.is_empty() {
        props.push(Property::new("cagility:groupCodepoint", ng.codepoint.as_str()));
    }
    match reg {
        Some(g) => {
            if g.hybrid {
                alg.primitive = "combiner".into();
                alg.crypto_functions = Some(vec!["keygen".into(), "encapsulate".into(), "decapsulate".into()]);
                props.push(Property::new("cagility:hybrid", "true"));
            } else {
                alg.primitive = "key-agree".into();
                alg.crypto_functions = Some(vec!["keygen".into()]);
                if let Some((f, c)) = classical_metadata(&g.name) {
                    alg.algorithm_family = f.into();
                    alg.elliptic_curve = c.into();
                }
                props.push(Property::new("cagility:hybrid", "false"));
            }
            if let Some(c) = g.components.as_ref().filter(|c| !c.is_empty()) {
                props.push(Property::new("cagility:components", c.join(",")));
            }
            if g.nist_quantum_security_level > 0 {
                alg.nist_quantum_security_level = Some(g.nist_quantum_security_level);
            }
        }
        None => {
            alg.primitive = "unknown".into();
            props.push(Property::new("cagility:hybrid", "false"));
        }
    }
    Component {
        bom_ref: r.into(),
        kind: "cryptographic-asset".into(),
        name: ng.name.clone(),
        properties: Some(props),
        crypto_properties: Some(CryptoProperties {
            asset_type: "algorithm".into(),
            algorithm_properties: Some(alg),
            ..Default::default()
        }),
        ..Default::default()
    }
}

fn classify_cert_algorithm(a: &str) -> AlgorithmProperties {
    let u = a.to_uppercase();
    let sig = || Some(vec!["sign".to_string(), "verify".to_string()]);
    let mk = |family: &str, curve: &str| AlgorithmProperties {
        primitive: "signature".into(),
        algorithm_family: family.into(),
        elliptic_curve: curve.into(),
        crypto_functions: sig(),
        ..Default::default()
    };
    if u.contains("ML-DSA") {
        mk("ML-DSA", "")
    } else if u.contains("SLH-DSA") {
        mk("SLH-DSA", "")
    } else if u.contains("ECDSA") {
        let curve = if u.contains("P256") || u.contains("P-256") {
            "nist/P-256"
        } else if u.contains("P384") || u.contains("P-384") {
            "nist/P-384"
        } else if u.contains("P521") || u.contains("P-521") {
            "nist/P-521"
        } else {
            ""
        };
        mk("ECDSA", curve)
    } else if u.contains("ED25519") {
        mk("EdDSA", "other/Ed25519")
    } else if u.contains("ED448") {
        mk("EdDSA", "other/Ed448")
    } else if u.contains("RSA") {
        let mut p = mk(if u.contains("PSS") { "RSASSA-PSS" } else { "RSASSA-PKCS1" }, "");
        if let Some(b) = ["2048", "3072", "4096"].iter().find(|b| u.contains(*b)) {
            p.parameter_set_identifier = b.to_string();
        }
        p
    } else {
        AlgorithmProperties { primitive: "unknown".into(), ..Default::default() }
    }
}

fn serial_number(obs: &[Observation]) -> String {
    let mut h = Sha256::new();
    h.update(b"cagility-cbom-v1\n");
    for o in obs {
        h.update(
            format!(
                "{}|{}|{}|{}|{}\n",
                o.target.canonical_key(),
                o.probe_mode,
                o.outcome.as_str(),
                o.tls_version,
                o.cert_algorithm
            )
            .as_bytes(),
        );
        if let Some(g) = &o.negotiated_group {
            h.update(format!("{}|{}\n", g.name, g.codepoint).as_bytes());
        }
    }
    uuid_from_digest(&h.finalize())
}

/// Formats the first 16 digest bytes as a version-4 style URN UUID.
pub fn uuid_from_digest(d: &[u8]) -> String {
    let mut b: [u8; 16] = d[..16].try_into().unwrap();
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let x = hex::encode(b);
    format!("urn:uuid:{}-{}-{}-{}-{}", &x[0..8], &x[8..12], &x[12..16], &x[16..20], &x[20..32])
}

const SCHEMAS: [(&str, &str); 4] = [
    ("bom-1.7.schema.json", include_str!("schemas/bom-1.7.schema.json")),
    ("cryptography-defs.schema.json", include_str!("schemas/cryptography-defs.schema.json")),
    ("jsf-0.82.schema.json", include_str!("schemas/jsf-0.82.schema.json")),
    ("spdx.schema.json", include_str!("schemas/spdx.schema.json")),
];

/// Port of cbom.ValidateJSON: offline validation against the embedded CycloneDX 1.7 schemas.
pub fn validate_json(data: &str) -> Result<(), String> {
    const BASE: &str = "http://cyclonedx.org/schema/";
    let mut opts = jsonschema::options().should_validate_formats(false);
    let mut main = Value::Null;
    for (name, raw) in SCHEMAS {
        let doc: Value = serde_json::from_str(raw).map_err(|e| format!("parse schema {name}: {e}"))?;
        if name == SCHEMAS[0].0 {
            main = doc.clone();
        }
        let res = jsonschema::Resource::from_contents(doc).map_err(|e| format!("register schema {name}: {e}"))?;
        opts = opts.with_resource(format!("{BASE}{name}"), res);
    }
    let validator = opts.build(&main).map_err(|e| format!("compile CycloneDX 1.7 schema: {e}"))?;
    let inst: Value = serde_json::from_str(data).map_err(|e| format!("parse CBOM JSON: {e}"))?;
    let errs: Vec<String> = validator.iter_errors(&inst).map(|e| format!("{e} at {}", e.instance_path)).collect();
    if errs.is_empty() {
        Ok(())
    } else {
        Err(format!("validate CBOM against CycloneDX 1.7 schema: {}", errs.join("; ")))
    }
}
