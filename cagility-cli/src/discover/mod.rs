//! Port of internal/discover (targets files, CLI args, stdin; Kubernetes in kube.rs).
pub mod kube;

use crate::model::Target;
use crate::yamlnode::{self, Kind, Node};
use std::collections::{BTreeMap, HashMap};
use std::net::Ipv6Addr;

pub const DEFAULT_PORT: i64 = 443;

#[derive(Debug, Clone)]
pub struct FieldError {
    pub line: usize,
    pub message: String,
}

pub fn validation_error(errs: &[FieldError]) -> String {
    let mut s = format!("target validation failed ({} error(s)):", errs.len());
    for e in errs {
        s.push_str(&format!("\n  line {}: {}", e.line, e.message));
    }
    s
}

fn fe(line: usize, message: impl Into<String>) -> FieldError {
    FieldError { line: line.max(1), message: message.into() }
}

pub fn parse_target_spec(raw: &str) -> Result<Target, String> {
    let spec = raw.trim();
    if spec.is_empty() {
        return Err("target must not be empty; expected host or host:port".into());
    }
    if spec.contains("://") {
        return Err(format!("invalid target {raw:?}: URL schemes are not supported; pass host or host:port (for example, example.com or example.com:8443)"));
    }
    if spec.contains(['/', '?', '#', '@']) {
        return Err(format!("invalid target {raw:?}: paths, queries, fragments, and userinfo are not supported; expected host or host:port"));
    }
    if spec.chars().any(char::is_whitespace) {
        return Err(format!("invalid target {raw:?}: whitespace is not allowed in host or host:port"));
    }
    let (host, port) = split_host_port(spec, raw)?;
    Ok(Target { host: host.clone(), port, sni: host, ..Default::default() })
}

fn parse_port(p: &str, raw: &str) -> Result<i64, String> {
    if p.is_empty() {
        return Err(format!("invalid target {raw:?}: port must not be empty"));
    }
    match p.parse::<i64>() {
        Ok(n) if (1..=65535).contains(&n) => Ok(n),
        _ => Err(format!("invalid target {raw:?}: port must be an integer between 1 and 65535")),
    }
}

fn split_host_port(spec: &str, raw: &str) -> Result<(String, i64), String> {
    let bad6 = || format!("invalid target {raw:?}: bracketed host must be a valid IPv6 literal");
    if let Some(rest) = spec.strip_prefix('[') {
        if let Some(host) = rest.strip_suffix(']') {
            host.parse::<Ipv6Addr>().map_err(|_| bad6())?;
            return Ok((host.into(), DEFAULT_PORT));
        }
        let Some((host, port)) = rest.split_once("]:") else {
            return Err(format!("invalid target {raw:?}: expected [ipv6]:port (address {spec}: missing port in address)"));
        };
        host.parse::<Ipv6Addr>().map_err(|_| bad6())?;
        return Ok((host.into(), parse_port(port, raw)?));
    }
    if spec.contains(['[', ']']) {
        return Err(format!("invalid target {raw:?}: unexpected brackets; use [ipv6]:port for IPv6 addresses"));
    }
    match spec.matches(':').count() {
        0 => Ok((spec.into(), DEFAULT_PORT)),
        1 => {
            let (h, p) = spec.split_once(':').unwrap();
            if h.is_empty() {
                return Err(format!("invalid target {raw:?}: host must not be empty"));
            }
            Ok((h.into(), parse_port(p, raw)?))
        }
        _ if spec.parse::<Ipv6Addr>().is_ok() => Ok((spec.into(), DEFAULT_PORT)),
        _ => Err(format!("invalid target {raw:?}: wrap IPv6 addresses with a port in brackets (for example, [::1]:8443)")),
    }
}

pub fn parse_target_args(args: &[String]) -> Result<Vec<Target>, String> {
    args.iter().map(|a| parse_target_spec(a)).collect()
}

fn looks_like_yaml(data: &str) -> bool {
    for line in data.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        return t == "---"
            || t.starts_with("--- ")
            || t == "-"
            || t.starts_with("- ")
            || t == "[]"
            || t.strip_prefix('[').is_some_and(|r| r.trim_start().starts_with('{'));
    }
    false
}

pub fn from_reader(data: &str) -> Result<Vec<Target>, String> {
    if looks_like_yaml(data) {
        return parse_targets(data).map_err(|e| format!("validate YAML targets input: {e}"));
    }
    let mut targets = Vec::new();
    let mut errs = Vec::new();
    for (i, line) in data.lines().enumerate() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        match parse_target_spec(t) {
            Ok(x) => targets.push(x),
            Err(e) => errs.push(fe(i + 1, e)),
        }
    }
    if !errs.is_empty() {
        return Err(validation_error(&errs));
    }
    if targets.is_empty() {
        return Err(validation_error(&[fe(1, "no targets found in input")]));
    }
    Ok(targets)
}

pub fn from_file(path: &str) -> Result<Vec<Target>, String> {
    let cleaned = crate::cli::clean_path(path);
    let data = std::fs::read_to_string(&cleaned).map_err(|e| format!("read targets file {cleaned}: {}", crate::cli::io_err(&e)))?;
    parse_targets(&data).map_err(|e| format!("validate targets file {cleaned}: {e}"))
}

pub fn parse_targets(data: &str) -> Result<Vec<Target>, String> {
    let (docs, doc_lines) = yamlnode::parse_all(data).map_err(|e| format!("parse YAML: {e}"))?;
    if docs.len() > 1 {
        let line = doc_lines.get(1).copied().unwrap_or(1);
        return Err(validation_error(&[fe(line, "multiple YAML documents are not supported")]));
    }
    let Some(root) = docs.first() else {
        return Err(validation_error(&[fe(1, "empty YAML document; expected a list of targets")]));
    };
    if root.kind != Kind::Sequence {
        return Err(validation_error(&[fe(root.line, "expected a YAML list of targets")]));
    }
    let mut targets = Vec::new();
    let mut errs = Vec::new();
    for elem in &root.content {
        match parse_target_node(elem) {
            Ok(t) => targets.push(t),
            Err(mut e) => errs.append(&mut e),
        }
    }
    if !errs.is_empty() {
        return Err(validation_error(&errs));
    }
    Ok(targets)
}

fn kind_name(n: &Node) -> &'static str {
    match n.kind {
        Kind::Sequence => "sequence",
        Kind::Mapping => "mapping",
        Kind::Scalar => "scalar",
    }
}

fn tag_name(n: &Node) -> String {
    match n.tag.as_str() {
        "!!null" => "null",
        "!!bool" => "boolean",
        "!!int" => "integer",
        "!!float" => "float",
        "!!str" => "string",
        other => other,
    }
    .to_string()
}

fn parse_target_node(node: &Node) -> Result<Target, Vec<FieldError>> {
    if node.kind != Kind::Mapping {
        return Err(vec![fe(node.line, "target entry must be a YAML mapping")]);
    }
    let mut t = Target::default();
    let mut errs = Vec::new();
    let mut seen: HashMap<String, usize> = HashMap::new();
    let (mut has_host, mut has_port) = (false, false);
    for (k, v) in node.pairs() {
        if k.kind != Kind::Scalar || k.tag != "!!str" {
            errs.push(fe(k.line, "target field name must be a string"));
            continue;
        }
        let field = k.value.as_str();
        if let Some(prev) = seen.get(field) {
            errs.push(fe(k.line, format!("duplicate field {field:?} (first defined on line {prev})")));
            continue;
        }
        seen.insert(field.to_string(), k.line);
        let string_field = |required: bool, errs: &mut Vec<FieldError>| -> Option<String> {
            if !required && v.is_null() {
                return Some(String::new());
            }
            if v.kind != Kind::Scalar {
                errs.push(fe(v.line, format!("field {field:?} must be a string, got non-scalar {}", kind_name(v))));
                return None;
            }
            if v.tag != "!!str" {
                let want = if required { "a non-empty string" } else { "a string" };
                errs.push(fe(v.line, format!("field {field:?} must be {want}, got {}", tag_name(v))));
                return None;
            }
            let s = v.value.trim().to_string();
            if required && s.is_empty() {
                errs.push(fe(v.line, format!("field {field:?} must not be empty")));
                return None;
            }
            Some(s)
        };
        match field {
            "host" => {
                has_host = true;
                if let Some(s) = string_field(true, &mut errs) {
                    t.host = s;
                }
            }
            "port" => {
                has_port = true;
                if let Some(p) = parse_port_node(v, &mut errs) {
                    t.port = p;
                }
            }
            "sni" => t.sni = string_field(false, &mut errs).unwrap_or_default(),
            "namespace" => t.namespace = string_field(false, &mut errs).unwrap_or_default(),
            "service" => t.service = string_field(false, &mut errs).unwrap_or_default(),
            "labels" => t.labels = parse_labels(v, &mut errs),
            _ => errs.push(fe(k.line, format!("unknown field {field:?}"))),
        }
    }
    if !has_host {
        errs.push(fe(node.line, "missing required field \"host\""));
    }
    if !has_port {
        errs.push(fe(node.line, "missing required field \"port\""));
    }
    if errs.is_empty() { Ok(t) } else { Err(errs) }
}

fn parse_port_node(v: &Node, errs: &mut Vec<FieldError>) -> Option<i64> {
    const P: &str = "field \"port\" must be an integer between 1 and 65535";
    if v.kind != Kind::Scalar {
        errs.push(fe(v.line, format!("{P}, got non-scalar {}", kind_name(v))));
        return None;
    }
    if v.tag != "!!int" {
        errs.push(fe(v.line, format!("{P}, got {}", tag_name(v))));
        return None;
    }
    let raw = v.value.replace('_', "");
    let (neg, body) = match raw.strip_prefix('-') {
        Some(b) => (true, b.to_string()),
        None => (false, raw.trim_start_matches('+').to_string()),
    };
    let parsed = if let Some(h) = body.strip_prefix("0x") {
        i64::from_str_radix(h, 16)
    } else if let Some(o) = body.strip_prefix("0o") {
        i64::from_str_radix(o, 8)
    } else if let Some(b) = body.strip_prefix("0b") {
        i64::from_str_radix(b, 2)
    } else {
        body.parse()
    };
    let port = match parsed {
        Ok(n) => if neg { -n } else { n },
        Err(e) => {
            errs.push(fe(v.line, format!("field \"port\" must be a valid integer ({:?}): {e}", v.value)));
            return None;
        }
    };
    if !(1..=65535).contains(&port) {
        errs.push(fe(v.line, format!("field \"port\" must be between 1 and 65535 (got {port})")));
        return None;
    }
    Some(port)
}

fn parse_labels(v: &Node, errs: &mut Vec<FieldError>) -> BTreeMap<String, String> {
    let mut labels = BTreeMap::new();
    if v.is_null() {
        return labels;
    }
    if v.kind != Kind::Mapping {
        errs.push(fe(v.line, format!("field \"labels\" must be a mapping of string keys to string values, got {}", kind_name(v))));
        return labels;
    }
    let mut seen: HashMap<String, usize> = HashMap::new();
    for (k, val) in v.pairs() {
        if k.kind != Kind::Scalar || k.tag != "!!str" || k.value.trim().is_empty() {
            errs.push(fe(k.line, "label key must be a non-empty string"));
            continue;
        }
        if let Some(prev) = seen.get(&k.value) {
            errs.push(fe(k.line, format!("duplicate label key {:?} (first defined on line {prev})", k.value)));
            continue;
        }
        seen.insert(k.value.clone(), k.line);
        if val.kind != Kind::Scalar || val.tag != "!!str" {
            errs.push(fe(val.line, format!("label {:?} value must be a string", k.value)));
            continue;
        }
        labels.insert(k.value.clone(), val.value.clone());
    }
    labels
}

pub fn filter_by_namespaces(targets: Vec<Target>, namespaces: &[String]) -> Vec<Target> {
    crate::runner::filter_by_namespaces(&targets, namespaces)
}

/// net.SplitHostPort semantics: "host:port" or "[v6]:port", port returned unparsed.
pub fn go_split_host_port(s: &str) -> Result<(String, String), String> {
    if let Some(rest) = s.strip_prefix('[') {
        let (host, after) = rest.split_once(']').ok_or_else(|| format!("address {s}: missing ']' in address"))?;
        let port = after.strip_prefix(':').ok_or_else(|| format!("address {s}: missing port in address"))?;
        return Ok((host.into(), port.into()));
    }
    let (host, port) = s.rsplit_once(':').ok_or_else(|| format!("address {s}: missing port in address"))?;
    if host.contains(':') {
        return Err(format!("address {s}: too many colons in address"));
    }
    Ok((host.into(), port.into()))
}

/// net.JoinHostPort: brackets hosts that contain a colon.
pub fn join_host_port(host: &str, port: i64) -> String {
    if host.contains(':') { format!("[{host}]:{port}") } else { format!("{host}:{port}") }
}
