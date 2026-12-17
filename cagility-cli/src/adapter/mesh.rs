//! Shared pieces of the istio and consul adapters: block-YAML editing, sigs.k8s.io/yaml-style
//! rendering, and the helpers both Go packages duplicate.
use super::*;
use crate::cli::{clean_path, io_err};
use crate::compat;
use serde_json::Value;
use sha2::{Digest, Sha256};

// ---------- helpers duplicated in both Go adapters ----------

pub fn deterministic_id(prefix: &str, parts: &[&str]) -> String {
    let mut h = Sha256::new();
    h.update(prefix.as_bytes());
    for p in parts {
        h.update([0u8]);
        h.update(p.as_bytes());
    }
    format!("{prefix}-{}", &hex::encode(h.finalize())[..12])
}

pub fn sanitize_slug(s: &str, fallback: &str) -> String {
    let out: String = s.chars().map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '-' }).collect();
    let t = out.trim_matches('-');
    if t.is_empty() { fallback.into() } else { t.into() }
}

pub fn write_if_different(path: &str, content: &str) -> Result<bool, String> {
    let p = clean_path(path);
    if std::fs::read_to_string(&p).is_ok_and(|e| e == content) {
        return Ok(false);
    }
    crate::cli::write_private(&p, content).map_err(|e| format!("write artifact {p}: open {p}: {}", io_err(&e)))?;
    Ok(true)
}

pub fn labels_match(actual: &Map, required: &Map) -> bool {
    required.iter().all(|(k, v)| actual.get(k).map(|s| s.as_str()).unwrap_or("") == v)
}

pub fn normalize_namespaces(ns: &[String]) -> Vec<String> {
    let mut out: Vec<String> = ns.iter().map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect();
    out.sort();
    out.dedup();
    out
}

pub fn first_non_empty(vals: &[&str]) -> String {
    vals.iter().map(|v| v.trim()).find(|v| !v.is_empty()).unwrap_or("").to_string()
}

pub fn resolve_desired_curves(requested: &[String], keep_fallback: bool) -> Result<Vec<String>, String> {
    let mut curves: Vec<String> = vec![];
    let mut add = |raw: &str, curves: &mut Vec<String>| -> Result<(), String> {
        let t = raw.trim();
        if t.is_empty() {
            return Ok(());
        }
        let g = crate::groups::lookup_by_name(t).ok_or_else(|| format!("unknown key-exchange group {t:?}"))?;
        if !curves.contains(&g.name.to_string()) {
            curves.push(g.name.to_string());
        }
        Ok(())
    };
    if requested.is_empty() {
        add("X25519MLKEM768", &mut curves)?;
    } else {
        for g in requested {
            add(g, &mut curves)?;
        }
    }
    if curves.is_empty() {
        return Err("desired curves must not be empty".into());
    }
    if keep_fallback && !curves.iter().any(|c| crate::groups::lookup_by_name(c).is_some_and(|g| !g.hybrid)) {
        add("X25519", &mut curves)?;
    }
    Ok(curves)
}

/// One compat check in the istio/consul style; pushes a precheck or fails closed.
pub fn compat_precheck(comp: &str, ver: &str, group: &str, allow_unknown: bool, prechecks: &mut Vec<Precheck>) -> Result<(), String> {
    let r = compat::check(comp, ver, group);
    match r.status {
        compat::Status::Supported => prechecks.push(Precheck::new("compat", r.reason, true)),
        compat::Status::Unsupported => return Err(format!("{comp} version check failed: {}", r.reason)),
        compat::Status::Unknown if !allow_unknown => return Err(format!("{comp} version check failed closed: {}", r.reason)),
        compat::Status::Unknown => {
            prechecks.push(Precheck::new("compat-override", format!("AllowUnknownVersions enabled: {}", r.reason), false))
        }
    }
    Ok(())
}

/// Manifest files to inspect: scope paths, else configured paths plus matching files in the directory.
pub fn collect_files(scope: &Scope, paths: &[String], dir: &str, exts: &[&str], what: &str) -> Result<(Vec<String>, bool), String> {
    if !scope.paths.is_empty() {
        let mut out: Vec<String> = scope.paths.iter().map(|p| p.trim()).filter(|p| !p.is_empty()).map(clean_path).collect();
        out.sort();
        return Ok((out, true));
    }
    let mut files: Vec<String> = vec![];
    for p in paths {
        if !files.contains(p) {
            files.push(p.clone());
        }
    }
    if !dir.is_empty() {
        let d = clean_path(dir);
        let rd = std::fs::read_dir(&d).map_err(|e| format!("read {what} directory {dir}: open {d}: {}", io_err(&e)))?;
        for e in rd.flatten() {
            if e.file_type().is_ok_and(|t| t.is_dir()) {
                continue;
            }
            let name = e.file_name().to_string_lossy().into_owned();
            let ext = name.rfind('.').map(|i| name[i..].to_lowercase()).unwrap_or_default();
            if !exts.contains(&ext.as_str()) {
                continue;
            }
            let full = clean_path(&format!("{dir}/{name}"));
            if !files.contains(&full) {
                files.push(full);
            }
        }
    }
    files.sort();
    Ok((files, !paths.is_empty()))
}

pub fn ext_of(p: &str) -> String {
    let base = p.rsplit('/').next().unwrap_or(p);
    base.rfind('.').map(|i| base[i..].to_lowercase()).unwrap_or_default()
}

pub fn base_name(p: &str) -> String {
    p.trim_end_matches('/').rsplit('/').next().unwrap_or(p).to_string()
}

/// Shared pr-mode apply: write the manifest and patch artifacts.
pub fn apply_pr_artifacts(plan: &Plan, default_out: &str, slug_fallback: &str, ext: &str, mut r: Receipt) -> Result<Receipt, String> {
    let out = first_non_empty(&[plan.metadata.get("outputDir").map(|s| s.as_str()).unwrap_or(""), default_out]);
    if out.is_empty() {
        return Err("output directory is required for pr apply mode".into());
    }
    let out = clean_path(&out);
    crate::cli::mkdir_all(&out).map_err(|e| format!("create pr output directory {out}: {e}"))?;
    let slug = sanitize_slug(&plan.asset_id, slug_fallback);
    let manifest = clean_path(&format!("{out}/{slug}{ext}"));
    let patch = clean_path(&format!("{out}/{slug}.patch"));
    let content = match plan.metadata.get("renderedManifest").filter(|s| !s.is_empty()) {
        Some(m) => m.clone(),
        None => plan.changes[0].after.clone(),
    };
    let patch_content = if plan.diff.is_empty() { plan.changes[0].diff.clone() } else { plan.diff.clone() };
    let c1 = write_if_different(&manifest, &content)?;
    let c2 = write_if_different(&patch, &patch_content)?;
    r.changed = c1 || c2;
    r.artifacts = vec![manifest.clone(), patch.clone()];
    r.new_state = [(manifest, content), (patch, patch_content)].into_iter().collect();
    Ok(r)
}

/// Shared direct-mode file apply: write each change, remembering prior contents.
pub fn apply_direct_files(plan: &Plan, read_what: &str, write_what: &str, mut r: Receipt) -> Result<Receipt, String> {
    let (mut prior, mut new) = (Map::new(), Map::new());
    for c in &plan.changes {
        let p = clean_path(&c.path);
        let cur = std::fs::read_to_string(&p).map_err(|e| format!("read {read_what} {p} before apply: open {p}: {}", io_err(&e)))?;
        if cur == c.after {
            continue;
        }
        crate::cli::write_private(&p, &c.after).map_err(|e| format!("write {write_what} {p}: open {p}: {}", io_err(&e)))?;
        prior.insert(p.clone(), cur);
        new.insert(p, c.after.clone());
    }
    r.changed = !prior.is_empty();
    if r.changed {
        r.prior_state = prior;
        r.new_state = new;
    }
    Ok(r)
}

/// Shared rollback for pr artifacts and direct file edits; returns false when the caller must handle it.
pub fn rollback_files(r: &Receipt, missing: &str, restore_what: &str) -> Result<(), String> {
    if effective_mode(&r.mode) == MODE_PR {
        for a in &r.artifacts {
            let p = clean_path(a);
            match std::fs::remove_file(&p) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                    return Err(format!("remove pr artifact {p}: remove {p}: {}", io_err(&e)));
                }
                _ => {}
            }
        }
        return Ok(());
    }
    if r.prior_state.is_empty() {
        return Err(missing.into());
    }
    for (p, v) in &r.prior_state {
        let p = clean_path(p);
        crate::cli::write_private(&p, v).map_err(|e| format!("restore {restore_what} {p}: open {p}: {}", io_err(&e)))?;
    }
    Ok(())
}

// ---------- surgical block-YAML editing (yaml.v3 SetIndent(2) layout) ----------

// shortcut: edits block-style YAML in place instead of re-encoding through a yaml.v3 node tree.
// Same bytes as Go for yaml.v3-formatted input; other input keeps its own layout (Go normalises it).
pub struct Yaml {
    lines: Vec<String>,
}

#[derive(Clone, Copy)]
struct Region {
    start: usize,
    end: usize,
    indent: usize,
}

fn indent_of(l: &str) -> usize {
    l.len() - l.trim_start_matches(' ').len()
}

fn is_content(l: &str) -> bool {
    let t = l.trim();
    !t.is_empty() && !t.starts_with('#')
}

fn key_of(l: &str) -> Option<(&str, &str)> {
    let t = l.trim_start();
    let (k, rest) = if let Some(r) = t.strip_prefix('"') {
        let i = r.find('"')?;
        (&r[..i], r[i + 1..].strip_prefix(':')?)
    } else if let Some(r) = t.strip_prefix('\'') {
        let i = r.find('\'')?;
        (&r[..i], r[i + 1..].strip_prefix(':')?)
    } else {
        let i = t.find(": ").or_else(|| t.ends_with(':').then(|| t.len() - 1))?;
        (&t[..i], &t[i + 1..])
    };
    Some((k, rest.trim()))
}

fn inline_value(v: &str) -> &str {
    // drop a trailing comment from an inline value
    match v.find(" #") {
        Some(i) => v[..i].trim(),
        None if v.starts_with('#') => "",
        None => v,
    }
}

impl Yaml {
    pub fn parse(src: &str) -> Self {
        let body = src.strip_suffix('\n').unwrap_or(src);
        let lines = if body.is_empty() { vec![] } else { body.split('\n').map(String::from).collect() };
        Yaml { lines }
    }

    pub fn render(&self) -> String {
        if self.lines.is_empty() {
            return "{}\n".into();
        }
        self.lines.join("\n") + "\n"
    }

    fn root(&self) -> Region {
        let skip_doc = self.lines.first().is_some_and(|l| l.trim() == "---") as usize;
        let indent = self.lines.iter().find(|l| is_content(l)).map(|l| indent_of(l)).unwrap_or(0);
        Region { start: skip_doc, end: self.lines.len(), indent }
    }

    fn find(&self, r: Region, key: &str) -> Option<usize> {
        (r.start..r.end).find(|&i| {
            let l = &self.lines[i];
            is_content(l) && indent_of(l) == r.indent && key_of(l).is_some_and(|(k, _)| k == key)
        })
    }

    /// End (exclusive) of the value of the key at line i.
    fn value_end(&self, i: usize, end: usize) -> usize {
        let ki = indent_of(&self.lines[i]);
        let mut j = i + 1;
        let mut last = i + 1;
        while j < end {
            let l = &self.lines[j];
            if is_content(l) {
                let ind = indent_of(l);
                let t = &l[ind..];
                if ind < ki || (ind == ki && !(t == "-" || t.starts_with("- "))) {
                    break;
                }
                last = j + 1;
            } else if !l.trim().is_empty() && indent_of(l) > ki {
                last = j + 1;
            }
            j += 1;
        }
        last
    }

    fn child(&self, i: usize, end: usize) -> Region {
        let vend = self.value_end(i, end);
        let ki = indent_of(&self.lines[i]);
        let indent = (i + 1..vend).map(|j| &self.lines[j]).find(|l| is_content(l)).map(|l| indent_of(l)).unwrap_or(ki + 2);
        Region { start: i + 1, end: vend, indent }
    }

    fn region_end(&self, r: Region) -> usize {
        let mut e = r.end;
        while e > r.start && !is_content(&self.lines[e - 1]) {
            e -= 1;
        }
        e
    }

    /// Mapping region at path, if every key exists and holds a block mapping.
    fn region(&self, path: &[&str]) -> Option<Region> {
        let mut r = self.root();
        for k in path {
            let i = self.find(r, k)?;
            let (_, v) = key_of(&self.lines[i])?;
            if !inline_value(v).is_empty() {
                return None;
            }
            let c = self.child(i, r.end);
            if (c.start..c.end).map(|j| &self.lines[j]).find(|l| is_content(l)).is_some_and(|l| l.trim_start().starts_with('-')) {
                return None;
            }
            r = c;
        }
        Some(r)
    }

    pub fn has_mapping(&self, path: &[&str]) -> bool {
        self.region(path).is_some()
    }

    /// Makes every key on path a block mapping (yaml.v3 ensureMappingChild) and returns its region.
    fn ensure(&mut self, path: &[&str]) -> Region {
        let mut r = self.root();
        for k in path {
            if let Some(i) = self.find(r, k) {
                let (_, v) = key_of(&self.lines[i]).unwrap();
                let c = self.child(i, r.end);
                let is_seq = (c.start..c.end).map(|j| &self.lines[j]).find(|l| is_content(l)).is_some_and(|l| l.trim_start().starts_with('-'));
                if inline_value(v).is_empty() && !is_seq {
                    r = c;
                    continue;
                }
                let ind = indent_of(&self.lines[i]);
                self.lines[i] = format!("{}{k}:", " ".repeat(ind));
                self.lines.drain(c.start..c.end);
                r = Region { start: i + 1, end: i + 1, indent: ind + 2 };
            } else {
                let at = self.region_end(r);
                self.lines.insert(at, format!("{}{k}:", " ".repeat(r.indent)));
                r = Region { start: at + 1, end: at + 1, indent: r.indent + 2 };
            }
        }
        r
    }

    fn replace_value(&mut self, r: Region, key: &str, lines: Vec<String>, inline: &str) {
        let head = |ind: usize| format!("{}{key}:{}", " ".repeat(ind), if inline.is_empty() { String::new() } else { format!(" {inline}") });
        if let Some(i) = self.find(r, key) {
            let vend = self.value_end(i, r.end);
            let ind = indent_of(&self.lines[i]);
            self.lines[i] = head(ind);
            self.lines.splice(i + 1..vend, lines);
        } else {
            let at = self.region_end(r);
            let mut new = vec![head(r.indent)];
            new.extend(lines);
            self.lines.splice(at..at, new);
        }
    }

    /// Sets key under the mapping at path to a block sequence of plain strings.
    pub fn set_seq(&mut self, path: &[&str], key: &str, values: &[String]) {
        let r = self.ensure(path);
        let ind = self.find(r, key).map(|i| indent_of(&self.lines[i])).unwrap_or(r.indent);
        let items = values.iter().map(|v| format!("{}- {}", " ".repeat(ind + 2), yaml_v3_scalar(v))).collect();
        self.replace_value(r, key, items, "");
    }

    pub fn set_scalar(&mut self, path: &[&str], key: &str, value: &str) {
        let r = self.ensure(path);
        self.replace_value(r, key, vec![], &yaml_v3_scalar(value));
    }

    /// Text of a scalar value (block literal or inline) of key at path.
    pub fn block_scalar(&self, path: &[&str], key: &str) -> Option<String> {
        let r = self.region(path)?;
        let i = self.find(r, key)?;
        let (_, v) = key_of(&self.lines[i])?;
        let v = inline_value(v);
        if v.starts_with('|') || v.starts_with('>') {
            let vend = self.value_end(i, r.end);
            let body = &self.lines[i + 1..vend];
            let ci = body.iter().filter(|l| !l.trim().is_empty()).map(|l| indent_of(l)).min().unwrap_or(0);
            let mut s: String = body.iter().map(|l| if l.len() >= ci { &l[ci..] } else { "" }).collect::<Vec<_>>().join("\n");
            if !v.contains('-') {
                s.push('\n');
            }
            return Some(s);
        }
        serde_yaml_ng::from_str::<String>(v).ok()
    }

    /// Writes a multi-line string as a literal block (yaml.v3 style) under key at path.
    pub fn set_literal(&mut self, path: &[&str], key: &str, text: &str) {
        let r = self.ensure(path);
        let ind = self.find(r, key).map(|i| indent_of(&self.lines[i])).unwrap_or(r.indent);
        let body = text.strip_suffix('\n').unwrap_or(text);
        let chomp = if text.ends_with("\n\n") { "|+" } else if text.ends_with('\n') { "|" } else { "|-" };
        let lines = body.split('\n').map(|l| if l.is_empty() { String::new() } else { format!("{}{l}", " ".repeat(ind + 2)) }).collect();
        self.replace_value(r, key, lines, chomp);
    }
}

fn yaml_v3_scalar(v: &str) -> String {
    // shortcut: curve names and "pqc" are plain-safe; quote anything that is not.
    if !v.is_empty() && v.chars().all(|c| c.is_ascii_alphanumeric() || "-_./".contains(c)) && !v.starts_with('-') {
        v.into()
    } else {
        serde_json::to_string(v).unwrap()
    }
}

// ---------- sigs.k8s.io/yaml (yaml.v2) rendering of JSON values ----------

/// yaml.v2 resolve(): would this plain scalar read back as something other than a string?
fn resolves_non_str(s: &str) -> bool {
    const SPECIAL: &[&str] = &[
        "", "~", "null", "Null", "NULL", "y", "Y", "yes", "Yes", "YES", "n", "N", "no", "No", "NO", "true", "True", "TRUE",
        "false", "False", "FALSE", "on", "On", "ON", "off", "Off", "OFF", ".inf", ".Inf", ".INF", "+.inf", "+.Inf", "+.INF",
        "-.inf", "-.Inf", "-.INF", ".nan", ".NaN", ".NAN", "<<",
    ];
    if SPECIAL.contains(&s) {
        return true;
    }
    let c = s.as_bytes()[0];
    if !(c.is_ascii_digit() || c == b'-' || c == b'+' || c == b'.') {
        return false;
    }
    let plain = s.replace('_', "");
    let body = plain.strip_prefix('-').or_else(|| plain.strip_prefix('+')).unwrap_or(&plain);
    let int = if let Some(h) = body.strip_prefix("0x") {
        i64::from_str_radix(h, 16).is_ok()
    } else if let Some(b) = body.strip_prefix("0b") {
        i64::from_str_radix(b, 2).is_ok()
    } else if body.len() > 1 && body.starts_with('0') {
        i64::from_str_radix(&body[1..], 8).is_ok()
    } else {
        body.parse::<i64>().is_ok() || body.parse::<u64>().is_ok()
    };
    let date = s.len() >= 10 && s.as_bytes()[4] == b'-' && s.as_bytes()[7] == b'-' && chrono::NaiveDate::parse_from_str(&s[..10], "%Y-%m-%d").is_ok();
    // base-60 floats ("1:20") are also not plain in yaml.v2
    let base60 = Regex::new(r"^[-+]?[0-9][0-9_]*(?::[0-5]?[0-9])+(?:\.[0-9_]*)?$").unwrap().is_match(s);
    int || plain.parse::<f64>().is_ok_and(|_| !plain.contains(['i', 'n', 'I', 'N'])) || date || base60
}

/// libyaml analyze_scalar: may this string be emitted plain?
fn plain_allowed(s: &str) -> bool {
    let b = s.as_bytes();
    if b.is_empty() || s.starts_with(' ') || s.ends_with(' ') || s.contains(['\n', '\t', '\r']) {
        return false;
    }
    if "#,[]{}&*!|>'\"%@`".contains(b[0] as char) {
        return false;
    }
    if "-?:".contains(b[0] as char) && (b.len() == 1 || b[1] == b' ') {
        return false;
    }
    if s.starts_with("---") || s.starts_with("...") {
        return false;
    }
    !(s.contains(": ") || s.ends_with(':') || s.contains(" #")) && s.chars().all(|c| !c.is_control())
}

fn v2_string(s: &str, indent: usize) -> String {
    if resolves_non_str(s) {
        return crate::gojson::encode_indent_noescape(&s).trim_end().to_string();
    }
    if s.contains('\n') {
        let chomp = if s.ends_with("\n\n") { "|+" } else if s.ends_with('\n') { "|" } else { "|-" };
        let body = s.strip_suffix('\n').unwrap_or(s);
        let pad = " ".repeat(indent);
        let lines: Vec<String> = body.split('\n').map(|l| if l.is_empty() { String::new() } else { format!("{pad}{l}") }).collect();
        return format!("{chomp}\n{}", lines.join("\n"));
    }
    if plain_allowed(s) {
        // shortcut: yaml.v2 folds plain scalars longer than 80 columns; not reproduced.
        s.into()
    } else {
        format!("'{}'", s.replace('\'', "''"))
    }
}

fn v2_scalar(v: &Value, indent: usize) -> String {
    match v {
        Value::Null => "null".into(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => n.to_string(),
        Value::String(s) => v2_string(s, indent),
        Value::Array(a) if a.is_empty() => "[]".into(),
        Value::Object(o) if o.is_empty() => "{}".into(),
        _ => unreachable!(),
    }
}

fn is_block(v: &Value) -> bool {
    matches!(v, Value::Array(a) if !a.is_empty()) || matches!(v, Value::Object(o) if !o.is_empty())
}

fn v2_node(v: &Value, indent: usize, out: &mut String) {
    let pad = " ".repeat(indent);
    match v {
        Value::Object(o) if !o.is_empty() => {
            for (k, val) in o {
                out.push_str(&format!("{pad}{}:", v2_string(k, indent)));
                match val {
                    Value::Object(_) if is_block(val) => {
                        out.push('\n');
                        v2_node(val, indent + 2, out);
                    }
                    Value::Array(_) if is_block(val) => {
                        out.push('\n');
                        v2_node(val, indent, out);
                    }
                    _ => out.push_str(&format!(" {}\n", v2_scalar(val, indent + 2))),
                }
            }
        }
        Value::Array(a) if !a.is_empty() => {
            for item in a {
                out.push_str(&format!("{pad}-"));
                if is_block(item) {
                    let mut inner = String::new();
                    v2_node(item, indent + 2, &mut inner);
                    out.push(' ');
                    out.push_str(&inner[indent + 2..]);
                } else {
                    out.push_str(&format!(" {}\n", v2_scalar(item, indent + 2)));
                }
            }
        }
        _ => out.push_str(&format!("{pad}{}\n", v2_scalar(v, indent))),
    }
}

/// sigs.k8s.io/yaml.Marshal of a JSON value (keys sorted, sequences not indented).
pub fn sigs_yaml(v: &Value) -> String {
    let mut out = String::new();
    v2_node(v, 0, &mut out);
    out
}

/// yaml text -> JSON value (sigs.k8s.io/yaml.Unmarshal / yaml.v3 into map[string]any).
pub fn yaml_to_json(src: &str) -> Result<Value, String> {
    let v: serde_yaml_ng::Value = serde_yaml_ng::from_str(src).map_err(|e| e.to_string())?;
    serde_json::to_value(v).map_err(|e| e.to_string())
}

pub fn str_map(v: &Value) -> Map {
    v.as_object()
        .map(|m| m.iter().filter_map(|(k, x)| x.as_str().map(|s| (k.clone(), s.to_string()))).collect())
        .unwrap_or_default()
}

pub fn str_list(v: &Value) -> Vec<String> {
    v.as_array()
        .map(|a| a.iter().filter_map(|x| x.as_str()).map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect())
        .unwrap_or_default()
}

use regex::Regex;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn yaml_edit_replaces_and_inserts() {
        let mut y = Yaml::parse("a: 1\nspec:\n  tls:\n    x: y\n    ecdhCurves:\n      - X25519\n# end\n");
        y.set_seq(&["spec", "tls"], "ecdhCurves", &["X25519MLKEM768".into(), "X25519".into()]);
        y.set_scalar(&["spec", "proxy"], "K", "pqc");
        assert_eq!(
            y.render(),
            "a: 1\nspec:\n  tls:\n    x: y\n    ecdhCurves:\n      - X25519MLKEM768\n      - X25519\n  proxy:\n    K: pqc\n# end\n"
        );
    }

    #[test]
    fn sigs_yaml_matches_yaml_v2_layout() {
        let v: Value = serde_json::json!({"b": {"l": ["x", "true"], "e": {}}, "a": "1.22.0", "c": [{"k": 1, "j": "a: b"}]});
        assert_eq!(sigs_yaml(&v), "a: 1.22.0\nb:\n  e: {}\n  l:\n  - x\n  - \"true\"\nc:\n- j: 'a: b'\n  k: 1\n");
    }
}
