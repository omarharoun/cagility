//! Port of adapter/consul: Mesh CRD ecdhCurves and agent tls_ecdh_curves (JSON or HCL).
use super::mesh::*;
use super::*;
use crate::cli::{clean_path, io_err};
use crate::discover::kube::KubeClient;
use regex::Regex;
use serde_json::Value;

pub const NAME: &str = "consul";
const GROUP: &str = "consul.hashicorp.com";
const VERSION: &str = "v1alpha1";

#[derive(Default)]
pub struct Consul {
    pub kube: Option<std::rc::Rc<KubeClient>>,
    pub config_dir: String,
    pub config_paths: Vec<String>,
    pub allow_direct: bool,
    pub output_dir: String,
    pub now: Option<fn() -> DateTime<Utc>>,
}

// ---------- agent JSON ----------

fn json_curves(raw: &Value) -> Vec<String> {
    let d = str_list(&raw["tls"]["defaults"]["tls_ecdh_curves"]);
    if !d.is_empty() && raw["tls"].is_object() {
        return d;
    }
    let t = str_list(&raw["tls"]["tls_ecdh_curves"]);
    if !t.is_empty() {
        return t;
    }
    str_list(&raw["tls_ecdh_curves"])
}

fn parse_json(data: &str) -> Result<Value, String> {
    let v: Value = serde_json::from_str(data).map_err(|e| format!("parse consul json config: {e}"))?;
    match v {
        Value::Null => Err("empty consul json config".into()),
        Value::Object(_) => Ok(v),
        _ => Err("parse consul json config: json: cannot unmarshal into Go value of type map[string]interface {}".into()),
    }
}

fn update_json(data: &str, curves: &[String]) -> Result<String, String> {
    let mut raw: Value = serde_json::from_str(data).map_err(|e| format!("parse consul json config: {e}"))?;
    if raw.is_null() {
        raw = Value::Object(Default::default());
    }
    if json_curves(&raw) == curves {
        return Ok(data.into());
    }
    let vals = Value::from(curves.to_vec());
    let pretty = |v: &Value| crate::gojson::marshal_indent(v) + "\n";
    if raw.get("tls_ecdh_curves").is_some() && raw.get("tls").is_none() {
        raw["tls_ecdh_curves"] = vals;
        return Ok(pretty(&raw));
    }
    if !raw["tls"].is_object() {
        raw["tls"] = Value::Object(Default::default());
    }
    if raw["tls"].get("tls_ecdh_curves").is_some() && raw["tls"].get("defaults").is_none() {
        raw["tls"]["tls_ecdh_curves"] = vals;
        return Ok(pretty(&raw));
    }
    if !raw["tls"]["defaults"].is_object() {
        raw["tls"]["defaults"] = Value::Object(Default::default());
    }
    raw["tls"]["defaults"]["tls_ecdh_curves"] = vals;
    Ok(pretty(&raw))
}

// ---------- agent HCL (text splicing, as in Go) ----------

fn skip_line(s: &[u8], mut i: usize) -> usize {
    while i < s.len() && s[i] != b'\n' {
        i += 1;
    }
    i
}

fn skip_block_comment(s: &[u8], mut i: usize) -> usize {
    while i + 1 < s.len() {
        if s[i] == b'*' && s[i + 1] == b'/' {
            return i + 2;
        }
        i += 1;
    }
    s.len()
}

fn skip_ws_comments(s: &[u8], mut i: usize) -> usize {
    while i < s.len() {
        match s[i] {
            b' ' | b'\t' | b'\r' | b'\n' => i += 1,
            b'#' => i = skip_line(s, i),
            b'/' if s.get(i + 1) == Some(&b'/') => i = skip_line(s, i),
            b'/' if s.get(i + 1) == Some(&b'*') => i = skip_block_comment(s, i + 2),
            _ => return i,
        }
    }
    i
}

fn read_string(s: &[u8], mut i: usize) -> Result<(String, usize), String> {
    let mut b = vec![];
    while i < s.len() {
        if s[i] == b'\\' && i + 1 < s.len() {
            b.push(s[i + 1]);
            i += 2;
            continue;
        }
        if s[i] == b'"' {
            return Ok((String::from_utf8_lossy(&b).into_owned(), i + 1));
        }
        b.push(s[i]);
        i += 1;
    }
    Err("unterminated string in HCL tls_ecdh_curves".into())
}

/// (curves, span of the `[...]` list) for the first `tls_ecdh_curves = [...]`.
fn hcl_curves(src: &str) -> Result<(Vec<String>, Option<(usize, usize)>), String> {
    let s = src.as_bytes();
    let is_start = |b: u8| b.is_ascii_alphabetic() || b == b'_';
    let mut i = 0;
    while i < s.len() {
        match s[i] {
            b'#' => {
                i = skip_line(s, i);
                continue;
            }
            b'/' if s.get(i + 1) == Some(&b'/') => {
                i = skip_line(s, i);
                continue;
            }
            b'/' if s.get(i + 1) == Some(&b'*') => {
                i = skip_block_comment(s, i + 2);
                continue;
            }
            b'"' => {
                i = read_string(s, i + 1).map(|x| x.1).unwrap_or(s.len());
                continue;
            }
            c if is_start(c) => {
                let st = i;
                while i < s.len() && (is_start(s[i]) || s[i].is_ascii_digit() || s[i] == b'-') {
                    i += 1;
                }
                if &src[st..i] != "tls_ecdh_curves" {
                    continue;
                }
                let mut j = i;
                while j < s.len() && (s[j] == b' ' || s[j] == b'\t') {
                    j += 1;
                }
                if j >= s.len() || s[j] != b'=' {
                    continue;
                }
                j = skip_ws_comments(s, j + 1);
                if j >= s.len() || s[j] != b'[' {
                    return Err("expected '[' after tls_ecdh_curves =".into());
                }
                let open = j;
                let mut k = open + 1;
                let mut items = vec![];
                loop {
                    k = skip_ws_comments(s, k);
                    if k >= s.len() {
                        return Err("unterminated tls_ecdh_curves list in HCL config".into());
                    }
                    match s[k] {
                        b']' => return Ok((items, Some((open, k + 1)))),
                        b',' => k += 1,
                        b'"' => {
                            let (v, next) = read_string(s, k + 1)?;
                            if !v.trim().is_empty() {
                                items.push(v.trim().to_string());
                            }
                            k = next;
                        }
                        c => return Err(format!("unexpected token {:?} inside tls_ecdh_curves HCL list", c as char)),
                    }
                }
            }
            _ => i += 1,
        }
    }
    Ok((vec![], None))
}

fn comment_meta(src: &str, key: &str) -> String {
    let prefix = format!("cagility:{key}=");
    for line in src.split('\n') {
        let t = line.trim();
        if !t.starts_with('#') && !t.starts_with("//") {
            continue;
        }
        if let Some(i) = t.find(&prefix) {
            if let Some(f) = t[i + prefix.len()..].split_whitespace().next() {
                return f.into();
            }
        }
    }
    String::new()
}

fn update_hcl(src: &str, curves: &[String]) -> Result<String, String> {
    let (existing, span) = hcl_curves(src)?;
    let list = format!("[{}]", curves.iter().map(|c| format!("{c:?}")).collect::<Vec<_>>().join(", "));
    if let Some((a, b)) = span {
        if existing == curves {
            return Ok(src.into());
        }
        return Ok(format!("{}{list}{}", &src[..a], &src[b..]));
    }
    let block_at = |name: &str| {
        Regex::new(&format!(r"(?m)^[ \t]*{}[ \t]*\{{[ \t]*(?:#[^\n]*)?\r?\n", regex::escape(name))).unwrap().find(src).map(|m| m.end())
    };
    let indent_at = |off: usize| {
        let ls = src[..off - 1].rfind('\n').map(|i| i + 1).unwrap_or(0);
        src[ls..off].chars().take_while(|c| *c == ' ' || *c == '\t').collect::<String>()
    };
    if let Some(at) = block_at("defaults") {
        let ind = indent_at(at) + "  ";
        return Ok(format!("{}{ind}tls_ecdh_curves = {list}\n{}", &src[..at], &src[at..]));
    }
    if let Some(at) = block_at("tls") {
        let ind = indent_at(at) + "  ";
        return Ok(format!("{}{ind}defaults {{\n{ind}  tls_ecdh_curves = {list}\n{ind}}}\n{}", &src[..at], &src[at..]));
    }
    let mut b = src.to_string();
    if !src.is_empty() && !src.ends_with('\n') {
        b.push('\n');
    }
    if !src.trim().is_empty() {
        b.push('\n');
    }
    b.push_str(&format!("tls {{\n  defaults {{\n    tls_ecdh_curves = {list}\n  }}\n}}\n"));
    Ok(b)
}

// ---------- Mesh CRD ----------

fn crd_state(obj: &Value) -> (Vec<String>, Vec<String>) {
    let l = |dir: &str| obj["spec"]["tls"][dir]["ecdhCurves"].as_array().map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect()).unwrap_or_default();
    (l("incoming"), l("outgoing"))
}

fn update_crd(obj: &Value, curves: &[String]) -> (Value, bool) {
    let (i, o) = crd_state(obj);
    if i == curves && o == curves {
        return (obj.clone(), false);
    }
    let mut c = obj.clone();
    for dir in ["incoming", "outgoing"] {
        for k in [&["spec"][..], &["spec", "tls"], &["spec", "tls", dir]] {
            let mut cur = &mut c;
            for p in k {
                cur = &mut cur[*p];
            }
            if !cur.is_object() {
                *cur = Value::Object(Default::default());
            }
        }
        c["spec"]["tls"][dir]["ecdhCurves"] = Value::from(curves.to_vec());
    }
    (c, true)
}

/// Some(obj) when the YAML is a consul.hashicorp.com Mesh resource.
fn parse_crd_yaml(data: &str) -> Result<Option<Value>, String> {
    let v = yaml_to_json(data).map_err(|e| format!("parse yaml manifest: {e}"))?;
    if v.as_object().is_none_or(|o| o.is_empty()) {
        return Err("empty yaml manifest".into());
    }
    let ok = v["apiVersion"].as_str().is_some_and(|a| a.starts_with("consul.hashicorp.com/")) && v["kind"] == "Mesh";
    Ok(ok.then_some(v))
}

fn asset_from_crd(obj: &Value, location: &str, scope: &Scope) -> Asset {
    let (inc, out) = crd_state(obj);
    let mut combined = inc.clone();
    for c in &out {
        if !combined.contains(c) {
            combined.push(c.clone());
        }
    }
    let labels = str_map(&obj["metadata"]["labels"]);
    let ann = str_map(&obj["metadata"]["annotations"]);
    let g = |m: &Map, k: &str| m.get(k).cloned().unwrap_or_default();
    let sm = |k: &str| scope.metadata.get(k).cloned().unwrap_or_default();
    let cv = first_non_empty(&[
        &g(&labels, "app.kubernetes.io/version"),
        &g(&labels, "consul.hashicorp.com/version"),
        &g(&ann, "consul.hashicorp.com/version"),
        &g(&ann, "cagility.io/consul-version"),
        &sm("consulVersion"),
    ]);
    let ev = first_non_empty(&[
        &g(&ann, "consul.hashicorp.com/envoy-version"),
        &g(&ann, "cagility.io/envoy-version"),
        &g(&labels, "envoy.io/version"),
        obj["spec"]["envoy"]["version"].as_str().unwrap_or(""),
        &sm("envoyVersion"),
    ]);
    let ns = obj["metadata"]["namespace"].as_str().unwrap_or("").to_string();
    let name = obj["metadata"]["name"].as_str().unwrap_or("").to_string();
    let target = if ns.is_empty() { name.clone() } else { format!("{ns}/{name}") };
    let mut meta = Map::new();
    meta.insert("resourceKind".into(), "Mesh".into());
    meta.insert("location".into(), location.into());
    meta.insert("namespace".into(), ns.clone());
    meta.insert("name".into(), name.clone());
    meta.insert("incomingCurves".into(), inc.join(","));
    meta.insert("outgoingCurves".into(), out.join(","));
    if !ev.is_empty() {
        meta.insert("envoyVersion".into(), ev);
    }
    Asset {
        id: if location.starts_with("mesh:") { format!("consul:mesh:{target}") } else { format!("consul:file:{location}") },
        adapter: NAME.into(),
        kind: "Mesh".into(),
        target,
        namespace: ns,
        service: name,
        labels,
        exposure: "mesh".into(),
        component: NAME.into(),
        component_version: cv,
        current_groups: combined,
        location: location.into(),
        metadata: meta,
    }
}

fn parse_mesh_location(loc: &str) -> Result<(String, String), String> {
    let t = loc.strip_prefix("mesh:").unwrap_or(loc);
    match t.split_once('/') {
        None if t.is_empty() => Err(format!("invalid mesh location {loc:?}")),
        None => Ok((String::new(), t.into())),
        Some((_, "")) => Err(format!("invalid mesh location {loc:?}")),
        Some((ns, name)) => Ok((ns.into(), name.into())),
    }
}

fn ns_or_cluster(ns: &str) -> &str {
    if ns.is_empty() { "cluster" } else { ns }
}

impl Consul {
    fn now(&self) -> DateTime<Utc> {
        self.now.map(|f| f()).unwrap_or_else(Utc::now)
    }

    fn get_crd(&self, k: &KubeClient, ns: &str, name: &str) -> Result<Value, crate::discover::kube::ListError> {
        k.get(GROUP, VERSION, "Mesh", "meshes", ns, name)
    }

    fn get_crd_msg(&self, k: &KubeClient, ns: &str, name: &str) -> Result<Value, String> {
        self.get_crd(k, ns, name).map_err(|e| {
            if ns.is_empty() { format!("get Mesh CRD {name}: {}", e.message) } else { format!("get Mesh CRD {ns}/{name}: {}", e.message) }
        })
    }

    fn update_crd_k(&self, k: &KubeClient, ns: &str, obj: &Value) -> Result<Value, String> {
        let name = obj["metadata"]["name"].as_str().unwrap_or("");
        k.replace(GROUP, VERSION, "Mesh", "meshes", ns, obj).map_err(|e| {
            if ns.is_empty() { format!("update Mesh CRD {name}: {}", e.message) } else { format!("update Mesh CRD {ns}/{name}: {}", e.message) }
        })
    }

    fn discover_file(&self, path: &str, scope: &Scope, explicit: bool) -> Result<Option<Asset>, String> {
        let p = clean_path(path);
        let data = std::fs::read_to_string(&p).map_err(|e| format!("read consul config {p}: open {p}: {}", io_err(&e)))?;
        let sm = |k: &str| scope.metadata.get(k).cloned().unwrap_or_default();
        let ext = ext_of(&p);
        match ext.as_str() {
            ".yaml" | ".yml" => {
                let obj = match parse_crd_yaml(&data) {
                    Ok(Some(o)) => o,
                    Ok(None) => return Ok(None),
                    Err(_) if !explicit => return Ok(None),
                    Err(e) => return Err(format!("parse consul yaml {p}: {e}")),
                };
                let ns = obj["metadata"]["namespace"].as_str().unwrap_or("");
                if !scope.namespaces.is_empty() && !ns.is_empty() && !scope.namespaces.iter().any(|n| n == ns) {
                    return Ok(None);
                }
                if !labels_match(&str_map(&obj["metadata"]["labels"]), &scope.labels) {
                    return Ok(None);
                }
                Ok(Some(asset_from_crd(&obj, &p, scope)))
            }
            ".json" | ".hcl" => {
                let (format, curves, cv, ev) = if ext == ".json" {
                    let raw = parse_json(&data).map_err(|e| format!("parse consul agent config {p}: {e}"))?;
                    ("json", json_curves(&raw), String::new(), String::new())
                } else {
                    let (c, _) = hcl_curves(&data).map_err(|e| format!("parse consul agent config {p}: {e}"))?;
                    ("hcl", c, comment_meta(&data, "consul-version"), comment_meta(&data, "envoy-version"))
                };
                let ev = first_non_empty(&[&ev, &sm("envoyVersion")]);
                let mut meta = Map::new();
                meta.insert("resourceKind".into(), "AgentConfig".into());
                meta.insert("format".into(), format.into());
                meta.insert("location".into(), p.clone());
                if !ev.is_empty() {
                    meta.insert("envoyVersion".into(), ev);
                }
                Ok(Some(Asset {
                    id: format!("consul:agent:{p}"),
                    adapter: NAME.into(),
                    kind: "AgentConfig".into(),
                    target: p.clone(),
                    service: base_name(&p),
                    exposure: "agent".into(),
                    component: NAME.into(),
                    component_version: first_non_empty(&[&cv, &sm("consulVersion")]),
                    current_groups: curves,
                    location: p,
                    metadata: meta,
                    ..Default::default()
                }))
            }
            _ => Ok(None),
        }
    }

    fn plan_file(&self, loc: &str, curves: &[String]) -> Result<(Vec<Change>, &'static str), String> {
        let p = clean_path(loc);
        let before = std::fs::read_to_string(&p).map_err(|e| format!("read consul config {p}: open {p}: {}", io_err(&e)))?;
        let ext = ext_of(&p);
        let (after, format) = match ext.as_str() {
            ".json" => (update_json(&before, curves)?, "json"),
            ".hcl" => (update_hcl(&before, curves)?, "hcl"),
            ".yaml" | ".yml" => {
                let obj = parse_crd_yaml(&before)?.ok_or_else(|| format!("yaml file {p} is not a consul.hashicorp.com Mesh resource"))?;
                let (upd, changed) = update_crd(&obj, curves);
                if !changed {
                    return Ok((vec![], "yaml"));
                }
                (sigs_yaml(&upd), "yaml")
            }
            _ => return Err(format!("unsupported consul config extension {ext:?} for {p}")),
        };
        if before == after {
            return Ok((vec![], format));
        }
        Ok((vec![Change { diff: unified_diff(&p, &before, &after), path: p, before, after }], format))
    }
}

impl Adapter for Consul {
    fn name(&self) -> &'static str {
        NAME
    }

    fn discover(&self, scope: &Scope) -> Result<Vec<Asset>, String> {
        let mut assets = vec![];
        if let Some(k) = self.kube.as_deref() {
            let mut nss = normalize_namespaces(&scope.namespaces);
            if nss.is_empty() {
                nss = vec![String::new()];
            }
            for ns in nss {
                let list = k.list(GROUP, VERSION, "Mesh", "meshes", &ns).map_err(|e| format!("list consul Mesh CRDs (namespace {ns:?}): {}", e.message))?;
                for obj in list {
                    if !labels_match(&str_map(&obj["metadata"]["labels"]), &scope.labels) {
                        continue;
                    }
                    let loc = format!("mesh:{}/{}", obj["metadata"]["namespace"].as_str().unwrap_or(""), obj["metadata"]["name"].as_str().unwrap_or(""));
                    assets.push(asset_from_crd(&obj, &loc, scope));
                }
            }
        }
        let (files, explicit) = collect_files(scope, &self.config_paths, &self.config_dir, &[".json", ".hcl", ".yaml", ".yml"], "consul config")?;
        for f in files {
            assets.extend(self.discover_file(&f, scope, explicit)?);
        }
        assets.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(assets)
    }

    fn plan(&self, d: &Desired) -> Result<Plan, String> {
        let curves = resolve_desired_curves(&d.groups, d.keep_fallback)?;
        let cv = d.asset.component_version.trim();
        let ev = d.asset.metadata.get("envoyVersion").map(|s| s.trim()).unwrap_or("");
        let is_crd = d.asset.kind == "Mesh" || d.asset.location.starts_with("mesh:");
        let mut prechecks = vec![];
        let order: Vec<(&str, &str)> = if is_crd {
            let mut v = vec![("envoy", ev)];
            if !cv.is_empty() {
                v.push((NAME, cv));
            }
            v
        } else {
            let mut v = vec![(NAME, cv)];
            if !ev.is_empty() {
                v.push(("envoy", ev));
            }
            v
        };
        for (comp, ver) in order {
            for g in &curves {
                compat_precheck(comp, ver, g, d.allow_unknown_versions, &mut prechecks)?;
            }
        }
        let mode = effective_mode(&d.mode).to_string();
        let mut meta = Map::new();
        meta.insert("location".into(), d.asset.location.clone());
        meta.insert("resourceKind".into(), d.asset.kind.clone());
        if !d.output_dir.trim().is_empty() {
            meta.insert("outputDir".into(), d.output_dir.trim().into());
        }
        let loc = &d.asset.location;
        let changes = if loc.starts_with("mesh:") {
            let k = self.kube.as_deref().ok_or("consul dynamic client is required for Mesh CRD assets")?;
            let (ns, name) = parse_mesh_location(loc)?;
            let obj = self.get_crd_msg(k, &ns, &name)?;
            let (upd, changed) = update_crd(&obj, &curves);
            meta.insert("resourceKind".into(), "Mesh".into());
            meta.insert("namespace".into(), ns.clone());
            meta.insert("name".into(), name.clone());
            if changed {
                let (before, after) = (sigs_yaml(&obj), sigs_yaml(&upd));
                let path = format!("meshes/{}/{name}.yaml", ns_or_cluster(&ns));
                meta.insert("renderedManifest".into(), after.clone());
                vec![Change { diff: unified_diff(&path, &before, &after), path, before, after }]
            } else {
                vec![]
            }
        } else if !loc.is_empty() {
            let (c, format) = self.plan_file(loc, &curves)?;
            meta.insert("format".into(), format.into());
            c
        } else {
            return Err("consul asset location must not be empty".into());
        };
        if !d.keep_fallback {
            prechecks.push(Precheck::new("probe", "Probe mesh peers in pq-only mode before removing classical X25519 fallback", true));
        }
        Ok(Plan {
            id: deterministic_id("consul-plan", &[&d.asset.id, &mode, &curves.join(",")]),
            adapter: NAME.into(),
            asset_id: d.asset.id.clone(),
            target: d.asset.target.clone(),
            mode,
            approver: d.approver.clone(),
            diff: changes.iter().map(|c| c.diff.as_str()).collect(),
            desired_groups: curves,
            changes,
            risk_level: if d.keep_fallback { "low" } else { "medium" }.into(),
            prechecks,
            rollback_summary: format!("Restore exact prior Consul TLS group configuration for {} from Receipt.PriorState", d.asset.target),
            allow_unknown_versions: d.allow_unknown_versions,
            metadata: meta,
        })
    }

    fn apply(&self, plan: &Plan) -> Result<Receipt, String> {
        validate_apply_auth(&plan.mode, &plan.approver, self.allow_direct)?;
        let mode = effective_mode(&plan.mode).to_string();
        let pm = |k: &str| plan.metadata.get(k).cloned().unwrap_or_default();
        let mut r = Receipt::for_plan(plan, deterministic_id("consul-rcpt", &[&plan.id, &mode]), self.now());
        r.adapter = NAME.into();
        r.metadata.insert("location".into(), pm("location"));
        r.metadata.insert("resourceKind".into(), pm("resourceKind"));
        if plan.changes.is_empty() {
            return Ok(r);
        }
        if mode == MODE_PR {
            let ext = match pm("format").as_str() {
                "json" => ".json",
                "hcl" => ".hcl",
                _ => ".yaml",
            };
            return apply_pr_artifacts(plan, &self.output_dir, "consul-manifest", ext, r);
        }
        let loc = pm("location");
        if !loc.starts_with("mesh:") {
            return apply_direct_files(plan, "consul config", "consul config", r);
        }
        let k = self.kube.as_deref().ok_or("consul dynamic client is required for direct Mesh CRD apply")?;
        let (ns, name) = parse_mesh_location(&loc)?;
        let cur = self.get_crd_msg(k, &ns, &name)?;
        let (upd, changed) = update_crd(&cur, &plan.desired_groups);
        if !changed {
            return Ok(r);
        }
        let saved = self.update_crd_k(k, &ns, &upd)?;
        r.changed = true;
        r.prior_state = [("mesh.crd.json".to_string(), crate::gojson::marshal(&cur))].into_iter().collect();
        r.new_state = [("mesh.crd.json".to_string(), crate::gojson::marshal(&saved))].into_iter().collect();
        Ok(r)
    }

    fn rollback(&self, r: &Receipt) -> Result<(), String> {
        if !r.changed {
            return Ok(());
        }
        let loc = r.metadata.get("location").cloned().unwrap_or_default();
        if effective_mode(&r.mode) == MODE_PR || !loc.starts_with("mesh:") {
            return rollback_files(r, "receipt missing prior config file state", "consul config");
        }
        let k = self.kube.as_deref().ok_or("consul dynamic client is required to roll back Mesh CRD")?;
        let prior = r.prior_state.get("mesh.crd.json").ok_or("receipt missing prior Mesh CRD state")?;
        let mut obj: Value = serde_json::from_str(prior).map_err(|e| format!("unmarshal prior Mesh CRD state: {e}"))?;
        let ns = obj["metadata"]["namespace"].as_str().unwrap_or("").to_string();
        let name = obj["metadata"]["name"].as_str().unwrap_or("").to_string();
        match self.get_crd(k, &ns, &name) {
            Ok(cur) => {
                if cur["metadata"]["resourceVersion"].as_str().is_some_and(|v| !v.is_empty()) {
                    obj["metadata"]["resourceVersion"] = cur["metadata"]["resourceVersion"].clone();
                }
            }
            Err(e) if !e.not_found => {
                let what = if ns.is_empty() { format!("get Mesh CRD {name}") } else { format!("get Mesh CRD {ns}/{name}") };
                return Err(format!("get current Mesh CRD during rollback: {what}: {}", e.message));
            }
            Err(_) => {}
        }
        self.update_crd_k(k, &ns, &obj).map_err(|e| format!("restore Mesh CRD {}/{name}: {e}", ns_or_cluster(&ns)))?;
        Ok(())
    }
}
