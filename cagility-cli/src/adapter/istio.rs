//! Port of adapter/istio: meshConfig.tlsDefaults.ecdhCurves in ConfigMaps, IstioOperator and mesh files.
use super::mesh::*;
use super::*;
use crate::cli::{clean_path, io_err};
use crate::discover::kube::KubeClient;
use serde_json::Value;

pub const NAME: &str = "istio";
const ANN_KEY: &str = "cagility.io/in-mesh-pqc-policy";
const ANN_VAL: &str = "pqc";
const ENV_KEY: &str = "COMPLIANCE_POLICY";

#[derive(Default)]
pub struct Istio {
    pub kube: Option<std::rc::Rc<KubeClient>>,
    pub manifest_dir: String,
    pub manifest_paths: Vec<String>,
    pub allow_direct: bool,
    pub output_dir: String,
    pub now: Option<fn() -> DateTime<Utc>>,
}

fn istio_version(l: &Map, a: &Map) -> String {
    let g = |m: &Map, k: &str| m.get(k).cloned().unwrap_or_default();
    first_non_empty(&[
        &g(l, "operator.istio.io/version"),
        &g(a, "operator.istio.io/version"),
        &g(a, "cagility.io/istio-version"),
        &g(l, "app.kubernetes.io/version"),
        &g(a, "app.kubernetes.io/version"),
        &g(l, "istio.io/version"),
    ])
}

fn envoy_version(l: &Map, a: &Map) -> String {
    let g = |m: &Map, k: &str| m.get(k).cloned().unwrap_or_default();
    first_non_empty(&[&g(a, "cagility.io/envoy-version"), &g(a, "proxy.istio.io/version"), &g(l, "envoy.io/version"), &g(a, "envoy.io/version")])
}

fn curves_in(m: &Value) -> Vec<String> {
    str_list(&m["tlsDefaults"]["ecdhCurves"])
}

fn compliance_in(m: &Value) -> bool {
    m["defaultConfig"]["proxyMetadata"][ENV_KEY].as_str().is_some_and(|v| v.trim().eq_ignore_ascii_case(ANN_VAL))
}

fn parse_mesh(data: &str) -> Result<(Vec<String>, bool), String> {
    if data.trim().is_empty() {
        return Ok((vec![], false));
    }
    let raw = yaml_to_json(data).map_err(|e| format!("parse meshConfig yaml: {e}"))?;
    let m = if raw["meshConfig"].is_object() { &raw["meshConfig"] } else { &raw };
    Ok((curves_in(m), compliance_in(m)))
}

struct Parsed {
    kind: &'static str,
    name: String,
    namespace: String,
    labels: Map,
    istio: String,
    envoy: String,
    curves: Vec<String>,
    compliance: bool,
}

fn parse_manifest(data: &str) -> Result<Parsed, String> {
    let raw = yaml_to_json(data).map_err(|e| format!("parse istio yaml: {e}"))?;
    if raw.as_object().is_none_or(|o| o.is_empty()) {
        return Err("empty istio yaml manifest".into());
    }
    let meta = &raw["metadata"];
    let (labels, ann) = (str_map(&meta["labels"]), str_map(&meta["annotations"]));
    let ann_comp = ann.get(ANN_KEY).is_some_and(|v| v == ANN_VAL);
    let mut p = Parsed {
        kind: "MeshConfig",
        name: meta["name"].as_str().unwrap_or("").trim().into(),
        namespace: meta["namespace"].as_str().unwrap_or("").trim().into(),
        istio: istio_version(&labels, &ann),
        envoy: envoy_version(&labels, &ann),
        labels,
        curves: vec![],
        compliance: false,
    };
    match raw["kind"].as_str().unwrap_or("") {
        "ConfigMap" => {
            p.kind = "ConfigMap";
            let mesh = raw["data"]["mesh"].as_str().ok_or_else(|| format!("configmap {:?} missing data.mesh key", p.name))?;
            let (c, comp) = parse_mesh(mesh).map_err(|e| format!("parse data.mesh in configmap {:?}: {e}", p.name))?;
            (p.curves, p.compliance) = (c, comp || ann_comp);
        }
        "IstioOperator" => {
            p.kind = "IstioOperator";
            let m = &raw["spec"]["meshConfig"];
            (p.curves, p.compliance) = (curves_in(m), compliance_in(m) || ann_comp);
        }
        _ => {
            let (c, comp) = parse_mesh(data)?;
            (p.curves, p.compliance) = (c, comp || ann_comp);
        }
    }
    Ok(p)
}

/// updateMeshYAMLString: set tlsDefaults.ecdhCurves (and the compliance env) in a mesh config document.
fn update_mesh(mesh: &str, curves: &[String], compliance: bool) -> Result<String, String> {
    if !mesh.trim().is_empty() {
        yaml_to_json(mesh).map_err(|e| format!("parse mesh yaml: {e}"))?;
    }
    let mut y = Yaml::parse(if mesh.trim().is_empty() { "" } else { mesh });
    let root: Vec<&str> = if y.has_mapping(&["meshConfig"]) { vec!["meshConfig"] } else { vec![] };
    y.set_seq(&[root.as_slice(), &["tlsDefaults"]].concat(), "ecdhCurves", curves);
    if compliance {
        y.set_scalar(&[root.as_slice(), &["defaultConfig", "proxyMetadata"]].concat(), ENV_KEY, ANN_VAL);
    }
    Ok(y.render())
}

fn update_manifest(raw: &str, curves: &[String], compliance: bool) -> Result<String, String> {
    let p = parse_manifest(raw)?;
    match p.kind {
        "ConfigMap" => {
            let mut y = Yaml::parse(raw);
            let mesh = y.block_scalar(&["data"], "mesh").ok_or("configmap missing data.mesh")?;
            let updated = update_mesh(&mesh, curves, compliance)?;
            y.set_literal(&["data"], "mesh", &updated);
            if compliance {
                y.set_scalar(&["metadata", "annotations"], ANN_KEY, ANN_VAL);
            }
            Ok(y.render())
        }
        "IstioOperator" => {
            let mut y = Yaml::parse(raw);
            y.set_seq(&["spec", "meshConfig", "tlsDefaults"], "ecdhCurves", curves);
            if compliance {
                y.set_scalar(&["spec", "meshConfig", "defaultConfig", "proxyMetadata"], ENV_KEY, ANN_VAL);
                y.set_scalar(&["metadata", "annotations"], ANN_KEY, ANN_VAL);
            }
            Ok(y.render())
        }
        _ => update_mesh(raw, curves, compliance),
    }
}

fn image_tag(image: &str) -> String {
    let t = image.trim();
    let t = t.split('@').next().unwrap_or(t);
    let slash = t.rfind('/').map(|i| i as isize).unwrap_or(-1);
    match t.rfind(':') {
        Some(c) if c as isize > slash && c + 1 < t.len() => {
            let tag = &t[c + 1..];
            if tag.eq_ignore_ascii_case("latest") || crate::compat::parse_version(tag).is_err() { String::new() } else { tag.into() }
        }
        _ => String::new(),
    }
}

fn parse_cm_location(loc: &str) -> Result<(String, String), String> {
    let t = loc.strip_prefix("configmap:").unwrap_or(loc);
    match t.split_once('/') {
        Some((ns, name)) if !ns.is_empty() && !name.is_empty() => Ok((ns.into(), name.into())),
        _ => Err(format!("invalid configmap location {loc:?}")),
    }
}

/// Typed client-go Get returns no TypeMeta; drop it so rendered manifests match Go.
fn typed(mut cm: Value) -> Value {
    if let Some(o) = cm.as_object_mut() {
        o.remove("apiVersion");
        o.remove("kind");
    }
    cm
}

impl Istio {
    fn now(&self) -> DateTime<Utc> {
        self.now.map(|f| f()).unwrap_or_else(Utc::now)
    }

    fn kube(&self, what: &str) -> Result<&KubeClient, String> {
        self.kube.as_deref().ok_or_else(|| format!("istio kubernetes client is required {what}"))
    }

    fn get_cm(&self, k: &KubeClient, ns: &str, name: &str) -> Result<Value, String> {
        k.get("", "v1", "ConfigMap", "configmaps", ns, name).map(typed).map_err(|e| format!("get configmap {ns}/{name}: {}", e.message))
    }

    fn discover_configmaps(&self, k: &KubeClient, scope: &Scope) -> Result<Vec<Asset>, String> {
        let mut nss = normalize_namespaces(&scope.namespaces);
        if nss.is_empty() {
            nss = vec!["istio-system".into()];
        }
        let mut out = vec![];
        for ns in nss {
            let list = k.list("", "v1", "ConfigMap", "configmaps", &ns).map_err(|e| format!("list configmaps in namespace {ns:?}: {}", e.message))?;
            let istiod = k
                .get("apps", "v1", "Deployment", "deployments", &ns, "istiod")
                .ok()
                .and_then(|d| d["spec"]["template"]["spec"]["containers"].as_array().cloned())
                .unwrap_or_default()
                .iter()
                .map(|c| image_tag(c["image"].as_str().unwrap_or("")))
                .find(|t| !t.is_empty())
                .unwrap_or_default();
            for cm in list {
                let name = cm["metadata"]["name"].as_str().unwrap_or("").to_string();
                let cns = cm["metadata"]["namespace"].as_str().unwrap_or("").to_string();
                if name != "istio" && !name.starts_with("istio-") {
                    continue;
                }
                let Some(mesh) = cm["data"]["mesh"].as_str() else { continue };
                let (labels, ann) = (str_map(&cm["metadata"]["labels"]), str_map(&cm["metadata"]["annotations"]));
                if !labels_match(&labels, &scope.labels) {
                    continue;
                }
                let (curves, comp) = parse_mesh(mesh).map_err(|e| format!("parse configmap {cns}/{name} mesh yaml: {e}"))?;
                let sm = |k: &str| scope.metadata.get(k).cloned().unwrap_or_default();
                let iv = first_non_empty(&[&istio_version(&labels, &ann), &istiod, &sm("istioVersion")]);
                let ev = first_non_empty(&[&envoy_version(&labels, &ann), &sm("envoyVersion")]);
                let mut meta = Map::new();
                meta.insert("resourceKind".into(), "ConfigMap".into());
                meta.insert("namespace".into(), cns.clone());
                meta.insert("name".into(), name.clone());
                if !ev.is_empty() {
                    meta.insert("envoyVersion".into(), ev);
                }
                if comp || ann.get(ANN_KEY).is_some_and(|v| v == ANN_VAL) {
                    meta.insert("inMeshCompliancePolicy".into(), "true".into());
                }
                out.push(Asset {
                    id: format!("istio:configmap:{cns}/{name}"),
                    adapter: NAME.into(),
                    kind: "ConfigMap".into(),
                    target: format!("{cns}/{name}"),
                    namespace: cns.clone(),
                    service: name.clone(),
                    labels,
                    exposure: "mesh".into(),
                    component: NAME.into(),
                    component_version: iv,
                    current_groups: curves,
                    location: format!("configmap:{cns}/{name}"),
                    metadata: meta,
                });
            }
        }
        Ok(out)
    }

    fn discover_file(&self, path: &str, scope: &Scope, explicit: bool) -> Result<Option<Asset>, String> {
        let p = clean_path(path);
        let data = std::fs::read_to_string(&p).map_err(|e| format!("read istio manifest {p}: open {p}: {}", io_err(&e)))?;
        let pm = match parse_manifest(&data) {
            Ok(pm) => pm,
            Err(_) if !explicit => return Ok(None),
            Err(e) => return Err(format!("parse istio manifest {p}: {e}")),
        };
        let ns = pm.namespace.clone();
        if !scope.namespaces.is_empty() && !ns.is_empty() && !scope.namespaces.contains(&ns) {
            return Ok(None);
        }
        if !labels_match(&pm.labels, &scope.labels) {
            return Ok(None);
        }
        let sm = |k: &str| scope.metadata.get(k).cloned().unwrap_or_default();
        let iv = first_non_empty(&[&pm.istio, &sm("istioVersion")]);
        let ev = first_non_empty(&[&pm.envoy, &sm("envoyVersion")]);
        let target = if !ns.is_empty() && !pm.name.is_empty() { format!("{ns}/{}", pm.name) } else { p.clone() };
        let mut meta = Map::new();
        meta.insert("resourceKind".into(), pm.kind.into());
        meta.insert("location".into(), p.clone());
        if !ns.is_empty() {
            meta.insert("namespace".into(), ns.clone());
        }
        if !pm.name.is_empty() {
            meta.insert("name".into(), pm.name.clone());
        }
        if !ev.is_empty() {
            meta.insert("envoyVersion".into(), ev);
        }
        if pm.compliance {
            meta.insert("inMeshCompliancePolicy".into(), "true".into());
        }
        Ok(Some(Asset {
            id: format!("istio:file:{p}"),
            adapter: NAME.into(),
            kind: pm.kind.into(),
            target,
            namespace: ns,
            service: if pm.name.is_empty() { base_name(&p) } else { pm.name },
            labels: pm.labels,
            exposure: "mesh".into(),
            component: NAME.into(),
            component_version: iv,
            current_groups: pm.curves,
            location: p,
            metadata: meta,
        }))
    }

    fn plan_configmap(&self, a: &Asset, curves: &[String], comp: bool) -> Result<(Vec<Change>, String, Map), String> {
        let k = self.kube("for ConfigMap assets")?;
        let (ns, name) = parse_cm_location(&a.location)?;
        let cm = self.get_cm(k, &ns, &name)?;
        let before = cm["data"]["mesh"].as_str().unwrap_or("").to_string();
        let after = update_mesh(&before, curves, comp).map_err(|e| format!("compute updated mesh yaml for {ns}/{name}: {e}"))?;
        let needs_ann = comp && cm["metadata"]["annotations"][ANN_KEY].as_str() != Some(ANN_VAL);
        let mut meta = Map::new();
        meta.insert("resourceKind".into(), "ConfigMap".into());
        meta.insert("namespace".into(), ns.clone());
        meta.insert("name".into(), name.clone());
        if before == after && !needs_ann {
            return Ok((vec![], String::new(), meta));
        }
        let path = format!("configmaps/{ns}/{name}/mesh.yaml");
        let mut diff = unified_diff(&path, &before, &after);
        let mut copy = cm.clone();
        copy["data"]["mesh"] = Value::String(after.clone());
        if comp {
            copy["metadata"]["annotations"][ANN_KEY] = Value::String(ANN_VAL.into());
        }
        let rendered = sigs_yaml(&copy);
        if diff.is_empty() && needs_ann {
            diff = unified_diff(&format!("configmaps/{ns}/{name}/configmap.yaml"), &sigs_yaml(&cm), &rendered);
        }
        Ok((vec![Change { path, before, after, diff }], rendered, meta))
    }
}

impl Adapter for Istio {
    fn name(&self) -> &'static str {
        NAME
    }

    fn discover(&self, scope: &Scope) -> Result<Vec<Asset>, String> {
        let mut assets = vec![];
        if let Some(k) = self.kube.as_deref() {
            assets.extend(self.discover_configmaps(k, scope)?);
        }
        let (files, explicit) = collect_files(scope, &self.manifest_paths, &self.manifest_dir, &[".yaml", ".yml"], "manifest")?;
        for f in files {
            assets.extend(self.discover_file(&f, scope, explicit)?);
        }
        assets.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(assets)
    }

    fn plan(&self, d: &Desired) -> Result<Plan, String> {
        let curves = resolve_desired_curves(&d.groups, d.keep_fallback)?;
        let iv = d.asset.component_version.trim();
        let ev = d.asset.metadata.get("envoyVersion").map(|s| s.trim()).unwrap_or("");
        let mut prechecks = vec![];
        for g in &curves {
            compat_precheck(NAME, iv, g, d.allow_unknown_versions, &mut prechecks)?;
            if !ev.is_empty() {
                compat_precheck("envoy", ev, g, d.allow_unknown_versions, &mut prechecks)?;
            }
        }
        let comp = d.asset.metadata.get("inMeshCompliancePolicy").is_some_and(|v| v.eq_ignore_ascii_case("true"));
        let mode = effective_mode(&d.mode).to_string();
        let mut meta = Map::new();
        meta.insert("location".into(), d.asset.location.clone());
        if !d.output_dir.trim().is_empty() {
            meta.insert("outputDir".into(), d.output_dir.trim().into());
        }
        if comp {
            meta.insert("setInMeshCompliancePolicy".into(), "true".into());
        }
        let loc = &d.asset.location;
        let changes = if loc.starts_with("configmap:") {
            let (c, rendered, m) = self.plan_configmap(&d.asset, &curves, comp)?;
            meta.extend(m);
            if !rendered.is_empty() {
                meta.insert("renderedManifest".into(), rendered);
            }
            c
        } else if !loc.is_empty() {
            let p = clean_path(loc);
            let before = std::fs::read_to_string(&p).map_err(|e| format!("read istio manifest {p}: open {p}: {}", io_err(&e)))?;
            let after = update_manifest(&before, &curves, comp).map_err(|e| format!("compute updated manifest {p}: {e}"))?;
            if before == after { vec![] } else { vec![Change { diff: unified_diff(&p, &before, &after), path: p, before, after }] }
        } else {
            return Err("istio asset location must not be empty".into());
        };
        if !d.keep_fallback {
            prechecks.push(Precheck::new("probe", "Probe downstream peers in pq-only mode before dropping classical X25519 fallback", true));
        }
        Ok(Plan {
            id: deterministic_id("istio-plan", &[&d.asset.id, &mode, &curves.join(",")]),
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
            rollback_summary: format!("Restore exact prior Istio ecdhCurves configuration for {} from Receipt.PriorState", d.asset.target),
            allow_unknown_versions: d.allow_unknown_versions,
            metadata: meta,
        })
    }

    fn apply(&self, plan: &Plan) -> Result<Receipt, String> {
        validate_apply_auth(&plan.mode, &plan.approver, self.allow_direct)?;
        let mode = effective_mode(&plan.mode).to_string();
        let mut r = Receipt::for_plan(plan, deterministic_id("istio-rcpt", &[&plan.id, &mode]), self.now());
        r.adapter = NAME.into();
        r.metadata.insert("location".into(), plan.metadata.get("location").cloned().unwrap_or_default());
        if plan.changes.is_empty() {
            return Ok(r);
        }
        if mode == MODE_PR {
            return apply_pr_artifacts(plan, &self.output_dir, "istio-manifest", ".yaml", r);
        }
        let loc = plan.metadata.get("location").cloned().unwrap_or_default();
        if !loc.starts_with("configmap:") {
            return apply_direct_files(plan, "manifest", "manifest", r);
        }
        let k = self.kube("for direct ConfigMap apply")?;
        let (ns, name) = parse_cm_location(&loc)?;
        let cm = self.get_cm(k, &ns, &name)?;
        let after = &plan.changes[0].after;
        let set = plan.metadata.get("setInMeshCompliancePolicy").is_some_and(|v| v.eq_ignore_ascii_case("true"));
        let current = cm["data"]["mesh"].as_str().unwrap_or("").to_string();
        if current == *after && (!set || cm["metadata"]["annotations"][ANN_KEY].as_str() == Some(ANN_VAL)) {
            return Ok(r);
        }
        let mut copy = cm.clone();
        copy["apiVersion"] = "v1".into();
        copy["kind"] = "ConfigMap".into();
        copy["data"]["mesh"] = Value::String(after.clone());
        if set {
            copy["metadata"]["annotations"][ANN_KEY] = Value::String(ANN_VAL.into());
        }
        let updated = k
            .replace("", "v1", "ConfigMap", "configmaps", &ns, &copy)
            .map_err(|e| format!("update configmap {ns}/{name}: {}", e.message))?;
        r.changed = true;
        r.prior_state = [("configmap.json".to_string(), crate::gojson::marshal(&cm)), ("data.mesh".into(), current)].into_iter().collect();
        r.new_state = [("data.mesh".to_string(), updated["data"]["mesh"].as_str().unwrap_or("").to_string())].into_iter().collect();
        Ok(r)
    }

    fn rollback(&self, r: &Receipt) -> Result<(), String> {
        if !r.changed {
            return Ok(());
        }
        let loc = r.metadata.get("location").cloned().unwrap_or_default();
        if effective_mode(&r.mode) == MODE_PR || !loc.starts_with("configmap:") {
            return rollback_files(r, "receipt missing prior file state", "manifest");
        }
        let k = self.kube("to roll back ConfigMap")?;
        let prior = r.prior_state.get("configmap.json").ok_or("receipt missing prior ConfigMap state")?;
        let mut cm: Value = serde_json::from_str(prior).map_err(|e| format!("unmarshal prior ConfigMap state: {e}"))?;
        let (ns, name) = (cm["metadata"]["namespace"].as_str().unwrap_or("").to_string(), cm["metadata"]["name"].as_str().unwrap_or("").to_string());
        match k.get("", "v1", "ConfigMap", "configmaps", &ns, &name) {
            Ok(cur) => cm["metadata"]["resourceVersion"] = cur["metadata"]["resourceVersion"].clone(),
            Err(e) if !e.not_found => return Err(format!("get current configmap {ns}/{name} during rollback: {}", e.message)),
            Err(_) => {}
        }
        cm["apiVersion"] = "v1".into();
        cm["kind"] = "ConfigMap".into();
        k.replace("", "v1", "ConfigMap", "configmaps", &ns, &cm).map_err(|e| format!("restore configmap {ns}/{name}: {}", e.message))?;
        Ok(())
    }
}
