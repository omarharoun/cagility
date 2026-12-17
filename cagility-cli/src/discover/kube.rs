//! Port of discover/kube.go: read-only discovery via dynamic (untyped) list calls.
use crate::model::Target;
use kube::api::{Api, ApiResource, DynamicObject, GroupVersionKind, ListParams};
use kube::config::{KubeConfigOptions, Kubeconfig};
use serde_json::Value;
use std::collections::{BTreeMap, HashMap, HashSet};

pub const ANNOTATION_PROBE: &str = "cagility.io/probe";
pub const ANNOTATION_TLS_PORTS: &str = "cagility.io/tls-ports";

/// Blocking facade over kube::Client, used by discovery and the istio/consul adapters.
pub struct KubeClient {
    rt: tokio::runtime::Runtime,
    client: kube::Client,
}

#[derive(Debug)]
pub struct ListError {
    pub not_found: bool,
    pub message: String,
}

impl KubeClient {
    pub fn load(context: &str) -> Result<Self, String> {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().map_err(|e| e.to_string())?;
        let ctx = context.trim();
        let client = rt.block_on(async {
            let cfg = if ctx.is_empty() {
                kube::Config::infer().await.map_err(|e| e.to_string())?
            } else {
                let kc = Kubeconfig::read().map_err(|e| e.to_string())?;
                let opts = KubeConfigOptions { context: Some(ctx.to_string()), ..Default::default() };
                kube::Config::from_custom_kubeconfig(kc, &opts).await.map_err(|e| e.to_string())?
            };
            kube::Client::try_from(cfg).map_err(|e| format!("create kubernetes client: {e}"))
        });
        let client = client.map_err(|e| format!("load kubeconfig (context {context:?}): {e}"))?;
        Ok(KubeClient { rt, client })
    }

    fn api(&self, group: &str, version: &str, kind: &str, plural: &str, ns: &str) -> Api<DynamicObject> {
        let ar = ApiResource::from_gvk_with_plural(&GroupVersionKind::gvk(group, version, kind), plural);
        if ns.is_empty() {
            Api::all_with(self.client.clone(), &ar)
        } else {
            Api::namespaced_with(self.client.clone(), ns, &ar)
        }
    }

    /// Lists objects as JSON values ("" namespace = all namespaces).
    pub fn list(&self, group: &str, version: &str, kind: &str, plural: &str, ns: &str) -> Result<Vec<Value>, ListError> {
        let api = self.api(group, version, kind, plural, ns);
        self.rt
            .block_on(api.list(&ListParams::default()))
            .map(|l| l.items.into_iter().map(|o| serde_json::to_value(o).unwrap_or(Value::Null)).collect())
            .map_err(classify)
    }

    pub fn get(&self, group: &str, version: &str, kind: &str, plural: &str, ns: &str, name: &str) -> Result<Value, ListError> {
        let api = self.api(group, version, kind, plural, ns);
        self.rt.block_on(api.get(name)).map(|o| serde_json::to_value(o).unwrap_or(Value::Null)).map_err(classify)
    }

    /// Replaces an object (used only by adapters in approved direct mode).
    pub fn replace(&self, group: &str, version: &str, kind: &str, plural: &str, ns: &str, obj: &Value) -> Result<Value, ListError> {
        let api = self.api(group, version, kind, plural, ns);
        let name = obj["metadata"]["name"].as_str().unwrap_or_default().to_string();
        let o: DynamicObject = serde_json::from_value(obj.clone()).map_err(|e| ListError { not_found: false, message: e.to_string() })?;
        self.rt
            .block_on(api.replace(&name, &Default::default(), &o))
            .map(|o| serde_json::to_value(o).unwrap_or(Value::Null))
            .map_err(classify)
    }
}

fn classify(e: kube::Error) -> ListError {
    let not_found = matches!(&e, kube::Error::Api(r) if r.code == 404);
    ListError { not_found, message: e.to_string() }
}

fn ns_label(ns: &str) -> &str {
    if ns.is_empty() { "*" } else { ns }
}

fn labels_of(obj: &Value) -> BTreeMap<String, String> {
    obj["metadata"]["labels"]
        .as_object()
        .map(|m| m.iter().filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string()))).collect())
        .unwrap_or_default()
}

fn s<'a>(v: &'a Value) -> &'a str {
    v.as_str().unwrap_or("")
}

pub fn from_kubernetes(client: &KubeClient, namespaces: &[String]) -> Result<Vec<Target>, String> {
    let mut nss: Vec<String> = Vec::new();
    for ns in namespaces.iter().map(|n| n.trim()).filter(|n| !n.is_empty()) {
        if !nss.iter().any(|x| x == ns) {
            nss.push(ns.to_string());
        }
    }
    if nss.is_empty() {
        nss.push(String::new());
    }
    let mut found = Vec::new();
    for ns in &nss {
        let svcs = client
            .list("", "v1", "Service", "services", ns)
            .map_err(|e| format!("list services (namespace {:?}): {}", ns_label(ns), e.message))?;
        found.extend(svcs.iter().flat_map(targets_from_service));
        let ings = client
            .list("networking.k8s.io", "v1", "Ingress", "ingresses", ns)
            .map_err(|e| format!("list ingresses (namespace {:?}): {}", ns_label(ns), e.message))?;
        found.extend(ings.iter().flat_map(targets_from_ingress));
    }
    let gw = list_with_fallback(client, &nss, "gateway.networking.k8s.io", &["v1", "v1beta1"])
        .map_err(|e| format!("list Gateway API gateways: {e}"))?;
    found.extend(gw.iter().flat_map(targets_from_gateway_api));
    let ig = list_with_fallback(client, &nss, "networking.istio.io", &["v1", "v1beta1", "v1alpha3"])
        .map_err(|e| format!("list Istio gateways: {e}"))?;
    found.extend(ig.iter().flat_map(targets_from_istio_gateway));
    Ok(dedupe_and_sort(found))
}

fn list_with_fallback(client: &KubeClient, nss: &[String], group: &str, versions: &[&str]) -> Result<Vec<Value>, String> {
    'versions: for v in versions {
        let mut items = Vec::new();
        for ns in nss {
            match client.list(group, v, "Gateway", "gateways", ns) {
                Ok(mut l) => items.append(&mut l),
                Err(e) if e.not_found => continue 'versions,
                Err(e) => {
                    return Err(format!("{group}/{v}, Resource=gateways (namespace {:?}): {}", ns_label(ns), e.message));
                }
            }
        }
        return Ok(items);
    }
    Ok(vec![])
}

fn is_tls_port_name(name: &str) -> bool {
    let l = name.trim().to_lowercase();
    if l.is_empty() {
        return false;
    }
    matches!(l.as_str(), "https" | "tls" | "grpcs")
        || ["https", "tls", "grpcs"].iter().any(|p| l.starts_with(&format!("{p}-")) || l.ends_with(&format!("-{p}")))
}

fn targets_from_service(svc: &Value) -> Vec<Target> {
    let ann = &svc["metadata"]["annotations"];
    let probe = s(&ann[ANNOTATION_PROBE]).trim().to_lowercase();
    if probe == "false" {
        return vec![];
    }
    let opt_in = probe == "true";
    let explicit: HashSet<String> = s(&ann[ANNOTATION_TLS_PORTS])
        .split(',')
        .map(|p| p.trim().to_lowercase())
        .filter(|p| !p.is_empty())
        .collect();
    let (name, ns) = (s(&svc["metadata"]["name"]), s(&svc["metadata"]["namespace"]));
    let mut out = Vec::new();
    for port in svc["spec"]["ports"].as_array().into_iter().flatten() {
        let num = port["port"].as_i64().unwrap_or(0);
        let proto = s(&port["protocol"]);
        if num <= 0 || (!proto.is_empty() && proto != "TCP") {
            continue;
        }
        let pname = s(&port["name"]);
        let app = port["appProtocol"].as_str().map(|a| a.trim().to_lowercase());
        let explicit_hit = !explicit.is_empty()
            && (explicit.contains(&num.to_string()) || (!pname.is_empty() && explicit.contains(&pname.trim().to_lowercase())));
        let matched = explicit_hit
            || is_tls_port_name(pname)
            || app.as_deref().is_some_and(|a| matches!(a, "https" | "tls" | "grpcs" | "wss"))
            || (opt_in && explicit.is_empty());
        if matched {
            out.push(Target {
                host: format!("{name}.{ns}.svc"),
                port: num,
                namespace: ns.into(),
                service: name.into(),
                labels: labels_of(svc),
                ..Default::default()
            });
        }
    }
    out
}

fn targets_from_ingress(ing: &Value) -> Vec<Target> {
    let mut out = Vec::new();
    for tls in ing["spec"]["tls"].as_array().into_iter().flatten() {
        for h in tls["hosts"].as_array().into_iter().flatten() {
            let host = s(h).trim();
            if host.is_empty() || host.contains('*') {
                continue;
            }
            out.push(Target {
                host: host.into(),
                port: 443,
                sni: host.into(),
                namespace: s(&ing["metadata"]["namespace"]).into(),
                labels: labels_of(ing),
                ..Default::default()
            });
        }
    }
    out
}

fn port_of(v: &Value) -> Option<i64> {
    let p = v.as_i64().or_else(|| v.as_f64().map(|f| f as i64))?;
    (1..=65535).contains(&p).then_some(p)
}

fn gateway_addresses(obj: &Value) -> Vec<String> {
    for path in [&obj["status"]["addresses"], &obj["spec"]["addresses"]] {
        let addrs: Vec<String> = path
            .as_array()
            .into_iter()
            .flatten()
            .map(|a| s(&a["value"]).trim().to_string())
            .filter(|a| !a.is_empty())
            .collect();
        if !addrs.is_empty() {
            return addrs;
        }
    }
    vec![]
}

fn targets_from_gateway_api(obj: &Value) -> Vec<Target> {
    let addrs = gateway_addresses(obj);
    let ns = s(&obj["metadata"]["namespace"]).to_string();
    let mut out = Vec::new();
    for l in obj["spec"]["listeners"].as_array().into_iter().flatten() {
        let proto = s(&l["protocol"]).trim().to_uppercase();
        if proto != "HTTPS" && proto != "TLS" {
            continue;
        }
        let Some(port) = port_of(&l["port"]) else { continue };
        let hostname = s(&l["hostname"]).trim().to_string();
        let mk = |host: &str, sni: &str| Target {
            host: host.into(),
            port,
            sni: sni.into(),
            namespace: ns.clone(),
            labels: labels_of(obj),
            ..Default::default()
        };
        if !hostname.is_empty() && !hostname.contains('*') {
            if addrs.is_empty() {
                out.push(mk(&hostname, &hostname));
            } else {
                out.extend(addrs.iter().map(|a| mk(a, &hostname)));
            }
        } else {
            out.extend(addrs.iter().map(|a| mk(a, "")));
        }
    }
    out
}

fn targets_from_istio_gateway(obj: &Value) -> Vec<Target> {
    let mut out = Vec::new();
    for srv in obj["spec"]["servers"].as_array().into_iter().flatten() {
        let tls = &srv["tls"];
        if !tls.as_object().is_some_and(|m| !m.is_empty()) || s(&tls["mode"]).trim().is_empty() {
            continue;
        }
        let Some(port) = port_of(&srv["port"]["number"]) else { continue };
        for h in srv["hosts"].as_array().into_iter().flatten() {
            let raw = s(h).trim();
            let host = raw.split_once('/').map(|(_, a)| a.trim()).unwrap_or(raw);
            if host.is_empty() || host.contains('*') {
                continue;
            }
            out.push(Target {
                host: host.into(),
                port,
                sni: host.into(),
                namespace: s(&obj["metadata"]["namespace"]).into(),
                labels: labels_of(obj),
                ..Default::default()
            });
        }
    }
    out
}

fn dedupe_and_sort(targets: Vec<Target>) -> Vec<Target> {
    let mut by: HashMap<String, Target> = HashMap::new();
    for t in targets {
        match by.get_mut(&t.canonical_key()) {
            Some(e) => {
                if e.labels.is_empty() && !t.labels.is_empty() {
                    e.labels = t.labels;
                }
            }
            None => {
                by.insert(t.canonical_key(), t);
            }
        }
    }
    let mut out: Vec<Target> = by.into_values().collect();
    out.sort_by_key(|t| t.canonical_key());
    out
}
