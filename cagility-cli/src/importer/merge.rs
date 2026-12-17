//! Port of importer/merge.go + dedup.go: deterministic merge of live and CBOMkit CycloneDX BOMs.
use crate::cbom::sanitize_ref;
use crate::cdx::*;
use crate::groups::{self, Group};
use chrono::{DateTime, Utc};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap};

const TOOL: &str = "cagility";
const PROP_ROLE: &str = "cagility:assetRole";
const PROP_CP: &str = "cagility:groupCodepoint";
const PROP_SOURCE: &str = "cagility:source";

fn short_hash(raw: &str, n: usize) -> String {
    hex::encode(&Sha256::digest(raw.as_bytes())[..n])
}

#[derive(Default, Clone, Copy)]
struct Sources {
    live: bool,
    imported: bool,
}

impl Sources {
    fn value(self) -> &'static str {
        match (self.live, self.imported) {
            (true, true) => "live+cbomkit",
            (true, false) => "live",
            _ => "cbomkit",
        }
    }
}

type Origin = (usize, String);

#[derive(Default)]
struct MService {
    canon_key: String,
    bom_ref: String,
    live_ref: String,
    svc: Service,
    sources: Sources,
    endpoints: BTreeSet<String>,
    props: BTreeSet<(String, String)>,
    tags: BTreeSet<String>,
    origins: Vec<Origin>,
}

#[derive(Default)]
struct SuiteAcc {
    name: String,
    groups: BTreeSet<String>,
    ident: BTreeSet<String>,
    sigs: BTreeSet<String>,
    raw_algs: Vec<Origin>,
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
enum Kind {
    #[default]
    Protocol,
    Algorithm,
    OtherCrypto,
    NonCrypto,
}

#[derive(PartialEq, Eq, Hash, Clone)]
struct OccKey(String, Option<i64>, Option<i64>, String, String);

#[derive(Default)]
struct MComp {
    kind: Kind,
    canon_key: String,
    sig_base: String,
    sig_qualified: bool,
    bom_ref: String,
    live_ref: String,
    comp: Component,
    sources: Sources,
    props: BTreeSet<(String, String)>,
    tags: BTreeSet<String>,
    occs: HashMap<OccKey, Occurrence>,
    suites: BTreeMap<String, SuiteAcc>,
    raw_proto_refs: Vec<Origin>,
    raw_related: Vec<(usize, String, String)>,
    origins: Vec<Origin>,
    funcs: BTreeSet<String>,
    cert_levels: BTreeSet<String>,
    proto_type: String,
    proto_version: String,
    alg_role: String,
    alg_codepoint: String,
    alg_group: String,
    dropped: bool,
}

#[derive(Default)]
struct Builder {
    services: Vec<MService>,
    svc_by_ep: HashMap<String, usize>,
    svc_by_name: HashMap<String, usize>,
    svc_by_fallback: HashMap<String, usize>,
    comps: Vec<MComp>,
    comp_by_key: HashMap<String, usize>,
    sig_by_base: HashMap<String, Vec<usize>>,
    unqualified: Vec<usize>,
}

pub struct MergeOptions {
    pub tool_version: String,
    pub timestamp: Option<DateTime<Utc>>,
    pub serial_number: String,
}

pub fn merge_json(live: Option<&str>, imported: &[String], opts: &MergeOptions) -> Result<String, String> {
    let live = match live.filter(|s| !s.trim().is_empty()) {
        Some(s) => Some(super::load_cbom(s).map_err(|e| format!("load live CBOM: {e}"))?),
        None => None,
    };
    let mut imp = Vec::new();
    for (i, raw) in imported.iter().enumerate() {
        if raw.trim().is_empty() {
            return Err(format!("imported CBOM[{i}] is empty"));
        }
        imp.push(super::load_cbom(raw).map_err(|e| format!("load imported CBOM[{i}]: {e}"))?);
    }
    if live.is_none() && imp.is_empty() {
        return Err("merge CBOM JSON: no live or imported CBOM provided".into());
    }
    Ok(crate::gojson::encode_indent_noescape(&merge(live.as_ref(), &imp, opts)))
}

pub fn merge(live: Option<&Bom>, imported: &[Bom], opts: &MergeOptions) -> Bom {
    let mut all: Vec<Option<&Bom>> = vec![live];
    all.extend(imported.iter().map(Some));
    let mut b = Builder::default();
    for (i, bom) in all.iter().enumerate() {
        if let Some(bom) = bom {
            b.add_bom(i, bom, i == 0);
        }
    }
    b.reconcile_signatures();
    let mut used = BTreeSet::new();
    let mut maps: Vec<HashMap<String, String>> = vec![HashMap::new(); all.len()];
    let mut valid = BTreeSet::new();

    b.services.sort_by(|x, y| (&x.svc.name, &x.canon_key).cmp(&(&y.svc.name, &y.canon_key)));
    for ms in &mut b.services {
        let cand = if ms.live_ref.is_empty() { format!("service:{}", short_hash(&ms.canon_key, 8)) } else { ms.live_ref.clone() };
        ms.bom_ref = claim(&cand, &mut used);
        valid.insert(ms.bom_ref.clone());
        for (i, old) in &ms.origins {
            maps[*i].insert(old.clone(), ms.bom_ref.clone());
        }
    }
    let mut comps: Vec<MComp> = std::mem::take(&mut b.comps).into_iter().filter(|c| !c.dropped).collect();
    comps.sort_by(|x, y| (x.kind, &x.comp.name, &x.canon_key).cmp(&(y.kind, &y.comp.name, &y.canon_key)));
    for mc in &mut comps {
        mc.bom_ref = claim(&ref_candidate(mc), &mut used);
        valid.insert(mc.bom_ref.clone());
        for (i, old) in &mc.origins {
            maps[*i].insert(old.clone(), mc.bom_ref.clone());
        }
    }

    let mut services: Vec<Service> = b
        .services
        .into_iter()
        .map(|ms| {
            let mut s = ms.svc;
            s.bom_ref = ms.bom_ref;
            if !ms.endpoints.is_empty() {
                s.endpoints = Some(ms.endpoints.into_iter().collect());
            }
            if !ms.tags.is_empty() {
                s.tags = Some(ms.tags.into_iter().collect());
            }
            s.properties = Some(sorted_props(ms.props, ms.sources.value()));
            s
        })
        .collect();
    services.sort_by(|x, y| (&x.name, &x.bom_ref).cmp(&(&y.name, &y.bom_ref)));

    let map_refs = |raw: &[Origin], maps: &[HashMap<String, String>]| -> Option<Vec<String>> {
        let set: BTreeSet<String> =
            raw.iter().filter_map(|(i, r)| maps[*i].get(r)).filter(|m| valid.contains(*m)).cloned().collect();
        (!set.is_empty()).then(|| set.into_iter().collect())
    };
    let mut components = Vec::new();
    for mc in comps {
        let mut c = mc.comp;
        c.bom_ref = mc.bom_ref.clone();
        if !mc.tags.is_empty() {
            c.tags = Some(mc.tags.into_iter().collect());
        }
        c.properties = Some(sorted_props(mc.props, mc.sources.value()));
        if !mc.occs.is_empty() {
            let mut occs: Vec<Occurrence> = mc.occs.into_values().collect();
            let iv = |v: Option<i64>| v.unwrap_or(-1);
            occs.sort_by(|a, b| {
                (&a.location, iv(a.line), iv(a.offset), &a.symbol, &a.additional_context).cmp(&(
                    &b.location,
                    iv(b.line),
                    iv(b.offset),
                    &b.symbol,
                    &b.additional_context,
                ))
            });
            for o in &mut occs {
                if !o.bom_ref.is_empty() {
                    let raw = format!("{}|{}|{}|{}|{}", mc.bom_ref, o.location, iv(o.line), iv(o.offset), o.symbol);
                    o.bom_ref = claim(&format!("occ:{}", short_hash(&raw, 6)), &mut used);
                }
            }
            c.evidence.get_or_insert_with(Default::default).occurrences = Some(occs);
        }
        if let Some(cp) = c.crypto_properties.as_mut() {
            if let (Kind::Protocol, Some(pp)) = (mc.kind, cp.protocol_properties.as_mut()) {
                pp.cipher_suites = (!mc.suites.is_empty()).then(|| {
                    mc.suites
                        .values()
                        .map(|acc| CipherSuite {
                            name: acc.name.clone(),
                            tls_groups: set_opt(&acc.groups),
                            identifiers: set_opt(&acc.ident),
                            tls_signature_schemes: set_opt(&acc.sigs),
                            algorithms: map_refs(&acc.raw_algs, &maps),
                        })
                        .collect()
                });
                pp.crypto_ref_array = map_refs(&mc.raw_proto_refs, &maps);
                let rel: BTreeSet<(String, String)> = mc
                    .raw_related
                    .iter()
                    .filter_map(|(i, t, r)| maps[*i].get(r).filter(|m| valid.contains(*m)).map(|m| (t.clone(), m.clone())))
                    .collect();
                pp.related_cryptographic_assets =
                    (!rel.is_empty()).then(|| rel.into_iter().map(|(kind, r)| RelatedAsset { kind, r#ref: r }).collect());
            }
            if let (Kind::Algorithm, Some(ap)) = (mc.kind, cp.algorithm_properties.as_mut()) {
                if !mc.funcs.is_empty() {
                    ap.crypto_functions = Some(mc.funcs.into_iter().collect());
                }
                if !mc.cert_levels.is_empty() {
                    ap.certification_level = Some(mc.cert_levels.into_iter().collect());
                }
            }
        }
        components.push(c);
    }
    let rank = |c: &Component| match (&c.kind[..], &c.crypto_properties) {
        ("cryptographic-asset", Some(cp)) => match &cp.asset_type[..] {
            "protocol" => 0,
            "algorithm" => 1,
            _ => 2,
        },
        _ => 3,
    };
    components.sort_by(|x, y| (rank(x), &x.bom_ref, &x.name, &x.version).cmp(&(rank(y), &y.bom_ref, &y.name, &y.version)));

    let dependencies = finalize_dependencies(&all, &maps, &valid);
    let mut out = Bom::new();
    out.metadata = Some(build_metadata(opts, &all));
    out.serial_number = if opts.serial_number.is_empty() {
        merged_serial(&services, &components, &dependencies)
    } else {
        opts.serial_number.clone()
    };
    out.services = (!services.is_empty()).then_some(services);
    out.components = (!components.is_empty()).then_some(components);
    out.dependencies = (!dependencies.is_empty()).then_some(dependencies);
    out
}

fn set_opt(s: &BTreeSet<String>) -> Option<Vec<String>> {
    (!s.is_empty()).then(|| s.iter().cloned().collect())
}

fn claim(base: &str, used: &mut BTreeSet<String>) -> String {
    if used.insert(base.to_string()) {
        return base.into();
    }
    (2..).map(|n| format!("{base}-{n}")).find(|c| used.insert(c.clone())).unwrap()
}

fn sorted_props(props: BTreeSet<(String, String)>, source: &str) -> Vec<Property> {
    let mut all = props;
    all.insert((PROP_SOURCE.into(), source.into()));
    all.into_iter().map(|(name, value)| Property { name, value }).collect()
}

fn ref_candidate(mc: &MComp) -> String {
    match mc.kind {
        Kind::Protocol => format!("crypto:protocol:{}:{}", sanitize_ref(&mc.proto_type), sanitize_ref(&mc.proto_version)),
        Kind::Algorithm => {
            if mc.live_ref.starts_with("crypto:algorithm:") {
                return mc.live_ref.clone();
            }
            if mc.alg_role == "key-exchange" && !mc.alg_codepoint.is_empty() {
                let name = if mc.alg_group.is_empty() { &mc.comp.name } else { &mc.alg_group };
                return format!("crypto:algorithm:group:{}-{}", sanitize_ref(name), sanitize_ref(&mc.alg_codepoint));
            }
            let role = if mc.alg_role.is_empty() { "unknown" } else { &mc.alg_role };
            format!("crypto:algorithm:{}:{}-{}", sanitize_ref(role), sanitize_ref(&mc.comp.name), short_hash(&mc.canon_key, 4))
        }
        Kind::OtherCrypto => {
            let at = mc.comp.crypto_properties.as_ref().map(|c| c.asset_type.as_str()).filter(|s| !s.is_empty()).unwrap_or("asset");
            format!("crypto:{}:{}-{}", sanitize_ref(at), sanitize_ref(&mc.comp.name), short_hash(&mc.canon_key, 4))
        }
        Kind::NonCrypto => format!(
            "component:{}:{}-{}",
            sanitize_ref(&mc.comp.kind),
            sanitize_ref(&mc.comp.name),
            short_hash(&mc.canon_key, 4)
        ),
    }
}

fn finalize_dependencies(boms: &[Option<&Bom>], maps: &[HashMap<String, String>], valid: &BTreeSet<String>) -> Vec<Dependency> {
    let mut graph: BTreeMap<String, (BTreeSet<String>, BTreeSet<String>)> = BTreeMap::new();
    for (i, bom) in boms.iter().enumerate() {
        let Some(deps) = bom.and_then(|b| b.dependencies.as_ref()) else { continue };
        let m = &maps[i];
        for d in deps {
            let Some(src) = m.get(&d.r#ref).filter(|s| valid.contains(*s)).cloned() else { continue };
            graph.entry(src.clone()).or_default();
            for (list, provides) in [(&d.depends_on, false), (&d.provides, true)] {
                for old in list.iter().flatten() {
                    let Some(dst) = m.get(old).filter(|x| **x != src && valid.contains(*x)).cloned() else { continue };
                    let node = graph.get_mut(&src).unwrap();
                    if provides { node.1.insert(dst.clone()) } else { node.0.insert(dst.clone()) };
                    graph.entry(dst).or_default();
                }
            }
        }
    }
    graph
        .into_iter()
        .map(|(r, (on, prov))| Dependency { r#ref: r, depends_on: set_opt(&on), provides: set_opt(&prov) })
        .collect()
}

fn build_metadata(opts: &MergeOptions, boms: &[Option<&Bom>]) -> Metadata {
    let tool_comps = |b: &Bom| b.metadata.as_ref().and_then(|m| m.tools.as_ref()).and_then(|t| t.components.clone()).unwrap_or_default();
    let mut version = opts.tool_version.clone();
    if version.is_empty() {
        if let Some(b) = boms.first().copied().flatten() {
            if let Some(tc) = tool_comps(b).into_iter().find(|tc| tc.name == TOOL && !tc.version.is_empty()) {
                version = tc.version;
            }
        }
    }
    // key: (name, group, version, type) is also the output order
    let mut tools: BTreeMap<(String, String, String, String), ()> = BTreeMap::new();
    tools.insert((TOOL.into(), String::new(), version, "application".into()), ());
    let mut latest: Option<DateTime<Utc>> = None;
    for b in boms.iter().copied().flatten() {
        let Some(m) = &b.metadata else { continue };
        if let Ok(ts) = DateTime::parse_from_rfc3339(&m.timestamp) {
            let ts = ts.with_timezone(&Utc);
            if latest.is_none_or(|l| ts > l) {
                latest = Some(ts);
            }
        }
        for tc in tool_comps(b) {
            if tc.name.is_empty() || (tc.name == TOOL && !opts.tool_version.is_empty() && tc.version != opts.tool_version) {
                continue;
            }
            let ct = if tc.kind.is_empty() { "application".to_string() } else { tc.kind };
            tools.insert((tc.name, tc.group, tc.version, ct), ());
        }
        for lt in m.tools.as_ref().and_then(|t| t.legacy.as_ref()).into_iter().flatten() {
            let s = |k: &str| lt.get(k).and_then(|v| v.as_str()).unwrap_or("").to_string();
            if s("name").is_empty() {
                continue;
            }
            tools.insert((s("name"), s("vendor"), s("version"), "application".into()), ());
        }
    }
    let comps = tools
        .into_keys()
        .map(|(name, group, version, kind)| Component { kind, group, name, version, ..Default::default() })
        .collect();
    Metadata {
        timestamp: opts.timestamp.or(latest).map(|t| crate::gojson::format_time_secs(&t)).unwrap_or_default(),
        tools: Some(ToolsChoice { components: Some(comps), ..Default::default() }),
        ..Default::default()
    }
}

fn merged_serial(services: &[Service], comps: &[Component], deps: &[Dependency]) -> String {
    let mut s = String::from("cagility-merged-cbom-v1\n");
    for x in services {
        s += &format!("svc|{}|{}\n", x.bom_ref, x.name);
        for ep in x.endpoints.iter().flatten() {
            s += &format!("ep|{ep}\n");
        }
        for p in x.properties.iter().flatten() {
            s += &format!("sp|{}={}\n", p.name, p.value);
        }
    }
    for c in comps {
        s += &format!("cmp|{}|{}|{}|{}\n", c.bom_ref, c.kind, c.name, c.version);
        for p in c.properties.iter().flatten() {
            s += &format!("cp|{}={}\n", p.name, p.value);
        }
        for o in c.evidence.iter().flat_map(|e| e.occurrences.iter().flatten()) {
            s += &format!("occ|{}|{}|{}\n", o.location, o.line.unwrap_or(-1), o.symbol);
        }
    }
    for d in deps {
        s += &format!("dep|{}\n", d.r#ref);
        for t in d.depends_on.iter().flatten() {
            s += &format!("do|{t}\n");
        }
        for p in d.provides.iter().flatten() {
            s += &format!("pr|{p}\n");
        }
    }
    crate::cbom::uuid_from_digest(&Sha256::digest(s.as_bytes()))
}

impl Builder {
    fn add_bom(&mut self, idx: usize, bom: &Bom, live: bool) {
        for s in bom.services.iter().flatten() {
            self.add_service(idx, s, live);
        }
        if let Some(c) = bom.metadata.as_ref().and_then(|m| m.component.as_ref()) {
            self.add_component(idx, c, live);
        }
        for c in bom.components.iter().flatten() {
            self.add_component(idx, c, live);
        }
    }

    fn add_service(&mut self, idx: usize, svc: &Service, live: bool) {
        let norm_eps: Vec<String> =
            svc.endpoints.iter().flatten().map(|e| e.trim().to_lowercase()).filter(|e| !e.is_empty()).collect();
        let norm_name = svc.name.trim().to_lowercase();
        let fallback = format!("bom:{idx}:ref:{}", svc.bom_ref.trim());
        let mut target = norm_eps.iter().find_map(|e| self.svc_by_ep.get(e).copied());
        if target.is_none() && !norm_name.is_empty() {
            target = self.svc_by_name.get(&norm_name).copied();
        }
        if target.is_none() && norm_eps.is_empty() && norm_name.is_empty() {
            target = self.svc_by_fallback.get(&fallback).copied();
        }
        let t = match target {
            Some(t) => {
                let ms = &mut self.services[t];
                merge_service_scalars(&mut ms.svc, svc, live && !ms.sources.live, ms.sources.live);
                t
            }
            None => {
                let mut canon = norm_eps.iter().min().cloned().unwrap_or(norm_name.clone());
                if canon.is_empty() {
                    canon = fallback.clone();
                }
                let mut s = svc.clone();
                s.bom_ref.clear();
                s.endpoints = None;
                s.properties = None;
                s.tags = None;
                self.services.push(MService { canon_key: canon, svc: s, ..Default::default() });
                self.services.len() - 1
            }
        };
        let ms = &mut self.services[t];
        if live {
            ms.sources.live = true;
            if ms.live_ref.is_empty() {
                ms.live_ref = svc.bom_ref.clone();
            }
        } else {
            ms.sources.imported = true;
        }
        if !svc.bom_ref.is_empty() {
            ms.origins.push((idx, svc.bom_ref.clone()));
        }
        for ep in svc.endpoints.iter().flatten().map(|e| e.trim()).filter(|e| !e.is_empty()) {
            ms.endpoints.insert(ep.into());
            self.svc_by_ep.insert(ep.to_lowercase(), t);
        }
        if !norm_name.is_empty() {
            self.svc_by_name.insert(norm_name.clone(), t);
        }
        if norm_eps.is_empty() && norm_name.is_empty() {
            self.svc_by_fallback.insert(fallback, t);
        }
        collect_props(&mut ms.props, &svc.properties);
        collect_strings(&mut ms.tags, &svc.tags);
    }

    fn add_component(&mut self, idx: usize, c: &Component, live: bool) {
        match (&c.kind[..], &c.crypto_properties) {
            ("cryptographic-asset", Some(cp)) => match &cp.asset_type[..] {
                "protocol" => self.add_protocol(idx, c, live),
                "algorithm" => self.add_algorithm(idx, c, live),
                _ => {
                    let at = cp.asset_type.trim().to_lowercase();
                    let mut key = format!(
                        "othercrypto|{at}|{}|{}|{}|{}",
                        c.group.trim().to_lowercase(),
                        c.name.trim().to_lowercase(),
                        c.version.trim(),
                        cp.oid.trim()
                    );
                    if c.name.trim().is_empty() {
                        key += &format!("|bom:{idx}:{}", c.bom_ref);
                    }
                    self.upsert(Kind::OtherCrypto, key, idx, c, live);
                }
            },
            _ => {
                let mut key = format!(
                    "noncrypto|{}|{}|{}|{}",
                    c.kind.trim().to_lowercase(),
                    c.group.trim().to_lowercase(),
                    c.name.trim().to_lowercase(),
                    c.version.trim()
                );
                if c.name.trim().is_empty() {
                    key += &format!("|bom:{idx}:{}", c.bom_ref);
                }
                self.upsert(Kind::NonCrypto, key, idx, c, live);
                for sub in c.components.iter().flatten() {
                    self.add_component(idx, sub, live);
                }
            }
        }
    }

    /// Finds or creates the merged component for key; returns (index, created).
    fn upsert(&mut self, kind: Kind, key: String, idx: usize, c: &Component, live: bool) -> (usize, bool) {
        let (i, created) = match self.comp_by_key.get(&key) {
            Some(&i) => {
                let mc = &mut self.comps[i];
                merge_component_scalars(&mut mc.comp, c, live && !mc.sources.live, mc.sources.live);
                if kind == Kind::Algorithm {
                    merge_algorithm_props(&mut mc.comp, c, live && !mc.sources.live);
                }
                (i, false)
            }
            None => {
                self.comps.push(MComp { kind, canon_key: key.clone(), comp: clone_component_scalars(c), ..Default::default() });
                self.comp_by_key.insert(key, self.comps.len() - 1);
                (self.comps.len() - 1, true)
            }
        };
        record_common(&mut self.comps[i], idx, c, live);
        (i, created)
    }

    fn add_protocol(&mut self, idx: usize, c: &Component, live: bool) {
        let (ptype, ver) = protocol_identity(c);
        let key = format!("protocol|{ptype}|{}", ver.to_lowercase());
        let (i, created) = self.upsert(Kind::Protocol, key, idx, c, live);
        let mc = &mut self.comps[i];
        if created {
            if ptype == "tls" && !ver.is_empty() && (mc.comp.name.is_empty() || mc.comp.name.to_lowercase().starts_with("tlsv")) {
                mc.comp.name = format!("TLS {ver}");
            }
            if mc.comp.version.is_empty() {
                mc.comp.version = ver.clone();
            }
            mc.proto_type = ptype;
            mc.proto_version = ver;
        }
        let Some(pp) = c.crypto_properties.as_ref().and_then(|cp| cp.protocol_properties.as_ref()) else { return };
        for cs in pp.cipher_suites.iter().flatten() {
            let name = cs.name.trim();
            if name.is_empty() {
                continue;
            }
            let acc = mc.suites.entry(name.into()).or_insert_with(|| SuiteAcc { name: name.into(), ..Default::default() });
            for g in cs.tls_groups.iter().flatten() {
                let ng = normalize_group_name(g);
                if !ng.is_empty() {
                    acc.groups.insert(ng);
                }
            }
            collect_strings(&mut acc.ident, &cs.identifiers);
            collect_strings(&mut acc.sigs, &cs.tls_signature_schemes);
            acc.raw_algs.extend(cs.algorithms.iter().flatten().map(|r| r.trim()).filter(|r| !r.is_empty()).map(|r| (idx, r.to_string())));
        }
        mc.raw_proto_refs.extend(pp.crypto_ref_array.iter().flatten().map(|r| r.trim()).filter(|r| !r.is_empty()).map(|r| (idx, r.to_string())));
        for rel in pp.related_cryptographic_assets.iter().flatten() {
            if !rel.r#ref.trim().is_empty() {
                mc.raw_related.push((idx, rel.kind.trim().into(), rel.r#ref.trim().into()));
            }
        }
    }

    fn add_algorithm(&mut self, idx: usize, c: &Component, live: bool) {
        let id = algorithm_identity(c);
        let key = format!("algorithm|{}|{}|{}", id.role, id.name, id.codepoint);
        let (i, created) = self.upsert(Kind::Algorithm, key, idx, c, live);
        let mc = &mut self.comps[i];
        if created {
            mc.alg_role = id.role.clone();
            mc.alg_codepoint = id.codepoint;
            mc.alg_group = id.group_display;
            mc.sig_base = id.sig_base.clone();
            mc.sig_qualified = id.sig_qualified;
            if id.role == "signature" && !id.sig_base.is_empty() {
                if id.sig_qualified {
                    self.sig_by_base.entry(id.sig_base).or_default().push(i);
                } else {
                    self.unqualified.push(i);
                }
            }
        }
        if let Some(ap) = c.crypto_properties.as_ref().and_then(|cp| cp.algorithm_properties.as_ref()) {
            let mc = &mut self.comps[i];
            mc.funcs.extend(ap.crypto_functions.iter().flatten().filter(|f| !f.is_empty()).cloned());
            mc.cert_levels.extend(ap.certification_level.iter().flatten().filter(|f| !f.is_empty()).cloned());
        }
    }

    fn reconcile_signatures(&mut self) {
        if self.unqualified.is_empty() || self.sig_by_base.is_empty() {
            return;
        }
        for u in self.unqualified.clone() {
            let Some(cands) = self.sig_by_base.get(&self.comps[u].sig_base).filter(|c| !c.is_empty()) else { continue };
            let mut cands = cands.clone();
            cands.sort_by(|&a, &b| {
                let (x, y) = (&self.comps[a], &self.comps[b]);
                y.sources.live.cmp(&x.sources.live).then_with(|| x.comp.name.cmp(&y.comp.name))
            });
            let t = cands[0];
            let src = std::mem::take(&mut self.comps[u]);
            self.comps[u].dropped = true;
            let dst = &mut self.comps[t];
            let prefer = src.sources.live && !dst.sources.live;
            merge_component_scalars(&mut dst.comp, &src.comp, prefer, dst.sources.live);
            merge_algorithm_props(&mut dst.comp, &src.comp, prefer);
            if src.sources.live {
                dst.sources.live = true;
                if dst.live_ref.is_empty() {
                    dst.live_ref = src.live_ref;
                }
            }
            dst.sources.imported |= src.sources.imported;
            dst.props.extend(src.props);
            dst.tags.extend(src.tags);
            dst.occs.extend(src.occs);
            dst.funcs.extend(src.funcs);
            dst.cert_levels.extend(src.cert_levels);
            dst.origins.extend(src.origins);
        }
    }
}

fn record_common(mc: &mut MComp, idx: usize, c: &Component, live: bool) {
    if live {
        mc.sources.live = true;
        if mc.live_ref.is_empty() {
            mc.live_ref = c.bom_ref.clone();
        }
    } else {
        mc.sources.imported = true;
    }
    if !c.bom_ref.is_empty() {
        mc.origins.push((idx, c.bom_ref.clone()));
    }
    collect_props(&mut mc.props, &c.properties);
    collect_strings(&mut mc.tags, &c.tags);
    for o in c.evidence.iter().flat_map(|e| e.occurrences.iter().flatten()) {
        if o.location.trim().is_empty() {
            continue;
        }
        let k = OccKey(o.location.trim().into(), o.line, o.offset, o.symbol.trim().into(), o.additional_context.trim().into());
        let replace = mc.occs.get(&k).is_none_or(|e| e.bom_ref.is_empty() && !o.bom_ref.is_empty());
        if replace {
            mc.occs.insert(k, o.clone());
        }
    }
}

struct AlgId {
    role: String,
    name: String,
    codepoint: String,
    group_display: String,
    sig_base: String,
    sig_qualified: bool,
}

fn find_prop<'a>(props: &'a Option<Vec<Property>>, name: &str) -> &'a str {
    props.iter().flatten().find(|p| p.name == name).map(|p| p.value.as_str()).unwrap_or("")
}

fn algorithm_identity(c: &Component) -> AlgId {
    let role = find_prop(&c.properties, PROP_ROLE).trim().to_lowercase();
    let cp = normalize_codepoint(find_prop(&c.properties, PROP_CP));
    let (mut prim, mut family, mut curve) = (String::new(), String::new(), String::new());
    if let Some(ap) = c.crypto_properties.as_ref().and_then(|x| x.algorithm_properties.as_ref()) {
        prim = ap.primitive.trim().to_lowercase();
        family = ap.algorithm_family.trim().to_lowercase();
        curve = if ap.elliptic_curve.is_empty() { ap.curve.clone() } else { ap.elliptic_curve.clone() };
    }
    let blank = || AlgId {
        role: String::new(),
        name: c.name.trim().to_lowercase(),
        codepoint: cp.clone(),
        group_display: String::new(),
        sig_base: String::new(),
        sig_qualified: false,
    };
    if role == "certificate-signature" || prim == "signature" {
        let (sig_base, sig_qualified) = signature_base(c.name.trim(), &family, &curve);
        return AlgId { role: "signature".into(), sig_base, sig_qualified, ..blank() };
    }
    let kex = role == "key-exchange" || !cp.is_empty() || ["key-agree", "combiner", "kem"].contains(&prim.as_str());
    if kex {
        if let Some(g) = lookup_group(&c.name, &cp) {
            return AlgId { role: "key-exchange".into(), name: g.name.to_lowercase(), codepoint: g.hex, group_display: g.name, ..blank() };
        }
    }
    let mut r = if !role.is_empty() { role } else if !prim.is_empty() { prim } else { "unknown".into() };
    if r == "key-exchange" || !cp.is_empty() {
        r = "key-exchange".into();
    }
    AlgId { role: r, ..blank() }
}

fn signature_base(name: &str, family: &str, curve: &str) -> (String, bool) {
    if let Some((before, _)) = name.split_once('/') {
        return (before.trim().to_lowercase(), true);
    }
    let l = name.trim().to_lowercase();
    if l == "ecdsa" && !curve.is_empty() {
        match curve.trim().to_lowercase().as_str() {
            "nist/p-256" | "p-256" | "secp256r1" | "prime256v1" => return ("ecdsa-p256".into(), false),
            "nist/p-384" | "p-384" | "secp384r1" => return ("ecdsa-p384".into(), false),
            "nist/p-521" | "p-521" | "secp521r1" => return ("ecdsa-p521".into(), false),
            _ => {}
        }
    }
    for (pat, base) in [("p256", "ecdsa-p256"), ("p384", "ecdsa-p384"), ("p521", "ecdsa-p521")] {
        if family == "ecdsa" && l.contains(pat) {
            return (base.into(), false);
        }
    }
    (l, false)
}

fn lookup_group(name: &str, cp: &str) -> Option<Group> {
    if !cp.is_empty() {
        if let Some(g) = groups::lookup_by_name(cp) {
            return Some(g);
        }
    }
    let t = name.trim();
    if t.is_empty() {
        return None;
    }
    groups::lookup_by_name(t).or_else(|| {
        groups::lookup_by_name(match t.to_lowercase().as_str() {
            "curvep256" | "secp256r1" | "prime256v1" | "nist/p-256" => "P-256",
            "x25519_mlkem768" | "x25519-mlkem768" => "X25519MLKEM768",
            "secp256r1_mlkem768" | "secp256r1-mlkem768" | "p256mlkem768" => "SecP256r1MLKEM768",
            "secp384r1_mlkem1024" | "secp384r1-mlkem1024" | "p384mlkem1024" => "SecP384r1MLKEM1024",
            _ => return None,
        })
    })
}

fn normalize_group_name(raw: &str) -> String {
    let t = raw.trim();
    if t.is_empty() {
        return String::new();
    }
    lookup_group(t, "").map(|g| g.name).unwrap_or_else(|| t.into())
}

fn protocol_identity(c: &Component) -> (String, String) {
    let (mut ptype, mut ver) = (String::new(), String::new());
    if let Some(pp) = c.crypto_properties.as_ref().and_then(|x| x.protocol_properties.as_ref()) {
        ptype = pp.kind.trim().to_lowercase();
        ver = pp.version.trim().into();
    }
    if ver.is_empty() {
        ver = c.version.trim().into();
    }
    let ln = c.name.trim().to_lowercase();
    if ptype.is_empty() {
        ptype = ["tls", "dtls", "ssh", "quic"].into_iter().find(|p| ln.starts_with(p)).unwrap_or("unknown").into();
    }
    if ver.is_empty() && ptype == "tls" {
        ver = strip_prefixes(c.name.trim(), &["tlsv", "tls ", "tls-", "tls"]).unwrap_or_default();
    }
    if ptype == "tls" {
        let t = ver.trim().to_string();
        ver = strip_prefixes(&t, &["tlsv", "tls ", "tls-", "v"]).unwrap_or(t);
    }
    (ptype, ver)
}

/// Strips the first matching case-insensitive prefix and trims the rest.
fn strip_prefixes(s: &str, prefixes: &[&str]) -> Option<String> {
    let l = s.to_lowercase();
    prefixes.iter().find(|p| l.starts_with(*p)).map(|p| s[p.len()..].trim().to_string())
}

fn normalize_codepoint(raw: &str) -> String {
    let t = raw.trim();
    if t.is_empty() {
        return String::new();
    }
    if let Some(h) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        return u16::from_str_radix(h, 16).map(groups::format_hex).unwrap_or_else(|_| t.to_uppercase());
    }
    t.parse::<u16>().map(groups::format_hex).unwrap_or_else(|_| t.into())
}

fn collect_props(dst: &mut BTreeSet<(String, String)>, props: &Option<Vec<Property>>) {
    for p in props.iter().flatten() {
        let n = p.name.trim();
        if !n.is_empty() && n != PROP_SOURCE {
            dst.insert((n.into(), p.value.clone()));
        }
    }
}

fn collect_strings(dst: &mut BTreeSet<String>, src: &Option<Vec<String>>) {
    dst.extend(src.iter().flatten().map(|s| s.trim()).filter(|s| !s.is_empty()).map(String::from));
}

fn pick(dst: &mut String, src: &str, prefer_src: bool, dst_live: bool) {
    if (prefer_src && !src.is_empty()) || dst.is_empty() || (!src.is_empty() && !dst_live && src < dst.as_str()) {
        *dst = src.into();
    }
}

fn merge_service_scalars(d: &mut Service, s: &Service, p: bool, l: bool) {
    pick(&mut d.name, &s.name, p, l);
    pick(&mut d.group, &s.group, p, l);
    pick(&mut d.version, &s.version, p, l);
    pick(&mut d.description, &s.description, p, l);
    pick(&mut d.trust_zone, &s.trust_zone, p, l);
    if d.provider.is_none() {
        d.provider = s.provider.clone();
    }
    if d.authenticated.is_none() {
        d.authenticated = s.authenticated;
    }
    if d.crosses_trust_boundary.is_none() {
        d.crosses_trust_boundary = s.crosses_trust_boundary;
    }
}

fn clone_component_scalars(c: &Component) -> Component {
    let mut o = c.clone();
    o.bom_ref.clear();
    o.properties = None;
    o.tags = None;
    o.components = None;
    if let Some(e) = o.evidence.as_mut() {
        e.occurrences = None;
    }
    if let Some(cp) = o.crypto_properties.as_mut() {
        if let Some(pp) = cp.protocol_properties.as_mut() {
            pp.cipher_suites = None;
            pp.crypto_ref_array = None;
            pp.related_cryptographic_assets = None;
        }
        if let Some(ap) = cp.algorithm_properties.as_mut() {
            ap.crypto_functions = None;
            ap.certification_level = None;
            normalize_curve(ap);
        }
    }
    o
}

fn merge_component_scalars(d: &mut Component, s: &Component, p: bool, l: bool) {
    pick(&mut d.name, &s.name, p, l);
    pick(&mut d.group, &s.group, p, l);
    pick(&mut d.version, &s.version, p, l);
    pick(&mut d.description, &s.description, p, l);
    pick(&mut d.purl, &s.purl, p, l);
    pick(&mut d.cpe, &s.cpe, p, l);
    if d.scope.is_empty() {
        d.scope = s.scope.clone();
    }
    pick(&mut d.mime_type, &s.mime_type, p, l);
    pick(&mut d.publisher, &s.publisher, p, l);
    pick(&mut d.copyright, &s.copyright, p, l);
    for (dst, src) in [(&mut d.supplier, &s.supplier), (&mut d.manufacturer, &s.manufacturer), (&mut d.licenses, &s.licenses)] {
        if dst.is_none() {
            *dst = src.clone();
        }
    }
    if d.hashes.is_none() {
        d.hashes = s.hashes.clone();
    }
    if d.external_references.is_none() {
        d.external_references = s.external_references.clone();
    }
    match (d.evidence.as_mut(), &s.evidence) {
        (None, Some(se)) => {
            let mut e = se.clone();
            e.occurrences = None;
            d.evidence = Some(e);
        }
        (Some(de), Some(se)) => {
            for (dst, src) in [(&mut de.identity, &se.identity), (&mut de.callstack, &se.callstack), (&mut de.licenses, &se.licenses)] {
                if dst.is_none() {
                    *dst = src.clone();
                }
            }
            if de.copyright.is_none() {
                de.copyright = se.copyright.clone();
            }
        }
        _ => {}
    }
}

fn merge_algorithm_props(d: &mut Component, s: &Component, p: bool) {
    let Some(sap) = s.crypto_properties.as_ref().and_then(|c| c.algorithm_properties.as_ref()) else { return };
    let mut sap = sap.clone();
    normalize_curve(&mut sap);
    let cp = d.crypto_properties.get_or_insert_with(|| CryptoProperties { asset_type: "algorithm".into(), ..Default::default() });
    let Some(ap) = cp.algorithm_properties.as_mut() else {
        sap.crypto_functions = None;
        sap.certification_level = None;
        cp.algorithm_properties = Some(sap);
        return;
    };
    if ((p && !sap.primitive.is_empty()) || ap.primitive.is_empty() || ap.primitive == "unknown") && !sap.primitive.is_empty() {
        ap.primitive = sap.primitive.clone();
    }
    for (dst, src) in [
        (&mut ap.parameter_set_identifier, &sap.parameter_set_identifier),
        (&mut ap.algorithm_family, &sap.algorithm_family),
        (&mut ap.elliptic_curve, &sap.elliptic_curve),
    ] {
        if (p && !src.is_empty()) || dst.is_empty() {
            *dst = src.clone();
        }
    }
    if ap.elliptic_curve.is_empty() && ap.curve.is_empty() && !sap.curve.is_empty() {
        ap.curve = sap.curve.clone();
    }
    for (dst, src) in [
        (&mut ap.execution_environment, &sap.execution_environment),
        (&mut ap.implementation_platform, &sap.implementation_platform),
        (&mut ap.mode, &sap.mode),
        (&mut ap.padding, &sap.padding),
    ] {
        if (p && !src.is_empty()) || dst.is_empty() {
            *dst = src.clone();
        }
    }
    for (dst, src) in [
        (&mut ap.classical_security_level, sap.classical_security_level),
        (&mut ap.nist_quantum_security_level, sap.nist_quantum_security_level),
    ] {
        if ((p && src.is_some()) || dst.is_none()) && src.is_some() {
            *dst = src;
        }
    }
}

fn normalize_curve(ap: &mut AlgorithmProperties) {
    if !ap.elliptic_curve.is_empty() || ap.curve.is_empty() {
        return;
    }
    let c = match ap.curve.trim().to_lowercase().as_str() {
        "p-256" | "secp256r1" | "prime256v1" | "nist/p-256" => "nist/P-256",
        "p-384" | "secp384r1" | "nist/p-384" => "nist/P-384",
        "p-521" | "secp521r1" | "nist/p-521" => "nist/P-521",
        "curve25519" | "x25519" | "other/curve25519" => "other/Curve25519",
        "ed25519" | "other/ed25519" => "other/Ed25519",
        "ed448" | "other/ed448" => "other/Ed448",
        _ => return,
    };
    ap.elliptic_curve = c.into();
    ap.curve.clear();
}
