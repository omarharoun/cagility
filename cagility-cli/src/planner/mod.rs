//! Port of internal/planner: wave-ordered rollout plans and their guarded execution.
use crate::adapter::{self, Asset, Desired, Precheck, Receipt, Registry};
use crate::compat::{self, CheckResult};
use crate::gojson::{GoFloat, gotime, nilvec, null_as_empty};
use crate::groups::{self, Group};
use crate::model::*;
use crate::policy::{self, Policy};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};

pub const DEFAULT_BATCH_SIZE: usize = 5;
pub const DATA_LIFETIME_LABEL: &str = "cagility.io/data-lifetime";
pub const EXPOSURE_LABEL: &str = "cagility.io/exposure";
pub const PASSING_HYBRID_NOTE: &str = "server selects hybrid for PQ-capable clients";
pub const DEFAULT_HYBRID: &str = "X25519MLKEM768";
pub const DEFAULT_FALLBACK: &str = "X25519";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RolloutPlan {
    #[serde(default)]
    pub id: String,
    #[serde(with = "gotime", default = "crate::gojson::zero_time")]
    pub created_at: DateTime<Utc>,
    #[serde(default)]
    pub mode: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub approver: String,
    #[serde(default)]
    pub batch_size: i64,
    #[serde(default, deserialize_with = "null_as_empty")]
    pub waves: Vec<Wave>,
    #[serde(default, skip_serializing_if = "Vec::is_empty", deserialize_with = "null_as_empty")]
    pub unmatched: Vec<UnmatchedTarget>,
    #[serde(default)]
    pub summary: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Wave {
    #[serde(default)]
    pub number: i64,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub environment: String,
    #[serde(default, with = "nilvec")]
    pub steps: Vec<Step>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Step {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub wave: i64,
    #[serde(default)]
    pub order: i64,
    #[serde(default)]
    pub adapter: String,
    #[serde(default)]
    pub asset_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub component: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub component_version: String,
    #[serde(default)]
    pub target: Target,
    #[serde(default)]
    pub target_address: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub exposure: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub data_lifetime: String,
    #[serde(default = "zero_f")]
    pub data_lifetime_hours: GoFloat,
    #[serde(default, skip_serializing_if = "Vec::is_empty", deserialize_with = "null_as_empty")]
    pub finding_ids: Vec<String>,
    #[serde(default, with = "nilvec")]
    pub desired_groups: Vec<String>,
    #[serde(default)]
    pub keep_fallback: bool,
    #[serde(default)]
    pub mode: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub diff: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub risk_level: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty", deserialize_with = "null_as_empty")]
    pub prechecks: Vec<Precheck>,
    #[serde(default, skip_serializing_if = "Vec::is_empty", deserialize_with = "null_as_empty")]
    pub compat_checks: Vec<CheckResult>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub rollback_summary: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty", deserialize_with = "null_as_empty")]
    pub dependency_targets: Vec<Target>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prior_classical_outcome: Option<Outcome>,
    #[serde(default)]
    pub plan: adapter::Plan,
}

fn zero_f() -> GoFloat {
    GoFloat(0.0)
}


#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UnmatchedTarget {
    pub finding_id: String,
    pub observation_id: String,
    pub target: Target,
    pub reason: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PrecheckResult {
    #[serde(default)]
    pub passed: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty", deserialize_with = "null_as_empty")]
    pub compat_checks: Vec<CheckResult>,
    #[serde(default, skip_serializing_if = "Vec::is_empty", deserialize_with = "null_as_empty")]
    pub dependency_probes: Vec<Observation>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub error: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PostcheckResult {
    #[serde(default)]
    pub executed: bool,
    #[serde(default)]
    pub passed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_offered: Option<Observation>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub classical: Option<Observation>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub note: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub error: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StepResult {
    #[serde(default)]
    pub step_id: String,
    #[serde(default)]
    pub wave: i64,
    #[serde(default)]
    pub order: i64,
    #[serde(default)]
    pub adapter: String,
    #[serde(default)]
    pub asset_id: String,
    #[serde(default)]
    pub target: String,
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub precheck: PrecheckResult,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt: Option<Receipt>,
    #[serde(default)]
    pub postcheck: PostcheckResult,
    #[serde(default)]
    pub rolled_back: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub rollback_error: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub error: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WaveResult {
    pub number: i64,
    pub name: String,
    pub environment: String,
    pub succeeded: bool,
    #[serde(default, with = "nilvec")]
    pub steps: Vec<StepResult>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExecutionReport {
    #[serde(default)]
    pub plan_id: String,
    #[serde(default)]
    pub mode: String,
    #[serde(with = "gotime", default = "crate::gojson::zero_time")]
    pub started_at: DateTime<Utc>,
    #[serde(with = "gotime", default = "crate::gojson::zero_time")]
    pub completed_at: DateTime<Utc>,
    #[serde(default)]
    pub succeeded: bool,
    #[serde(default, with = "nilvec")]
    pub waves: Vec<WaveResult>,
    #[serde(default, with = "nilvec")]
    pub steps: Vec<StepResult>,
}

pub struct Input<'a> {
    pub findings: Vec<Finding>,
    pub observations: Vec<Observation>,
    pub assets: Vec<Asset>,
    pub policies: Vec<Policy>,
    pub adapters: &'a Registry,
    pub batch_size: usize,
    pub mode: String,
    pub approver: String,
    pub allow_unknown_versions: bool,
    pub output_dir: String,
    pub dependencies: HashMap<String, Vec<Target>>,
    pub now: DateTime<Utc>,
}

// ---- ranking.go ----

pub fn parse_data_lifetime(raw: &str) -> Result<f64, String> {
    let s = raw.trim();
    if s.is_empty() {
        return Ok(0.0);
    }
    let lower = s.to_lowercase();
    let (mut idx, mut dot) = (0, false);
    for c in lower.bytes() {
        if c.is_ascii_digit() || (c == b'.' && !dot) {
            dot |= c == b'.';
            idx += 1;
        } else {
            break;
        }
    }
    if idx == 0 {
        return Err(format!("invalid data-lifetime {raw:?}: missing numeric value"));
    }
    let val: f64 =
        lower[..idx].parse().map_err(|_| format!("invalid data-lifetime {raw:?}: strconv.ParseFloat: parsing {:?}: invalid syntax", &lower[..idx]))?;
    let unit = lower[idx..].trim();
    Ok(match unit {
        "" | "y" | "yr" | "yrs" | "year" | "years" => val * 365.0 * 24.0,
        "mo" | "mon" | "month" | "months" => val * 30.0 * 24.0,
        "w" | "wk" | "wks" | "week" | "weeks" => val * 7.0 * 24.0,
        "d" | "day" | "days" => val * 24.0,
        "h" | "hr" | "hrs" | "hour" | "hours" => val,
        "m" | "min" | "mins" | "minute" | "minutes" => val / 60.0,
        _ => return Err(format!("invalid data-lifetime {raw:?}: unsupported unit {unit:?}")),
    })
}

fn labels(t: &Target, a: &Asset) -> BTreeMap<String, String> {
    let mut m = a.labels.clone();
    m.extend(t.labels.clone());
    m
}

fn label<'a>(m: &'a BTreeMap<String, String>, k: &str) -> &'a str {
    m.get(k).map(|s| s.as_str()).unwrap_or("")
}

fn resolve_exposure(t: &Target, a: &Asset) -> String {
    let l = labels(t, a);
    [a.exposure.as_str(), label(&l, EXPOSURE_LABEL), label(&l, "exposure")]
        .iter()
        .map(|c| c.trim().to_lowercase())
        .find(|c| c == "external" || c == "internal")
        .unwrap_or_else(|| "internal".into())
}

fn exposure_rank(e: &str) -> u8 {
    match e.trim().to_lowercase().as_str() {
        "external" => 0,
        "internal" => 1,
        _ => 2,
    }
}

fn is_non_production(t: &Target, a: &Asset) -> bool {
    let ns = if a.namespace.trim().is_empty() { t.namespace.trim() } else { a.namespace.trim() }.to_lowercase();
    if ["dev", "staging", "stage", "test", "qa", "sandbox", "preview"].contains(&ns.as_str()) {
        return true;
    }
    match labels(t, a).get("env") {
        Some(env) => {
            let e = env.trim().to_lowercase();
            !e.is_empty() && e != "prod" && e != "production"
        }
        None => false,
    }
}

#[derive(Clone)]
struct Item {
    target: Target,
    asset: Asset,
    finding_ids: Vec<String>,
    lifetime: String,
    hours: f64,
    exposure: String,
    non_prod: bool,
    prior_classical: Option<Outcome>,
    deps: Vec<Target>,
}

fn compare_items(a: &Item, b: &Item) -> std::cmp::Ordering {
    b.hours
        .partial_cmp(&a.hours)
        .unwrap_or(std::cmp::Ordering::Equal)
        .then(exposure_rank(&a.exposure).cmp(&exposure_rank(&b.exposure)))
        .then_with(|| a.target.canonical_key().cmp(&b.target.canonical_key()))
        .then_with(|| a.asset.adapter.cmp(&b.asset.adapter))
        .then_with(|| a.asset.id.cmp(&b.asset.id))
}

// ---- planner.go ----

pub fn build_plan(input: Input) -> Result<RolloutPlan, String> {
    let mode = adapter::effective_mode(&input.mode).to_string();
    if mode != adapter::MODE_PR && mode != adapter::MODE_DIRECT {
        return Err(format!("unsupported apply mode {:?}", input.mode));
    }
    let batch = if input.batch_size == 0 { DEFAULT_BATCH_SIZE } else { input.batch_size };
    for (i, p) in input.policies.iter().enumerate() {
        policy::validate(p).map_err(|e| format!("validate policy {i} ({:?}): {e}", p.metadata.name))?;
    }
    let obs_by_id: HashMap<&str, &Observation> = input.observations.iter().map(|o| (o.id.as_str(), o)).collect();
    let classical: HashMap<String, Outcome> = input
        .observations
        .iter()
        .filter(|o| o.probe_mode == ProbeMode::ClassicalOnly)
        .map(|o| (o.target.canonical_key(), o.outcome))
        .collect();
    let mut failing: Vec<&Finding> = input.findings.iter().filter(|f| f.status == FindingStatus::Fail).collect();
    failing.sort_by(|a, b| a.id.cmp(&b.id));
    let mut items: Vec<Item> = Vec::new();
    let mut by_key: HashMap<String, usize> = HashMap::new();
    let mut unmatched = Vec::new();
    for f in failing {
        let Some(obs) = obs_by_id.get(f.observation_id.as_str()) else {
            return Err(format!("finding {:?} references missing observation {:?}", f.id, f.observation_id));
        };
        let matched = match_assets(&obs.target, &input.assets);
        if matched.is_empty() {
            unmatched.push(UnmatchedTarget {
                finding_id: f.id.clone(),
                observation_id: f.observation_id.clone(),
                target: obs.target.clone(),
                reason: "no discovered adapter asset matches target".into(),
            });
            continue;
        }
        for a in matched {
            let key = if a.id.is_empty() {
                format!("{}|{}|{}|{}", a.adapter, a.target, a.namespace, a.service)
            } else {
                format!("{}|{}", a.adapter, a.id)
            };
            if let Some(&i) = by_key.get(&key) {
                if !items[i].finding_ids.contains(&f.id) {
                    items[i].finding_ids.push(f.id.clone());
                }
                continue;
            }
            let l = labels(&obs.target, a);
            let raw = label(&l, DATA_LIFETIME_LABEL).trim().to_string();
            let hours = parse_data_lifetime(&raw)
                .map_err(|e| format!("asset {:?} target {}: {e}", a.id, obs.target.display_name()))?;
            by_key.insert(key, items.len());
            items.push(Item {
                target: obs.target.clone(),
                asset: a.clone(),
                finding_ids: vec![f.id.clone()],
                lifetime: raw,
                hours,
                exposure: resolve_exposure(&obs.target, a),
                non_prod: is_non_production(&obs.target, a),
                prior_classical: classical.get(&obs.target.canonical_key()).copied(),
                deps: collect_deps(&obs.target, a, &input.dependencies),
            });
        }
    }
    for it in &mut items {
        it.finding_ids.sort();
    }
    // Go builds these from a map; compare_items is a total order on distinct assets, so map order does not leak.
    let (mut non_prod, mut prod): (Vec<Item>, Vec<Item>) = items.into_iter().partition(|i| i.non_prod);
    non_prod.sort_by(compare_items);
    prod.sort_by(compare_items);
    let mut buckets: Vec<(&str, Vec<Item>)> = Vec::new();
    if !non_prod.is_empty() {
        buckets.push(("non-production", non_prod));
    }
    for chunk in prod.chunks(batch) {
        buckets.push(("production", chunk.to_vec()));
    }
    let mut waves = Vec::new();
    let mut total = 0;
    for (i, (env, items)) in buckets.into_iter().enumerate() {
        let num = i as i64 + 1;
        let mut steps = Vec::new();
        for (j, it) in items.into_iter().enumerate() {
            steps.push(build_step(&input, &mode, num, j as i64 + 1, it)?);
            total += 1;
        }
        waves.push(Wave { number: num, name: format!("wave-{num}-{env}"), environment: env.into(), steps });
    }
    unmatched.sort_by(|a, b| (a.target.canonical_key(), &a.finding_id).cmp(&(b.target.canonical_key(), &b.finding_id)));
    let mut idraw = format!("{mode}|{batch}");
    for w in &waves {
        idraw += &format!("|w{}", w.number);
        for s in &w.steps {
            idraw += &format!(":{}", s.id);
        }
    }
    Ok(RolloutPlan {
        id: format!("plan-{}", hex::encode(&Sha256::digest(idraw.as_bytes())[..8])),
        created_at: input.now,
        summary: format!(
            "planned {total} step(s) across {} wave(s) in {mode} mode ({} unmatched)",
            waves.len(),
            unmatched.len()
        ),
        mode,
        approver: input.approver.clone(),
        batch_size: batch as i64,
        waves,
        unmatched,
    })
}

fn build_step(input: &Input, mode: &str, wave: i64, order: i64, it: Item) -> Result<Step, String> {
    let (groups, keep) = resolve_desired_groups(&input.policies, &it.target)
        .map_err(|e| format!("resolve desired groups for {}: {e}", it.target.display_name()))?;
    let a = &it.asset;
    let mut checks = Vec::new();
    for g in &groups {
        let r = compat::check(&a.component, &a.component_version, g);
        match r.status {
            compat::Status::Supported => {}
            compat::Status::Unsupported => {
                return Err(format!(
                    "compat check failed for asset {:?} ({} {}) group {g}: {}",
                    a.id, a.component, a.component_version, r.reason
                ));
            }
            compat::Status::Unknown if !input.allow_unknown_versions => {
                return Err(format!(
                    "compat check refused unknown version for asset {:?} ({} {}) group {g}: {}",
                    a.id, a.component, a.component_version, r.reason
                ));
            }
            compat::Status::Unknown => {}
        }
        checks.push(r);
    }
    let adp = input
        .adapters
        .get(&a.adapter)
        .ok_or_else(|| format!("adapter {:?} not registered for asset {:?}", a.adapter, a.id))?;
    let plan = adp
        .plan(&Desired {
            asset: a.clone(),
            groups: groups.clone(),
            keep_fallback: keep,
            mode: mode.into(),
            approver: input.approver.clone(),
            allow_unknown_versions: input.allow_unknown_versions,
            output_dir: input.output_dir.clone(),
        })
        .map_err(|e| format!("adapter {} plan failed for asset {:?}: {e}", a.adapter, a.id))?;
    let mut prechecks: Vec<Precheck> = checks
        .iter()
        .map(|c| Precheck::new("compat", format!("{} ({}): {}", c.group, c.status.as_str(), c.reason), !input.allow_unknown_versions))
        .collect();
    if !it.deps.is_empty() {
        prechecks.push(Precheck::new(
            "pq-only-dependency-probe",
            format!("probe {} dependency target(s) in pq-only mode", it.deps.len()),
            true,
        ));
    }
    prechecks.extend(plan.prechecks.iter().filter(|p| !(p.kind == "compat" && !checks.is_empty())).cloned());
    let risk = match plan.risk_level.trim() {
        "" if it.non_prod => "low".into(),
        "" => "medium".into(),
        r => r.to_string(),
    };
    let rollback = match plan.rollback_summary.trim() {
        "" => format!("Restore prior {} configuration from apply receipt", a.adapter),
        r => r.to_string(),
    };
    let idraw = format!("{wave}|{order}|{}|{}|{}|{mode}", a.adapter, a.id, groups.join(","));
    Ok(Step {
        id: format!("step-{}", hex::encode(&Sha256::digest(idraw.as_bytes())[..8])),
        wave,
        order,
        adapter: a.adapter.clone(),
        asset_id: a.id.clone(),
        component: a.component.clone(),
        component_version: a.component_version.clone(),
        target_address: it.target.display_name(),
        target: it.target.clone(),
        exposure: it.exposure,
        data_lifetime: it.lifetime,
        data_lifetime_hours: GoFloat(it.hours),
        finding_ids: it.finding_ids,
        desired_groups: groups,
        keep_fallback: keep,
        mode: mode.into(),
        diff: plan.diff.clone(),
        risk_level: risk,
        prechecks,
        compat_checks: checks,
        rollback_summary: rollback,
        dependency_targets: it.deps,
        prior_classical_outcome: it.prior_classical,
        plan,
    })
}

fn resolve_desired_groups(policies: &[Policy], t: &Target) -> Result<(Vec<String>, bool), String> {
    let default = || (vec![DEFAULT_HYBRID.to_string(), DEFAULT_FALLBACK.to_string()], true);
    let Some(pol) = policy::select_policy(policies, t) else { return Ok(default()) };
    let mut forbid = false;
    let mut hybrid_only: Vec<String> = Vec::new();
    for rule in &pol.spec.rules {
        for d in rule.require.denied_groups.iter().flatten() {
            let g = resolve_group_name(d)
                .map_err(|e| format!("policy {:?} rule {:?} deniedGroups: {e}", pol.metadata.name, rule.id))?;
            if g.name.eq_ignore_ascii_case(DEFAULT_FALLBACK) || g.codepoint == 29 {
                forbid = true;
            }
        }
        let allowed = rule.require.allowed_groups.as_deref().unwrap_or_default();
        if !allowed.is_empty() {
            let mut all_hybrid = true;
            let mut hybrids = Vec::new();
            for x in allowed {
                let g = resolve_group_name(x)
                    .map_err(|e| format!("policy {:?} rule {:?} allowedGroups: {e}", pol.metadata.name, rule.id))?;
                if g.hybrid { hybrids.push(g.name) } else { all_hybrid = false }
            }
            if all_hybrid && !hybrids.is_empty() {
                forbid = true;
                if hybrid_only.is_empty() {
                    hybrid_only = hybrids;
                }
            }
        }
    }
    if !forbid {
        return Ok(default());
    }
    if !hybrid_only.is_empty() && !hybrid_only.iter().any(|h| h == DEFAULT_HYBRID) {
        return Ok((vec![hybrid_only[0].clone()], false));
    }
    Ok((vec![DEFAULT_HYBRID.into()], false))
}

fn resolve_group_name(raw: &str) -> Result<Group, String> {
    let t = raw.trim();
    if t.is_empty() {
        return Err("empty group specification".into());
    }
    if let Some(g) = groups::lookup_by_name(t) {
        return Ok(g);
    }
    if let Some(h) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        let v = u16::from_str_radix(h, 16)
            .map_err(|_| format!("invalid hex codepoint {raw:?}: strconv.ParseUint: parsing {h:?}: invalid syntax"))?;
        return Ok(groups::lookup(v).0);
    }
    if let Ok(v) = t.parse::<u16>() {
        return Ok(groups::lookup(v).0);
    }
    Err(format!("unknown group {raw:?}"))
}

fn match_strings(t: &Target) -> Vec<String> {
    let mut out = vec![t.canonical_key(), t.display_name(), t.address()];
    if t.port <= 0 && !t.host.is_empty() {
        out.push(t.host.clone());
    }
    let sni = t.effective_sni();
    if !sni.is_empty() && t.port > 0 {
        out.push(crate::discover::join_host_port(&sni, t.port));
    }
    if !t.service.is_empty() && !t.namespace.is_empty() {
        out.push(format!("{}.{}.svc", t.service, t.namespace));
    }
    out.into_iter().map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect()
}

fn match_assets<'a>(t: &Target, assets: &'a [Asset]) -> Vec<&'a Asset> {
    let cands = match_strings(t);
    assets
        .iter()
        .filter(|a| {
            let at = a.target.trim();
            if cands.iter().any(|c| c.eq_ignore_ascii_case(at)) {
                return true;
            }
            if !a.namespace.is_empty()
                && !a.service.is_empty()
                && a.namespace.eq_ignore_ascii_case(&t.namespace)
                && a.service.eq_ignore_ascii_case(&t.service)
            {
                if at.is_empty() {
                    return true;
                }
                if let Ok((_, port)) = crate::discover::go_split_host_port(at) {
                    if let Ok(p) = port.parse::<i64>() {
                        return p == t.port;
                    }
                }
                return true;
            }
            false
        })
        .collect()
}

fn collect_deps(t: &Target, a: &Asset, deps: &HashMap<String, Vec<Target>>) -> Vec<Target> {
    [a.id.clone(), a.target.clone(), t.canonical_key(), t.display_name(), t.address()]
        .iter()
        .filter(|k| !k.is_empty())
        .find_map(|k| deps.get(k).filter(|d| !d.is_empty()).cloned())
        .unwrap_or_default()
}

// ---- execute.go ----

pub type Probe<'a> = &'a dyn Fn(&Target, ProbeMode) -> Result<Observation, String>;

pub struct ExecOptions<'a> {
    pub registry: &'a Registry,
    pub probe: Probe<'a>,
    pub postcheck: bool,
    pub continue_on_error: bool,
    pub now: &'a dyn Fn() -> DateTime<Utc>,
}

pub fn execute(plan: &RolloutPlan, o: &ExecOptions) -> (ExecutionReport, Result<(), String>) {
    let mut rep = ExecutionReport {
        plan_id: plan.id.clone(),
        mode: adapter::effective_mode(&plan.mode).into(),
        started_at: (o.now)(),
        completed_at: (o.now)(),
        succeeded: true,
        waves: vec![],
        steps: vec![],
    };
    let mut errs = Vec::new();
    'waves: for w in &plan.waves {
        let mut wr = WaveResult {
            number: w.number,
            name: w.name.clone(),
            environment: w.environment.clone(),
            succeeded: true,
            steps: vec![],
        };
        for s in &w.steps {
            let (res, err) = execute_step(o, s);
            wr.steps.push(res.clone());
            rep.steps.push(res);
            if let Err(e) = err {
                wr.succeeded = false;
                rep.succeeded = false;
                errs.push(e);
                if !o.continue_on_error {
                    rep.waves.push(wr);
                    break 'waves;
                }
            }
        }
        rep.waves.push(wr);
    }
    rep.completed_at = (o.now)();
    (rep, if errs.is_empty() { Ok(()) } else { Err(errs.join("\n")) })
}

fn execute_step(o: &ExecOptions, s: &Step) -> (StepResult, Result<(), String>) {
    let mut res = StepResult {
        step_id: s.id.clone(),
        wave: s.wave,
        order: s.order,
        adapter: s.adapter.clone(),
        asset_id: s.asset_id.clone(),
        target: if s.target_address.is_empty() { s.target.display_name() } else { s.target_address.clone() },
        ..Default::default()
    };
    let (pre, perr) = prechecks(o, s);
    res.precheck = pre;
    if let Err(e) = perr {
        res.status = "failed".into();
        res.error = e.clone();
        let msg = format!("step {} ({}) precheck: {e}", s.id, res.target);
        return (res, Err(msg));
    }
    let Some(adp) = o.registry.get(&s.adapter) else {
        let e = format!("adapter {:?} not registered", s.adapter);
        res.status = "failed".into();
        res.error = e.clone();
        let msg = format!("step {} ({}): {e}", s.id, res.target);
        return (res, Err(msg));
    };
    let receipt = match adp.apply(&s.plan) {
        Ok(r) => r,
        Err(e) => {
            res.status = "failed".into();
            res.error = e.clone();
            let msg = format!("step {} ({}) apply: {e}", s.id, res.target);
            return (res, Err(msg));
        }
    };
    res.receipt = Some(receipt.clone());
    if !o.postcheck {
        res.status = "succeeded".into();
        return (res, Ok(()));
    }
    let (post, perr) = postcheck(o, s);
    res.postcheck = post;
    let Err(pe) = perr else {
        res.status = "succeeded".into();
        return (res, Ok(()));
    };
    if let Err(rb) = adp.rollback(&receipt) {
        res.status = "failed".into();
        res.rollback_error = rb.clone();
        res.error = format!("postcheck failed: {pe}; rollback failed: {rb}");
        let msg = format!("step {} ({}) postcheck failed ({pe}) and rollback failed ({rb})", s.id, res.target);
        return (res, Err(msg));
    }
    res.status = "rolled-back".into();
    res.rolled_back = true;
    res.error = pe.clone();
    let msg = format!("step {} ({}) postcheck failed (rolled back): {pe}", s.id, res.target);
    (res, Err(msg))
}

fn compat_status_err(c: &CheckResult, allow_unknown: bool) -> Result<(), String> {
    match c.status {
        compat::Status::Supported => Ok(()),
        compat::Status::Unsupported => {
            Err(format!("compat unsupported for {} {} group {}: {}", c.component, c.version, c.group, c.reason))
        }
        compat::Status::Unknown if allow_unknown => Ok(()),
        compat::Status::Unknown => {
            Err(format!("compat unknown for {} {} group {}: {}", c.component, c.version, c.group, c.reason))
        }
    }
}

fn prechecks(o: &ExecOptions, s: &Step) -> (PrecheckResult, Result<(), String>) {
    let mut out = PrecheckResult { passed: true, ..Default::default() };
    let allow = s.plan.allow_unknown_versions;
    let groups = if s.desired_groups.is_empty() { &s.plan.desired_groups } else { &s.desired_groups };
    let checks: Vec<CheckResult> = if !s.component.is_empty() || s.compat_checks.is_empty() {
        groups.iter().map(|g| compat::check(&s.component, &s.component_version, g)).collect()
    } else {
        s.compat_checks.clone()
    };
    for c in checks {
        let r = compat_status_err(&c, allow);
        out.compat_checks.push(c);
        if let Err(e) = r {
            out.passed = false;
            out.error = e.clone();
            return (out, Err(e));
        }
    }
    for dep in &s.dependency_targets {
        match (o.probe)(dep, ProbeMode::PqOnly) {
            Err(e) => {
                out.passed = false;
                out.error = format!("dependency {} pq-only probe error: {e}", dep.display_name());
                return (out, Err(format!("dependency {} pq-only probe: {e}", dep.display_name())));
            }
            Ok(obs) => {
                let outcome = obs.outcome;
                out.dependency_probes.push(obs);
                if outcome != Outcome::NegotiatedHybrid {
                    let e = format!(
                        "dependency {} pq-only probe outcome {:?} (expected \"negotiated-hybrid\")",
                        dep.display_name(),
                        outcome.as_str()
                    );
                    out.passed = false;
                    out.error = e.clone();
                    return (out, Err(e));
                }
            }
        }
    }
    (out, Ok(()))
}

fn postcheck(o: &ExecOptions, s: &Step) -> (PostcheckResult, Result<(), String>) {
    let mut out = PostcheckResult { executed: true, ..Default::default() };
    let pq = match (o.probe)(&s.target, ProbeMode::PqOffered) {
        Ok(x) => x,
        Err(e) => {
            out.error = format!("pq-offered probe failed: {e}");
            return (out, Err(format!("pq-offered postcheck probe: {e}")));
        }
    };
    let pq_outcome = pq.outcome;
    out.pq_offered = Some(pq);
    if pq_outcome != Outcome::NegotiatedHybrid {
        let e = format!("postcheck pq-offered outcome is {:?} (expected \"negotiated-hybrid\")", pq_outcome.as_str());
        out.error = e.clone();
        return (out, Err(e));
    }
    let cl = (o.probe)(&s.target, ProbeMode::ClassicalOnly);
    if let Ok(c) = &cl {
        out.classical = Some(c.clone());
    }
    if s.keep_fallback && s.prior_classical_outcome != Some(Outcome::HandshakeFailed) {
        match &cl {
            Err(e) => {
                let e = format!("classical-only postcheck probe error: {e}");
                out.error = e.clone();
                return (out, Err(e));
            }
            Ok(c) if c.outcome != Outcome::NegotiatedClassical && c.outcome != Outcome::NegotiatedHybrid => {
                let e = format!("new classical-only failure after apply: outcome {:?}", c.outcome.as_str());
                out.error = e.clone();
                return (out, Err(e));
            }
            _ => {}
        }
    }
    out.passed = true;
    out.note = PASSING_HYBRID_NOTE.into();
    (out, Ok(()))
}
