//! `cagility plan`, `apply` and `rollback`.
use super::*;
use crate::adapter::{self, Adapter, Asset, Receipt, Registry, Scope};
use crate::model::*;
use crate::planner::{self, ExecutionReport, RolloutPlan};
use crate::{gojson, policy, probe};
use chrono::Utc;
use crate::discover::kube::KubeClient;
use clap::Args;
use std::rc::Rc;

const ADAPTERS: &str = "istio, consul, openssl-policy, pr-bot";

#[derive(Args, Debug)]
pub struct PlanArgs {
    /// Path to findings.json (optional; if omitted, plans from discovered adapter assets)
    #[arg(long, default_value = "")]
    pub findings: String,
    /// Path to observations.jsonl (paired with --findings or --policy)
    #[arg(long, default_value = "")]
    pub observations: String,
    /// Path to YAML policy file
    #[arg(long, default_value = "")]
    pub policy: String,
    /// Enforcement adapter (istio, consul, openssl-policy, pr-bot)
    #[arg(long, default_value = "")]
    pub adapter: String,
    /// Directory containing Istio or Consul configuration/manifest files
    #[arg(long = "manifest-dir", default_value = "")]
    pub manifest_dir: String,
    /// Kubernetes context for cluster Istio or Consul discovery
    #[arg(long = "kube-context")]
    pub kube_context: Option<String>,
    /// Path to target Go repository for pr-bot
    #[arg(long, default_value = "")]
    pub repo: String,
    /// Path to OpenSSL or Consul host configuration file/directory
    #[arg(long = "host-config", default_value = "")]
    pub host_config: String,
    /// Path to CycloneDX CBOM JSON file for pr-bot code findings
    #[arg(long, default_value = "")]
    pub cbom: String,
    /// Allow component versions absent from compat.yaml
    #[arg(long = "allow-unknown-versions")]
    pub allow_unknown_versions: bool,
    /// Maximum steps per production rollout wave
    #[arg(long = "batch-size", default_value_t = 5, allow_negative_numbers = true)]
    pub batch_size: i64,
    /// Output path for RolloutPlan JSON (writes to stdout if omitted)
    #[arg(long, default_value = "")]
    pub out: String,
}

fn load_kube(ctx: &Option<String>, what: &str) -> Result<Option<Rc<KubeClient>>, String> {
    match ctx {
        None => Ok(None),
        Some(c) => KubeClient::load(c.trim()).map(|k| Some(Rc::new(k))).map_err(|e| format!("{what}: {e}")),
    }
}

fn build_plan_adapter(a: &PlanArgs, name: &str) -> Result<(Box<dyn Adapter>, Scope), String> {
    let mut scope = Scope { kube_context: a.kube_context.clone().unwrap_or_default().trim().into(), ..Default::default() };
    let paths = || [a.host_config.trim()].into_iter().filter(|p| !p.is_empty()).map(clean_path).collect::<Vec<_>>();
    match name {
        adapter::istio::NAME => Ok((
            Box::new(adapter::istio::Istio {
                kube: load_kube(&a.kube_context, "load kubernetes client")?,
                manifest_dir: a.manifest_dir.trim().into(),
                manifest_paths: paths(),
                now: Some(Utc::now),
                ..Default::default()
            }),
            scope,
        )),
        adapter::consul::NAME => Ok((
            Box::new(adapter::consul::Consul {
                kube: load_kube(&a.kube_context, "load kubernetes dynamic client")?,
                config_dir: a.manifest_dir.trim().into(),
                config_paths: paths(),
                now: Some(Utc::now),
                ..Default::default()
            }),
            scope,
        )),
        adapter::opensslpolicy::NAME => {
            scope.kube_context.clear();
            let p = [a.host_config.trim(), a.manifest_dir.trim()].into_iter().find(|p| !p.is_empty());
            scope.paths = p.into_iter().map(String::from).collect();
            Ok((Box::new(adapter::opensslpolicy::OpenSslPolicy { now: Utc::now }), scope))
        }
        adapter::profile::NAME | adapter::nginx::NAME => {
            scope.kube_context.clear();
            scope.paths = [a.host_config.trim(), a.manifest_dir.trim()].into_iter().filter(|p| !p.is_empty()).map(String::from).collect();
            let ad: Box<dyn Adapter> = if name == adapter::nginx::NAME {
                Box::new(adapter::nginx::Nginx { now: Utc::now })
            } else {
                Box::new(adapter::profile::Profile { now: Utc::now })
            };
            Ok((ad, scope))
        }
        adapter::prbot::NAME => Ok((
            Box::new(adapter::prbot::PrBot {
                repo_dir: a.repo.trim().into(),
                cbom_path: a.cbom.trim().into(),
                now: Some(Utc::now),
                ..Default::default()
            }),
            Scope::default(),
        )),
        _ => Err(format!("unsupported adapter {name:?} (expected istio, consul, openssl-policy, pr-bot, cagility-profile, or nginx)")),
    }
}

pub fn run_plan(a: PlanArgs) -> CmdResult {
    let name = a.adapter.trim().to_string();
    if name.is_empty() {
        return Err(format!("--adapter is required ({ADAPTERS})").into());
    }
    if a.batch_size <= 0 {
        return Err(format!("--batch-size must be positive, got {}", a.batch_size).into());
    }
    let (adp, scope) = build_plan_adapter(&a, &name)?;
    let assets = adp.discover(&scope).map_err(|e| format!("discover {name} assets: {e}"))?;
    let policies = match a.policy.trim() {
        "" => vec![],
        p => policy::load_file(p)?,
    };
    let now = Utc::now();
    let (findings, observations) = resolve_inputs(&a, &assets, &policies, now)?;
    let mut reg = Registry::default();
    reg.register(adp)?;
    let rollout = planner::build_plan(planner::Input {
        findings,
        observations,
        assets,
        policies,
        adapters: &reg,
        batch_size: a.batch_size as usize,
        mode: adapter::MODE_PR.into(),
        approver: String::new(),
        allow_unknown_versions: a.allow_unknown_versions,
        output_dir: String::new(),
        dependencies: Default::default(),
        now,
    })
    .map_err(|e| format!("build rollout plan: {e}"))?;
    let data = gojson::marshal_indent(&rollout) + "\n";
    match a.out.trim() {
        "" => {
            print!("{data}");
            eprintln!("{}", rollout.summary);
        }
        p => {
            write_output_file(p, &data)?;
            println!("{} -> {p}", rollout.summary);
        }
    }
    Ok(())
}

fn resolve_inputs(
    a: &PlanArgs,
    assets: &[Asset],
    policies: &[policy::Policy],
    now: chrono::DateTime<Utc>,
) -> Result<(Vec<Finding>, Vec<Observation>), String> {
    let fpath = a.findings.trim();
    let opath = a.observations.trim();
    let mut observations = Vec::new();
    if !opath.is_empty() {
        observations = load_observations(opath)?;
    } else if !fpath.is_empty() {
        let dir = match fpath.rfind('/') {
            Some(i) => &fpath[..i],
            None => ".",
        };
        let cand = clean_path(&format!("{dir}/observations.jsonl"));
        if std::path::Path::new(&cand).exists() {
            observations = load_observations(&cand)?;
        } else {
            return Err("--observations is required when --findings is provided".into());
        }
    }
    if !fpath.is_empty() {
        let data = read_input_file(fpath)?;
        let findings: Vec<Finding> =
            serde_json::from_str::<Option<Vec<Finding>>>(&data).map_err(|e| format!("parse findings JSON {fpath}: {e}"))?.unwrap_or_default();
        return Ok((findings, observations));
    }
    let fail = |obs_id: &str, policy_id: &str, reason: String| Finding {
        id: compute_finding_id(obs_id, policy_id, "kex-hybrid-required"),
        observation_id: obs_id.into(),
        policy_id: policy_id.into(),
        rule_id: "kex-hybrid-required".into(),
        status: FindingStatus::Fail,
        severity: "high".into(),
        reason,
        ..serde_json::from_str("{\"id\":\"\",\"observationId\":\"\",\"policyId\":\"\",\"ruleId\":\"\",\"status\":\"fail\",\"severity\":\"\",\"reason\":\"\"}").unwrap()
    };
    if !opath.is_empty() {
        if !policies.is_empty() {
            let f = policy::evaluate(policies, &observations, now).map_err(|e| format!("evaluate policy: {e}"))?;
            return Ok((f, observations));
        }
        let f = observations
            .iter()
            .filter(|o| o.probe_mode == ProbeMode::PqOffered && o.outcome != Outcome::NegotiatedHybrid)
            .map(|o| {
                fail(&o.id, "default", format!("target {} has outcome {} instead of hybrid", o.target.display_name(), o.outcome.as_str()))
            })
            .collect();
        return Ok((f, observations));
    }
    let mut findings = Vec::new();
    for asset in assets {
        let target = target_from_asset(asset);
        let id = compute_observation_id(&target, ProbeMode::PqOffered, now, DEFAULT_ID_BUCKET_SECS);
        let obs = Observation {
            id: id.clone(),
            target,
            probe_mode: ProbeMode::PqOffered,
            tls_version: String::new(),
            negotiated_group: asset.current_groups.first().map(|g| NegotiatedGroup { name: g.clone(), codepoint: String::new() }),
            cipher_suite: String::new(),
            cert_algorithm: String::new(),
            outcome: Outcome::NegotiatedClassical,
            flags: vec![],
            observed_at: now,
            probe_version: version::probe_version(),
            error: String::new(),
        };
        observations.push(obs);
        findings.push(fail(
            &id,
            "discovery",
            format!("discovered {} asset {} requires hybrid key-exchange configuration", asset.adapter, asset.id),
        ));
    }
    Ok((findings, observations))
}

fn target_from_asset(a: &Asset) -> Target {
    let mut host = a.target.trim().to_string();
    let mut port = 0;
    if let Ok((h, p)) = crate::discover::go_split_host_port(&host) {
        if let Ok(p) = p.parse::<i64>() {
            (host, port) = (h, p);
        }
    }
    if host.is_empty() {
        host = a.location.clone();
    }
    if host.is_empty() {
        host = a.id.clone();
    }
    if port == 0 && (a.adapter == "istio" || a.adapter == "consul") {
        port = 443;
    }
    Target { host, port, namespace: a.namespace.clone(), service: a.service.clone(), labels: a.labels.clone(), ..Default::default() }
}

fn load_observations(path: &str) -> Result<Vec<Observation>, String> {
    let data = read_input_file(path)?;
    let mut out = Vec::new();
    for (i, line) in data.lines().enumerate() {
        let l = line.trim();
        if l.is_empty() {
            continue;
        }
        out.push(serde_json::from_str(l).map_err(|e| format!("parse observation line {} in {path}: {e}", i + 1))?);
    }
    Ok(out)
}

fn adapter_registry(out_dir: &str, allow_direct: bool, kube_context: &Option<String>) -> Result<Registry, String> {
    let kube = load_kube(kube_context, "load kubernetes clients")?;
    let mut reg = Registry::default();
    reg.register(Box::new(adapter::istio::Istio {
        kube: kube.clone(),
        allow_direct,
        output_dir: out_dir.into(),
        now: Some(Utc::now),
        ..Default::default()
    }))?;
    reg.register(Box::new(adapter::consul::Consul {
        kube,
        allow_direct,
        output_dir: out_dir.into(),
        now: Some(Utc::now),
        ..Default::default()
    }))?;
    reg.register(Box::new(adapter::opensslpolicy::OpenSslPolicy { now: Utc::now }))?;
    reg.register(Box::new(adapter::profile::Profile { now: Utc::now }))?;
    reg.register(Box::new(adapter::nginx::Nginx { now: Utc::now }))?;
    reg.register(Box::new(adapter::prbot::PrBot {
        allow_direct,
        output_dir: out_dir.into(),
        now: Some(Utc::now),
        ..Default::default()
    }))?;
    Ok(reg)
}

#[derive(Args, Debug)]
pub struct ApplyArgs {
    /// Path to RolloutPlan JSON produced by cagility plan
    #[arg(long, default_value = "")]
    pub plan: String,
    /// Apply mode: pr or direct
    #[arg(long, default_value = "pr")]
    pub mode: String,
    /// Approver identity (required when --mode direct)
    #[arg(long, default_value = "")]
    pub approve: String,
    /// Explicitly permit direct live changes when --mode direct is set
    #[arg(long = "allow-direct")]
    pub allow_direct: bool,
    /// Output file path for ExecutionReport / receipts JSON (writes to stdout if omitted)
    #[arg(long, default_value = "")]
    pub out: String,
    /// Output directory for PR patches, manifests, and bundles in pr mode
    #[arg(long = "out-dir", default_value = "")]
    pub out_dir: String,
    /// Run post-apply re-probe verification and roll back automatically on failure
    #[arg(long, num_args = 0..=1, default_missing_value = "true")]
    pub postcheck: Option<bool>,
    /// Kubernetes context for direct cluster resource updates
    #[arg(long = "kube-context")]
    pub kube_context: Option<String>,
}

pub fn run_apply(a: ApplyArgs) -> CmdResult {
    let plan_path = a.plan.trim();
    if plan_path.is_empty() {
        return Err("--plan is required".to_string().into());
    }
    let mode = a.mode.trim().to_lowercase();
    if mode != adapter::MODE_PR && mode != adapter::MODE_DIRECT {
        return Err(format!("unsupported --mode {:?} (expected pr or direct)", a.mode).into());
    }
    let approver = a.approve.trim().to_string();
    let direct = mode == adapter::MODE_DIRECT;
    if direct && !a.allow_direct {
        return Err("direct apply mode requires --allow-direct".to_string().into());
    }
    if direct && approver.is_empty() {
        return Err("direct apply mode requires a non-empty --approve identity".to_string().into());
    }
    let data = read_input_file(plan_path)?;
    let mut rollout: RolloutPlan = serde_json::from_str(&data).map_err(|e| format!("parse rollout plan {plan_path}: {e}"))?;
    let out_dir = a.out_dir.trim();
    rollout.mode = mode.clone();
    if !approver.is_empty() {
        rollout.approver = approver.clone();
    }
    for w in &mut rollout.waves {
        for s in &mut w.steps {
            if direct && s.adapter == adapter::opensslpolicy::NAME {
                return Err("openssl-policy adapter does not support ModeDirect: host OpenSSL changes require --mode pr".to_string().into());
            }
            s.mode = mode.clone();
            s.plan.mode = mode.clone();
            if !approver.is_empty() {
                s.plan.approver = approver.clone();
            }
            if !out_dir.is_empty() {
                s.plan.metadata.insert("outputDir".into(), out_dir.into());
            }
        }
    }
    let reg = adapter_registry(out_dir, direct, &a.kube_context)?;
    let postcheck = a.postcheck.unwrap_or(direct);
    let probe_fn = |t: &Target, m: ProbeMode| probe::run(t, m, &probe::Options::default());
    let (rep, res) = planner::execute(
        &rollout,
        &planner::ExecOptions { registry: &reg, probe: &probe_fn, postcheck, continue_on_error: false, now: &Utc::now },
    );
    let encoded = gojson::marshal_indent(&rep) + "\n";
    match a.out.trim() {
        "" => {
            if res.is_ok() {
                print!("{encoded}");
            }
        }
        p => {
            if let Err(we) = write_output_file(p, &encoded) {
                return Err(match res {
                    Err(e) => format!("{e} (also failed writing report: {we})"),
                    Ok(()) => we,
                }
                .into());
            }
            if res.is_ok() {
                println!("applied plan {} ({} step(s), mode={}) -> {p}", rep.plan_id, rep.steps.len(), rep.mode);
            }
        }
    }
    res.map_err(CmdError::Msg)
}

#[derive(Args, Debug)]
pub struct RollbackArgs {
    /// Path to Receipt, []Receipt, or ExecutionReport JSON
    #[arg(long, default_value = "")]
    pub receipt: String,
    /// Kubernetes context for rolling back cluster resources
    #[arg(long = "kube-context")]
    pub kube_context: Option<String>,
}

pub fn run_rollback(a: RollbackArgs) -> CmdResult {
    let path = a.receipt.trim();
    if path.is_empty() {
        return Err("--receipt is required".to_string().into());
    }
    let data = read_input_file(path)?;
    let receipts = parse_receipts(&data).map_err(|e| format!("parse receipts {path}: {e}"))?;
    if receipts.is_empty() {
        println!("no receipts requiring rollback");
        return Ok(());
    }
    let reg = adapter_registry("", false, &a.kube_context)?;
    for r in receipts.iter().rev() {
        let adp = reg.get(&r.adapter).ok_or_else(|| format!("unknown adapter {:?} in receipt {:?}", r.adapter, r.id))?;
        adp.rollback(r).map_err(|e| format!("rollback receipt {:?} ({}): {e}", r.id, r.adapter))?;
    }
    println!("rolled back {} receipt(s)", receipts.len());
    Ok(())
}

fn parse_receipts(data: &str) -> Result<Vec<Receipt>, String> {
    let t = data.trim();
    if t.is_empty() {
        return Err("empty receipt file".into());
    }
    if t.starts_with('[') {
        return serde_json::from_str(t).map_err(|e| e.to_string());
    }
    if let Ok(rep) = serde_json::from_str::<ExecutionReport>(t) {
        if !rep.plan_id.is_empty() || !rep.steps.is_empty() || !rep.waves.is_empty() {
            return Ok(rep.steps.into_iter().filter(|s| !s.rolled_back).filter_map(|s| s.receipt).collect());
        }
    }
    let single: Receipt = serde_json::from_str(t).map_err(|e| e.to_string())?;
    if single.adapter.is_empty() && single.id.is_empty() {
        return Err("JSON does not contain a Receipt or ExecutionReport".into());
    }
    Ok(vec![single])
}
