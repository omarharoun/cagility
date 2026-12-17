//! `cagility verify`.
use super::*;
use crate::model::*;
use crate::{cbom, discover, gojson, policy, probe, report, runner, selftest};
use clap::Args;
use std::io::Read;

#[derive(Args, Debug)]
pub struct VerifyArgs {
    /// Targets as host[:port]
    #[arg(value_name = "host[:port] ...")]
    pub hosts: Vec<String>,
    /// Path to YAML targets file, or '-' to read YAML or host[:port] lines from stdin
    #[arg(long, default_value = "")]
    pub targets: String,
    /// Enable read-only Kubernetes target discovery using default kubeconfig or in-cluster config
    #[arg(long)]
    pub kube: bool,
    /// Kubernetes context for read-only target discovery
    #[arg(long = "kube-context")]
    pub kube_context: Option<String>,
    /// Comma-separated namespace allowlist
    #[arg(long, value_delimiter = ',')]
    pub namespaces: Vec<String>,
    /// Path to YAML policy file
    #[arg(long, default_value = "")]
    pub policy: String,
    /// Output directory for observations.jsonl, findings.json, cbom.json, findings.sarif, and summary.md
    #[arg(long, default_value = "")]
    pub out: String,
    /// Stdout output format (table, json, markdown, sarif)
    #[arg(long, default_value = "table")]
    pub format: String,
    /// Exit with code 2 when any observation or finding is unknown
    #[arg(long)]
    pub strict: bool,
    /// Replace hostnames and service names with a salted hash in all outputs
    #[arg(long = "redact-hostnames")]
    pub redact_hostnames: bool,
    /// Skip startup hybrid TLS self-test (for debugging only)
    #[arg(long = "skip-selftest")]
    pub skip_selftest: bool,
    /// Maximum number of concurrent probes
    #[arg(long, default_value_t = 10, allow_negative_numbers = true)]
    pub concurrency: i64,
    /// Per-probe handshake timeout
    #[arg(long, default_value = "5s", allow_hyphen_values = true)]
    pub timeout: String,
}

pub fn parse_format(raw: &str) -> Result<String, String> {
    let f = raw.trim().to_lowercase();
    match f.as_str() {
        "" => Ok("table".into()),
        "table" | "json" | "markdown" | "sarif" => Ok(f),
        _ => Err(format!("invalid --format {raw:?} (expected table, json, markdown, or sarif)")),
    }
}

pub fn sarif_artifact_uri(policy: &str, targets: &str) -> String {
    if !policy.trim().is_empty() {
        return policy.trim().into();
    }
    let t = targets.trim();
    if !t.is_empty() && t != "-" {
        return t.into();
    }
    "targets.yaml".into()
}

/// Resolves targets from exactly one source (positional, --targets, or Kubernetes).
pub fn discover_targets(
    hosts: &[String],
    targets_path: &str,
    kube_context: &str,
    namespaces: &[String],
) -> Result<Vec<Target>, String> {
    if !hosts.is_empty() {
        let t = discover::parse_target_args(hosts)?;
        return Ok(discover::filter_by_namespaces(t, namespaces));
    }
    if !targets_path.is_empty() {
        let t = if targets_path == "-" {
            let mut s = String::new();
            std::io::stdin().read_to_string(&mut s).map_err(|e| format!("read targets from input: {e}"))?;
            discover::from_reader(&s)?
        } else {
            discover::from_file(targets_path)?
        };
        return Ok(discover::filter_by_namespaces(t, namespaces));
    }
    let client = discover::kube::KubeClient::load(kube_context)?;
    discover::kube::from_kubernetes(&client, namespaces)
}

pub fn count_sources(hosts: &[String], targets: &str, kube: bool, kube_context: &Option<String>) -> Result<(), String> {
    let n = usize::from(!hosts.is_empty()) + usize::from(!targets.trim().is_empty()) + usize::from(kube || kube_context.is_some());
    match n {
        0 => Err("specify target host(s), --targets <file|->, --kube, or --kube-context <context>".into()),
        1 => Ok(()),
        _ => Err("specify only one target source: positional arguments, --targets, or --kube/--kube-context".into()),
    }
}

pub fn probe_options(timeout: std::time::Duration) -> probe::Options {
    probe::Options { timeout, ..Default::default() }
}

pub fn run(a: VerifyArgs) -> CmdResult {
    let targets_path = a.targets.trim().to_string();
    let kube_context = a.kube_context.clone().unwrap_or_default().trim().to_string();
    count_sources(&a.hosts, &targets_path, a.kube, &a.kube_context)?;
    let format = parse_format(&a.format)?;
    if a.concurrency <= 0 {
        return Err(format!("--concurrency must be positive, got {}", a.concurrency).into());
    }
    let timeout = parse_go_duration(&a.timeout)
        .map_err(|e| format!("invalid argument {:?} for \"--timeout\" flag: {e}", a.timeout))?;
    if timeout.is_zero() {
        return Err(format!("--timeout must be positive, got {}", format_go_duration(timeout)).into());
    }
    check_runtime_compat();
    let popts = probe_options(timeout);
    if a.skip_selftest {
        eprintln!("warning: --skip-selftest is set; skipping startup TLS hybrid self-test");
    } else {
        selftest::run(&probe::Options::default()).map_err(|e| format!("startup self-test failed: {e}"))?;
    }
    let targets = discover_targets(&a.hosts, &targets_path, &kube_context, &a.namespaces)?;
    let mut observations = runner::run(&targets, &ProbeMode::ALL, &a.namespaces, a.concurrency as usize, |t, m| {
        probe::run(t, m, &popts)
    })
    .map_err(|(_, errs)| format!("run probes: {}", errs.join("\n")))?;
    observations = probe::apply_cross_mode_flags(observations);
    report::sort_observations(&mut observations);
    let now = chrono::Utc::now();
    let mut findings = Vec::new();
    if !a.policy.trim().is_empty() {
        let policies = policy::load_file(a.policy.trim())?;
        findings = policy::evaluate(&policies, &observations, now).map_err(|e| format!("evaluate policy: {e}"))?;
        report::sort_findings(&mut findings);
    }
    if a.redact_hostnames {
        let r = report::redact::Redactor::new(None);
        findings = r.redact_findings(&findings, &observations);
        observations = r.redact_observations(&observations);
        report::sort_observations(&mut observations);
        report::sort_findings(&mut findings);
    }
    let sarif = report::sarif::Options {
        tool_version: version::VERSION.into(),
        artifact_uri: sarif_artifact_uri(&a.policy, &targets_path),
    };
    if !a.out.trim().is_empty() {
        write_outputs(a.out.trim(), &observations, &findings, now, &sarif)?;
    }
    print!("{}", render(&format, &observations, &findings, &sarif));
    match report::exit_code(&observations, &findings, a.strict) {
        0 => Ok(()),
        c => Err(CmdError::Exit(c)),
    }
}

pub fn render(format: &str, obs: &[Observation], findings: &[Finding], sarif: &report::sarif::Options) -> String {
    match format {
        "json" => {
            #[derive(serde::Serialize)]
            struct Out<'a> {
                note: &'a str,
                observations: &'a [Observation],
                findings: &'a [Finding],
            }
            gojson::marshal_indent(&Out { note: report::FIXED_HYBRID_WORDING, observations: obs, findings }) + "\n"
        }
        "markdown" => report::markdown::write(obs, findings),
        "sarif" => report::sarif::write(obs, findings, sarif),
        _ => report::summary_table(obs, findings),
    }
}

fn write_outputs(
    dir: &str,
    obs: &[Observation],
    findings: &[Finding],
    ts: chrono::DateTime<chrono::Utc>,
    sarif: &report::sarif::Options,
) -> Result<(), String> {
    let dir = clean_path(dir);
    mkdir_all(&dir).map_err(|e| format!("create output directory {dir}: {e}"))?;
    let cbom = cbom::emit(
        obs,
        &cbom::EmitOptions { tool_version: version::VERSION.into(), timestamp: Some(ts), ..Default::default() },
    );
    for (name, data) in [
        ("observations.jsonl", report::observations_jsonl(obs)),
        ("findings.json", report::findings_json(findings)),
        ("cbom.json", cbom),
        ("findings.sarif", report::sarif::write(obs, findings, sarif)),
        ("summary.md", report::markdown::write(obs, findings)),
    ] {
        let p = format!("{dir}/{name}");
        write_private(&p, &data).map_err(|e| format!("open output file {p}: open {p}: {}", io_err(&e)))?;
    }
    Ok(())
}
