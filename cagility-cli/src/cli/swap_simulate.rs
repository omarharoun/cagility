//! `cagility swap-simulate`.
use super::*;
use crate::{probe, selftest, swap};
use clap::Args;

#[derive(Args, Debug)]
pub struct SwapArgs {
    /// Key-exchange group name or codepoint to retire (e.g. X25519)
    #[arg(long, default_value = "")]
    pub retire: String,
    /// Path to YAML targets file
    #[arg(long, default_value = "")]
    pub targets: String,
    /// Kubernetes context for read-only target discovery
    #[arg(long = "kube-context")]
    pub kube_context: Option<String>,
    /// Comma-separated namespace allowlist
    #[arg(long, value_delimiter = ',')]
    pub namespaces: Vec<String>,
    /// Output directory for swap-simulation.json
    #[arg(long, default_value = "")]
    pub out: String,
    /// Replace hostnames and service names with a salted hash in all outputs
    #[arg(long = "redact-hostnames")]
    pub redact_hostnames: bool,
    /// Skip startup hybrid TLS self-test (for debugging only)
    #[arg(long = "skip-selftest")]
    pub skip_selftest: bool,
    /// Maximum number of concurrent simulation probes
    #[arg(long, default_value_t = 10, allow_negative_numbers = true)]
    pub concurrency: i64,
    /// Per-probe handshake timeout
    #[arg(long, default_value = "5s", allow_hyphen_values = true)]
    pub timeout: String,
}

pub fn run(a: SwapArgs) -> CmdResult {
    let retire = a.retire.trim();
    if retire.is_empty() {
        return Err("--retire is required".to_string().into());
    }
    let targets_path = a.targets.trim();
    let has_kube = a.kube_context.is_some();
    match (targets_path.is_empty(), has_kube) {
        (true, false) => return Err("either --targets or --kube-context is required".to_string().into()),
        (false, true) => return Err("specify either --targets or --kube-context, not both".to_string().into()),
        _ => {}
    }
    if a.concurrency <= 0 {
        return Err(format!("--concurrency must be positive, got {}", a.concurrency).into());
    }
    let timeout = parse_go_duration(&a.timeout)
        .map_err(|e| format!("invalid argument {:?} for \"--timeout\" flag: {e}", a.timeout))?;
    if timeout.is_zero() {
        return Err(format!("--timeout must be positive, got {}", format_go_duration(timeout)).into());
    }
    check_runtime_compat();
    if a.skip_selftest {
        eprintln!("warning: --skip-selftest is set; skipping startup TLS hybrid self-test");
    } else {
        selftest::run(&probe::Options::default()).map_err(|e| format!("startup self-test failed: {e}"))?;
    }
    let kube_context = a.kube_context.as_deref().unwrap_or("").trim();
    let targets = super::verify::discover_targets(&[], targets_path, kube_context, &a.namespaces)?;
    let popts = super::verify::probe_options(timeout);
    let mut rep = swap::simulate(&targets, retire, &a.namespaces, a.concurrency as usize, &popts)
        .map_err(|e| format!("simulate swap retiring {retire:?}: {e}"))?;
    if a.redact_hostnames {
        let r = crate::report::redact::Redactor::new(None);
        for res in &mut rep.results {
            (res.target, res.error) = r.redact_target_error(&res.target, &res.error);
        }
        swap::sort_results(&mut rep.results);
    }
    let out = a.out.trim();
    if !out.is_empty() {
        let dir = clean_path(out);
        mkdir_all(&dir).map_err(|e| format!("create output directory {dir}: {e}"))?;
        let p = format!("{dir}/swap-simulation.json");
        write_private(&p, &swap::format_json(&rep)).map_err(|e| format!("open output file {p}: open {p}: {}", io_err(&e)))?;
    }
    print!("{}", swap::summary_table(&rep));
    Ok(())
}
