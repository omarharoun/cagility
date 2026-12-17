//! cagility: TLS 1.3 post-quantum key-exchange verifier, CBOM toolkit, and policy planner
//! (Rust port of github.com/omarharoun/cagility v0.5.0).
mod adapter;
mod assess;
mod cbom;
mod cdx;
mod cli;
mod compat;
mod discover;
mod gojson;
mod groups;
mod importer;
mod model;
mod planner;
mod policy;
mod probe;
mod report;
mod runner;
mod selftest;
mod swap;
mod yamlnode;

use clap::{CommandFactory, Parser, Subcommand};
use cli::{CmdError, EXIT_ERROR};

const ROOT_EXAMPLES: &str = "Examples:
  # Probe one or more TLS 1.3 endpoints directly
  cagility verify example.com api.example.com:8443

  # Probe targets from a YAML file with a policy and write reports
  cagility verify --targets targets.yaml --policy policy.yaml --out ./out

  # Discover TLS endpoints from the current Kubernetes cluster (read-only)
  cagility verify --kube --namespaces payments,edge --format markdown";

#[derive(Parser)]
#[command(
    name = "cagility",
    about = "TLS 1.3 post-quantum key-exchange verifier, CBOM toolkit, and policy planner",
    after_help = ROOT_EXAMPLES,
    disable_version_flag = true
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Cmd>,
}

#[derive(Subcommand)]
enum Cmd {
    /// Probe TLS 1.3 endpoints and evaluate post-quantum key-exchange policy
    #[command(after_help = "Examples:
  # Probe endpoints directly (default port 443)
  cagility verify example.com api.example.com:8443

  # Pipe newline-delimited targets or YAML from stdin
  printf \"example.com\\napi.example.com:8443\\n\" | cagility verify --targets -

  # Evaluate policy and emit SARIF 2.1.0 for GitHub Code Scanning
  cagility verify --targets targets.yaml --policy policy.yaml --format sarif

  # Read-only Kubernetes discovery using default kubeconfig or in-cluster config
  cagility verify --kube --namespaces payments --out ./out")]
    Verify(cli::verify::VerifyArgs),
    /// Classify cryptographic algorithms and protocols in a CycloneDX 1.6/1.7 CBOM
    #[command(after_help = "Examples:
  # Assess a live or merged CycloneDX CBOM file
  cagility assess ./out/cbom.json

  # Fail CI if any quantum-vulnerable algorithm is present and emit SARIF 2.1.0
  cagility assess ./out/cbom.json --fail-on quantum-vulnerable --format sarif

  # Pipe merged CBOM output from cagility import into assess
  cagility import --live ./out/cbom.json --cbomkit ./cbomkit.json | cagility assess --cbom - --format markdown")]
    Assess(cli::assess::AssessArgs),
    /// Merge live probe CBOM and CBOMkit CycloneDX outputs into one validated CBOM
    #[command(after_help = "Examples:
  # Merge a live probe CBOM with a CBOMkit static scan
  cagility import --live ./out/cbom.json --cbomkit ./cbomkit.json --out ./merged-cbom.json

  # Merge multiple CBOMkit files and write to stdout
  cagility import --cbomkit ./service-a.json --cbomkit ./service-b.json")]
    Import(cli::import::ImportArgs),
    /// Simulate retiring a TLS key-exchange group without modifying server configuration
    #[command(name = "swap-simulate", after_help = "Examples:
  # Simulate retiring X25519 against targets in a YAML file
  cagility swap-simulate --retire X25519 --targets targets.yaml --out ./out

  # Simulate retiring X25519 across a Kubernetes cluster with redacted hostnames
  cagility swap-simulate --retire X25519 --kube-context prod --namespaces payments --redact-hostnames")]
    SwapSimulate(cli::swap_simulate::SwapArgs),
    /// Build a deterministic, wave-ordered rollout plan for an enforcement adapter
    #[command(after_help = "Examples:
  # Build a wave-ordered Istio rollout plan from local manifests and findings
  cagility plan --adapter istio --manifest-dir ./manifests --findings ./out/findings.json --out ./plan.json

  # Plan OpenSSL host policy changes from an OpenSSL config file
  cagility plan --adapter openssl-policy --host-config /etc/ssl/openssl.cnf --out ./plan.json")]
    Plan(cli::plan::PlanArgs),
    /// Execute a rollout plan in pr or approved direct mode with optional postcheck and auto-rollback
    #[command(after_help = "Examples:
  # Emit reviewable patches/manifests (default pr mode)
  cagility apply --plan rollout-plan.json --out-dir ./pr-artifacts --out receipt.json

  # Apply directly to a cluster with explicit approval and postcheck
  cagility apply --plan rollout-plan.json --mode direct --allow-direct --approve oncall@example.com --postcheck --kube-context prod")]
    Apply(cli::plan::ApplyArgs),
    /// Restore prior configuration state from an apply receipt or execution report
    #[command(after_help = "Examples:
  # Roll back changes using an apply execution report
  cagility rollback --receipt ./apply-report.json

  # Roll back cluster resources using a specific Kubernetes context
  cagility rollback --receipt ./receipt.json --kube-context prod")]
    Rollback(cli::plan::RollbackArgs),
    /// Print cagility and TLS runtime versions
    Version,
    /// Generate the autocompletion script for the specified shell
    Completion {
        #[arg(value_enum)]
        shell: clap_complete::Shell,
    },
}

fn main() {
    let cli = match Cli::try_parse() {
        Ok(c) => c,
        Err(e) => {
            use clap::error::ErrorKind::*;
            if matches!(e.kind(), DisplayHelp | DisplayVersion | DisplayHelpOnMissingArgumentOrSubcommand) {
                let _ = e.print();
                std::process::exit(0);
            }
            let msg = e.to_string();
            let first = msg.lines().next().unwrap_or("").trim_start_matches("error: ");
            eprintln!("error: {first}");
            std::process::exit(EXIT_ERROR);
        }
    };
    let res = match cli.command {
        None => {
            let _ = Cli::command().print_help();
            Ok(())
        }
        Some(Cmd::Version) => {
            println!("{}", cli::version::probe_version());
            Ok(())
        }
        Some(Cmd::Completion { shell }) => {
            clap_complete::generate(shell, &mut Cli::command(), "cagility", &mut std::io::stdout());
            Ok(())
        }
        Some(Cmd::Verify(a)) => cli::verify::run(a),
        Some(Cmd::Assess(a)) => cli::assess::run(a),
        Some(Cmd::Import(a)) => cli::import::run(a),
        Some(Cmd::Plan(a)) => cli::plan::run_plan(a),
        Some(Cmd::Apply(a)) => cli::plan::run_apply(a),
        Some(Cmd::Rollback(a)) => cli::plan::run_rollback(a),
        Some(Cmd::SwapSimulate(a)) => cli::swap_simulate::run(a),
    };
    match res {
        Ok(()) => {}
        Err(CmdError::Exit(c)) => std::process::exit(c),
        Err(CmdError::Msg(m)) => {
            eprintln!("error: {m}");
            std::process::exit(EXIT_ERROR);
        }
    }
}
