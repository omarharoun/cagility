//! `cagility assess`.
use super::*;
use crate::assess::{self, report};
use clap::Args;
use std::io::Read;

#[derive(Args, Debug)]
pub struct AssessArgs {
    #[arg(value_name = "cbom.json")]
    pub path: Option<String>,
    /// Path to CycloneDX 1.6/1.7 CBOM JSON file, or '-' to read from stdin
    #[arg(long, default_value = "")]
    pub cbom: String,
    /// Stdout output format (table, json, markdown, sarif)
    #[arg(long, default_value = "table")]
    pub format: String,
    /// Optional output directory for assessment.json, assessment.md, and assessment.sarif
    #[arg(long, default_value = "")]
    pub out: String,
    /// Exit with code 1 when assets match threshold (deprecated, quantum-vulnerable, none)
    #[arg(long = "fail-on", default_value = "deprecated")]
    pub fail_on: String,
    /// Exit with code 2 when unrecognized algorithms remain unknown (if exit code 1 did not trigger)
    #[arg(long)]
    pub strict: bool,
}

pub fn run(a: AssessArgs) -> CmdResult {
    let format = match a.format.trim().to_lowercase().as_str() {
        "" | "table" => "table",
        "json" => "json",
        "markdown" => "markdown",
        "sarif" => "sarif",
        _ => return Err(format!("unsupported --format {:?}: expected table, json, markdown, or sarif", a.format).into()),
    };
    let fail_on = assess::parse_fail_threshold(&a.fail_on)?;
    let flag = a.cbom.trim();
    let arg = a.path.as_deref().unwrap_or("").trim();
    if !flag.is_empty() && !arg.is_empty() {
        return Err("pass a positional CBOM path or --cbom, not both".to_string().into());
    }
    let input = if flag.is_empty() { arg } else { flag };
    if input.is_empty() {
        return Err("provide a CBOM path (or '-' for stdin) via positional argument or --cbom".to_string().into());
    }
    let (data, source) = if input == "-" {
        let mut s = String::new();
        std::io::stdin().read_to_string(&mut s).map_err(|e| format!("read CBOM from stdin: {e}"))?;
        (s, "stdin")
    } else {
        (read_input_file(input).map_err(|e| format!("read CBOM {input}: {e}"))?, input)
    };
    let rep = assess::evaluate_json(&data, version::VERSION, source).map_err(|e| format!("assess CBOM: {e}"))?;
    let out = a.out.trim();
    if !out.is_empty() {
        mkdir_all(out).map_err(|e| format!("create output directory {out}: {e}"))?;
        write_output_file(&format!("{out}/assessment.json"), &report::format_json(&rep))?;
        write_output_file(&format!("{out}/assessment.md"), &report::format_markdown(&rep))?;
        write_output_file(&format!("{out}/assessment.sarif"), &report::format_sarif(&rep))?;
    }
    print!(
        "{}",
        match format {
            "json" => report::format_json(&rep),
            "markdown" => report::format_markdown(&rep),
            "sarif" => report::format_sarif(&rep),
            _ => report::format_table(&rep),
        }
    );
    match assess::exit_code(&rep, fail_on, a.strict) {
        0 => Ok(()),
        c => Err(CmdError::Exit(c)),
    }
}
