//! `cagility import`.
use super::*;
use crate::importer::merge;
use clap::Args;

#[derive(Args, Debug)]
pub struct ImportArgs {
    /// Path(s) to CBOMkit CycloneDX JSON file(s) (repeatable)
    #[arg(long, value_delimiter = ',')]
    pub cbomkit: Vec<String>,
    /// Optional path to live cagility CycloneDX CBOM JSON file
    #[arg(long, default_value = "")]
    pub live: String,
    /// Output file path for merged CBOM JSON (writes to stdout if omitted)
    #[arg(long, default_value = "")]
    pub out: String,
}

pub fn run(a: ImportArgs) -> CmdResult {
    let paths: Vec<&str> = a.cbomkit.iter().map(|s| s.trim()).filter(|s| !s.is_empty()).collect();
    if paths.is_empty() {
        return Err("at least one --cbomkit file is required".to_string().into());
    }
    let live = match a.live.trim() {
        "" => None,
        p => Some(read_input_file(p).map_err(|e| format!("read --live CBOM: {e}"))?),
    };
    let mut imported = Vec::new();
    for p in paths {
        imported.push(read_input_file(p).map_err(|e| format!("read --cbomkit file {p}: {e}"))?);
    }
    let opts = merge::MergeOptions {
        tool_version: version::VERSION.into(),
        timestamp: Some(chrono::Utc::now()),
        serial_number: String::new(),
    };
    let merged = merge::merge_json(live.as_deref(), &imported, &opts).map_err(|e| format!("merge CBOMs: {e}"))?;
    crate::cbom::validate_json(&merged).map_err(|e| format!("validate merged CBOM: {e}"))?;
    match a.out.trim() {
        "" => print!("{merged}"),
        p => write_output_file(p, &merged)?,
    }
    Ok(())
}
