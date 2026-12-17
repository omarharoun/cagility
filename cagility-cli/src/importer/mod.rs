//! Port of internal/importer.
pub mod merge;
use crate::cdx::Bom;

pub fn load_cbom(data: &str) -> Result<Bom, String> {
    if data.trim().is_empty() {
        return Err("parse CycloneDX CBOM: empty input".into());
    }
    let bom: Bom = serde_json::from_str(data).map_err(|e| format!("decode CycloneDX CBOM JSON: {e}"))?;
    if bom.bom_format != "CycloneDX" {
        return Err(format!("unsupported BOM format {:?}: expected CycloneDX", bom.bom_format));
    }
    if bom.spec_version != "1.6" && bom.spec_version != "1.7" {
        return Err(format!("unsupported CycloneDX specVersion {:?}: expected 1.6 or 1.7", bom.spec_version));
    }
    Ok(bom)
}

pub fn load_cbom_file(path: &str) -> Result<Bom, String> {
    let c = crate::cli::clean_path(path);
    let data = crate::cli::read_file(&c).map_err(|e| format!("read CBOM file {c}: {e}"))?;
    load_cbom(&data).map_err(|e| format!("load CBOM file {c}: {e}"))
}
