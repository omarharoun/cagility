//! Phase 6: roll the cagility enforcement profile (`policy.toml`, read by every service using
//! the cagility library) through plan/apply/rollback, so the verify policy and the services'
//! profile move together. Not part of Go v0.5.0.
use super::mesh::*;
use super::*;
use crate::cli::{clean_path, io_err};
use regex::Regex;

pub const NAME: &str = "cagility-profile";
// shortcut: the rustls the cagility lib is built with here, not what each host runs; read it from hosts when a fleet inventory exists.
pub const RUSTLS_VERSION: &str = "0.23.49";
// Strictest first: plan picks the first profile that offers every desired group.
const ORDER: [&str; 4] = ["pq-only", "hybrid-strict", "hybrid", "classic"];

pub struct Profile {
    pub now: fn() -> DateTime<Utc>,
}

fn profile_groups(profile: &str) -> Result<Vec<String>, String> {
    let p = cagility::Policy::named(profile).map_err(|e| e.to_string())?;
    Ok(p.group_codepoints().into_iter().map(|cp| crate::groups::lookup(cp).0.name).collect())
}

/// Strictest profile offering all `groups`.
pub fn profile_for(groups: &[String]) -> Result<&'static str, String> {
    for p in ORDER {
        let offered = profile_groups(p)?;
        if groups.iter().all(|g| offered.contains(g)) {
            return Ok(p);
        }
    }
    Err(format!("no cagility profile offers all of [{}]", groups.join(", ")))
}

fn profile_re() -> Regex {
    Regex::new(r#"(?m)^([ \t]*profile[ \t]*=[ \t]*)"([^"\n]*)""#).unwrap()
}

fn current_profile(src: &str) -> String {
    profile_re().captures(src).map(|c| c[2].to_string()).unwrap_or_else(|| cagility::DEFAULT_PROFILE.into())
}

fn set_profile(src: &str, profile: &str) -> String {
    let re = profile_re();
    if re.is_match(src) {
        return re.replace(src, |c: &regex::Captures| format!("{}\"{profile}\"", &c[1])).into_owned();
    }
    format!("profile = \"{profile}\"\n{src}")
}

impl Profile {
    fn inspect(&self, path: &str, explicit: bool) -> Result<Option<Asset>, String> {
        let src = std::fs::read_to_string(path).map_err(|e| format!("read cagility policy {path}: open {path}: {}", io_err(&e)))?;
        // Only files that are cagility policies: a TOML table with a `profile` key, or a path named explicitly.
        let is_policy = toml::from_str::<toml::Table>(&src).map(|t| t.contains_key("profile")).unwrap_or(false);
        if !is_policy && !explicit {
            return Ok(None);
        }
        let profile = current_profile(&src);
        let groups = profile_groups(&profile).map_err(|e| format!("cagility policy {path}: {e}"))?;
        let mut meta = Map::new();
        meta.insert("location".into(), path.into());
        meta.insert("profile".into(), profile);
        Ok(Some(Asset {
            id: format!("{NAME}:file:{path}"),
            adapter: NAME.into(),
            kind: "PolicyFile".into(),
            target: path.into(),
            service: base_name(path),
            component: "rustls".into(),
            component_version: RUSTLS_VERSION.into(),
            current_groups: groups,
            location: path.into(),
            metadata: meta,
            ..Default::default()
        }))
    }
}

impl Adapter for Profile {
    fn name(&self) -> &'static str {
        NAME
    }

    fn discover(&self, scope: &Scope) -> Result<Vec<Asset>, String> {
        if scope.paths.is_empty() {
            return Err("cagility-profile discovery requires a policy file or directory (pass --host-config or --manifest-dir)".into());
        }
        let mut assets = vec![];
        for p in &scope.paths {
            let p = clean_path(p.trim());
            if std::path::Path::new(&p).is_dir() {
                let (files, _) = collect_files(&Scope::default(), &[], &p, &[".toml"], "cagility policy")?;
                for f in files {
                    assets.extend(self.inspect(&f, false)?);
                }
            } else {
                assets.extend(self.inspect(&p, true)?);
            }
        }
        assets.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(assets)
    }

    fn plan(&self, d: &Desired) -> Result<Plan, String> {
        let curves = resolve_desired_curves(&d.groups, d.keep_fallback)?;
        let profile = profile_for(&curves)?;
        let mode = effective_mode(&d.mode).to_string();
        let path = clean_path(&d.asset.location);
        let before = std::fs::read_to_string(&path).map_err(|e| format!("read cagility policy {path}: open {path}: {}", io_err(&e)))?;
        let after = set_profile(&before, profile);
        let changes = if before == after {
            vec![]
        } else {
            vec![Change { diff: unified_diff(&path, &before, &after), path: path.clone(), before, after }]
        };
        let mut meta = Map::new();
        meta.insert("location".into(), path.clone());
        meta.insert("profile".into(), profile.into());
        if !d.output_dir.trim().is_empty() {
            meta.insert("outputDir".into(), d.output_dir.trim().into());
        }
        let mut prechecks = vec![];
        if !d.keep_fallback {
            prechecks.push(Precheck::new("probe", "Probe peers in pq-only mode before removing classical fallback", true));
        }
        Ok(Plan {
            id: deterministic_id("cagility-profile-plan", &[&d.asset.id, &mode, profile]),
            adapter: NAME.into(),
            asset_id: d.asset.id.clone(),
            target: d.asset.target.clone(),
            mode,
            approver: d.approver.clone(),
            diff: changes.iter().map(|c| c.diff.as_str()).collect(),
            desired_groups: profile_groups(profile)?,
            changes,
            risk_level: if d.keep_fallback { "low" } else { "medium" }.into(),
            prechecks,
            rollback_summary: format!("Restore the prior cagility profile in {path}; services pick it up on restart"),
            allow_unknown_versions: d.allow_unknown_versions,
            metadata: meta,
        })
    }

    fn apply(&self, plan: &Plan) -> Result<Receipt, String> {
        let mode = effective_mode(&plan.mode).to_string();
        let mut r = Receipt::for_plan(plan, deterministic_id("cagility-profile-rcpt", &[&plan.id, &mode]), (self.now)());
        r.adapter = NAME.into();
        r.metadata.insert("location".into(), plan.metadata.get("location").cloned().unwrap_or_default());
        if plan.changes.is_empty() {
            return Ok(r);
        }
        if mode == MODE_PR {
            return apply_pr_artifacts(plan, "", "cagility-policy", ".toml", r);
        }
        apply_direct_files(plan, "cagility policy", "cagility policy", r)
    }

    fn rollback(&self, r: &Receipt) -> Result<(), String> {
        if !r.changed {
            return Ok(());
        }
        rollback_files(r, "receipt missing prior cagility policy state", "cagility policy")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn picks_strictest_profile_and_edits_in_place() {
        let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        assert_eq!(profile_for(&s(&["X25519MLKEM768", "X25519"])).unwrap(), "hybrid");
        assert_eq!(profile_for(&s(&["X25519MLKEM768"])).unwrap(), "hybrid-strict");
        assert_eq!(profile_for(&s(&["X25519"])).unwrap(), "hybrid");
        assert!(profile_for(&s(&["SecP384r1MLKEM1024"])).is_err());
        assert_eq!(set_profile("# keep\nprofile = \"classic\"\nca_file = \"x\"\n", "hybrid"), "# keep\nprofile = \"hybrid\"\nca_file = \"x\"\n");
        assert_eq!(set_profile("ca_file = \"x\"\n", "hybrid"), "profile = \"hybrid\"\nca_file = \"x\"\n");
        assert_eq!(current_profile(""), "hybrid");
    }
}
