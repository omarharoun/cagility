//! Phase 6: nginx moving onto rustls-libssl under a cagility profile, built on the
//! cagility-nginx library. Not part of Go v0.5.0.
use super::mesh::*;
use super::profile::{RUSTLS_VERSION, profile_for};
use super::*;
use crate::cli::clean_path;
use std::path::Path;

pub const NAME: &str = "nginx";

pub struct Nginx {
    pub now: fn() -> DateTime<Utc>,
}

/// `nginx.conf` inside a directory, or the file itself.
fn main_conf(p: &str) -> String {
    let p = clean_path(p.trim());
    if Path::new(&p).is_dir() { clean_path(&format!("{p}/nginx.conf")) } else { p }
}

/// pr mode: the combined patch plus each changed file's new text, for review.
fn apply_pr(plan: &Plan, mut r: Receipt) -> Result<Receipt, String> {
    let out = plan.metadata.get("outputDir").map(|s| s.trim()).unwrap_or("");
    if out.is_empty() {
        return Err("output directory is required for pr apply mode".into());
    }
    let out = clean_path(out);
    crate::cli::mkdir_all(&out).map_err(|e| format!("create pr output directory {out}: {e}"))?;
    let slug = sanitize_slug(&plan.asset_id, "nginx-config");
    let mut files = vec![(clean_path(&format!("{out}/{slug}.patch")), plan.diff.clone())];
    for c in &plan.changes {
        files.push((clean_path(&format!("{out}/{}", sanitize_slug(&c.path, "nginx-conf"))), c.after.clone()));
    }
    for (p, content) in &files {
        r.changed |= write_if_different(p, content)?;
    }
    r.artifacts = files.iter().map(|f| f.0.clone()).collect();
    r.new_state = files.into_iter().collect();
    Ok(r)
}

impl Adapter for Nginx {
    fn name(&self) -> &'static str {
        NAME
    }

    fn discover(&self, scope: &Scope) -> Result<Vec<Asset>, String> {
        if scope.paths.is_empty() {
            return Err("nginx discovery requires nginx.conf or its directory (pass --host-config or --manifest-dir)".into());
        }
        let mut assets = vec![];
        for p in &scope.paths {
            let main = main_conf(p);
            let ds = cagility_nginx::conf::load(Path::new(&main)).map_err(|e| format!("load nginx config: {e}"))?;
            let curves: Vec<String> = ds
                .iter()
                .filter(|d| d.name == "ssl_ecdh_curve")
                .flat_map(|d| d.args.iter().flat_map(|a| a.split(':')).map(String::from))
                .collect();
            let blockers = cagility_nginx::rules::check(&ds).iter().filter(|f| f.verdict == cagility_nginx::rules::Verdict::Blocks).count();
            let mut meta = Map::new();
            meta.insert("location".into(), main.clone());
            meta.insert("blockers".into(), blockers.to_string());
            assets.push(Asset {
                id: format!("{NAME}:file:{main}"),
                adapter: NAME.into(),
                kind: "NginxConfig".into(),
                target: main.clone(),
                service: "nginx".into(),
                component: "rustls".into(),
                component_version: RUSTLS_VERSION.into(),
                current_groups: curves,
                location: main,
                metadata: meta,
                ..Default::default()
            });
        }
        assets.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(assets)
    }

    fn plan(&self, d: &Desired) -> Result<Plan, String> {
        let curves = resolve_desired_curves(&d.groups, d.keep_fallback)?;
        let profile = profile_for(&curves)?;
        let policy = cagility::Policy::named(profile).map_err(|e| e.to_string())?;
        let main = clean_path(&d.asset.location);
        let rw = cagility_nginx::rewrite(Path::new(&main), &policy)?;
        // Fail closed: marking a blocker is not enough to switch nginx's TLS library under it.
        if !rw.blockers.is_empty() {
            return Err(format!("nginx config {main} blocks migration to rustls-libssl: {}", rw.blockers.join("; ")));
        }
        let mut changes = vec![];
        for (file, after) in rw.files {
            let path = file.to_string_lossy().into_owned();
            let before = std::fs::read_to_string(&file).map_err(|e| format!("read nginx config {path}: {e}"))?;
            changes.push(Change { diff: unified_diff(&path, &before, &after), path, before, after });
        }
        let mode = effective_mode(&d.mode).to_string();
        let mut meta = Map::new();
        meta.insert("location".into(), main.clone());
        meta.insert("profile".into(), profile.into());
        if !d.output_dir.trim().is_empty() {
            meta.insert("outputDir".into(), d.output_dir.trim().into());
        }
        let prechecks = vec![
            Precheck::new("manual", "Install rustls-libssl and run `rustls-libssl-nginx enable` (see `cagility-nginx steps`); the config edit alone does not switch TLS libraries", true),
            Precheck::new("probe", "Probe the server with `cagility-nginx probe host:443` after the nginx restart", true),
        ];
        Ok(Plan {
            id: deterministic_id("nginx-plan", &[&d.asset.id, &mode, profile]),
            adapter: NAME.into(),
            asset_id: d.asset.id.clone(),
            target: d.asset.target.clone(),
            mode,
            approver: d.approver.clone(),
            diff: changes.iter().map(|c| c.diff.as_str()).collect(),
            desired_groups: curves,
            changes,
            risk_level: "medium".into(),
            prechecks,
            rollback_summary: format!("Restore the prior nginx config files under {main} and run `rustls-libssl-nginx disable`"),
            allow_unknown_versions: d.allow_unknown_versions,
            metadata: meta,
        })
    }

    fn apply(&self, plan: &Plan) -> Result<Receipt, String> {
        let mode = effective_mode(&plan.mode).to_string();
        let mut r = Receipt::for_plan(plan, deterministic_id("nginx-rcpt", &[&plan.id, &mode]), (self.now)());
        r.adapter = NAME.into();
        r.metadata.insert("location".into(), plan.metadata.get("location").cloned().unwrap_or_default());
        if plan.changes.is_empty() {
            return Ok(r);
        }
        if mode == MODE_PR {
            return apply_pr(plan, r);
        }
        apply_direct_files(plan, "nginx config", "nginx config", r)
    }

    fn rollback(&self, r: &Receipt) -> Result<(), String> {
        if !r.changed {
            return Ok(());
        }
        rollback_files(r, "receipt missing prior nginx config state", "nginx config")
    }
}
