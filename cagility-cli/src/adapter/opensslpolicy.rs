//! Port of adapter/opensslpolicy: reviewable OpenSSL Groups / crypto-policies artifacts (pr mode only).
use super::*;
use crate::cli::{clean_path, io_err};
use crate::compat;
use regex::Regex;
use sha2::{Digest, Sha256};

pub const NAME: &str = "openssl-policy";
const PATCH_FILE: &str = "openssl.cnf.patch";
const PMOD_FILE: &str = "cagility-pq.pmod";
const ANSIBLE_FILE: &str = "ansible-openssl-pq.yml";
const HOST_CNF: &str = "/etc/pki/tls/openssl.cnf";
const HOST_PMOD: &str = "/etc/crypto-policies/policies/modules/cagility-pq.pmod";

pub struct OpenSslPolicy {
    pub now: fn() -> DateTime<Utc>,
}

fn ext_is(p: &str, ext: &str) -> bool {
    let base = p.rsplit('/').next().unwrap_or(p);
    base.rfind('.').is_some_and(|i| base[i..].eq_ignore_ascii_case(ext))
}

fn dir_of(p: &str) -> String {
    match p.rfind('/') {
        Some(0) => "/".into(),
        Some(i) => p[..i].into(),
        None => ".".into(),
    }
}

fn join(dir: &str, name: &str) -> String {
    clean_path(&format!("{dir}/{name}"))
}

/// os.ReadFile that maps "not found" to None.
pub(crate) fn read_optional(path: &str) -> Result<Option<String>, String> {
    match std::fs::read_to_string(clean_path(path)) {
        Ok(s) => Ok(Some(s)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("read {path}: open {}: {}", clean_path(path), io_err(&e))),
    }
}

fn strip_comment(l: &str) -> &str {
    l.split('#').next().unwrap_or("")
}

fn split_kv(t: &str) -> Option<(&str, &str)> {
    let (k, v) = t.split_once('=')?;
    let k = k.trim();
    (!k.is_empty()).then(|| (k, v.trim()))
}

fn dedupe(items: impl IntoIterator<Item = String>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for i in items {
        let t = i.trim().to_string();
        if !t.is_empty() && !out.contains(&t) {
            out.push(t);
        }
    }
    out
}

fn section_name(t: &str) -> Option<String> {
    (t.starts_with('[') && t.ends_with(']') && t.len() >= 2).then(|| t[1..t.len() - 1].trim().to_lowercase())
}

/// Returns (groups, minProtocol) from the system default sections.
fn parse_config(content: &str) -> (Vec<String>, String) {
    let (mut groups, mut minp, mut section) = (vec![], String::new(), String::new());
    for raw in content.split('\n') {
        let t = strip_comment(raw).trim();
        if t.is_empty() {
            continue;
        }
        if let Some(s) = section_name(t) {
            section = s;
            continue;
        }
        let Some((k, v)) = split_kv(t) else { continue };
        if !["", "system_default_sect", "tls_system_default", "ssl_sect"].contains(&section.as_str()) {
            continue;
        }
        match k.to_lowercase().as_str() {
            "groups" | "curves" => groups = dedupe(v.split(':').map(String::from)),
            "minprotocol" => minp = v.into(),
            _ => {}
        }
    }
    (groups, minp)
}

fn parse_pmod_groups(content: &str) -> Vec<String> {
    let mut out = vec![];
    for raw in content.split('\n') {
        let Some((k, v)) = split_kv(strip_comment(raw).trim()) else { continue };
        let kl = k.to_lowercase();
        if kl == "group" || kl.starts_with("group@") {
            out.extend(v.split_whitespace().map(|t| t.trim_start_matches(['+', '-']).to_string()).filter(|t| !t.is_empty()));
        }
    }
    dedupe(out)
}

fn parse_version(raw: &str) -> String {
    let t = raw.trim();
    if t.is_empty() || t.to_lowercase().contains("libressl") {
        return String::new();
    }
    let plain = Regex::new(r"^v?(\d+\.\d+(?:\.\d+)?)$").unwrap();
    let ossl = Regex::new(r"(?i)\bopenssl\s+(\d+\.\d+(?:\.\d+)?)").unwrap();
    plain.captures(t).or_else(|| ossl.captures(t)).map(|c| c[1].to_string()).unwrap_or_default()
}

fn update_config(before: &str, groups: &[String]) -> String {
    let gl = format!("Groups = {}", groups.join(":"));
    if before.trim().is_empty() {
        return [
            "# OpenSSL configuration updated by cagility openssl-policy adapter",
            "openssl_conf = openssl_init",
            "",
            "[openssl_init]",
            "ssl_conf = ssl_sect",
            "",
            "[ssl_sect]",
            "system_default = system_default_sect",
            "",
            "[system_default_sect]",
            &gl,
            "",
        ]
        .join("\n");
    }
    let mut lines: Vec<String> = before.strip_suffix('\n').unwrap_or(before).split('\n').map(String::from).collect();
    let (mut section, mut tidx, mut tend, mut replaced) = (String::new(), None::<usize>, lines.len(), false);
    for i in 0..lines.len() {
        let t = strip_comment(&lines[i]).trim().to_string();
        if let Some(s) = section_name(&t) {
            if tidx.is_some() && tend == lines.len() {
                tend = i;
            }
            section = s;
            if (section == "system_default_sect" || section == "tls_system_default") && tidx.is_none() {
                tidx = Some(i);
                tend = lines.len();
            }
            continue;
        }
        let Some((k, _)) = split_kv(&t) else { continue };
        let kl = k.to_lowercase();
        if (kl == "groups" || kl == "curves") && ["", "system_default_sect", "tls_system_default"].contains(&section.as_str()) {
            lines[i] = gl.clone();
            replaced = true;
        }
    }
    if !replaced {
        match tidx {
            Some(ti) => {
                let mut at = tend;
                while at > ti + 1 && lines[at - 1].trim().is_empty() {
                    at -= 1;
                }
                lines.insert(at, gl);
            }
            None => {
                if lines.last().is_some_and(|l| !l.trim().is_empty()) {
                    lines.push(String::new());
                }
                lines.push("[system_default_sect]".into());
                lines.push(gl);
            }
        }
    }
    lines.join("\n") + "\n"
}

fn render_pmod(groups: &[String]) -> String {
    format!(
        "# Generated by cagility openssl-policy adapter.\n# Server selects hybrid for PQ-capable clients when configured with these groups.\ngroup = {}\n",
        groups.join(" ")
    )
}

fn render_ansible(cnf: &str, pmod: &str, groups: &[String]) -> String {
    let cnf = if cnf.is_empty() { HOST_CNF } else { cnf };
    let pmod = if pmod.is_empty() { HOST_PMOD } else { pmod };
    // shortcut: Rust {:?} matches Go %q for printable ASCII; exotic paths may quote differently.
    format!(
        r#"---
# Generated by cagility openssl-policy adapter.
# Server selects hybrid for PQ-capable clients when these settings are active.
- name: Configure OpenSSL and crypto-policies for hybrid key exchange
  hosts: all
  become: true
  vars:
    cagility_openssl_cnf: {:?}
    cagility_openssl_groups: {:?}
    cagility_pmod_path: {:?}
    cagility_pmod_groups: {:?}
  tasks:
    - name: Ensure crypto-policies modules directory exists
      ansible.builtin.file:
        path: "{{{{ cagility_pmod_path | dirname }}}}"
        state: directory
        mode: "0755"

    - name: Install cagility crypto-policies subpolicy module
      ansible.builtin.copy:
        dest: "{{{{ cagility_pmod_path }}}}"
        content: |
          group = {{{{ cagility_pmod_groups }}}}
        mode: "0644"
      register: cagility_pmod_result

    - name: Apply crypto-policies subpolicy when changed
      ansible.builtin.command:
        cmd: update-crypto-policies --set DEFAULT:CAGILITY-PQ
      when: cagility_pmod_result.changed
      changed_when: true

    - name: Configure OpenSSL Groups in system_default_sect
      ansible.builtin.lineinfile:
        path: "{{{{ cagility_openssl_cnf }}}}"
        regexp: '^\s*(?:Groups|Curves)\s*='
        line: "Groups = {{{{ cagility_openssl_groups }}}}"
        insertafter: '^\[system_default_sect\]'
        create: false
"#,
        cnf,
        groups.join(":"),
        pmod,
        groups.join(" ")
    )
}

fn find_first_pmod(dir: &str) -> Result<(String, String), String> {
    let rd = std::fs::read_dir(dir).map_err(|e| format!("read dir {dir}: open {dir}: {}", io_err(&e)))?;
    let mut names: Vec<String> = rd
        .flatten()
        .filter(|e| e.file_type().is_ok_and(|t| !t.is_dir()))
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| ext_is(n, ".pmod"))
        .collect();
    names.sort();
    let Some(n) = names.first() else { return Ok((String::new(), String::new())) };
    let p = join(dir, n);
    let body = std::fs::read_to_string(&p).map_err(|e| format!("read {p}: open {p}: {}", io_err(&e)))?;
    Ok((p, body))
}

pub fn normalize_groups(groups: &[String], keep_fallback: bool) -> Vec<String> {
    let mut out = if groups.is_empty() { vec!["X25519MLKEM768".to_string()] } else { dedupe(groups.iter().cloned()) };
    if keep_fallback && !out.iter().any(|g| g == "X25519") {
        out.push("X25519".into());
    }
    out
}

fn short_id(prefix: &str, raw: &str) -> String {
    format!("{prefix}-{}", hex::encode(&Sha256::digest(raw.as_bytes())[..8]))
}

impl OpenSslPolicy {
    fn inspect(&self, path: &str, scope: &Scope) -> Result<Option<Asset>, String> {
        let md = std::fs::metadata(path).map_err(|e| format!("stat {path}: {}", io_err(&e)))?;
        let (dir, mut cnf_path, mut cnf, mut pmod_path, mut pmod);
        (cnf_path, cnf) = (String::new(), String::new());
        if md.is_dir() {
            dir = path.to_string();
            let cand = join(&dir, "openssl.cnf");
            if let Some(raw) = read_optional(&cand)? {
                (cnf_path, cnf) = (cand, raw);
            }
            (pmod_path, pmod) = find_first_pmod(&dir)?;
        } else {
            dir = dir_of(path);
            let raw = std::fs::read_to_string(path).map_err(|e| format!("read {path}: open {path}: {}", io_err(&e)))?;
            if ext_is(path, ".pmod") {
                (pmod_path, pmod) = (path.to_string(), raw);
            } else {
                (cnf_path, cnf) = (path.to_string(), raw);
                (pmod_path, pmod) = find_first_pmod(&dir)?;
            }
        }
        if cnf_path.is_empty() && pmod_path.is_empty() {
            return Ok(None);
        }
        let version = resolve_version(&dir, scope)?;
        let (mut current, minp) = parse_config(&cnf);
        if current.is_empty() && !pmod.is_empty() {
            current = parse_pmod_groups(&pmod);
        }
        let res = compat::check("openssl", &version, "X25519MLKEM768");
        let loc = clean_path(if cnf_path.is_empty() { &pmod_path } else { &cnf_path });
        let target = match scope.metadata.get("target").map(|s| s.trim()) {
            Some(t) if !t.is_empty() => t.to_string(),
            _ => loc.clone(),
        };
        let mut meta = Map::new();
        meta.insert("compatStatus".into(), res.status.as_str().into());
        meta.insert("compatReason".into(), res.reason);
        if !cnf_path.is_empty() {
            meta.insert("opensslCnfPath".into(), clean_path(&cnf_path));
            meta.insert("opensslCnfContent".into(), cnf);
        }
        if !pmod_path.is_empty() {
            meta.insert("pmodPath".into(), clean_path(&pmod_path));
            meta.insert("existingPmodContent".into(), pmod);
        }
        if !minp.is_empty() {
            meta.insert("minProtocol".into(), minp);
        }
        Ok(Some(Asset {
            id: format!("{NAME}:{loc}"),
            adapter: NAME.into(),
            kind: "openssl-config".into(),
            target,
            namespace: scope.metadata.get("namespace").map(|s| s.trim().to_string()).unwrap_or_default(),
            labels: scope.labels.clone(),
            component: "openssl".into(),
            component_version: version,
            current_groups: current,
            location: loc,
            metadata: meta,
            ..Default::default()
        }))
    }
}

fn resolve_version(dir: &str, scope: &Scope) -> Result<String, String> {
    if let Some(raw) = scope.metadata.get("opensslVersion").map(|s| s.trim()).filter(|s| !s.is_empty()) {
        if raw.to_lowercase().contains("libressl") {
            return Ok(String::new());
        }
        let p = parse_version(raw);
        return Ok(if p.is_empty() { raw.into() } else { p });
    }
    match read_optional(&join(dir, "openssl.version"))? {
        Some(raw) => {
            let t = raw.trim();
            let p = parse_version(t);
            Ok(if p.is_empty() { t.into() } else { p })
        }
        None => Ok(String::new()),
    }
}

impl Adapter for OpenSslPolicy {
    fn name(&self) -> &'static str {
        NAME
    }

    fn discover(&self, scope: &Scope) -> Result<Vec<Asset>, String> {
        if !scope.namespaces.is_empty() {
            let ns = scope.metadata.get("namespace").map(|s| s.trim()).unwrap_or("");
            if !ns.is_empty() && !scope.namespaces.iter().any(|n| n == ns) {
                return Ok(vec![]);
            }
        }
        if scope.paths.is_empty() {
            return Err("openssl-policy discovery requires at least one configuration path (pass --host-config)".into());
        }
        let mut assets = Vec::new();
        for p in &scope.paths {
            let c = clean_path(p.trim());
            if c.is_empty() || c == "." {
                return Err("scope path must not be empty".into());
            }
            assets.extend(self.inspect(&c, scope)?);
        }
        assets.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(assets)
    }

    fn plan(&self, d: &Desired) -> Result<Plan, String> {
        if !d.asset.adapter.is_empty() && d.asset.adapter != NAME {
            return Err(format!("asset adapter {:?} does not match {NAME:?}", d.asset.adapter));
        }
        let mode = effective_mode(&d.mode).to_string();
        if mode != MODE_PR && mode != MODE_DIRECT {
            return Err(format!("unsupported apply mode {:?}", d.mode));
        }
        let groups = normalize_groups(&d.groups, d.keep_fallback);
        let ver = &d.asset.component_version;
        let mut prechecks = Vec::new();
        for g in &groups {
            let r = compat::check("openssl", ver, g);
            match r.status {
                compat::Status::Supported => prechecks.push(Precheck::new("compat", r.reason, true)),
                compat::Status::Unsupported if !d.allow_unknown_versions => {
                    return Err(format!("openssl version {ver:?} unsupported for group {g}: {}", r.reason));
                }
                compat::Status::Unsupported => {
                    prechecks.push(Precheck::new("compat-override", format!("allowed by override: {}", r.reason), false))
                }
                compat::Status::Unknown if !d.allow_unknown_versions => {
                    return Err(format!(
                        "openssl version {ver:?} unknown for group {g} (set AllowUnknownVersions to override): {}",
                        r.reason
                    ));
                }
                compat::Status::Unknown => prechecks.push(Precheck::new(
                    "compat-override",
                    format!("allowed unknown version by override: {}", r.reason),
                    false,
                )),
            }
        }
        let a = &d.asset;
        let cnf_path = match a.metadata.get("opensslCnfPath").map(|s| s.trim()).filter(|s| !s.is_empty()) {
            Some(p) => clean_path(p),
            None if !a.location.trim().is_empty() && !a.location.trim().to_lowercase().ends_with(".pmod") => {
                clean_path(a.location.trim())
            }
            None => HOST_CNF.into(),
        };
        let mut before = a.metadata.get("opensslCnfContent").cloned().unwrap_or_default();
        if before.is_empty() && !a.location.is_empty() && !a.location.to_lowercase().ends_with(".pmod") {
            if let Some(raw) = read_optional(&a.location)? {
                before = raw;
            }
        }
        let after = update_config(&before, &groups);
        let cnf_diff = unified_diff(&cnf_path, &before, &after);
        let pmod_target = a.metadata.get("pmodPath").filter(|s| !s.is_empty()).cloned().unwrap_or(HOST_PMOD.into());
        let before_pmod = a.metadata.get("existingPmodContent").cloned().unwrap_or_default();
        let pmod = render_pmod(&groups);
        let ansible = render_ansible(&cnf_path, &pmod_target, &groups);
        let changes = vec![
            Change { path: cnf_path.clone(), before, after, diff: cnf_diff.clone() },
            Change {
                path: PMOD_FILE.into(),
                diff: unified_diff(PMOD_FILE, &before_pmod, &pmod),
                before: before_pmod,
                after: pmod.clone(),
            },
            Change { path: ANSIBLE_FILE.into(), before: String::new(), after: ansible.clone(), diff: unified_diff(ANSIBLE_FILE, "", &ansible) },
        ];
        let target = if a.target.is_empty() { cnf_path.clone() } else { a.target.clone() };
        let asset_id = if a.id.is_empty() { format!("{NAME}:{target}") } else { a.id.clone() };
        let id = short_id("plan", &format!("{asset_id}|{target}|{mode}|{}|{cnf_diff}|{pmod}", groups.join(":")));
        let mut meta = Map::new();
        meta.insert("outputDir".into(), d.output_dir.trim().into());
        meta.insert("opensslCnfPath".into(), cnf_path);
        meta.insert("patchContent".into(), cnf_diff.clone());
        meta.insert("pmodContent".into(), pmod);
        meta.insert("ansibleContent".into(), ansible);
        Ok(Plan {
            id,
            adapter: NAME.into(),
            asset_id,
            target,
            mode,
            approver: d.approver.clone(),
            desired_groups: groups,
            changes,
            diff: cnf_diff,
            risk_level: "medium".into(),
            prechecks,
            rollback_summary: "Restore previous artifact files in OutputDir and remove newly created files.".into(),
            allow_unknown_versions: d.allow_unknown_versions,
            metadata: meta,
        })
    }

    fn apply(&self, plan: &Plan) -> Result<Receipt, String> {
        if !plan.adapter.is_empty() && plan.adapter != NAME {
            return Err(format!("plan adapter {:?} does not match {NAME:?}", plan.adapter));
        }
        match effective_mode(&plan.mode) {
            MODE_DIRECT => {
                return Err("openssl-policy adapter does not support ModeDirect: host OpenSSL changes require ModePR reviewable artifacts".into());
            }
            MODE_PR => {}
            _ => return Err(format!("unsupported apply mode {:?} for openssl-policy adapter", plan.mode)),
        }
        let out = plan.metadata.get("outputDir").map(|s| s.trim()).unwrap_or("");
        if out.is_empty() {
            return Err("outputDir is required for openssl-policy ModePR apply".into());
        }
        let (Some(pmod), Some(ansible), Some(patch)) =
            (plan.metadata.get("pmodContent"), plan.metadata.get("ansibleContent"), plan.metadata.get("patchContent"))
        else {
            return Err("plan metadata missing generated openssl-policy artifacts".into());
        };
        let patch = if patch.is_empty() { "# No changes required: openssl.cnf already matches desired groups.\n" } else { patch };
        let out = clean_path(out);
        crate::cli::mkdir_all(&out).map_err(|e| format!("create output dir {out}: {e}"))?;
        let mut r = Receipt::for_plan(plan, String::new(), (self.now)());
        r.adapter = NAME.into();
        r.metadata.insert("outputDir".into(), out.clone());
        for (name, content) in [(PATCH_FILE, patch), (PMOD_FILE, pmod.as_str()), (ANSIBLE_FILE, ansible.as_str())] {
            let p = join(&out, name);
            let write = |p: &str| crate::cli::write_private(p, content).map_err(|e| format!("write {p}: open {p}: {}", io_err(&e)));
            match std::fs::read_to_string(&p) {
                Ok(existing) => {
                    r.metadata.insert(format!("existed:{p}"), "true".into());
                    if existing != content {
                        write(&p)?;
                        r.changed = true;
                    }
                    r.prior_state.insert(p.clone(), existing);
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    r.prior_state.insert(p.clone(), String::new());
                    r.metadata.insert(format!("existed:{p}"), "false".into());
                    write(&p)?;
                    r.changed = true;
                }
                Err(e) => return Err(format!("read prior artifact {p}: open {p}: {}", io_err(&e))),
            }
            r.new_state.insert(p.clone(), content.into());
            r.artifacts.push(p);
        }
        r.id = short_id("rcpt", &format!("{}|{out}|{}", plan.id, crate::gojson::format_time(&r.applied_at)));
        Ok(r)
    }

    fn rollback(&self, r: &Receipt) -> Result<(), String> {
        if !r.adapter.is_empty() && r.adapter != NAME {
            return Err(format!("receipt adapter {:?} does not match {NAME:?}", r.adapter));
        }
        if r.mode == MODE_DIRECT {
            return Err("openssl-policy adapter does not support ModeDirect rollback".into());
        }
        let mut paths = r.artifacts.clone();
        paths.extend(r.prior_state.keys().filter(|p| !r.artifacts.contains(p)).cloned());
        paths.dedup();
        for p in paths {
            let existed = r.metadata.get(&format!("existed:{p}"));
            let prior = r.prior_state.get(&p);
            let restore = existed.is_some_and(|e| e == "true") || (existed.is_none() && prior.is_some_and(|c| !c.is_empty()));
            if restore {
                crate::cli::mkdir_all(&dir_of(&p)).map_err(|e| format!("ensure parent dir for {p}: {e}"))?;
                crate::cli::write_private(&p, prior.map(|s| s.as_str()).unwrap_or(""))
                    .map_err(|e| format!("restore {p}: open {p}: {}", io_err(&e)))?;
                continue;
            }
            match std::fs::remove_file(&p) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(format!("remove {p}: {}", io_err(&e))),
                _ => {}
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn update_config_inserts_into_section() {
        let g = vec!["X25519MLKEM768".to_string(), "X25519".to_string()];
        let out = super::update_config("[system_default_sect]\nMinProtocol = TLSv1.2\n\n[other]\nx = y\n", &g);
        assert_eq!(out, "[system_default_sect]\nMinProtocol = TLSv1.2\nGroups = X25519MLKEM768:X25519\n\n[other]\nx = y\n");
    }
}
