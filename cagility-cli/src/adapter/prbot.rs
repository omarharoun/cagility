//! Port of adapter/prbot: rewrites hardcoded Go `tls.Config.CurvePreferences` literals.
use super::*;
use crate::cli::{clean_path, io_err};
use crate::compat;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::Path;
use std::process::Command;

pub const NAME: &str = "pr-bot";
pub const DEFAULT_BRANCH: &str = "cagility/pq-curvepreferences";

#[derive(Default)]
pub struct PrBot {
    pub allow_direct: bool,
    pub repo_dir: String,
    pub cbom_path: String,
    pub output_dir: String,
    pub now: Option<fn() -> DateTime<Utc>>,
}

// ---------- group specs ----------

#[derive(Clone, Copy)]
struct Spec {
    canonical: &'static str,
    ident: &'static str,
    hybrid: bool,
}

const SPECS: &[Spec] = &[
    Spec { canonical: "X25519MLKEM768", ident: "X25519MLKEM768", hybrid: true },
    Spec { canonical: "SecP256r1MLKEM768", ident: "SecP256r1MLKEM768", hybrid: true },
    Spec { canonical: "SecP384r1MLKEM1024", ident: "SecP384r1MLKEM1024", hybrid: true },
    Spec { canonical: "X25519", ident: "X25519", hybrid: false },
    Spec { canonical: "P-256", ident: "CurveP256", hybrid: false },
    Spec { canonical: "P-384", ident: "CurveP384", hybrid: false },
    Spec { canonical: "P-521", ident: "CurveP521", hybrid: false },
];

fn lookup(name: &str) -> Option<Spec> {
    let l = name.trim().to_lowercase();
    if l.is_empty() {
        return None;
    }
    let l = l.strip_prefix("tls.").unwrap_or(&l).to_string();
    SPECS.iter().copied().find(|s| s.canonical.to_lowercase() == l || s.ident.to_lowercase() == l)
}

// ---------- minimal Go lexer ----------

#[derive(Debug, Clone, PartialEq)]
enum Kind {
    Ident,
    Str,
    Op,
    Other,
}

#[derive(Debug, Clone)]
struct Tok {
    kind: Kind,
    text: String,
    start: usize,
    end: usize,
}

// shortcut: a token scanner, not a Go parser: invalid Go is not rejected and comments inside a
// rewritten literal are dropped; use a real parser (e.g. tree-sitter-go) if that matters.
fn lex(src: &str) -> Vec<Tok> {
    let b = src.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    let is_op = |c: u8| b"+-*/%&|^<>=!:".contains(&c);
    while i < b.len() {
        let c = b[i];
        let start = i;
        if c.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if c == b'/' && b.get(i + 1) == Some(&b'/') {
            while i < b.len() && b[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if c == b'/' && b.get(i + 1) == Some(&b'*') {
            i += 2;
            while i < b.len() && !(b[i] == b'*' && b.get(i + 1) == Some(&b'/')) {
                i += 1;
            }
            i = (i + 2).min(b.len());
            continue;
        }
        let kind = if c == b'"' || c == b'\'' {
            i += 1;
            while i < b.len() && b[i] != c && b[i] != b'\n' {
                i += if b[i] == b'\\' { 2 } else { 1 };
            }
            i = (i + 1).min(b.len());
            Kind::Str
        } else if c == b'`' {
            i += 1;
            while i < b.len() && b[i] != b'`' {
                i += 1;
            }
            i = (i + 1).min(b.len());
            Kind::Str
        } else if c.is_ascii_alphabetic() || c == b'_' || c >= 0x80 {
            while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_' || b[i] >= 0x80) {
                i += 1;
            }
            Kind::Ident
        } else if c.is_ascii_digit() {
            while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'.' || b[i] == b'_') {
                i += 1;
            }
            Kind::Other
        } else if is_op(c) {
            while i < b.len() && is_op(b[i]) {
                i += 1;
            }
            Kind::Op
        } else {
            i += 1;
            Kind::Other
        };
        out.push(Tok { kind, text: src[start..i].to_string(), start, end: i });
    }
    out
}

/// crypto/tls import aliases and whether it is dot-imported.
fn tls_aliases(toks: &[Tok]) -> (Vec<String>, bool) {
    let (mut aliases, mut dot) = (vec![], false);
    let mut spec = |name: Option<&str>, path: &str| {
        if path.trim_matches(['"', '`']) != "crypto/tls" {
            return;
        }
        match name {
            None => aliases.push("tls".to_string()),
            Some("_") => {}
            Some(".") => dot = true,
            Some(n) => aliases.push(n.to_string()),
        }
    };
    let mut i = 0;
    while i < toks.len() {
        if toks[i].kind == Kind::Ident && toks[i].text == "import" {
            let grouped = toks.get(i + 1).is_some_and(|t| t.text == "(");
            let mut j = i + 1 + grouped as usize;
            loop {
                let Some(t) = toks.get(j) else { break };
                if t.text == ")" || t.text == ";" && !grouped {
                    break;
                }
                if t.kind == Kind::Str {
                    spec(None, &t.text);
                    j += 1;
                } else if toks.get(j + 1).is_some_and(|n| n.kind == Kind::Str) {
                    spec(Some(&t.text), &toks[j + 1].text);
                    j += 2;
                } else {
                    j += 1;
                    continue;
                }
                if !grouped {
                    break;
                }
            }
            i = j;
        }
        i += 1;
    }
    (aliases, dot)
}

struct Literal {
    kv: bool,
    start: usize,
    end: usize,
    alias: String,
    elems: Vec<String>,
}

fn curve_name(e: &[Tok], src: &str, aliases: &[String], dot: bool) -> String {
    if e.len() == 3 && e[0].kind == Kind::Ident && e[1].text == "." && aliases.contains(&e[0].text) {
        return lookup(&e[2].text).map(|s| s.canonical.to_string()).unwrap_or(e[2].text.clone());
    }
    if e.len() == 1 && e[0].kind == Kind::Ident && dot {
        return lookup(&e[0].text).map(|s| s.canonical.to_string()).unwrap_or(e[0].text.clone());
    }
    match (e.first(), e.last()) {
        (Some(a), Some(z)) => src[a.start..z.end].trim().to_string(),
        _ => "unknown".into(),
    }
}

/// Finds `CurvePreferences: []tls.CurveID{...}` and `x.CurvePreferences = []tls.CurveID{...}`.
fn find_literals(src: &str) -> Vec<Literal> {
    let toks = lex(src);
    let (aliases, dot) = tls_aliases(&toks);
    if aliases.is_empty() && !dot {
        return vec![];
    }
    let t = |i: usize| toks.get(i).map(|t| t.text.as_str()).unwrap_or("");
    let mut out = vec![];
    for i in 0..toks.len() {
        if toks[i].kind != Kind::Ident || toks[i].text != "CurvePreferences" {
            continue;
        }
        let prev_dot = i > 0 && t(i - 1) == ".";
        if !((t(i + 1) == ":" && !prev_dot) || (t(i + 1) == "=" && prev_dot)) {
            continue;
        }
        let mut j = i + 2;
        if t(j) != "[" || t(j + 1) != "]" {
            continue;
        }
        let lit_start = toks[j].start;
        j += 2;
        let alias = if t(j + 1) == "." && t(j + 2) == "CurveID" && aliases.iter().any(|a| a == t(j)) {
            j += 3;
            t(j - 3).to_string()
        } else if dot && t(j) == "CurveID" {
            j += 1;
            String::new()
        } else {
            continue;
        };
        if t(j) != "{" {
            continue;
        }
        let (mut depth, mut k, mut elem_start) = (0i32, j + 1, j + 1);
        let mut elems = vec![];
        while k < toks.len() {
            match t(k) {
                "(" | "[" | "{" => depth += 1,
                ")" | "]" => depth -= 1,
                "}" if depth == 0 => break,
                "}" => depth -= 1,
                "," if depth == 0 => {
                    elems.push(curve_name(&toks[elem_start..k], src, &aliases, dot));
                    elem_start = k + 1;
                }
                _ => {}
            }
            k += 1;
        }
        if k >= toks.len() {
            continue;
        }
        if elem_start < k {
            elems.push(curve_name(&toks[elem_start..k], src, &aliases, dot));
        }
        out.push(Literal { kv: !prev_dot, start: lit_start, end: toks[k].end, alias, elems });
    }
    out
}

fn line_of(src: &str, off: usize) -> usize {
    src[..off].bytes().filter(|&c| c == b'\n').count() + 1
}

fn rewrite(file: &str, src: &str, want: &[Spec]) -> Result<(String, bool), String> {
    let toks = lex(src);
    let (aliases, dot) = tls_aliases(&toks);
    if aliases.is_empty() && !dot {
        return Err(format!("file {file:?} does not import crypto/tls"));
    }
    let lits = find_literals(src);
    if lits.is_empty() {
        return Err(format!("no hardcoded CurvePreferences found in {file:?}"));
    }
    let names: Vec<&str> = want.iter().map(|s| s.canonical).collect();
    let mut out = src.to_string();
    let mut changed = false;
    for l in lits.iter().rev() {
        if l.elems.iter().map(|s| s.as_str()).eq(names.iter().copied()) {
            continue;
        }
        let q = |id: &str| if l.alias.is_empty() { id.to_string() } else { format!("{}.{id}", l.alias) };
        let elems: Vec<String> = want.iter().map(|s| q(s.ident)).collect();
        let mut end = l.end;
        if src[l.start..l.end].contains('\n') {
            // Go's printer keeps the next token's old line, leaving one blank line after a
            // multi-line literal (except before the closing brace of an outer composite literal).
            let rest = &src[l.end..];
            let comma = rest.starts_with(',') as usize;
            let ws = rest[comma..].len() - rest[comma..].trim_start().len();
            let next = rest[comma + ws..].chars().next();
            let gap = &rest[comma..comma + ws];
            if gap.contains('\n') && !gap.contains("\n\n") && next != Some('/') && !(l.kv && next == Some('}')) {
                end = l.end + comma + ws;
                let indent = &gap[gap.rfind('\n').unwrap() + 1..];
                let tail = format!("{}\n\n{indent}", if comma == 1 { "," } else { "" });
                out.replace_range(l.start..end, &format!("[]{}{{{}}}{tail}", q("CurveID"), elems.join(", ")));
                changed = true;
                continue;
            }
        }
        out.replace_range(l.start..end, &format!("[]{}{{{}}}", q("CurveID"), elems.join(", ")));
        changed = true;
    }
    if !changed {
        return Ok((src.to_string(), false));
    }
    Ok((gofmt(file, out)?, true))
}

/// Same as Go's format.Source: pipe through gofmt.
fn gofmt(file: &str, src: String) -> Result<String, String> {
    use std::io::Write;
    let child = Command::new("gofmt").stdin(std::process::Stdio::piped()).stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::piped()).spawn();
    // shortcut: without a gofmt binary the rewrite is left unformatted; fine for already-gofmt'd files.
    let Ok(mut child) = child else { return Ok(src) };
    child.stdin.take().unwrap().write_all(src.as_bytes()).map_err(|e| e.to_string())?;
    let o = child.wait_with_output().map_err(|e| e.to_string())?;
    if !o.status.success() {
        return Err(format!("gofmt rewritten source for {file:?}: {}", String::from_utf8_lossy(&o.stderr).trim()));
    }
    Ok(String::from_utf8_lossy(&o.stdout).into_owned())
}

// ---------- paths ----------

fn abs(p: &str) -> String {
    if p.starts_with('/') {
        clean_path(p)
    } else {
        let cwd = getwd();
        clean_path(&format!("{cwd}/{p}"))
    }
}

/// Go's os.Getwd: prefer $PWD when it names the current directory (keeps symlinked paths).
fn getwd() -> String {
    use std::os::unix::fs::MetadataExt;
    let real = std::env::current_dir().map(|d| d.to_string_lossy().into_owned()).unwrap_or_default();
    match (std::env::var("PWD"), std::fs::metadata(".")) {
        (Ok(pwd), Ok(dot)) if pwd.starts_with('/') => match std::fs::metadata(&pwd) {
            Ok(m) if m.ino() == dot.ino() && m.dev() == dot.dev() => pwd,
            _ => real,
        },
        _ => real,
    }
}

fn parent(p: &str) -> String {
    match p.rfind('/') {
        Some(0) => "/".into(),
        Some(i) => p[..i].into(),
        None => ".".into(),
    }
}

fn base(p: &str) -> String {
    p.trim_end_matches('/').rsplit('/').next().unwrap_or(p).to_string()
}

fn rel(basep: &str, target: &str) -> String {
    let b: Vec<&str> = basep.split('/').filter(|s| !s.is_empty()).collect();
    let t: Vec<&str> = target.split('/').filter(|s| !s.is_empty()).collect();
    let n = b.iter().zip(&t).take_while(|(x, y)| x == y).count();
    let mut parts: Vec<&str> = vec![".."; b.len() - n];
    parts.extend(&t[n..]);
    if parts.is_empty() { ".".into() } else { parts.join("/") }
}

fn exists(p: &str) -> bool {
    Path::new(p).exists()
}

fn find_repo_root(start: &str) -> String {
    let mut a = abs(start);
    if Path::new(&a).is_file() {
        a = parent(&a);
    }
    let mut cur = a.clone();
    loop {
        if exists(&format!("{cur}/go.mod")) || exists(&format!("{cur}/.git")) {
            return cur;
        }
        let p = parent(&cur);
        if p == cur {
            return a;
        }
        cur = p;
    }
}

fn resolve_within(repo: &str, target: &str) -> Result<(String, String), String> {
    let repo_abs = abs(repo);
    let t = target.trim();
    if t.is_empty() {
        return Err("empty file path".into());
    }
    let cand = if t.starts_with('/') { clean_path(t) } else { clean_path(&format!("{repo_abs}/{t}")) };
    let r = rel(&repo_abs, &cand);
    if r == ".." || r.starts_with("../") {
        return Err(format!("path {target:?} escapes repository root {repo_abs:?}"));
    }
    if r.split('/').any(|s| s == ".git") {
        return Err(format!("path {target:?} points inside .git directory"));
    }
    Ok((cand, r))
}

fn first_non_empty(vals: &[&str]) -> String {
    vals.iter().map(|v| v.trim()).find(|v| !v.is_empty()).unwrap_or("").to_string()
}

fn read(p: &str, what: &str) -> Result<String, String> {
    std::fs::read_to_string(p).map_err(|e| format!("{what} {p:?}: open {p}: {}", io_err(&e)))
}

fn go_mod(repo: &str) -> Result<(String, String), String> {
    if repo.trim().is_empty() {
        return Ok(Default::default());
    }
    let p = format!("{repo}/go.mod");
    let data = match std::fs::read_to_string(&p) {
        Ok(d) => d,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Default::default()),
        Err(e) => return Err(format!("read go.mod {p:?}: open {p}: {}", io_err(&e))),
    };
    let (mut module, mut go) = (String::new(), String::new());
    for line in data.split('\n') {
        let line = line.split("//").next().unwrap_or("");
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 2 {
            continue;
        }
        match f[0] {
            "module" if module.is_empty() => module = f[1].into(),
            "go" if go.is_empty() => go = f[1].into(),
            _ => {}
        }
    }
    Ok((module, go))
}

/// (component name, component bom-ref, location, line) for every evidence occurrence.
fn cbom_occurrences(path: &str) -> Result<Vec<(String, String, String, i64)>, String> {
    let data = read(path, "read cbom")?;
    let doc: serde_json::Value = serde_json::from_str(&data).map_err(|e| format!("parse cbom {path:?}: {e}"))?;
    let mut out = vec![];
    fn walk(c: &serde_json::Value, out: &mut Vec<(String, String, String, i64)>) {
        let s = |v: &serde_json::Value, k: &str| v.get(k).and_then(|x| x.as_str()).unwrap_or("").trim().to_string();
        for o in c.pointer("/evidence/occurrences").and_then(|x| x.as_array()).into_iter().flatten() {
            let loc = s(o, "location");
            if loc.is_empty() {
                continue;
            }
            let line = o.get("line").and_then(|l| l.as_i64()).filter(|&l| l > 0).unwrap_or(0);
            out.push((s(c, "name"), s(c, "bom-ref"), loc, line));
        }
        for child in c.get("components").and_then(|x| x.as_array()).into_iter().flatten() {
            walk(child, out);
        }
    }
    if let Some(m) = doc.pointer("/metadata/component") {
        walk(m, &mut out);
    }
    for c in doc.get("components").and_then(|x| x.as_array()).into_iter().flatten() {
        walk(c, &mut out);
    }
    Ok(out)
}

fn walk_go_files(dir: &str, basep: &str, out: &mut BTreeMap<String, (String, bool)>) -> Result<(), String> {
    let mut entries: Vec<_> = std::fs::read_dir(dir).map_err(|e| format!("open {dir}: {}", io_err(&e)))?.flatten().collect();
    entries.sort_by_key(|e| e.file_name());
    for e in entries {
        let name = e.file_name().to_string_lossy().into_owned();
        let path = format!("{}/{name}", dir.trim_end_matches('/'));
        if e.file_type().is_ok_and(|t| t.is_dir()) {
            if name == ".git" || name == "vendor" || name == "node_modules" {
                continue;
            }
            walk_go_files(&path, basep, out)?;
            continue;
        }
        if !name.ends_with(".go") || name.ends_with("_test.go") {
            continue;
        }
        let (a, r) = resolve_within(basep, &path)?;
        out.insert(a, (r, true));
    }
    Ok(())
}

// ---------- git ----------

fn valid_branch(n: &str) -> bool {
    !n.is_empty()
        && !n.starts_with('-')
        && !n.contains("..")
        && n.bytes().all(|c| c.is_ascii_alphanumeric() || b"/-_.".contains(&c))
}

fn git(repo: &str, args: &[&str]) -> Result<String, String> {
    let o = Command::new("git").args(args).current_dir(repo).output().map_err(|e| format!("git {}: {e}", args.join(" ")))?;
    let out = String::from_utf8_lossy(&o.stdout).trim().to_string();
    if !o.status.success() {
        let err = String::from_utf8_lossy(&o.stderr).trim().to_string();
        let msg = if err.is_empty() { out } else { err };
        return Err(format!("git {}: exit status {} ({msg})", args.join(" "), o.status.code().unwrap_or(-1)));
    }
    Ok(out)
}

fn git_show(repo: &str, refname: &str, path: &str) -> Result<String, String> {
    let o = Command::new("git").args(["show", &format!("{refname}:{path}")]).current_dir(repo).output().map_err(|e| e.to_string())?;
    if !o.status.success() {
        return Err(format!(
            "git show {refname}:{path}: exit status {} ({})",
            o.status.code().unwrap_or(-1),
            String::from_utf8_lossy(&o.stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&o.stdout).into_owned())
}

fn branch_exists(repo: &str, b: &str) -> bool {
    valid_branch(b) && git(repo, &["show-ref", "--verify", "--quiet", &format!("refs/heads/{b}")]).is_ok()
}

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct Bundle {
    plan_id: String,
    adapter: String,
    asset_id: String,
    target: String,
    title: String,
    body: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    base_branch: String,
    branch: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    commit: String,
    #[serde(with = "crate::gojson::nilvec")]
    desired_groups: Vec<String>,
    #[serde(with = "crate::gojson::nilvec")]
    files: Vec<String>,
    patch_file: String,
    diff: String,
    #[serde(with = "crate::gojson::gotime")]
    created_at: DateTime<Utc>,
}

fn commit_message(groups: &[String]) -> String {
    let lead = groups.first().filter(|g| !g.trim().is_empty()).map(|s| s.as_str()).unwrap_or("X25519MLKEM768");
    format!("fix(tls): prefer hybrid {lead} in CurvePreferences")
}

fn bundle(plan: &Plan, base_branch: &str, branch: &str, commit: &str, files: &[String], now: DateTime<Utc>) -> Bundle {
    Bundle {
        plan_id: plan.id.clone(),
        adapter: NAME.into(),
        asset_id: plan.asset_id.clone(),
        target: plan.target.clone(),
        title: commit_message(&plan.desired_groups),
        body: format!(
            "Updates hardcoded Go `tls.Config.CurvePreferences` in `{}` to prioritize hybrid key exchange ({}).\n\nVerification note: once deployed, re-probe with `cagility verify` to confirm the server selects hybrid for PQ-capable clients.\n",
            plan.target,
            plan.desired_groups.join(", ")
        ),
        base_branch: base_branch.into(),
        branch: branch.into(),
        commit: commit.into(),
        desired_groups: plan.desired_groups.clone(),
        files: files.to_vec(),
        patch_file: format!("{}.patch", plan.id),
        diff: plan.diff.clone(),
        created_at: now,
    }
}

fn write_artifacts(out_dir: &str, b: &Bundle) -> Result<(Vec<String>, bool), String> {
    if out_dir.trim().is_empty() {
        return Ok((vec![], false));
    }
    crate::cli::mkdir_all(out_dir).map_err(|e| format!("create output directory {out_dir:?}: {e}"))?;
    let patch = clean_path(&format!("{out_dir}/{}", b.patch_file));
    let bpath = clean_path(&format!("{out_dir}/pr-bundle.json"));
    let bbytes = crate::gojson::marshal_indent(b) + "\n";
    let same = std::fs::read_to_string(&patch).is_ok_and(|p| p == b.diff)
        && std::fs::read_to_string(&bpath).is_ok_and(|x| x == bbytes);
    if same {
        return Ok((vec![patch, bpath], false));
    }
    crate::cli::write_private(&patch, &b.diff).map_err(|e| format!("write patch file {patch:?}: open {patch}: {}", io_err(&e)))?;
    crate::cli::write_private(&bpath, &bbytes).map_err(|e| format!("write pr-bundle.json {bpath:?}: open {bpath}: {}", io_err(&e)))?;
    Ok((vec![patch, bpath], true))
}

fn file_mode(p: &str) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(p).map(|m| m.permissions().mode() & 0o777).unwrap_or(0o600)
}

fn write_mode(p: &str, data: &str, mode: u32) -> std::io::Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    use std::io::Write;
    std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(mode).open(p)?.write_all(data.as_bytes())
}

fn short_hash(raw: &str) -> String {
    hex::encode(Sha256::digest(raw.as_bytes()))[..12].to_string()
}

impl PrBot {
    fn now(&self) -> DateTime<Utc> {
        self.now.map(|f| f()).unwrap_or_else(Utc::now)
    }

    fn resolve_groups(&self, requested: &[String], keep: bool) -> Result<Vec<Spec>, String> {
        let x = lookup("X25519").unwrap();
        if requested.is_empty() {
            let mut v = vec![lookup("X25519MLKEM768").unwrap()];
            if keep {
                v.push(x);
            }
            return Ok(v);
        }
        let (mut hy, mut cl, mut seen) = (vec![], vec![], vec![]);
        for r in requested {
            let s = lookup(r).ok_or_else(|| format!("unsupported Go TLS key-exchange group {r:?}"))?;
            if seen.contains(&s.canonical) {
                continue;
            }
            seen.push(s.canonical);
            if s.hybrid { hy.push(s) } else { cl.push(s) }
        }
        if hy.is_empty() {
            return Err(format!("desired groups [{}] must include at least one hybrid group", requested.join(" ")));
        }
        if keep {
            if !cl.is_empty() {
                hy.extend(cl);
            } else if !seen.contains(&x.canonical) {
                hy.push(x);
            }
        }
        Ok(hy)
    }
}

impl Adapter for PrBot {
    fn name(&self) -> &'static str {
        NAME
    }

    fn discover(&self, scope: &Scope) -> Result<Vec<Asset>, String> {
        let m = |k: &str| scope.metadata.get(k).cloned().unwrap_or_default();
        let mut cbom = first_non_empty(&[&m("cbomPath"), &m("cbom"), &self.cbom_path]);
        let (mut dirs, mut files) = (vec![], vec![]);
        for p in scope.paths.iter().map(|p| p.trim()).filter(|p| !p.is_empty()) {
            if p.to_lowercase().ends_with(".json") {
                if cbom.is_empty() {
                    cbom = p.into();
                }
                continue;
            }
            let md = std::fs::metadata(p).map_err(|e| format!("stat scope path {p:?}: stat {p}: {}", io_err(&e)))?;
            if md.is_dir() {
                dirs.push(p.to_string());
            } else if p.ends_with(".go") {
                files.push(p.to_string());
            }
        }
        let mut repo = first_non_empty(&[&m("repoDir"), &m("repo"), &self.repo_dir]);
        if repo.is_empty() {
            if let Some(d) = dirs.first().or(files.first()) {
                repo = find_repo_root(d);
            } else if !cbom.is_empty() {
                let c = find_repo_root(&parent(&cbom));
                if exists(&format!("{c}/go.mod")) || exists(&format!("{c}/.git")) {
                    repo = c;
                }
            }
        }
        if !repo.is_empty() {
            repo = abs(&repo);
            if dirs.is_empty() && files.is_empty() {
                dirs.push(repo.clone());
            }
        }
        if repo.is_empty() && cbom.is_empty() && dirs.is_empty() && files.is_empty() {
            return Err("pr-bot discover requires a repository directory, Go paths, or a CBOM file".into());
        }
        // abs path -> (rel path, fromAST)
        let mut cands: BTreeMap<String, (String, bool)> = BTreeMap::new();
        let mut cbom_meta: BTreeMap<String, (String, String, String, i64)> = BTreeMap::new();
        if !cbom.is_empty() {
            let resolved = if cbom.starts_with('/') || repo.is_empty() || exists(&cbom) {
                cbom.clone()
            } else if exists(&format!("{repo}/{cbom}")) {
                clean_path(&format!("{repo}/{cbom}"))
            } else {
                cbom.clone()
            };
            let basep = if repo.is_empty() { parent(&resolved) } else { repo.clone() };
            for occ in cbom_occurrences(&resolved)? {
                if !occ.2.ends_with(".go") {
                    continue;
                }
                let (a, r) = resolve_within(&basep, &occ.2).map_err(|e| format!("cbom occurrence {:?}: {e}", occ.2))?;
                if !exists(&a) {
                    continue;
                }
                cbom_meta.entry(a.clone()).or_insert(occ);
                cands.insert(a, (r, false));
            }
        }
        for f in &files {
            let (mut a, mut r) = (abs(f), f.clone());
            if !repo.is_empty() {
                (a, r) = resolve_within(&repo, &a)?;
            }
            cands.insert(a, (r, true));
        }
        for d in &dirs {
            let basep = if repo.is_empty() { d.clone() } else { repo.clone() };
            walk_go_files(d, &basep, &mut cands)?;
        }
        let mut assets = vec![];
        for (a, (relp, from_ast)) in &cands {
            let src = read(a, "read go file")?;
            let lits = find_literals(&src);
            let (mut lines, mut primary, mut groups) = (vec![], 0, Vec::<String>::new());
            for l in &lits {
                if l.elems.iter().any(|g| lookup(g).is_some_and(|s| s.hybrid)) {
                    continue;
                }
                let ln = line_of(&src, l.start);
                if primary == 0 {
                    primary = ln;
                }
                lines.push(ln.to_string());
                for g in &l.elems {
                    if !groups.contains(g) {
                        groups.push(g.clone());
                    }
                }
            }
            if lines.is_empty() {
                continue;
            }
            let eff = if repo.is_empty() { find_repo_root(a) } else { repo.clone() };
            let (module, gover) = go_mod(&eff)?;
            let relp = if relp.is_empty() { rel(&eff, a) } else { relp.clone() };
            let source = match (cbom_meta.get(a), from_ast) {
                (Some(_), true) => "cbom+ast",
                (Some(_), false) => "cbom",
                _ => "ast",
            };
            let mut meta = Map::new();
            meta.insert("repoDir".into(), eff.clone());
            meta.insert("file".into(), relp.clone());
            meta.insert("line".into(), primary.to_string());
            meta.insert("lines".into(), lines.join(","));
            meta.insert("source".into(), source.into());
            if !module.is_empty() {
                meta.insert("module".into(), module.clone());
            }
            if let Some((name, bref, _, line)) = cbom_meta.get(a) {
                meta.insert("cbomPath".into(), cbom.clone());
                if *line > 0 {
                    meta.insert("cbomLine".into(), line.to_string());
                }
                if !name.is_empty() {
                    meta.insert("cbomComponent".into(), name.clone());
                }
                if !bref.is_empty() {
                    meta.insert("cbomBomRef".into(), bref.clone());
                }
            }
            assets.push(Asset {
                id: format!("{NAME}:{relp}"),
                adapter: NAME.into(),
                kind: "go-tls-config".into(),
                target: relp.clone(),
                namespace: m("namespace").trim().into(),
                service: if module.is_empty() { base(&eff) } else { module },
                labels: scope.labels.clone(),
                component: "go".into(),
                component_version: gover,
                current_groups: groups,
                location: format!("{relp}:{primary}"),
                metadata: meta,
                ..Default::default()
            });
        }
        assets.sort_by(|x, y| (&x.location, &x.id).cmp(&(&y.location, &y.id)));
        Ok(assets)
    }

    fn plan(&self, d: &Desired) -> Result<Plan, String> {
        let mode = effective_mode(&d.mode).to_string();
        if mode != MODE_PR && mode != MODE_DIRECT {
            return Err(format!("unsupported apply mode {:?}", d.mode));
        }
        let md = |k: &str| d.asset.metadata.get(k).cloned().unwrap_or_default();
        let mut repo = first_non_empty(&[&md("repoDir"), &self.repo_dir]);
        let relp = first_non_empty(&[&md("file"), &d.asset.target]);
        if relp.is_empty() {
            return Err("asset file path is required".into());
        }
        let (absp, clean_rel);
        if !repo.is_empty() {
            (absp, clean_rel) = resolve_within(&repo, &relp)?;
            repo = abs(&repo);
        } else {
            absp = abs(&relp);
            repo = find_repo_root(&absp);
            let r = rel(&repo, &absp);
            clean_rel = if r == ".." || r.starts_with("../") { base(&absp) } else { r };
        }
        let specs = self.resolve_groups(&d.groups, d.keep_fallback)?;
        let names: Vec<String> = specs.iter().map(|s| s.canonical.to_string()).collect();
        let mut gover = d.asset.component_version.trim().to_string();
        if gover.is_empty() {
            gover = go_mod(&repo)?.1;
        }
        let mut prechecks = vec![];
        for g in &names {
            let r = compat::check("go", &gover, g);
            match r.status {
                compat::Status::Supported => prechecks.push(Precheck::new("compat", r.reason, true)),
                compat::Status::Unsupported => {
                    return Err(format!("go version {gover:?} does not support {g}: {}", r.reason));
                }
                compat::Status::Unknown if !d.allow_unknown_versions => {
                    return Err(format!(
                        "go version {gover:?} compatibility is unknown for {g} (set AllowUnknownVersions to override): {}",
                        r.reason
                    ));
                }
                compat::Status::Unknown => {
                    prechecks.push(Precheck::new("compat", format!("allowed unknown compatibility: {}", r.reason), false))
                }
            }
        }
        prechecks.push(Precheck::new("ci", "Verify go vet ./... and go test ./... pass on the updated CurvePreferences", true));
        let before = read(&absp, "read go file")?;
        let (after, changed) = rewrite(&absp, &before, &specs)?;
        let (mut changes, mut diff) = (vec![], String::new());
        if changed && before != after {
            let dd = unified_diff(&clean_rel, &before, &after);
            if !dd.is_empty() {
                changes.push(Change { path: clean_rel.clone(), before, after, diff: dd.clone() });
                diff = dd;
            }
        }
        let asset_id = match d.asset.id.trim() {
            "" => format!("{NAME}:{clean_rel}"),
            s => s.to_string(),
        };
        let target = match d.asset.target.trim() {
            "" => clean_rel.clone(),
            s => s.to_string(),
        };
        let branch = first_non_empty(&[&md("branch"), DEFAULT_BRANCH]);
        let out_dir = first_non_empty(&[&d.output_dir, &self.output_dir]);
        let mut meta = Map::new();
        meta.insert("repoDir".into(), repo);
        meta.insert("file".into(), clean_rel.clone());
        meta.insert("goVersion".into(), gover);
        meta.insert("branch".into(), branch.clone());
        meta.insert("keepFallback".into(), d.keep_fallback.to_string());
        if !out_dir.is_empty() {
            meta.insert("outputDir".into(), out_dir);
        }
        Ok(Plan {
            id: format!("prbot-{}", short_hash(&format!("{asset_id}|{}|{mode}|{diff}", names.join(",")))),
            adapter: NAME.into(),
            asset_id,
            target,
            mode,
            approver: d.approver.trim().into(),
            desired_groups: names,
            changes,
            diff,
            risk_level: if d.keep_fallback { "low" } else { "medium" }.into(),
            prechecks,
            rollback_summary: format!("Restore {clean_rel} byte-for-byte and delete branch {branch} if created"),
            allow_unknown_versions: d.allow_unknown_versions,
            metadata: meta,
        })
    }

    fn apply(&self, plan: &Plan) -> Result<Receipt, String> {
        validate_apply_auth(&plan.mode, &plan.approver, self.allow_direct)?;
        if !plan.adapter.is_empty() && plan.adapter != NAME {
            return Err(format!("plan adapter {:?} does not match {NAME:?}", plan.adapter));
        }
        let mode = effective_mode(&plan.mode).to_string();
        let pm = |k: &str| plan.metadata.get(k).cloned().unwrap_or_default();
        let repo = first_non_empty(&[&pm("repoDir"), &self.repo_dir]);
        let out_dir = first_non_empty(&[&pm("outputDir"), &self.output_dir]);
        let branch = first_non_empty(&[&pm("branch"), DEFAULT_BRANCH]);
        let mut r = Receipt::for_plan(plan, format!("prbot-rcpt-{}", short_hash(&format!("{}|{mode}", plan.id))), self.now());
        r.adapter = NAME.into();
        r.approver = plan.approver.trim().into();
        r.metadata.insert("repoDir".into(), repo.clone());
        if !out_dir.is_empty() {
            r.metadata.insert("outputDir".into(), out_dir.clone());
        }
        if plan.changes.is_empty() {
            return Ok(r);
        }
        if repo.trim().is_empty() {
            return Err("plan metadata missing repoDir".into());
        }
        match mode.as_str() {
            MODE_DIRECT => self.apply_direct(plan, &repo, r),
            MODE_PR => self.apply_pr(plan, &repo, &branch, &out_dir, r),
            _ => Err(format!("unsupported apply mode {mode:?}")),
        }
    }

    fn rollback(&self, r: &Receipt) -> Result<(), String> {
        if !r.changed {
            return Ok(());
        }
        let g = |k: &str| r.prior_state.get(k).cloned().unwrap_or_default();
        let repo = first_non_empty(&[r.metadata.get("repoDir").map(|s| s.as_str()).unwrap_or(""), &self.repo_dir]);
        if g("git:branchCreated") == "true" {
            if repo.trim().is_empty() {
                return Err("receipt metadata missing repoDir for git rollback".into());
            }
            let (bb, bc, pb) = (g("git:baseBranch"), g("git:baseCommit"), g("git:prBranch"));
            let cur = git(&repo, &["rev-parse", "--abbrev-ref", "HEAD"])?;
            let named = !bb.is_empty() && bb != "HEAD";
            if cur == pb || (named && cur != bb) {
                if named {
                    git(&repo, &["checkout", &bb])?;
                } else if !bc.is_empty() {
                    git(&repo, &["checkout", &bc])?;
                }
            }
            if !pb.is_empty() && branch_exists(&repo, &pb) {
                git(&repo, &["branch", "-D", &pb])?;
            }
        }
        for (k, v) in r.prior_state.iter().filter(|(k, _)| k.starts_with("file:")) {
            let relp = &k["file:".len()..];
            let (a, _) = resolve_within(&repo, relp)?;
            let mode = r.prior_state.get(&format!("mode:{relp}")).and_then(|m| u32::from_str_radix(m, 8).ok()).unwrap_or(0o600);
            write_mode(&a, v, mode).map_err(|e| format!("restore file {a:?}: open {a}: {}", io_err(&e)))?;
        }
        for p in r.artifacts.iter().filter(|p| !p.trim().is_empty()) {
            match std::fs::remove_file(p) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                    return Err(format!("remove artifact {p:?}: remove {p}: {}", io_err(&e)));
                }
                _ => {}
            }
        }
        Ok(())
    }
}

impl PrBot {
    /// (abs, rel, current content, perm) per change, checking for drift since planning.
    fn snapshots(&self, plan: &Plan, repo: &str) -> Result<(Vec<(String, String, String, u32)>, bool), String> {
        let mut all_applied = true;
        let mut out = vec![];
        for ch in &plan.changes {
            let (a, relp) = resolve_within(repo, &ch.path)?;
            std::fs::metadata(&a).map_err(|e| format!("stat {a:?}: stat {a}: {}", io_err(&e)))?;
            let cur = read(&a, "read")?;
            if cur != ch.after {
                all_applied = false;
                if cur != ch.before {
                    return Err(format!("file {relp:?} modified since plan was created"));
                }
            }
            let perm = file_mode(&a);
            out.push((a, relp, cur, perm));
        }
        Ok((out, all_applied))
    }

    fn apply_direct(&self, plan: &Plan, repo: &str, mut r: Receipt) -> Result<Receipt, String> {
        let (snaps, all_applied) = self.snapshots(plan, repo)?;
        if all_applied {
            return Ok(r);
        }
        for ((a, relp, cur, perm), ch) in snaps.iter().zip(&plan.changes) {
            if *cur == ch.after {
                continue;
            }
            r.prior_state.insert(format!("file:{relp}"), cur.clone());
            r.prior_state.insert(format!("mode:{relp}"), format!("{perm:04o}"));
            write_mode(a, &ch.after, *perm).map_err(|e| format!("write {a:?}: open {a}: {}", io_err(&e)))?;
            r.new_state.insert(format!("file:{relp}"), ch.after.clone());
        }
        r.changed = true;
        Ok(r)
    }

    fn apply_pr(&self, plan: &Plan, repo: &str, branch: &str, out_dir: &str, mut r: Receipt) -> Result<Receipt, String> {
        if !valid_branch(branch) {
            return Err(format!("invalid PR branch name {branch:?}"));
        }
        if !exists(&format!("{repo}/.git")) {
            if out_dir.trim().is_empty() {
                return Err("non-git target requires OutputDir in ModePR".into());
            }
            let files: Vec<String> = plan.changes.iter().map(|c| c.path.clone()).collect();
            let (arts, wrote) = write_artifacts(out_dir, &bundle(plan, "", branch, "", &files, r.applied_at))?;
            r.artifacts = arts;
            r.prior_state.insert("nonGit".into(), "true".into());
            r.new_state.insert("prBranch".into(), branch.into());
            r.changed = wrote;
            return Ok(r);
        }
        let rels = plan.changes.iter().map(|c| resolve_within(repo, &c.path).map(|x| x.1)).collect::<Result<Vec<_>, _>>()?;
        let base_branch = git(repo, &["rev-parse", "--abbrev-ref", "HEAD"])?;
        let base_commit = git(repo, &["rev-parse", "HEAD"])?;
        if branch_exists(repo, branch) {
            for (ch, relp) in plan.changes.iter().zip(&rels) {
                let content = git_show(repo, branch, relp)
                    .map_err(|e| format!("PR branch {branch:?} already exists and could not read {relp:?}: {e}"))?;
                if content != ch.after {
                    return Err(format!("PR branch {branch:?} already exists with different contents for {relp:?}"));
                }
            }
            let commit = git(repo, &["rev-parse", branch])?;
            if !out_dir.is_empty() {
                r.artifacts = write_artifacts(out_dir, &bundle(plan, &base_branch, branch, &commit, &rels, self.now()))?.0;
            }
            return Ok(r);
        }
        let (snaps, all_applied) = self.snapshots(plan, repo)?;
        if all_applied {
            if !out_dir.is_empty() {
                r.artifacts = write_artifacts(out_dir, &bundle(plan, &base_branch, branch, &base_commit, &rels, self.now()))?.0;
            }
            return Ok(r);
        }
        let mut status_args = vec!["status", "--porcelain", "--"];
        status_args.extend(rels.iter().map(|s| s.as_str()));
        let status = git(repo, &status_args)?;
        if !status.is_empty() {
            return Err(format!("target files have uncommitted changes:\n{status}"));
        }
        for (k, v) in [("git:baseBranch", &base_branch), ("git:baseCommit", &base_commit), ("git:prBranch", &branch.to_string())] {
            r.prior_state.insert(k.into(), v.clone());
        }
        r.prior_state.insert("git:branchCreated".into(), "true".into());
        for (_, relp, cur, perm) in &snaps {
            r.prior_state.insert(format!("file:{relp}"), cur.clone());
            r.prior_state.insert(format!("mode:{relp}"), format!("{perm:04o}"));
        }
        git(repo, &["checkout", "-b", branch])?;
        let cleanup = || {
            for (a, _, cur, perm) in &snaps {
                let _ = write_mode(a, cur, *perm);
            }
            if !base_branch.is_empty() && base_branch != "HEAD" {
                let _ = git(repo, &["checkout", &base_branch]);
            } else if !base_commit.is_empty() {
                let _ = git(repo, &["checkout", &base_commit]);
            }
            let _ = git(repo, &["branch", "-D", branch]);
        };
        for ((a, relp, _, perm), ch) in snaps.iter().zip(&plan.changes) {
            if let Err(e) = write_mode(a, &ch.after, *perm) {
                cleanup();
                return Err(format!("write {a:?}: open {a}: {}", io_err(&e)));
            }
            r.new_state.insert(format!("file:{relp}"), ch.after.clone());
        }
        let commit = (|| {
            let mut add = vec!["add", "--"];
            add.extend(rels.iter().map(|s| s.as_str()));
            git(repo, &add)?;
            let mut args: Vec<&str> = vec![];
            if git(repo, &["config", "user.name"]).unwrap_or_default().trim().is_empty() {
                args.extend(["-c", "user.name=cagility-pr-bot"]);
            }
            if git(repo, &["config", "user.email"]).unwrap_or_default().trim().is_empty() {
                args.extend(["-c", "user.email=pr-bot@cagility.local"]);
            }
            let msg = commit_message(&plan.desired_groups);
            args.extend(["commit", "-m", &msg]);
            git(repo, &args)?;
            git(repo, &["rev-parse", "HEAD"])
        })();
        let commit = match commit {
            Ok(c) => c,
            Err(e) => {
                cleanup();
                return Err(e);
            }
        };
        r.new_state.insert("git:branch".into(), branch.into());
        r.new_state.insert("git:commit".into(), commit.clone());
        if !out_dir.is_empty() {
            match write_artifacts(out_dir, &bundle(plan, &base_branch, branch, &commit, &rels, r.applied_at)) {
                Ok((a, _)) => r.artifacts = a,
                Err(e) => {
                    cleanup();
                    return Err(e);
                }
            }
        }
        r.changed = true;
        Ok(r)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_and_rewrites_literals() {
        let src = "package s\n\nimport (\n\t\"crypto/tls\"\n)\n\nfunc C() *tls.Config {\n\treturn &tls.Config{\n\t\tCurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256},\n\t}\n}\n";
        let lits = find_literals(src);
        assert_eq!(lits.len(), 1);
        assert_eq!(lits[0].elems, vec!["X25519", "P-256"]);
        assert_eq!(line_of(src, lits[0].start), 9);
        let want = vec![lookup("X25519MLKEM768").unwrap(), lookup("X25519").unwrap()];
        let (out, changed) = rewrite("x.go", src, &want).unwrap();
        assert!(changed);
        assert!(out.contains("CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519},"));
    }
}
