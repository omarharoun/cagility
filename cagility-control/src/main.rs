//! cagility-control: a long-running controller that runs `cagility verify` on a schedule and
//! serves a small server-rendered dashboard ("one policy for the fleet, central dashboard").
//!
//! Usage: `cagility-control --config control.toml` (see `control.example.toml`).
//!
//! Routes:
//! - `GET /` fleet posture, `GET /findings`, `GET /runs`, `GET /plans`, `GET /api/latest` (JSON)
//! - `POST /api/verify` run now (JSON body ignored)
//! - `POST /api/plan` `{"adapter":"istio","manifest_dir":"...","host_config":"...","args":["--batch-size","3"]}`
//! - `POST /api/apply` `{"plan":"<file in data_dir/plans>"}` (pr mode only)
//! - `POST /api/rollback` `{"report":"<file in data_dir/plans>"}`
//!
//! Every POST needs `Authorization: Bearer <token>`:
//! `curl -X POST -H "Authorization: Bearer $TOKEN" http://127.0.0.1:8088/api/verify`
//!
//! Data layout: `<data_dir>/runs/<UTC ts>/{run.json,observations.jsonl,findings.json,...}` and
//! `<data_dir>/plans/<ts>-{plan.json,report.json,artifacts/}`.

use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tiny_http::{Header, Method, Response, Server};

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    #[serde(default = "d_listen")]
    listen: String,
    #[serde(default = "d_bin")]
    cagility_bin: String,
    data_dir: PathBuf,
    targets: PathBuf,
    policy: Option<PathBuf>,
    #[serde(default = "d_interval")]
    interval: u64,
    token: String,
}
fn d_listen() -> String {
    "127.0.0.1:8088".into()
}
fn d_bin() -> String {
    "cagility".into()
}
fn d_interval() -> u64 {
    3600
}

fn parse_config(s: &str) -> Result<Config, String> {
    let c: Config = toml::from_str(s).map_err(|e| e.to_string())?;
    if c.token.is_empty() {
        return Err("token must not be empty".into());
    }
    if c.interval == 0 {
        return Err("interval must be >= 1".into());
    }
    Ok(c)
}

struct Ctx {
    cfg: Config,
    verify_lock: Mutex<()>,
}

struct Resp(u16, &'static str, String);

fn esc(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => o.push_str("&amp;"),
            '<' => o.push_str("&lt;"),
            '>' => o.push_str("&gt;"),
            '"' => o.push_str("&quot;"),
            '\'' => o.push_str("&#39;"),
            c => o.push(c),
        }
    }
    o
}

// Length is not hidden; only the token's content is compared in constant time.
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    let mut d = a.len() ^ b.len();
    for (i, x) in b.iter().enumerate() {
        d |= (a.get(i).copied().unwrap_or(0) ^ x) as usize;
    }
    d == 0
}

fn authorized(ctx: &Ctx, header: Option<&str>) -> bool {
    header
        .and_then(|h| h.strip_prefix("Bearer "))
        .is_some_and(|t| ct_eq(t.as_bytes(), ctx.cfg.token.as_bytes()))
}

fn valid_name(n: &str) -> bool {
    !n.is_empty() && !n.contains(['/', '\\', '\0']) && !n.contains("..")
}

fn ts() -> String {
    chrono::Utc::now().format("%Y%m%dT%H%M%S%3fZ").to_string()
}

fn read_json(p: &Path) -> Option<Value> {
    serde_json::from_slice(&std::fs::read(p).ok()?).ok()
}

fn read_jsonl(p: &Path) -> Vec<Value> {
    std::fs::read_to_string(p)
        .unwrap_or_default()
        .lines()
        .filter_map(|l| serde_json::from_str(l).ok())
        .collect()
}

fn trunc(s: &str) -> String {
    s.chars().take(4000).collect()
}

/// Runs the CLI with an argument list (never a shell). No timeout.
// shortcut: a hung cagility child blocks its run (and the verify lock) forever, add a kill timeout when probes can stall.
fn run_cli(ctx: &Ctx, args: &[String]) -> Result<(Option<i32>, String, String), String> {
    let o = Command::new(&ctx.cfg.cagility_bin)
        .args(args)
        .output()
        .map_err(|e| format!("spawn {}: {e}", ctx.cfg.cagility_bin))?;
    Ok((
        o.status.code(),
        trunc(&String::from_utf8_lossy(&o.stdout)),
        trunc(&String::from_utf8_lossy(&o.stderr)),
    ))
}

/// One verify run; never overlaps another (try_lock, not queued).
fn run_verify(ctx: &Ctx) -> Result<Value, String> {
    let _g = ctx
        .verify_lock
        .try_lock()
        .map_err(|_| "a verify run is already in progress".to_string())?;
    let name = ts();
    let dir = ctx.cfg.data_dir.join("runs").join(&name);
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let mut args = vec!["verify".into(), "--targets".into(), ctx.cfg.targets.display().to_string()];
    if let Some(p) = &ctx.cfg.policy {
        args.push("--policy".into());
        args.push(p.display().to_string());
    }
    args.push("--out".into());
    args.push(dir.display().to_string());
    let started = chrono::Utc::now().to_rfc3339();
    let (code, stderr) = match run_cli(ctx, &args) {
        Ok((c, _, e)) => (c, e),
        Err(e) => (None, e),
    };
    let run = json!({"name": name, "started": started, "finished": chrono::Utc::now().to_rfc3339(),
        "exit_code": code, "ok": code == Some(0), "stderr": stderr});
    std::fs::write(dir.join("run.json"), run.to_string()).map_err(|e| e.to_string())?;
    Ok(run)
}

fn scheduler(ctx: Arc<Ctx>) {
    loop {
        if let Err(e) = run_verify(&ctx) {
            eprintln!("cagility-control: verify run failed: {e}");
        }
        std::thread::sleep(Duration::from_secs(ctx.cfg.interval));
    }
}

/// Run directories, newest first (names are sortable UTC timestamps).
fn run_names(ctx: &Ctx) -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir(ctx.cfg.data_dir.join("runs"))
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| e.path().join("run.json").is_file())
        .filter_map(|e| e.file_name().into_string().ok())
        .collect();
    v.sort_by(|a, b| b.cmp(a));
    v
}

struct Latest {
    run: Value,
    obs: Vec<Value>,
    findings: Vec<Value>,
}

fn latest(ctx: &Ctx) -> Option<Latest> {
    let name = run_names(ctx).into_iter().next()?;
    let dir = ctx.cfg.data_dir.join("runs").join(name);
    Some(Latest {
        run: read_json(&dir.join("run.json"))?,
        obs: read_jsonl(&dir.join("observations.jsonl")),
        findings: read_json(&dir.join("findings.json"))
            .and_then(|v| v.as_array().cloned())
            .unwrap_or_default(),
    })
}

fn s<'a>(v: &'a Value, path: &[&str]) -> &'a str {
    path.iter()
        .try_fold(v, |v, k| v.get(*k))
        .and_then(Value::as_str)
        .unwrap_or("")
}

fn target_of(o: &Value) -> String {
    format!("{}:{}", s(o, &["target", "host"]), o["target"]["port"])
}

fn page(title: &str, body: &str) -> Resp {
    Resp(
        200,
        "text/html; charset=utf-8",
        format!(
            "<!doctype html><meta charset=utf-8><title>{t}</title><style>body{{font:14px system-ui;margin:2em;max-width:70em}}\
table{{border-collapse:collapse}}td,th{{border:1px solid #ccc;padding:3px 8px;text-align:left}}th{{background:#f3f3f3}}\
.fail,.bad{{color:#b00}}.ok{{color:#070}}nav a{{margin-right:1em}}</style>\
<nav><a href=/>Fleet</a><a href=/findings>Findings</a><a href=/runs>Runs</a><a href=/plans>Plans</a><a href=/api/latest>JSON</a></nav>\
<h1>{t}</h1>{body}",
            t = esc(title)
        ),
    )
}

fn table(head: &[&str], rows: Vec<Vec<String>>) -> String {
    let mut o = String::from("<table><tr>");
    for h in head {
        o += &format!("<th>{}</th>", esc(h));
    }
    o += "</tr>";
    for r in rows {
        o += "<tr>";
        for c in r {
            o += &format!("<td>{}</td>", esc(&c));
        }
        o += "</tr>";
    }
    o + "</table>"
}

fn counts(items: &[Value], key: &str) -> String {
    let mut m: BTreeMap<String, usize> = BTreeMap::new();
    for f in items {
        *m.entry(s(f, &[key]).to_string()).or_default() += 1;
    }
    table(&[key, "count"], m.into_iter().map(|(k, n)| vec![k, n.to_string()]).collect())
}

fn page_index(ctx: &Ctx) -> Resp {
    let Some(l) = latest(ctx) else {
        return page("Fleet posture", "<p>No verify run has completed yet.</p>");
    };
    let ok = l.run["ok"].as_bool().unwrap_or(false);
    let status = if ok { "ok".to_string() } else { format!("exit {}", l.run["exit_code"]) };
    let mut b = format!(
        "<p>Latest run: {} (<span class={}>{}</span>)</p>",
        esc(s(&l.run, &["finished"])),
        if ok { "ok" } else { "bad" },
        esc(&status)
    );
    if !ok {
        b += &format!("<pre>{}</pre>", esc(s(&l.run, &["stderr"])));
    }
    b += "<h2>Targets</h2>";
    b += &table(
        &["target", "probe mode", "outcome", "negotiated group"],
        l.obs
            .iter()
            .map(|o| {
                vec![target_of(o), s(o, &["probeMode"]).into(), s(o, &["outcome"]).into(),
                     s(o, &["negotiatedGroup", "name"]).into()]
            })
            .collect(),
    );
    b += "<h2>Findings</h2><p>By status</p>";
    b += &counts(&l.findings, "status");
    b += "<p>By severity</p>";
    b += &counts(&l.findings, "severity");
    b += "<p>Trigger runs and plans via the API, e.g. <code>curl -X POST -H \"Authorization: Bearer $TOKEN\" /api/verify</code>.</p>";
    page("Fleet posture", &b)
}

fn page_findings(ctx: &Ctx) -> Resp {
    let Some(l) = latest(ctx) else {
        return page("Findings", "<p>No verify run has completed yet.</p>");
    };
    let by_id: BTreeMap<&str, String> = l.obs.iter().map(|o| (s(o, &["id"]), target_of(o))).collect();
    let rows = l
        .findings
        .iter()
        .map(|f| {
            vec![by_id.get(s(f, &["observationId"])).cloned().unwrap_or_default(), s(f, &["ruleId"]).into(),
                 s(f, &["status"]).into(), s(f, &["severity"]).into(), s(f, &["reason"]).into()]
        })
        .collect();
    page("Findings", &table(&["target", "rule", "status", "severity", "reason"], rows))
}

fn page_runs(ctx: &Ctx) -> Resp {
    let rows = run_names(ctx)
        .into_iter()
        .filter_map(|n| {
            let r = read_json(&ctx.cfg.data_dir.join("runs").join(&n).join("run.json"))?;
            Some(vec![n, s(&r, &["started"]).into(), s(&r, &["finished"]).into(), r["exit_code"].to_string(),
                      s(&r, &["stderr"]).chars().take(200).collect()])
        })
        .collect();
    page("Runs", &table(&["run", "started", "finished", "exit code", "stderr"], rows))
}

fn page_plans(ctx: &Ctx) -> Resp {
    let mut names: Vec<(String, u64)> = std::fs::read_dir(ctx.cfg.data_dir.join("plans"))
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| e.path().is_file())
        .filter_map(|e| Some((e.file_name().into_string().ok()?, e.metadata().ok()?.len())))
        .collect();
    names.sort_by(|a, b| b.cmp(a));
    page("Plans and reports", &table(&["file", "bytes"], names.into_iter().map(|(n, l)| vec![n, l.to_string()]).collect()))
}

fn jresp(code: u16, v: Value) -> Resp {
    Resp(code, "application/json", v.to_string())
}

const PLAN_ADAPTERS: &[&str] = &["istio", "consul", "openssl-policy", "pr-bot", "cagility-profile", "nginx"];
/// Plan flags callers may pass in `args`; bool flags take no value.
const PLAN_VALUE_FLAGS: &[&str] = &["--findings", "--observations", "--policy", "--kube-context", "--repo", "--cbom", "--batch-size"];
const PLAN_BOOL_FLAGS: &[&str] = &["--allow-unknown-versions"];

// shortcut: path values are not confined to data_dir (token holders are trusted), confine them if tokens are ever shared with less-trusted callers.
fn check_extra(extra: &[String]) -> Result<(), String> {
    let mut i = 0;
    while i < extra.len() {
        let f = extra[i].as_str();
        if PLAN_BOOL_FLAGS.contains(&f) {
            i += 1;
        } else if PLAN_VALUE_FLAGS.contains(&f) {
            match extra.get(i + 1) {
                Some(v) if !v.starts_with('-') => i += 2,
                _ => return Err(format!("flag {f} needs a value not starting with '-'")),
            }
        } else {
            return Err(format!("argument not allowed: {f}"));
        }
    }
    Ok(())
}

fn plan_file(ctx: &Ctx, key: &str, body: &Value) -> Result<PathBuf, Resp> {
    let n = body[key].as_str().unwrap_or("");
    let p = ctx.cfg.data_dir.join("plans").join(n);
    if !valid_name(n) || !p.is_file() {
        return Err(jresp(400, json!({"error": format!("invalid or unknown {key} file name")})));
    }
    Ok(p)
}

fn cli_result(ctx: &Ctx, args: Vec<String>, out_file: Option<String>) -> Resp {
    match run_cli(ctx, &args) {
        Ok((Some(0), _, _)) => jresp(200, json!({"ok": true, "file": out_file})),
        Ok((code, stdout, stderr)) => jresp(500, json!({"ok": false, "exit_code": code, "stdout": stdout, "stderr": stderr})),
        Err(e) => jresp(500, json!({"ok": false, "error": e})),
    }
}

fn post(ctx: &Ctx, path: &str, raw: &[u8]) -> Resp {
    let body: Value = if raw.iter().all(u8::is_ascii_whitespace) { json!({}) } else {
        match serde_json::from_slice(raw) {
            Ok(v) => v,
            Err(e) => return jresp(400, json!({"error": format!("bad JSON: {e}")})),
        }
    };
    let plans = ctx.cfg.data_dir.join("plans");
    if matches!(path, "/api/plan" | "/api/apply" | "/api/rollback") {
        if let Err(e) = std::fs::create_dir_all(&plans) {
            return jresp(500, json!({"error": e.to_string()}));
        }
    }
    let d = |p: &Path| p.display().to_string();
    match path {
        "/api/verify" => match run_verify(ctx) {
            Ok(r) => jresp(200, r),
            Err(e) => jresp(409, json!({"error": e})),
        },
        "/api/plan" => {
            let adapter = body["adapter"].as_str().unwrap_or("");
            if !PLAN_ADAPTERS.contains(&adapter) {
                return jresp(400, json!({"error": "unknown adapter"}));
            }
            let mut args = vec!["plan".to_string(), "--adapter".into(), adapter.into()];
            for (key, flag) in [("manifest_dir", "--manifest-dir"), ("host_config", "--host-config")] {
                if let Some(v) = body[key].as_str() {
                    if v.starts_with('-') {
                        return jresp(400, json!({"error": format!("{key} must not start with '-'")}));
                    }
                    args.push(flag.into());
                    args.push(v.into());
                }
            }
            let extra: Vec<String> = body["args"]
                .as_array()
                .map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect())
                .unwrap_or_default();
            if body["args"].as_array().is_some_and(|a| a.len() != extra.len()) {
                return jresp(400, json!({"error": "args must be strings"}));
            }
            if let Err(e) = check_extra(&extra) {
                return jresp(400, json!({"error": e}));
            }
            args.extend(extra);
            let name = format!("{}-plan.json", ts());
            args.push("--out".into());
            args.push(d(&plans.join(&name)));
            cli_result(ctx, args, Some(name))
        }
        "/api/apply" => {
            let plan = match plan_file(ctx, "plan", &body) {
                Ok(p) => p,
                Err(r) => return r,
            };
            let t = ts();
            let report = format!("{t}-report.json");
            let args = ["apply", "--plan", &d(&plan), "--mode", "pr", "--out-dir", &d(&plans.join(format!("{t}-artifacts"))),
                        "--out", &d(&plans.join(&report))].map(String::from).to_vec();
            cli_result(ctx, args, Some(report))
        }
        "/api/rollback" => {
            let report = match plan_file(ctx, "report", &body) {
                Ok(p) => p,
                Err(r) => return r,
            };
            cli_result(ctx, vec!["rollback".into(), "--receipt".into(), d(&report)], None)
        }
        _ => jresp(404, json!({"error": "not found"})),
    }
}

fn handle(ctx: &Ctx, method: &Method, url: &str, auth: Option<&str>, body: &mut dyn Read) -> Resp {
    let path = url.split('?').next().unwrap_or("");
    match (method, path) {
        (Method::Get, "/") => page_index(ctx),
        (Method::Get, "/findings") => page_findings(ctx),
        (Method::Get, "/runs") => page_runs(ctx),
        (Method::Get, "/plans") => page_plans(ctx),
        (Method::Get, "/api/latest") => match latest(ctx) {
            Some(l) => jresp(200, json!({"run": l.run, "observations": l.obs, "findings": l.findings})),
            None => jresp(404, json!({"error": "no runs yet"})),
        },
        (Method::Post, p) if p.starts_with("/api/") => {
            if !authorized(ctx, auth) {
                return jresp(401, json!({"error": "missing or bad bearer token"}));
            }
            let mut buf = Vec::new();
            if body.take(65536).read_to_end(&mut buf).is_err() {
                return jresp(400, json!({"error": "unreadable body"}));
            }
            post(ctx, p, &buf)
        }
        (_, "/" | "/findings" | "/runs" | "/plans" | "/api/latest") => Resp(405, "text/plain", "method not allowed".into()),
        _ => Resp(404, "text/plain", "not found".into()),
    }
}

fn serve(ctx: Arc<Ctx>, server: Arc<Server>) {
    for mut rq in server.incoming_requests() {
        let ctx = ctx.clone();
        // Thread per request so a long plan/apply does not block the dashboard.
        std::thread::spawn(move || {
            let auth = rq.headers().iter().find(|h| h.field.equiv("Authorization")).map(|h| h.value.to_string());
            let method = rq.method().clone();
            let url = rq.url().to_string();
            let r = handle(&ctx, &method, &url, auth.as_deref(), rq.as_reader());
            let h = Header::from_bytes("Content-Type", r.1).unwrap();
            let _ = rq.respond(Response::from_string(r.2).with_status_code(r.0).with_header(h));
        });
    }
}

fn main() {
    let mut a = std::env::args().skip(1);
    let cfg_path = match (a.next().as_deref(), a.next()) {
        (Some("--config"), Some(p)) => p,
        _ => {
            eprintln!("usage: cagility-control --config control.toml");
            std::process::exit(2);
        }
    };
    let cfg = std::fs::read_to_string(&cfg_path)
        .map_err(|e| e.to_string())
        .and_then(|t| parse_config(&t))
        .unwrap_or_else(|e| {
            eprintln!("cagility-control: config {cfg_path}: {e}");
            std::process::exit(2);
        });
    if !cfg.listen.parse::<std::net::SocketAddr>().is_ok_and(|a| a.ip().is_loopback()) {
        eprintln!("warning: listening on non-loopback address {}; the dashboard GET pages are unauthenticated", cfg.listen);
    }
    let server = Arc::new(Server::http(&cfg.listen).unwrap_or_else(|e| {
        eprintln!("cagility-control: bind {}: {e}", cfg.listen);
        std::process::exit(1);
    }));
    let ctx = Arc::new(Ctx { cfg, verify_lock: Mutex::new(()) });
    let c = ctx.clone();
    std::thread::spawn(move || scheduler(c));
    eprintln!("cagility-control: listening on {}", ctx.cfg.listen);
    serve(ctx, server);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::net::TcpStream;

    const BASE: &str = "data_dir = \"/d\"\ntargets = \"/t\"\ntoken = \"tok\"\n";

    #[test]
    fn config_defaults_and_unknown_key() {
        let c = parse_config(BASE).unwrap();
        assert_eq!((c.listen.as_str(), c.cagility_bin.as_str(), c.interval), ("127.0.0.1:8088", "cagility", 3600));
        assert!(parse_config(&format!("{BASE}bogus = 1\n")).is_err());
        assert!(parse_config("data_dir = \"/d\"\ntargets = \"/t\"\n").is_err(), "token required");
        assert!(parse_config(&BASE.replace("tok", "")).is_err());
    }

    #[test]
    fn filenames() {
        for ok in ["a-plan.json", "x.y"] {
            assert!(valid_name(ok));
        }
        for bad in ["", "a/b", "a\\b", "..", "a..b", "../x", "a\0b"] {
            assert!(!valid_name(bad), "{bad:?}");
        }
    }

    #[test]
    fn escaping() {
        assert_eq!(esc("<a href=\"x\">&'</a>"), "&lt;a href=&quot;x&quot;&gt;&amp;&#39;&lt;/a&gt;");
    }

    #[test]
    fn token_check() {
        assert!(ct_eq(b"abc", b"abc"));
        assert!(!ct_eq(b"abd", b"abc") && !ct_eq(b"ab", b"abc") && !ct_eq(b"abcd", b"abc"));
        let ctx = Ctx { cfg: parse_config(BASE).unwrap(), verify_lock: Mutex::new(()) };
        assert!(authorized(&ctx, Some("Bearer tok")));
        assert!(!authorized(&ctx, Some("Bearer nope")) && !authorized(&ctx, Some("tok")) && !authorized(&ctx, None));
    }

    #[test]
    fn plan_extra_args_allowlist() {
        let v = |a: &[&str]| check_extra(&a.iter().map(|s| s.to_string()).collect::<Vec<_>>());
        assert!(v(&["--batch-size", "3", "--allow-unknown-versions"]).is_ok());
        assert!(v(&["--out", "/etc/x"]).is_err());
        assert!(v(&["--findings"]).is_err());
        assert!(v(&["--findings", "--out"]).is_err());
        assert!(v(&["stray"]).is_err());
    }

    fn http(addr: std::net::SocketAddr, req: &str) -> String {
        let mut c = TcpStream::connect(addr).unwrap();
        write!(c, "{req}\r\nHost: x\r\nConnection: close\r\nContent-Length: 0\r\n\r\n").unwrap();
        let mut o = String::new();
        c.read_to_string(&mut o).unwrap();
        o
    }

    #[test]
    fn scheduled_run_dashboard_and_auth() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = std::env::temp_dir().join(format!("cagctl-{}-{}", std::process::id(), ts()));
        std::fs::create_dir_all(&tmp).unwrap();
        let bin = tmp.join("fake-cagility");
        std::fs::write(&bin, r#"#!/bin/sh
while [ $# -gt 0 ]; do [ "$1" = --out ] && out="$2"; shift; done
echo '{"id":"o1","target":{"host":"a.example","port":443},"probeMode":"pq-offered","negotiatedGroup":{"name":"X25519MLKEM768"},"outcome":"negotiated-hybrid"}' > "$out/observations.jsonl"
echo '[{"id":"f1","observationId":"o1","policyId":"p","ruleId":"r1","status":"fail","severity":"high","reason":"<b>x</b>"}]' > "$out/findings.json"
"#).unwrap();
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        let cfg = parse_config(&format!(
            "data_dir = \"{0}/data\"\ntargets = \"{0}/t.yaml\"\ntoken = \"tok\"\ncagility_bin = \"{1}\"\n",
            tmp.display(), bin.display())).unwrap();
        let ctx = Arc::new(Ctx { cfg, verify_lock: Mutex::new(()) });
        assert_eq!(run_verify(&ctx).unwrap()["ok"], true); // what the scheduler does at startup
        let server = Arc::new(Server::http("127.0.0.1:0").unwrap());
        let addr = server.server_addr().to_ip().unwrap();
        std::thread::spawn({ let c = ctx.clone(); move || serve(c, server) });

        let idx = http(addr, "GET / HTTP/1.1");
        assert!(idx.contains("a.example:443") && idx.contains("negotiated-hybrid") && idx.contains("X25519MLKEM768"), "{idx}");
        assert!(idx.contains("<td>fail</td>") && idx.contains("<td>high</td>"));
        let api = http(addr, "GET /api/latest HTTP/1.1");
        let j: Value = serde_json::from_str(api.split("\r\n\r\n").nth(1).unwrap()).unwrap();
        assert_eq!(j["observations"][0]["target"]["host"], "a.example");
        assert_eq!(j["findings"][0]["ruleId"], "r1");
        assert_eq!(j["run"]["exit_code"], 0);
        assert!(http(addr, "GET /findings HTTP/1.1").contains("&lt;b&gt;x&lt;/b&gt;"));
        assert!(http(addr, "POST /api/verify HTTP/1.1").starts_with("HTTP/1.1 401"));
        assert!(http(addr, "POST /api/verify HTTP/1.1\r\nAuthorization: Bearer wrong").starts_with("HTTP/1.1 401"));
        assert!(http(addr, "POST /api/verify HTTP/1.1\r\nAuthorization: Bearer tok").starts_with("HTTP/1.1 200"));
        assert_eq!(run_names(&ctx).len(), 2);
        let bad = http(addr, "POST /api/apply HTTP/1.1\r\nAuthorization: Bearer tok");
        assert!(bad.starts_with("HTTP/1.1 400"), "{bad}");
        std::fs::remove_dir_all(&tmp).ok();
    }
}
