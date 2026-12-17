use std::process::Command;

const ROOT: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/..");

fn run(args: &[&str], profile: Option<&str>) -> (i32, String) {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_cagility-nginx"));
    cmd.args(args).env("CAGILITY_POLICY", format!("{ROOT}/tests/policy.toml")).env_remove("CAGILITY_PROFILE");
    if let Some(p) = profile {
        cmd.env("CAGILITY_PROFILE", p);
    }
    let out = cmd.output().unwrap();
    (out.status.code().unwrap(), String::from_utf8_lossy(&out.stdout).into_owned())
}

#[test]
fn check_reports_blockers_across_includes() {
    let (code, out) = run(&["check", &format!("{ROOT}/tests/nginx/nginx.conf")], None);
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("BLOCKS") && out.contains("site.conf:7  ssl_stapling on"), "{out}");
    assert!(out.contains("2 block migration"), "{out}");

    let (code, out) = run(&["check", &format!("{ROOT}/tests/nginx/conf.d/clean.conf")], None);
    assert_eq!(code, 0, "{out}");
}

#[test]
fn rewrite_follows_policy_and_keeps_blockers() {
    let (code, out) = run(&["rewrite", &format!("{ROOT}/tests/nginx/nginx.conf")], Some("hybrid-strict"));
    assert_eq!(code, 1);
    assert!(out.contains("    ssl_protocols TLSv1.3;\n    # ssl_protocols TLSv1 TLSv1.1 TLSv1.2;"), "{out}");
    assert!(out.contains("# ssl_prefer_server_ciphers on;"), "{out}");
    // Blockers stay active; a line with two directives is annotated, not cut.
    assert!(out.contains("\n    ssl_stapling on;"), "{out}");
    assert!(out.contains("\n    ssl_dhparam /etc/ssl/dh.pem; ssl_ecdh_curve X25519:prime256v1;"), "{out}");
}

#[test]
fn missing_config_is_a_usage_error() {
    assert_eq!(run(&["check", "/nonexistent/nginx.conf"], None).0, 2);
    assert_eq!(run(&["bogus"], None).0, 2);
}

#[test]
fn probe_reports_negotiated_group() {
    let ln = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = ln.local_addr().unwrap().to_string();
    let srv = std::thread::spawn(move || {
        let cfg = cagility::Policy::named("hybrid")
            .unwrap()
            .server_config(format!("{ROOT}/tests/certs/server.pem"), format!("{ROOT}/tests/certs/server.key"))
            .unwrap();
        for _ in 0..2 {
            let (sock, _) = ln.accept().unwrap();
            let _ = cagility::accept(cfg.clone(), sock);
        }
    });
    let (code, out) = run(&["probe", &addr, "--sni", "localhost"], None);
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("TLSv1_3 X25519MLKEM768") && out.contains("(post-quantum)"), "{out}");

    // A classic-only client cannot fake PQ: it reports what was really negotiated.
    let (code, out) = run(&["probe", &addr, "--sni", "localhost"], Some("classic"));
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("(classical key exchange)"), "{out}");
    srv.join().unwrap();
}
