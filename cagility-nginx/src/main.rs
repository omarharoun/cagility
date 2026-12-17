//! cagility-nginx: move nginx from OpenSSL to rustls (rustls-openssl-compat) under the
//! shared cagility policy.


use std::collections::BTreeMap;
use std::io::Write;
use std::path::Path;
use std::process::ExitCode;
use std::time::Duration;

use cagility_nginx::rules::{self, Verdict};
use cagility_nginx::{conf, label};

const USAGE: &str = "usage:
  cagility-nginx check <nginx.conf>     report TLS directives and whether rustls-libssl supports them
  cagility-nginx rewrite <nginx.conf>   print the changed config files, aligned with the cagility policy
  cagility-nginx probe <host:port> [--sni NAME]   handshake under the cagility policy, print what was negotiated
  cagility-nginx steps                  install / enable / roll back rustls-libssl for nginx
Exit status: 0 ok, 1 something blocks migration or the probe failed, 2 usage or config error.";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let r = match args.iter().map(String::as_str).collect::<Vec<_>>().as_slice() {
        ["check", conf] => check(Path::new(conf)),
        ["rewrite", conf] => rewrite(Path::new(conf)),
        ["probe", addr] => probe(addr, None),
        ["probe", addr, "--sni", sni] => probe(addr, Some(sni)),
        ["steps"] => {
            print!("{}", STEPS);
            Ok(true)
        }
        _ => Err(USAGE.into()),
    };
    match r {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::from(1),
        Err(e) => {
            eprintln!("{e}");
            ExitCode::from(2)
        }
    }
}

/// Ok(true) when nothing blocks migration.
fn check(path: &Path) -> Result<bool, String> {
    let ds = conf::load(path)?;
    let findings = rules::check(&ds);
    let mut counts = BTreeMap::new();
    for f in &findings {
        println!("{:<10} {}:{}  {} {}  — {}", label(f.verdict), f.d.file.display(), f.d.line, f.d.name, f.d.args.join(" "), f.why);
        *counts.entry(f.verdict).or_insert(0) += 1;
    }
    if findings.is_empty() {
        println!("no TLS directives found");
    }
    let n = |v| counts.get(&v).copied().unwrap_or(0);
    println!(
        "\n{} ok, {} changes behaviour, {} unverified, {} block migration",
        n(Verdict::Ok),
        n(Verdict::Changes),
        n(Verdict::Unverified),
        n(Verdict::Blocks)
    );
    Ok(n(Verdict::Blocks) == 0)
}

fn rewrite(path: &Path) -> Result<bool, String> {
    let policy = cagility::Policy::load().map_err(|e| e.to_string())?;
    let r = cagility_nginx::rewrite(path, &policy)?;
    let mut out = std::io::stdout().lock();
    for (file, text) in &r.files {
        write!(out, "# ==> {} <==\n{text}", file.display()).map_err(|e| e.to_string())?;
    }
    if r.files.is_empty() {
        eprintln!("nothing to change");
    }
    if !r.blockers.is_empty() {
        eprintln!("some directives block migration; they are marked but left in place");
    }
    Ok(r.blockers.is_empty())
}

fn probe(addr: &str, sni: Option<&str>) -> Result<bool, String> {
    let policy = cagility::Policy::load().map_err(|e| e.to_string())?;
    let host = sni.unwrap_or_else(|| addr.rsplit_once(':').map_or(addr, |(h, _)| h).trim_matches(['[', ']']));
    let sock = std::net::TcpStream::connect(addr).map_err(|e| format!("{addr}: {e}"))?;
    sock.set_read_timeout(Some(Duration::from_secs(10))).map_err(|e| e.to_string())?;
    sock.set_write_timeout(Some(Duration::from_secs(10))).map_err(|e| e.to_string())?;
    println!("policy {}", policy.describe());
    let cfg = policy.client_config().map_err(|e| e.to_string())?;
    match cagility::connect(cfg, host, sock) {
        Ok(s) => {
            let info = cagility::conn_info(&s.conn);
            let pq = info.contains("MLKEM");
            println!("{addr} {info}{}", if pq { "  (post-quantum)" } else { "  (classical key exchange)" });
            Ok(true)
        }
        Err(e) => {
            println!("{addr} handshake failed under profile {:?}: {e}", policy.profile);
            Ok(false)
        }
    }
}

const STEPS: &str = r#"rustls-libssl (rustls-openssl-compat) for nginx — experimental upstream.
Supported: x86_64 Ubuntu 22.04 / 24.04 and Fedora 40, nginx from the distro.

1. Check the config; fix everything marked BLOCKS:
     cagility-nginx check /etc/nginx/nginx.conf
     cagility-nginx rewrite /etc/nginx/nginx.conf > /tmp/nginx-rustls.txt   # review, then apply by hand
2. Install (download from https://github.com/rustls/rustls-openssl-compat/releases/latest):
     Debian/Ubuntu: sudo dpkg -i rustls-libssl_amd64.deb
     Fedora/RHEL:   sudo yum localinstall -y rustls-libssl.x86_64.rpm
3. Enable for nginx (installs a systemd drop-in in /etc/systemd/system/nginx.service.d/):
     sudo rustls-libssl-nginx enable
     sudo systemctl daemon-reload
     sudo service nginx restart && systemctl status nginx
   (a plain `nginx -t` from a shell still loads OpenSSL; the drop-in only applies to the service)
4. Verify the key exchange from a client:
     cagility-nginx probe your.host:443
5. Roll back:
     sudo rustls-libssl-nginx disable
     sudo systemctl daemon-reload
     sudo service nginx restart
"#;
