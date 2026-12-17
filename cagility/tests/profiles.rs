use std::io::{Read, Write};
use std::os::unix::net::UnixStream;

use cagility::{Policy, accept, conn_info, connect};

const CERTS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../tests/certs");

fn policy(name: &str) -> Policy {
    let mut p = Policy::named(name).unwrap();
    p.ca_file = Some(format!("{CERTS}/ca.pem"));
    p
}

/// Handshake client profile vs server profile; returns the client's view or the error.
fn handshake(client: &str, server: &str) -> Result<String, String> {
    let (a, b) = UnixStream::pair().unwrap();
    let scfg = policy(server).server_config(format!("{CERTS}/server.pem"), format!("{CERTS}/server.key")).unwrap();
    let srv = std::thread::spawn(move || {
        let mut s = accept(scfg, a).map_err(|e| e.to_string())?;
        let mut buf = [0u8; 4];
        s.read_exact(&mut buf).map_err(|e| e.to_string())?;
        s.write_all(&buf).map_err(|e| e.to_string())
    });
    let r = (|| {
        let mut c = connect(policy(client).client_config().unwrap(), "localhost", b).map_err(|e| e.to_string())?;
        c.write_all(b"ping").map_err(|e| e.to_string())?;
        let mut buf = [0u8; 4];
        c.read_exact(&mut buf).map_err(|e| e.to_string())?;
        assert_eq!(&buf, b"ping");
        Ok(conn_info(&c.conn))
    })();
    let _ = srv.join();
    r
}

#[test]
fn each_profile_negotiates_its_strongest_group() {
    for (profile, want) in [
        // rustls servers rank PQ groups first, then P-384 above X25519/P-256 (rustls 0.23.49).
        ("classic", "TLSv1_3 secp384r1 "),
        ("hybrid", "TLSv1_3 X25519MLKEM768 "),
        ("hybrid-strict", "TLSv1_3 X25519MLKEM768 "),
        ("pq-only", "TLSv1_3 MLKEM768 "),
    ] {
        let info = handshake(profile, profile).unwrap();
        assert!(info.starts_with(want), "{profile}: {info}");
    }
}

#[test]
fn hybrid_falls_back_to_classic_peer() {
    assert!(handshake("hybrid", "classic").unwrap().starts_with("TLSv1_3 X25519 "));
}

#[test]
fn classic_and_pq_only_refuse_each_other() {
    assert!(handshake("classic", "pq-only").is_err());
    assert!(handshake("pq-only", "classic").is_err());
}

#[test]
fn unknown_profile_is_an_error() {
    assert!(Policy::named("weak").is_err());
}

#[test]
fn load_reads_file_and_env_override() {
    let dir = std::env::temp_dir().join(format!("cagility-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("policy.toml");
    std::fs::write(&file, "profile = \"pq-only\"\n").unwrap();
    // SAFETY: the only test in this binary that touches the environment.
    unsafe { std::env::set_var("CAGILITY_POLICY", &file) };
    assert_eq!(Policy::load().unwrap().profile, "pq-only");
    unsafe { std::env::set_var("CAGILITY_PROFILE", "classic") };
    assert_eq!(Policy::load().unwrap().profile, "classic");
    unsafe { std::env::remove_var("CAGILITY_PROFILE") };
    std::fs::write(&file, "profile = \"hybrid\"\ntypo = 1\n").unwrap();
    assert!(Policy::load().is_err(), "unknown keys must be rejected");
    unsafe { std::env::set_var("CAGILITY_POLICY", dir.join("missing.toml")) };
    assert!(Policy::load().is_err(), "an explicitly named file must exist");
    unsafe { std::env::remove_var("CAGILITY_POLICY") };
}
