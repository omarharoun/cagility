#![allow(dead_code)]
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::time::Duration;

const CERTS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../tests/certs");

/// Echo upstream + proxy on ephemeral ports, policy in a temp file. Returns (proxy addr, policy file).
/// Env vars are process-wide, so each test binary (file) runs exactly one setup.
pub fn start(profile: &str) -> (SocketAddr, PathBuf) {
    let echo = TcpListener::bind("127.0.0.1:0").unwrap();
    let up = echo.local_addr().unwrap().to_string();
    std::thread::spawn(move || {
        for s in echo.incoming() {
            std::thread::spawn(move || {
                let s = s.unwrap();
                let _ = std::io::copy(&mut &s, &mut &s);
            });
        }
    });
    let policy = std::env::temp_dir().join(format!("cagility-proxy-test-{}.toml", std::process::id()));
    std::fs::write(&policy, format!("profile = \"{profile}\"\n")).unwrap();
    unsafe {
        std::env::set_var("CAGILITY_POLICY", &policy);
        std::env::remove_var("CAGILITY_PROFILE");
    }
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    std::thread::spawn(move || {
        cagility_proxy::serve(l, &up, format!("{CERTS}/server.pem").as_ref(), format!("{CERTS}/server.key").as_ref(), Duration::from_millis(50)).unwrap()
    });
    (addr, policy)
}

/// One echo round trip with a hybrid-offering client; returns the negotiated conn_info.
pub fn roundtrip(addr: SocketAddr) -> String {
    let mut p = cagility::Policy::named("hybrid").unwrap();
    p.ca_file = Some(format!("{CERTS}/ca.pem"));
    let sock = TcpStream::connect(addr).unwrap();
    sock.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let mut s = cagility::connect(p.client_config().unwrap(), "localhost", sock).unwrap();
    s.write_all(b"hello proxy").unwrap();
    let mut got = [0u8; 11];
    s.read_exact(&mut got).unwrap();
    assert_eq!(&got, b"hello proxy");
    cagility::conn_info(&s.conn)
}
