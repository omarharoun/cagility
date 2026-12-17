//! Port of internal/selftest: probe a local X25519MLKEM768-only server.
use crate::model::*;
use crate::probe;
use rustls::crypto::aws_lc_rs::kx_group;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use std::net::TcpListener;
use std::sync::Arc;

pub fn run(opts: &probe::Options) -> Result<(), String> {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
        .map_err(|e| format!("self-test certificate setup: {e}"))?;
    let cert = rcgen::CertificateParams::new(vec!["localhost".to_string()])
        .and_then(|p| p.self_signed(&key))
        .map_err(|e| format!("self-test certificate setup: {e}"))?;
    let cfg = rustls::ServerConfig::builder_with_provider(cagility::provider_with_groups(vec![kx_group::X25519MLKEM768]))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .and_then(|b| {
            b.with_no_client_auth().with_single_cert(
                vec![CertificateDer::from(cert.der().to_vec())],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
            )
        })
        .map_err(|e| format!("self-test server startup: {e}"))?;
    let cfg = Arc::new(cfg);
    let listener = TcpListener::bind("127.0.0.1:0").map_err(|e| format!("self-test server startup: {e}"))?;
    let port = listener.local_addr().map_err(|e| format!("self-test server startup: {e}"))?.port();
    let server = std::thread::spawn(move || {
        if let Ok((sock, _)) = listener.accept() {
            let _ = sock.set_read_timeout(Some(probe::DEFAULT_TIMEOUT));
            let _ = cagility::accept(cfg, sock);
        }
    });
    let target = Target { host: "127.0.0.1".into(), port: port as i64, sni: "localhost".into(), ..Default::default() };
    let obs = probe::run(&target, ProbeMode::PqOffered, opts).map_err(|e| format!("self-test probe failed: {e}"))?;
    let _ = server.join();
    if obs.outcome != Outcome::NegotiatedHybrid {
        return Err(format!(
            "self-test failed: expected outcome {}, got {} ({})",
            Outcome::NegotiatedHybrid.as_str(),
            obs.outcome.as_str(),
            obs.error
        ));
    }
    let Some(g) = obs.negotiated_group else {
        return Err("self-test failed: negotiated group is nil".into());
    };
    let want = crate::groups::format_hex(4588);
    if g.codepoint != want {
        return Err(format!(
            "self-test failed: expected group X25519MLKEM768 ({want}), got {} ({})",
            g.name, g.codepoint
        ));
    }
    Ok(())
}
