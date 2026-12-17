//! Port of internal/probe: one TLS 1.3 handshake per (target, mode), built on cagility::connect.
use crate::groups;
use crate::model::*;
use chrono::{DateTime, Utc};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::aws_lc_rs::kx_group;
use rustls::crypto::{CryptoProvider, SupportedKxGroup};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{AlertDescription, ClientConfig, DigitallySignedStruct, SignatureScheme};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::{Duration, Instant};

pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Clone)]
pub struct Options {
    pub timeout: Duration,
    pub probe_version: String,
    pub id_bucket_secs: i64,
    pub now: fn() -> DateTime<Utc>,
    /// Test hook: rewrite the negotiated codepoint (0 = none reported).
    pub curve_id_hook: Option<fn(u16) -> u16>,
}

impl Default for Options {
    fn default() -> Self {
        Options {
            timeout: DEFAULT_TIMEOUT,
            probe_version: crate::cli::version::probe_version(),
            id_bucket_secs: DEFAULT_ID_BUCKET_SECS,
            now: Utc::now,
            curve_id_hook: None,
        }
    }
}

pub fn groups_for_mode(mode: ProbeMode) -> Vec<&'static dyn SupportedKxGroup> {
    match mode {
        ProbeMode::PqOffered => vec![kx_group::X25519MLKEM768, kx_group::X25519, kx_group::SECP256R1],
        ProbeMode::PqOnly => vec![kx_group::X25519MLKEM768],
        ProbeMode::ClassicalOnly => vec![kx_group::X25519, kx_group::SECP256R1],
    }
}

/// The probe checks key-exchange posture only; it does not verify the server's identity.
#[derive(Debug)]
struct AcceptAnyCert(Arc<CryptoProvider>);

impl ServerCertVerifier for AcceptAnyCert {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        m: &[u8],
        c: &CertificateDer<'_>,
        d: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(m, c, d, &self.0.signature_verification_algorithms)
    }
    fn verify_tls13_signature(
        &self,
        m: &[u8],
        c: &CertificateDer<'_>,
        d: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(m, c, d, &self.0.signature_verification_algorithms)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

pub fn client_config(groups: Vec<&'static dyn SupportedKxGroup>) -> Arc<ClientConfig> {
    // Go's client offers AES-128-GCM first; keep its order so servers pick the same suite.
    let mut p = (*cagility::provider_with_groups(groups)).clone();
    p.cipher_suites.sort_by_key(|cs| match cs.suite() {
        rustls::CipherSuite::TLS13_AES_128_GCM_SHA256 => 0,
        rustls::CipherSuite::TLS13_AES_256_GCM_SHA384 => 1,
        rustls::CipherSuite::TLS13_CHACHA20_POLY1305_SHA256 => 2,
        _ => 3,
    });
    let provider = Arc::new(p);
    let mut cfg = ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3 supported")
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAnyCert(provider)))
        .with_no_client_auth();
    cfg.resumption = rustls::client::Resumption::disabled();
    Arc::new(cfg)
}

fn sanitize_error(msg: &str) -> String {
    let m = msg.replace(['\r', '\n'], " ");
    let m = m.trim();
    if m.len() > 512 {
        let mut cut = 509;
        while !m.is_char_boundary(cut) {
            cut -= 1;
        }
        return format!("{}...", &m[..cut]);
    }
    m.to_string()
}

fn dial(addr: &str, timeout: Duration) -> std::io::Result<TcpStream> {
    let deadline = Instant::now() + timeout;
    let mut last = std::io::Error::other(format!("dial tcp {addr}: no addresses"));
    for sa in addr.to_socket_addrs()? {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            break;
        }
        match TcpStream::connect_timeout(&sa, left) {
            Ok(s) => return Ok(s),
            Err(e) => last = e,
        }
    }
    Err(last)
}

pub fn run(target: &Target, mode: ProbeMode, opts: &Options) -> Result<Observation, String> {
    run_with_groups(target, mode, groups_for_mode(mode), opts)
}

pub fn run_with_groups(
    target: &Target,
    mode: ProbeMode,
    kx: Vec<&'static dyn SupportedKxGroup>,
    opts: &Options,
) -> Result<Observation, String> {
    if target.host.trim().is_empty() {
        return Err("target host is required".into());
    }
    if target.port <= 0 || target.port > 65535 {
        return Err(format!("target port {} out of valid range 1-65535", target.port));
    }
    let observed_at = (opts.now)();
    let mut obs = Observation {
        id: compute_observation_id(target, mode, observed_at, opts.id_bucket_secs),
        target: target.clone(),
        probe_mode: mode,
        tls_version: String::new(),
        negotiated_group: None,
        cipher_suite: String::new(),
        cert_algorithm: String::new(),
        outcome: Outcome::Unknown,
        flags: Vec::new(),
        observed_at,
        probe_version: opts.probe_version.clone(),
        error: String::new(),
    };
    let sock = match dial(&target.address(), opts.timeout) {
        Ok(s) => s,
        Err(e) => {
            obs.outcome = Outcome::Unreachable;
            obs.error = sanitize_error(&format!("dial tcp {}: connect: {}", target.address(), crate::cli::io_err(&e)));
            return Ok(obs);
        }
    };
    let _ = sock.set_read_timeout(Some(opts.timeout));
    let _ = sock.set_write_timeout(Some(opts.timeout));
    // rustls sends no SNI for an IP-address server name, matching Go's empty ServerName.
    let sni = target.effective_sni();
    let name = if sni.is_empty() { target.host.clone() } else { sni };
    let stream = match cagility::connect(client_config(kx), &name, sock) {
        Ok(s) => s,
        Err(e) => {
            classify_handshake_error(&mut obs, &*e);
            return Ok(obs);
        }
    };
    let conn = &stream.conn;
    obs.tls_version = match conn.protocol_version() {
        Some(rustls::ProtocolVersion::TLSv1_3) => "1.3".into(),
        Some(rustls::ProtocolVersion::TLSv1_2) => "1.2".into(),
        Some(v) => format!("0x{:04X}", u16::from(v)),
        None => String::new(),
    };
    if let Some(cs) = conn.negotiated_cipher_suite() {
        obs.cipher_suite = cipher_suite_name(cs.suite());
    }
    if let Some(cert) = conn.peer_certificates().and_then(|c| c.first()) {
        obs.cert_algorithm = format_cert_algorithm(cert.as_ref());
    }
    let mut curve: u16 = conn.negotiated_key_exchange_group().map(|g| u16::from(g.name())).unwrap_or(0);
    if let Some(hook) = opts.curve_id_hook {
        curve = hook(curve);
    }
    if curve == 0 {
        obs.outcome = Outcome::Unknown;
        obs.error = "TLS stack did not report a key-exchange group (CurveID=0)".into();
        return Ok(obs);
    }
    let (grp, known) = groups::lookup(curve);
    obs.negotiated_group = Some(NegotiatedGroup { name: grp.name.clone(), codepoint: grp.hex.clone() });
    if !known {
        obs.outcome = Outcome::Unknown;
        obs.error = format!("unrecognized key-exchange group codepoint {}", grp.hex);
        return Ok(obs);
    }
    obs.outcome = if grp.hybrid { Outcome::NegotiatedHybrid } else { Outcome::NegotiatedClassical };
    Ok(obs)
}

fn find_rustls_error<'a>(e: &'a (dyn std::error::Error + 'static)) -> Option<&'a rustls::Error> {
    let mut cur: Option<&(dyn std::error::Error + 'static)> = Some(e);
    while let Some(err) = cur {
        if let Some(r) = err.downcast_ref::<rustls::Error>() {
            return Some(r);
        }
        if let Some(io) = err.downcast_ref::<std::io::Error>() {
            if let Some(inner) = io.get_ref() {
                if let Some(r) = inner.downcast_ref::<rustls::Error>() {
                    return Some(r);
                }
            }
        }
        cur = err.source();
    }
    None
}

/// Go crypto/tls wording for received alerts ("remote error: tls: handshake failure").
fn go_alert_text(a: AlertDescription) -> String {
    let fixed = match a {
        AlertDescription::ProtocolVersion => "protocol version not supported",
        AlertDescription::DecodeError => "error decoding message",
        AlertDescription::DecryptError => "error decrypting message",
        AlertDescription::BadRecordMac => "bad record MAC",
        AlertDescription::InsufficientSecurity => "insufficient security level",
        _ => "",
    };
    if !fixed.is_empty() {
        return fixed.into();
    }
    let mut out = String::new();
    for (i, c) in format!("{a:?}").chars().enumerate() {
        if c.is_uppercase() && i > 0 {
            out.push(' ');
        }
        out.extend(c.to_lowercase());
    }
    out
}

fn classify_handshake_error(obs: &mut Observation, err: &(dyn std::error::Error + 'static)) {
    let rerr = find_rustls_error(err);
    obs.error = match rerr {
        Some(rustls::Error::AlertReceived(a)) => format!("remote error: tls: {}", go_alert_text(*a)),
        Some(e) => sanitize_error(&format!("tls: {e}")),
        None => sanitize_error(&crate::cli::io_err_dyn(err)),
    };
    // Go's tls.RecordHeaderError (peer is not speaking TLS) maps to an unknown outcome.
    if matches!(rerr, Some(rustls::Error::InvalidMessage(_))) {
        obs.outcome = Outcome::Unknown;
        return;
    }
    obs.outcome = Outcome::HandshakeFailed;
    let alert70 = matches!(rerr, Some(rustls::Error::AlertReceived(AlertDescription::ProtocolVersion)));
    let msg = obs.error.to_lowercase();
    if alert70
        || msg.contains("unsupported protocol version")
        || msg.contains("protocol version not supported")
        || msg.contains("protocol_version")
        || msg.contains("protocolversion")
    {
        obs.flags.push(FLAG_TLS13_NOT_SUPPORTED.into());
    }
}

fn cipher_suite_name(cs: rustls::CipherSuite) -> String {
    // rustls names TLS 1.3 suites TLS13_*; Go (and IANA) use TLS_*.
    let raw = format!("{cs:?}");
    match raw.strip_prefix("TLS13_") {
        Some(rest) => format!("TLS_{rest}"),
        None => raw,
    }
}

pub fn format_cert_algorithm(der: &[u8]) -> String {
    use x509_parser::prelude::*;
    let Ok((_, cert)) = X509Certificate::from_der(der) else {
        return String::new();
    };
    let key = match cert.public_key().parsed() {
        Ok(x509_parser::public_key::PublicKey::RSA(rsa)) => format!("RSA-{}", rsa.key_size()),
        Ok(x509_parser::public_key::PublicKey::EC(ec)) => match ec.key_size() {
            0 => "ECDSA".to_string(),
            n => format!("ECDSA-P{n}"),
        },
        _ => match cert.public_key().algorithm.algorithm.to_id_string().as_str() {
            "1.3.101.112" => "Ed25519".to_string(),
            _ => "unknown".to_string(),
        },
    };
    let sig = match cert.signature_algorithm.algorithm.to_id_string().as_str() {
        "1.2.840.10045.4.3.2" => "ECDSA-SHA256",
        "1.2.840.10045.4.3.3" => "ECDSA-SHA384",
        "1.2.840.10045.4.3.4" => "ECDSA-SHA512",
        "1.2.840.10045.4.1" => "ECDSA-SHA1",
        "1.2.840.113549.1.1.11" => "SHA256-RSA",
        "1.2.840.113549.1.1.12" => "SHA384-RSA",
        "1.2.840.113549.1.1.13" => "SHA512-RSA",
        "1.2.840.113549.1.1.5" => "SHA1-RSA",
        "1.2.840.113549.1.1.4" => "MD5-RSA",
        "1.2.840.113549.1.1.10" => pss_name(&cert),
        "1.3.101.112" => "Ed25519",
        _ => "0",
    };
    format!("{key} / {sig}")
}

fn pss_name(cert: &x509_parser::certificate::X509Certificate<'_>) -> &'static str {
    use x509_parser::signature_algorithm::SignatureAlgorithm;
    match SignatureAlgorithm::try_from(&cert.signature_algorithm) {
        Ok(SignatureAlgorithm::RSASSA_PSS(p)) => match p.hash_algorithm_oid().to_id_string().as_str() {
            "2.16.840.1.101.3.4.2.2" => "SHA384-RSAPSS",
            "2.16.840.1.101.3.4.2.3" => "SHA512-RSAPSS",
            _ => "SHA256-RSAPSS",
        },
        _ => "SHA256-RSAPSS",
    }
}

/// Port of probe.ApplyCrossModeFlags.
pub fn apply_cross_mode_flags(obs: Vec<Observation>) -> Vec<Observation> {
    let ok: std::collections::HashSet<String> = obs
        .iter()
        .filter(|o| {
            o.probe_mode == ProbeMode::ClassicalOnly
                && matches!(o.outcome, Outcome::NegotiatedClassical | Outcome::NegotiatedHybrid)
        })
        .map(|o| o.target.canonical_key())
        .collect();
    obs.into_iter()
        .map(|mut o| {
            if o.probe_mode == ProbeMode::PqOffered
                && o.outcome == Outcome::HandshakeFailed
                && ok.contains(&o.target.canonical_key())
                && !o.flags.iter().any(|f| f == FLAG_POSSIBLE_CLIENTHELLO_SIZE_ISSUE)
            {
                o.flags.push(FLAG_POSSIBLE_CLIENTHELLO_SIZE_ISSUE.into());
            }
            o
        })
        .collect()
}
