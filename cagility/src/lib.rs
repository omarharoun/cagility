//! Cagility: one shared TLS / post-quantum policy on top of rustls.
//!
//! Every service calls [`Policy::load`]; changing `profile` in the policy file (or
//! `CAGILITY_PROFILE`) switches all of them.

use std::path::Path;
use std::sync::Arc;

use rustls::crypto::aws_lc_rs::{self as aws, kx_group};
use rustls::crypto::{CryptoProvider, SupportedKxGroup};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::{ClientConfig, RootCertStore, ServerConfig, SupportedProtocolVersion};

mod ffi;

pub const DEFAULT_POLICY_PATH: &str = "/etc/cagility/policy.toml";
pub const DEFAULT_PROFILE: &str = "hybrid";
pub const PROFILES: [&str; 4] = ["classic", "hybrid", "hybrid-strict", "pq-only"];

pub type Error = Box<dyn std::error::Error + Send + Sync>;

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyFile {
    profile: String,
    ca_file: Option<String>,
}

#[derive(Clone, Debug)]
pub struct Policy {
    pub profile: String,
    pub ca_file: Option<String>,
    groups: Vec<&'static dyn SupportedKxGroup>,
    tls12: bool,
}

impl Policy {
    /// Policy file from `CAGILITY_POLICY` (default `/etc/cagility/policy.toml`, missing = default
    /// profile), with `CAGILITY_PROFILE` overriding its `profile`.
    pub fn load() -> Result<Policy, Error> {
        let explicit = std::env::var("CAGILITY_POLICY").ok();
        let path = explicit.clone().unwrap_or_else(|| DEFAULT_POLICY_PATH.into());
        let file = match std::fs::read_to_string(&path) {
            Ok(text) => Some(toml::from_str::<PolicyFile>(&text).map_err(|e| format!("{path}: {e}"))?),
            // A path the operator named must exist; only the default path may be absent.
            Err(e) if e.kind() == std::io::ErrorKind::NotFound && explicit.is_none() => None,
            Err(e) => return Err(format!("{path}: {e}").into()),
        };
        let profile = std::env::var("CAGILITY_PROFILE")
            .ok()
            .or_else(|| file.as_ref().map(|f| f.profile.clone()))
            .unwrap_or_else(|| DEFAULT_PROFILE.into());
        let mut policy = Policy::named(&profile)?;
        // A relative ca_file is relative to the policy file, not to the service's cwd.
        let dir = Path::new(&path).parent().unwrap_or(Path::new("."));
        policy.ca_file = file.and_then(|f| f.ca_file).map(|ca| dir.join(ca).to_string_lossy().into_owned());
        Ok(policy)
    }

    pub fn named(profile: &str) -> Result<Policy, Error> {
        use kx_group::{MLKEM768, SECP256R1, SECP256R1MLKEM768, SECP384R1, X25519, X25519MLKEM768};
        let (groups, tls12): (Vec<&'static dyn SupportedKxGroup>, bool) = match profile {
            "classic" => (vec![X25519, SECP256R1, SECP384R1], true),
            "hybrid" => (vec![X25519MLKEM768, SECP256R1MLKEM768, X25519, SECP256R1], true),
            "hybrid-strict" => (vec![X25519MLKEM768, SECP256R1MLKEM768], false),
            "pq-only" => (vec![MLKEM768], false),
            _ => return Err(format!("unknown profile {profile:?}, expected one of {PROFILES:?}").into()),
        };
        Ok(Policy { profile: profile.into(), ca_file: None, groups, tls12 })
    }

    /// IANA codepoints of the offered groups, in preference order.
    pub fn group_codepoints(&self) -> Vec<u16> {
        self.groups.iter().map(|g| u16::from(g.name())).collect()
    }

    pub fn group_names(&self) -> Vec<String> {
        self.groups.iter().map(|g| format!("{:?}", g.name())).collect()
    }

    /// nginx-style protocol names, e.g. `["TLSv1.2", "TLSv1.3"]`.
    pub fn protocol_names(&self) -> Vec<&'static str> {
        if self.tls12 { vec!["TLSv1.2", "TLSv1.3"] } else { vec!["TLSv1.3"] }
    }

    pub fn describe(&self) -> String {
        let q = |v: Vec<String>| v.iter().map(|s| format!("\"{s}\"")).collect::<Vec<_>>().join(",");
        format!(
            "{{\"profile\":\"{}\",\"groups\":[{}],\"versions\":[{}]}}",
            self.profile,
            q(self.group_names()),
            q(self.protocol_names().iter().map(|s| s.to_string()).collect())
        )
    }

    fn provider(&self) -> Arc<CryptoProvider> {
        provider_with_groups(self.groups.clone())
    }

    fn versions(&self) -> &'static [&'static SupportedProtocolVersion] {
        static TLS13_ONLY: [&SupportedProtocolVersion; 1] = [&rustls::version::TLS13];
        if self.tls12 { rustls::ALL_VERSIONS } else { &TLS13_ONLY }
    }

    pub fn client_config(&self) -> Result<Arc<ClientConfig>, Error> {
        let mut roots = RootCertStore::empty();
        match &self.ca_file {
            Some(path) => {
                for cert in CertificateDer::pem_file_iter(path).map_err(|e| format!("{path}: {e}"))? {
                    roots.add(cert.map_err(|e| format!("{path}: {e}"))?)?;
                }
            }
            None => roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned()),
        }
        let cfg = ClientConfig::builder_with_provider(self.provider())
            .with_protocol_versions(self.versions())?
            .with_root_certificates(roots)
            .with_no_client_auth();
        Ok(Arc::new(cfg))
    }

    pub fn server_config(&self, cert_pem: impl AsRef<Path>, key_pem: impl AsRef<Path>) -> Result<Arc<ServerConfig>, Error> {
        let (cert_pem, key_pem) = (cert_pem.as_ref(), key_pem.as_ref());
        let chain = CertificateDer::pem_file_iter(cert_pem)
            .and_then(|it| it.collect::<Result<Vec<_>, _>>())
            .map_err(|e| format!("{}: {e}", cert_pem.display()))?;
        let key = PrivateKeyDer::from_pem_file(key_pem).map_err(|e| format!("{}: {e}", key_pem.display()))?;
        let cfg = ServerConfig::builder_with_provider(self.provider())
            .with_protocol_versions(self.versions())?
            .with_no_client_auth()
            .with_single_cert(chain, key)?;
        Ok(Arc::new(cfg))
    }
}

/// "TLSv1_3 X25519MLKEM768 TLS13_AES_256_GCM_SHA384" for a finished handshake.
/// aws-lc-rs provider that offers exactly `groups`, in preference order.
pub fn provider_with_groups(groups: Vec<&'static dyn SupportedKxGroup>) -> Arc<CryptoProvider> {
    Arc::new(CryptoProvider { kx_groups: groups, ..aws::default_provider() })
}

pub fn conn_info(c: &rustls::CommonState) -> String {
    let s = |o: Option<String>| o.unwrap_or_else(|| "-".into());
    format!(
        "{} {} {}",
        s(c.protocol_version().map(|v| format!("{v:?}"))),
        s(c.negotiated_key_exchange_group().map(|g| format!("{:?}", g.name()))),
        s(c.negotiated_cipher_suite().map(|cs| format!("{:?}", cs.suite()))),
    )
}

/// Blocking TLS stream over any socket; used by the C ABI and by `cagility-nginx probe`.
pub type ClientStream<S> = rustls::StreamOwned<rustls::ClientConnection, S>;
pub type ServerStream<S> = rustls::StreamOwned<rustls::ServerConnection, S>;

pub fn connect<S: std::io::Read + std::io::Write>(cfg: Arc<ClientConfig>, server_name: &str, sock: S) -> Result<ClientStream<S>, Error> {
    let name = rustls::pki_types::ServerName::try_from(server_name.to_owned())?;
    let mut s = rustls::StreamOwned::new(rustls::ClientConnection::new(cfg, name)?, sock);
    while s.conn.is_handshaking() {
        s.conn.complete_io(&mut s.sock)?;
    }
    Ok(s)
}

pub fn accept<S: std::io::Read + std::io::Write>(cfg: Arc<ServerConfig>, sock: S) -> Result<ServerStream<S>, Error> {
    let mut s = rustls::StreamOwned::new(rustls::ServerConnection::new(cfg)?, sock);
    while s.conn.is_handshaking() {
        s.conn.complete_io(&mut s.sock)?;
    }
    Ok(s)
}
