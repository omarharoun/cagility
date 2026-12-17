//! What rustls-openssl-compat (rustls-libssl v0.2.3) does with each nginx TLS directive.
//! Source: its MATRIX.md and release notes. "Unverified" = not covered there; test it.

use crate::conf::Directive;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Verdict {
    Ok,
    /// Accepted, but rustls behaves differently (setting ignored or narrowed).
    Changes,
    /// Not covered by rustls-libssl's docs: test before relying on it.
    Unverified,
    /// Stubbed or missing in rustls-libssl: migrating would break this.
    Blocks,
}

pub struct Finding<'a> {
    pub d: &'a Directive,
    pub verdict: Verdict,
    pub why: String,
}

const OLD_PROTOCOLS: [&str; 4] = ["SSLv2", "SSLv3", "TLSv1", "TLSv1.1"];
const CONF_COMMANDS: [&str; 5] = ["VerifyMode", "Certificate", "PrivateKey", "VerifyCAPath", "VerifyCADir"];

/// `None` for directives that have nothing to do with TLS.
pub fn judge(d: &Directive) -> Option<(Verdict, String)> {
    use Verdict::*;
    let arg = |i: usize| d.args.get(i).map(String::as_str).unwrap_or("");
    let on = arg(0) == "on";
    let r = |v, why: &str| Some((v, why.to_string()));
    match d.name.as_str() {
        "ssl_certificate" | "ssl_certificate_key" if arg(0).starts_with("data:") || arg(0).starts_with("engine:") => {
            r(Blocks, "data:/engine: keys need OpenSSL-specific loading")
        }
        "ssl" | "ssl_certificate" | "ssl_certificate_key" | "ssl_session_cache" | "ssl_session_timeout"
        | "ssl_session_tickets" | "ssl_buffer_size" | "ssl_handshake_timeout" => r(Ok, "supported"),
        "ssl_protocols" => {
            let old: Vec<_> = d.args.iter().filter(|a| OLD_PROTOCOLS.contains(&a.as_str())).cloned().collect();
            if old.len() == d.args.len() {
                r(Blocks, "only pre-TLS1.2 protocols; rustls has TLS1.2 and TLS1.3 only")
            } else if !old.is_empty() {
                Some((Changes, format!("{} will no longer be offered", old.join(" "))))
            } else {
                r(Ok, "supported")
            }
        }
        "ssl_ciphers" => r(Changes, "accepted, but rustls uses its own fixed AEAD-only suite list"),
        "ssl_prefer_server_ciphers" => r(Changes, "no effect; rustls chooses suites itself"),
        "ssl_dhparam" => r(Changes, "unused; rustls has no finite-field DH"),
        "ssl_ecdh_curve" => r(Unverified, "group setting not in rustls-libssl's matrix; rustls defaults (X25519MLKEM768 first) likely apply — check with `probe`"),
        "ssl_conf_command" if CONF_COMMANDS.contains(&arg(0)) => r(Ok, "in rustls-libssl's supported subset"),
        "ssl_conf_command" => Some((Blocks, format!("{} is not in rustls-libssl's supported subset ({})", arg(0), CONF_COMMANDS.join(", ")))),
        "ssl_password_file" => r(Blocks, "encrypted keys: the password callback is a stub; decrypt the key first"),
        "ssl_stapling" | "ssl_stapling_verify" if on => r(Blocks, "OCSP stapling is not in rustls-libssl"),
        "ssl_stapling_file" | "ssl_stapling_responder" => r(Blocks, "OCSP stapling is not in rustls-libssl"),
        "ssl_ocsp" if arg(0) != "off" => r(Blocks, "OCSP is not in rustls-libssl"),
        "ssl_early_data" if on => r(Blocks, "0-RTT read/write are stubs"),
        "ssl_client_certificate" | "ssl_trusted_certificate" => {
            r(Blocks, "CA list loading (SSL_load_client_CA_file) is a stub; ssl_conf_command VerifyCAPath/VerifyCADir is the documented route")
        }
        "ssl_verify_client" if arg(0) == "optional_no_ca" => r(Blocks, "optional_no_ca needs OpenSSL verify callbacks"),
        "ssl_verify_client" if arg(0) != "off" => r(Changes, "client auth works, but CAs must come via ssl_conf_command VerifyCAPath/VerifyCADir"),
        "ssl_verify_depth" => r(Ok, "supported"),
        "ssl_engine" => r(Blocks, "OpenSSL engines do not exist in rustls"),
        "ssl_stapling" | "ssl_stapling_verify" | "ssl_early_data" | "ssl_ocsp" | "ssl_verify_client" => r(Ok, "off"),
        n if n.starts_with("ssl_") => r(Unverified, "not covered by rustls-libssl's docs"),
        n if n.contains("_ssl_") => r(Unverified, "upstream (client-side) TLS is not documented for nginx in rustls-libssl"),
        _ => None,
    }
}

pub fn check(ds: &[Directive]) -> Vec<Finding<'_>> {
    ds.iter().filter_map(|d| judge(d).map(|(verdict, why)| Finding { d, verdict, why })).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(src: &str) -> Verdict {
        let ds = crate::conf::parse(src, std::path::Path::new("t")).unwrap();
        judge(&ds[0]).unwrap().0
    }

    #[test]
    fn verdicts() {
        assert_eq!(v("ssl_protocols TLSv1.2 TLSv1.3;"), Verdict::Ok);
        assert_eq!(v("ssl_protocols TLSv1 TLSv1.2;"), Verdict::Changes);
        assert_eq!(v("ssl_protocols TLSv1 TLSv1.1;"), Verdict::Blocks);
        assert_eq!(v("ssl_stapling on;"), Verdict::Blocks);
        assert_eq!(v("ssl_stapling off;"), Verdict::Ok);
        assert_eq!(v("ssl_verify_client on;"), Verdict::Changes);
        assert_eq!(v("ssl_verify_client optional_no_ca;"), Verdict::Blocks);
        assert_eq!(v("ssl_conf_command VerifyMode Peer;"), Verdict::Ok);
        assert_eq!(v("ssl_conf_command Options KTLS;"), Verdict::Blocks);
        assert_eq!(v("ssl_certificate_key engine:pkcs11:id;"), Verdict::Blocks);
        assert_eq!(v("proxy_ssl_verify on;"), Verdict::Unverified);
        assert!(judge(&crate::conf::parse("listen 443 ssl;", std::path::Path::new("t")).unwrap()[0]).is_none());
    }
}
