//! Port of assess/registry.go: standards-cited algorithm classification.
use crate::cdx::{Component, Property};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::OnceLock;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, PartialOrd, Ord)]
pub enum Status {
    #[serde(rename = "deprecated-classical")]
    DeprecatedClassical,
    #[serde(rename = "quantum-vulnerable")]
    QuantumVulnerable,
    #[serde(rename = "unknown")]
    Unknown,
    #[serde(rename = "classical-adequate")]
    ClassicalAdequate,
    #[serde(rename = "pq-hybrid-or-standardized")]
    PqHybridOrStandardized,
}

impl Status {
    pub const ALL: [Status; 5] = [
        Status::DeprecatedClassical,
        Status::QuantumVulnerable,
        Status::Unknown,
        Status::ClassicalAdequate,
        Status::PqHybridOrStandardized,
    ];
    pub fn as_str(self) -> &'static str {
        match self {
            Status::DeprecatedClassical => "deprecated-classical",
            Status::QuantumVulnerable => "quantum-vulnerable",
            Status::Unknown => "unknown",
            Status::ClassicalAdequate => "classical-adequate",
            Status::PqHybridOrStandardized => "pq-hybrid-or-standardized",
        }
    }
    /// SeverityRank: lower is worse.
    pub fn rank(self) -> usize {
        self as usize
    }
    pub fn parse(s: &str) -> Option<Status> {
        Self::ALL.into_iter().find(|x| x.as_str() == s)
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Rule {
    pub id: String,
    #[serde(default)]
    pub family: String,
    pub status: String,
    #[serde(default)]
    pub citation: String,
    #[serde(default)]
    pub cnsa2_note: String,
    #[serde(default)]
    pub migration_target: String,
    #[serde(default)]
    pub rationale: String,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Classification {
    pub rule_id: String,
    pub family: String,
    pub status: Status,
    pub citation: String,
    pub migration_target: String,
    pub rationale: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RegistryFile {
    rules: Vec<Rule>,
}

pub struct Registry {
    by_id: BTreeMap<String, (Rule, Status)>,
}

pub fn default_registry() -> &'static Registry {
    static R: OnceLock<Registry> = OnceLock::new();
    R.get_or_init(|| Registry::load(include_str!("../data/algorithms.yaml")).expect("embedded algorithms.yaml"))
}

fn re(cell: &'static OnceLock<Regex>, pat: &str) -> &'static Regex {
    cell.get_or_init(|| Regex::new(pat).unwrap())
}
static RSA_RE: OnceLock<Regex> = OnceLock::new();
static AES_RE: OnceLock<Regex> = OnceLock::new();
static SHA_RE: OnceLock<Regex> = OnceLock::new();

impl Registry {
    pub fn load(data: &str) -> Result<Self, String> {
        let f: RegistryFile = serde_yaml_ng::from_str(data).map_err(|e| format!("parse algorithm registry: {e}"))?;
        if f.rules.is_empty() {
            return Err("algorithm registry contains no rules".into());
        }
        let mut by_id = BTreeMap::new();
        for r in f.rules {
            if r.id.trim().is_empty() {
                return Err("algorithm rule has empty id".into());
            }
            let Some(st) = Status::parse(&r.status) else {
                return Err(format!("algorithm rule {:?} has invalid status {:?}", r.id, r.status));
            };
            if by_id.contains_key(&r.id) {
                return Err(format!("duplicate algorithm rule id {:?}", r.id));
            }
            by_id.insert(r.id.clone(), (r, st));
        }
        if !by_id.contains_key("unknown") {
            return Err("algorithm registry must define an \"unknown\" fallback rule".into());
        }
        Ok(Registry { by_id })
    }

    pub fn lookup(&self, id: &str) -> Classification {
        let (r, st) = self.by_id.get(id).unwrap_or(&self.by_id["unknown"]);
        let mut rationale = r.rationale.clone();
        if !r.cnsa2_note.is_empty() && !rationale.contains(&r.cnsa2_note) {
            rationale = format!("{} {}", rationale.trim(), r.cnsa2_note);
        }
        Classification {
            rule_id: r.id.clone(),
            family: r.family.clone(),
            status: *st,
            citation: r.citation.clone(),
            migration_target: r.migration_target.clone(),
            rationale,
        }
    }

    pub fn classify_component(&self, c: &Component) -> Classification {
        let nl = c.name.trim().to_lowercase();
        if nl.starts_with("unknown-0x") || nl == "unknown" {
            return self.lookup("unknown");
        }
        if let Some(cp) = &c.crypto_properties {
            if cp.asset_type == "protocol" || cp.protocol_properties.is_some() {
                return self.classify_protocol(c);
            }
        }
        if c.name.contains('/') {
            if let Some(x) = self.classify_composite(c) {
                return x;
            }
        }
        self.classify_single(c, &c.name)
    }

    fn classify_protocol(&self, c: &Component) -> Classification {
        let (mut ptype, mut pver) = (String::new(), String::new());
        if let Some(pp) = c.crypto_properties.as_ref().and_then(|cp| cp.protocol_properties.as_ref()) {
            ptype = pp.kind.trim().to_lowercase();
            pver = pp.version.trim().to_lowercase();
        }
        if pver.is_empty() {
            pver = c.version.trim().to_lowercase();
        }
        let nl = c.name.trim().to_lowercase();
        let is_tls = ptype.is_empty() || ptype == "tls" || nl.contains("tls") || nl.contains("ssl");
        if !is_tls {
            return self.lookup("unknown");
        }
        let comb = format!("{nl} {pver}");
        if comb.contains("ssl") || comb.contains("1.0") || comb.contains("1.1") {
            self.lookup("tls-legacy")
        } else if comb.contains("1.2") {
            self.lookup("tls-1-2")
        } else if comb.contains("1.3") {
            self.lookup("tls-1-3")
        } else {
            self.lookup("unknown")
        }
    }

    fn classify_composite(&self, c: &Component) -> Option<Classification> {
        let parts: Vec<&str> = c.name.split('/').collect();
        if parts.len() < 2 {
            return None;
        }
        let mut worst: Option<Classification> = None;
        for p in parts.iter().map(|p| p.trim()).filter(|p| !p.is_empty()) {
            let x = self.classify_text(p, c);
            if x.status == Status::Unknown {
                continue;
            }
            if worst.as_ref().is_none_or(|w| x.status.rank() < w.status.rank()) {
                worst = Some(x);
            }
        }
        Some(worst.unwrap_or_else(|| self.lookup("unknown")))
    }

    fn classify_single(&self, c: &Component, name: &str) -> Classification {
        let x = self.classify_text(name, c);
        if x.status != Status::Unknown {
            return x;
        }
        if let Some(ap) = c.crypto_properties.as_ref().and_then(|cp| cp.algorithm_properties.as_ref()) {
            for cand in [&ap.algorithm_family, &ap.elliptic_curve, &ap.curve, &ap.parameter_set_identifier, &ap.mode] {
                if cand.trim().is_empty() {
                    continue;
                }
                let x = self.classify_text(cand, c);
                if x.status != Status::Unknown {
                    return x;
                }
            }
        }
        for v in property_values(&c.properties, "cagility:components") {
            let x = self.classify_text(&v, c);
            if x.status != Status::Unknown {
                return x;
            }
        }
        self.lookup("unknown")
    }

    pub fn classify_text(&self, text: &str, c: &Component) -> Classification {
        let l = text.trim().to_lowercase();
        let has = |s: &str| l.contains(s);
        if l.is_empty() || l.starts_with("unknown-0x") || l == "unknown" {
            return self.lookup("unknown");
        }
        let pq = if has("x25519mlkem768") || has("x25519_mlkem768") || has("x25519-mlkem768") {
            Some("x25519-mlkem768")
        } else if has("secp256r1mlkem768") || has("p256mlkem768") || has("p-256mlkem768") {
            Some("secp256r1-mlkem768")
        } else if has("secp384r1mlkem1024") || has("p384mlkem1024") || has("p-384mlkem1024") {
            Some("secp384r1-mlkem1024")
        } else if has("ml-kem") || has("mlkem") {
            Some("ml-kem")
        } else if has("ml-dsa") || has("mldsa") {
            Some("ml-dsa")
        } else if has("slh-dsa") || has("slhdsa") || has("sphincs") {
            Some("slh-dsa")
        } else if word(&l, "lms") || word(&l, "hss") || word(&l, "xmss") {
            Some("stateful-hash-sig")
        } else if has("fn-dsa") || has("fndsa") || word(&l, "falcon") {
            Some("fn-dsa")
        } else {
            None
        };
        if let Some(id) = pq {
            return self.lookup(id);
        }
        if let Some(id) = deprecated(&l, c) {
            return self.lookup(id);
        }
        if l.starts_with("tls_") {
            if has("chacha20") {
                return self.lookup("chacha20-poly1305");
            } else if has("aes_256") {
                return self.lookup("aes-256");
            } else if has("aes_128") {
                return self.lookup("aes-128");
            }
        }
        if let Some(id) = quantum_vulnerable(&l, c) {
            return self.lookup(id);
        }
        if let Some(id) = classical_adequate(&l, c) {
            return self.lookup(id);
        }
        self.lookup("unknown")
    }
}

fn word(s: &str, tok: &str) -> bool {
    s.split(|c: char| !(c.is_ascii_lowercase() || c.is_ascii_digit())).any(|f| f == tok)
}

fn deprecated(l: &str, c: &Component) -> Option<&'static str> {
    let has = |s: &str| l.contains(s);
    Some(if has("md5") {
        "md5"
    } else if has("sha-1") || has("sha1") {
        "sha1"
    } else if word(l, "rc4") || has("arcfour") {
        "rc4"
    } else if has("3des") || has("tripledes") || has("triple-des") || has("des-ede") || word(l, "des") || word(l, "tdea") {
        "3des-des"
    } else if is_weak_curve(l, c) {
        "ec-weak"
    } else if is_weak_rsa(l, c) {
        "rsa-weak"
    } else if is_plain_dsa(l) {
        "dsa-deprecated"
    } else if has("sslv2") || has("sslv3") || has("tlsv1.0") || has("tlsv1.1") {
        "tls-legacy"
    } else {
        return None;
    })
}

fn quantum_vulnerable(l: &str, c: &Component) -> Option<&'static str> {
    let has = |s: &str| l.contains(s);
    Some(if has("ed25519") || has("ed448") || has("eddsa") {
        "eddsa-classical"
    } else if has("ecdsa") {
        "ecdsa-classical"
    } else if [
        "x25519", "x448", "ecdh", "curvep256", "curvep384", "curvep521", "p-256", "p-384", "p-521", "secp256r1", "secp384r1",
        "secp521r1", "prime256v1", "curve25519",
    ]
    .iter()
    .any(|s| has(s))
    {
        if is_signature(c) { "ecdsa-classical" } else { "ecdh-classical" }
    } else if has("rsa") {
        "rsa-classical"
    } else if has("ffdhe") || word(l, "dh") || has("diffie-hellman") {
        "dh-classical"
    } else if has("tlsv1.2") || has("tls 1.2") {
        "tls-1-2"
    } else {
        return None;
    })
}

fn classical_adequate(l: &str, c: &Component) -> Option<&'static str> {
    let has = |s: &str| l.contains(s);
    let sha = sha2_bits(l);
    Some(if has("chacha20") {
        "chacha20-poly1305"
    } else if has("aes") {
        match aes_bits(l, c) {
            128 => "aes-128",
            192 => "aes-192",
            _ => "aes-256",
        }
    } else if has("hkdf") {
        "hkdf"
    } else if has("hmac") {
        "hmac-sha2"
    } else if has("sha3") || has("sha-3") || has("shake") {
        "sha3"
    } else if sha == 384 || sha == 512 {
        "sha2-384-512"
    } else if sha == 224 || sha == 256 || has("sha-2") || has("sha2") {
        "sha2-256"
    } else {
        return None;
    })
}

fn param_bits(c: &Component) -> Option<i64> {
    c.crypto_properties
        .as_ref()
        .and_then(|cp| cp.algorithm_properties.as_ref())
        .and_then(|ap| ap.parameter_set_identifier.trim().parse().ok())
}

fn is_weak_rsa(l: &str, c: &Component) -> bool {
    if !l.contains("rsa") {
        return false;
    }
    let bits = re(&RSA_RE, r"(?i)\brsa[^0-9a-z]*(\d{3,5})\b")
        .captures(l)
        .and_then(|m| m[1].parse::<i64>().ok())
        .or_else(|| param_bits(c).filter(|b| *b > 0));
    bits.is_some_and(|b| b > 0 && b < 2048)
}

const WEAK_CURVES: [&str; 7] = ["p-192", "p192", "secp192", "prime192", "secp160", "sect163", "sect193"];

fn is_weak_curve(l: &str, c: &Component) -> bool {
    if WEAK_CURVES.iter().any(|w| l.contains(w)) {
        return true;
    }
    c.crypto_properties.as_ref().and_then(|cp| cp.algorithm_properties.as_ref()).is_some_and(|ap| {
        let curve = format!("{} {}", ap.elliptic_curve, ap.curve).to_lowercase();
        WEAK_CURVES.iter().any(|w| curve.contains(w))
    })
}

fn is_plain_dsa(l: &str) -> bool {
    if ["ecdsa", "eddsa", "ml-dsa", "mldsa", "slh-dsa", "slhdsa", "fn-dsa", "fndsa"].iter().any(|s| l.contains(s)) {
        return false;
    }
    word(l, "dsa")
}

fn is_signature(c: &Component) -> bool {
    c.crypto_properties
        .as_ref()
        .and_then(|cp| cp.algorithm_properties.as_ref())
        .is_some_and(|ap| ap.primitive == "signature")
        || property_values(&c.properties, "cagility:assetRole").iter().any(|r| r.eq_ignore_ascii_case("certificate-signature"))
}

fn aes_bits(l: &str, c: &Component) -> i64 {
    re(&AES_RE, r"(?i)\baes[^0-9a-z]*(128|192|256)\b")
        .captures(l)
        .and_then(|m| m[1].parse().ok())
        .or_else(|| param_bits(c))
        .unwrap_or(256)
}

fn sha2_bits(l: &str) -> i64 {
    re(&SHA_RE, r"(?i)\bsha(?:2[-_]?)?(224|256|384|512)\b").captures(l).and_then(|m| m[1].parse().ok()).unwrap_or(0)
}

pub fn property_values(props: &Option<Vec<Property>>, name: &str) -> Vec<String> {
    props
        .iter()
        .flatten()
        .filter(|p| p.name == name && !p.value.trim().is_empty())
        .map(|p| p.value.trim().to_string())
        .collect()
}
