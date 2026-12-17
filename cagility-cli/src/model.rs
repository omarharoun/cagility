//! Port of internal/model: targets, observations and findings.
use crate::gojson::gotime;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::net::IpAddr;

fn sha16(raw: &str) -> String {
    hex::encode(&Sha256::digest(raw.as_bytes())[..16])
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Target {
    pub host: String,
    pub port: i64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub sni: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub namespace: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub service: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub labels: BTreeMap<String, String>,
}

impl Target {
    /// net.JoinHostPort: brackets IPv6 literals.
    pub fn address(&self) -> String {
        if self.host.contains(':') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }
    pub fn effective_sni(&self) -> String {
        if !self.sni.is_empty() {
            return self.sni.clone();
        }
        if self.host.parse::<IpAddr>().is_ok() {
            return String::new();
        }
        self.host.clone()
    }
    pub fn display_name(&self) -> String {
        if !self.service.is_empty() && !self.namespace.is_empty() {
            return format!("{}.{}.svc:{}", self.service, self.namespace, self.port);
        }
        self.address()
    }
    pub fn canonical_key(&self) -> String {
        [
            self.namespace.to_lowercase(),
            self.service.to_lowercase(),
            self.host.to_lowercase(),
            self.port.to_string(),
            self.sni.to_lowercase(),
        ]
        .join("|")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ProbeMode {
    #[serde(rename = "pq-offered")]
    PqOffered,
    #[serde(rename = "pq-only")]
    PqOnly,
    #[serde(rename = "classical-only")]
    ClassicalOnly,
}

impl ProbeMode {
    pub const ALL: [ProbeMode; 3] = [ProbeMode::PqOffered, ProbeMode::PqOnly, ProbeMode::ClassicalOnly];
    pub fn as_str(self) -> &'static str {
        match self {
            ProbeMode::PqOffered => "pq-offered",
            ProbeMode::PqOnly => "pq-only",
            ProbeMode::ClassicalOnly => "classical-only",
        }
    }
    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|m| m.as_str() == s)
    }
    pub fn order(self) -> usize {
        self as usize
    }
}

impl std::fmt::Display for ProbeMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Outcome {
    #[serde(rename = "negotiated-hybrid")]
    NegotiatedHybrid,
    #[serde(rename = "negotiated-classical")]
    NegotiatedClassical,
    #[serde(rename = "handshake-failed")]
    HandshakeFailed,
    #[serde(rename = "unreachable")]
    Unreachable,
    #[serde(rename = "unknown")]
    Unknown,
}

impl Outcome {
    pub fn as_str(self) -> &'static str {
        match self {
            Outcome::NegotiatedHybrid => "negotiated-hybrid",
            Outcome::NegotiatedClassical => "negotiated-classical",
            Outcome::HandshakeFailed => "handshake-failed",
            Outcome::Unreachable => "unreachable",
            Outcome::Unknown => "unknown",
        }
    }
}

pub const FLAG_POSSIBLE_CLIENTHELLO_SIZE_ISSUE: &str = "possible-clienthello-size-issue";
pub const FLAG_TLS13_NOT_SUPPORTED: &str = "tls13-not-supported";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NegotiatedGroup {
    pub name: String,
    pub codepoint: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Observation {
    pub id: String,
    pub target: Target,
    pub probe_mode: ProbeMode,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub tls_version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub negotiated_group: Option<NegotiatedGroup>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub cipher_suite: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub cert_algorithm: String,
    pub outcome: Outcome,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub flags: Vec<String>,
    #[serde(with = "gotime")]
    pub observed_at: DateTime<Utc>,
    pub probe_version: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub error: String,
}

pub const DEFAULT_ID_BUCKET_SECS: i64 = 300;

pub fn compute_observation_id(target: &Target, mode: ProbeMode, observed_at: DateTime<Utc>, bucket_secs: i64) -> String {
    let bucket = if bucket_secs <= 0 { DEFAULT_ID_BUCKET_SECS } else { bucket_secs };
    let ts = observed_at.timestamp();
    let truncated = DateTime::from_timestamp(ts - ts.rem_euclid(bucket), 0).unwrap();
    let raw = format!(
        "{}|{}|{}",
        target.canonical_key(),
        mode,
        crate::gojson::format_time_secs(&truncated)
    );
    sha16(&raw)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FindingStatus {
    Pass,
    Fail,
    Unknown,
    Waived,
}

impl FindingStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            FindingStatus::Pass => "pass",
            FindingStatus::Fail => "fail",
            FindingStatus::Unknown => "unknown",
            FindingStatus::Waived => "waived",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Finding {
    pub id: String,
    pub observation_id: String,
    pub policy_id: String,
    pub rule_id: String,
    pub status: FindingStatus,
    pub severity: String,
    pub reason: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub remediation_ref: String,
}

pub fn compute_finding_id(observation_id: &str, policy_id: &str, rule_id: &str) -> String {
    sha16(&format!("{observation_id}|{policy_id}|{rule_id}"))
}
