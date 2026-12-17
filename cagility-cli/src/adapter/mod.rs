//! Port of internal/adapter: the enforcement adapter contract and unified diffs.
pub mod consul;
pub mod diff;
pub mod istio;
pub mod mesh;
pub mod nginx;
pub mod opensslpolicy;
pub mod prbot;
pub mod profile;

use crate::gojson::{gotime, null_as_empty};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub use diff::unified_diff;

pub const MODE_PR: &str = "pr";
pub const MODE_DIRECT: &str = "direct";

pub fn effective_mode(mode: &str) -> &str {
    if mode.is_empty() { MODE_PR } else { mode }
}

pub fn validate_apply_auth(mode: &str, approver: &str, allow_direct: bool) -> Result<(), String> {
    match effective_mode(mode) {
        MODE_PR => Ok(()),
        MODE_DIRECT if !allow_direct => Err("direct apply mode requires explicit opt-in".into()),
        MODE_DIRECT if approver.trim().is_empty() => Err("direct apply mode requires a non-empty approver".into()),
        MODE_DIRECT => Ok(()),
        _ => Err(format!("unsupported apply mode {mode:?}")),
    }
}

type Map = BTreeMap<String, String>;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Scope {
    #[serde(default, skip_serializing_if = "Vec::is_empty", deserialize_with = "null_as_empty")]
    pub namespaces: Vec<String>,
    #[serde(default, skip_serializing_if = "Map::is_empty")]
    pub labels: Map,
    #[serde(default, skip_serializing_if = "Vec::is_empty", deserialize_with = "null_as_empty")]
    pub paths: Vec<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub kube_context: String,
    #[serde(default, skip_serializing_if = "Map::is_empty")]
    pub metadata: Map,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Asset {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub adapter: String,
    #[serde(default)]
    pub kind: String,
    #[serde(default)]
    pub target: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub namespace: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub service: String,
    #[serde(default, skip_serializing_if = "Map::is_empty")]
    pub labels: Map,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub exposure: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub component: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub component_version: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty", deserialize_with = "null_as_empty")]
    pub current_groups: Vec<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub location: String,
    #[serde(default, skip_serializing_if = "Map::is_empty")]
    pub metadata: Map,
}

#[derive(Debug, Clone, Default)]
pub struct Desired {
    pub asset: Asset,
    pub groups: Vec<String>,
    pub keep_fallback: bool,
    pub mode: String,
    pub approver: String,
    pub allow_unknown_versions: bool,
    pub output_dir: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct Change {
    #[serde(default)]
    pub path: String,
    #[serde(default)]
    pub before: String,
    #[serde(default)]
    pub after: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub diff: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct Precheck {
    #[serde(default)]
    pub kind: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub required: bool,
}

impl Precheck {
    pub fn new(kind: &str, description: impl Into<String>, required: bool) -> Self {
        Precheck { kind: kind.into(), description: description.into(), required }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Plan {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub adapter: String,
    #[serde(default)]
    pub asset_id: String,
    #[serde(default)]
    pub target: String,
    #[serde(default)]
    pub mode: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub approver: String,
    #[serde(default, with = "crate::gojson::nilvec")]
    pub desired_groups: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty", deserialize_with = "null_as_empty")]
    pub changes: Vec<Change>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub diff: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub risk_level: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty", deserialize_with = "null_as_empty")]
    pub prechecks: Vec<Precheck>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub rollback_summary: String,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub allow_unknown_versions: bool,
    #[serde(default, skip_serializing_if = "Map::is_empty")]
    pub metadata: Map,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Receipt {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub plan_id: String,
    #[serde(default)]
    pub adapter: String,
    #[serde(default)]
    pub asset_id: String,
    #[serde(default)]
    pub target: String,
    #[serde(default)]
    pub mode: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub approver: String,
    #[serde(with = "gotime", default = "crate::gojson::zero_time")]
    pub applied_at: DateTime<Utc>,
    #[serde(default)]
    pub changed: bool,
    #[serde(default, skip_serializing_if = "Map::is_empty")]
    pub prior_state: Map,
    #[serde(default, skip_serializing_if = "Map::is_empty")]
    pub new_state: Map,
    #[serde(default, skip_serializing_if = "Vec::is_empty", deserialize_with = "null_as_empty")]
    pub artifacts: Vec<String>,
    #[serde(default, skip_serializing_if = "Map::is_empty")]
    pub metadata: Map,
}

impl Receipt {
    pub fn for_plan(plan: &Plan, id: String, applied_at: DateTime<Utc>) -> Self {
        Receipt {
            id,
            plan_id: plan.id.clone(),
            adapter: plan.adapter.clone(),
            asset_id: plan.asset_id.clone(),
            target: plan.target.clone(),
            mode: effective_mode(&plan.mode).into(),
            approver: plan.approver.clone(),
            applied_at,
            changed: false,
            prior_state: Map::new(),
            new_state: Map::new(),
            artifacts: vec![],
            metadata: Map::new(),
        }
    }
}

pub trait Adapter {
    fn name(&self) -> &'static str;
    fn discover(&self, scope: &Scope) -> Result<Vec<Asset>, String>;
    /// Pure: never writes.
    fn plan(&self, desired: &Desired) -> Result<Plan, String>;
    /// Idempotent.
    fn apply(&self, plan: &Plan) -> Result<Receipt, String>;
    fn rollback(&self, receipt: &Receipt) -> Result<(), String>;
}

#[derive(Default)]
pub struct Registry {
    adapters: BTreeMap<String, Box<dyn Adapter>>,
}

impl Registry {
    pub fn register(&mut self, a: Box<dyn Adapter>) -> Result<(), String> {
        let name = a.name().trim().to_string();
        if name.is_empty() {
            return Err("adapter name must not be empty".into());
        }
        if self.adapters.contains_key(&name) {
            return Err(format!("adapter {name:?} is already registered"));
        }
        self.adapters.insert(name, a);
        Ok(())
    }

    pub fn get(&self, name: &str) -> Option<&dyn Adapter> {
        self.adapters.get(name.trim()).map(|b| b.as_ref())
    }
}
