//! Port of internal/groups: the TLS named-group registry.
use serde::{Deserialize, Serialize};
use std::sync::OnceLock;

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Group {
    pub name: String,
    pub codepoint: u16,
    #[serde(default)]
    pub hex: String,
    #[serde(default)]
    pub hybrid: bool,
    #[serde(default)]
    pub components: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub nist_quantum_security_level: i64,
}

fn is_zero(v: &i64) -> bool {
    *v == 0
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RegistryFile {
    groups: Vec<Group>,
}

pub struct Registry {
    ordered: Vec<Group>,
}

pub fn format_hex(cp: u16) -> String {
    format!("0x{cp:04X}")
}

pub fn unknown_group(cp: u16) -> Group {
    Group {
        name: format!("unknown-{}", format_hex(cp)),
        codepoint: cp,
        hex: format_hex(cp),
        ..Default::default()
    }
}

fn parse_hex(raw: &str) -> Option<u16> {
    let t = raw.trim();
    let digits = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X"))?;
    u16::from_str_radix(digits, 16).ok()
}

impl Registry {
    pub fn load(data: &str) -> Result<Self, String> {
        let file: RegistryFile =
            serde_yaml_ng::from_str(data).map_err(|e| format!("parse groups registry: {e}"))?;
        if file.groups.is_empty() {
            return Err("groups registry contains no groups".into());
        }
        let mut ordered: Vec<Group> = Vec::new();
        for mut g in file.groups {
            if g.name.trim().is_empty() {
                return Err(format!("group entry with codepoint {} has empty name", g.codepoint));
            }
            if ordered.iter().any(|o| o.codepoint == g.codepoint) {
                return Err(format!("duplicate group codepoint {} ({})", g.codepoint, g.name));
            }
            if ordered.iter().any(|o| o.name.eq_ignore_ascii_case(&g.name)) {
                return Err(format!("duplicate group name {:?}", g.name));
            }
            match parse_hex(&g.hex) {
                Some(v) if v == g.codepoint => {}
                Some(_) => {
                    return Err(format!(
                        "group {} hex {:?} does not match decimal codepoint {} (expected {})",
                        g.name, g.hex, g.codepoint, format_hex(g.codepoint)
                    ));
                }
                None => return Err(format!("invalid hex codepoint {:?} for group {}", g.hex, g.name)),
            }
            g.hex = format_hex(g.codepoint);
            ordered.push(g);
        }
        Ok(Registry { ordered })
    }

    pub fn lookup(&self, cp: u16) -> (Group, bool) {
        match self.ordered.iter().find(|g| g.codepoint == cp) {
            Some(g) => (g.clone(), true),
            None => (unknown_group(cp), false),
        }
    }

    pub fn lookup_by_name(&self, name: &str) -> Option<Group> {
        let t = name.trim();
        if t.is_empty() {
            return None;
        }
        if let Some(g) = self.ordered.iter().find(|g| g.name.eq_ignore_ascii_case(t)) {
            return Some(g.clone());
        }
        parse_hex(t).map(|cp| self.lookup(cp).0)
    }

    pub fn all(&self) -> Vec<Group> {
        self.ordered.clone()
    }
}

pub fn default_registry() -> &'static Registry {
    static REG: OnceLock<Registry> = OnceLock::new();
    REG.get_or_init(|| Registry::load(include_str!("data/groups.yaml")).expect("embedded groups.yaml"))
}

pub fn lookup(cp: u16) -> (Group, bool) {
    default_registry().lookup(cp)
}

pub fn lookup_by_name(name: &str) -> Option<Group> {
    default_registry().lookup_by_name(name)
}

pub fn all() -> Vec<Group> {
    default_registry().all()
}
