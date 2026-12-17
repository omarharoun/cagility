//! Byte-compatible stand-ins for Go's encoding/json defaults.
use chrono::{DateTime, Datelike, Timelike, Utc};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// Go's json.Marshal escapes HTML characters and U+2028/U+2029 inside strings.
pub fn escape_html(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '<' => out.push_str("\\u003c"),
            '>' => out.push_str("\\u003e"),
            '&' => out.push_str("\\u0026"),
            '\u{2028}' => out.push_str("\\u2028"),
            '\u{2029}' => out.push_str("\\u2029"),
            _ => out.push(c),
        }
    }
    out
}

/// json.Marshal equivalent.
pub fn marshal<T: Serialize + ?Sized>(v: &T) -> String {
    escape_html(&serde_json::to_string(v).expect("serialize"))
}

/// json.MarshalIndent(v, "", "  ") equivalent (no trailing newline).
pub fn marshal_indent<T: Serialize + ?Sized>(v: &T) -> String {
    escape_html(&serde_json::to_string_pretty(v).expect("serialize"))
}

/// json.Encoder with SetIndent("", "  ") and SetEscapeHTML(false): pretty + "\n".
pub fn encode_indent_noescape<T: Serialize + ?Sized>(v: &T) -> String {
    let mut s = serde_json::to_string_pretty(v).expect("serialize");
    s.push('\n');
    s
}

/// Go time.Time formatted with RFC3339Nano (trailing zeros trimmed).
pub fn format_time(t: &DateTime<Utc>) -> String {
    let mut s = format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}",
        t.year(),
        t.month(),
        t.day(),
        t.hour(),
        t.minute(),
        t.second()
    );
    let nanos = t.nanosecond() % 1_000_000_000;
    if nanos != 0 {
        let frac = format!("{nanos:09}");
        s.push('.');
        s.push_str(frac.trim_end_matches('0'));
    }
    s.push('Z');
    s
}

/// Go time.RFC3339 (no fractional seconds).
pub fn format_time_secs(t: &DateTime<Utc>) -> String {
    t.format("%Y-%m-%dT%H:%M:%SZ").to_string()
}

pub fn zero_time() -> DateTime<Utc> {
    DateTime::parse_from_rfc3339("0001-01-01T00:00:00Z").unwrap().with_timezone(&Utc)
}

/// Serde adapter so a DateTime<Utc> field serialises exactly like Go's time.Time.
pub mod gotime {
    use super::*;
    pub fn serialize<S: Serializer>(t: &DateTime<Utc>, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&format_time(t))
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<DateTime<Utc>, D::Error> {
        let raw = String::deserialize(d)?;
        DateTime::parse_from_rfc3339(&raw)
            .map(|t| t.with_timezone(&Utc))
            .map_err(serde::de::Error::custom)
    }
}

/// Float that prints like Go's encoding/json (0 -> `0`, 1.5 -> `1.5`, 2 -> `2`).
#[derive(Debug, Clone, Copy, Default, PartialEq, PartialOrd)]
pub struct GoFloat(pub f64);

impl Serialize for GoFloat {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        if self.0.fract() == 0.0 && self.0.abs() < 1e21 {
            s.serialize_i64(self.0 as i64)
        } else {
            s.serialize_f64(self.0)
        }
    }
}

impl<'de> serde::Deserialize<'de> for GoFloat {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        f64::deserialize(d).map(GoFloat)
    }
}

/// A Go slice field without omitempty: empty marshals as `null`; `null` unmarshals as empty.
pub mod nilvec {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};
    pub fn serialize<T: Serialize, S: Serializer>(v: &[T], s: S) -> Result<S::Ok, S::Error> {
        if v.is_empty() { s.serialize_none() } else { v.serialize(s) }
    }
    pub fn deserialize<'de, T: Deserialize<'de>, D: Deserializer<'de>>(d: D) -> Result<Vec<T>, D::Error> {
        Ok(Option::<Vec<T>>::deserialize(d)?.unwrap_or_default())
    }
}

/// Deserializes `null` as an empty Vec (Go nil slice) while always marshalling as an array.
pub fn null_as_empty<'de, T: serde::Deserialize<'de>, D: Deserializer<'de>>(d: D) -> Result<Vec<T>, D::Error> {
    Ok(Option::<Vec<T>>::deserialize(d)?.unwrap_or_default())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn time_and_escape() {
        let t = DateTime::parse_from_rfc3339("2026-01-02T03:04:05.120Z").unwrap().with_timezone(&Utc);
        assert_eq!(format_time(&t), "2026-01-02T03:04:05.12Z");
        assert_eq!(format_time(&zero_time()), "0001-01-01T00:00:00Z");
        assert_eq!(marshal("a<b&c>"), "\"a\\u003cb\\u0026c\\u003e\"");
        assert_eq!(marshal(&GoFloat(0.0)), "0");
        assert_eq!(marshal(&GoFloat(1.5)), "1.5");
    }
}
