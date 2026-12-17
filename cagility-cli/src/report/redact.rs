use crate::model::*;
use sha2::{Digest, Sha256};
use std::collections::{BTreeSet, HashMap};

pub struct Redactor {
    salt: Vec<u8>,
}

impl Redactor {
    pub fn new(salt: Option<Vec<u8>>) -> Self {
        let salt = salt.filter(|s| !s.is_empty()).unwrap_or_else(|| {
            let mut buf = vec![0u8; 32];
            rustls::crypto::aws_lc_rs::default_provider()
                .secure_random
                .fill(&mut buf)
                .expect("system randomness");
            buf
        });
        Redactor { salt }
    }

    pub fn pseudonym(&self, value: &str) -> String {
        let t = value.trim();
        if t.is_empty() {
            return String::new();
        }
        let mut h = Sha256::new();
        h.update(&self.salt);
        h.update(b":");
        h.update(t.to_lowercase().as_bytes());
        format!("redacted-{}", hex::encode(&h.finalize()[..6]))
    }

    pub fn redact_target(&self, t: &Target) -> Target {
        Target {
            host: self.pseudonym(&t.host),
            sni: self.pseudonym(&t.sni),
            service: self.pseudonym(&t.service),
            ..t.clone()
        }
    }

    /// Redacts a target and an error text that may mention it.
    pub fn redact_target_error(&self, t: &Target, error: &str) -> (Target, String) {
        let e = if error.is_empty() { String::new() } else { self.redact_text(error, &target_tokens(t)) };
        (self.redact_target(t), e)
    }

    pub fn redact_observations(&self, obs: &[Observation]) -> Vec<Observation> {
        obs.iter()
            .map(|o| {
                let mut r = o.clone();
                r.target = self.redact_target(&o.target);
                if !o.error.is_empty() {
                    r.error = self.redact_text(&o.error, &target_tokens(&o.target));
                }
                r
            })
            .collect()
    }

    pub fn redact_findings(&self, findings: &[Finding], obs: &[Observation]) -> Vec<Finding> {
        let mut by_obs: HashMap<&str, Vec<String>> = HashMap::new();
        let mut all = BTreeSet::new();
        for o in obs {
            let toks = target_tokens(&o.target);
            all.extend(toks.iter().cloned());
            by_obs.insert(&o.id, toks);
        }
        let all = sort_tokens(all.into_iter().collect());
        findings
            .iter()
            .map(|f| {
                let mut r = f.clone();
                let toks = by_obs.get(f.observation_id.as_str()).filter(|t| !t.is_empty()).unwrap_or(&all);
                if !f.reason.is_empty() {
                    r.reason = self.redact_text(&f.reason, toks);
                }
                if !f.remediation_ref.is_empty() {
                    r.remediation_ref = self.redact_text(&f.remediation_ref, toks);
                }
                r
            })
            .collect()
    }

    fn redact_text(&self, text: &str, tokens: &[String]) -> String {
        if text.is_empty() || tokens.is_empty() {
            return text.to_string();
        }
        let reps: Vec<(&str, String)> = tokens.iter().map(|t| (t.as_str(), self.pseudonym(t))).collect();
        let bytes = text.as_bytes();
        let mut out: Vec<u8> = Vec::with_capacity(text.len());
        let mut i = 0;
        'outer: while i < bytes.len() {
            for (tok, val) in &reps {
                let n = tok.len();
                if i + n <= bytes.len()
                    && text.is_char_boundary(i)
                    && text.is_char_boundary(i + n)
                    && text[i..i + n].eq_ignore_ascii_case(tok)
                    && boundaries(text, i, i + n)
                {
                    out.extend_from_slice(val.as_bytes());
                    i += n;
                    continue 'outer;
                }
            }
            out.push(bytes[i]);
            i += 1;
        }
        String::from_utf8(out).unwrap_or_default()
    }
}

fn is_token_char(c: char) -> bool {
    c.is_alphanumeric() || c == '-' || c == '_'
}

fn boundaries(s: &str, start: usize, end: usize) -> bool {
    !(s[..start].chars().next_back().is_some_and(is_token_char) || s[end..].chars().next().is_some_and(is_token_char))
}

fn sort_tokens(mut toks: Vec<String>) -> Vec<String> {
    toks.sort_by(|a, b| b.len().cmp(&a.len()).then(a.cmp(b)));
    toks
}

fn target_tokens(t: &Target) -> Vec<String> {
    let set: BTreeSet<String> =
        [&t.host, &t.sni, &t.service].iter().map(|v| v.trim().to_string()).filter(|v| !v.is_empty()).collect();
    sort_tokens(set.into_iter().collect())
}
