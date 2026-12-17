//! Port of internal/runner: bounded worker pool over (target, mode) jobs with in-run dedupe.
use crate::model::*;
use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

pub const DEFAULT_CONCURRENCY: usize = 10;

pub fn filter_by_namespaces(targets: &[Target], namespaces: &[String]) -> Vec<Target> {
    let allowed: Vec<&str> = namespaces.iter().map(|s| s.trim()).filter(|s| !s.is_empty()).collect();
    targets
        .iter()
        .filter(|t| allowed.is_empty() || allowed.contains(&t.namespace.as_str()))
        .cloned()
        .collect()
}

pub fn sort_observations(obs: &mut [Observation]) {
    obs.sort_by(|a, b| {
        a.target
            .canonical_key()
            .cmp(&b.target.canonical_key())
            .then(a.probe_mode.order().cmp(&b.probe_mode.order()))
    });
}

/// Runs `probe` for every target x mode, at most `concurrency` at once. Duplicate
/// (canonical target, mode) pairs are probed once and the result is shared, as the
/// Go runner's cache and in-flight dedupe do within one run.
pub fn run<F>(
    targets: &[Target],
    modes: &[ProbeMode],
    namespaces: &[String],
    concurrency: usize,
    probe: F,
) -> Result<Vec<Observation>, (Vec<Observation>, Vec<String>)>
where
    F: Fn(&Target, ProbeMode) -> Result<Observation, String> + Sync,
{
    if concurrency == 0 {
        return Err((vec![], vec![format!("concurrency must be positive, got {concurrency}")]));
    }
    let filtered = filter_by_namespaces(targets, namespaces);
    let mut jobs: Vec<(Target, ProbeMode)> = Vec::new();
    for t in &filtered {
        for &m in modes {
            jobs.push((t.clone(), m));
        }
    }
    let mut unique: Vec<usize> = Vec::new();
    let mut first: HashMap<(String, ProbeMode), usize> = HashMap::new();
    let owner: Vec<usize> = jobs
        .iter()
        .enumerate()
        .map(|(i, (t, m))| {
            *first.entry((t.canonical_key(), *m)).or_insert_with(|| {
                unique.push(i);
                i
            })
        })
        .collect();
    let results: Mutex<HashMap<usize, Result<Observation, String>>> = Mutex::new(HashMap::new());
    let next = AtomicUsize::new(0);
    std::thread::scope(|s| {
        for _ in 0..concurrency.min(unique.len()) {
            s.spawn(|| loop {
                let k = next.fetch_add(1, Ordering::SeqCst);
                let Some(&idx) = unique.get(k) else { break };
                let (t, m) = &jobs[idx];
                let r = probe(t, *m).map_err(|e| format!("probe {} ({}): {e}", t.display_name(), m));
                results.lock().unwrap().insert(idx, r);
            });
        }
    });
    let results = results.into_inner().unwrap();
    let mut out = Vec::new();
    let mut errs = Vec::new();
    for (i, (t, _)) in jobs.iter().enumerate() {
        match &results[&owner[i]] {
            Ok(o) => {
                let mut o = o.clone();
                o.target = t.clone();
                out.push(o);
            }
            Err(e) => errs.push(e.clone()),
        }
    }
    sort_observations(&mut out);
    if errs.is_empty() { Ok(out) } else { Err((out, errs)) }
}
