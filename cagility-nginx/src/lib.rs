//! cagility-nginx as a library: config parsing, rustls-libssl verdicts and the policy rewrite,
//! shared by the `cagility-nginx` binary and the `cagility plan --adapter nginx` adapter.

pub mod conf;
pub mod rules;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use rules::Verdict;

pub fn label(v: Verdict) -> &'static str {
    match v {
        Verdict::Ok => "ok",
        Verdict::Changes => "CHANGES",
        Verdict::Unverified => "UNVERIFIED",
        Verdict::Blocks => "BLOCKS",
    }
}

/// Directives rewrite comments out: accepted by rustls-libssl but without effect.
const OBSOLETE: [&str; 3] = ["ssl_ciphers", "ssl_prefer_server_ciphers", "ssl_dhparam"];

pub struct Rewrite {
    /// New full text of each file that changes, in path order.
    pub files: Vec<(PathBuf, String)>,
    /// `BLOCKS` findings as `file:line name: why`; they are marked but left active.
    pub blockers: Vec<String>,
}

/// Aligns the config under `main` with `policy`. Idempotent: running it on its own output changes nothing.
pub fn rewrite(main: &Path, policy: &cagility::Policy) -> Result<Rewrite, String> {
    let protocols = policy.protocol_names().join(" ");
    let ds = conf::load(main)?;
    let findings = rules::check(&ds);

    // Per file: (first line, last line, note to insert above, comment out the original?).
    let mut edits: BTreeMap<PathBuf, Vec<(usize, usize, String, bool)>> = BTreeMap::new();
    let mut blockers = vec![];
    for f in &findings {
        let d = f.d;
        // Only rewrite a directive that owns its lines, so neighbours on the same line survive.
        let alone = !ds.iter().any(|o| o.file == d.file && !std::ptr::eq(o, d) && o.line <= d.end_line && o.end_line >= d.line);
        let (note, replace) = match f.verdict {
            Verdict::Blocks => {
                blockers.push(format!("{}:{} {}: {}", d.file.display(), d.line, d.name, f.why));
                (format!("# cagility: BLOCKS migration: {}", f.why), false)
            }
            _ if d.name == "ssl_protocols" && d.args.join(" ") == protocols => continue,
            _ if d.name == "ssl_protocols" && alone => {
                (format!("# cagility: policy {:?}\nssl_protocols {protocols};", policy.profile), true)
            }
            Verdict::Changes if OBSOLETE.contains(&d.name.as_str()) && alone => (format!("# cagility: {}", f.why), true),
            Verdict::Ok => continue,
            _ => (format!("# cagility: {}: {}", label(f.verdict), f.why), false),
        };
        edits.entry(d.file.clone()).or_default().push((d.line, d.end_line, note, replace));
    }

    let mut files = vec![];
    for (file, edits) in &edits {
        let text = std::fs::read_to_string(file).map_err(|e| format!("{}: {e}", file.display()))?;
        let lines: Vec<&str> = text.lines().collect();
        let mut out = String::new();
        for (i, line) in lines.iter().enumerate() {
            let n = i + 1;
            let indent = &line[..line.len() - line.trim_start().len()];
            // Notes already stacked right above this line came from an earlier run.
            let above: Vec<&str> = lines[..i].iter().rev().map(|l| l.trim()).take_while(|l| l.starts_with("# cagility:")).collect();
            for (_, _, note, _) in edits.iter().filter(|e| e.0 == n) {
                if note.lines().last().is_some_and(|l| above.contains(&l)) {
                    continue;
                }
                for l in note.lines() {
                    out.push_str(&format!("{indent}{l}\n"));
                }
            }
            if edits.iter().any(|&(s, e, _, replace)| replace && s <= n && n <= e) {
                out.push_str(&format!("{indent}# {}\n", line.trim_start()));
            } else {
                out.push_str(line);
                out.push('\n');
            }
        }
        if out != text {
            files.push((file.clone(), out));
        }
    }
    Ok(Rewrite { files, blockers })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rewrite_is_idempotent() {
        let dir = std::env::temp_dir().join(format!("cagility-nginx-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let main = dir.join("nginx.conf");
        std::fs::write(&main, "http {\n    ssl_protocols TLSv1 TLSv1.2;\n    ssl_ciphers HIGH;\n    ssl_dhparam dh.pem; ssl_ecdh_curve X25519;\n    ssl_stapling on;\n}\n").unwrap();
        let p = cagility::Policy::named("hybrid-strict").unwrap();
        let first = rewrite(&main, &p).unwrap();
        assert_eq!(first.blockers.len(), 1);
        let text = &first.files[0].1;
        assert!(text.contains("    ssl_protocols TLSv1.3;\n    # ssl_protocols TLSv1 TLSv1.2;\n"), "{text}");
        std::fs::write(&main, text).unwrap();
        assert!(rewrite(&main, &p).unwrap().files.is_empty());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
