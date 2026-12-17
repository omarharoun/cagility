//! Just enough of an nginx config parser: directives with file:line, following `include`.

use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub struct Directive {
    pub name: String,
    pub args: Vec<String>,
    pub file: PathBuf,
    /// 1-based lines of the directive name and of its terminating `;` or `{`.
    pub line: usize,
    pub end_line: usize,
}

/// Parses `main` and every file it includes (in order). `include` paths are relative to the
/// directory of `main`, as nginx resolves them relative to its conf prefix.
pub fn load(main: &Path) -> Result<Vec<Directive>, String> {
    let base = main.parent().unwrap_or(Path::new(".")).to_path_buf();
    let mut out = Vec::new();
    load_into(main, &base, &mut out, 0)?;
    Ok(out)
}

fn load_into(file: &Path, base: &Path, out: &mut Vec<Directive>, depth: usize) -> Result<(), String> {
    if depth > 32 {
        return Err(format!("{}: include nesting too deep (loop?)", file.display()));
    }
    let text = std::fs::read_to_string(file).map_err(|e| format!("{}: {e}", file.display()))?;
    for d in parse(&text, file)? {
        if d.name == "include" && d.args.len() == 1 {
            let pattern = base.join(&d.args[0]);
            let files = expand(&pattern).map_err(|e| format!("{}:{}: {e}", d.file.display(), d.line))?;
            for f in files {
                load_into(&f, base, out, depth + 1)?;
            }
        } else {
            out.push(d);
        }
    }
    Ok(())
}

/// Wildcards (`*`, `?`) in the last path component only: covers `conf.d/*.conf` and
/// `sites-enabled/*`. A pattern without wildcards must exist, as in nginx.
// shortcut: no wildcards in directory components; add the glob crate if a config needs them.
fn expand(pattern: &Path) -> Result<Vec<PathBuf>, String> {
    let name = pattern.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    if !name.contains(['*', '?']) {
        return if pattern.exists() { Ok(vec![pattern.to_path_buf()]) } else { Err(format!("{}: no such file", pattern.display())) };
    }
    let dir = pattern.parent().unwrap_or(Path::new("."));
    let mut files: Vec<PathBuf> = std::fs::read_dir(dir)
        .map_err(|e| format!("{}: {e}", dir.display()))?
        .filter_map(|e| e.ok())
        .filter(|e| wildcard(&name, &e.file_name().to_string_lossy()) && e.path().is_file())
        .map(|e| e.path())
        .collect();
    files.sort();
    Ok(files)
}

fn wildcard(p: &str, s: &str) -> bool {
    let (p, s): (Vec<char>, Vec<char>) = (p.chars().collect(), s.chars().collect());
    fn m(p: &[char], s: &[char]) -> bool {
        match (p.first(), s.first()) {
            (None, None) => true,
            (Some('*'), _) => m(&p[1..], s) || (!s.is_empty() && m(p, &s[1..])),
            (Some('?'), Some(_)) => m(&p[1..], &s[1..]),
            (Some(a), Some(b)) if a == b => m(&p[1..], &s[1..]),
            _ => false,
        }
    }
    m(&p, &s)
}

/// Directives of one file, flattened (blocks are entered; `}` is skipped).
pub fn parse(text: &str, file: &Path) -> Result<Vec<Directive>, String> {
    let mut out = Vec::new();
    let mut words: Vec<String> = Vec::new();
    let mut start = 0;
    let mut line = 1;
    let mut chars = text.chars().peekable();
    let err = |line: usize, msg: &str| format!("{}:{line}: {msg}", file.display());
    while let Some(c) = chars.next() {
        match c {
            '\n' => line += 1,
            c if c.is_whitespace() => {}
            '#' => {
                while chars.peek().is_some_and(|&c| c != '\n') {
                    chars.next();
                }
            }
            ';' | '{' => {
                if words.is_empty() {
                    if c == ';' {
                        return Err(err(line, "unexpected \";\""));
                    }
                    continue;
                }
                let name = words.remove(0);
                // `*_by_lua_block { ... }` bodies are Lua, not nginx syntax.
                if c == '{' && name.ends_with("_block") {
                    skip_block(&mut chars, &mut line);
                }
                out.push(Directive { name, args: std::mem::take(&mut words), file: file.to_path_buf(), line: start, end_line: line });
            }
            '}' => {
                if !words.is_empty() {
                    return Err(err(line, "unexpected \"}\""));
                }
            }
            '"' | '\'' => {
                if words.is_empty() {
                    start = line;
                }
                let mut w = String::new();
                loop {
                    match chars.next() {
                        None => return Err(err(line, "unterminated string")),
                        Some(q) if q == c => break,
                        Some('\\') => {
                            if let Some(n) = chars.next() {
                                line += (n == '\n') as usize;
                                w.push(n);
                            }
                        }
                        Some(n) => {
                            line += (n == '\n') as usize;
                            w.push(n);
                        }
                    }
                }
                words.push(w);
            }
            _ => {
                if words.is_empty() {
                    start = line;
                }
                let mut w = String::from(c);
                while let Some(&n) = chars.peek() {
                    if n.is_whitespace() || matches!(n, ';' | '{' | '}') {
                        break;
                    }
                    w.push(n);
                    chars.next();
                }
                words.push(w);
            }
        }
    }
    if !words.is_empty() {
        return Err(err(line, "unexpected end of file"));
    }
    Ok(out)
}

fn skip_block(chars: &mut std::iter::Peekable<std::str::Chars>, line: &mut usize) {
    let mut depth = 1;
    for c in chars.by_ref() {
        match c {
            '\n' => *line += 1,
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth == 0 {
                    return;
                }
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_quotes_comments_blocks_and_lines() {
        let src = "http {\n  # ssl_ciphers x;\n  server { listen 443 ssl;\n    ssl_ciphers 'A:B'\n      ;\n  }\n}\n";
        let d = parse(src, Path::new("t.conf")).unwrap();
        let names: Vec<_> = d.iter().map(|d| d.name.as_str()).collect();
        assert_eq!(names, ["http", "server", "listen", "ssl_ciphers"]);
        assert_eq!(d[3].args, ["A:B"]);
        assert_eq!((d[3].line, d[3].end_line), (4, 5));
    }

    #[test]
    fn rejects_broken_syntax() {
        assert!(parse("ssl_ciphers 'x;", Path::new("t")).is_err());
        assert!(parse("ssl_ciphers x", Path::new("t")).is_err());
    }

    #[test]
    fn wildcards() {
        assert!(wildcard("*.conf", "a.conf"));
        assert!(!wildcard("*.conf", "a.conf.bak"));
        assert!(wildcard("*", "default"));
        assert!(wildcard("s?te", "site"));
    }
}
