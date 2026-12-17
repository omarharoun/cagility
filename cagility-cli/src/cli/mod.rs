//! Port of internal/cli: shared helpers.
pub mod assess;
pub mod import;
pub mod plan;
pub mod swap_simulate;
pub mod verify;
pub mod version;

pub const EXIT_PASS: i32 = 0;
pub const EXIT_ERROR: i32 = 3;

/// A command's failure: either a reportable error (exit 3) or a bare exit code.
#[derive(Debug)]
pub enum CmdError {
    Msg(String),
    Exit(i32),
}

impl From<String> for CmdError {
    fn from(s: String) -> Self {
        CmdError::Msg(s)
    }
}

pub type CmdResult = Result<(), CmdError>;

/// filepath.Clean for the common cases.
pub fn clean_path(p: &str) -> String {
    if p.is_empty() {
        return ".".into();
    }
    let abs = p.starts_with('/');
    let mut parts: Vec<&str> = Vec::new();
    for seg in p.split('/') {
        match seg {
            "" | "." => {}
            ".." => match parts.last() {
                Some(&l) if l != ".." => {
                    parts.pop();
                }
                _ if abs => {}
                _ => parts.push(".."),
            },
            s => parts.push(s),
        }
    }
    let joined = parts.join("/");
    match (abs, joined.is_empty()) {
        (true, _) => format!("/{joined}"),
        (false, true) => ".".into(),
        _ => joined,
    }
}

/// Go-style text for an OS error ("no such file or directory").
pub fn io_err(e: &std::io::Error) -> String {
    let s = e.to_string();
    let s = match s.find(" (os error") {
        Some(i) => s[..i].to_string(),
        None => s,
    };
    let mut c = s.chars();
    match c.next() {
        Some(f) => f.to_lowercase().collect::<String>() + c.as_str(),
        None => s,
    }
}

pub fn io_err_dyn(e: &(dyn std::error::Error + 'static)) -> String {
    match e.downcast_ref::<std::io::Error>() {
        Some(io) if io.get_ref().is_none() => io_err(io),
        _ => e.to_string(),
    }
}

/// os.ReadFile with Go's error shape: "open <path>: <reason>".
pub fn read_file(path: &str) -> Result<String, String> {
    std::fs::read_to_string(path).map_err(|e| format!("open {path}: {}", io_err(&e)))
}

pub fn read_input_file(path: &str) -> Result<String, String> {
    let c = clean_path(path);
    read_file(&c).map_err(|e| format!("read {c}: {e}"))
}

pub fn write_output_file(path: &str, data: &str) -> Result<(), String> {
    let c = clean_path(path);
    if let Some(dir) = std::path::Path::new(&c).parent() {
        let d = dir.to_string_lossy();
        if !d.is_empty() && d != "." {
            std::fs::create_dir_all(dir).map_err(|e| format!("create output directory {d}: mkdir {d}: {}", io_err(&e)))?;
        }
    }
    write_private(&c, data).map_err(|e| format!("write output file {c}: open {c}: {}", io_err(&e)))
}

/// Writes with mode 0600 like Go's os.WriteFile(..., 0o600).
pub fn write_private(path: &str, data: &str) -> std::io::Result<()> {
    use std::io::Write;
    #[cfg(unix)]
    use std::os::unix::fs::OpenOptionsExt;
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create(true).truncate(true);
    #[cfg(unix)]
    o.mode(0o600);
    o.open(path)?.write_all(data.as_bytes())
}

pub fn mkdir_all(dir: &str) -> Result<(), String> {
    #[cfg(unix)]
    let r = {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new().recursive(true).mode(0o750).create(dir)
    };
    #[cfg(not(unix))]
    let r = std::fs::create_dir_all(dir);
    r.map_err(|e| format!("mkdir {dir}: {}", io_err(&e)))
}

/// Non-fatal warning: the Go tool checks its Go runtime here; we check the rustls build.
pub fn check_runtime_compat() {
    let res = crate::compat::check("rustls", "0.23.31", "X25519MLKEM768");
    if res.status != crate::compat::Status::Supported {
        eprintln!(
            "warning: rustls runtime 0.23 is {} for X25519MLKEM768 ({})",
            res.status.as_str(),
            res.reason
        );
    }
}

/// time.ParseDuration subset: sequences of <number><unit>, units ns|us|µs|ms|s|m|h.
pub fn parse_go_duration(raw: &str) -> Result<std::time::Duration, String> {
    let bad = || format!("time: invalid duration {raw:?}");
    let s = raw.trim();
    if s == "0" {
        return Ok(std::time::Duration::ZERO);
    }
    let (neg, mut rest) = match s.strip_prefix('-') {
        Some(r) => (true, r),
        None => (false, s.strip_prefix('+').unwrap_or(s)),
    };
    if rest.is_empty() {
        return Err(bad());
    }
    let mut total = 0f64;
    while !rest.is_empty() {
        let n = rest.find(|c: char| !(c.is_ascii_digit() || c == '.')).ok_or_else(|| format!("time: missing unit in duration {raw:?}"))?;
        if n == 0 {
            return Err(bad());
        }
        let num: f64 = rest[..n].parse().map_err(|_| bad())?;
        rest = &rest[n..];
        let u = rest.find(|c: char| c.is_ascii_digit() || c == '.').unwrap_or(rest.len());
        let mult = match &rest[..u] {
            "ns" => 1e-9,
            "us" | "µs" | "μs" => 1e-6,
            "ms" => 1e-3,
            "s" => 1.0,
            "m" => 60.0,
            "h" => 3600.0,
            unit => return Err(format!("time: unknown unit {unit:?} in duration {raw:?}")),
        };
        total += num * mult;
        rest = &rest[u..];
    }
    if neg && total > 0.0 {
        return Ok(std::time::Duration::ZERO);
    }
    Ok(std::time::Duration::from_secs_f64(total))
}

/// Go's Duration.String() for values printed in error messages.
pub fn format_go_duration(d: std::time::Duration) -> String {
    let secs = d.as_secs_f64();
    if secs == 0.0 {
        return "0s".into();
    }
    if secs < 1.0 {
        return format!("{}ms", d.as_millis());
    }
    let h = d.as_secs() / 3600;
    let m = (d.as_secs() % 3600) / 60;
    let s = secs - (h * 3600 + m * 60) as f64;
    let mut out = String::new();
    if h > 0 {
        out += &format!("{h}h");
    }
    if h > 0 || m > 0 {
        out += &format!("{m}m");
    }
    out += &format!("{}s", s);
    out
}
