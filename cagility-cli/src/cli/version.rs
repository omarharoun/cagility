pub const VERSION: &str = concat!("v", env!("CARGO_PKG_VERSION"));

/// Go prints `cagility/<version> (<go runtime>)`; the Rust build reports its TLS stack instead.
pub fn probe_version() -> String {
    format!("cagility/{VERSION} (rustls 0.23)")
}
