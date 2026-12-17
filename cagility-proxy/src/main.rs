//! cagility-proxy: TLS-terminating sidecar. Terminates TLS under the shared cagility policy
//! and forwards plain TCP to the app, so a service gets post-quantum TLS without code changes.
//!
//! `cagility-proxy --listen ADDR --upstream ADDR --cert PEM --key PEM`
//!
//! Policy: `CAGILITY_POLICY` / `CAGILITY_PROFILE`. Editing the policy file or cert/key switches
//! new connections within a couple of seconds, no restart.

use std::process::ExitCode;
use std::time::Duration;

const USAGE: &str = "usage: cagility-proxy --listen ADDR --upstream ADDR --cert PEM --key PEM
Exit status: 0 never (runs until killed), 1 startup failure, 2 usage error.";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [a1, listen, a2, upstream, a3, cert, a4, key] = args.as_slice() else {
        eprintln!("{USAGE}");
        return ExitCode::from(2);
    };
    // Flags may come in any order, so sort them by name.
    let mut v = [("--listen", ""), ("--upstream", ""), ("--cert", ""), ("--key", "")];
    for (flag, val) in [(a1, listen), (a2, upstream), (a3, cert), (a4, key)] {
        match v.iter_mut().find(|(f, got)| f == flag && got.is_empty()) {
            Some(slot) => slot.1 = val,
            None => {
                eprintln!("{USAGE}");
                return ExitCode::from(2);
            }
        }
    }
    let [(_, listen), (_, upstream), (_, cert), (_, key)] = v;
    let run = || -> Result<(), cagility::Error> {
        let l = std::net::TcpListener::bind(listen).map_err(|e| format!("{listen}: {e}"))?;
        eprintln!("listening on {} -> {upstream}", l.local_addr()?);
        cagility_proxy::serve(l, upstream, cert.as_ref(), key.as_ref(), Duration::from_secs(2))
    };
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{e}");
            ExitCode::from(1)
        }
    }
}
