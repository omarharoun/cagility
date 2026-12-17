//! cagility-proxy: TLS-terminating sidecar. Terminates TLS under the shared cagility policy
//! and forwards plain TCP to the app, so a service gets post-quantum TLS without code changes.
//!
//! `cagility-proxy --listen ADDR --upstream ADDR --cert PEM --key PEM`
//!
//! The policy comes from `CAGILITY_POLICY` / `CAGILITY_PROFILE`. The policy file and the
//! cert/key are polled; when one changes the config is rebuilt and new connections use it.

use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, SystemTime};

use cagility::{Error, Policy};
use rustls::ServerConfig;

const TIMEOUT: Duration = Duration::from_secs(10);

type Shared = Arc<RwLock<Arc<ServerConfig>>>;

/// Accept loop; only returns on a listener error. `poll` is the reload check interval.
pub fn serve(listener: TcpListener, upstream: &str, cert: &Path, key: &Path, poll: Duration) -> Result<(), Error> {
    let policy_path = PathBuf::from(std::env::var("CAGILITY_POLICY").unwrap_or_else(|_| cagility::DEFAULT_POLICY_PATH.into()));
    let watched = [policy_path, cert.to_path_buf(), key.to_path_buf()];
    let load = {
        let (cert, key) = (cert.to_path_buf(), key.to_path_buf());
        move || -> Result<(Arc<ServerConfig>, String), Error> {
            let p = Policy::load()?;
            Ok((p.server_config(&cert, &key)?, p.describe()))
        }
    };
    // Stamp before loading, so a change during startup is picked up by the first poll.
    let mut last = stamp(&watched);
    let (cfg, desc) = load()?;
    eprintln!("policy {desc}");
    let shared: Shared = Arc::new(RwLock::new(cfg));

    let s = shared.clone();
    std::thread::spawn(move || loop {
        std::thread::sleep(poll);
        let now = stamp(&watched);
        if now == last {
            continue;
        }
        last = now; // a failed reload is not retried until the files change again
        match load() {
            Ok((cfg, desc)) => {
                *s.write().unwrap() = cfg;
                eprintln!("reloaded policy {desc}");
            }
            Err(e) => eprintln!("reload failed, keeping old config: {e}"),
        }
    });

    for sock in listener.incoming() {
        let sock = sock?;
        let (cfg, upstream) = (shared.read().unwrap().clone(), upstream.to_owned());
        std::thread::spawn(move || {
            let peer = sock.peer_addr().map_or_else(|_| "?".into(), |a| a.to_string());
            if let Err(e) = handle(cfg, sock, &upstream, &peer) {
                eprintln!("{peer} error: {e}");
            }
        });
    }
    Ok(())
}

fn stamp(paths: &[PathBuf]) -> Vec<Option<SystemTime>> {
    paths.iter().map(|p| std::fs::metadata(p).and_then(|m| m.modified()).ok()).collect()
}

fn handle(cfg: Arc<ServerConfig>, sock: TcpStream, upstream: &str, peer: &str) -> Result<(), Error> {
    // shortcut: timeouts are per read/write, so a client trickling bytes can still hold a thread; add a total deadline if exposed to the internet.
    sock.set_read_timeout(Some(TIMEOUT))?;
    sock.set_write_timeout(Some(TIMEOUT))?;
    let tls = match cagility::accept(cfg, sock) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("{peer} handshake failed: {e}");
            return Ok(());
        }
    };
    eprintln!("{peer} {}", cagility::conn_info(&tls.conn));
    let rustls::StreamOwned { conn, sock } = tls;
    sock.set_read_timeout(None)?;
    sock.set_write_timeout(None)?;
    let addr = upstream.to_socket_addrs()?.next().ok_or("upstream: no address")?;
    let up = TcpStream::connect_timeout(&addr, TIMEOUT).map_err(|e| format!("upstream {upstream}: {e}"))?;
    pipe(Mutex::new(conn), &sock, &up);
    Ok(())
}

/// The TLS connection is shared by both directions, so it sits behind a mutex that is never
/// held across a blocking read of a socket (the client socket is read raw and fed to rustls).
fn pipe(conn: Mutex<rustls::ServerConnection>, sock: &TcpStream, up: &TcpStream) {
    let flush = |c: &mut rustls::ServerConnection| -> io::Result<()> {
        while c.wants_write() {
            c.write_tls(&mut &*sock)?;
        }
        Ok(())
    };
    std::thread::scope(|s| {
        // client -> upstream
        s.spawn(|| {
            let r = (|| -> io::Result<bool> {
                let mut raw = [0u8; 16384];
                let mut plain = [0u8; 16384];
                loop {
                    // Drain plaintext first: it may already be buffered after the handshake.
                    loop {
                        let r = conn.lock().unwrap().reader().read(&mut plain);
                        match r {
                            Ok(0) => return Ok(true), // clean close_notify
                            Ok(n) => (&*up).write_all(&plain[..n])?,
                            Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                            Err(e) => return Err(e),
                        }
                    }
                    let n = (&*sock).read(&mut raw)?;
                    if n == 0 {
                        return Ok(false); // TCP closed without close_notify
                    }
                    let mut rd = &raw[..n];
                    while !rd.is_empty() {
                        let mut c = conn.lock().unwrap();
                        c.read_tls(&mut rd)?;
                        let r = c.process_new_packets();
                        flush(&mut c)?; // also sends the alert on error
                        r.map_err(io::Error::other)?;
                        drop(c);
                        // Make room in rustls' plaintext buffer before feeding more.
                        loop {
                            let r = conn.lock().unwrap().reader().read(&mut plain);
                            match r {
                                Ok(0) => return Ok(true),
                                Ok(n) => (&*up).write_all(&plain[..n])?,
                                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                                Err(e) => return Err(e),
                            }
                        }
                    }
                }
            })();
            // Clean EOF is a half-close: upstream may still reply. Anything else tears down.
            let _ = up.shutdown(if matches!(r, Ok(true)) { Shutdown::Write } else { Shutdown::Both });
        });
        // upstream -> client
        let _ = (|| -> io::Result<()> {
            let mut buf = [0u8; 16384];
            loop {
                let n = (&*up).read(&mut buf)?;
                if n == 0 {
                    return Ok(());
                }
                let mut d = &buf[..n];
                while !d.is_empty() {
                    let mut c = conn.lock().unwrap();
                    let w = c.writer().write(d)?;
                    d = &d[w..];
                    flush(&mut c)?;
                }
            }
        })();
        if let Ok(mut c) = conn.lock() {
            c.send_close_notify();
            let _ = flush(&mut c);
        }
        // Wakes the other thread if it is still blocked reading the client or writing upstream.
        let _ = sock.shutdown(Shutdown::Both);
        let _ = up.shutdown(Shutdown::Both);
    });
}
