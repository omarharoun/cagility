//! The C ABI: the whole boundary for Go, Python and C. See include/cagility.h.
#![allow(non_camel_case_types)]

use std::cell::RefCell;
use std::ffi::{CStr, CString, c_char, c_int, c_long};
use std::net::TcpStream;
use std::io::{Read, Write};
use std::os::fd::FromRawFd;
use std::sync::{Arc, OnceLock};

use crate::{ClientStream, Error, Policy, ServerStream};

pub struct cagility_server(Arc<rustls::ServerConfig>);

pub enum cagility_conn {
    Client(ClientStream<TcpStream>),
    Server(ServerStream<TcpStream>),
}

thread_local! { static LAST_ERROR: RefCell<CString> = RefCell::new(CString::default()); }

fn fail<T>(e: impl std::fmt::Display, ret: T) -> T {
    let msg = CString::new(e.to_string().replace('\0', " ")).unwrap_or_default();
    LAST_ERROR.with(|l| *l.borrow_mut() = msg);
    ret
}

/// Copies `s` NUL-terminated into `buf`; returns the full length, -1 if it did not fit.
unsafe fn copy_out(s: &str, buf: *mut c_char, len: usize) -> c_int {
    if buf.is_null() || s.len() + 1 > len {
        return fail("buffer too small", -1);
    }
    unsafe {
        std::ptr::copy_nonoverlapping(s.as_ptr(), buf as *mut u8, s.len());
        *buf.add(s.len()) = 0;
    }
    s.len() as c_int
}

unsafe fn cstr<'a>(p: *const c_char) -> Result<&'a str, Error> {
    if p.is_null() {
        return Err("null string".into());
    }
    Ok(unsafe { CStr::from_ptr(p) }.to_str()?)
}

/// Takes ownership of `fd`. Any stream socket works (TCP, Unix). std sends with MSG_NOSIGNAL
/// on Linux; on Apple platforms SO_NOSIGPIPE does the same, so a vanished peer is an error, not SIGPIPE.
unsafe fn socket(fd: c_int) -> TcpStream {
    #[cfg(target_vendor = "apple")]
    unsafe {
        let one: c_int = 1;
        libc::setsockopt(fd, libc::SOL_SOCKET, libc::SO_NOSIGPIPE, &one as *const _ as *const libc::c_void, size_of::<c_int>() as libc::socklen_t);
    }
    unsafe { TcpStream::from_raw_fd(fd) }
}

// shortcut: the policy is read once per process, so a profile switch needs a restart.
fn client_config() -> Result<Arc<rustls::ClientConfig>, String> {
    static CFG: OnceLock<Result<Arc<rustls::ClientConfig>, String>> = OnceLock::new();
    CFG.get_or_init(|| Policy::load().and_then(|p| p.client_config()).map_err(|e| e.to_string())).clone()
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn cagility_policy_json(buf: *mut c_char, len: usize) -> c_int {
    match Policy::load() {
        Ok(p) => unsafe { copy_out(&p.describe(), buf, len) },
        Err(e) => fail(e, -1),
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn cagility_last_error() -> *const c_char {
    LAST_ERROR.with(|l| l.borrow().as_ptr())
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn cagility_server_new(cert: *const c_char, key: *const c_char) -> *mut cagility_server {
    let r = (|| -> Result<_, Error> {
        let (cert, key) = unsafe { (cstr(cert)?, cstr(key)?) };
        Policy::load()?.server_config(cert, key)
    })();
    match r {
        Ok(cfg) => Box::into_raw(Box::new(cagility_server(cfg))),
        Err(e) => fail(e, std::ptr::null_mut()),
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn cagility_server_free(s: *mut cagility_server) {
    if !s.is_null() {
        drop(unsafe { Box::from_raw(s) });
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn cagility_server_accept(s: *mut cagility_server, fd: c_int) -> *mut cagility_conn {
    if s.is_null() || fd < 0 {
        return fail("null server or bad fd", std::ptr::null_mut());
    }
    let sock = unsafe { socket(fd) };
    match crate::accept(unsafe { &*s }.0.clone(), sock) {
        Ok(st) => Box::into_raw(Box::new(cagility_conn::Server(st))),
        Err(e) => fail(e, std::ptr::null_mut()),
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn cagility_client_connect(server_name: *const c_char, fd: c_int) -> *mut cagility_conn {
    if fd < 0 {
        return fail("bad fd", std::ptr::null_mut());
    }
    let sock = unsafe { socket(fd) };
    let r = (|| -> Result<_, Error> { crate::connect(client_config()?, unsafe { cstr(server_name)? }, sock) })();
    match r {
        Ok(st) => Box::into_raw(Box::new(cagility_conn::Client(st))),
        Err(e) => fail(e, std::ptr::null_mut()),
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn cagility_read(c: *mut cagility_conn, buf: *mut u8, len: usize) -> c_long {
    if c.is_null() || buf.is_null() {
        return fail("null argument", -1);
    }
    let out = unsafe { std::slice::from_raw_parts_mut(buf, len) };
    let r = match unsafe { &mut *c } {
        cagility_conn::Client(s) => s.read(out),
        cagility_conn::Server(s) => s.read(out),
    };
    r.map(|n| n as c_long).unwrap_or_else(|e| fail(e, -1))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn cagility_write(c: *mut cagility_conn, buf: *const u8, len: usize) -> c_long {
    if c.is_null() || buf.is_null() {
        return fail("null argument", -1);
    }
    let data = unsafe { std::slice::from_raw_parts(buf, len) };
    let r = match unsafe { &mut *c } {
        cagility_conn::Client(s) => s.write_all(data).and_then(|_| s.flush()),
        cagility_conn::Server(s) => s.write_all(data).and_then(|_| s.flush()),
    };
    r.map(|_| len as c_long).unwrap_or_else(|e| fail(e, -1))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn cagility_conn_info(c: *mut cagility_conn, buf: *mut c_char, len: usize) -> c_int {
    if c.is_null() {
        return fail("null conn", -1);
    }
    let info = match unsafe { &*c } {
        cagility_conn::Client(s) => crate::conn_info(&s.conn),
        cagility_conn::Server(s) => crate::conn_info(&s.conn),
    };
    unsafe { copy_out(&info, buf, len) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn cagility_conn_free(c: *mut cagility_conn) {
    if c.is_null() {
        return;
    }
    // Best effort close_notify; the peer may already be gone. Dropping closes the fd.
    match *unsafe { Box::from_raw(c) } {
        cagility_conn::Client(mut s) => {
            s.conn.send_close_notify();
            let _ = s.conn.complete_io(&mut s.sock);
        }
        cagility_conn::Server(mut s) => {
            s.conn.send_close_notify();
            let _ = s.conn.complete_io(&mut s.sock);
        }
    }
}
