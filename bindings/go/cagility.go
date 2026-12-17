// Package cagility does TLS through the shared cagility policy (Rust, rustls).
// Build the library first: cargo build --release (links target/release/libcagility.a).
package cagility

/*
#cgo CFLAGS: -I${SRCDIR}/../../include
#cgo LDFLAGS: ${SRCDIR}/../../target/release/libcagility.a
#cgo darwin LDFLAGS: -framework Security -framework CoreFoundation
#cgo linux LDFLAGS: -lm -ldl -lpthread
#include <stdlib.h>
#include "cagility.h"
*/
import "C"

import (
	"errors"
	"io"
	"net"
	"os"
	"runtime"
	"syscall"
	"unsafe"
)

func lastError() error { return errors.New(C.GoString(C.cagility_last_error())) }

// PolicyJSON returns the active policy, e.g. {"profile":"hybrid","groups":[...],"versions":[...]}.
func PolicyJSON() (string, error) {
	runtime.LockOSThread() // last_error is per OS thread
	defer runtime.UnlockOSThread()
	buf := make([]byte, 1024)
	n := C.cagility_policy_json((*C.char)(unsafe.Pointer(&buf[0])), C.size_t(len(buf)))
	if n < 0 {
		return "", lastError()
	}
	return string(buf[:n]), nil
}

type Server struct{ p *C.cagility_server }

func NewServer(certPEM, keyPEM string) (*Server, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	cc, ck := C.CString(certPEM), C.CString(keyPEM)
	defer C.free(unsafe.Pointer(cc))
	defer C.free(unsafe.Pointer(ck))
	p := C.cagility_server_new(cc, ck)
	if p == nil {
		return nil, lastError()
	}
	return &Server{p}, nil
}

func (s *Server) Close() { C.cagility_server_free(s.p); s.p = nil }

// Conn is a TLS connection. Not safe for concurrent use.
type Conn struct{ p *C.cagility_conn }

// fd hands a duplicate of the socket to the library (which owns and closes it) and closes c.
func fd(c net.Conn) (C.int, error) {
	var f *os.File
	var err error
	switch v := c.(type) {
	case *net.TCPConn:
		f, err = v.File()
	case *net.UnixConn:
		f, err = v.File()
	default:
		return -1, errors.New("cagility: need *net.TCPConn or *net.UnixConn")
	}
	c.Close()
	if err != nil {
		return -1, err
	}
	dup, err := syscall.Dup(int(f.Fd()))
	f.Close()
	if err != nil {
		return -1, err
	}
	syscall.SetNonblock(dup, false) // the library does blocking I/O
	return C.int(dup), nil
}

// Accept runs the server handshake on c. c is consumed.
func (s *Server) Accept(c net.Conn) (*Conn, error) {
	f, err := fd(c)
	if err != nil {
		return nil, err
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	p := C.cagility_server_accept(s.p, f)
	if p == nil {
		return nil, lastError()
	}
	return &Conn{p}, nil
}

// Client runs the client handshake on c. c is consumed.
func Client(c net.Conn, serverName string) (*Conn, error) {
	f, err := fd(c)
	if err != nil {
		return nil, err
	}
	cn := C.CString(serverName)
	defer C.free(unsafe.Pointer(cn))
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	p := C.cagility_client_connect(cn, f)
	if p == nil {
		return nil, lastError()
	}
	return &Conn{p}, nil
}

// Dial connects over TCP and runs the client handshake.
func Dial(addr, serverName string) (*Conn, error) {
	c, err := net.Dial("tcp", addr)
	if err != nil {
		return nil, err
	}
	return Client(c, serverName)
}

func (c *Conn) Read(b []byte) (int, error) {
	if len(b) == 0 {
		return 0, nil
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	n := C.cagility_read(c.p, unsafe.Pointer(&b[0]), C.size_t(len(b)))
	switch {
	case n < 0:
		return 0, lastError()
	case n == 0:
		return 0, io.EOF
	}
	return int(n), nil
}

func (c *Conn) Write(b []byte) (int, error) {
	if len(b) == 0 {
		return 0, nil
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if C.cagility_write(c.p, unsafe.Pointer(&b[0]), C.size_t(len(b))) < 0 {
		return 0, lastError()
	}
	return len(b), nil
}

// Info is "TLSv1_3 X25519MLKEM768 TLS13_AES_256_GCM_SHA384".
func (c *Conn) Info() string {
	buf := make([]byte, 256)
	n := C.cagility_conn_info(c.p, (*C.char)(unsafe.Pointer(&buf[0])), C.size_t(len(buf)))
	if n < 0 {
		return ""
	}
	return string(buf[:n])
}

func (c *Conn) Close() error {
	if c.p != nil {
		C.cagility_conn_free(c.p)
		c.p = nil
	}
	return nil
}
