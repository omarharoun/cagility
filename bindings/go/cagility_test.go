package cagility

import (
	"io"
	"net"
	"os"
	"strings"
	"testing"
)

func TestEchoUnderHybrid(t *testing.T) {
	os.Setenv("CAGILITY_POLICY", "../../tests/policy.toml") // profile hybrid, test CA
	if j, err := PolicyJSON(); err != nil || !strings.Contains(j, `"hybrid"`) {
		t.Fatalf("policy %q %v", j, err)
	}
	srv, err := NewServer("../../tests/certs/server.pem", "../../tests/certs/server.key")
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		raw, err := ln.Accept()
		if err != nil {
			return
		}
		c, err := srv.Accept(raw)
		if err != nil {
			t.Error(err)
			return
		}
		defer c.Close()
		io.CopyN(c, c, 4)
	}()

	c, err := Dial(ln.Addr().String(), "localhost")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(c, buf); err != nil || string(buf) != "ping" {
		t.Fatalf("echo %q %v", buf, err)
	}
	if info := c.Info(); !strings.HasPrefix(info, "TLSv1_3 X25519MLKEM768 ") {
		t.Fatalf("info %q", info)
	}
}
