# Cagility — plan

Goal: one crypto policy that every service follows, so the whole fleet switches TLS / post-quantum
algorithms by changing one setting. Part one is the library and its bindings; part two is a tool
that moves nginx off OpenSSL onto rustls.

## Part one: `cagility` (Rust, on rustls + aws-lc-rs)

### The one setting

- Policy file, TOML. Path from `CAGILITY_POLICY`, default `/etc/cagility/policy.toml`.
  Missing file means the built-in default profile.
- `CAGILITY_PROFILE` overrides the file's `profile` (handy in containers).
- File keys: `profile` (required if the file exists), `ca_file` (optional PEM bundle for private CAs;
  otherwise the Mozilla roots from `webpki-roots`).
- Unknown profile or unknown key is an error, never a silent fallback to something weaker.

### Profiles

| profile         | key exchange groups (in order)                          | TLS versions |
|-----------------|---------------------------------------------------------|--------------|
| `classic`       | X25519, P-256, P-384                                    | 1.2, 1.3     |
| `hybrid` (default) | X25519MLKEM768, P256MLKEM768, X25519, P-256          | 1.2, 1.3     |
| `hybrid-strict` | X25519MLKEM768, P256MLKEM768                            | 1.3          |
| `pq-only`       | MLKEM768                                                | 1.3          |

Cipher suites: rustls's aws-lc-rs set for every profile (AEAD only, no legacy). Not configurable
until someone needs it.

### Rust API

- `Policy::load() -> Result<Policy>` and `Policy::named(&str)`
- `policy.client_config() -> Arc<ClientConfig>`
- `policy.server_config(cert_pem_path, key_pem_path) -> Arc<ServerConfig>`
- `policy.describe() -> String` (JSON: profile, groups, versions)

### C ABI (the whole boundary: 10 functions, opaque handles, blocking, fd-based)

```
int   cagility_policy_json(char *buf, size_t len);
const char *cagility_last_error(void);                      // thread-local
cagility_server *cagility_server_new(const char *cert, const char *key);
void  cagility_server_free(cagility_server *);
cagility_conn *cagility_server_accept(cagility_server *, int fd);  // takes ownership of fd
cagility_conn *cagility_client_connect(const char *server_name, int fd); // takes ownership of fd
long  cagility_read(cagility_conn *, void *buf, size_t len);   // 0 = EOF, -1 = error
long  cagility_write(cagility_conn *, const void *buf, size_t len);
int   cagility_conn_info(cagility_conn *, char *buf, size_t len); // "TLSv1_3 X25519MLKEM768 TLS13_AES_..."
void  cagility_conn_free(cagility_conn *);                   // sends close_notify, closes fd
```

Callers do their own sockets (any language can produce an fd); the library only does TLS.
Built as `staticlib` + `cdylib`; header hand-written in `include/cagility.h`.

### Bindings

- **C**: the header plus `bindings/c/example.c` (socketpair, server thread, client, echo).
- **Go** (`bindings/go`, cgo, links the static lib): `Dial(addr, serverName)`, `Client(net.Conn, serverName)`,
  `NewServer(cert, key)`, `(*Server).Accept(net.Conn)`, `Conn` = `io.ReadWriteCloser` + `Info()`,
  `PolicyJSON()`. cgo calls only those 10 functions.
- **Python** (`bindings/python/cagility.py`, ctypes over the cdylib, no build step): same shape.

### Tests

- Rust: per profile, client and server over a socketpair; assert negotiated group/version;
  `classic` client vs `pq-only` server must fail.
- C, Go, Python: one echo round-trip each, asserting the negotiated group under `hybrid`.
- Test CA and leaf cert generated once with `openssl` into `tests/certs/`.

## Part two: `cagility-nginx` (Rust CLI using `cagility`)

Target: rustls-openssl-compat (`rustls-libssl`), a drop-in libssl for nginx on Ubuntu 22.04/24.04
and Fedora 40, enabled with `rustls-libssl-nginx enable` (systemd drop-in). Experimental upstream.

Commands:

- `check <nginx.conf>` — parse the config (following `include`, globs), list every TLS directive with
  file:line and a verdict: **ok**, **changes behaviour**, **unsupported (blocks migration)**.
  Rules come from the upstream function matrix (v0.2.3):
  - blocks: `ssl_password_file`, `ssl_stapling on`, `ssl_early_data on`, `ssl_client_certificate` /
    `ssl_trusted_certificate` (client CA list loading is stubbed), `ssl_engine`,
    `ssl_protocols` listing only TLSv1/TLSv1.1, `ssl_verify_client` with `optional_no_ca`.
  - changes behaviour: `ssl_protocols` with TLSv1/1.1 (dropped), `ssl_ciphers` (rustls set
    applies), `ssl_dhparam` (no FFDHE), `ssl_ecdh_curve` (not in the matrix; rustls defaults apply),
    `ssl_conf_command` (only a subset), `proxy_ssl_*` (upstream path not documented).
  - Exit code non-zero when anything blocks.
- `rewrite <nginx.conf>` — print the config with blocking/obsolete directives commented out
  (marked `# cagility:`) and `ssl_protocols` set from the active cagility policy, so nginx states
  the same policy as every other service. Never edits files in place.
- `probe <host:port> [--sni name]` — TLS handshake with the cagility client under the active policy;
  print version, group, suite. This is how you confirm after the switch that nginx really
  negotiates X25519MLKEM768.
- `steps` — print the install/enable/rollback commands for rustls-libssl.

Tests: fixture configs (includes, multiple servers, each rule) with expected verdicts; `probe`
against the in-process cagility server.

## Out of scope (not asked for, add when needed)

Async (tokio) API, custom cipher-suite lists, certificate reloading, mutual TLS in the C ABI,
Windows, cbindgen, editing nginx configs in place.

## Can't verify here

This Mac has no nginx and rustls-libssl is Linux-only, so the nginx tool is tested on fixture
configs and `probe` against our own server, not against a real nginx + rustls-libssl.

## Changes made while building

- rustls servers rank groups themselves (post-quantum first, then P-384), so a `classic` peer pair
  lands on P-384, not X25519. Kept rustls's ranking; tests assert it.
- A relative `ca_file` resolves against the policy file's directory; an explicitly named policy
  file must exist.
- The library sets SO_NOSIGPIPE (Apple) / uses MSG_NOSIGNAL (Linux, via std), so a vanished peer is
  an error, not a SIGPIPE that kills the host process.
- `check` has a fourth verdict, UNVERIFIED, for directives the upstream docs don't cover
  (`ssl_ecdh_curve`, `proxy_ssl_*`, unknown `ssl_*`). `ssl_conf_command` outside the documented
  subset counts as blocking.
- `rewrite` marks blockers but never removes them.
