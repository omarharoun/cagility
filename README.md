# cagility

One crypto policy for every service. Change one setting and every service using it switches its
TLS and post-quantum algorithms. Built on rustls with aws-lc-rs.

## Install

Everything is Rust. With a Rust toolchain (1.85+, edition 2024):

```
cargo install --git https://github.com/omarharoun/cagility cagility-cli       # the `cagility` command
cargo install --git https://github.com/omarharoun/cagility cagility-proxy     # TLS sidecar
cargo install --git https://github.com/omarharoun/cagility cagility-control   # controller + dashboard
cargo install --git https://github.com/omarharoun/cagility cagility-nginx     # nginx migration helper
```

From a checkout: `cargo build --release`, binaries in `target/release/`. The old Go version is
kept on the `go-legacy` branch and tag `v0.5.0`; it is no longer maintained.

## The setting

`/etc/cagility/policy.toml` (or the file named by `CAGILITY_POLICY`):

```toml
profile = "hybrid"          # classic | hybrid | hybrid-strict | pq-only
# ca_file = "private-ca.pem"  # optional; relative to this file. Default: Mozilla roots
```

`CAGILITY_PROFILE=...` overrides `profile` for one process. Unknown profiles or keys are errors.

| profile | groups offered | TLS |
|---|---|---|
| `classic` | X25519, P-256, P-384 | 1.2, 1.3 |
| `hybrid` (default) | X25519MLKEM768, P256MLKEM768, X25519, P-256 | 1.2, 1.3 |
| `hybrid-strict` | X25519MLKEM768, P256MLKEM768 | 1.3 |
| `pq-only` | MLKEM768 | 1.3 |

As servers, rustls picks the strongest shared group by its own ranking (post-quantum first, then
P-384), not by the order above.

## Using it

- **Rust**: `cagility::Policy::load()?.client_config()?` / `.server_config(cert, key)?`, then any
  rustls API, or the blocking helpers `cagility::connect` / `cagility::accept`.
- **C**: [include/cagility.h](include/cagility.h) has 10 functions. You make the socket, the
  library does the TLS. Link `target/release/libcagility.a` or the `.dylib`/`.so`. Example in
  [bindings/c/example.c](bindings/c/example.c).
- **Go** ([bindings/go](bindings/go)): `cagility.Dial(addr, name)`, `cagility.Client(conn, name)`,
  `srv.Accept(conn)`. Connections are `io.ReadWriteCloser` with `Info()`.
- **Python** ([bindings/python/cagility.py](bindings/python/cagility.py), ctypes):
  `cagility.connect(host, port)`, `cagility.client(sock, name)`, `Server(cert, key).accept(sock)`.

`conn.info()` is e.g. `TLSv1_3 X25519MLKEM768 TLS13_AES_256_GCM_SHA384`.

Clients built through the C ABI read the policy once per process. Restart a service to pick up
a profile switch.

## cagility-nginx

Helps move nginx from OpenSSL to rustls via
[rustls-openssl-compat](https://github.com/rustls/rustls-openssl-compat) (rustls-libssl, experimental).

```
cagility-nginx check /etc/nginx/nginx.conf     # per directive: ok / CHANGES / UNVERIFIED / BLOCKS
cagility-nginx rewrite /etc/nginx/nginx.conf   # prints changed files; never edits in place
cagility-nginx probe host:443                  # what does the server really negotiate?
cagility-nginx steps                           # install, enable, roll back
```

The verdicts come from rustls-libssl v0.2.3's function matrix and release notes. `rewrite` sets
`ssl_protocols` from the cagility policy and comments out directives that have no effect under
rustls. It marks blockers but leaves them active, so nothing security-relevant (OCSP, client
certs) disappears silently. Exit status: 0 ok, 1 blocked or probe failed, 2 usage error.

## cagility (CLI)

`cagility-cli` builds the `cagility` command. It replaces the former Go `cagility` v0.5.0 with the
same commands, flags, exit codes and output. Plan: [PLAN-rust-rewrite.md](PLAN-rust-rewrite.md).

```
cagility verify --targets targets.yaml --policy policy.yaml --out out/   # probe + policy + reports
cagility assess cbom.json                                                # static crypto inventory
cagility import --live out/cbom.json --cbomkit scan.json                 # merge CBOMs
cagility swap-simulate --targets targets.yaml --retire X25519            # what-if
cagility plan --adapter istio --manifest-dir ./manifests --out plan.json # also consul, openssl-policy, pr-bot
cagility apply --plan plan.json --out-dir ./pr-artifacts --out report.json
cagility rollback --receipt report.json
```

`plan --adapter cagility-profile --manifest-dir /etc/cagility` is new in the Rust version. It
rolls the profile in `policy.toml` (above) to the strictest one that offers the desired groups,
with the same waves, pr/direct modes and rollback as the other adapters. `plan --adapter nginx
--manifest-dir /etc/nginx` does the same for the `cagility-nginx rewrite` edits. It refuses to plan
while any directive blocks migration. Installing and enabling rustls-libssl stays a manual step
(`cagility-nginx steps`).

A verify policy rule can require a cagility profile instead of listing groups. Pointing it at the
services' own policy file means the check follows any profile switch:

```yaml
rules:
  - id: match-fleet-profile
    severity: high
    require: {profile: /etc/cagility/policy.toml}   # or a name: hybrid, hybrid-strict, classic
```

Exit status: 0 pass, 1 fail, 2 unknown under `--strict`, 3 error. `pr-bot` needs `gofmt` on PATH
to format the Go files it rewrites.

## cagility-proxy

A TLS-terminating sidecar for apps that can't link the library. It handles TLS under the policy
above and passes plain TCP to the app:

```
CAGILITY_POLICY=/etc/cagility/policy.toml cagility-proxy --listen 0.0.0.0:443 --upstream 127.0.0.1:8080 --cert cert.pem --key key.pem
```

It picks up a change to the policy file, cert or key within 2 seconds, with no restart. New
connections use the new profile; open ones are kept.

## cagility-control

A long-running controller with a web dashboard. It runs `cagility verify` on a schedule and shows
fleet posture, findings, run history and plans. Token-protected POSTs drive plan, apply (pr mode
only) and rollback. Config: [cagility-control/control.example.toml](cagility-control/control.example.toml).

```
cagility-control --config control.toml        # dashboard on http://127.0.0.1:8088
curl -XPOST -H "Authorization: Bearer $TOKEN" localhost:8088/api/plan -d '{"adapter":"cagility-profile","host_config":"/etc/cagility/policy.toml"}'
```

## Tests

`./test.sh` builds everything and runs the Rust, C and Python tests, plus the Go binding's tests
when Go is installed. Needs Rust, Python 3 and a C compiler. Test certificates are in `tests/certs` (test-only CA).

`tests/parity.sh` (optional) diffs `cagility` against the legacy Go v0.5.0 binary (`CAGILITY_GO`, default
`~/go/bin/cagility`) on its testdata, local openssl test servers and every adapter. It skips when
the Go binary is missing.
