# jtorproxy

A local SOCKS5 proxy for [JDownloader](https://jdownloader.org) that routes all traffic through
Tor, using an embedded Rust Tor client ([`arti-client`](https://crates.io/crates/arti-client)).
No external `tor` binary is needed.

This replaces the former standalone download manager that used to live in this repository.
That code was a dead end. Using JDownloader as the download engine and putting Tor underneath
it works much better.

## What it does

- SOCKS5 multiplexer on `127.0.0.1:9999`
- Reconnect endpoint `http://127.0.0.1:9998/reconnect` for JDownloader (LiveHeader)
- Writes the JDownloader proxy and reconnect configuration and starts JDownloader if needed
- Small GUI with status, health and bootstrap progress

## Build and run

```bash
cargo build --release
./target/release/jtorproxy
```

## Security audit: does everything go through Tor?

Date: 2026-12-06. Scope: `src/main.rs` plus a runtime measurement.
**Result: no path around Tor was found in the source code.**

### Source code

- **Data path:** every connection goes through `identity.connect((host, port))` (arti).
  Host names are resolved by the Tor exit, so there are no local DNS lookups. The pump only
  copies bytes between the client and the Tor stream.
- **Sockets:** there are no direct outbound sockets. The listeners (`:9999`, `:9998`) bind to
  `127.0.0.1`. The JDownloader liveness check (`9665`/`9666`) stays local.
- **HTTP clients:** `reqwest`, `ureq`, `hyper` and `curl` are absent from `Cargo.lock`.
  `native-tls` and `openssl` are dependencies of arti.
- **Processes:** the only processes started are `java -jar JDownloader.jar` and
  `open -a "Tor Browser"` for captcha URLs. Only `http://127.0.0.1:.../captcha/...` is allowed.
- **JDownloader configuration:** the proxy list contains `NONE` (disabled) and
  `SOCKS5 127.0.0.1:9999` (enabled).

### Runtime measurement (snapshot)

- JDownloader only had connections to `127.0.0.1:9999`: nothing to the internet, no UDP sockets.
- The proxy process only had outbound connections to Tor relays.
- `check.torproject.org` reported `IsTor: true` through port `9999`.

### Limits

- Only TCP and UDP sockets of the processes were checked, not packet contents.
- A leak could still come from JDownloader itself (plugins, updater, or a re-enabled direct
  connection). This program cannot prevent that. Repeat the check after restarts or
  settings changes.
- IPv6 destination addresses are formatted incorrectly (16 hex groups) and fail. That is a
  bug, not a leak.
- On startup the program overwrites the JDownloader configuration, including
  `autostartdownloadoption=ALWAYS`.
- The wait-time and rotation logic (`is_hard_limit`, `rotate_circuits`) was not audited
  for leaks.
