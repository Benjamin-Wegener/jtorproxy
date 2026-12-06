# jtorproxy

A local SOCKS5 proxy that routes [JDownloader](https://jdownloader.org) through Tor,
using an embedded Rust Tor client ([`arti-client`](https://crates.io/crates/arti-client)).
No external `tor` binary is needed.

This replaces the former standalone download manager that used to live in this repository.
That code was a dead end. Using JDownloader as the download engine and putting Tor underneath
it works much better.

## What it does

- SOCKS5 listener on `127.0.0.1:9999`: one Tor circuit per destination host by default
  (configurable: one per connection), so chunked downloads keep a stable exit IP. In
  per-connection mode the relay pool grows gradually toward at least
  `jdMaxDownloads` x `jdMaxChunks` identities (one new identity per monitor tick
  while demand exceeds the pool, never in a jump). A per-stream keepalive closes
  stale or persistently slow connections. A minute probe refreshes one random
  usable relay with fresh circuits; good relays simply stay, bad ones are
  caught by the normal connect-failure quarantine
- Reconnect endpoint `http://127.0.0.1:9998/reconnect` for JDownloader (LiveHeader): every call
  builds fresh circuits
- Writes the JDownloader proxy and reconnect configuration, and starts JDownloader if needed
- Stall detection (rotates circuits when nothing flows despite a queue), health tracking
  for the 10 relay identities (failing relays are avoided for new streams) and an
  optional speed watchdog that restarts JDownloader after sustained low throughput
- Optional global throttle, Markdown export of the JDownloader link list, captcha URLs are
  opened in Tor Browser only
- Small GUI with status, relay table, settings and a debug log

## Requirements

- [Rust](https://rustup.rs) (stable) to build
- Java on your `PATH` to let jtorproxy start JDownloader
- A JDownloader 2 installation (the folder that contains `JDownloader.jar`)

## Build

```bash
cargo build --release
```

On macOS, unset the conflicting toolchain variables first if they are set in your shell:

```bash
env -u DEVELOPER_DIR -u CC -u CXX cargo build --release
```

The binary is `target/release/jtorproxy` (`jtorproxy.exe` on Windows).

## Run

Start it from inside your JDownloader folder, or tell it where JDownloader lives:

```bash
cd /path/to/JDownloader
/path/to/jtorproxy/target/release/jtorproxy
```

```bash
jtorproxy --jd-dir /path/to/JDownloader
# or
JDOWNLOADER_DIR=/path/to/JDownloader jtorproxy
```

The JDownloader folder is looked up in this order: `--jd-dir`, `JDOWNLOADER_DIR`, the current
directory, the directory of the executable and its parent directories. All paths are relative to
that folder, nothing is hard-coded.

On start jtorproxy:

1. writes the proxy list (direct connection disabled, `SOCKS5 127.0.0.1:9999` enabled) and the
   reconnect settings into `<JDownloader>/cfg/` and sets download autostart to `ALWAYS`,
2. starts JDownloader if it is not running,
3. bootstraps Tor (the first start can take a minute; connections wait until it is ready).

Files created by jtorproxy live in `<JDownloader>/jtorproxy/`: `jtorproxy.properties`
(settings, written by the GUI) and `jtorproxy.log`. Only one instance can run at a time.

Back up your `cfg/` folder first if you care about your current JDownloader settings.

## Settings (`jtorproxy.properties`)

| Key | Default | Meaning |
| --- | --- | --- |
| `maxAutoRetries` | `100` | Maximum automatic switches/restarts (`0` = unlimited) |
| `autoOpenCaptcha` | `true` | Open JDownloader captcha URLs in Tor Browser (macOS) |
| `speedWatchdogEnabled` | `true` | Restart JDownloader after sustained low throughput |
| `speedMaxKibs` | `4096` | Reference speed for the watchdog threshold (KiB/s) |
| `speedMinPct` | `5` | Threshold in percent of `speedMaxKibs` |
| `speedMinSecs` | `150` | Seconds below the threshold before a restart |
| `throttleEnabled` | `true` | Limit the total proxy throughput |
| `throttleMaxKibs` | `4096` | Throttle limit (KiB/s) |
| `isolationMode` | `per-host` | Circuit isolation: `per-host` (one exit per destination host, fixed pool of 10) or `per-connection` (own exit per stream, pool grows gradually to at least `jdMaxDownloads` x `jdMaxChunks`) |
| `jdMaxDownloads` | _(from JD)_ | Max simultaneous downloads in JDownloader (1-20); the proxy writes this into JDownloader's `maxsimultanedownloads` |
| `jdMaxChunks` | _(from JD)_ | Connections (chunks) per download in JDownloader (1-20); the proxy writes this into JDownloader's `maxchunksperfile` |

There is deliberately no connection limit. Circuit isolation is configurable in the GUI
(`Circuit per`) or via `isolationMode`: in `per-host` mode (default) all connections to
the same host share one exit, so the chunks of a download keep a stable IP; in
`per-connection` mode every stream gets its own exit. Each stream also has a keepalive
(stale streams with no data for 90 s in both directions are closed; streams averaging
below ~2 KiB/s after the first 60 s are closed; JDownloader re-opens connections on its
own when it still needs them).

The proxy manages JDownloader's download concurrency: on first run it adopts JD's
current `maxsimultanedownloads` / `maxchunksperfile`, from then on the two GUI fields
(`JD max downloads`, `JD chunks per download`) are the source of truth — the proxy
writes them into JDownloader's settings and restarts JDownloader to apply them.
Change them in the proxy GUI, not in JDownloader.

## Security audit: does everything go through Tor?

Date: 2026-12-06. Scope: the previous source version plus a runtime measurement.
**Result: no path around Tor was found.** After the audit the code was made portable and
translated; the data path was not changed.

### Source code

- **Data path:** every connection goes through an isolated arti client: in `per-host`
  mode (default) one cached client per destination host, in `per-connection` mode a
  newly isolated client per stream. No new network code was added for this — only the
  client selection and a host-keyed client cache changed.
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

## Responsible use

Tor is a volunteer-run network. Do not use jtorproxy to bypass hoster limits or to run
bandwidth-heavy bulk downloads, and follow the terms of the services you use.

## License

[MIT](LICENSE)
