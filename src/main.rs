//! jtorproxy: a local SOCKS5 proxy that routes JDownloader through Tor, using an
//! embedded Rust Tor client (arti-client). No external `tor` binary is needed.
//!
//! * A pool of logical relay identities behind a single SOCKS5 listener on
//!   127.0.0.1:9999. Circuit isolation is configurable: per-host mode (default)
//!   pins one exit per destination host with a fixed pool of 10 relays,
//!   per-connection mode gives every stream its own fresh Tor circuit and grows
//!   the pool gradually toward at least downloads x chunks per download.
//!   Relay selection stays sticky per host hash + epoch.
//! * Reconnect endpoint http://127.0.0.1:9998/reconnect for JDownloader (LiveHeader):
//!   every call builds fresh circuits.
//! * JDownloader control: writes the reconnect/proxy configuration, starts/restarts JD.
//! * Health: per-relay failure and slowness detection with quarantine.
//! * Speed watchdog (configurable): sustained low throughput -> JD restart.
//! * Markdown export of all JD links (downloadList / linkcollector).
//! * Captcha helper: opens the newest local JD captcha URL in Tor Browser only.
//! * GUI (egui): status, relay table, watchdog/throttle settings, buttons, debug log.
//! * Single-instance lock: a second instance exits immediately.
//!
//! Everything goes through Tor (arti). There is no direct fallback and no
//! default-browser fallback.
//!
//! Where is JDownloader? The program looks for `JDownloader.jar` in this order:
//! `--jd-dir <path>`, the `JDOWNLOADER_DIR` environment variable, the current
//! directory, the directory of the executable and its parent directories.

use anyhow::Context;
use arti_client::TorClient;
use eframe::egui;
use futures::StreamExt;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{
    atomic::{AtomicBool, AtomicI64, AtomicU64, AtomicUsize, Ordering},
    Arc, Mutex, OnceLock,
};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tor_rtcompat::PreferredRuntime;

/// A Tor client handle: clones are cheap, `isolated_client()` returns a fresh
/// identity (new circuits from now on); already open streams stay untouched.
type ArtiHandle = Arc<TorClient<PreferredRuntime>>;

// --------------------------------------------------------------- Constants
const HOST: &str = "127.0.0.1";
const LISTEN_PORT: u16 = 9999;
const RECONNECT_PORT: u16 = 9998;
/// Relay pool floor: per-host mode always uses this many relay identities.
const MIN_RELAYS: usize = 10;
/// Relay pool ceiling: 20 max downloads x 20 max chunks per download.
const MAX_RELAYS: usize = 400;

/// Desired relay pool size: per-connection mode scales with JDownloader
/// concurrency (at least downloads x chunks, at least MIN_RELAYS), per-host
/// mode uses the fixed floor.
fn desired_relay_count(s: &Settings) -> usize {
    if s.isolation == IsolationMode::PerConnection {
        let need = (s.jd_max_downloads.max(1) * s.jd_max_chunks.max(1)) as usize;
        need.clamp(MIN_RELAYS, MAX_RELAYS)
    } else {
        MIN_RELAYS
    }
}
const RELAY_MAX_FAILS: u64 = 5;
const RELAY_BAN_MS: u64 = 5 * 60 * 1000;
// Minute probe: every PROBE_INTERVAL_MS one random usable relay gets fresh
// circuits. Good ones simply stay; bad ones are caught by the normal health
// path (connect failures -> quarantine). Never a full rotation.
const PROBE_INTERVAL_MS: i64 = 60_000;

/// Picks a pseudo-random index below `usable_len` (xorshift64*, no extra
/// dependency for a single index) and advances the state.
fn probe_pick(state: &mut u64, usable_len: usize) -> usize {
    let mut x = state.wrapping_add(0x9E3779B97F4A7C15);
    if x == 0 {
        x = 0x2545F4914F6CDD1D;
    }
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    *state = x;
    (x >> 11) as usize % usable_len.max(1)
}
// Per-connection keepalive: grace period with no kicks, idle read timeout
// (stale streams), and minimum average throughput afterwards (slow streams).
const STREAM_GRACE_SECS: f64 = 60.0;
const STREAM_IDLE_TIMEOUT_SECS: u64 = 90;
const STREAM_SLOW_FLOOR_BPS: f64 = 2.0 * 1024.0;

/// True when a stream this old and this small should be kicked as too slow:
/// past the grace period and below the throughput floor on average.
/// Callers pass the effective age (wall time minus throttled waits) so the
/// global throttle never makes a stream look slow.
fn stream_too_slow(elapsed_secs: f64, bytes: u64) -> bool {
    elapsed_secs > STREAM_GRACE_SECS && (bytes as f64) < elapsed_secs * STREAM_SLOW_FLOOR_BPS
}

// --------------------------------------------------------------- Paths
static JD_DIR: OnceLock<PathBuf> = OnceLock::new();

fn has_jd_jar(dir: &Path) -> bool {
    dir.join("JDownloader.jar").is_file()
}

/// Finds the JDownloader directory (see the module documentation for the order).
fn find_jd_dir() -> Option<PathBuf> {
    let args: Vec<String> = std::env::args().collect();
    if let Some(i) = args.iter().position(|a| a == "--jd-dir") {
        if let Some(p) = args.get(i + 1) {
            return Some(PathBuf::from(p));
        }
    }
    if let Ok(p) = std::env::var("JDOWNLOADER_DIR") {
        if !p.is_empty() {
            return Some(PathBuf::from(p));
        }
    }
    let mut starts: Vec<PathBuf> = vec![];
    if let Ok(cwd) = std::env::current_dir() {
        starts.push(cwd);
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            starts.push(dir.to_path_buf());
        }
    }
    for start in starts {
        for dir in start.ancestors().take(5) {
            if has_jd_jar(dir) {
                return Some(dir.to_path_buf());
            }
        }
    }
    None
}

fn jd_dir() -> PathBuf {
    JD_DIR
        .get_or_init(|| {
            find_jd_dir()
                .or_else(|| std::env::current_dir().ok())
                .unwrap_or_else(|| PathBuf::from("."))
        })
        .clone()
}
fn cfg_dir() -> PathBuf {
    jd_dir().join("cfg")
}
/// Our own files (settings, log) live in `<JDownloader>/jtorproxy/`.
fn data_dir() -> PathBuf {
    jd_dir().join("jtorproxy")
}
fn settings_file() -> PathBuf {
    data_dir().join("jtorproxy.properties")
}
fn log_file() -> PathBuf {
    data_dir().join("jtorproxy.log")
}
fn lock_file() -> PathBuf {
    std::env::temp_dir().join("jtorproxy.lock")
}
fn home_dir() -> PathBuf {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir)
}
fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

// --------------------------------------------------------------- Settings
/// Scope of Tor circuit isolation for new streams.
#[derive(Debug, Clone, Copy, PartialEq)]
enum IsolationMode {
    /// All connections to the same destination host share one exit
    /// (one download = one exit in the normal single-host case).
    PerHost,
    /// Every stream gets its own fresh circuit and usually its own exit.
    PerConnection,
}

impl IsolationMode {
    fn parse(s: &str) -> Self {
        match s.trim().to_lowercase().as_str() {
            "per-connection" | "perconnection" | "connection" => Self::PerConnection,
            _ => Self::PerHost,
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::PerHost => "per-host",
            Self::PerConnection => "per-connection",
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
struct Settings {
    max_auto_retries: i32,
    auto_open_captcha: bool,
    speed_watchdog_enabled: bool,
    speed_max_kibs: i64,
    speed_min_pct: i64,
    speed_min_secs: i64,
    throttle_enabled: bool,
    throttle_max_kibs: i64,
    isolation: IsolationMode,
    /// Max simultaneous downloads, written into JDownloader's settings.
    /// 0 = unmanaged (adopted from JDownloader on first run).
    jd_max_downloads: i64,
    /// Chunks (connections) per download, written into JDownloader's settings.
    /// 0 = unmanaged (adopted from JDownloader on first run).
    jd_max_chunks: i64,
}

/// JDownloader-side download limits managed by the proxy (1..20).
const JD_LIMIT_MAX: i64 = 20;

impl Default for Settings {
    fn default() -> Self {
        Self {
            max_auto_retries: 100,
            auto_open_captcha: true,
            speed_watchdog_enabled: true,
            speed_max_kibs: 4096,
            speed_min_pct: 5,
            speed_min_secs: 150,
            throttle_enabled: true,
            throttle_max_kibs: 4096,
            isolation: IsolationMode::PerHost,
            jd_max_downloads: 0,
            jd_max_chunks: 0,
        }
    }
}

/// Parses settings from properties text. Unknown keys (including the removed
/// `maxConnections` / `speedMaxConn` keys) are ignored.
fn parse_settings(text: &str) -> Settings {
    let mut s = Settings::default();
    for line in text.lines() {
        let line = line.trim();
        let mut kv = line.splitn(2, '=');
        let (k, v) = (kv.next().unwrap_or(""), kv.next().unwrap_or("").trim());
        let pi = |d: i64| v.parse::<i64>().unwrap_or(d);
        match k {
            "maxAutoRetries" => s.max_auto_retries = pi(100) as i32,
            "autoOpenCaptcha" => s.auto_open_captcha = v != "false",
            "speedWatchdogEnabled" => s.speed_watchdog_enabled = v != "false",
            "speedMaxKibs" => s.speed_max_kibs = pi(4096).max(128),
            "speedMinPct" => s.speed_min_pct = pi(5).clamp(1, 100),
            "speedMinSecs" => s.speed_min_secs = pi(150).max(10),
            "throttleEnabled" => s.throttle_enabled = v != "false",
            "throttleMaxKibs" => s.throttle_max_kibs = pi(4096).max(16),
            "isolationMode" => s.isolation = IsolationMode::parse(v),
            "jdMaxDownloads" => s.jd_max_downloads = pi(0).clamp(0, JD_LIMIT_MAX),
            "jdMaxChunks" => s.jd_max_chunks = pi(0).clamp(0, JD_LIMIT_MAX),
            _ => {}
        }
    }
    s
}

/// Reads one numeric limit from JDownloader's GeneralSettings file.
fn read_jd_limit(key: &str) -> Option<i64> {
    let text = std::fs::read_to_string(cfg_dir().join("org.jdownloader.settings.GeneralSettings.json")).ok()?;
    let v: serde_json::Value = serde_json::from_str(&text).ok()?;
    v.get(key)?.as_i64()
}

impl Settings {
    fn load() -> Self {
        let text = std::fs::read_to_string(settings_file()).unwrap_or_default();
        let mut s = parse_settings(&text);
        // Adopt JDownloader's current limits once, so a fresh proxy follows
        // JD instead of guessing values.
        let mut adopted = false;
        if s.jd_max_downloads == 0 {
            if let Some(v) = read_jd_limit("maxsimultanedownloads") {
                s.jd_max_downloads = v.clamp(1, JD_LIMIT_MAX);
                adopted = true;
            }
        }
        if s.jd_max_chunks == 0 {
            if let Some(v) = read_jd_limit("maxchunksperfile") {
                s.jd_max_chunks = v.clamp(1, JD_LIMIT_MAX);
                adopted = true;
            }
        }
        if adopted {
            s.save();
        }
        s
    }

    fn serialize(&self) -> String {
        format!(
            "maxAutoRetries={}\nautoOpenCaptcha={}\n\
             speedWatchdogEnabled={}\nspeedMaxKibs={}\n\
             speedMinPct={}\nspeedMinSecs={}\nthrottleEnabled={}\nthrottleMaxKibs={}\n\
             isolationMode={}\njdMaxDownloads={}\njdMaxChunks={}\n",
            self.max_auto_retries,
            self.auto_open_captcha,
            self.speed_watchdog_enabled,
            self.speed_max_kibs,
            self.speed_min_pct,
            self.speed_min_secs,
            self.throttle_enabled,
            self.throttle_max_kibs,
            self.isolation.as_str(),
            self.jd_max_downloads,
            self.jd_max_chunks,
        )
    }

    fn save(&self) {
        let _ = std::fs::create_dir_all(data_dir());
        let _ = std::fs::write(settings_file(), self.serialize());
    }
}

// --------------------------------------------------------------- Shared state
struct RelayHealth {
    fails: AtomicU64,
    banned_until_ms: AtomicI64,
    bytes: AtomicU64,
    hits: AtomicU64,
    prev_health_bytes: Mutex<u64>,
}

impl RelayHealth {
    fn new() -> Self {
        Self {
            fails: AtomicU64::new(0),
            banned_until_ms: AtomicI64::new(0),
            bytes: AtomicU64::new(0),
            hits: AtomicU64::new(0),
            prev_health_bytes: Mutex::new(0),
        }
    }
}

/// Token-bucket throttle (global across all streams): limits the total proxy
/// throughput to `throttle_max_kibs` KiB/s when `throttle_enabled`.
struct ThrottleState {
    tokens: f64,
    last: std::time::Instant,
}

/// Decrements the open-stream counter when dropped, so every exit path of
/// `handle_client` (including early SOCKS rejections) releases its slot.
struct ConnGuard(Arc<Shared>);

impl Drop for ConnGuard {
    fn drop(&mut self) {
        self.0.active_conns.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Upper bound for cached per-host Tor clients (one exit per host).
const MAX_HOST_CLIENTS: usize = 512;

struct Shared {
    settings: Mutex<Settings>,
    log_lines: Mutex<Vec<String>>,
    throttle: Mutex<ThrottleState>,
    tor: Mutex<Option<ArtiHandle>>,
    /// Logical relay identities (arti isolated clients), index 0..10.
    identities: Mutex<Vec<Option<ArtiHandle>>>,
    /// Cached per-host clients (per-host isolation): one exit per host.
    /// Cleared whenever circuits rotate so reconnects take effect.
    host_clients: Mutex<HashMap<String, ArtiHandle>>,
    epoch: AtomicU64,
    health: Vec<RelayHealth>,
    active_conns: AtomicUsize,
    auto_retry_count: Mutex<i32>,
    max_retries_reached: Mutex<bool>,
    last_auto_reconnect_ms: AtomicI64,
    last_auto_jd_restart_ms: AtomicI64,
    last_effective_reconnect_ms: AtomicI64,
    reconnect_count_hour: Mutex<i32>,
    reconnect_window_start_ms: AtomicI64,
    stall_ticks: Mutex<u64>,
    speed_low_since_ms: AtomicI64,
    last_probe_ms: AtomicI64,
    probe_seed: AtomicU64,
    speed_watch_info: Mutex<String>,
    bootstrap_info: Mutex<String>,
    jd_status: Mutex<String>,
    jd_queue: Mutex<String>,
    jd_error: Mutex<String>,
    last_reconnect_info: Mutex<String>,
    last_captcha_url: Mutex<Option<String>>,
    last_opened_captcha: Mutex<Option<String>>,
}

impl Shared {
    fn new() -> Arc<Self> {
        let settings = Settings::load();
        // Health is pre-allocated for the largest possible pool. The pool
        // itself starts at the floor and grows one identity per monitor tick
        // toward the target while demand exceeds it: the configured maximum
        // is reached slowly, never in a jump.
        Arc::new(Self {
            settings: Mutex::new(settings),
            log_lines: Mutex::new(Vec::new()),
            throttle: Mutex::new(ThrottleState {
                tokens: 0.0,
                last: std::time::Instant::now(),
            }),
            tor: Mutex::new(None),
            identities: Mutex::new((0..MIN_RELAYS).map(|_| None).collect()),
            host_clients: Mutex::new(HashMap::new()),
            epoch: AtomicU64::new(0),
            health: (0..MAX_RELAYS).map(|_| RelayHealth::new()).collect(),
            active_conns: AtomicUsize::new(0),
            auto_retry_count: Mutex::new(0),
            max_retries_reached: Mutex::new(false),
            last_auto_reconnect_ms: AtomicI64::new(0),
            last_auto_jd_restart_ms: AtomicI64::new(0),
            last_effective_reconnect_ms: AtomicI64::new(0),
            reconnect_count_hour: Mutex::new(0),
            reconnect_window_start_ms: AtomicI64::new(now_ms()),
            stall_ticks: Mutex::new(0),
            speed_low_since_ms: AtomicI64::new(0),
            last_probe_ms: AtomicI64::new(0),
            probe_seed: AtomicU64::new(now_ms() as u64 ^ (std::process::id() as u64)),
            speed_watch_info: Mutex::new("OK".to_string()),
            bootstrap_info: Mutex::new("Bootstrap: starting...".to_string()),
            jd_status: Mutex::new("starting...".to_string()),
            jd_queue: Mutex::new("Queue: ?".to_string()),
            jd_error: Mutex::new("-".to_string()),
            last_reconnect_info: Mutex::new("-".to_string()),
            last_captcha_url: Mutex::new(None),
            last_opened_captcha: Mutex::new(None),
        })
    }

    fn log(&self, msg: String) {
        println!("[jtorproxy] {msg}");
        let line = format!("[{}] {msg}\n", now_ms());
        let _ = std::fs::create_dir_all(data_dir());
        let _ = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(log_file())
            .and_then(|mut f| {
                use std::io::Write as _;
                f.write_all(line.as_bytes())
            });
        let mut lines = self.log_lines.lock().unwrap();
        lines.push(msg);
        if lines.len() > 500 {
            lines.drain(0..100);
        }
    }
}

// --------------------------------------------------------------- Single-instance lock
/// Only one instance at a time: a second instance exits immediately (code 2)
/// without disturbing the running one. The lock lives in the system temp dir.
fn acquire_single_instance_lock() {
    use fs2::FileExt;
    let f = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .open(lock_file())
        .expect("lock file could not be created");
    match f.try_lock_exclusive() {
        Ok(()) => {}
        Err(_) => {
            eprintln!(
                "jtorproxy is already running (lock {} is held) -> exiting.",
                lock_file().display()
            );
            std::process::exit(2);
        }
    }
    // Keep the file open for the whole process lifetime (the OS lock ends with the process).
    std::mem::forget(f);
}

// --------------------------------------------------------------- Tor bootstrap
async fn bootstrap_tor(shared: &Arc<Shared>) {
    shared.log("Bootstrapping arti Tor client...".to_string());
    let client: ArtiHandle = match TorClient::builder()
        .create_unbootstrapped()
        .context("create Tor client")
    {
        Ok(c) => c,
        Err(e) => {
            shared.log(format!("Creating the arti client failed: {e:#}"));
            return;
        }
    };
    // Log progress instead of waiting silently: the percentage goes to the shared
    // state (GUI status) and every 10 % plus on blockages into the log.
    *shared.bootstrap_info.lock().unwrap() = "Bootstrap: 0%".to_string();
    let progress = tokio::spawn({
        let s = shared.clone();
        let c = client.clone();
        async move {
            let mut events = c.bootstrap_events();
            let mut last_logged: u8 = 0;
            let mut last_blockage: Option<String> = None;
            while let Some(st) = events.next().await {
                let pct = (st.as_frac() * 100.0).round() as u8;
                *s.bootstrap_info.lock().unwrap() = format!("Bootstrap {pct}%: {st}");
                if pct / 10 != last_logged / 10 {
                    last_logged = pct;
                    s.log(format!("arti bootstrap {pct}%: {st}"));
                }
                let blockage = st.blocked().map(|b| b.to_string());
                if blockage.is_some() && blockage != last_blockage {
                    s.log(format!(
                        "arti bootstrap blocked: {}",
                        blockage.clone().unwrap_or_default()
                    ));
                }
                last_blockage = blockage;
            }
        }
    });
    if let Err(e) = client.bootstrap().await {
        progress.abort();
        *shared.bootstrap_info.lock().unwrap() = format!("Bootstrap FAILED: {e:#}");
        shared.log(format!("arti bootstrap failed: {e:#} - proxy stays offline until restart."));
        return;
    }
    progress.abort();
    *shared.bootstrap_info.lock().unwrap() = "Bootstrap 100%: ready".to_string();
    reset_identities(shared, &client);
    shared.tor.lock().unwrap().replace(client);
    let n = shared.identities.lock().unwrap().len();
    shared.log(format!("arti Tor client ready ({n} isolated relay identities)."));
}

/// Rebuilds the pool with fresh isolated identities. Shrinks to the currently
/// desired size (a lowered limit), but never grows in a jump: regrowth toward
/// the target happens one identity per monitor tick (see monitor_loop).
fn reset_identities(shared: &Arc<Shared>, handle: &ArtiHandle) {
    let want = desired_relay_count(&shared.settings.lock().unwrap());
    let mut ids = shared.identities.lock().unwrap();
    if ids.len() > want {
        ids.truncate(want);
    }
    for slot in ids.iter_mut() {
        *slot = Some(handle.isolated_client());
    }
}

/// Fresh circuits: new isolated identities and a new epoch.
fn rotate_circuits(shared: &Arc<Shared>, reason: &str) {
    let client_opt = shared.tor.lock().unwrap();
    if let Some(handle) = client_opt.as_ref() {
        reset_identities(shared, handle);
    } else {
        // No Tor client yet: shrink only, so bootstrap starts small and the
        // pool grows gradually instead of jumping to the target.
        let want = desired_relay_count(&shared.settings.lock().unwrap());
        let mut ids = shared.identities.lock().unwrap();
        if ids.len() > want {
            ids.truncate(want);
        }
    }
    drop(client_opt);
    // Drop cached per-host exits as well, or reconnects would keep the old ones.
    shared.host_clients.lock().unwrap().clear();
    shared.epoch.fetch_add(1, Ordering::SeqCst);
    shared
        .last_auto_reconnect_ms
        .store(now_ms(), Ordering::SeqCst);
    shared.log(format!("Relay switch ({reason}) -> new circuits (new epoch)."));
}

// --------------------------------------------------------------- JD helpers
fn is_tcp_open(port: u16, timeout_ms: u64) -> bool {
    std::net::TcpStream::connect_timeout(
        &SocketAddr::from(([127, 0, 0, 1], port)),
        Duration::from_millis(timeout_ms),
    )
    .is_ok()
}

fn jd_alive() -> bool {
    is_tcp_open(9666, 800) || is_tcp_open(9665, 800)
}

/// Writes ReconnectConfig + LiveHeader + the SOCKS proxy :9999 (a complete set, so
/// JD does not merge old fail counters). Only writes files, no network access.
fn configure_jdownloader(shared: &Arc<Shared>) {
    let _ = std::fs::create_dir_all(cfg_dir());
    let reconnect = serde_json::json!({
        "reconnectallowedtointerruptresumabledownloads": true,
        "successcounter": 0, "failedcounter": 0, "globalfailedcounter": 0,
        "autoreconnectenabled": true, "activepluginid": "httpliveheader",
        "downloadcontrollerprefersreconnectenabled": true,
        "secondsbeforefirstipcheck": 25, "ipcheckusesproxyenabled": true,
        "ipcheckgloballydisabled": false, "ipcheckconnecttimeout": 5000,
        "ipcheckreadtimeout": 15000, "maxreconnectretrynum": 30,
        "disableautoreconnectfails": 100,
    });
    let _ = std::fs::write(
        cfg_dir().join("jd.controlling.reconnect.ReconnectConfig.json"),
        serde_json::to_string(&reconnect).unwrap_or_default(),
    );
    let liveheader = serde_json::json!({
        "autoreplaceipenabled": true, "alreadysendtocollectserver3": false,
        "script": format!("[[[HSRC]]][[[STEP]]][[[REQUEST]]]GET /reconnect HTTP/1.1\r\nHost: 127.0.0.1:{RECONNECT_PORT}\r\n\r\n[[[/REQUEST]]][[[/STEP]]][[[/HSRC]]]"),
    });
    let _ = std::fs::write(
        cfg_dir().join("jd.controlling.reconnect.pluginsinc.liveheader.LiveHeaderReconnectSettings.json"),
        serde_json::to_string(&liveheader).unwrap_or_default(),
    );
    // Proxy list: an array with a disabled NONE entry and the enabled :9999 SOCKS5 entry,
    // including reconnectSupported/rangeRequestsSupported. Any other enabled entry
    // (e.g. NONE = direct) would be a leak; a wrong format is not accepted by JD.
    let none_entry = "{\"filter\":null,\"proxy\":{\"address\":null,\"password\":null,\"port\":80,\"type\":\"NONE\",\
        \"username\":null,\"connectMethodPrefered\":false,\"preferNativeImplementation\":false,\
        \"resolveHostName\":false},\"enabled\":false,\"pac\":false,\"rangeRequestsSupported\":true,\"reconnectSupported\":true}";
    let entry_9999 = "{\"filter\":null,\"proxy\":{\"address\":\"127.0.0.1\",\"password\":\"\",\"port\":9999,\
        \"type\":\"SOCKS5\",\"username\":\"\",\"connectMethodPrefered\":false,\
        \"preferNativeImplementation\":false,\"resolveHostName\":false},\
        \"enabled\":true,\"pac\":false,\"rangeRequestsSupported\":true,\"reconnectSupported\":true}";
    let _ = std::fs::write(
        cfg_dir().join("org.jdownloader.settings.InternetConnectionSettings.customproxylist.json"),
        format!("[{none_entry},{entry_9999}]"),
    );
    // Download autostart: JD must start downloads by itself after a (re)start,
    // otherwise the queue sits at 0 KiB/s and no watchdog can help.
    let general = cfg_dir().join("org.jdownloader.settings.GeneralSettings.json");
    if let Ok(text) = std::fs::read_to_string(&general) {
        if let Ok(mut v) = serde_json::from_str::<serde_json::Value>(&text) {
            let mut changed = false;
            if v.get("autostartdownloadoption").and_then(|x| x.as_str()) != Some("ALWAYS") {
                v["autostartdownloadoption"] = serde_json::Value::String("ALWAYS".to_string());
                changed = true;
            }
            if changed {
                if let Ok(out) = serde_json::to_string_pretty(&v) {
                    let _ = std::fs::write(&general, out);
                    shared.log("JD autostart enabled (autostartdownloadoption=ALWAYS).".to_string());
                }
            }
        }
    }
    // Download limits managed by the proxy (see settings jdMaxDownloads /
    // jdMaxChunks). JD applies them on its next start.
    write_jd_limits(shared);
    shared.log("JD configuration written (reconnect + proxy :9999).".to_string());
}

/// Patches a GeneralSettings JSON document with the proxy-managed JD download
/// limits (max simultaneous downloads, chunks per download) and download
/// autostart. Other keys are preserved. Returns None for unreadable input.
fn patch_general_settings(text: &str, dl: i64, ch: i64) -> Option<String> {
    let mut v: serde_json::Value = serde_json::from_str(text).ok()?;
    if !v.is_object() {
        return None;
    }
    v["maxsimultanedownloads"] = serde_json::Value::from(dl);
    v["maxchunksperfile"] = serde_json::Value::from(ch);
    if v.get("autostartdownloadoption").and_then(|x| x.as_str()) != Some("ALWAYS") {
        v["autostartdownloadoption"] = serde_json::Value::String("ALWAYS".to_string());
    }
    serde_json::to_string_pretty(&v).ok()
}

/// Writes the proxy-managed JD download limits (max simultaneous downloads,
/// chunks per download). An existing file is only patched, never replaced;
/// a missing file is created minimally (JD fills in its own defaults for the
/// rest on first launch). Unreadable files are left untouched. Does nothing
/// while the limits are unmanaged (both zero).
fn write_jd_limits(shared: &Arc<Shared>) {
    let (dl, ch) = {
        let s = shared.settings.lock().unwrap();
        (s.jd_max_downloads, s.jd_max_chunks)
    };
    if dl <= 0 || ch <= 0 {
        return;
    }
    let path = cfg_dir().join("org.jdownloader.settings.GeneralSettings.json");
    let text = match std::fs::read_to_string(&path) {
        Ok(t) => t,
        Err(_) => String::from("{}"),
    };
    if let Some(out) = patch_general_settings(&text, dl, ch) {
        if std::fs::write(&path, out).is_ok() {
            shared.log(format!("JD download limits set: {dl} simultaneous downloads, {ch} chunks per file."));
        }
    }
}

fn ensure_jdownloader_running(shared: &Arc<Shared>) {
    if jd_alive() {
        return;
    }
    let jar = jd_dir().join("JDownloader.jar");
    if !jar.is_file() {
        shared.log(format!("JDownloader.jar not found in {} - cannot start JD.", jd_dir().display()));
        return;
    }
    shared.log("JDownloader is not running -> starting JDownloader.jar.".to_string());
    if let Err(e) = std::process::Command::new("java")
        .arg("-jar")
        .arg(&jar)
        .current_dir(jd_dir())
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
    {
        shared.log(format!("Could not start `java` (is Java installed and on PATH?): {e}"));
    }
}

/// JD restart: SIGTERM first (graceful: the queue/state is saved), SIGKILL as a
/// last resort. The configuration is written while JD is stopped (no in-memory merge).
fn restart_jdownloader(shared: &Arc<Shared>, reason: &str) {
    shared.log(format!("JD restart ({reason}): stopping JDownloader ..."));
    let is_jd = |p: &sysinfo::Process| {
        let cmd = p
            .cmd()
            .iter()
            .map(|s| s.to_string_lossy().into_owned())
            .collect::<Vec<_>>()
            .join(" ");
        cmd.contains("JDownloader.jar")
    };
    let mut sys = sysinfo::System::new_all();
    for proc in sys.processes().values() {
        if is_jd(proc) {
            proc.kill_with(sysinfo::Signal::Term);
        }
    }
    // Wait up to 20 s for a clean exit, then clean up forcefully.
    for _ in 0..40 {
        sys.refresh_processes(sysinfo::ProcessesToUpdate::All, true);
        if !sys.processes().values().any(|p| is_jd(p)) && !jd_alive() {
            break;
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    sys.refresh_processes(sysinfo::ProcessesToUpdate::All, true);
    for proc in sys.processes().values() {
        if is_jd(proc) {
            shared.log(format!("JD process {} is hanging -> SIGKILL.", proc.pid()));
            proc.kill();
        }
    }
    std::thread::sleep(Duration::from_secs(2));
    configure_jdownloader(shared);
    ensure_jdownloader_running(shared);
    shared.log(format!("JD restart finished ({reason})."));
}

/// Summarizes the JD download queue from the newest downloadList*.zip.
fn read_queue_summary() -> String {
    let mut best: Option<PathBuf> = None;
    let mut best_n: i64 = -1;
    if let Ok(rd) = std::fs::read_dir(cfg_dir()) {
        for e in rd.flatten() {
            let n = e.file_name().to_string_lossy().into_owned();
            if let Some(num) = n.strip_prefix("downloadList").and_then(|s| s.strip_suffix(".zip")) {
                if let Ok(v) = num.parse::<i64>() {
                    if v > best_n {
                        best_n = v;
                        best = Some(e.path());
                    }
                }
            }
        }
    }
    let Some(list) = best else {
        return "Queue: ?".to_string();
    };
    let (mut files, mut bytes) = (0, 0u64);
    if let Ok(f) = std::fs::File::open(&list) {
        if let Ok(mut zf) = zip::ZipArchive::new(f) {
            for i in 0..zf.len() {
                if let Ok(ze) = zf.by_index(i) {
                    if ze.name().contains('_') {
                        files += 1;
                        bytes += ze.size();
                    }
                }
            }
        }
    }
    format!("Queue: {files} files ({:.1} MiB)", bytes as f64 / 1048576.0)
}

// --------------------------------------------------------------- SOCKS5 multiplexer :9999
fn java_hash(s: &str) -> i32 {
    let mut h: i32 = 0;
    for c in s.encode_utf16() {
        h = h.wrapping_mul(31).wrapping_add(c as i32);
    }
    h
}

fn relay_usable(shared: &Arc<Shared>, idx: usize) -> bool {
    if idx >= MAX_RELAYS {
        return false;
    }
    now_ms() >= shared.health[idx].banned_until_ms.load(Ordering::SeqCst)
}

fn record_fail(shared: &Arc<Shared>, idx: usize, reason: &str) {
    if idx >= MAX_RELAYS {
        return;
    }
    let n = shared.health[idx].fails.fetch_add(1, Ordering::SeqCst) + 1;
    if n >= RELAY_MAX_FAILS {
        shared.health[idx].fails.store(0, Ordering::SeqCst);
        quarantine(shared, idx, &format!("failed connects ({n}x): {reason}"));
    }
}

fn quarantine(shared: &Arc<Shared>, idx: usize, reason: &str) {
    let now = now_ms();
    let pool = shared.identities.lock().unwrap().len();
    let mut usable = 0;
    for i in 0..pool {
        if now >= shared.health[i].banned_until_ms.load(Ordering::SeqCst) {
            usable += 1;
        }
    }
    if usable <= 2 {
        // Never ban everything at once: only advance the epoch (traffic moves on)
        // and keep the identities (no storm of circuit rebuilds).
        shared.epoch.fetch_add(1, Ordering::SeqCst);
        shared.log(format!(
            "Relay #{idx} flagged ({reason}) -> epoch advanced, no ban (only {usable} usable)."
        ));
        return;
    }
    shared.health[idx]
        .banned_until_ms
        .store(now + RELAY_BAN_MS as i64, Ordering::SeqCst);
    // Only advance the epoch: traffic avoids this relay immediately while the
    // circuits of the other relays stay intact (no rebuild storm like a full rotation).
    shared.epoch.fetch_add(1, Ordering::SeqCst);
    shared
        .last_auto_reconnect_ms
        .store(now, Ordering::SeqCst);
    shared.log(format!(
        "Relay #{idx} quarantined ({reason}) -> epoch {}, banned for 5 min.",
        shared.epoch.load(Ordering::SeqCst)
    ));
}

/// Token bucket: blocks (async) until `n` bytes fit in the budget. Shared across
/// all streams, so the total proxy throughput stays <= the limit. Disabled = free.
async fn throttle_wait(shared: &Arc<Shared>, n: usize) {
    let rate_bps: f64 = {
        let s = shared.settings.lock().unwrap();
        if !s.throttle_enabled {
            return;
        }
        (s.throttle_max_kibs.max(16) as f64) * 1024.0
    };
    if n == 0 {
        return;
    }
    let wait_secs: f64 = {
        let mut th = shared.throttle.lock().unwrap();
        let now = std::time::Instant::now();
        let elapsed = now.duration_since(th.last).as_secs_f64().max(0.0);
        th.last = now;
        // Burst: at most 1 s of rate (short peaks are fine, the average equals the limit).
        th.tokens = (th.tokens + elapsed * rate_bps).min(rate_bps);
        th.tokens -= n as f64;
        if th.tokens >= 0.0 {
            return;
        }
        (-th.tokens) / rate_bps
    };
    if wait_secs > 0.0 {
        tokio::time::sleep(Duration::from_secs_f64(wait_secs.min(5.0))).await;
    }
}

async fn handle_client(shared: Arc<Shared>, mut down: tokio::net::TcpStream) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    // Counted while the stream is open (shown in the GUI status line); the
    // guard decrements the counter again on every exit path. There is no
    // connection limit.
    let _conc = shared.active_conns.fetch_add(1, Ordering::SeqCst) + 1;
    let _conn_guard = ConnGuard(shared.clone());
    let res: anyhow::Result<()> = async {
        down.set_nodelay(true)?;
        // 1) Greeting.
        let mut buf = [0u8; 2];
        down.read_exact(&mut buf).await?;
        if buf[0] != 0x05 {
            return Ok(());
        }
        let n = buf[1] as usize;
        let mut methods = vec![0u8; n];
        down.read_exact(&mut methods).await?;
        down.write_all(&[0x05, 0x00]).await?;
        // 2) CONNECT request.
        let mut head = [0u8; 4];
        down.read_exact(&mut head).await?;
        if head[0] != 0x05 || head[1] != 0x01 {
            down.write_all(&[0x05, 0x07, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
            return Ok(());
        }
        let host: String = match head[3] {
            0x01 => {
                let mut b = [0u8; 4];
                down.read_exact(&mut b).await?;
                format!("{}.{}.{}.{}", b[0], b[1], b[2], b[3])
            }
            0x03 => {
                let len = down.read_u8().await? as usize;
                let mut b = vec![0u8; len];
                down.read_exact(&mut b).await?;
                String::from_utf8_lossy(&b).into_owned()
            }
            0x04 => {
                let mut b = [0u8; 16];
                down.read_exact(&mut b).await?;
                std::net::Ipv6Addr::from(b).to_string()
            }
            _ => {
                down.write_all(&[0x05, 0x08, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
                return Ok(());
            }
        };
        let mut pb = [0u8; 2];
        down.read_exact(&mut pb).await?;
        let port = u16::from_be_bytes(pb);
        // Wait instead of rejecting: while arti is bootstrapping (no circuits yet) an
        // immediate error would make JD ban the proxy per host, and then no traffic
        // flows at all. Wait up to 120 s for ready identities before connecting.
        let mut waited = 0;
        loop {
            let ready = {
                let ids = shared.identities.lock().unwrap();
                ids.iter().any(|s| s.is_some())
            };
            if ready || waited >= 240 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
            waited += 1;
        }
        // Circuit isolation per stream: per-host mode reuses one cached exit per
        // destination host (one download = one exit in the normal single-host
        // case); per-connection mode derives a fresh isolated client per
        // attempt, so streams never share a circuit. Up to 3 attempts on
        // different relays: if a fresh circuit fails, take the next one
        // instead of returning an error right away.
        let isolation = shared.settings.lock().unwrap().isolation;
        // Snapshot of the relay pool: the pool can resize on rotation, so never
        // index the live vector in this loop.
        let parents: Vec<Option<ArtiHandle>> = shared.identities.lock().unwrap().clone();
        let pool = parents.len().max(1);
        let epoch = shared.epoch.load(Ordering::SeqCst);
        let start = (java_hash(&host.to_lowercase()) as i64 + epoch as i64).rem_euclid(pool as i64) as usize;
        let mut attempt_order: Vec<usize> = (0..pool).map(|a| (start + a) % pool).collect();
        // Usable relays first, banned ones last (emergency fallback instead of a total outage).
        attempt_order.sort_by_key(|&idx| !relay_usable(&shared, idx));
        let mut last_err = String::new();
        let mut connected: Option<(usize, ArtiHandle, arti_client::DataStream, bool)> = None;
        let mut tried = 0;
        for idx in attempt_order {
            if tried >= 3 {
                break;
            }
            let key = host.to_lowercase();
            let cached = if isolation == IsolationMode::PerHost {
                shared.host_clients.lock().unwrap().get(&key).cloned()
            } else {
                None
            };
            let (client, from_cache) = match cached {
                Some(c) => (c, true),
                None => {
                    let Some(parent) = parents.get(idx).and_then(|x| x.clone()) else {
                        continue;
                    };
                    (parent.isolated_client(), false)
                }
            };
            tried += 1;
            if !from_cache {
                shared.health[idx].hits.fetch_add(1, Ordering::SeqCst);
            }
            match tokio::time::timeout(Duration::from_secs(45), client.connect((host.as_str(), port))).await {
                Ok(Ok(s)) => {
                    if !from_cache {
                        shared.health[idx].fails.store(0, Ordering::SeqCst);
                    }
                    if isolation == IsolationMode::PerHost && !from_cache {
                        let mut map = shared.host_clients.lock().unwrap();
                        if map.len() >= MAX_HOST_CLIENTS {
                            map.clear();
                        }
                        map.insert(key, client.clone());
                    }
                    connected = Some((idx, client, s, from_cache));
                    break;
                }
                Ok(Err(e)) => {
                    last_err = format!("{e:#}");
                    if from_cache {
                        shared.host_clients.lock().unwrap().remove(&key);
                        shared.log(format!("Host exit for {host} failed ({last_err}) -> resolving a new exit."));
                    } else {
                        record_fail(&shared, idx, &format!("arti connect: {last_err}"));
                    }
                }
                Err(_) => {
                    last_err = "connect timeout 45s".to_string();
                    if from_cache {
                        shared.host_clients.lock().unwrap().remove(&key);
                        shared.log(format!("Host exit for {host} timed out -> resolving a new exit."));
                    } else {
                        record_fail(&shared, idx, "arti connect timeout 45s");
                    }
                }
            }
        }
        let (idx, _identity, up, via_cache) = match connected {
            Some(c) => c,
            None => {
                shared.log(format!("All relay attempts for {host}:{port} failed ({last_err}) -> SOCKS error."));
                let _ = down.write_all(&[0x05, 0x05, 0, 1, 0, 0, 0, 0, 0, 0]).await;
                return Ok(());
            }
        };
        down.write_all(&[0x05, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
        if via_cache {
            shared.log(format!("{host}:{port} connected via cached host exit."));
        } else if isolation == IsolationMode::PerHost {
            shared.log(format!("Relay #{idx} -> {host}:{port} connected (attempt {tried}/3, exit now pinned to host)."));
        } else {
            shared.log(format!("Relay #{idx} -> {host}:{port} connected (attempt {tried}/3)."));
        }
        // Counted pumping in both directions (real-time bytes for health/watchdog
        // monitoring; copy_bidirectional only reports at the end of the stream).
        let counter = &shared.health[idx].bytes;
        let t0 = std::time::Instant::now();
        // Keepalive state, shared by both pump directions: bytes forwarded on this
        // stream, wall time spent waiting in the global throttle, the last
        // activity timestamp, and the kick signal that ends both directions at
        // once. Kicks are clean breaks (never a relay failure): JDownloader
        // re-opens connections on its own when it still needs them.
        let stream_bytes = Arc::new(AtomicU64::new(0));
        let throttled_micros = Arc::new(AtomicU64::new(0));
        let last_activity_ms = Arc::new(AtomicU64::new(0));
        let kick_done = Arc::new(AtomicBool::new(false));
        let (kick_tx, kick_rx) = tokio::sync::watch::channel(false);
        // Log a kick exactly once per stream, then signal both directions to end.
        let log_kick = |msg: String| {
            if !kick_done.swap(true, Ordering::SeqCst) {
                shared.log(msg);
            }
            let _ = kick_tx.send(true);
        };
        // Throughput without throttled waits: the global throttle must not make a
        // stream look slow, or the keepalive would kick streams the throttle
        // itself slowed down.
        let effective_age_secs = || {
            (t0.elapsed().as_secs_f64()
                - throttled_micros.load(Ordering::SeqCst) as f64 / 1_000_000.0)
                .max(0.0)
        };
        let pump: anyhow::Result<()> = async {
            let (mut dr, mut dw) = tokio::io::split(down);
            let (mut ur, mut uw) = tokio::io::split(up);
            // Idle is measured across both directions: a download keeps
            // client->server quiet for hours, so a read timeout only kicks when
            // the other direction has been silent too. A kick ends both pump
            // directions at once via the watch channel.
            let mut kick_rx_up = kick_rx.clone();
            let up_task = async {
                use tokio::io::AsyncWriteExt as _;
                let mut buf = vec![0u8; 32768];
                loop {
                    let read = tokio::time::timeout(
                        Duration::from_secs(STREAM_IDLE_TIMEOUT_SECS),
                        dr.read(&mut buf),
                    );
                    tokio::select! {
                        _ = kick_rx_up.changed() => break,
                        res = read => {
                            let n = match res {
                                Err(_) => {
                                    // Only stale if the other direction is silent too:
                                    // a download keeps client->server quiet for hours.
                                    let idle_ms = (t0.elapsed().as_millis() as u64)
                                        .saturating_sub(last_activity_ms.load(Ordering::SeqCst));
                                    if idle_ms < STREAM_IDLE_TIMEOUT_SECS * 1000 {
                                        continue;
                                    }
                                    log_kick(format!(
                                        "Stream {host}:{port} kicked (idle over {STREAM_IDLE_TIMEOUT_SECS}s)."
                                    ));
                                    let _ = uw.shutdown().await;
                                    break;
                                }
                                Ok(Err(e)) => return Err(e.into()),
                                Ok(Ok(0)) => {
                                    let _ = uw.shutdown().await;
                                    break;
                                }
                                Ok(Ok(n)) => n,
                            };
                            last_activity_ms.store(t0.elapsed().as_millis() as u64, Ordering::SeqCst);
                            let w0 = std::time::Instant::now();
                            throttle_wait(&shared, n).await;
                            throttled_micros.fetch_add(
                                w0.elapsed().as_micros().min(u64::MAX as u128) as u64,
                                Ordering::SeqCst,
                            );
                            uw.write_all(&buf[..n]).await?;
                            uw.flush().await?;
                            counter.fetch_add(n as u64, Ordering::SeqCst);
                            let sent = stream_bytes.fetch_add(n as u64, Ordering::SeqCst) + n as u64;
                            let age = effective_age_secs();
                            if stream_too_slow(age, sent) {
                                log_kick(format!(
                                    "Stream {host}:{port} kicked (too slow: {:.1} KiB/s average).",
                                    sent as f64 / age.max(0.1) / 1024.0
                                ));
                                let _ = uw.shutdown().await;
                                break;
                            }
                        }
                    }
                }
                Ok::<(), anyhow::Error>(())
            };
            let mut kick_rx_down = kick_rx.clone();
            let down_task = async {
                use tokio::io::AsyncWriteExt as _;
                let mut buf = vec![0u8; 32768];
                loop {
                    let read = tokio::time::timeout(
                        Duration::from_secs(STREAM_IDLE_TIMEOUT_SECS),
                        ur.read(&mut buf),
                    );
                    tokio::select! {
                        _ = kick_rx_down.changed() => break,
                        res = read => {
                            let n = match res {
                                Err(_) => {
                                    // Only stale if the other direction is silent too:
                                    // an upload keeps server->client quiet for hours.
                                    let idle_ms = (t0.elapsed().as_millis() as u64)
                                        .saturating_sub(last_activity_ms.load(Ordering::SeqCst));
                                    if idle_ms < STREAM_IDLE_TIMEOUT_SECS * 1000 {
                                        continue;
                                    }
                                    log_kick(format!(
                                        "Stream {host}:{port} kicked (idle over {STREAM_IDLE_TIMEOUT_SECS}s)."
                                    ));
                                    let _ = dw.shutdown().await;
                                    break;
                                }
                                Ok(Err(e)) => return Err(e.into()),
                                Ok(Ok(0)) => {
                                    let _ = dw.shutdown().await;
                                    break;
                                }
                                Ok(Ok(n)) => n,
                            };
                            last_activity_ms.store(t0.elapsed().as_millis() as u64, Ordering::SeqCst);
                            let w0 = std::time::Instant::now();
                            throttle_wait(&shared, n).await;
                            throttled_micros.fetch_add(
                                w0.elapsed().as_micros().min(u64::MAX as u128) as u64,
                                Ordering::SeqCst,
                            );
                            dw.write_all(&buf[..n]).await?;
                            dw.flush().await?;
                            counter.fetch_add(n as u64, Ordering::SeqCst);
                            let sent = stream_bytes.fetch_add(n as u64, Ordering::SeqCst) + n as u64;
                            let age = effective_age_secs();
                            if stream_too_slow(age, sent) {
                                log_kick(format!(
                                    "Stream {host}:{port} kicked (too slow: {:.1} KiB/s average).",
                                    sent as f64 / age.max(0.1) / 1024.0
                                ));
                                let _ = dw.shutdown().await;
                                break;
                            }
                        }
                    }
                }
                Ok::<(), anyhow::Error>(())
            };
            let (r1, r2) = tokio::join!(up_task, down_task);
            let dt = t0.elapsed().as_secs_f64();
            let bytes = counter.load(Ordering::SeqCst);
            match (&r1, &r2) {
                (Ok(()), Ok(())) => shared.log(format!("Stream {host}:{port} ended after {dt:.1}s, relay bytes total {bytes}.")),
                _ => shared.log(format!("Stream {host}:{port} aborted after {dt:.1}s: up={:?} down={:?}.", r1.as_ref().err(), r2.as_ref().err())),
            }
            r1?;
            r2?;
            Ok(())
        }
        .await;
        if let Err(e) = pump {
            let msg = format!("{e:#}").to_lowercase();
            // A normal Tor close (response finished, circuit closed) is not a relay failure.
            let benign = msg.contains("not connected")
                || msg.contains("closed")
                || msg.contains("eof")
                || msg.contains("reset")
                || msg.contains("broken pipe");
            if benign {
                shared.log(format!("Stream {host}:{port} closed normally (Tor close)."));
            } else {
                record_fail(&shared, idx, &format!("stream aborted: {e:#}"));
            }
        }
        Ok(())
    }
    .await;
    if let Err(e) = res {
        let _ = e;
    }
}

async fn run_socks(shared: Arc<Shared>) {
    let lis = match tokio::net::TcpListener::bind((HOST, LISTEN_PORT)).await {
        Ok(l) => l,
        Err(e) => {
            shared.log(format!("Binding :{LISTEN_PORT} failed (is another instance running?): {e}"));
            return;
        }
    };
    let pool = shared.identities.lock().unwrap().len();
    shared.log(format!("SOCKS multiplexer on {HOST}:{LISTEN_PORT} ({pool} logical arti relays)."));
    loop {
        match lis.accept().await {
            Ok((s, _)) => {
                tokio::spawn(handle_client(shared.clone(), s));
            }
            Err(e) => {
                shared.log(format!("Accept error on :{LISTEN_PORT}: {e}"));
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
        }
    }
}

// --------------------------------------------------------------- Reconnect endpoint :9998
async fn run_reconnect(shared: Arc<Shared>) {
    let lis = match tokio::net::TcpListener::bind((HOST, RECONNECT_PORT)).await {
        Ok(l) => l,
        Err(e) => {
            shared.log(format!("Binding :{RECONNECT_PORT} failed: {e}"));
            return;
        }
    };
    shared.log(format!("Reconnect endpoint http://{HOST}:{RECONNECT_PORT}/reconnect"));
    loop {
        let (mut s, _) = match lis.accept().await {
            Ok(x) => x,
            Err(_) => continue,
        };
        let shared = shared.clone();
        tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let mut tmp = [0u8; 2048];
            let _ = tokio::time::timeout(Duration::from_secs(15), s.read(&mut tmp)).await;
            // EVERY call rotates (an OK without a switch made JD count failures).
            let now = now_ms();
            if now - shared.last_effective_reconnect_ms.load(Ordering::SeqCst) < 500 {
                shared.log("Reconnect hammering -> switching anyway.".to_string());
            }
            {
                let window = shared.reconnect_window_start_ms.load(Ordering::SeqCst);
                if now - window > 3600_000 {
                    shared.reconnect_window_start_ms.store(now, Ordering::SeqCst);
                    *shared.reconnect_count_hour.lock().unwrap() = 0;
                }
                *shared.reconnect_count_hour.lock().unwrap() += 1;
            }
            shared.last_effective_reconnect_ms.store(now, Ordering::SeqCst);
            rotate_circuits(&shared, "reconnect endpoint");
            let n = *shared.reconnect_count_hour.lock().unwrap();
            *shared.last_reconnect_info.lock().unwrap() =
                format!("Switch (epoch {}) | #{n}/h", shared.epoch.load(Ordering::SeqCst));
            let body = b"OK";
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = s.write_all(resp.as_bytes()).await;
            let _ = s.write_all(body).await;
        });
    }
}

// --------------------------------------------------------------- JD log scans
fn read_tail(path: &Path, max_bytes: u64) -> Option<String> {
    let data = std::fs::read(path).ok()?;
    let start = data.len().saturating_sub(max_bytes as usize);
    String::from_utf8_lossy(&data[start..]).into_owned().into()
}

fn newest_log_dirs() -> Vec<PathBuf> {
    let logs = jd_dir().join("logs");
    let mut dirs: Vec<(i64, PathBuf)> = vec![];
    if let Ok(rd) = std::fs::read_dir(&logs) {
        for e in rd.flatten() {
            if e.file_type().map(|t| t.is_dir()).unwrap_or(false) {
                let mt = e
                    .metadata()
                    .and_then(|m| m.modified())
                    .ok()
                    .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                    .map(|d| d.as_millis() as i64)
                    .unwrap_or(0);
                dirs.push((mt, e.path()));
            }
        }
    }
    dirs.sort_by(|a, b| b.0.cmp(&a.0));
    dirs.into_iter().take(2).map(|(_, p)| p).collect()
}

/// Scans the recent JD logs for known error messages. The result is only shown in
/// the GUI status line; it does not trigger any automatic action.
fn scan_jd_errors() -> Option<String> {
    // (search term in lower case, label). Some terms are the German texts of JD's own log.
    const TABLE: &[(&str, &str)] = &[
        ("you've reached your daily downloads limit", "daily download limit"),
        ("you have reached your daily downloads limit", "daily download limit"),
        ("daily downloads limit", "daily download limit"),
        ("error_ip_blocked", "host reports IP blocked"),
        ("download-timer-seconds", "host wait timer"),
        ("error_temp", "host temporarily unavailable"),
        ("temporarily unavailable", "host temporarily unavailable"),
        ("too many requests", "HTTP 429 (rate limit)"),
        ("limit reached", "limit reached"),
        ("ip blocked", "IP blocked"),
        ("just a moment", "Cloudflare challenge"),
        ("attention required", "Cloudflare block"),
        ("socks error", "SOCKS error"),
        ("socks5 error", "SOCKS error"),
        ("connection reset", "connection reset"),
        ("connection timed out", "connect timeout"),
        ("read timed out", "read timeout"),
        ("proxy error", "proxy error"),
        ("zu oft fehlgeschlagen", "reconnect disabled (fail counter full)"),
        ("auto-reconnect ist nun deaktiviert", "reconnect disabled (fail counter full)"),
        ("reconnect failed", "reconnect failed"),
        ("keine neue ip", "reconnect gave no new IP"),
        ("premium required", "premium required"),
        ("file not found", "file offline"),
    ];
    let cutoff = now_ms() - 15 * 60 * 1000;
    for dir in newest_log_dirs() {
        let mut logs: Vec<PathBuf> = vec![];
        if let Ok(rd) = std::fs::read_dir(&dir) {
            for e in rd.flatten() {
                let n = e.file_name().to_string_lossy().into_owned();
                if (n.contains(".log") || n.ends_with(".txt")) && !n.ends_with(".lck") {
                    logs.push(e.path());
                }
            }
        }
        logs.sort_by_key(|p| {
            std::cmp::Reverse(
                p.metadata()
                    .and_then(|m| m.modified())
                    .ok()
                    .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                    .map(|d| d.as_millis())
                    .unwrap_or(0),
            )
        });
        for f in logs {
            let mt = f
                .metadata()
                .and_then(|m| m.modified())
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_millis() as i64)
                .unwrap_or(0);
            if mt < cutoff {
                continue;
            }
            if f.metadata().map(|m| m.len()).unwrap_or(0) > 8 * 1024 * 1024 {
                continue;
            }
            let Some(txt) = read_tail(&f, 200 * 1024) else { continue };
            let low = txt.to_lowercase();
            for (kw, label) in TABLE {
                if low.contains(kw) {
                    return Some(label.to_string());
                }
            }
        }
    }
    None
}

fn extract_captcha_id(url: &str) -> i64 {
    url.find("id=").map(|i| {
        url[i + 3..]
            .chars()
            .take_while(|c| c.is_ascii_digit())
            .collect::<String>()
            .parse::<i64>()
            .unwrap_or(0)
    }).unwrap_or(0)
}

/// Newest JD captcha URL (original spelling, searched case-insensitively).
fn scan_captchas() -> Option<String> {
    let mut best: Option<String> = None;
    let mut best_id: i64 = -1;
    for dir in newest_log_dirs() {
        let mut logs: Vec<PathBuf> = vec![];
        if let Ok(rd) = std::fs::read_dir(&dir) {
            for e in rd.flatten() {
                let n = e.file_name().to_string_lossy().into_owned();
                if (n.contains("Captcha") || n.contains("Challenge") || n.contains("hoster") || n.contains("Ddownload") || n.contains("RapidGator")) && !n.ends_with(".lck") {
                    logs.push(e.path());
                }
            }
        }
        for f in logs {
            let Some(raw) = read_tail(&f, 300 * 1024) else { continue };
            let low = raw.to_lowercase();
            let mut pos = 0;
            while let Some(i) = low[pos..].find("http://127.0.0.1:") {
                let start = pos + i;
                let rest_low = &low[start..];
                let Some(cap) = rest_low.find("/captcha/") else { pos = start + 1; continue };
                let mut end = start + cap;
                while end < raw.len() {
                    let c = raw.as_bytes()[end] as char;
                    if c.is_whitespace() || "\"',;<>".contains(c) {
                        break;
                    }
                    end += 1;
                }
                let url = raw[start..end].to_string();
                let id = extract_captcha_id(&url);
                if id > best_id {
                    best_id = id;
                    best = Some(url);
                }
                pos = end;
            }
        }
    }
    best
}

/// Opens a captcha URL in Tor Browser only (localhost is reachable there).
fn open_in_tor_browser(shared: &Arc<Shared>, url: &str) {
    let ok = url.to_lowercase().starts_with("http://127.0.0.1:")
        && url.to_lowercase().contains("/captcha/");
    if !ok {
        shared.log(format!("Captcha rejected (not a local JD captcha URL): {url}"));
        return;
    }
    if cfg!(target_os = "macos") {
        match std::process::Command::new("open").args(["-a", "Tor Browser", url]).spawn() {
            Ok(_) => shared.log(format!("Captcha opened in Tor Browser: {url}")),
            Err(e) => shared.log(format!("Could not start Tor Browser: {e}")),
        }
    } else {
        shared.log(format!("Please open the captcha in Tor Browser manually: {url}"));
    }
}

// --------------------------------------------------------------- Monitor
async fn monitor_loop(shared: Arc<Shared>) {
    loop {
        let alive = jd_alive();
        *shared.jd_status.lock().unwrap() = if alive { "running".to_string() } else { "stopped (restarting...)".to_string() };
        if !alive {
            ensure_jdownloader_running(&shared);
        }
        *shared.jd_queue.lock().unwrap() = read_queue_summary();
        let queue_n: i64 = shared.jd_queue.lock().unwrap()
            .split_whitespace().nth(1).and_then(|s| s.parse().ok()).unwrap_or(0);
        // Total throughput over one tick. Idle relays are normal (the pool is
        // standby capacity, traffic sticks to a few relays), so there is no
        // comparative quarantine anymore: only real connect failures ban a
        // relay (see record_fail). No knee-jerk reactions.
        let mut total_delta: u64 = 0;
        for i in 0..MAX_RELAYS {
            let cur = shared.health[i].bytes.load(Ordering::SeqCst);
            let mut prev = shared.health[i].prev_health_bytes.lock().unwrap();
            let delta = cur.saturating_sub(*prev);
            *prev = cur;
            total_delta += delta;
        }
        let total_kib = total_delta as f64 / 10240.0; // ~5 s tick
        // Grow the relay pool slowly toward the configured target while demand
        // exceeds it: one fresh identity per tick, never a jump. Shrinking (a
        // lowered limit) happens on the next circuit rotation instead.
        {
            let want = desired_relay_count(&shared.settings.lock().unwrap());
            let have = shared.identities.lock().unwrap().len();
            let demand = shared.active_conns.load(Ordering::SeqCst);
            if have < want && demand >= have {
                if let Some(handle) = shared.tor.lock().unwrap().clone() {
                    shared.identities.lock().unwrap().push(Some(handle.isolated_client()));
                    shared.log(format!("Relay pool growing ({}/{want}): demand exceeds pool.", have + 1));
                }
            }
        }
        // Minute probe: swap one random usable relay for fresh circuits, globally.
        // A good relay simply stays (no failures, no ban); a bad one is caught by
        // the normal connect-failure path. In-flight streams keep their old
        // circuits untouched; only new streams use the fresh identity.
        {
            let now = now_ms();
            if now - shared.last_probe_ms.load(Ordering::SeqCst) >= PROBE_INTERVAL_MS {
                shared.last_probe_ms.store(now, Ordering::SeqCst);
                let usable: Vec<usize> = {
                    let n = shared.identities.lock().unwrap().len();
                    (0..n).filter(|&i| relay_usable(&shared, i)).collect()
                };
                if !usable.is_empty() {
                    let mut seed = shared.probe_seed.load(Ordering::SeqCst);
                    let idx = usable[probe_pick(&mut seed, usable.len())];
                    shared.probe_seed.store(seed, Ordering::SeqCst);
                    if let Some(handle) = shared.tor.lock().unwrap().clone() {
                        // Bounds-checked: a rotation may have shrunk the pool since.
                        let mut ids = shared.identities.lock().unwrap();
                        if idx < ids.len() {
                            ids[idx] = Some(handle.isolated_client());
                            shared.health[idx].fails.store(0, Ordering::SeqCst);
                            shared.log(format!("Minute probe: relay #{idx} refreshed with fresh circuits."));
                        }
                    }
                }
            }
        }
        // Stall: only rotate on absolutely zero progress for 60 s. Trickling traffic
        // (below a threshold but above 0) means working circuits; rotating would
        // destroy them and start over (rotation spiral).
        if alive && queue_n > 0 && total_delta == 0 {
            *shared.stall_ticks.lock().unwrap() += 1;
        } else {
            *shared.stall_ticks.lock().unwrap() = 0;
        }
        // Status line only: show the most recent JD error, if any.
        *shared.jd_error.lock().unwrap() = scan_jd_errors().unwrap_or_else(|| "-".to_string());
        if let Some(url) = scan_captchas() {
            let mut last = shared.last_captcha_url.lock().unwrap();
            if last.as_deref() != Some(&url) {
                *last = Some(url.clone());
                shared.log(format!("JD captcha detected: {url}"));
                if shared.settings.lock().unwrap().auto_open_captcha
                    && shared.last_opened_captcha.lock().unwrap().as_deref() != Some(&url) {
                    *shared.last_opened_captcha.lock().unwrap() = Some(url.clone());
                    open_in_tor_browser(&shared, &url);
                }
            }
        }
        let now = now_ms();
        if *shared.stall_ticks.lock().unwrap() >= 12
            && now - shared.last_auto_reconnect_ms.load(Ordering::SeqCst) > 300_000
        {
            let max = shared.settings.lock().unwrap().max_auto_retries;
            let mut count = shared.auto_retry_count.lock().unwrap();
            if max <= 0 || *count < max {
                *count += 1;
                let n = *count;
                rotate_circuits(&shared, &format!("stall (0 KiB/s despite queue, 60s) [auto retry {n}]"));
                *shared.stall_ticks.lock().unwrap() = 0;
                *shared.max_retries_reached.lock().unwrap() = false;
            } else if !*shared.max_retries_reached.lock().unwrap() {
                *shared.max_retries_reached.lock().unwrap() = true;
                shared.log(format!("Max auto retries reached ({max}) -> no more automatic switching."));
            }
        }
        check_speed_watchdog(&shared, total_kib, queue_n, alive, now);
        tokio::time::sleep(Duration::from_secs(5)).await;
    }
}

/// Speed watchdog: throughput stays below the threshold despite a queue -> JD restart.
fn check_speed_watchdog(shared: &Arc<Shared>, total_kib: f64, queue_n: i64, alive: bool, now: i64) {
    let (enabled, max_kibs, min_pct, min_secs, max_retry);
    {
        let s = shared.settings.lock().unwrap();
        enabled = s.speed_watchdog_enabled;
        max_kibs = s.speed_max_kibs;
        min_pct = s.speed_min_pct.clamp(1, 100);
        min_secs = s.speed_min_secs.max(10);
        max_retry = s.max_auto_retries;
    }
    let threshold = (max_kibs as f64 * min_pct as f64 / 100.0).max(0.5);
    if !enabled || !alive || queue_n <= 0 {
        if shared.speed_low_since_ms.load(Ordering::SeqCst) != 0 {
            shared.speed_low_since_ms.store(0, Ordering::SeqCst);
            *shared.speed_watch_info.lock().unwrap() = "OK".to_string();
        }
        return;
    }
    if total_kib < threshold {
        if shared.speed_low_since_ms.load(Ordering::SeqCst) == 0 {
            shared.speed_low_since_ms.store(now, Ordering::SeqCst);
            *shared.speed_watch_info.lock().unwrap() =
                format!("below threshold ({total_kib:.1} < {threshold:.1} KiB/s) for 0s");
            shared.log(format!(
                "Speed watchdog: below threshold ({total_kib:.1} < {threshold:.1} KiB/s), max {min_secs}s."
            ));
        } else {
            let low_secs = (now - shared.speed_low_since_ms.load(Ordering::SeqCst)) / 1000;
            *shared.speed_watch_info.lock().unwrap() =
                format!("below threshold ({total_kib:.1} < {threshold:.1} KiB/s) for {low_secs}s");
            if low_secs >= min_secs
                && now - shared.last_auto_jd_restart_ms.load(Ordering::SeqCst) > 10 * 60 * 1000
            {
                let mut count = shared.auto_retry_count.lock().unwrap();
                if max_retry <= 0 || *count < max_retry {
                    *count += 1;
                    let n = *count;
                    shared.last_auto_jd_restart_ms.store(now, Ordering::SeqCst);
                    shared.speed_low_since_ms.store(0, Ordering::SeqCst);
                    *shared.stall_ticks.lock().unwrap() = 0;
                    *shared.speed_watch_info.lock().unwrap() = "restart triggered".to_string();
                    shared.log(format!("Speed watchdog: {low_secs}s below {threshold:.1} KiB/s -> JD restart [auto retry {n}]."));
                    let s2 = shared.clone();
                    tokio::task::spawn_blocking(move || {
                        restart_jdownloader(&s2, &format!("speed watchdog ({low_secs}s < {threshold:.1} KiB/s) [auto retry {n}]"))
                    });
                }
            }
        }
    } else if shared.speed_low_since_ms.load(Ordering::SeqCst) != 0 {
        shared.speed_low_since_ms.store(0, Ordering::SeqCst);
        *shared.speed_watch_info.lock().unwrap() = "OK".to_string();
    }
}

// --------------------------------------------------------------- Markdown export
fn json_string_top(raw: &str, key: &str) -> Option<String> {
    // Minimal top-level JSON string reader (no serde needed, JD's format is stable).
    let bytes = raw.as_bytes();
    let mut i = 0;
    let mut depth = 0;
    let mut current: Option<String> = None;
    let mut is_value = false;
    while i < bytes.len() {
        let c = bytes[i] as char;
        match c {
            '{' | '[' => {
                depth += 1;
                is_value = false;
                i += 1;
            }
            '}' | ']' => {
                depth -= 1;
                i += 1;
            }
            ':' if depth == 1 => {
                is_value = true;
                i += 1;
            }
            ',' if depth == 1 => {
                is_value = false;
                i += 1;
            }
            '"' => {
                let mut s = String::new();
                i += 1;
                while i < bytes.len() && bytes[i] != b'"' {
                    if bytes[i] == b'\\' && i + 1 < bytes.len() {
                        i += 1;
                        let e = bytes[i];
                        match e {
                            b'n' => s.push('\n'),
                            b't' => s.push('\t'),
                            b'r' => s.push('\r'),
                            b'u' if i + 4 < bytes.len() => {
                                if let Ok(hex) = std::str::from_utf8(&bytes[i + 1..i + 5]) {
                                    if let Ok(cp) = u32::from_str_radix(hex, 16) {
                                        if let Some(ch) = char::from_u32(cp) {
                                            s.push(ch);
                                        }
                                    }
                                }
                                i += 4;
                            }
                            _ => s.push(e as char),
                        }
                    } else {
                        s.push(bytes[i] as char);
                    }
                    i += 1;
                }
                i += 1; // closing "
                if depth != 1 {
                    continue;
                }
                if !is_value {
                    current = Some(s);
                } else if current.as_deref() == Some(key) {
                    return Some(s);
                }
            }
            _ => {
                i += 1;
            }
        }
    }
    None
}

fn md_text(s: &str) -> String {
    let mut out = s.replace(['\r', '\n'], " ");
    for c in ['\\', '`', '*', '_', '[', ']', '<', '>', '#'] {
        out = out.replace(c, &format!("\\{c}"));
    }
    out
}

fn first_link_url(raw: &str) -> Option<String> {
    for key in ["url", "originUrl", "containerUrl", "contentUrl", "sourceUrl"] {
        if let Some(v) = json_string_top(raw, key) {
            if !v.is_empty() {
                return Some(v);
            }
        }
    }
    // Fallback: the first http(s) URL in the raw entry (any field, also future ones).
    let mut i = 0;
    while i < raw.len() {
        let rest = &raw[i..];
        let h = rest.find("http://").map(|p| (p, 7)).or_else(|| rest.find("https://").map(|p| (p, 8)));
        let Some((p, _)) = h else { break };
        let start = i + p;
        let mut end = start;
        while end < raw.len() {
            let c = raw.as_bytes()[end] as char;
            if c.is_whitespace() || "\"',;<>[]".contains(c) {
                break;
            }
            end += 1;
        }
        if end - start < 2000 {
            return Some(raw[start..end].to_string());
        }
        i = end;
    }
    None
}

/// Exports all JD links (downloadList + linkcollector) as Markdown.
/// Returns (total, with address, container-encrypted).
fn export_links_markdown(cfg: &Path, out: &Path) -> anyhow::Result<(usize, usize, usize)> {
    let mut lists: Vec<PathBuf> = vec![];
    for prefix in ["downloadList", "linkcollector"] {
        let mut best: Option<(i64, PathBuf)> = None;
        if let Ok(rd) = std::fs::read_dir(cfg) {
            for e in rd.flatten() {
                let n = e.file_name().to_string_lossy().into_owned();
                if let Some(num) = n.strip_prefix(prefix).and_then(|s| s.strip_suffix(".zip")) {
                    if let Ok(v) = num.parse::<i64>() {
                        if best.as_ref().map(|(b, _)| v > *b).unwrap_or(true) {
                            best = Some((v, e.path()));
                        }
                    }
                }
            }
        }
        if let Some((_, p)) = best {
            lists.push(p);
        }
    }
    if lists.is_empty() {
        anyhow::bail!("no downloadList*.zip/linkcollector*.zip in {}", cfg.display());
    }
    let mut md = String::from("# JDownloader links\n");
    let (mut total, mut with_addr, mut crypted) = (0, 0, 0);
    for list in &lists {
        let f = std::fs::File::open(list)?;
        let mut zf = zip::ZipArchive::new(f)?;
        let mut entries: std::collections::BTreeMap<String, String> = Default::default();
        for i in 0..zf.len() {
            let mut ze = zf.by_index(i)?;
            let name = ze.name().to_string();
            if name.is_empty() || !name.chars().all(|c| c.is_ascii_digit() || c == '_') {
                continue;
            }
            let mut text = String::new();
            use std::io::Read as _;
            ze.read_to_string(&mut text)?;
            entries.insert(name, text);
        }
        if entries.is_empty() {
            continue;
        }
        md.push_str(&format!("\n## Source: {}\n", list.file_name().unwrap().to_string_lossy()));
        let mut pkg = String::new();
        for (key, raw) in &entries {
            let id = key.split('_').next().unwrap_or("");
            if id != pkg {
                pkg = id.to_string();
                let pname = entries.get(id).and_then(|p| json_string_top(p, "name"));
                md.push_str(&format!("\n### {}\n\n", md_text(pname.as_deref().unwrap_or(&format!("Package {id}")))));
            }
            if !key.contains('_') {
                continue;
            }
            let name = json_string_top(raw, "name");
            let host = json_string_top(raw, "host");
            total += 1;
            md.push_str(&format!("- {}", md_text(name.as_deref().unwrap_or("(no name)"))));
            match first_link_url(raw) {
                Some(u) if u.starts_with("http://") || u.starts_with("https://") => {
                    with_addr += 1;
                    let safe = u.replace(' ', "%20").replace('<', "%3C").replace('>', "%3E").replace('\r', "").replace('\n', "");
                    md.push_str(&format!(": <{safe}>\n"));
                }
                Some(u) if u.starts_with("CRYPTED:") => {
                    crypted += 1;
                    if let Some(h) = host {
                        md.push_str(&format!(" ({})", md_text(&h)));
                    }
                    md.push_str(": container-encrypted (usable in JDownloader only)\n");
                }
                _ => {
                    if let Some(h) = host {
                        md.push_str(&format!(" ({})", md_text(&h)));
                    }
                    md.push_str(": no address\n");
                }
            }
        }
    }
    std::fs::write(out, md)?;
    Ok((total, with_addr, crypted))
}

// --------------------------------------------------------------- GUI
struct GuiApp {
    shared: Arc<Shared>,
    mb_field: String,
    pct_field: String,
    secs_field: String,
    max_field: String,
    throttle_field: String,
    max_dl_field: String,
    max_chunks_field: String,
}

impl GuiApp {
    fn new(shared: Arc<Shared>) -> Self {
        let (mb, pct, secs, max, thr, dl, ch) = {
            let g = shared.settings.lock().unwrap();
            let show = |v: i64| if v > 0 { v.to_string() } else { String::new() };
            (
                format!("{:.1}", g.speed_max_kibs as f64 / 1024.0),
                g.speed_min_pct.to_string(),
                g.speed_min_secs.to_string(),
                g.max_auto_retries.to_string(),
                format!("{:.1}", g.throttle_max_kibs as f64 / 1024.0),
                show(g.jd_max_downloads),
                show(g.jd_max_chunks),
            )
        };
        Self {
            shared,
            mb_field: mb,
            pct_field: pct,
            secs_field: secs,
            max_field: max,
            throttle_field: thr,
            max_dl_field: dl,
            max_chunks_field: ch,
        }
    }

    fn apply_watchdog(&mut self) {
        let mb: f64 = self.mb_field.replace(',', ".").parse::<f64>().unwrap_or(4.0).clamp(0.1, 1000.0);
        let pct: i64 = self.pct_field.parse().unwrap_or(5).clamp(1, 100);
        let secs: i64 = self.secs_field.parse().unwrap_or(150).max(10);
        let mut s = self.shared.settings.lock().unwrap();
        s.speed_max_kibs = (mb * 1024.0) as i64;
        s.speed_min_pct = pct;
        s.speed_min_secs = secs;
        s.save();
        let kibs = s.speed_max_kibs;
        drop(s);
        self.mb_field = format!("{mb:.1}");
        self.pct_field = pct.to_string();
        self.secs_field = secs.to_string();
        self.shared.speed_low_since_ms.store(0, Ordering::SeqCst);
        *self.shared.speed_watch_info.lock().unwrap() = "OK".to_string();
        self.shared.log(format!("Speed watchdog set: reference {kibs} KiB/s, min {pct}%, {secs}s."));
    }
}

impl eframe::App for GuiApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        let (jd_status, jd_queue, jd_error, recon, watch, active, pool_n, bootstrap, thr) = {
            let s = self.shared.settings.lock().unwrap();
            let thr = if s.throttle_enabled {
                format!("throttle {:.1} MB/s", s.throttle_max_kibs as f64 / 1024.0)
            } else {
                "throttle off".to_string()
            };
            (
                self.shared.jd_status.lock().unwrap().clone(),
                self.shared.jd_queue.lock().unwrap().clone(),
                self.shared.jd_error.lock().unwrap().clone(),
                self.shared.last_reconnect_info.lock().unwrap().clone(),
                self.shared.speed_watch_info.lock().unwrap().clone(),
                self.shared.active_conns.load(Ordering::SeqCst),
                self.shared.identities.lock().unwrap().len(),
                self.shared.bootstrap_info.lock().unwrap().clone(),
                thr,
            )
        };
        egui::TopBottomPanel::top("status").show(ctx, |ui| {
            ui.label(format!("Listening on {HOST}:{LISTEN_PORT} | {pool_n} arti identities | Tor only (embedded arti, no external binary)"));
            ui.label(format!("arti: {bootstrap}"));
            ui.label(format!("JD: {jd_status} | {jd_queue}"));
            ui.label(format!("JD error: {jd_error} | Reconnect: {recon}"));
            ui.label(format!("Watchdog: {watch} | {thr} | {active} active connections"));
        });
        egui::CentralPanel::default().show(ctx, |ui| {
            egui::ScrollArea::vertical().show(ui, |ui| {
            let quarantined = (0..pool_n)
                .filter(|&i| now_ms() < self.shared.health[i].banned_until_ms.load(Ordering::SeqCst))
                .count();
            egui::CollapsingHeader::new(format!(
                "Relay identities: {pool_n} total, {quarantined} quarantined (click to expand)"
            ))
            .default_open(false)
            .show(ui, |ui| {
            egui::Grid::new("relays").striped(true).show(ui, |ui| {
                ui.label("Relay");
                ui.label("Status");
                ui.label("Hits");
                ui.label("Bytes");
                ui.end_row();
                for i in 0..pool_n {
                    let banned = now_ms() < self.shared.health[i].banned_until_ms.load(Ordering::SeqCst);
                    ui.label(format!("Relay #{i}"));
                    ui.label(if banned { "QUARANTINED" } else { "OK" });
                    ui.label(format!("{}", self.shared.health[i].hits.load(Ordering::SeqCst)));
                    ui.label(format!("{}", self.shared.health[i].bytes.load(Ordering::SeqCst)));
                    ui.end_row();
                }
            });
            });
            ui.separator();
            ui.horizontal_wrapped(|ui| {
                if ui.button("Switch circuits").clicked() {
                    rotate_circuits(&self.shared, "manual (GUI)");
                }
                if ui.button("Start JDownloader").clicked() {
                    let s = self.shared.clone();
                    std::thread::spawn(move || ensure_jdownloader_running(&s));
                }
                if ui.button("Configure JDownloader").clicked() {
                    configure_jdownloader(&self.shared);
                }
                if ui.button("Export links as Markdown").clicked() {
                    let s = self.shared.clone();
                    std::thread::spawn(move || {
                        let target = home_dir().join("jdownloader-links.md");
                        match export_links_markdown(&cfg_dir(), &target) {
                            Ok((t, a, c)) => s.log(format!("Link export: {t} links, {a} with address, {c} container-encrypted -> {}", target.display())),
                            Err(e) => s.log(format!("Export failed: {e:#}")),
                        }
                    });
                }
                if ui.button("Open captcha in Tor Browser").clicked() {
                    if let Some(url) = self.shared.last_captcha_url.lock().unwrap().clone() {
                        *self.shared.last_opened_captcha.lock().unwrap() = Some(url.clone());
                        open_in_tor_browser(&self.shared, &url);
                    }
                }
            });
            ui.separator();
            let mut enabled = self.shared.settings.lock().unwrap().speed_watchdog_enabled;
            ui.horizontal_wrapped(|ui| {
                ui.checkbox(&mut enabled, "Speed watchdog");
                ui.label("Max MB/s:");
                ui.text_edit_singleline(&mut self.mb_field);
                ui.label("Min %:");
                ui.text_edit_singleline(&mut self.pct_field);
                ui.label("Duration s:");
                ui.text_edit_singleline(&mut self.secs_field);
                if ui.button("Apply watchdog").clicked() {
                    self.apply_watchdog();
                }
            });
            if enabled != self.shared.settings.lock().unwrap().speed_watchdog_enabled {
                self.shared.settings.lock().unwrap().speed_watchdog_enabled = enabled;
                self.shared.settings.lock().unwrap().save();
            }
            ui.horizontal_wrapped(|ui| {
                ui.label("Keepalive:").on_hover_text(format!(
                    "Transport hygiene per connection, always on and not configurable: a stream \
                     that stays silent for {idle} s in both directions is closed as stale, and a \
                     stream that averages below ~{floor} KiB/s after the first {grace:.0} s is \
                     closed as too slow (throttled waits do not count). JDownloader re-opens \
                     connections on its own when it still needs them.",
                    idle = STREAM_IDLE_TIMEOUT_SECS,
                    floor = STREAM_SLOW_FLOOR_BPS / 1024.0,
                    grace = STREAM_GRACE_SECS,
                ));
                ui.label(format!(
                    "idle {idle} s / slow < {floor:.0} KiB/s: kick",
                    idle = STREAM_IDLE_TIMEOUT_SECS,
                    floor = STREAM_SLOW_FLOOR_BPS / 1024.0,
                ));
            });
            ui.horizontal_wrapped(|ui| {
                let mut thr_on = self.shared.settings.lock().unwrap().throttle_enabled;
                ui.checkbox(&mut thr_on, "Proxy throttle");
                ui.label("Max MB/s:");
                ui.text_edit_singleline(&mut self.throttle_field);
                if ui.button("Apply throttle").clicked() {
                    let mb: f64 = self.throttle_field.replace(',', ".").parse::<f64>().unwrap_or(4.0).clamp(0.1, 1000.0);
                    let mut s = self.shared.settings.lock().unwrap();
                    s.throttle_max_kibs = (mb * 1024.0) as i64;
                    s.throttle_enabled = thr_on;
                    s.save();
                    let kibs = s.throttle_max_kibs;
                    drop(s);
                    self.throttle_field = format!("{mb:.1}");
                    // Refill the bucket so the new limit applies immediately.
                    *self.shared.throttle.lock().unwrap() = ThrottleState {
                        tokens: kibs as f64 * 1024.0,
                        last: std::time::Instant::now(),
                    };
                    self.shared.log(format!("Proxy throttle set: {kibs} KiB/s (on={thr_on})."));
                }
                if thr_on != self.shared.settings.lock().unwrap().throttle_enabled {
                    self.shared.settings.lock().unwrap().throttle_enabled = thr_on;
                    self.shared.settings.lock().unwrap().save();
                }
            });
            ui.horizontal_wrapped(|ui| {
                ui.label("Circuit per:").on_hover_text(
                    "Isolation scope for new Tor circuits. Per download (recommended): all \
                     connections to the same host share one exit, so chunked downloads keep a \
                     stable IP. Per connection: every stream gets its own exit (more IPs, more \
                     circuit builds). Applies immediately to new connections.",
                );
                let mut mode = self.shared.settings.lock().unwrap().isolation;
                ui.radio_value(&mut mode, IsolationMode::PerHost, "download (one exit per host)");
                ui.radio_value(&mut mode, IsolationMode::PerConnection, "connection (own exit each)");
                if mode != self.shared.settings.lock().unwrap().isolation {
                    self.shared.settings.lock().unwrap().isolation = mode;
                    self.shared.settings.lock().unwrap().save();
                    self.shared.log(format!("Circuit isolation set: {} (applies to new connections).", mode.as_str()));
                }
            });
            ui.horizontal_wrapped(|ui| {
                ui.label("JD max downloads:").on_hover_text(
                    "Maximum simultaneous downloads in JDownloader. The proxy writes this into \
                     JDownloader's settings and restarts JDownloader to apply it. Managed by the \
                     proxy from then on: change it here, not in JDownloader.",
                );
                ui.text_edit_singleline(&mut self.max_dl_field);
                ui.label("JD chunks per download:").on_hover_text(
                    "Connections (chunks) per download in JDownloader. In per-download mode all \
                     chunks of a download share one exit. Applies via JDownloader restart.",
                );
                ui.text_edit_singleline(&mut self.max_chunks_field);
                if ui.button("Apply download limits").clicked() {
                    let dl = self.max_dl_field.parse::<i64>().unwrap_or(0).clamp(0, JD_LIMIT_MAX);
                    let ch = self.max_chunks_field.parse::<i64>().unwrap_or(0).clamp(0, JD_LIMIT_MAX);
                    if dl < 1 || ch < 1 {
                        self.shared.log("Download limits need values 1-20 in both fields.".to_string());
                    } else {
                        {
                            let mut s = self.shared.settings.lock().unwrap();
                            s.jd_max_downloads = dl;
                            s.jd_max_chunks = ch;
                            s.save();
                        }
                        self.max_dl_field = dl.to_string();
                        self.max_chunks_field = ch.to_string();
                        self.shared.log(format!("JD download limits set: {dl} downloads, {ch} chunks per file - restarting JD."));
                        let s2 = self.shared.clone();
                        std::thread::spawn(move || restart_jdownloader(&s2, "download limits changed (GUI)"));
                    }
                }
            });
            ui.separator();
            ui.horizontal_wrapped(|ui| {
                ui.label("Max retries (0 = unlimited):");
                ui.text_edit_singleline(&mut self.max_field);
                if ui.button("Apply").clicked() {
                    if let Ok(v) = self.max_field.parse::<i32>() {
                        let v = v.clamp(0, 100);
                        self.shared.settings.lock().unwrap().max_auto_retries = v;
                        self.shared.settings.lock().unwrap().save();
                        self.max_field = v.to_string();
                    }
                }
                if ui.button("Reset retry counter").clicked() {
                    *self.shared.auto_retry_count.lock().unwrap() = 0;
                    *self.shared.max_retries_reached.lock().unwrap() = false;
                }
            });
            ui.separator();
            ui.label("Debug log (scrolls separately):");
            egui::ScrollArea::vertical().max_height(160.0).show(ui, |ui| {
                for line in self.shared.log_lines.lock().unwrap().iter() {
                    ui.monospace(line);
                }
            });
            });
        });
        ctx.request_repaint_after(Duration::from_secs(2));
    }
}

// --------------------------------------------------------------- main
fn main() -> anyhow::Result<()> {
    if !has_jd_jar(&jd_dir()) {
        eprintln!(
            "JDownloader.jar not found in {}.\n\
             Run jtorproxy from inside your JDownloader folder, or point it there with\n\
             `--jd-dir <path>` or the JDOWNLOADER_DIR environment variable.",
            jd_dir().display()
        );
        std::process::exit(1);
    }
    acquire_single_instance_lock();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("create Tokio runtime")?;
    let shared = Shared::new();
    shared.log(format!("jtorproxy starting; JDownloader directory: {}", jd_dir().display()));
    configure_jdownloader(&shared);
    ensure_jdownloader_running(&shared);
    rt.block_on(async {
        let s = shared.clone();
        tokio::spawn(async move { bootstrap_tor(&s).await });
        let s = shared.clone();
        tokio::spawn(async move { run_socks(s).await });
        let s = shared.clone();
        tokio::spawn(async move { run_reconnect(s).await });
        let s = shared.clone();
        tokio::spawn(async move { monitor_loop(s).await });
    });
    // The GUI blocks the main thread; Tokio keeps running on its worker threads.
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default().with_inner_size([780.0, 720.0]),
        ..Default::default()
    };
    let shared2 = shared.clone();
    let _ = eframe::run_native(
        "jtorproxy - JDownloader over Tor",
        options,
        Box::new(move |_cc| Ok(Box::new(GuiApp::new(shared2)) as Box<dyn eframe::App>)),
    );
    // If the GUI is closed or unavailable, keep running as a daemon.
    rt.block_on(async {
        loop {
            tokio::time::sleep(Duration::from_secs(3600)).await;
        }
    });
    #[allow(unreachable_code)]
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn java_hash_matches_jdk() {
        // Checked against Java's String.hashCode (UTF-16).
        assert_eq!(java_hash("ddownload.com"), 1832401279);
        assert_eq!(java_hash("update.jdownloader.org"), 1307192432);
        assert_eq!(java_hash("api.ipify.org"), 1580134167);
    }

    #[test]
    fn first_link_url_prefers_fields_then_raw() {
        let e = r#"{"name":"x","containerUrl":"https://c.example/f","url":"CRYPTED:AAA"}"#;
        assert_eq!(first_link_url(e).as_deref(), Some("CRYPTED:AAA"));
        let e2 = r#"{"name":"y","host":"h","properties":"nothing"}"#;
        assert_eq!(first_link_url(e2), None);
        let e3 = r#"{"name":"z","note":"see https://plain.example/dl?id=1, thanks"}"#;
        assert_eq!(first_link_url(e3).as_deref(), Some("https://plain.example/dl?id=1"));
    }

    #[test]
    fn removed_connection_keys_are_ignored() {
        // `maxConnections` / `speedMaxConn` no longer exist: old files keep parsing,
        // the keys are skipped, and the remaining keys still apply.
        let s = parse_settings("maxConnections=10\nspeedMaxConn=20\nmaxAutoRetries=5\n");
        assert_eq!(s.max_auto_retries, 5);
        let text = s.serialize();
        assert!(!text.contains("maxConnections"));
        assert!(!text.contains("speedMaxConn"));
    }

    #[test]
    fn settings_serialize_round_trip() {
        let mut s = Settings::default();
        s.throttle_max_kibs = 2048;
        s.speed_min_pct = 7;
        s.isolation = IsolationMode::PerConnection;
        s.jd_max_downloads = 5;
        s.jd_max_chunks = 3;
        let text = s.serialize();
        let back = parse_settings(&text);
        assert_eq!(back, s);
    }

    #[test]
    fn relay_pool_scales_with_jd_concurrency() {
        let mut s = Settings::default();
        // Per-host mode: fixed floor regardless of JD limits.
        s.isolation = IsolationMode::PerHost;
        s.jd_max_downloads = 20;
        s.jd_max_chunks = 20;
        assert_eq!(desired_relay_count(&s), 10);
        // Per-connection mode: at least downloads x chunks.
        s.isolation = IsolationMode::PerConnection;
        s.jd_max_downloads = 5;
        s.jd_max_chunks = 3;
        assert_eq!(desired_relay_count(&s), 15);
        // Unmanaged limits count as one stream each, floored to 10.
        s.jd_max_downloads = 0;
        s.jd_max_chunks = 0;
        assert_eq!(desired_relay_count(&s), 10);
        s.jd_max_downloads = 1;
        s.jd_max_chunks = 1;
        assert_eq!(desired_relay_count(&s), 10);
        // Capped at 20 x 20.
        s.jd_max_downloads = 20;
        s.jd_max_chunks = 20;
        assert_eq!(desired_relay_count(&s), 400);
    }

    #[test]
    fn isolation_mode_defaults_to_per_host() {
        assert_eq!(parse_settings("").isolation, IsolationMode::PerHost);
        assert_eq!(parse_settings("isolationMode=bogus\n").isolation, IsolationMode::PerHost);
        assert_eq!(parse_settings("isolationMode=per-host\n").isolation, IsolationMode::PerHost);
        assert_eq!(parse_settings("isolationMode=per-connection\n").isolation, IsolationMode::PerConnection);
        assert_eq!(parse_settings("isolationMode=connection\n").isolation, IsolationMode::PerConnection);
        assert_eq!(IsolationMode::PerHost.as_str(), "per-host");
        assert_eq!(IsolationMode::PerConnection.as_str(), "per-connection");
    }

    #[test]
    fn patch_general_settings_sets_limits_and_keeps_other_keys() {
        let before = r#"{"maxsimultanedownloads":5,"maxchunksperfile":3,"downloadspeedlimit":4096,"nested":{"a":1}}"#;
        let out = patch_general_settings(before, 7, 4).expect("patch works");
        let v: serde_json::Value = serde_json::from_str(&out).expect("valid JSON");
        assert_eq!(v["maxsimultanedownloads"], 7);
        assert_eq!(v["maxchunksperfile"], 4);
        assert_eq!(v["downloadspeedlimit"], 4096);
        assert_eq!(v["nested"]["a"], 1);
        // Missing keys are added, autostart is enforced.
        let out2 = patch_general_settings("{}", 2, 1).expect("patch works");
        let v2: serde_json::Value = serde_json::from_str(&out2).expect("valid JSON");
        assert_eq!(v2["maxsimultanedownloads"], 2);
        assert_eq!(v2["maxchunksperfile"], 1);
        assert_eq!(v2["autostartdownloadoption"], "ALWAYS");
        // Unreadable input is left untouched (None = do not write).
        assert_eq!(patch_general_settings("not json", 2, 1), None);
        assert_eq!(patch_general_settings("[1,2]", 2, 1), None);
    }

    #[test]
    fn jd_limits_clamp_and_stay_unmanaged_on_garbage() {
        // 0 means unmanaged (adopted from JDownloader on first run).
        assert_eq!(parse_settings("").jd_max_downloads, 0);
        assert_eq!(parse_settings("").jd_max_chunks, 0);
        assert_eq!(parse_settings("jdMaxDownloads=5\n").jd_max_downloads, 5);
        assert_eq!(parse_settings("jdMaxChunks=3\n").jd_max_chunks, 3);
        // Out of range values are clamped into 0..=20.
        assert_eq!(parse_settings("jdMaxDownloads=99\n").jd_max_downloads, 20);
        assert_eq!(parse_settings("jdMaxChunks=-4\n").jd_max_chunks, 0);
        // Unparseable values stay unmanaged instead of guessing.
        assert_eq!(parse_settings("jdMaxDownloads=lots\n").jd_max_downloads, 0);
        assert_eq!(parse_settings("jdMaxChunks=\n").jd_max_chunks, 0);
    }

    #[test]
    fn probe_pick_stays_in_range_and_advances() {
        let mut seed = 12345u64;
        for _ in 0..1000 {
            assert!(probe_pick(&mut seed, 20) < 20);
        }
        // Deterministic for the same seed, state advances.
        let mut a = 99u64;
        let mut b = 99u64;
        assert_eq!(probe_pick(&mut a, 7), probe_pick(&mut b, 7));
        probe_pick(&mut a, 7);
        assert_ne!(a, 99u64);
        // Degenerate pool size never panics.
        assert_eq!(probe_pick(&mut a, 0), 0);
    }

    #[test]
    fn stream_too_slow_needs_grace_and_floor() {
        // Inside the grace period nothing is ever too slow, even at zero bytes.
        assert!(!stream_too_slow(0.0, 0));
        assert!(!stream_too_slow(STREAM_GRACE_SECS, 0));
        // Past the grace period the average must clear the floor.
        let floor_bps = STREAM_SLOW_FLOOR_BPS;
        assert!(!stream_too_slow(120.0, (120.0 * floor_bps) as u64));
        assert!(!stream_too_slow(120.0, (120.0 * floor_bps) as u64 + 1024));
        // Below the floor: too slow.
        assert!(stream_too_slow(120.0, 0));
        assert!(stream_too_slow(61.0, 1024));
        assert!(stream_too_slow(3600.0, (3600.0 * floor_bps) as u64 - 1));
    }

    #[test]
    fn ipv6_destination_is_formatted_correctly() {
        let b = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        assert_eq!(std::net::Ipv6Addr::from(b).to_string(), "2001:db8::1");
    }

    #[test]
    fn export_reads_real_cfg_if_present() {
        let has_list = std::fs::read_dir(cfg_dir())
            .map(|rd| rd.flatten().any(|e| e.file_name().to_string_lossy().starts_with("downloadList")))
            .unwrap_or(false);
        if !has_list {
            return; // no JDownloader data on this machine: nothing to test
        }
        let out = std::env::temp_dir().join("jtorproxy-test-links.md");
        let (total, with_addr, crypted) = export_links_markdown(&cfg_dir(), &out)
            .expect("export against the real cfg must work");
        let without = std::fs::read_to_string(&out)
            .unwrap_or_default()
            .matches("no address\n")
            .count();
        assert_eq!(total, with_addr + crypted + without);
        let _ = std::fs::remove_file(&out);
    }
}
