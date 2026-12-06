//! JTorProxy v3 – Rust-Rewrite mit nativem Rust-Tor (arti-client, kein externes tor-Binary).
//!
//! Was diese App leistet (Paritaet zum Java-Vorgaenger):
//! * 10 logische SOCKS5-Relays auf 127.0.0.1:9151–9160, gemultiplext auf :9999.
//!   Jedes Relay nutzt isolierte arti-Identitaeten (eigene Circuits); Sticky-Routing
//!   per Host-Hash + Epoche (Epoche steigt bei jedem Reconnect -> neue Exit-IP).
//! * Reconnect-Endpoint http://127.0.0.1:9998/reconnect fuer JDownloader (LiveHeader).
//! * JD-Steuerung: ReconnectConfig/LiveHeader/Proxy-Config schreiben, JD starten/neu starten.
//! * Health: Fail-/Slow-Erkennung pro Relay mit Quarantaene + frischem Circuit.
//! * Speed-Watchdog (einstellbar): Dauer-Unterschreitung -> JD-Neustart.
//! * Markdown-Export aller JD-Links (downloadList/linkcollector, alle URL-Felder).
//! * Captcha-Weiterleitung: neueste JD-Captcha-URL oeffnen – nur im Tor Browser.
//! * GUI (egui): Status, Tabelle, Watchdog-Felder, Buttons, Debug-Log.
//! * Single-Instance-Lock: zweite Instanz bricht sofort ab.
//!
//! Alles laeuft ausschliesslich ueber Tor (arti). Kein DIRECT-Fallback, kein
//! Standardbrowser-Fallback, keine externen Skripte.

use anyhow::Context;
use arti_client::TorClient;
use eframe::egui;
use futures::StreamExt;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{
    atomic::{AtomicI64, AtomicU64, AtomicUsize, Ordering},
    Arc, Mutex,
};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tor_rtcompat::PreferredRuntime;

/// Ein Tor-Client-Handle (ArtiHop-Muster): Klone sind billig, `isolated_client()`
/// liefert eine frische Identitaet (neue Circuits ab jetzt), offene Streams bleiben.
type ArtiHandle = Arc<TorClient<PreferredRuntime>>;

// --------------------------------------------------------------- Konstanten
const HOST: &str = "127.0.0.1";
const LISTEN_PORT: u16 = 9999;
const RECONNECT_PORT: u16 = 9998;
const RELAY_COUNT: usize = 10;
const RELAY_BASE_PORT: u16 = 9151;
const RELAY_MAX_FAILS: u64 = 5;
const RELAY_SLOW_TICKS: u64 = 36; // 36 x 5s = 180s kaum Durchsatz trotz Queue
const RELAY_BAN_MS: u64 = 5 * 60 * 1000;
const RELAY_SLOW_KIBS: f64 = 2.0;

fn jd_dir() -> PathBuf {
    PathBuf::from("/Users/user/Desktop/JDownloader")
}
fn cfg_dir() -> PathBuf {
    jd_dir().join("cfg")
}
fn settings_file() -> PathBuf {
    jd_dir().join("JTorProxy").join("JTorProxy.properties")
}
fn lock_file() -> PathBuf {
    std::env::temp_dir().join("JTorProxy.lock")
}
fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

// --------------------------------------------------------------- Settings
#[derive(Debug, Clone)]
struct Settings {
    max_auto_retries: i32,
    auto_open_captcha: bool,
    auto_restart_jd_on_limit: bool,
    speed_watchdog_enabled: bool,
    speed_max_kibs: i64,
    speed_max_conn: i64,
    speed_min_pct: i64,
    speed_min_secs: i64,
    throttle_enabled: bool,
    throttle_max_kibs: i64,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            max_auto_retries: 100,
            auto_open_captcha: true,
            auto_restart_jd_on_limit: true,
            speed_watchdog_enabled: true,
            speed_max_kibs: 4096,
            speed_max_conn: 100,
            speed_min_pct: 5,
            speed_min_secs: 150,
            throttle_enabled: true,
            throttle_max_kibs: 4096,
        }
    }
}

impl Settings {
    fn load() -> Self {
        let mut s = Self::default();
        let text = std::fs::read_to_string(settings_file()).unwrap_or_default();
        for line in text.lines() {
            let line = line.trim();
            let mut kv = line.splitn(2, '=');
            let (k, v) = (kv.next().unwrap_or(""), kv.next().unwrap_or("").trim());
            let pi = |d: i64| v.parse::<i64>().unwrap_or(d);
            match k {
                "maxAutoRetries" => s.max_auto_retries = pi(100) as i32,
                "autoOpenCaptcha" => s.auto_open_captcha = v != "false",
                "autoRestartJDOnLimit" => s.auto_restart_jd_on_limit = v != "false",
                "speedWatchdogEnabled" => s.speed_watchdog_enabled = v != "false",
                "speedMaxKibs" => s.speed_max_kibs = pi(4096).max(128),
                "speedMaxConn" => s.speed_max_conn = pi(100).clamp(1, 500),
                "speedMinPct" => s.speed_min_pct = pi(5).clamp(1, 100),
                "speedMinSecs" => s.speed_min_secs = pi(150).max(10),
                "throttleEnabled" => s.throttle_enabled = v != "false",
                "throttleMaxKibs" => s.throttle_max_kibs = pi(4096).max(16),
                _ => {}
            }
        }
        s
    }

    fn save(&self) {
        let text = format!(
            "maxAutoRetries={}\nautoOpenCaptcha={}\nautoRestartJDOnLimit={}\n\
             speedWatchdogEnabled={}\nspeedMaxKibs={}\nspeedMaxConn={}\n\
             speedMinPct={}\nspeedMinSecs={}\nthrottleEnabled={}\nthrottleMaxKibs={}\n",
            self.max_auto_retries,
            self.auto_open_captcha,
            self.auto_restart_jd_on_limit,
            self.speed_watchdog_enabled,
            self.speed_max_kibs,
            self.speed_max_conn,
            self.speed_min_pct,
            self.speed_min_secs,
            self.throttle_enabled,
            self.throttle_max_kibs,
        );
        let _ = std::fs::write(settings_file(), text);
    }
}

// --------------------------------------------------------------- Shared State
struct RelayHealth {
    fails: AtomicU64,
    slow_ticks: AtomicU64,
    banned_until_ms: AtomicI64,
    bytes: AtomicU64,
    hits: AtomicU64,
    prev_health_bytes: Mutex<u64>,
}

impl RelayHealth {
    fn new() -> Self {
        Self {
            fails: AtomicU64::new(0),
            slow_ticks: AtomicU64::new(0),
            banned_until_ms: AtomicI64::new(0),
            bytes: AtomicU64::new(0),
            hits: AtomicU64::new(0),
            prev_health_bytes: Mutex::new(0),
        }
    }
}

/// Token-Bucket-Drossel (global über alle Streams): begrenzt den Gesamtdurchsatz
/// des Proxys auf `throttle_max_kibs` KiB/s, wenn `throttle_enabled`.
struct ThrottleState {
    tokens: f64,
    last: std::time::Instant,
}

struct Shared {
    settings: Mutex<Settings>,
    log_lines: Mutex<Vec<String>>,
    throttle: Mutex<ThrottleState>,
    tor: Mutex<Option<ArtiHandle>>,
    /// Logische Relay-Identitaeten (arti isolated clients), Index 0..10.
    identities: Mutex<Vec<Option<ArtiHandle>>>,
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
        Arc::new(Self {
            settings: Mutex::new(Settings::load()),
            log_lines: Mutex::new(Vec::new()),
            throttle: Mutex::new(ThrottleState {
                tokens: 0.0,
                last: std::time::Instant::now(),
            }),
            tor: Mutex::new(None),
            identities: Mutex::new((0..RELAY_COUNT).map(|_| None).collect()),
            epoch: AtomicU64::new(0),
            health: (0..RELAY_COUNT).map(|_| RelayHealth::new()).collect(),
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
            speed_watch_info: Mutex::new("OK".to_string()),
            bootstrap_info: Mutex::new("Bootstrap: startet...".to_string()),
            jd_status: Mutex::new("starte...".to_string()),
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
        let _ = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open("/Users/user/Desktop/JDownloader/wt-task-rewrite-jtorproxy-rust-2/jtorproxy-rust.log")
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

// --------------------------------------------------------------- Single-Instance-Lock
/// Nur eine Instanz gleichzeitig: zweite Instanz bricht sofort (Code 2) ab,
/// ohne die laufende zu stoeren. Sperre liegt im System-Temp (kein git-Dreck).
fn acquire_single_instance_lock() {
    use fs2::FileExt;
    let f = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .open(lock_file())
        .expect("Lock-Datei anlegbar");
    match f.try_lock_exclusive() {
        Ok(()) => {}
        Err(_) => {
            eprintln!(
                "JTorProxy laeuft bereits (Lock {} gehalten) -> zweite Instanz beendet sich.",
                lock_file().display()
            );
            std::process::exit(2);
        }
    }
    // Prozess-Lebensdauer: Datei nie schliessen (OS-Lock endet mit dem Prozess).
    std::mem::forget(f);
}

// --------------------------------------------------------------- Tor bootstrap
async fn bootstrap_tor(shared: &Arc<Shared>) {
    shared.log("Bootstrapping arti Tor-Client...".to_string());
    let client: ArtiHandle = match TorClient::builder()
        .create_unbootstrapped()
        .context("Tor-Client erzeugen")
    {
        Ok(c) => c,
        Err(e) => {
            shared.log(format!("arti Client erzeugen fehlgeschlagen: {e:#}"));
            return;
        }
    };
    // Fortschritt sichtbar loggen statt still zu warten (ArtiHop-Muster):
    // Prozentstand kommt ins Shared (GUI-Status) und alle 10 % + bei Blockaden ins Log.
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
                    s.log(format!("arti Bootstrap {pct}%: {st}"));
                }
                let blockage = st.blocked().map(|b| b.to_string());
                if blockage.is_some() && blockage != last_blockage {
                    s.log(format!(
                        "arti Bootstrap blockiert: {}",
                        blockage.clone().unwrap_or_default()
                    ));
                }
                last_blockage = blockage;
            }
        }
    });
    if let Err(e) = client.bootstrap().await {
        progress.abort();
        *shared.bootstrap_info.lock().unwrap() = format!("Bootstrap FEHLGESCHLAGEN: {e:#}");
        shared.log(format!("arti Bootstrap fehlgeschlagen: {e:#} – Proxy bleibt offline bis Neustart."));
        return;
    }
    progress.abort();
    *shared.bootstrap_info.lock().unwrap() = "Bootstrap 100%: bereit".to_string();
    {
        let mut ids = shared.identities.lock().unwrap();
        for slot in ids.iter_mut() {
            *slot = Some(client.isolated_client());
        }
    }
    shared.tor.lock().unwrap().replace(client);
    shared.log("arti Tor-Client bereit (10 isolierte Relay-Identitaeten).".to_string());
}

/// Frischer Circuit: neue isolierte Identitaeten + Epoche weiterdrehen.
fn rotate_circuits(shared: &Arc<Shared>, reason: &str) {
    let client_opt = shared.tor.lock().unwrap();
    if let Some(handle) = client_opt.as_ref() {
        let mut ids = shared.identities.lock().unwrap();
        for slot in ids.iter_mut() {
            *slot = Some(handle.isolated_client());
        }
    }
    drop(client_opt);
    shared.epoch.fetch_add(1, Ordering::SeqCst);
    shared
        .last_auto_reconnect_ms
        .store(now_ms(), Ordering::SeqCst);
    // NEWNYM-Aequivalent: neue Identitaeten genuegen; Ratelimit einhalten.
    shared.log(format!("Relay-Wechsel ({reason}) -> neue Circuits (Epoche)."));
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

/// Schreibt ReconnectConfig + LiveHeader + SOCKS-Proxy :9999 (vollstaendiger Satz,
/// damit JD keine alten Fail-Counter mergt). Reines Datei-Schreiben, kein Netzwerk.
fn configure_jdownloader(shared: &Arc<Shared>) {
    let s = shared.settings.lock().unwrap().clone();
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
    // Proxy-Liste: exakt wie Java (Array mit deaktiviertem NONE + aktivem :9999 SOCKS5
    // inkl. reconnectSupported/rangeRequestsSupported). Jeder andere aktive Eintrag
    // (z.B. NONE = direkt) waere ein Leak; falsches Format erkennt JD nicht an.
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
    // Download-Autostart: JD muss Downloads nach (Neu-)Start von selbst beginnen,
    // sonst steht die Queue bei 0.0 KiB/s und kein Watchdog der Welt hilft.
    // (ONLY_IF_EXIT_WITH_RUNNING_DOWNLOADS + sauberer Exit = nie Autostart.)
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
                    shared.log("JD-Autostart aktiviert (autostartdownloadoption=ALWAYS).".to_string());
                }
            }
        }
    }
    shared.log("JD-Konfiguration geschrieben (Reconnect + Proxy :9999).".to_string());
    drop(s);
}

fn ensure_jdownloader_running(shared: &Arc<Shared>) {
    if jd_alive() {
        return;
    }
    shared.log("JDownloader laeuft nicht -> starte JDownloader.jar.".to_string());
    let jar = jd_dir().join("JDownloader.jar");
    let _ = std::process::Command::new("java")
        .arg("-jar")
        .arg(&jar)
        .current_dir(jd_dir())
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn();
}

/// JD-Neustart: erst SIGTERM (graceful wie Java: Queue/State wird gespeichert),
/// dann notfalls SIGKILL. Config schreiben, waehrend JD tot ist (kein In-Memory-Merge).
fn restart_jdownloader(shared: &Arc<Shared>, reason: &str) {
    shared.log(format!("JD-Neustart ({reason}): stoppe JDownloader ..."));
    let is_jd = |p: &sysinfo::Process| {
        let cmd = p
            .cmd()
            .iter()
            .map(|s| s.to_string_lossy().into_owned())
            .collect::<Vec<_>>()
            .join(" ");
        cmd.contains("JDownloader.jar") && !cmd.contains("JTorProxy")
    };
    let mut sys = sysinfo::System::new_all();
    for proc in sys.processes().values() {
        if is_jd(proc) {
            proc.kill_with(sysinfo::Signal::Term);
        }
    }
    // Bis zu 20s auf sauberen Exit warten, dann hart nachraeumen (wie Java).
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
            shared.log(format!("JD-Prozess {} haengt -> SIGKILL.", proc.pid()));
            proc.kill();
        }
    }
    std::thread::sleep(Duration::from_secs(2));
    configure_jdownloader(shared);
    ensure_jdownloader_running(shared);
    shared.log(format!("JD-Neustart abgeschlossen ({reason})."));
}

/// Fasst die JD-Downloadqueue aus dem neuesten downloadList*.zip zusammen.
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
    format!("Queue: {files} Dateien ({:.1} MiB)", bytes as f64 / 1048576.0)
}

// --------------------------------------------------------------- SOCKS5-Multiplexer :9999
fn java_hash(s: &str) -> i32 {
    let mut h: i32 = 0;
    for c in s.encode_utf16() {
        h = h.wrapping_mul(31).wrapping_add(c as i32);
    }
    h
}

fn relay_usable(shared: &Arc<Shared>, idx: usize) -> bool {
    if idx >= RELAY_COUNT {
        return false;
    }
    now_ms() >= shared.health[idx].banned_until_ms.load(Ordering::SeqCst)
}

fn record_fail(shared: &Arc<Shared>, idx: usize, reason: &str) {
    if idx >= RELAY_COUNT {
        return;
    }
    let n = shared.health[idx].fails.fetch_add(1, Ordering::SeqCst) + 1;
    if n >= RELAY_MAX_FAILS {
        shared.health[idx].fails.store(0, Ordering::SeqCst);
        quarantine(shared, idx, &format!("Fail-Connects ({n}x): {reason}"));
    }
}

fn quarantine(shared: &Arc<Shared>, idx: usize, reason: &str) {
    let now = now_ms();
    let mut usable = 0;
    for i in 0..RELAY_COUNT {
        if now >= shared.health[i].banned_until_ms.load(Ordering::SeqCst) {
            usable += 1;
        }
    }
    if usable <= 2 {
        // Nie alle auf einmal sperren: nur Epoche weiterdrehen (Traffic wandert),
        // Identitaeten behalten (kein Circuit-Neuaufbau-Sturm).
        shared.epoch.fetch_add(1, Ordering::SeqCst);
        shared.log(format!(
            "Relay :{} auffällig ({reason}) -> Epoche weiter, keine Sperre (nur {usable} benutzbar).",
            RELAY_BASE_PORT + idx as u16
        ));
        return;
    }
    shared.health[idx]
        .banned_until_ms
        .store(now + RELAY_BAN_MS as i64, Ordering::SeqCst);
    shared.health[idx].slow_ticks.store(0, Ordering::SeqCst);
    // Nur Epoche drehen: Traffic meidet das Relay sofort; bestehende Circuits
    // anderer Relays bleiben erhalten (kein Neuaufbau-Sturm wie bei Voll-Rotation).
    shared.epoch.fetch_add(1, Ordering::SeqCst);
    shared
        .last_auto_reconnect_ms
        .store(now, Ordering::SeqCst);
    shared.log(format!(
        "Relay :{} quarantiniert ({reason}) -> Epoche {}, Sperre 5 Min.",
        RELAY_BASE_PORT + idx as u16,
        shared.epoch.load(Ordering::SeqCst)
    ));
}

/// Token-Bucket: blockiert (async) bis `n` Bytes im Budget sind. Geteilt über
/// alle Streams -> Gesamt-Durchsatz des Proxys <= Limit. `0`/deaktiviert = frei.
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
        // Burst: max. 1s Rate (kurze Spitzen ok, Durchschnitt == Limit).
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
    let conc = shared.active_conns.fetch_add(1, Ordering::SeqCst) + 1;
    let max_conn = shared.settings.lock().unwrap().speed_max_conn.max(1) as usize;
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
        // 2) CONNECT-Request.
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
                b.iter().map(|x| format!("{x:02x}")).collect::<Vec<_>>().join(":")
            }
            _ => {
                down.write_all(&[0x05, 0x08, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
                return Ok(());
            }
        };
        let mut pb = [0u8; 2];
        down.read_exact(&mut pb).await?;
        let port = u16::from_be_bytes(pb);
        // Soft-Cap gleichzeitiger Streams.
        if conc > max_conn {
            shared.log(format!("Max-Connections erreicht ({conc}/{max_conn}) -> Stream fuer {host} abgewiesen."));
            down.write_all(&[0x05, 0x05, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
            return Ok(());
        }
        // Warten statt ablehnen: Während des arti-Bootstraps (keine Circuits)
        // wuerde ein sofortiges 0x05 JD dazu bringen, den Proxy pro Hoster zu
        // bannen (banlist) -> danach dauerhaft 0 Traffic. Lieber bis zu 120s
        // auf fertige Identitaeten warten; erst dann wirklich verbinden.
        // (JD wartet bei Downloads geduldig; ein schneller 0x05 waere fatal.)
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
        // Bis zu 3 Versuche auf verschiedenen Relays (ArtiHop-Muster): schlaegt ein
        // frischer Circuit fehl, den naechsten nehmen statt sofort 0x05.
        let epoch = shared.epoch.load(Ordering::SeqCst);
        let start = (java_hash(&host.to_lowercase()) as i64 + epoch as i64).rem_euclid(RELAY_COUNT as i64) as usize;
        let mut attempt_order: Vec<usize> = (0..RELAY_COUNT).map(|a| (start + a) % RELAY_COUNT).collect();
        // Benutzbare zuerst, gesperrte ans Ende (Notfall-Fallback statt Totalausfall).
        attempt_order.sort_by_key(|&idx| !relay_usable(&shared, idx));
        let mut last_err = String::new();
        let mut connected: Option<(usize, ArtiHandle, arti_client::DataStream)> = None;
        let mut tried = 0;
        for idx in attempt_order {
            if tried >= 3 {
                break;
            }
            let Some(identity) = shared.identities.lock().unwrap()[idx].clone() else {
                continue;
            };
            tried += 1;
            shared.health[idx].hits.fetch_add(1, Ordering::SeqCst);
            match tokio::time::timeout(Duration::from_secs(45), identity.connect((host.as_str(), port))).await {
                Ok(Ok(s)) => {
                    shared.health[idx].fails.store(0, Ordering::SeqCst);
                    connected = Some((idx, identity, s));
                    break;
                }
                Ok(Err(e)) => {
                    last_err = format!("{e:#}");
                    record_fail(&shared, idx, &format!("arti connect: {last_err}"));
                }
                Err(_) => {
                    last_err = "connect-timeout 45s".to_string();
                    record_fail(&shared, idx, "arti connect-timeout 45s");
                }
            }
        }
        let (idx, _identity, up) = match connected {
            Some(c) => c,
            None => {
                shared.log(format!("Alle Relay-Versuche fuer {host}:{port} fehlgeschlagen ({last_err}) -> SOCKS-Fehler."));
                let _ = down.write_all(&[0x05, 0x05, 0, 1, 0, 0, 0, 0, 0, 0]).await;
                return Ok(());
            }
        };
        down.write_all(&[0x05, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
        shared.log(format!("Relay :{} -> {host}:{port} verbunden (Versuch {tried}/3).", RELAY_BASE_PORT + idx as u16));
        // Gezaehltes Pumpen in beide Richtungen (Echtzeit-Bytes fuers Health-/
        // Watchdog-Monitoring; copy_bidirectional meldet erst am Stream-Ende).
        let counter = &shared.health[idx].bytes;
        let t0 = std::time::Instant::now();
        let pump: anyhow::Result<()> = async {
            let (mut dr, mut dw) = tokio::io::split(down);
            let (mut ur, mut uw) = tokio::io::split(up);
            let up_task = async {
                use tokio::io::AsyncWriteExt as _;
                let mut buf = vec![0u8; 32768];
                loop {
                    let n = dr.read(&mut buf).await?;
                    if n == 0 {
                        let _ = uw.shutdown().await;
                        break;
                    }
                    throttle_wait(&shared, n).await;
                    uw.write_all(&buf[..n]).await?;
                    uw.flush().await?;
                    counter.fetch_add(n as u64, Ordering::SeqCst);
                }
                Ok::<(), anyhow::Error>(())
            };
            let down_task = async {
                use tokio::io::AsyncWriteExt as _;
                let mut buf = vec![0u8; 32768];
                loop {
                    let n = ur.read(&mut buf).await?;
                    if n == 0 {
                        let _ = dw.shutdown().await;
                        break;
                    }
                    throttle_wait(&shared, n).await;
                    dw.write_all(&buf[..n]).await?;
                    dw.flush().await?;
                    counter.fetch_add(n as u64, Ordering::SeqCst);
                }
                Ok::<(), anyhow::Error>(())
            };
            let (r1, r2) = tokio::join!(up_task, down_task);
            let dt = t0.elapsed().as_secs_f64();
            let bytes = counter.load(Ordering::SeqCst);
            match (&r1, &r2) {
                (Ok(()), Ok(())) => shared.log(format!("Stream {host}:{port} Ende nach {dt:.1}s, Relay-Bytes total {bytes}.")),
                _ => shared.log(format!("Stream {host}:{port} Abriss nach {dt:.1}s: up={:?} down={:?}.", r1.as_ref().err(), r2.as_ref().err())),
            }
            r1?;
            r2?;
            Ok(())
        }
        .await;
        if let Err(e) = pump {
            let msg = format!("{e:#}").to_lowercase();
            // Normales Tor-Close (Antwort fertig, Circuit zu) ist kein Relay-Fehler.
            let benign = msg.contains("not connected")
                || msg.contains("closed")
                || msg.contains("eof")
                || msg.contains("reset")
                || msg.contains("broken pipe");
            if benign {
                shared.log(format!("Stream {host}:{port} normal zu (Tor-Close)."));
            } else {
                record_fail(&shared, idx, &format!("stream-abriss: {e:#}"));
            }
        }
        Ok(())
    }
    .await;
    if let Err(e) = res {
        let _ = e;
    }
    shared.active_conns.fetch_sub(1, Ordering::SeqCst);
}

async fn run_socks(shared: Arc<Shared>) {
    let lis = match tokio::net::TcpListener::bind((HOST, LISTEN_PORT)).await {
        Ok(l) => l,
        Err(e) => {
            shared.log(format!(":9999 Bind fehlgeschlagen (laeuft schon eine Instanz?): {e}"));
            return;
        }
    };
    shared.log(format!("SOCKS-Multiplexer auf {HOST}:{LISTEN_PORT} (10 logische arti-Relays)."));
    loop {
        match lis.accept().await {
            Ok((s, _)) => {
                tokio::spawn(handle_client(shared.clone(), s));
            }
            Err(e) => {
                shared.log(format!("Accept-Fehler :9999: {e}"));
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
        }
    }
}

// --------------------------------------------------------------- Reconnect-Endpoint :9998
async fn run_reconnect(shared: Arc<Shared>) {
    let lis = match tokio::net::TcpListener::bind((HOST, RECONNECT_PORT)).await {
        Ok(l) => l,
        Err(e) => {
            shared.log(format!(":9998 Bind fehlgeschlagen: {e}"));
            return;
        }
    };
    shared.log(format!("JTorProxy Reconnect endpoint http://{HOST}:{RECONNECT_PORT}/reconnect"));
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
            // JEDER Ruf rotiert (kein OK-ohne-Switch: das erzeugte JD-Fails).
            let now = now_ms();
            if now - shared.last_effective_reconnect_ms.load(Ordering::SeqCst) < 500 {
                shared.log("Reconnect-Hammer -> trotzdem Switch.".to_string());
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
            rotate_circuits(&shared, "reconnect-endpoint");
            let n = *shared.reconnect_count_hour.lock().unwrap();
            *shared.last_reconnect_info.lock().unwrap() =
                format!("Switch (Epoche {}) | #{n}/h", shared.epoch.load(Ordering::SeqCst));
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

// --------------------------------------------------------------- JD-Log-Scans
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

fn scan_jd_errors() -> Option<String> {
    // [Suchbegriff, Fehler-ID, retryable]
    const TABLE: &[(&str, &str, bool)] = &[
        ("you've reached your daily downloads limit", "DAILY-LIMIT (60-Min-Retry)", true),
        ("you have reached your daily downloads limit", "DAILY-LIMIT (60-Min-Retry)", true),
        ("daily downloads limit", "DAILY-LIMIT (60-Min-Retry)", true),
        ("error_ip_blocked", "IP-BLOCK (Hoster)", true),
        ("download-timer-seconds", "HOSTER-WARTEZEIT (Timer)", true),
        ("error_temp", "HOSTER TEMPORAER UNAVAILABLE", true),
        ("temporarily unavailable", "HOSTER TEMPORAER UNAVAILABLE", true),
        ("too many requests", "HTTP 429 (Rate-Limit)", true),
        ("error_retry", "HOSTER-RETRY", true),
        ("limit reached", "LIMIT ERREICHT", true),
        ("ip blocked", "IP-BLOCK", true),
        ("ip-block", "IP-BLOCK", true),
        ("just a moment", "CLOUDFLARE-CHALLENGE", true),
        ("attention required", "CLOUDFLARE-BLOCK", true),
        ("cf-challenge", "CLOUDFLARE-CHALLENGE", true),
        ("error 1020", "CLOUDFLARE-BLOCK (1020)", true),
        ("error 1015", "CLOUDFLARE RATELIMIT (1015)", true),
        ("socks error", "SOCKS-FEHLER", true),
        ("socks5 error", "SOCKS-FEHLER", true),
        ("connection reset", "CONNECTION RESET", true),
        ("connection timed out", "CONNECT-TIMEOUT", true),
        ("read timed out", "READ-TIMEOUT", true),
        ("proxy error", "PROXY-FEHLER", true),
        ("zu oft fehlgeschlagen", "RECONNECT-DEAKTIVIERT (Fail-Counter voll)", true),
        ("auto-reconnect ist nun deaktiviert", "RECONNECT-DEAKTIVIERT (Fail-Counter voll)", true),
        ("reconnect failed", "RECONNECT-FEHLGESCHLAGEN", true),
        ("keine neue ip", "RECONNECT-KEINE-NEUE-IP", true),
        ("premium required", "PREMIUM erforderlich (fatal)", false),
        ("file not found", "DATEI OFFLINE (fatal)", false),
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
            for (kw, id, retryable) in TABLE {
                if low.contains(kw) {
                    if !retryable {
                        return None; // fatal: kein Auto-Retry (Aufrufer nutzt lastJDerror-Pfad nicht)
                    }
                    return Some(id.to_string());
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

/// Neueste JD-Captcha-URL (Original-Schreibung, case-insensitiv gesucht).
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

/// Captcha-URL nur im Tor Browser oeffnen (localhost ist dort erreichbar).
fn open_in_tor_browser(shared: &Arc<Shared>, url: &str) {
    let ok = url.to_lowercase().starts_with("http://127.0.0.1:")
        && url.to_lowercase().contains("/captcha/");
    if !ok {
        shared.log(format!("Captcha abgelehnt (keine lokale JD-Captcha-URL): {url}"));
        return;
    }
    if cfg!(target_os = "macos") {
        match std::process::Command::new("open").args(["-a", "Tor Browser", url]).spawn() {
            Ok(_) => shared.log(format!("Captcha im Tor Browser geoeffnet: {url}")),
            Err(e) => shared.log(format!("Tor Browser Start fehlgeschlagen: {e}")),
        }
    } else {
        shared.log(format!("Captcha bitte manuell im Tor Browser oeffnen: {url}"));
    }
}

fn is_hard_limit(err: &str) -> bool {
    err.contains("DAILY-LIMIT") || err.contains("IP-BLOCK") || err.contains("RECONNECT-DEAKTIVIERT")
        || err.contains("RECONNECT-FEHLGESCHLAGEN") || err.contains("RECONNECT-KEINE-NEUE-IP")
}

// --------------------------------------------------------------- Monitor
async fn monitor_loop(shared: Arc<Shared>) {
    loop {
        let alive = jd_alive();
        *shared.jd_status.lock().unwrap() = if alive { "läuft".to_string() } else { "gestoppt (wird neu gestartet...)".to_string() };
        if !alive {
            ensure_jdownloader_running(&shared);
        }
        *shared.jd_queue.lock().unwrap() = read_queue_summary();
        let queue_n: i64 = shared.jd_queue.lock().unwrap()
            .split_whitespace().nth(1).and_then(|s| s.parse().ok()).unwrap_or(0);
        // Gesamtdurchsatz (eine Baseline-Runde), danach vergleichende Slow-Erkennung.
        let mut deltas = [0u64; RELAY_COUNT];
        let mut total_delta: u64 = 0;
        for i in 0..RELAY_COUNT {
            let cur = shared.health[i].bytes.load(Ordering::SeqCst);
            let mut prev = shared.health[i].prev_health_bytes.lock().unwrap();
            let delta = cur.saturating_sub(*prev);
            *prev = cur;
            deltas[i] = delta;
            total_delta += delta;
        }
        let total_kib = total_delta as f64 / 10240.0; // ~5s-Tick
        // Pro-Relay Slow-Erkennung NUR vergleichend: Quarantaene nur, wenn insgesamt
        // sichtbar Traffic fliesst (>= 10 KiB/s), dieses Relay aber trotz Hits quasi
        // steht (< 0,5 KiB/s). Bei Gesamt-Tröpfeln ist Tor als Ganzes langsam – kein
        // einzelnes Relay schuld, kein Neuaufbau-Sturm (der wuerde alles noch langsamer machen).
        if alive && queue_n > 0 && total_kib >= 10.0 {
            for i in 0..RELAY_COUNT {
                let kib = deltas[i] as f64 / 10240.0;
                let hits = shared.health[i].hits.load(Ordering::SeqCst);
                let banned = now_ms() < shared.health[i].banned_until_ms.load(Ordering::SeqCst);
                if hits > 3 && kib < 0.5 && !banned {
                    let t = shared.health[i].slow_ticks.fetch_add(1, Ordering::SeqCst) + 1;
                    if t + 1 >= RELAY_SLOW_TICKS {
                        shared.health[i].slow_ticks.store(0, Ordering::SeqCst);
                        quarantine(&shared, i, &format!("Ausreisser ({kib:.1} KiB/s bei {total_kib:.1} gesamt)"));
                    }
                } else if kib >= RELAY_SLOW_KIBS {
                    shared.health[i].slow_ticks.store(0, Ordering::SeqCst);
                }
            }
        } else {
            for i in 0..RELAY_COUNT {
                shared.health[i].slow_ticks.store(0, Ordering::SeqCst);
            }
        }
        // Stall: NUR bei absolutem Null-Fortschritt ueber 60s rotieren. Traeufelnder
        // Traffic (< Schwelle, aber > 0) bedeutet funktionierende Circuits – Rotation
        // wuerde sie zerstoeren und alles von vorn beginnen (Rotations-Spirale).
        if alive && queue_n > 0 && total_delta == 0 {
            *shared.stall_ticks.lock().unwrap() += 1;
        } else {
            *shared.stall_ticks.lock().unwrap() = 0;
        }
        if let Some(err) = scan_jd_errors() {
            *shared.jd_error.lock().unwrap() = err;
        }
        if let Some(url) = scan_captchas() {
            let mut last = shared.last_captcha_url.lock().unwrap();
            if last.as_deref() != Some(&url) {
                *last = Some(url.clone());
                shared.log(format!("JD-Captcha erkannt: {url}"));
                if shared.settings.lock().unwrap().auto_open_captcha
                    && shared.last_opened_captcha.lock().unwrap().as_deref() != Some(&url) {
                    *shared.last_opened_captcha.lock().unwrap() = Some(url.clone());
                    open_in_tor_browser(&shared, &url);
                }
            }
        }
        let now = now_ms();
        let err = shared.jd_error.lock().unwrap().clone();
        let trigger: Option<String> = if err != "-" {
            Some(err.clone())
        } else if *shared.stall_ticks.lock().unwrap() >= 12 {
            Some("Stall (0 KiB/s trotz Queue, 60s)".to_string())
        } else {
            None
        };
        if let Some(t) = trigger {
            if now - shared.last_auto_reconnect_ms.load(Ordering::SeqCst) > 300_000 {
                let max = shared.settings.lock().unwrap().max_auto_retries;
                let mut count = shared.auto_retry_count.lock().unwrap();
                if max <= 0 || *count < max {
                    *count += 1;
                    let n = *count;
                    rotate_circuits(&shared, &format!("{t} [Auto-Retry {n}]"));
                    *shared.stall_ticks.lock().unwrap() = 0;
                    *shared.max_retries_reached.lock().unwrap() = false;
                } else if !*shared.max_retries_reached.lock().unwrap() {
                    *shared.max_retries_reached.lock().unwrap() = true;
                    shared.log(format!("Max Auto-Retries erreicht ({max}) -> kein automatischer Wechsel mehr."));
                }
            }
        }
        if is_hard_limit(&err)
            && shared.settings.lock().unwrap().auto_restart_jd_on_limit
            && alive
            && now - shared.last_auto_jd_restart_ms.load(Ordering::SeqCst) > 10 * 60 * 1000
        {
            let max = shared.settings.lock().unwrap().max_auto_retries;
            let mut count = shared.auto_retry_count.lock().unwrap();
            if max <= 0 || *count < max {
                *count += 1;
                let n = *count;
                shared.last_auto_jd_restart_ms.store(now, Ordering::SeqCst);
                *shared.jd_error.lock().unwrap() = "-".to_string();
                *shared.stall_ticks.lock().unwrap() = 0;
                let ec = err.clone();
                let s2 = shared.clone();
                tokio::task::spawn_blocking(move || restart_jdownloader(&s2, &format!("Auto: {ec} [Auto-Retry {n}]")));
            }
        }
        check_speed_watchdog(&shared, total_kib, queue_n, alive, now);
        tokio::time::sleep(Duration::from_secs(5)).await;
    }
}

/// Speed-Watchdog: Dauer-Unterschreitung unter Schwelle trotz Queue -> JD-Neustart.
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
                format!("unter Schwelle ({total_kib:.1} < {threshold:.1} KiB/s) seit 0s");
            shared.log(format!(
                "Speed-Watchdog: unter Schwelle ({total_kib:.1} < {threshold:.1} KiB/s), max {min_secs}s."
            ));
        } else {
            let low_secs = (now - shared.speed_low_since_ms.load(Ordering::SeqCst)) / 1000;
            *shared.speed_watch_info.lock().unwrap() =
                format!("unter Schwelle ({total_kib:.1} < {threshold:.1} KiB/s) seit {low_secs}s");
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
                    *shared.speed_watch_info.lock().unwrap() = "Neustart ausgeloest".to_string();
                    shared.log(format!("Speed-Watchdog: {low_secs}s unter {threshold:.1} KiB/s -> JD-Neustart [Auto-Retry {n}]."));
                    let s2 = shared.clone();
                    tokio::task::spawn_blocking(move || {
                        restart_jdownloader(&s2, &format!("Auto Speed-Watchdog ({low_secs}s < {threshold:.1} KiB/s) [Auto-Retry {n}]"))
                    });
                }
            }
        }
    } else if shared.speed_low_since_ms.load(Ordering::SeqCst) != 0 {
        shared.speed_low_since_ms.store(0, Ordering::SeqCst);
        *shared.speed_watch_info.lock().unwrap() = "OK".to_string();
    }
}

// --------------------------------------------------------------- Markdown-Export
fn json_string_top(raw: &str, key: &str) -> Option<String> {
    // Minimaler Top-Level-JSON-Stringleser (kein serde noetig, JDs Format ist stabil).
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
                i += 1; // schliessendes "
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
    // Fallback: erstes http(s) im Roheintrag (beliebiges Feld, auch kuenftige).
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

/// Exportiert alle JD-Links (downloadList + linkcollector) als Markdown.
/// Rueckgabe: (total, mit Adresse, Container-verschluesselt).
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
        anyhow::bail!("keine downloadList*.zip/linkcollector*.zip in {}", cfg.display());
    }
    let mut md = String::from("# JDownloader-Links\n");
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
        md.push_str(&format!("\n## Quelle: {}\n", list.file_name().unwrap().to_string_lossy()));
        let mut pkg = String::new();
        for (key, raw) in &entries {
            let id = key.split('_').next().unwrap_or("");
            if id != pkg {
                pkg = id.to_string();
                let pname = entries.get(id).and_then(|p| json_string_top(p, "name"));
                md.push_str(&format!("\n### {}\n\n", md_text(pname.as_deref().unwrap_or(&format!("Paket {id}")))));
            }
            if !key.contains('_') {
                continue;
            }
            let name = json_string_top(raw, "name");
            let host = json_string_top(raw, "host");
            total += 1;
            md.push_str(&format!("- {}", md_text(name.as_deref().unwrap_or("(ohne Namen)"))));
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
                    md.push_str(": Container-verschlüsselt (nur in JDownloader nutzbar)\n");
                }
                _ => {
                    if let Some(h) = host {
                        md.push_str(&format!(" ({})", md_text(&h)));
                    }
                    md.push_str(": ohne Adresse\n");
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
    conn_field: String,
    pct_field: String,
    secs_field: String,
    max_field: String,
    throttle_field: String,
}

impl GuiApp {
    fn new(shared: Arc<Shared>) -> Self {
        let (mb, mc, pct, secs, max, thr) = {
            let g = shared.settings.lock().unwrap();
            (
                format!("{:.1}", g.speed_max_kibs as f64 / 1024.0),
                g.speed_max_conn.to_string(),
                g.speed_min_pct.to_string(),
                g.speed_min_secs.to_string(),
                g.max_auto_retries.to_string(),
                format!("{:.1}", g.throttle_max_kibs as f64 / 1024.0),
            )
        };
        Self {
            shared,
            mb_field: mb,
            conn_field: mc,
            pct_field: pct,
            secs_field: secs,
            max_field: max,
            throttle_field: thr,
        }
    }

    fn apply_watchdog(&mut self) {
        let mb: f64 = self.mb_field.replace(',', ".").parse::<f64>().unwrap_or(4.0).clamp(0.1, 1000.0);
        let mc: i64 = self.conn_field.parse().unwrap_or(100).clamp(1, 500);
        let pct: i64 = self.pct_field.parse().unwrap_or(5).clamp(1, 100);
        let secs: i64 = self.secs_field.parse().unwrap_or(150).max(10);
        let mut s = self.shared.settings.lock().unwrap();
        s.speed_max_kibs = (mb * 1024.0) as i64;
        s.speed_max_conn = mc;
        s.speed_min_pct = pct;
        s.speed_min_secs = secs;
        s.save();
        let kibs = s.speed_max_kibs;
        drop(s);
        self.mb_field = format!("{mb:.1}");
        self.conn_field = mc.to_string();
        self.pct_field = pct.to_string();
        self.secs_field = secs.to_string();
        self.shared.speed_low_since_ms.store(0, Ordering::SeqCst);
        *self.shared.speed_watch_info.lock().unwrap() = "OK".to_string();
        self.shared.log(format!("Speed-Watchdog gesetzt: max {kibs} KiB/s, maxConn {mc}, min {pct}%, {secs}s."));
    }
}

impl eframe::App for GuiApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        let (jd_status, jd_queue, jd_error, recon, watch, active, bootstrap, thr) = {
            let s = self.shared.settings.lock().unwrap();
            let thr = if s.throttle_enabled {
                format!("Drossel {:.1} MB/s", s.throttle_max_kibs as f64 / 1024.0)
            } else {
                "Drossel aus".to_string()
            };
            (
                self.shared.jd_status.lock().unwrap().clone(),
                self.shared.jd_queue.lock().unwrap().clone(),
                self.shared.jd_error.lock().unwrap().clone(),
                self.shared.last_reconnect_info.lock().unwrap().clone(),
                self.shared.speed_watch_info.lock().unwrap().clone(),
                self.shared.active_conns.load(Ordering::SeqCst),
                self.shared.bootstrap_info.lock().unwrap().clone(),
                thr,
            )
        };
        egui::TopBottomPanel::top("status").show(ctx, |ui| {
            ui.label(format!("Aktiv auf 127.0.0.1:{LISTEN_PORT} | 10 arti-Relays | Tor-only (arti, kein externes Binary)"));
            ui.label(format!("arti: {bootstrap}"));
            ui.label(format!("JD: {jd_status} | {jd_queue}"));
            ui.label(format!("JD-Fehler: {jd_error} | Reconnect: {recon}"));
            ui.label(format!("Watchdog: {watch} | {thr} | {active} Conn aktiv"));
        });
        egui::CentralPanel::default().show(ctx, |ui| {
            ui.heading("Relays (logisch, arti-Identitaeten)");
            egui::Grid::new("relays").striped(true).show(ui, |ui| {
                ui.label("Relay");
                ui.label("Port");
                ui.label("Status");
                ui.label("Hits");
                ui.label("Bytes");
                ui.end_row();
                for i in 0..RELAY_COUNT {
                    let banned = now_ms() < self.shared.health[i].banned_until_ms.load(Ordering::SeqCst);
                    ui.label(format!("Relay #{i}"));
                    ui.label(format!("127.0.0.1:{}", RELAY_BASE_PORT + i as u16));
                    ui.label(if banned { "QUARANTAENE" } else { "OK" });
                    ui.label(format!("{}", self.shared.health[i].hits.load(Ordering::SeqCst)));
                    ui.label(format!("{}", self.shared.health[i].bytes.load(Ordering::SeqCst)));
                    ui.end_row();
                }
            });
            ui.separator();
            ui.horizontal(|ui| {
                if ui.button("Relay wechseln").clicked() {
                    rotate_circuits(&self.shared, "manuell (GUI)");
                }
                if ui.button("JDownloader starten").clicked() {
                    let s = self.shared.clone();
                    std::thread::spawn(move || ensure_jdownloader_running(&s));
                }
                if ui.button("In JDownloader einrichten").clicked() {
                    configure_jdownloader(&self.shared);
                }
                if ui.button("Links als Markdown exportieren").clicked() {
                    let s = self.shared.clone();
                    std::thread::spawn(move || {
                        let target = std::env::var("HOME").unwrap_or_else(|_| "/tmp".to_string()) + "/jdownloader-links.md";
                        match export_links_markdown(&cfg_dir(), Path::new(&target)) {
                            Ok((t, a, c)) => s.log(format!("Link-Export: {t} Links, {a} mit Adresse, {c} Container-verschluesselt -> {target}")),
                            Err(e) => s.log(format!("Export fehlgeschlagen: {e:#}")),
                        }
                    });
                }
                if ui.button("Captcha im Tor Browser öffnen").clicked() {
                    if let Some(url) = self.shared.last_captcha_url.lock().unwrap().clone() {
                        *self.shared.last_opened_captcha.lock().unwrap() = Some(url.clone());
                        open_in_tor_browser(&self.shared, &url);
                    }
                }
            });
            ui.separator();
            let mut enabled = self.shared.settings.lock().unwrap().speed_watchdog_enabled;
            ui.horizontal(|ui| {
                ui.checkbox(&mut enabled, "Speed-Watchdog");
                ui.label("Max MB/s:");
                ui.text_edit_singleline(&mut self.mb_field);
                ui.label("Max-Conn:");
                ui.text_edit_singleline(&mut self.conn_field);
                ui.label("Min %:");
                ui.text_edit_singleline(&mut self.pct_field);
                ui.label("Dauer s:");
                ui.text_edit_singleline(&mut self.secs_field);
                if ui.button("Watchdog setzen").clicked() {
                    self.apply_watchdog();
                }
            });
            if enabled != self.shared.settings.lock().unwrap().speed_watchdog_enabled {
                self.shared.settings.lock().unwrap().speed_watchdog_enabled = enabled;
                self.shared.settings.lock().unwrap().save();
            }
            ui.horizontal(|ui| {
                let mut thr_on = self.shared.settings.lock().unwrap().throttle_enabled;
                ui.checkbox(&mut thr_on, "Drossel (Proxy)");
                ui.label("Max MB/s:");
                ui.text_edit_singleline(&mut self.throttle_field);
                if ui.button("Drossel setzen").clicked() {
                    let mb: f64 = self.throttle_field.replace(',', ".").parse::<f64>().unwrap_or(4.0).clamp(0.1, 1000.0);
                    let mut s = self.shared.settings.lock().unwrap();
                    s.throttle_max_kibs = (mb * 1024.0) as i64;
                    s.throttle_enabled = thr_on;
                    s.save();
                    let kibs = s.throttle_max_kibs;
                    drop(s);
                    self.throttle_field = format!("{mb:.1}");
                    // Bucket neu fuellen, damit das neue Limit sofort gilt.
                    *self.shared.throttle.lock().unwrap() = ThrottleState {
                        tokens: kibs as f64 * 1024.0,
                        last: std::time::Instant::now(),
                    };
                    self.shared.log(format!("Proxy-Drossel gesetzt: {kibs} KiB/s (an={thr_on})."));
                }
                if thr_on != self.shared.settings.lock().unwrap().throttle_enabled {
                    self.shared.settings.lock().unwrap().throttle_enabled = thr_on;
                    self.shared.settings.lock().unwrap().save();
                }
            });
            ui.separator();
            ui.horizontal(|ui| {
                ui.label("Max Retries (0=∞):");
                ui.text_edit_singleline(&mut self.max_field);
                if ui.button("Max setzen").clicked() {
                    if let Ok(v) = self.max_field.parse::<i32>() {
                        let v = v.clamp(0, 100);
                        self.shared.settings.lock().unwrap().max_auto_retries = v;
                        self.shared.settings.lock().unwrap().save();
                        self.max_field = v.to_string();
                    }
                }
                if ui.button("Retry-Zähler reset").clicked() {
                    *self.shared.auto_retry_count.lock().unwrap() = 0;
                    *self.shared.max_retries_reached.lock().unwrap() = false;
                }
                let mut auto = self.shared.settings.lock().unwrap().auto_restart_jd_on_limit;
                ui.checkbox(&mut auto, "Auto-Neustart bei Limit");
                self.shared.settings.lock().unwrap().auto_restart_jd_on_limit = auto;
            });
            ui.separator();
            ui.label("Debug-Log:");
            egui::ScrollArea::vertical().max_height(160.0).show(ui, |ui| {
                for line in self.shared.log_lines.lock().unwrap().iter() {
                    ui.monospace(line);
                }
            });
        });
        ctx.request_repaint_after(Duration::from_secs(2));
    }
}

// --------------------------------------------------------------- main
fn main() -> anyhow::Result<()> {
    acquire_single_instance_lock();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("Tokio-Runtime")?;
    let shared = Shared::new();
    configure_jdownloader(&shared);
    ensure_jdownloader_running(&shared);
    shared.log("JTorProxy v3 (Rust/arti) startet ...".to_string());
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
    // GUI blockiert den Main-Thread; Tokio laeuft auf Worker-Threads weiter.
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default().with_inner_size([780.0, 760.0]),
        ..Default::default()
    };
    let shared2 = shared.clone();
    let _ = eframe::run_native(
        "JTorProxy v3 – Rust/arti",
        options,
        Box::new(move |_cc| Ok(Box::new(GuiApp::new(shared2)) as Box<dyn eframe::App>)),
    );
    // Falls GUI geschlossen/nicht verfuegbar: als Daemon weiterlaufen.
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
        // Gegen Java String.hashCode geprueft (Python-Referenz, UTF-16).
        assert_eq!(java_hash("ddownload.com"), 1832401279);
        assert_eq!(java_hash("update.jdownloader.org"), 1307192432);
        assert_eq!(java_hash("api.ipify.org"), 1580134167);
    }

    #[test]
    fn first_link_url_prefers_fields_then_raw() {
        let e = r#"{"name":"x","containerUrl":"https://c.example/f","url":"CRYPTED:AAA"}"#;
        assert_eq!(first_link_url(e).as_deref(), Some("CRYPTED:AAA"));
        let e2 = r#"{"name":"y","host":"h","properties":"nichts"}"#;
        assert_eq!(first_link_url(e2), None);
        let e3 = r#"{"name":"z","note":"siehe https://plain.example/dl?id=1, danke"}"#;
        assert_eq!(first_link_url(e3).as_deref(), Some("https://plain.example/dl?id=1"));
    }

    #[test]
    fn export_reads_real_cfg() {
        let out = std::env::temp_dir().join("jtorproxy-rust-test-links.md");
        let (total, with_addr, crypted) = export_links_markdown(&cfg_dir(), &out)
            .expect("Export gegen echte cfg muss laufen");
        assert!(total > 100, "erwartet hunderte Links, got {total}");
        assert_eq!(total, with_addr + crypted + count_without(&out));
        let _ = std::fs::remove_file(&out);
    }

    fn count_without(out: &Path) -> usize {
        std::fs::read_to_string(out)
            .unwrap_or_default()
            .matches("ohne Adresse\n")
            .count()
    }
}





