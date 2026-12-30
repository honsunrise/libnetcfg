//! Cross-platform system proxy inspection, mutation, and RAII crash-safe [`ProxyGuard`].

use std::collections::BTreeMap;
use std::io::Write;
use std::net::Ipv6Addr;
use std::path::{Component, Path, PathBuf};
#[cfg(any(target_os = "linux", target_os = "macos"))]
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use sha2::{Digest, Sha256};
use url::Url;

use crate::error::NetCfgError;
use crate::types::{ProxyEndpoint, ProxySource, SystemProxyConfig, SystemProxyUpdate};

static TEMP_FILE_SEQ: AtomicU64 = AtomicU64::new(1);
static GUARD_SEQ: AtomicU64 = AtomicU64::new(1);
static PROXY_GUARD_LOCK: Mutex<()> = Mutex::new(());
static ACTIVE_GUARD_STACKS: Mutex<BTreeMap<String, BackendGuardStack>> = Mutex::new(BTreeMap::new());

struct BackendGuardStack {
    slots: Vec<ActiveGuardSlot>,
    backend_lock: Option<std::fs::File>,
    ledger_path: Option<PathBuf>,
}

struct DeferredGuardRestore {
    backend: Arc<dyn ProxyBackend>,
    previous: SystemProxyConfig,
    native_backup: Option<NativeProxyBackup>,
    journal_path: Option<PathBuf>,
    transaction_id: u64,
    superseded_journals: Vec<(PathBuf, u64)>,
    _journal_lock: Option<std::fs::File>,
}

struct ActiveGuardSlot {
    guard_id: u64,
    deferred: Option<DeferredGuardRestore>,
    superseded_journals: Vec<(PathBuf, u64)>,
}

/// Persistent transaction ledger stored atomically beside each backend's fixed OS lock file so
/// cross-process guards share monotonic transaction IDs and superseded inner journals cannot be
/// replayed after an outer baseline restore has begun or completed.
#[derive(Debug, Default, serde::Serialize, serde::Deserialize)]
struct BackendLedger {
    #[serde(default)]
    next_seq: u64,
    #[serde(default)]
    invalidated: Vec<(u64, u64)>,
}

impl BackendLedger {
    fn allocate_tx(&mut self) -> u64 {
        let next = self.next_seq.max(1);
        self.next_seq = next.saturating_add(1);
        next
    }

    fn invalidate_range(&mut self, start: u64, end: u64) {
        if start == 0 || start >= end {
            return;
        }
        self.invalidated.push((start, end));
        self.invalidated.sort_unstable();
        let mut merged: Vec<(u64, u64)> = Vec::with_capacity(self.invalidated.len());
        for (s, e) in self.invalidated.drain(..) {
            if let Some(last) = merged.last_mut()
                && s <= last.1
            {
                last.1 = last.1.max(e);
            } else {
                merged.push((s, e));
            }
        }
        self.invalidated = merged;
    }

    /// Write-ahead recovery intent: invalidates all transactions strictly newer than `tx_id`
    /// (`[tx_id + 1, next_seq)`) BEFORE modifying the backend so a crash after backend restoration
    /// still blocks replaying superseded inner journals while leaving `tx_id` itself retryable.
    /// Returns `true` only when the invalidated set actually changed.
    fn invalidate_newer_than(&mut self, tx_id: u64) -> bool {
        if tx_id == 0 {
            return false;
        }
        let start = tx_id.saturating_add(1);
        if start < self.next_seq {
            let before = self.invalidated.clone();
            self.invalidate_range(start, self.next_seq);
            return self.invalidated != before;
        }
        false
    }

    /// Marks `tx_id` and every newer transaction created prior to completion as permanently
    /// invalidated (`[tx_id, max(next_seq, tx_id + 1))`).
    fn invalidate_from(&mut self, tx_id: u64) {
        if tx_id == 0 {
            return;
        }
        let end = self.next_seq.max(tx_id.saturating_add(1));
        self.invalidate_range(tx_id, end);
    }

    fn is_invalidated(&self, tx_id: u64) -> bool {
        tx_id != 0
            && self
                .invalidated
                .iter()
                .any(|&(start, end)| tx_id >= start && tx_id < end)
    }
}

fn ledger_path_for_lock(lock_path: &Path) -> PathBuf {
    let file_name = lock_path.file_name().and_then(|n| n.to_str()).unwrap_or("proxy");
    let stem = file_name.strip_suffix(".lock").unwrap_or(file_name);
    lock_path.with_file_name(format!("{stem}.ledger.json"))
}

fn read_backend_ledger_strict(ledger_path: &Path) -> Result<BackendLedger, NetCfgError> {
    if !ledger_path.exists() {
        return Ok(BackendLedger::default());
    }
    let raw = std::fs::read_to_string(ledger_path).map_err(|err| {
        NetCfgError::SystemProxy(format!("read proxy ledger '{}': {err}", ledger_path.display()))
    })?;
    serde_json::from_str(&raw).map_err(|err| {
        NetCfgError::SystemProxy(format!("corrupt proxy ledger '{}': {err}", ledger_path.display()))
    })
}

fn write_backend_ledger_atomic(ledger_path: &Path, ledger: &BackendLedger) -> Result<(), NetCfgError> {
    write_json_atomic(ledger_path, ledger)
}

/// Returns a stable per-user directory for system proxy lock & ledger coordination anchored to the
/// user's configuration store (independent of per-process `TMPDIR` or `XDG_STATE_HOME`).
fn stable_system_lock_dir() -> PathBuf {
    #[cfg(target_os = "linux")]
    {
        // GNOME dconf and KDE kioslaverc both resolve under XDG_CONFIG_HOME (default $HOME/.config).
        if let Some(config_home) = std::env::var_os("XDG_CONFIG_HOME").filter(|v| !v.is_empty()) {
            return PathBuf::from(config_home).join("libnetcfg");
        }
        if let Some(home) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
            return PathBuf::from(home).join(".config").join("libnetcfg");
        }
        PathBuf::from("/tmp").join("libnetcfg")
    }
    #[cfg(target_os = "macos")]
    {
        // macOS `networksetup` modifies system-wide SystemConfiguration preferences rather than a
        // per-user store, so coordination locks must not vary by `$HOME` or `$TMPDIR`.
        let sys_cache = PathBuf::from("/Library/Caches/libnetcfg");
        if std::fs::create_dir_all(&sys_cache).is_ok() {
            return sys_cache;
        }
        PathBuf::from("/private/tmp/libnetcfg")
    }
    #[cfg(windows)]
    {
        if let Some(local_app_data) = std::env::var_os("LOCALAPPDATA").filter(|v| !v.is_empty()) {
            return PathBuf::from(local_app_data).join("libnetcfg");
        }
        std::env::temp_dir().join("libnetcfg")
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        std::env::temp_dir().join("libnetcfg")
    }
}

/// Computes a lossless, collision-resistant SHA-256 hex digest of a normalized filesystem path's
/// raw OS representation (distinguishing distinct non-UTF-8 byte sequences on Unix and folding
/// case on case-insensitive Windows/macOS paths).
fn lossless_path_hash_hex(path: &Path) -> String {
    let mut hasher = Sha256::new();
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        #[cfg(target_os = "macos")]
        {
            // APFS/HFS+ is case-insensitive by default; fold ASCII bytes for collision parity.
            for &b in path.as_os_str().as_bytes() {
                hasher.update([b.to_ascii_lowercase()]);
            }
        }
        #[cfg(not(target_os = "macos"))]
        {
            hasher.update(path.as_os_str().as_bytes());
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        for unit in path.as_os_str().encode_wide() {
            let folded = if let Some(ch) = char::from_u32(u32::from(unit)) {
                let mut lower = ch.to_lowercase();
                if let Some(c) = lower.next()
                    && lower.next().is_none()
                {
                    let mut buf = [0u16; 2];
                    let encoded = c.encode_utf16(&mut buf);
                    if encoded.len() == 1 { encoded[0] } else { unit }
                } else {
                    unit
                }
            } else {
                unit
            };
            hasher.update(folded.to_le_bytes());
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        hasher.update(path.to_string_lossy().as_bytes());
    }
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    hex
}

fn paths_refer_to_same_entry(a: &Path, b: &Path) -> bool {
    let norm_a = normalize_fs_path(a);
    let norm_b = normalize_fs_path(b);
    if norm_a == norm_b {
        return true;
    }
    #[cfg(any(windows, target_os = "macos"))]
    {
        if norm_a.to_string_lossy().to_lowercase() == norm_b.to_string_lossy().to_lowercase() {
            return true;
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if let (Ok(ma), Ok(mb)) = (std::fs::metadata(&norm_a), std::fs::metadata(&norm_b))
            && ma.dev() == mb.dev()
            && ma.ino() == mb.ino()
        {
            return true;
        }
    }
    false
}

fn system_lock_path_for_key(key: &str) -> PathBuf {
    let mut hasher = Sha256::new();
    hasher.update(key.as_bytes());
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(16);
    for b in &digest[..8] {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    stable_system_lock_dir().join(format!("system-proxy-{hex}.lock"))
}

fn system_target_key_for_snapshot(previous: &SystemProxyConfig) -> String {
    match previous.source {
        ProxySource::Gnome => "system:linux:gnome".to_owned(),
        ProxySource::Kde => "system:linux:kde".to_owned(),
        ProxySource::MacosSc => {
            let svc = previous
                .network_service
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("default");
            format!("system:macos:{svc}")
        },
        ProxySource::WindowsReg => "system:windows:hkcu".to_owned(),
        _ => "system:default".to_owned(),
    }
}

fn pin_system_update_target(update: &SystemProxyUpdate) -> SystemProxyUpdate {
    #[cfg(target_os = "linux")]
    {
        let mut pinned = update.clone();
        if pinned.backend.is_none()
            && let Ok(src) = resolve_linux_mutation_backend(None)
        {
            pinned.backend = Some(src);
        }
        pinned
    }
    #[cfg(target_os = "macos")]
    {
        let mut pinned = update.clone();
        if pinned
            .network_service
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .is_none()
            && let Some(svc) = detect_macos_primary_service()
        {
            pinned.network_service = Some(svc);
        }
        pinned
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        update.clone()
    }
}

fn system_target_key_for_update(update: &SystemProxyUpdate) -> String {
    #[cfg(target_os = "linux")]
    {
        match resolve_linux_mutation_backend(update.backend) {
            Ok(ProxySource::Gnome) => "system:linux:gnome".to_owned(),
            Ok(ProxySource::Kde) => "system:linux:kde".to_owned(),
            _ => "system:linux:default".to_owned(),
        }
    }
    #[cfg(target_os = "macos")]
    {
        let svc = update
            .network_service
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .or_else(detect_macos_primary_service)
            .unwrap_or_else(|| "default".to_owned());
        format!("system:macos:{svc}")
    }
    #[cfg(windows)]
    {
        let _ = update;
        "system:windows:hkcu".to_owned()
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        let _ = update;
        "system:default".to_owned()
    }
}

/// Normalizes a filesystem path for identity comparison even when the leaf file does not exist yet
/// or is a symlink (following symlinks, resolving the deepest existing ancestor via `canonicalize`,
/// and lexically cleaning `.`/`..`).
fn normalize_fs_path(path: &Path) -> PathBuf {
    if let Ok(canon) = std::fs::canonicalize(path) {
        return canon;
    }
    // Follow dangling leaf symlinks so writes target the linked file rather than replacing the link.
    let expanded = if let Ok(meta) = std::fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
        && let Ok(target) = std::fs::read_link(path)
    {
        if target.is_absolute() {
            target
        } else {
            path.parent().map(|p| p.join(&target)).unwrap_or(target)
        }
    } else {
        path.to_path_buf()
    };
    if let Ok(canon) = std::fs::canonicalize(&expanded) {
        return canon;
    }
    let abs = if expanded.is_absolute() {
        expanded
    } else {
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("."))
            .join(expanded)
    };
    let mut lexical = PathBuf::new();
    for comp in abs.components() {
        match comp {
            Component::CurDir => {},
            Component::ParentDir => {
                lexical.pop();
            },
            other => lexical.push(other.as_os_str()),
        }
    }
    let mut tail = Vec::new();
    let mut probe = lexical.as_path();
    while !probe.exists() {
        if let Some(name) = probe.file_name() {
            tail.push(name.to_os_string());
        } else {
            break;
        }
        match probe.parent() {
            Some(parent) if parent != probe => probe = parent,
            _ => break,
        }
    }
    let mut resolved = std::fs::canonicalize(probe).unwrap_or_else(|_| probe.to_path_buf());
    for part in tail.into_iter().rev() {
        resolved.push(part);
    }
    resolved
}

/// Abstraction over a concrete system proxy persistence target.
///
/// [`SystemProxyBackend`] targets the active operating system's native proxy store;
/// [`FileProxyBackend`] persists snapshots to a real JSON file on disk for isolated profiles,
/// crash-recovery journals, and deterministic integration testing without mutating desktop state.
pub trait ProxyBackend: Send + Sync {
    /// Reads the current proxy configuration from this backend.
    fn get(&self) -> Result<SystemProxyConfig, NetCfgError>;

    /// Reads the current proxy configuration for the concrete target selected by `update`
    /// (for example a specific Linux desktop backend or macOS network service).
    fn get_for_update(&self, update: &SystemProxyUpdate) -> Result<SystemProxyConfig, NetCfgError> {
        let _ = update;
        self.get()
    }

    /// Applies `update` to this backend and returns the resulting effective configuration.
    fn set(&self, update: &SystemProxyUpdate) -> Result<SystemProxyConfig, NetCfgError>;

    /// Applies `update` when the caller (`ProxyGuard`) already holds this backend's cross-process
    /// coordination lock.
    fn set_holding_lock(&self, update: &SystemProxyUpdate) -> Result<SystemProxyConfig, NetCfgError> {
        self.set(update)
    }

    /// Restores a previously captured [`SystemProxyConfig`] snapshot.
    fn restore(&self, previous: &SystemProxyConfig) -> Result<SystemProxyConfig, NetCfgError> {
        let update = update_from_snapshot(previous);
        self.set(&update)
    }

    /// Restores a previously captured [`SystemProxyConfig`] snapshot when the caller already holds
    /// this backend's cross-process coordination lock.
    fn restore_holding_lock(&self, previous: &SystemProxyConfig) -> Result<SystemProxyConfig, NetCfgError> {
        let update = update_from_snapshot(previous);
        self.set_holding_lock(&update)
    }

    /// Pins any dynamically resolved target fields (such as the active macOS network service or
    /// Linux desktop backend) once before locking, snapshotting, and applying `update`.
    fn pin_update_target(&self, update: &SystemProxyUpdate) -> SystemProxyUpdate {
        update.clone()
    }

    /// Returns a stable key identifying the underlying storage target for LIFO guard coordination.
    fn backend_key(&self) -> Option<String> {
        None
    }

    /// Returns the target-scoped backend key for a specific `update` (for example per macOS
    /// network service or per Linux desktop backend).
    fn backend_key_for_update(&self, _update: &SystemProxyUpdate) -> Option<String> {
        self.backend_key()
    }

    /// Returns the target-scoped backend key for a captured `snapshot`.
    fn backend_key_for_snapshot(&self, _snapshot: &SystemProxyConfig) -> Option<String> {
        self.backend_key()
    }

    /// Returns a cross-process advisory lock file path coordinating exclusive ownership of this
    /// backend target across processes.
    fn backend_lock_path(&self) -> Option<PathBuf> {
        None
    }

    /// Returns the cross-process advisory lock file path for a specific `backend_key`.
    fn backend_lock_path_for_key(&self, _key: &str) -> Option<PathBuf> {
        self.backend_lock_path()
    }

    /// Returns `true` if `journal_path` aliases or collides with this backend's own storage file.
    fn conflicts_with_journal_path(&self, _journal_path: &Path) -> bool {
        false
    }

    /// Returns `true` if this backend directly manages native OS settings for `source`.
    fn supports_native_backup(&self, _source: ProxySource) -> bool {
        false
    }
}

fn update_from_snapshot(previous: &SystemProxyConfig) -> SystemProxyUpdate {
    let backend = match previous.source {
        ProxySource::Gnome | ProxySource::Kde | ProxySource::MacosSc | ProxySource::WindowsReg => {
            Some(previous.source)
        },
        ProxySource::None | ProxySource::Env | ProxySource::File => None,
    };
    SystemProxyUpdate {
        enabled: previous.enabled,
        http: previous.http.clone(),
        https: previous.https.clone(),
        socks5: previous.socks5.clone(),
        pac_url: previous.pac_url.clone(),
        bypass: previous.bypass.clone(),
        network_service: previous.network_service.clone(),
        backend,
    }
}

/// Real operating-system system proxy backend (GNOME/KDE/env on Linux, `scutil`/`networksetup` on
/// macOS, Internet Settings registry + `InternetSetOptionW` on Windows).
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemProxyBackend;

impl ProxyBackend for SystemProxyBackend {
    fn get(&self) -> Result<SystemProxyConfig, NetCfgError> {
        get_system_proxy()
    }

    fn get_for_update(&self, update: &SystemProxyUpdate) -> Result<SystemProxyConfig, NetCfgError> {
        get_system_proxy_for_update(update)
    }

    fn set(&self, update: &SystemProxyUpdate) -> Result<SystemProxyConfig, NetCfgError> {
        set_system_proxy(update)
    }

    fn set_holding_lock(&self, update: &SystemProxyUpdate) -> Result<SystemProxyConfig, NetCfgError> {
        set_system_proxy_unlocked(update)
    }

    fn pin_update_target(&self, update: &SystemProxyUpdate) -> SystemProxyUpdate {
        pin_system_update_target(update)
    }

    fn backend_key(&self) -> Option<String> {
        Some(system_target_key_for_update(&SystemProxyUpdate::default()))
    }

    fn backend_key_for_update(&self, update: &SystemProxyUpdate) -> Option<String> {
        Some(system_target_key_for_update(update))
    }

    fn backend_key_for_snapshot(&self, snapshot: &SystemProxyConfig) -> Option<String> {
        Some(system_target_key_for_snapshot(snapshot))
    }

    fn backend_lock_path(&self) -> Option<PathBuf> {
        self.backend_key().map(|k| system_lock_path_for_key(&k))
    }

    fn backend_lock_path_for_key(&self, key: &str) -> Option<PathBuf> {
        Some(system_lock_path_for_key(key))
    }

    fn supports_native_backup(&self, source: ProxySource) -> bool {
        #[cfg(target_os = "linux")]
        {
            matches!(source, ProxySource::Gnome | ProxySource::Kde)
        }
        #[cfg(target_os = "macos")]
        {
            matches!(source, ProxySource::MacosSc)
        }
        #[cfg(windows)]
        {
            matches!(source, ProxySource::WindowsReg)
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
        {
            let _ = source;
            false
        }
    }
}

/// File-backed transactional proxy store for isolated profiles and zero-mock integration testing.
#[derive(Debug, Clone)]
pub struct FileProxyBackend {
    path: PathBuf,
    resolved_path: PathBuf,
}

impl FileProxyBackend {
    /// Creates a backend backed by `path` on disk, pinning the resolved absolute target path so
    /// subsequent symlink retargeting cannot divert reads, writes, locks, or restoration.
    pub fn new(path: impl Into<PathBuf>) -> Self {
        let path = path.into();
        let resolved_path = normalize_fs_path(&path);
        Self { path, resolved_path }
    }

    /// Returns the backing file path.
    pub fn path(&self) -> &Path {
        &self.path
    }

    fn resolved_target_path(&self) -> &Path {
        &self.resolved_path
    }
}

impl ProxyBackend for FileProxyBackend {
    fn get(&self) -> Result<SystemProxyConfig, NetCfgError> {
        let target = self.resolved_target_path();
        if !target.exists() {
            return Ok(SystemProxyConfig {
                enabled: false,
                source: ProxySource::File,
                ..Default::default()
            });
        }
        let raw = std::fs::read_to_string(target)
            .map_err(|err| NetCfgError::SystemProxy(format!("read proxy state file: {err}")))?;
        let mut cfg: SystemProxyConfig = serde_json::from_str(&raw)
            .map_err(|err| NetCfgError::Parse(format!("parse proxy state file: {err}")))?;
        cfg.source = ProxySource::File;
        Ok(cfg)
    }

    fn set(&self, update: &SystemProxyUpdate) -> Result<SystemProxyConfig, NetCfgError> {
        validate_proxy_update(update)?;
        let cfg = config_from_update(update, ProxySource::File);
        // Write to the pinned resolved target path so symlinks are preserved and identity/lock never drift.
        let target = self.resolved_target_path();
        write_json_atomic(target, &cfg)?;
        Ok(cfg)
    }

    fn backend_key(&self) -> Option<String> {
        Some(format!("file:sha256:{}", lossless_path_hash_hex(self.resolved_target_path())))
    }

    fn backend_lock_path(&self) -> Option<PathBuf> {
        let canonical = self.resolved_target_path();
        let hash = lossless_path_hash_hex(canonical);
        Some(canonical.with_file_name(format!(".netcfg-{}.lock", &hash[..16])))
    }

    fn conflicts_with_journal_path(&self, journal_path: &Path) -> bool {
        paths_refer_to_same_entry(self.resolved_target_path(), journal_path)
    }
}

/// Optional raw native-backend snapshot captured alongside normalized [`SystemProxyConfig`]
/// so `ProxyGuard` restoration and crash recovery can losslessly restore dormant settings
/// (such as GNOME `mode='none'` saved hosts/PAC, KDE WPAD, macOS disabled URLs/auto-discovery,
/// or Windows disabled `ProxyServer` registry values).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
enum NativeProxyBackup {
    Gnome {
        mode: String,
        autoconfig_url: String,
        ignore_hosts: String,
        http_host: String,
        http_port: String,
        https_host: String,
        https_port: String,
        socks_host: String,
        socks_port: String,
    },
    Kde {
        proxy_type: String,
        http_proxy: String,
        https_proxy: String,
        socks_proxy: String,
        pac_url: String,
        no_proxy_for: String,
        #[serde(default)]
        reversed_exception: String,
    },
    Macos {
        service: String,
        http: Option<ProxyEndpoint>,
        https: Option<ProxyEndpoint>,
        socks5: Option<ProxyEndpoint>,
        pac_url: Option<String>,
        pac_enabled: bool,
        auto_discovery_enabled: bool,
        bypass: Vec<String>,
    },
    Windows {
        proxy_enable: Option<u32>,
        proxy_server: Option<String>,
        proxy_override: Option<String>,
        auto_config_url: Option<String>,
        #[serde(default)]
        per_conn_flags: Option<u32>,
    },
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct ProxyJournalRecord {
    #[serde(default)]
    transaction_id: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    backend_key: Option<String>,
    previous: SystemProxyConfig,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    native_backup: Option<NativeProxyBackup>,
}

/// RAII transactional guard that snapshots the prior system proxy configuration before applying an
/// override and automatically restores the snapshot when dropped or explicitly restored.
///
/// Optionally writes a crash-recovery snapshot journal file before mutating the system proxy and
/// holds an OS-level advisory file lock for the lifetime of the guard so crashes release the lock
/// automatically while active guards cannot be hijacked by recovery calls.
pub struct ProxyGuard {
    guard_id: u64,
    backend_key: Option<String>,
    backend: Arc<dyn ProxyBackend>,
    previous: SystemProxyConfig,
    native_backup: Option<NativeProxyBackup>,
    applied: SystemProxyConfig,
    journal_path: Option<PathBuf>,
    journal_lock: Option<std::fs::File>,
    restored: bool,
    restored_config: Option<SystemProxyConfig>,
    active: bool,
}

fn acquire_os_lock_file(lock_path: &Path, label: &str) -> Result<std::fs::File, NetCfgError> {
    if let Some(parent) = lock_path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent).map_err(|err| {
            NetCfgError::SystemProxy(format!("create directory '{}': {err}", parent.display()))
        })?;
    }
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(lock_path)
        .map_err(|err| {
            NetCfgError::SystemProxy(format!("open proxy lock '{}': {err}", lock_path.display()))
        })?;
    file.try_lock().map_err(|err| match err {
        std::fs::TryLockError::WouldBlock => NetCfgError::SystemProxy(format!(
            "another active proxy guard or process holds the lock for {label}"
        )),
        std::fs::TryLockError::Error(io_err) => {
            NetCfgError::SystemProxy(format!("lock proxy file '{}': {io_err}", lock_path.display()))
        },
    })?;
    Ok(file)
}

fn acquire_os_journal_lock(journal_path: &Path) -> Result<std::fs::File, NetCfgError> {
    let norm = normalize_fs_path(journal_path);
    let hash = lossless_path_hash_hex(&norm);
    let lock_path = norm.with_file_name(format!(".netcfg-journal-{}.lock", &hash[..16]));
    acquire_os_lock_file(&lock_path, &format!("'{}'", journal_path.display()))
}

impl ProxyGuard {
    /// Snapshots the current OS system proxy, applies `update`, and returns an active guard.
    pub fn acquire(update: &SystemProxyUpdate) -> Result<Self, NetCfgError> {
        Self::acquire_with_backend(Arc::new(SystemProxyBackend), update, None)
    }

    /// Snapshots the current configuration from `backend`, optionally persists a crash-recovery
    /// journal at `journal_path`, applies `update`, and returns an active guard.
    ///
    /// Fails without modifying `backend` or overwriting `journal_path` if `journal_path` collides
    /// with the backend's state file, an unrecovered journal already exists at `journal_path`, or
    /// another process holds the backend's cross-process advisory lock. If `backend.set(update)`
    /// fails after partial mutation, attempts to roll back to the captured snapshot and only
    /// removes the journal when rollback succeeds.
    pub fn acquire_with_backend(
        backend: Arc<dyn ProxyBackend>,
        update: &SystemProxyUpdate,
        journal_path: Option<PathBuf>,
    ) -> Result<Self, NetCfgError> {
        validate_proxy_update(update)?;
        let journal_path = journal_path.map(|p| normalize_fs_path(&p));
        if let Some(ref journal) = journal_path
            && backend.conflicts_with_journal_path(journal)
        {
            return Err(NetCfgError::InvalidInput(format!(
                "proxy journal path '{}' must not coincide with the proxy backend state file",
                journal.display()
            )));
        }
        let _proc_lock = PROXY_GUARD_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // Pin target service / desktop backend ONCE so lock, ledger, snapshot, apply, and journal
        // all address the exact same target even if the default route changes concurrently.
        let mut effective_update = backend.pin_update_target(update);
        let raw_backend_key = backend.backend_key_for_update(&effective_update);
        let lock_path = raw_backend_key
            .as_deref()
            .and_then(|k| backend.backend_lock_path_for_key(k))
            .or_else(|| backend.backend_lock_path());
        // If a custom backend provides a `backend_lock_path` without `backend_key`, derive a
        // stable key from the normalized lock path so the acquired OS lock is always retained in
        // `ACTIVE_GUARD_STACKS` for the lifetime of the guard.
        let backend_key = raw_backend_key.or_else(|| {
            lock_path
                .as_deref()
                .map(|lp| format!("lock:sha256:{}", lossless_path_hash_hex(&normalize_fs_path(lp))))
        });
        let ledger_path = lock_path.as_deref().map(ledger_path_for_lock);

        // Acquire cross-process backend lock if this process does not already hold an active stack
        // on the same backend.
        let mut newly_acquired_backend_lock: Option<std::fs::File> = None;
        let already_holding_backend_lock = backend_key.as_ref().is_some_and(|key| {
            let stacks = ACTIVE_GUARD_STACKS
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            stacks.get(key).is_some_and(|s| s.backend_lock.is_some())
        });
        if !already_holding_backend_lock && let Some(ref lp) = lock_path {
            let label = backend_key
                .as_deref()
                .map(|k| format!("backend `{k}`"))
                .unwrap_or_else(|| format!("'{}'", lp.display()));
            newly_acquired_backend_lock = Some(acquire_os_lock_file(lp, &label)?);
        }

        // Always lock the normalized journal path independently so another backend sharing the
        // same journal filename cannot concurrently create or unlink this file.
        let journal_lock = match journal_path.as_deref() {
            Some(path) => Some(acquire_os_journal_lock(path)?),
            None => None,
        };

        if let Some(ref journal) = journal_path
            && journal.exists()
        {
            // If a leftover journal belongs to an already-completed transaction on this exact
            // backend (e.g. crash between ledger commit and unlink), clean it up so the path is
            // not permanently deadlocked.
            let mut cleaned_stale = false;
            if let Some(ref lp) = ledger_path
                && let Ok(ledger) = read_backend_ledger_strict(lp)
                && let Ok(raw) = std::fs::read_to_string(journal)
                && let Ok(rec) = serde_json::from_str::<ProxyJournalRecord>(&raw)
                && rec.backend_key.is_some()
                && rec.backend_key == backend_key
                && ledger.is_invalidated(rec.transaction_id)
                && remove_journal_file_checked(journal, Some(rec.transaction_id), backend_key.as_deref())
                    .is_ok()
            {
                cleaned_stale = true;
            }
            if !cleaned_stale {
                return Err(NetCfgError::SystemProxy(format!(
                    "unrecovered proxy journal already exists at '{}'; recover it before acquiring a new override",
                    journal.display()
                )));
            }
        }

        let previous = backend.get_for_update(&effective_update)?;
        if effective_update.network_service.is_none() && previous.network_service.is_some() {
            effective_update.network_service = previous.network_service.clone();
        }
        let native_backup = if backend.supports_native_backup(previous.source) {
            capture_native_backup(&previous)?
        } else {
            None
        };

        let guard_id = if let Some(ref lp) = ledger_path {
            let mut ledger = read_backend_ledger_strict(lp)?;
            let tx = ledger.allocate_tx();
            write_backend_ledger_atomic(lp, &ledger)?;
            tx
        } else {
            GUARD_SEQ.fetch_add(1, Ordering::Relaxed)
        };

        if let Some(ref journal) = journal_path {
            let record = ProxyJournalRecord {
                transaction_id: guard_id,
                backend_key: backend_key.clone(),
                previous: previous.clone(),
                native_backup: native_backup.clone(),
            };
            write_json_exclusive(journal, &record)?;
        }
        let applied = match backend.set_holding_lock(&effective_update) {
            Ok(cfg) => cfg,
            Err(set_err) => match restore_snapshot(&*backend, &previous, native_backup.as_ref()) {
                Ok(_) => {
                    if let Some(ref lp) = ledger_path
                        && let Ok(mut ledger) = read_backend_ledger_strict(lp)
                    {
                        ledger.invalidate_from(guard_id);
                        let _ = write_backend_ledger_atomic(lp, &ledger);
                    }
                    if let Some(ref journal) = journal_path
                        && let Err(rm_err) =
                            remove_journal_file_checked(journal, Some(guard_id), backend_key.as_deref())
                    {
                        return Err(NetCfgError::SystemProxy(format!(
                            "{set_err}; proxy rolled back, but failed to remove recovery journal '{}': {rm_err}",
                            journal.display()
                        )));
                    }
                    return Err(set_err);
                },
                Err(restore_err) => {
                    // Preserve any crash-recovery journal so the caller can still recover.
                    return Err(NetCfgError::SystemProxy(format!(
                        "{set_err}; rollback to previous proxy also failed: {restore_err}"
                    )));
                },
            },
        };
        if let Some(ref key) = backend_key {
            let mut stacks = ACTIVE_GUARD_STACKS
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let entry = stacks.entry(key.clone()).or_insert_with(|| BackendGuardStack {
                slots: Vec::new(),
                backend_lock: None,
                ledger_path: ledger_path.clone(),
            });
            if entry.backend_lock.is_none() {
                entry.backend_lock = newly_acquired_backend_lock;
            }
            if entry.ledger_path.is_none() {
                entry.ledger_path = ledger_path;
            }
            entry.slots.push(ActiveGuardSlot {
                guard_id,
                deferred: None,
                superseded_journals: Vec::new(),
            });
        }
        Ok(Self {
            guard_id,
            backend_key,
            backend,
            previous,
            native_backup,
            applied,
            journal_path,
            journal_lock,
            restored: false,
            restored_config: None,
            active: true,
        })
    }

    /// Recovers and restores a prior snapshot persisted to a crash-recovery journal file.
    pub fn recover_from_journal(
        backend: Arc<dyn ProxyBackend>,
        journal_path: &Path,
    ) -> Result<SystemProxyConfig, NetCfgError> {
        let journal_path = normalize_fs_path(journal_path);
        if backend.conflicts_with_journal_path(&journal_path) {
            return Err(NetCfgError::InvalidInput(format!(
                "proxy journal path '{}' must not coincide with the proxy backend state file",
                journal_path.display()
            )));
        }
        let _proc_lock = PROXY_GUARD_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // Lock the normalized journal path BEFORE reading so another backend reusing the same
        // filename cannot replace the file between read and cleanup.
        let _journal_lock = acquire_os_journal_lock(&journal_path)?;

        let raw = std::fs::read_to_string(&journal_path)
            .map_err(|err| NetCfgError::SystemProxy(format!("read proxy journal: {err}")))?;
        let record: ProxyJournalRecord = if let Ok(v2) = serde_json::from_str::<ProxyJournalRecord>(&raw) {
            v2
        } else {
            let legacy: SystemProxyConfig = serde_json::from_str(&raw)
                .map_err(|err| NetCfgError::Parse(format!("parse proxy journal: {err}")))?;
            ProxyJournalRecord {
                transaction_id: 0,
                backend_key: None,
                previous: legacy,
                native_backup: None,
            }
        };

        // Reject foreign-platform native snapshots or mismatched native backup variants BEFORE
        // locking or mutating any local backend.
        let is_platform_native_source = matches!(
            record.previous.source,
            ProxySource::Gnome | ProxySource::Kde | ProxySource::MacosSc | ProxySource::WindowsReg
        );
        if is_platform_native_source && !backend.supports_native_backup(record.previous.source) {
            return Err(NetCfgError::InvalidInput(format!(
                "proxy journal targets native backend {:?} which is not supported by the provided ProxyBackend on this platform",
                record.previous.source
            )));
        }
        if let Some(ref backup) = record.native_backup {
            let backup_matches_source = matches!(
                (backup, record.previous.source),
                (NativeProxyBackup::Gnome { .. }, ProxySource::Gnome)
                    | (NativeProxyBackup::Kde { .. }, ProxySource::Kde)
                    | (NativeProxyBackup::Macos { .. }, ProxySource::MacosSc)
                    | (NativeProxyBackup::Windows { .. }, ProxySource::WindowsReg)
            );
            if !backup_matches_source || !backend.supports_native_backup(record.previous.source) {
                return Err(NetCfgError::InvalidInput(format!(
                    "proxy journal native backup does not match source {:?} or current platform ProxyBackend",
                    record.previous.source
                )));
            }
        }

        let raw_backend_key = backend.backend_key_for_snapshot(&record.previous);
        let lock_path = raw_backend_key
            .as_deref()
            .and_then(|k| backend.backend_lock_path_for_key(k))
            .or_else(|| backend.backend_lock_path());
        let backend_key = raw_backend_key.or_else(|| {
            lock_path
                .as_deref()
                .map(|lp| format!("lock:sha256:{}", lossless_path_hash_hex(&normalize_fs_path(lp))))
        });
        if let Some(ref expected_key) = record.backend_key
            && backend_key.as_deref() != Some(expected_key.as_str())
        {
            return Err(NetCfgError::InvalidInput(format!(
                "proxy journal targets backend `{expected_key}` which does not match provided backend `{}`",
                backend_key.as_deref().unwrap_or("<unknown>")
            )));
        }

        if let Some(ref key) = backend_key {
            let stacks = ACTIVE_GUARD_STACKS
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if stacks.get(key).is_some_and(|stack| !stack.slots.is_empty()) {
                return Err(NetCfgError::SystemProxy(
                    "cannot recover proxy from journal while an active ProxyGuard exists on the same backend"
                        .to_owned(),
                ));
            }
        }
        let ledger_path = lock_path.as_deref().map(ledger_path_for_lock);
        let _backend_lock = match lock_path.as_deref() {
            Some(lp) => {
                let label = backend_key
                    .as_deref()
                    .map(|k| format!("backend `{k}`"))
                    .unwrap_or_else(|| format!("'{}'", lp.display()));
                Some(acquire_os_lock_file(lp, &label)?)
            },
            None => None,
        };

        if let Some(ref lp) = ledger_path {
            let mut ledger = read_backend_ledger_strict(lp)?;
            if ledger.is_invalidated(record.transaction_id) {
                // Already completed/superseded on this verified backend: remove the stale journal
                // without replaying its snapshot so callers are not permanently blocked on this path.
                let _ = remove_journal_file_checked(
                    &journal_path,
                    Some(record.transaction_id),
                    backend_key.as_deref(),
                );
                return Err(NetCfgError::SystemProxy(format!(
                    "stale proxy journal '{}' (tx #{}) was already superseded by a completed restore",
                    journal_path.display(),
                    record.transaction_id
                )));
            }
            // Write-ahead recovery intent: atomically invalidate strictly newer transactions BEFORE
            // writing the baseline so a crash after backend restoration still blocks inner replays
            // while keeping this transaction retryable.
            if ledger.invalidate_newer_than(record.transaction_id) {
                write_backend_ledger_atomic(lp, &ledger)?;
            }
        }
        let restored = restore_snapshot(&*backend, &record.previous, record.native_backup.as_ref())?;
        if let Some(ref lp) = ledger_path {
            let mut ledger = read_backend_ledger_strict(lp)?;
            ledger.invalidate_from(record.transaction_id);
            write_backend_ledger_atomic(lp, &ledger)?;
        }
        let expected_tx = (record.transaction_id != 0).then_some(record.transaction_id);
        remove_journal_file_checked(&journal_path, expected_tx, record.backend_key.as_deref()).map_err(
            |err| {
                NetCfgError::SystemProxy(format!(
                    "proxy restored from journal, but failed to remove '{}': {err}",
                    journal_path.display()
                ))
            },
        )?;
        Ok(restored)
    }

    /// Returns the snapshotted configuration captured before the override was applied.
    pub fn previous(&self) -> &SystemProxyConfig {
        &self.previous
    }

    /// Returns the effective configuration applied by this guard.
    pub fn applied(&self) -> &SystemProxyConfig {
        &self.applied
    }

    /// Returns `true` if this guard has not yet completed restoration and journal cleanup.
    pub fn is_active(&self) -> bool {
        self.active
    }

    /// Explicitly restores the snapshotted prior proxy configuration (idempotent).
    ///
    /// Enforces LIFO order for nested guards on the same backend and separates proxy restoration
    /// from journal deletion so retrying after a transient journal removal error cleans up the
    /// journal without re-writing the proxy backend.
    pub fn restore(&mut self) -> Result<SystemProxyConfig, NetCfgError> {
        if !self.active {
            return Ok(self
                .restored_config
                .clone()
                .unwrap_or_else(|| self.previous.clone()));
        }
        let _proc_lock = PROXY_GUARD_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.restore_locked(false)
    }

    /// Executes restoration while `PROXY_GUARD_LOCK` is held by the caller.
    ///
    /// When `pop_on_error` is `true` (used by `Drop`), the guard's LIFO stack slot is still
    /// popped and any deferred guards beneath it are unwound even if this guard's own restore
    /// or journal removal failed, preventing a destroyed guard from deadlocking outer guards.
    fn restore_locked(&mut self, pop_on_error: bool) -> Result<SystemProxyConfig, NetCfgError> {
        if !self.active {
            return Ok(self
                .restored_config
                .clone()
                .unwrap_or_else(|| self.previous.clone()));
        }
        if let Some(ref key) = self.backend_key {
            let stacks = ACTIVE_GUARD_STACKS
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(stack) = stacks.get(key)
                && stack
                    .slots
                    .last()
                    .is_some_and(|top| top.guard_id != self.guard_id)
            {
                return Err(NetCfgError::InvalidInput(
                    "cannot restore ProxyGuard out of LIFO order while a newer guard is still active on the same backend"
                        .to_owned(),
                ));
            }
        }
        let mut own_error: Option<NetCfgError> = None;
        if !self.restored {
            if let Some(ref key) = self.backend_key
                && let Err(err) = mark_backend_newer_invalidated(key, self.guard_id)
            {
                own_error = Some(err);
            }
            if own_error.is_none() {
                match restore_snapshot(&*self.backend, &self.previous, self.native_backup.as_ref()) {
                    Ok(restored) => {
                        self.restored = true;
                        self.restored_config = Some(restored);
                    },
                    Err(err) => {
                        own_error = Some(err);
                    },
                }
            }
        }
        if own_error.is_none()
            && let Some(ref key) = self.backend_key
        {
            // When this guard has no crash-recovery journal on disk, a read-only ledger dir cannot
            // cause stale journal replay, so ledger update is best-effort and must not fail restore.
            if let Err(err) = mark_backend_tx_invalidated(key, self.guard_id)
                && self.journal_path.is_some()
            {
                own_error = Some(err);
            }
        }
        if own_error.is_none()
            && let Some(ref journal) = self.journal_path
        {
            match remove_journal_file_checked(journal, Some(self.guard_id), self.backend_key.as_deref()) {
                Ok(()) => {
                    self.journal_path = None;
                },
                Err(err) => {
                    own_error = Some(NetCfgError::SystemProxy(format!(
                        "proxy restored, but failed to remove recovery journal '{}': {err}",
                        journal.display()
                    )));
                },
            }
        }
        if let Some(err) = own_error {
            if !pop_on_error {
                return Err(err);
            }
            // Drop path: guard is being destroyed and cannot retry. Release its lock and pop its
            // LIFO slot so outer guards are not permanently blocked and preserved journals remain
            // recoverable (or cleaned up once an outer guard succeeds).
            self.journal_lock = None;
            self.active = false;
            let failed_journal = self.journal_path.take().map(|p| (p, self.guard_id));
            if let Some(ref key) = self.backend_key {
                let (deferred_list, _) =
                    pop_and_collect_deferred(key, self.guard_id, self.restored, failed_journal);
                let _ = unwind_deferred_guards(key, deferred_list);
                cleanup_empty_backend_stack(key);
            }
            return Err(err);
        }

        self.journal_lock = None;
        self.active = false;

        // Record completion in ledger, clean up any inner journals superseded by this restore,
        // pop self from the LIFO stack, and unwind any older guards whose Drop was deferred.
        if let Some(ref key) = self.backend_key {
            let (deferred_list, superseded) = pop_and_collect_deferred(key, self.guard_id, true, None);
            for (path, tx_id) in superseded {
                if let Ok(_sup_lock) = acquire_os_journal_lock(&path) {
                    let _ = remove_journal_file_checked(&path, Some(tx_id), Some(key));
                }
            }
            let unwind_res = unwind_deferred_guards(key, deferred_list);
            cleanup_empty_backend_stack(key);
            unwind_res?;
        }

        Ok(self
            .restored_config
            .clone()
            .unwrap_or_else(|| self.previous.clone()))
    }
}

impl Drop for ProxyGuard {
    fn drop(&mut self) {
        if !self.active {
            return;
        }
        let _proc_lock = PROXY_GUARD_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let is_top = if let Some(ref key) = self.backend_key {
            let stacks = ACTIVE_GUARD_STACKS
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            stacks
                .get(key)
                .is_none_or(|stack| stack.slots.last().is_none_or(|top| top.guard_id == self.guard_id))
        } else {
            true
        };
        if is_top {
            let _ = self.restore_locked(true);
            return;
        }
        // Dropped out of order while a newer guard is still active on the same backend: defer
        // restoration until the newer guard reaches this point in the LIFO stack.
        if let Some(ref key) = self.backend_key {
            let mut stacks = ACTIVE_GUARD_STACKS
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(stack) = stacks.get_mut(key)
                && let Some(slot) = stack.slots.iter_mut().find(|s| s.guard_id == self.guard_id)
            {
                let superseded = std::mem::take(&mut slot.superseded_journals);
                slot.deferred = Some(DeferredGuardRestore {
                    backend: Arc::clone(&self.backend),
                    previous: self.previous.clone(),
                    native_backup: self.native_backup.clone(),
                    journal_path: self.journal_path.take(),
                    transaction_id: self.guard_id,
                    superseded_journals: superseded,
                    _journal_lock: self.journal_lock.take(),
                });
                self.active = false;
            }
        }
    }
}

fn mark_backend_newer_invalidated(key: &str, tx_id: u64) -> Result<(), NetCfgError> {
    let ledger_path = {
        let stacks = ACTIVE_GUARD_STACKS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        stacks.get(key).and_then(|s| s.ledger_path.clone())
    };
    if let Some(lp) = ledger_path {
        let mut ledger = read_backend_ledger_strict(&lp)?;
        if ledger.invalidate_newer_than(tx_id) {
            write_backend_ledger_atomic(&lp, &ledger)?;
        }
    }
    Ok(())
}

fn mark_backend_tx_invalidated(key: &str, tx_id: u64) -> Result<(), NetCfgError> {
    let ledger_path = {
        let stacks = ACTIVE_GUARD_STACKS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        stacks.get(key).and_then(|s| s.ledger_path.clone())
    };
    if let Some(lp) = ledger_path {
        let mut ledger = read_backend_ledger_strict(&lp)?;
        ledger.invalidate_from(tx_id);
        write_backend_ledger_atomic(&lp, &ledger)?;
    }
    Ok(())
}

fn cleanup_empty_backend_stack(key: &str) {
    let mut stacks = ACTIVE_GUARD_STACKS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if stacks.get(key).is_some_and(|s| s.slots.is_empty()) {
        stacks.remove(key);
    }
}

fn unwind_deferred_guards(key: &str, deferred_list: Vec<DeferredGuardRestore>) -> Result<(), NetCfgError> {
    let mut first_err: Option<NetCfgError> = None;
    for mut def in deferred_list {
        if let Err(err) = mark_backend_newer_invalidated(key, def.transaction_id) {
            if first_err.is_none() {
                first_err = Some(err);
            }
            def._journal_lock = None;
            continue;
        }
        match restore_snapshot(&*def.backend, &def.previous, def.native_backup.as_ref()) {
            Ok(_) => {
                if let Err(err) = mark_backend_tx_invalidated(key, def.transaction_id) {
                    if first_err.is_none() {
                        first_err = Some(err);
                    }
                    def._journal_lock = None;
                    continue;
                }
                for (path, tx_id) in def.superseded_journals {
                    if let Ok(_sup_lock) = acquire_os_journal_lock(&path) {
                        let _ = remove_journal_file_checked(&path, Some(tx_id), Some(key));
                    }
                }
                if let Some(ref j) = def.journal_path
                    && let Err(rm_err) = remove_journal_file_checked(j, Some(def.transaction_id), Some(key))
                    && first_err.is_none()
                {
                    first_err = Some(NetCfgError::SystemProxy(format!(
                        "deferred proxy restored, but failed to remove recovery journal '{}': {rm_err}",
                        j.display()
                    )));
                }
            },
            Err(err) => {
                // Preserve the deferred guard's recovery journal so crash recovery remains possible.
                if first_err.is_none() {
                    first_err = Some(err);
                }
            },
        }
        def._journal_lock = None;
    }
    match first_err {
        Some(err) => Err(err),
        None => Ok(()),
    }
}

fn pop_and_collect_deferred(
    key: &str,
    top_guard_id: u64,
    restored_ok: bool,
    failed_journal: Option<(PathBuf, u64)>,
) -> (Vec<DeferredGuardRestore>, Vec<(PathBuf, u64)>) {
    let mut stacks = ACTIVE_GUARD_STACKS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut out = Vec::new();
    let mut superseded = Vec::new();
    if let Some(stack) = stacks.get_mut(key) {
        if stack.slots.last().is_some_and(|s| s.guard_id == top_guard_id)
            && let Some(popped) = stack.slots.pop()
        {
            superseded.extend(popped.superseded_journals);
        }
        if let Some(failed) = failed_journal {
            superseded.push(failed);
        }
        // If this guard failed to restore on Drop and an outer slot exists beneath it, pass our
        // stale journal to that outer slot so the outer restore invalidates & cleans it up.
        if !restored_ok
            && !superseded.is_empty()
            && let Some(below) = stack.slots.last_mut()
        {
            if let Some(ref mut def) = below.deferred {
                def.superseded_journals.append(&mut superseded);
            } else {
                below.superseded_journals.append(&mut superseded);
            }
        }
        while stack.slots.last().is_some_and(|s| s.deferred.is_some()) {
            if let Some(slot) = stack.slots.pop()
                && let Some(mut def) = slot.deferred
            {
                def.superseded_journals.extend(slot.superseded_journals);
                out.push(def);
            }
        }
    }
    (out, superseded)
}

fn remove_journal_file_checked(
    path: &Path,
    expected_tx: Option<u64>,
    expected_backend_key: Option<&str>,
) -> std::io::Result<()> {
    if (expected_tx.is_some() || expected_backend_key.is_some())
        && let Ok(raw) = std::fs::read_to_string(path)
        && let Ok(rec) = serde_json::from_str::<ProxyJournalRecord>(&raw)
    {
        if let Some(tx) = expected_tx
            && rec.transaction_id != 0
            && rec.transaction_id != tx
        {
            return Err(std::io::Error::other(format!(
                "journal '{}' belongs to a different transaction ({})",
                path.display(),
                rec.transaction_id
            )));
        }
        if let Some(expected_key) = expected_backend_key
            && rec.backend_key.as_deref().is_some_and(|k| k != expected_key)
        {
            return Err(std::io::Error::other(format!(
                "journal '{}' belongs to a different backend ({})",
                path.display(),
                rec.backend_key.as_deref().unwrap_or("<unknown>")
            )));
        }
    }
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err),
    }
}

fn capture_native_backup(previous: &SystemProxyConfig) -> Result<Option<NativeProxyBackup>, NetCfgError> {
    #[cfg(target_os = "linux")]
    {
        match previous.source {
            ProxySource::Gnome => Ok(Some(capture_gnome_backup()?)),
            ProxySource::Kde => Ok(Some(capture_kde_backup()?)),
            _ => Ok(None),
        }
    }
    #[cfg(target_os = "macos")]
    {
        if previous.source == ProxySource::MacosSc
            && let Some(ref svc) = previous.network_service
        {
            return Ok(Some(capture_macos_backup(svc)?));
        }
        Ok(None)
    }
    #[cfg(windows)]
    {
        if previous.source == ProxySource::WindowsReg {
            return Ok(Some(win_proxy::capture_windows_backup()?));
        }
        Ok(None)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        let _ = previous;
        Ok(None)
    }
}

fn restore_snapshot(
    backend: &dyn ProxyBackend,
    previous: &SystemProxyConfig,
    native_backup: Option<&NativeProxyBackup>,
) -> Result<SystemProxyConfig, NetCfgError> {
    if backend.supports_native_backup(previous.source)
        && let Some(backup) = native_backup
    {
        #[cfg(target_os = "linux")]
        match backup {
            NativeProxyBackup::Gnome { .. } if previous.source == ProxySource::Gnome => {
                restore_gnome_backup(backup)?;
                return Ok(previous.clone());
            },
            NativeProxyBackup::Kde { .. } if previous.source == ProxySource::Kde => {
                restore_kde_backup(backup)?;
                return Ok(previous.clone());
            },
            _ => {},
        }
        #[cfg(target_os = "macos")]
        if let NativeProxyBackup::Macos { .. } = backup
            && previous.source == ProxySource::MacosSc
        {
            restore_macos_backup(backup)?;
            return Ok(previous.clone());
        }
        #[cfg(windows)]
        if let NativeProxyBackup::Windows { .. } = backup
            && previous.source == ProxySource::WindowsReg
        {
            win_proxy::restore_windows_backup(backup)?;
            return Ok(previous.clone());
        }
    }
    backend.restore_holding_lock(previous)
}

/// Validates a [`SystemProxyUpdate`] before applying it to any backend.
pub fn validate_proxy_update(update: &SystemProxyUpdate) -> Result<(), NetCfgError> {
    for (label, endpoint) in [
        ("http", &update.http),
        ("https", &update.https),
        ("socks5", &update.socks5),
    ] {
        if let Some(ep) = endpoint {
            let trimmed_host = ep.host.trim();
            if ep.enabled && trimmed_host.is_empty() {
                return Err(NetCfgError::InvalidInput(format!(
                    "{label} proxy host must not be empty when enabled"
                )));
            }
            if ep.enabled && ep.port == 0 {
                return Err(NetCfgError::InvalidInput(format!(
                    "{label} proxy port must be in 1..=65535 when enabled"
                )));
            }
            if !trimmed_host.is_empty() {
                validate_proxy_host(label, trimmed_host)?;
            }
        }
    }
    if let Some(pac) = &update.pac_url {
        if pac.chars().any(|c| c.is_control()) {
            return Err(NetCfgError::InvalidInput(
                "PAC URL must not contain control characters".to_owned(),
            ));
        }
        let trimmed = pac.trim();
        if !trimmed.is_empty() {
            let parsed = Url::parse(trimmed)
                .map_err(|err| NetCfgError::InvalidInput(format!("invalid PAC URL `{pac}`: {err}")))?;
            if !matches!(parsed.scheme(), "http" | "https" | "file") {
                return Err(NetCfgError::InvalidInput(format!(
                    "unsupported PAC URL scheme `{}`: expected http, https, or file",
                    parsed.scheme()
                )));
            }
        }
    }
    for entry in &update.bypass {
        let trimmed = entry.trim();
        if trimmed.starts_with('-') || entry.chars().any(|c| c.is_control() || matches!(c, ';' | ',')) {
            return Err(NetCfgError::InvalidInput(format!("invalid proxy bypass entry `{entry}`")));
        }
    }
    if let Some(service) = &update.network_service {
        let trimmed = service.trim();
        if trimmed.is_empty() || trimmed.starts_with('-') || service.chars().any(|c| c.is_control()) {
            return Err(NetCfgError::InvalidInput(format!("invalid network service name `{service}`")));
        }
    }
    Ok(())
}

fn validate_proxy_host(label: &str, host: &str) -> Result<(), NetCfgError> {
    if host.starts_with('-')
        || host.chars().any(|c| {
            c.is_control()
                || c.is_whitespace()
                || matches!(c, ';' | '=' | '\'' | '"' | '\\' | '/' | '@' | '?' | '#')
        })
    {
        return Err(NetCfgError::InvalidInput(format!("invalid {label} proxy host `{host}`")));
    }
    let unbracketed = if let Some(inner) = host.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        if inner.parse::<Ipv6Addr>().is_err() {
            return Err(NetCfgError::InvalidInput(format!("invalid {label} IPv6 proxy host `{host}`")));
        }
        inner
    } else if host.contains('[') || host.contains(']') {
        return Err(NetCfgError::InvalidInput(format!("invalid {label} proxy host `{host}`")));
    } else {
        host
    };
    if unbracketed.contains(':') && unbracketed.parse::<Ipv6Addr>().is_err() {
        return Err(NetCfgError::InvalidInput(format!(
            "invalid {label} proxy host `{host}`: specify port separately instead of host:port"
        )));
    }
    Ok(())
}

fn get_system_proxy_for_update(update: &SystemProxyUpdate) -> Result<SystemProxyConfig, NetCfgError> {
    #[cfg(target_os = "linux")]
    {
        let backend = resolve_linux_mutation_backend(update.backend)?;
        match backend {
            ProxySource::Gnome => read_gnome_proxy_strict(),
            ProxySource::Kde => read_kde_proxy_strict(),
            other => Err(NetCfgError::Unavailable(format!(
                "unsupported Linux proxy snapshot backend `{other:?}`"
            ))),
        }
    }

    #[cfg(target_os = "macos")]
    {
        let service = update
            .network_service
            .clone()
            .or_else(detect_macos_primary_service)
            .ok_or_else(|| {
                NetCfgError::SystemProxy("unable to detect active macOS network service".to_owned())
            })?;
        read_macos_service_proxy_strict(&service)
    }

    #[cfg(windows)]
    {
        let _ = update;
        read_windows_registry_proxy_strict()
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        let _ = update;
        Err(NetCfgError::Unavailable(
            "system proxy mutation is not supported on this platform".to_owned(),
        ))
    }
}

/// Reads the current host system proxy configuration.
pub fn get_system_proxy() -> Result<SystemProxyConfig, NetCfgError> {
    #[cfg(target_os = "linux")]
    {
        if let Some(cfg) = read_linux_desktop_proxy() {
            return Ok(cfg);
        }
        Ok(read_env_proxy())
    }

    #[cfg(target_os = "macos")]
    {
        if let Some(cfg) = read_macos_scutil_proxy() {
            return Ok(cfg);
        }
        Ok(read_env_proxy())
    }

    #[cfg(windows)]
    {
        if let Some(cfg) = read_windows_registry_proxy() {
            return Ok(cfg);
        }
        Ok(read_env_proxy())
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        Ok(read_env_proxy())
    }
}

/// Applies `update` to the operating system's native system proxy configuration while coordinating
/// against active in-process and cross-process [`ProxyGuard`] locks on the same target.
pub fn set_system_proxy(update: &SystemProxyUpdate) -> Result<SystemProxyConfig, NetCfgError> {
    validate_proxy_update(update)?;
    let _proc_lock = PROXY_GUARD_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let effective_update = pin_system_update_target(update);
    let target_key = system_target_key_for_update(&effective_update);
    {
        let stacks = ACTIVE_GUARD_STACKS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if stacks.get(&target_key).is_some_and(|s| !s.slots.is_empty()) {
            return Err(NetCfgError::SystemProxy(format!(
                "cannot directly mutate system proxy target `{target_key}` while an active ProxyGuard holds it"
            )));
        }
    }
    let lock_path = system_lock_path_for_key(&target_key);
    let _backend_lock = acquire_os_lock_file(&lock_path, &format!("backend `{target_key}`"))?;
    set_system_proxy_unlocked(&effective_update)
}

fn set_system_proxy_unlocked(update: &SystemProxyUpdate) -> Result<SystemProxyConfig, NetCfgError> {
    validate_proxy_update(update)?;

    #[cfg(target_os = "linux")]
    {
        apply_linux_system_proxy(update)
    }

    #[cfg(target_os = "macos")]
    {
        apply_macos_system_proxy(update)
    }

    #[cfg(windows)]
    {
        apply_windows_system_proxy(update)
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        Err(NetCfgError::Unavailable(
            "system proxy mutation is not supported on this platform".to_owned(),
        ))
    }
}

/// Disables and clears the operating system's system proxy configuration.
pub fn clear_system_proxy(network_service: Option<String>) -> Result<SystemProxyConfig, NetCfgError> {
    let update = SystemProxyUpdate {
        enabled: false,
        http: None,
        https: None,
        socks5: None,
        pac_url: None,
        bypass: Vec::new(),
        network_service,
        backend: None,
    };
    set_system_proxy(&update)
}

/// Parses system proxy configuration from the current process's environment variables.
///
/// Reads only the relevant proxy variables via `std::env::var_os` so unrelated non-UTF-8
/// environment entries never cause a panic.
pub fn read_env_proxy() -> SystemProxyConfig {
    const PROXY_ENV_KEYS: &[&str] = &[
        "http_proxy",
        "HTTP_PROXY",
        "https_proxy",
        "HTTPS_PROXY",
        "all_proxy",
        "ALL_PROXY",
        "socks_proxy",
        "SOCKS_PROXY",
        "socks5_proxy",
        "SOCKS5_PROXY",
        "no_proxy",
        "NO_PROXY",
    ];
    let mut vars = BTreeMap::new();
    for &key in PROXY_ENV_KEYS {
        if let Some(val) = std::env::var_os(key).and_then(|os| os.into_string().ok()) {
            vars.insert(key.to_owned(), val);
        }
    }
    read_proxy_from_env_map(&vars)
}

/// Parses system proxy configuration from an explicit environment key/value map.
pub fn read_proxy_from_env_map(vars: &BTreeMap<String, String>) -> SystemProxyConfig {
    let lookup = |lower: &str, upper: &str| -> Option<&str> {
        vars.get(lower)
            .or_else(|| vars.get(upper))
            .map(String::as_str)
            .map(str::trim)
            .filter(|v| !v.is_empty())
    };

    let all_ep = lookup("all_proxy", "ALL_PROXY").and_then(|v| parse_proxy_url(v, 1080));
    let http = lookup("http_proxy", "HTTP_PROXY")
        .and_then(|v| parse_proxy_url(v, 80))
        .or_else(|| all_ep.clone());
    let https = lookup("https_proxy", "HTTPS_PROXY")
        .and_then(|v| parse_proxy_url(v, 443))
        .or_else(|| all_ep.clone());
    let socks5 = lookup("socks_proxy", "SOCKS_PROXY")
        .or_else(|| lookup("socks5_proxy", "SOCKS5_PROXY"))
        .and_then(|v| parse_proxy_url(v, 1080))
        .or_else(|| {
            lookup("all_proxy", "ALL_PROXY")
                .filter(|v| v.to_ascii_lowercase().starts_with("socks"))
                .and_then(|v| parse_proxy_url(v, 1080))
        });

    let bypass = lookup("no_proxy", "NO_PROXY")
        .map(parse_bypass_list)
        .unwrap_or_default();

    let enabled = http.as_ref().is_some_and(|e| e.enabled)
        || https.as_ref().is_some_and(|e| e.enabled)
        || socks5.as_ref().is_some_and(|e| e.enabled);

    let source = if enabled || !bypass.is_empty() {
        ProxySource::Env
    } else {
        ProxySource::None
    };

    SystemProxyConfig {
        enabled,
        source,
        http,
        https,
        socks5,
        pac_url: None,
        bypass,
        network_service: None,
    }
}

/// Parses a proxy URL or `host:port` specification (for example `"http://127.0.0.1:7890"` or
/// `"127.0.0.1:8080"`) into a [`ProxyEndpoint`].
pub fn parse_proxy_url(raw: &str, default_port: u16) -> Option<ProxyEndpoint> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let has_scheme = trimmed.contains("://");
    let candidate = if has_scheme {
        trimmed.to_owned()
    } else {
        format!("http://{trimmed}")
    };
    let parsed = Url::parse(&candidate).ok()?;
    let host = parsed.host_str()?.trim_matches(['[', ']']).to_owned();
    if host.is_empty() {
        return None;
    }
    let port = if has_scheme {
        parsed.port_or_known_default().unwrap_or(default_port)
    } else if let Some(explicit) = parsed.port() {
        explicit
    } else if let Ok(https_probe) = Url::parse(&format!("https://{trimmed}"))
        && let Some(explicit) = https_probe.port()
    {
        // Preserves an explicit `:80` that `http://` normalizes away as its default port.
        explicit
    } else {
        default_port
    };
    if port == 0 {
        return None;
    }
    Some(ProxyEndpoint {
        host,
        port,
        enabled: true,
    })
}

/// Splits a comma- or semicolon-delimited bypass string into normalized non-empty rules.
pub fn parse_bypass_list(raw: &str) -> Vec<String> {
    raw.split([',', ';', '\n'])
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect()
}

/// Parses macOS `scutil --proxy` stdout into a [`SystemProxyConfig`].
pub fn parse_scutil_proxy_output(output: &str) -> SystemProxyConfig {
    let mut kv: BTreeMap<String, String> = BTreeMap::new();
    let mut bypass = Vec::new();
    let mut depth = 0usize;
    let mut in_exceptions = false;

    for raw_line in output.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        if line == "}" {
            if in_exceptions && depth == 2 {
                in_exceptions = false;
            }
            depth = depth.saturating_sub(1);
            continue;
        }
        if in_exceptions && depth == 2 {
            if let Some((_, val)) = line.split_once(':') {
                let item = val.trim();
                if !item.is_empty() {
                    bypass.push(item.to_owned());
                }
            }
            continue;
        }
        if line.ends_with('{') {
            depth += 1;
            if depth == 2 && line.starts_with("ExceptionsList") {
                in_exceptions = true;
            }
            continue;
        }
        if depth <= 1
            && let Some((key, val)) = line.split_once(':')
        {
            kv.insert(key.trim().to_owned(), val.trim().to_owned());
        }
    }

    let endpoint = |enable_key: &str, host_key: &str, port_key: &str| -> Option<ProxyEndpoint> {
        let host = kv.get(host_key)?.trim();
        if host.is_empty() {
            return None;
        }
        let port = kv.get(port_key).and_then(|p| p.parse::<u16>().ok()).unwrap_or(0);
        let enabled = kv.get(enable_key).is_some_and(|v| v == "1");
        Some(ProxyEndpoint {
            host: host.to_owned(),
            port,
            enabled: enabled && port > 0,
        })
    };

    let http = endpoint("HTTPEnable", "HTTPProxy", "HTTPPort");
    let https = endpoint("HTTPSEnable", "HTTPSProxy", "HTTPSPort");
    let socks5 = endpoint("SOCKSEnable", "SOCKSProxy", "SOCKSPort");
    let pac_enabled = kv.get("ProxyAutoConfigEnable").is_some_and(|v| v == "1");
    let auto_discovery = kv.get("ProxyAutoDiscoveryEnable").is_some_and(|v| v == "1");
    let pac_url = if pac_enabled {
        kv.get("ProxyAutoConfigURLString")
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
    } else {
        None
    };

    let enabled = http.as_ref().is_some_and(|e| e.enabled)
        || https.as_ref().is_some_and(|e| e.enabled)
        || socks5.as_ref().is_some_and(|e| e.enabled)
        || pac_url.is_some()
        || auto_discovery;

    SystemProxyConfig {
        enabled,
        source: ProxySource::MacosSc,
        http,
        https,
        socks5,
        pac_url,
        bypass,
        network_service: None,
    }
}

/// Parses Windows `ProxyServer`, `ProxyEnable`, `ProxyOverride`, and `AutoConfigURL` values into a
/// [`SystemProxyConfig`].
pub fn parse_windows_proxy_values(
    proxy_enable: bool,
    proxy_server: Option<&str>,
    proxy_override: Option<&str>,
    auto_config_url: Option<&str>,
) -> SystemProxyConfig {
    let mut http = None;
    let mut https = None;
    let mut socks5 = None;

    if let Some(raw) = proxy_server.map(str::trim).filter(|s| !s.is_empty()) {
        if raw.contains('=') {
            for part in raw.split(';') {
                let Some((proto, addr)) = part.split_once('=') else {
                    continue;
                };
                let proto = proto.trim().to_ascii_lowercase();
                let default_port = match proto.as_str() {
                    "https" => 443,
                    "socks" | "socks5" => 1080,
                    _ => 8080,
                };
                if let Some(mut ep) = parse_proxy_url(addr.trim(), default_port) {
                    ep.enabled = proxy_enable;
                    match proto.as_str() {
                        "http" => http = Some(ep),
                        "https" => https = Some(ep),
                        "socks" | "socks5" => socks5 = Some(ep),
                        _ => {},
                    }
                }
            }
        } else if let Some(mut ep) = parse_proxy_url(raw, 8080) {
            ep.enabled = proxy_enable;
            http = Some(ep.clone());
            https = Some(ep);
        }
    }

    let pac_url = auto_config_url
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let bypass = proxy_override.map(parse_bypass_list).unwrap_or_default();
    let enabled = proxy_enable || pac_url.is_some();

    SystemProxyConfig {
        enabled,
        source: ProxySource::WindowsReg,
        http,
        https,
        socks5,
        pac_url,
        bypass,
        network_service: None,
    }
}

/// Formats endpoints into the Windows `ProxyServer` registry string syntax.
pub fn format_windows_proxy_server(update: &SystemProxyUpdate) -> Option<String> {
    let mut parts = Vec::new();
    if let Some(ep) = update
        .http
        .as_ref()
        .filter(|e| e.enabled && !e.host.trim().is_empty())
    {
        parts.push(format!("http={}", format_proxy_authority(&ep.host, ep.port)));
    }
    if let Some(ep) = update
        .https
        .as_ref()
        .filter(|e| e.enabled && !e.host.trim().is_empty())
    {
        parts.push(format!("https={}", format_proxy_authority(&ep.host, ep.port)));
    }
    if let Some(ep) = update
        .socks5
        .as_ref()
        .filter(|e| e.enabled && !e.host.trim().is_empty())
    {
        parts.push(format!("socks={}", format_proxy_authority(&ep.host, ep.port)));
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join(";"))
    }
}

fn format_proxy_authority(host: &str, port: u16) -> String {
    let clean = host.trim().trim_matches(['[', ']']);
    if clean.contains(':') {
        format!("[{clean}]:{port}")
    } else {
        format!("{clean}:{port}")
    }
}

/// Parses a GVariant string array returned by `gsettings get org.gnome.system.proxy ignore-hosts`.
pub fn parse_gsettings_string_array(raw: &str) -> Vec<String> {
    let trimmed = raw.trim();
    let inner = trimmed
        .strip_prefix("@as")
        .unwrap_or(trimmed)
        .trim()
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or("");

    let mut out = Vec::new();
    let mut chars = inner.chars().peekable();
    while let Some(&ch) = chars.peek() {
        if ch.is_whitespace() || ch == ',' {
            chars.next();
            continue;
        }
        if ch == '\'' || ch == '"' {
            let quote = ch;
            chars.next();
            let mut item = String::new();
            while let Some(c) = chars.next() {
                if c == '\\' {
                    if let Some(esc) = chars.next() {
                        match esc {
                            '\\' => item.push('\\'),
                            '\'' => item.push('\''),
                            '"' => item.push('"'),
                            'n' => item.push('\n'),
                            't' => item.push('\t'),
                            'r' => item.push('\r'),
                            other => item.push(other),
                        }
                    }
                } else if c == quote {
                    break;
                } else {
                    item.push(c);
                }
            }
            if !item.is_empty() {
                out.push(item);
            }
        } else {
            let mut token = String::new();
            while let Some(&c) = chars.peek() {
                if c == ',' {
                    break;
                }
                token.push(c);
                chars.next();
            }
            let cleaned = token.trim();
            if !cleaned.is_empty() {
                out.push(cleaned.to_owned());
            }
        }
    }
    out
}

fn config_from_update(update: &SystemProxyUpdate, source: ProxySource) -> SystemProxyConfig {
    let normalize_ep = |ep: &Option<ProxyEndpoint>| -> Option<ProxyEndpoint> {
        ep.as_ref().map(|e| ProxyEndpoint {
            host: e.host.trim().trim_matches(['[', ']']).to_owned(),
            port: e.port,
            enabled: update.enabled && e.enabled,
        })
    };
    SystemProxyConfig {
        enabled: update.enabled,
        source,
        http: normalize_ep(&update.http),
        https: normalize_ep(&update.https),
        socks5: normalize_ep(&update.socks5),
        pac_url: if update.enabled {
            update
                .pac_url
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
        } else {
            None
        },
        bypass: update.bypass.clone(),
        network_service: update.network_service.clone(),
    }
}

fn unique_temp_path(path: &Path) -> PathBuf {
    let seq = TEMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let file_name = path.file_name().and_then(|n| n.to_str()).unwrap_or("proxy-state");
    path.with_file_name(format!(".{file_name}.{pid}.{seq}.tmp"))
}

fn create_owner_only_file(path: &Path) -> std::io::Result<std::fs::File> {
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)
}

fn sync_parent_dir_strict(path: &Path) -> Result<(), NetCfgError> {
    #[cfg(unix)]
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        let dir = std::fs::File::open(parent).map_err(|err| {
            NetCfgError::SystemProxy(format!("open parent directory '{}': {err}", parent.display()))
        })?;
        if let Err(err) = dir.sync_all()
            && err.kind() != std::io::ErrorKind::InvalidInput
        {
            return Err(NetCfgError::SystemProxy(format!(
                "sync parent directory '{}': {err}",
                parent.display()
            )));
        }
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

fn write_json_atomic<T: serde::Serialize>(path: &Path, value: &T) -> Result<(), NetCfgError> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent).map_err(|err| {
            NetCfgError::SystemProxy(format!("create directory '{}': {err}", parent.display()))
        })?;
    }
    let json = serde_json::to_string_pretty(value)
        .map_err(|err| NetCfgError::Parse(format!("serialize proxy snapshot: {err}")))?;
    let tmp = unique_temp_path(path);
    {
        let mut file = create_owner_only_file(&tmp).map_err(|err| {
            NetCfgError::SystemProxy(format!("create temp snapshot '{}': {err}", tmp.display()))
        })?;
        if let Err(err) = file.write_all(json.as_bytes()).and_then(|_| file.sync_all()) {
            drop(file);
            let _ = std::fs::remove_file(&tmp);
            return Err(NetCfgError::SystemProxy(format!(
                "write temp snapshot '{}': {err}",
                tmp.display()
            )));
        }
    }
    if let Err(err) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(NetCfgError::SystemProxy(format!("commit snapshot '{}': {err}", path.display())));
    }
    sync_parent_dir_strict(path)?;
    Ok(())
}

fn write_json_exclusive<T: serde::Serialize>(path: &Path, value: &T) -> Result<(), NetCfgError> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent).map_err(|err| {
            NetCfgError::SystemProxy(format!("create directory '{}': {err}", parent.display()))
        })?;
    }
    let json = serde_json::to_string_pretty(value)
        .map_err(|err| NetCfgError::Parse(format!("serialize proxy snapshot: {err}")))?;
    let tmp = unique_temp_path(path);
    {
        let mut file = create_owner_only_file(&tmp).map_err(|err| {
            NetCfgError::SystemProxy(format!("create temp journal '{}': {err}", tmp.display()))
        })?;
        if let Err(err) = file.write_all(json.as_bytes()).and_then(|_| file.sync_all()) {
            drop(file);
            let _ = std::fs::remove_file(&tmp);
            return Err(NetCfgError::SystemProxy(format!(
                "write temp journal '{}': {err}",
                tmp.display()
            )));
        }
    }

    match std::fs::hard_link(&tmp, path) {
        Ok(()) => {
            let _ = std::fs::remove_file(&tmp);
            sync_parent_dir_strict(path)?;
            Ok(())
        },
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
            let _ = std::fs::remove_file(&tmp);
            Err(NetCfgError::SystemProxy(format!(
                "unrecovered proxy journal already exists at '{}'; recover it before acquiring a new override",
                path.display()
            )))
        },
        Err(err) if err.kind() == std::io::ErrorKind::Unsupported => {
            let _ = std::fs::remove_file(&tmp);
            let mut file = create_owner_only_file(path).map_err(|open_err| {
                if open_err.kind() == std::io::ErrorKind::AlreadyExists {
                    NetCfgError::SystemProxy(format!(
                        "unrecovered proxy journal already exists at '{}'; recover it before acquiring a new override",
                        path.display()
                    ))
                } else {
                    NetCfgError::SystemProxy(format!(
                        "create proxy journal '{}': {open_err}",
                        path.display()
                    ))
                }
            })?;
            if let Err(write_err) = file.write_all(json.as_bytes()).and_then(|_| file.sync_all()) {
                drop(file);
                let _ = std::fs::remove_file(path);
                return Err(NetCfgError::SystemProxy(format!(
                    "write proxy journal '{}': {write_err}",
                    path.display()
                )));
            }
            sync_parent_dir_strict(path)?;
            Ok(())
        },
        Err(err) => {
            let _ = std::fs::remove_file(&tmp);
            Err(NetCfgError::SystemProxy(format!(
                "commit proxy journal '{}': {err}",
                path.display()
            )))
        },
    }
}

// ---------------------------------------------------------------------------
// Linux desktop proxy (GNOME gsettings & KDE kreadconfig/kwriteconfig)
// ---------------------------------------------------------------------------

#[cfg(target_os = "linux")]
fn read_linux_desktop_proxy() -> Option<SystemProxyConfig> {
    let desktop = std::env::var("XDG_CURRENT_DESKTOP")
        .unwrap_or_default()
        .to_ascii_lowercase();
    if desktop.contains("kde")
        && let Some(cfg) = read_kde_proxy()
    {
        return Some(cfg);
    }
    if let Some(cfg) = read_gnome_proxy() {
        return Some(cfg);
    }
    if !desktop.contains("kde")
        && let Some(cfg) = read_kde_proxy()
    {
        return Some(cfg);
    }
    None
}

#[cfg(target_os = "linux")]
fn gsettings_get_strict(schema: &str, key: &str) -> Result<String, NetCfgError> {
    let output = Command::new("gsettings")
        .args(["get", schema, key])
        .output()
        .map_err(|err| NetCfgError::SystemProxy(format!("invoke gsettings get {schema} {key}: {err}")))?;
    if !output.status.success() {
        return Err(NetCfgError::SystemProxy(format!(
            "gsettings get {schema} {key} failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_owned())
}

/// Decodes a GVariant scalar string returned by `gsettings get` (handling single- or double-quoted
/// literals and `\\`, `\'`, `\"`, `\n`, `\t`, `\r` escapes).
pub fn parse_gsettings_string(raw: &str) -> String {
    let trimmed = raw.trim();
    let mut chars = trimmed.chars();
    let Some(first) = chars.next() else {
        return String::new();
    };
    if first != '\'' && first != '"' {
        return trimmed.to_owned();
    }
    let quote = first;
    let mut out = String::new();
    while let Some(c) = chars.next() {
        if c == '\\' {
            if let Some(esc) = chars.next() {
                match esc {
                    '\\' => out.push('\\'),
                    '\'' => out.push('\''),
                    '"' => out.push('"'),
                    'n' => out.push('\n'),
                    't' => out.push('\t'),
                    'r' => out.push('\r'),
                    other => out.push(other),
                }
            }
        } else if c == quote {
            break;
        } else {
            out.push(c);
        }
    }
    out
}

#[cfg(target_os = "linux")]
fn read_gnome_proxy_strict() -> Result<SystemProxyConfig, NetCfgError> {
    let mode_raw = gsettings_get_strict("org.gnome.system.proxy", "mode")?;
    let mode = parse_gsettings_string(&mode_raw);
    let pac_raw = gsettings_get_strict("org.gnome.system.proxy", "autoconfig-url")?;
    let pac_url = Some(parse_gsettings_string(&pac_raw)).filter(|s| !s.is_empty());
    let bypass_raw = gsettings_get_strict("org.gnome.system.proxy", "ignore-hosts")?;
    let bypass = parse_gsettings_string_array(&bypass_raw);

    let manual = mode == "manual";
    let read_ep = |sub: &str| -> Result<Option<ProxyEndpoint>, NetCfgError> {
        let schema = format!("org.gnome.system.proxy.{sub}");
        let host = parse_gsettings_string(&gsettings_get_strict(&schema, "host")?);
        let port_str = gsettings_get_strict(&schema, "port")?;
        let port = port_str
            .parse::<u16>()
            .map_err(|err| NetCfgError::Parse(format!("parse GNOME {schema} port `{port_str}`: {err}")))?;
        if host.is_empty() || port == 0 {
            return Ok(None);
        }
        Ok(Some(ProxyEndpoint {
            host,
            port,
            enabled: manual,
        }))
    };

    let http = read_ep("http")?;
    let https = read_ep("https")?;
    let socks5 = read_ep("socks")?;
    let enabled = manual || (mode == "auto" && pac_url.is_some());

    Ok(SystemProxyConfig {
        enabled,
        source: ProxySource::Gnome,
        http,
        https,
        socks5,
        pac_url: if mode == "auto" { pac_url } else { None },
        bypass,
        network_service: None,
    })
}

#[cfg(target_os = "linux")]
fn read_gnome_proxy() -> Option<SystemProxyConfig> {
    read_gnome_proxy_strict().ok()
}

#[cfg(target_os = "linux")]
fn kde_tool(read: bool) -> Option<&'static str> {
    let candidates = if read {
        ["kreadconfig6", "kreadconfig5"]
    } else {
        ["kwriteconfig6", "kwriteconfig5"]
    };
    candidates
        .into_iter()
        .find(|bin| Command::new(bin).arg("--version").output().is_ok())
}

#[cfg(target_os = "linux")]
fn read_kde_proxy_strict() -> Result<SystemProxyConfig, NetCfgError> {
    let bin = kde_tool(true).ok_or_else(|| {
        NetCfgError::Unavailable("neither kreadconfig6 nor kreadconfig5 was found".to_owned())
    })?;
    let get = |key: &str| -> Result<Option<String>, NetCfgError> {
        let out = Command::new(bin)
            .args(["--file", "kioslaverc", "--group", "Proxy Settings", "--key", key])
            .output()
            .map_err(|err| NetCfgError::SystemProxy(format!("invoke {bin} for {key}: {err}")))?;
        if !out.status.success() {
            return Err(NetCfgError::SystemProxy(format!(
                "{bin} failed for {key}: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            )));
        }
        let s = String::from_utf8_lossy(&out.stdout).trim().to_owned();
        Ok((!s.is_empty()).then_some(s))
    };

    let proxy_type = get("ProxyType")?.and_then(|s| s.parse::<u32>().ok()).unwrap_or(0);
    if proxy_type == 4 {
        let mut env_cfg = read_env_proxy();
        env_cfg.source = ProxySource::Kde;
        return Ok(env_cfg);
    }
    let manual = proxy_type == 1;
    let pac_mode = proxy_type == 2;
    let wpad_mode = proxy_type == 3;

    let parse_kde_ep = |key: &str, default_port: u16| -> Result<Option<ProxyEndpoint>, NetCfgError> {
        let Some(raw) = get(key)? else {
            return Ok(None);
        };
        let mut parts = raw.split_whitespace();
        let normalized = match (parts.next(), parts.next()) {
            (Some(base), Some(port_str)) => format!("{base}:{port_str}"),
            (Some(single), None) => single.to_owned(),
            _ => return Ok(None),
        };
        let Some(mut ep) = parse_proxy_url(&normalized, default_port) else {
            return Ok(None);
        };
        ep.enabled = manual;
        Ok(Some(ep))
    };

    let http = parse_kde_ep("httpProxy", 8080)?;
    let https = parse_kde_ep("httpsProxy", 8080)?;
    let socks5 = parse_kde_ep("socksProxy", 1080)?;
    let pac_url = if pac_mode {
        get("Proxy Config Script")?
    } else {
        None
    };
    let reversed_exception =
        get("ReversedException")?.is_some_and(|v| v.eq_ignore_ascii_case("true") || v == "1");
    let bypass = if reversed_exception {
        // When KDE `ReversedException=true`, `NoProxyFor` lists hosts that DO use the proxy rather
        // than hosts that bypass it; do not misreport it as a bypass list.
        Vec::new()
    } else {
        get("NoProxyFor")?
            .map(|s| parse_bypass_list(&s))
            .unwrap_or_default()
    };

    Ok(SystemProxyConfig {
        enabled: manual || (pac_mode && pac_url.is_some()) || wpad_mode,
        source: ProxySource::Kde,
        http,
        https,
        socks5,
        pac_url,
        bypass,
        network_service: None,
    })
}

#[cfg(target_os = "linux")]
fn capture_gnome_backup() -> Result<NativeProxyBackup, NetCfgError> {
    Ok(NativeProxyBackup::Gnome {
        mode: gsettings_get_strict("org.gnome.system.proxy", "mode")?,
        autoconfig_url: gsettings_get_strict("org.gnome.system.proxy", "autoconfig-url")?,
        ignore_hosts: gsettings_get_strict("org.gnome.system.proxy", "ignore-hosts")?,
        http_host: gsettings_get_strict("org.gnome.system.proxy.http", "host")?,
        http_port: gsettings_get_strict("org.gnome.system.proxy.http", "port")?,
        https_host: gsettings_get_strict("org.gnome.system.proxy.https", "host")?,
        https_port: gsettings_get_strict("org.gnome.system.proxy.https", "port")?,
        socks_host: gsettings_get_strict("org.gnome.system.proxy.socks", "host")?,
        socks_port: gsettings_get_strict("org.gnome.system.proxy.socks", "port")?,
    })
}

#[cfg(target_os = "linux")]
fn restore_gnome_backup(backup: &NativeProxyBackup) -> Result<(), NetCfgError> {
    let NativeProxyBackup::Gnome {
        mode,
        autoconfig_url,
        ignore_hosts,
        http_host,
        http_port,
        https_host,
        https_port,
        socks_host,
        socks_port,
    } = backup
    else {
        return Ok(());
    };
    gsettings_set("org.gnome.system.proxy", "autoconfig-url", autoconfig_url)?;
    gsettings_set("org.gnome.system.proxy", "ignore-hosts", ignore_hosts)?;
    gsettings_set("org.gnome.system.proxy.http", "host", http_host)?;
    gsettings_set("org.gnome.system.proxy.http", "port", http_port)?;
    gsettings_set("org.gnome.system.proxy.https", "host", https_host)?;
    gsettings_set("org.gnome.system.proxy.https", "port", https_port)?;
    gsettings_set("org.gnome.system.proxy.socks", "host", socks_host)?;
    gsettings_set("org.gnome.system.proxy.socks", "port", socks_port)?;
    gsettings_set("org.gnome.system.proxy", "mode", mode)?;
    Ok(())
}

#[cfg(target_os = "linux")]
fn capture_kde_backup() -> Result<NativeProxyBackup, NetCfgError> {
    let bin = kde_tool(true).ok_or_else(|| {
        NetCfgError::Unavailable("neither kreadconfig6 nor kreadconfig5 was found".to_owned())
    })?;
    let get = |key: &str| -> Result<String, NetCfgError> {
        let out = Command::new(bin)
            .args(["--file", "kioslaverc", "--group", "Proxy Settings", "--key", key])
            .output()
            .map_err(|err| NetCfgError::SystemProxy(format!("invoke {bin} for {key}: {err}")))?;
        if !out.status.success() {
            return Err(NetCfgError::SystemProxy(format!(
                "{bin} failed for {key}: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            )));
        }
        Ok(String::from_utf8_lossy(&out.stdout).trim().to_owned())
    };
    Ok(NativeProxyBackup::Kde {
        proxy_type: get("ProxyType")?,
        http_proxy: get("httpProxy")?,
        https_proxy: get("httpsProxy")?,
        socks_proxy: get("socksProxy")?,
        pac_url: get("Proxy Config Script")?,
        no_proxy_for: get("NoProxyFor")?,
        reversed_exception: get("ReversedException")?,
    })
}

#[cfg(target_os = "linux")]
fn restore_kde_backup(backup: &NativeProxyBackup) -> Result<(), NetCfgError> {
    let NativeProxyBackup::Kde {
        proxy_type,
        http_proxy,
        https_proxy,
        socks_proxy,
        pac_url,
        no_proxy_for,
        reversed_exception,
    } = backup
    else {
        return Ok(());
    };
    let bin = kde_tool(false).ok_or_else(|| {
        NetCfgError::Unavailable("neither kwriteconfig6 nor kwriteconfig5 was found".to_owned())
    })?;
    let set = |key: &str, value: &str| -> Result<(), NetCfgError> {
        let out = Command::new(bin)
            .args([
                "--file",
                "kioslaverc",
                "--group",
                "Proxy Settings",
                "--key",
                key,
                "--",
                value,
            ])
            .output()
            .map_err(|err| NetCfgError::SystemProxy(format!("invoke {bin}: {err}")))?;
        if !out.status.success() {
            return Err(NetCfgError::SystemProxy(format!(
                "{bin} failed for {key}: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            )));
        }
        Ok(())
    };
    set("httpProxy", http_proxy)?;
    set("httpsProxy", https_proxy)?;
    set("socksProxy", socks_proxy)?;
    set("Proxy Config Script", pac_url)?;
    set("NoProxyFor", no_proxy_for)?;
    set(
        "ReversedException",
        if reversed_exception.is_empty() {
            "false"
        } else {
            reversed_exception
        },
    )?;
    set("ProxyType", if proxy_type.is_empty() { "0" } else { proxy_type })?;
    Ok(())
}

#[cfg(target_os = "linux")]
fn read_kde_proxy() -> Option<SystemProxyConfig> {
    read_kde_proxy_strict().ok()
}

#[cfg(target_os = "linux")]
fn resolve_linux_mutation_backend(explicit: Option<ProxySource>) -> Result<ProxySource, NetCfgError> {
    let backend = explicit.unwrap_or_else(|| {
        let desktop = std::env::var("XDG_CURRENT_DESKTOP")
            .unwrap_or_default()
            .to_ascii_lowercase();
        if desktop.contains("kde") && kde_tool(false).is_some() {
            ProxySource::Kde
        } else {
            ProxySource::Gnome
        }
    });
    match backend {
        ProxySource::Gnome | ProxySource::Kde => Ok(backend),
        other => Err(NetCfgError::Unavailable(format!(
            "unsupported Linux proxy mutation backend `{other:?}`"
        ))),
    }
}

#[cfg(target_os = "linux")]
fn format_gvariant_string(s: &str) -> String {
    let escaped = s.replace('\\', "\\\\").replace('\'', "\\'");
    format!("'{escaped}'")
}

#[cfg(target_os = "linux")]
fn gsettings_set(schema: &str, key: &str, value: &str) -> Result<(), NetCfgError> {
    let output = Command::new("gsettings")
        .args(["set", schema, key, value])
        .output()
        .map_err(|err| NetCfgError::SystemProxy(format!("invoke gsettings: {err}")))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(NetCfgError::SystemProxy(format!(
            "gsettings set {schema} {key} failed: {}",
            stderr.trim()
        )));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn apply_linux_system_proxy(update: &SystemProxyUpdate) -> Result<SystemProxyConfig, NetCfgError> {
    let backend = resolve_linux_mutation_backend(update.backend)?;

    match backend {
        ProxySource::Gnome => {
            let pac_value = if update.enabled {
                update.pac_url.as_deref().map(str::trim).filter(|s| !s.is_empty())
            } else {
                None
            };
            let manual_mode = update.enabled && pac_value.is_none();
            gsettings_set(
                "org.gnome.system.proxy",
                "autoconfig-url",
                &format_gvariant_string(pac_value.unwrap_or("")),
            )?;

            let ignore_gvariant = if update.bypass.is_empty() {
                "@as []".to_owned()
            } else {
                format!(
                    "[{}]",
                    update
                        .bypass
                        .iter()
                        .map(|s| format_gvariant_string(s))
                        .collect::<Vec<_>>()
                        .join(", ")
                )
            };
            gsettings_set("org.gnome.system.proxy", "ignore-hosts", &ignore_gvariant)?;

            for (sub, endpoint) in [
                ("http", &update.http),
                ("https", &update.https),
                ("socks", &update.socks5),
            ] {
                let schema = format!("org.gnome.system.proxy.{sub}");
                if manual_mode
                    && let Some(ep) = endpoint
                    && ep.enabled
                {
                    let host = ep.host.trim().trim_matches(['[', ']']);
                    gsettings_set(&schema, "host", &format_gvariant_string(host))?;
                    gsettings_set(&schema, "port", &ep.port.to_string())?;
                } else {
                    gsettings_set(&schema, "host", "''")?;
                    gsettings_set(&schema, "port", "0")?;
                }
            }

            let mode = if !update.enabled {
                "'none'"
            } else if pac_value.is_some() {
                "'auto'"
            } else {
                "'manual'"
            };
            gsettings_set("org.gnome.system.proxy", "mode", mode)?;
            let mut applied = config_from_update(update, ProxySource::Gnome);
            if !manual_mode {
                for ep in [&mut applied.http, &mut applied.https, &mut applied.socks5]
                    .into_iter()
                    .flatten()
                {
                    ep.enabled = false;
                }
            }
            Ok(applied)
        },
        ProxySource::Kde => {
            let bin = kde_tool(false).ok_or_else(|| {
                NetCfgError::Unavailable("neither kwriteconfig6 nor kwriteconfig5 was found".to_owned())
            })?;
            let set = |key: &str, value: &str| -> Result<(), NetCfgError> {
                let out = Command::new(bin)
                    .args([
                        "--file",
                        "kioslaverc",
                        "--group",
                        "Proxy Settings",
                        "--key",
                        key,
                        "--",
                        value,
                    ])
                    .output()
                    .map_err(|err| NetCfgError::SystemProxy(format!("invoke {bin}: {err}")))?;
                if !out.status.success() {
                    return Err(NetCfgError::SystemProxy(format!(
                        "{bin} failed for {key}: {}",
                        String::from_utf8_lossy(&out.stderr).trim()
                    )));
                }
                Ok(())
            };

            let pac_value = if update.enabled {
                update.pac_url.as_deref().map(str::trim).filter(|s| !s.is_empty())
            } else {
                None
            };
            let manual_mode = update.enabled && pac_value.is_none();
            for (key, scheme, endpoint) in [
                ("httpProxy", "http", &update.http),
                ("httpsProxy", "http", &update.https),
                ("socksProxy", "socks", &update.socks5),
            ] {
                if manual_mode
                    && let Some(ep) = endpoint
                    && ep.enabled
                {
                    let authority = format_proxy_authority(&ep.host, ep.port);
                    set(key, &format!("{scheme}://{authority}"))?;
                } else {
                    set(key, "")?;
                }
            }
            set("Proxy Config Script", pac_value.unwrap_or(""))?;
            set("NoProxyFor", &update.bypass.join(","))?;
            set("ReversedException", "false")?;

            let proxy_type = if !update.enabled {
                "0"
            } else if pac_value.is_some() {
                "2"
            } else {
                "1"
            };
            set("ProxyType", proxy_type)?;
            let mut applied = config_from_update(update, ProxySource::Kde);
            if !manual_mode {
                for ep in [&mut applied.http, &mut applied.https, &mut applied.socks5]
                    .into_iter()
                    .flatten()
                {
                    ep.enabled = false;
                }
            }
            Ok(applied)
        },
        other => Err(NetCfgError::Unavailable(format!(
            "unsupported Linux proxy mutation backend `{other:?}`"
        ))),
    }
}

// ---------------------------------------------------------------------------
// macOS SystemConfiguration / networksetup
// ---------------------------------------------------------------------------

#[cfg(target_os = "macos")]
fn read_macos_scutil_proxy() -> Option<SystemProxyConfig> {
    let output = Command::new("scutil").arg("--proxy").output().ok()?;
    if !output.status.success() {
        return None;
    }
    let mut cfg = parse_scutil_proxy_output(&String::from_utf8_lossy(&output.stdout));
    cfg.network_service = detect_macos_primary_service();
    Some(cfg)
}

#[cfg(target_os = "macos")]
fn detect_macos_default_route_device() -> Option<String> {
    let out = Command::new("route")
        .args(["-n", "get", "default"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("interface:") {
            let dev = rest.trim();
            if !dev.is_empty() {
                return Some(dev.to_owned());
            }
        }
    }
    None
}

/// Parses `networksetup -listnetworkserviceorder` output to find the active network service name
/// bound to `device` (skipping disabled `(*)` services).
pub fn parse_macos_service_order_for_device(stdout: &str, device: &str) -> Option<String> {
    let mut current_service: Option<String> = None;
    for line in stdout.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            current_service = None;
            continue;
        }
        if trimmed.starts_with('(')
            && let Some((_, dev_part)) = trimmed.split_once("Device:")
        {
            let dev = dev_part.trim().trim_end_matches(')').trim();
            if dev == device
                && let Some(service) = current_service
            {
                return Some(service);
            }
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix('(')
            && let Some((index, name_part)) = rest.split_once(')')
        {
            let index = index.trim();
            if index == "*" {
                current_service = None;
            } else if !index.is_empty() && index.bytes().all(|b| b.is_ascii_digit()) {
                let name = name_part.trim();
                current_service = (!name.is_empty()).then(|| name.to_owned());
            }
        }
    }
    None
}

#[cfg(target_os = "macos")]
fn map_macos_device_to_service(device: &str) -> Option<String> {
    if let Ok(out) = Command::new("networksetup")
        .arg("-listnetworkserviceorder")
        .output()
        && out.status.success()
        && let Some(service) =
            parse_macos_service_order_for_device(&String::from_utf8_lossy(&out.stdout), device)
    {
        return Some(service);
    }
    let out = Command::new("networksetup")
        .arg("-listallhardwareports")
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let mut current_port: Option<String> = None;
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("Hardware Port:") {
            current_port = Some(rest.trim().to_owned());
        } else if let Some(rest) = trimmed.strip_prefix("Device:")
            && rest.trim() == device
        {
            return current_port;
        }
    }
    None
}

#[cfg(target_os = "macos")]
fn detect_macos_primary_service() -> Option<String> {
    let out = Command::new("networksetup")
        .arg("-listallnetworkservices")
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    let services: Vec<&str> = stdout
        .lines()
        .skip(1)
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('*'))
        .collect();
    // Prefer the network service backing the active default route interface (e.g. Ethernet vs Wi-Fi).
    if let Some(dev) = detect_macos_default_route_device()
        && let Some(active_svc) = map_macos_device_to_service(&dev)
        && services.iter().any(|s| *s == active_svc)
    {
        return Some(active_svc);
    }
    for preferred in ["Wi-Fi", "Ethernet", "USB 10/100/1000 LAN"] {
        if let Some(found) = services.iter().find(|s| **s == preferred) {
            return Some((*found).to_owned());
        }
    }
    services.first().map(|s| (*s).to_owned())
}

#[cfg(target_os = "macos")]
fn run_networksetup(args: &[&str]) -> Result<(), NetCfgError> {
    let out = Command::new("networksetup")
        .args(args)
        .output()
        .map_err(|err| NetCfgError::SystemProxy(format!("invoke networksetup: {err}")))?;
    if !out.status.success() {
        return Err(NetCfgError::SystemProxy(format!(
            "networksetup {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    Ok(())
}

/// Parses `networksetup -get{web,secureweb,socksfirewall}proxy` output into an optional
/// [`ProxyEndpoint`] and a boolean indicating whether authenticated proxy mode is enabled.
pub fn parse_macos_endpoint_output(text: &str) -> (Option<ProxyEndpoint>, bool) {
    let mut enabled = false;
    let mut host = String::new();
    let mut port = 0u16;
    let mut authenticated = false;
    for line in text.lines() {
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        match k.trim() {
            "Enabled" => enabled = v.trim().eq_ignore_ascii_case("Yes"),
            "Server" => host = v.trim().to_owned(),
            "Port" => port = v.trim().parse::<u16>().unwrap_or(0),
            "Authenticated Proxy Enabled" => {
                let val = v.trim();
                authenticated = val == "1" || val.eq_ignore_ascii_case("Yes");
            },
            _ => {},
        }
    }
    if host.is_empty() && port == 0 {
        return (None, authenticated);
    }
    let is_enabled = enabled && port > 0 && !host.is_empty();
    (
        Some(ProxyEndpoint {
            host,
            port,
            enabled: is_enabled,
        }),
        authenticated,
    )
}

#[cfg(target_os = "macos")]
fn read_macos_service_endpoint_strict(
    flag: &str,
    service: &str,
) -> Result<(Option<ProxyEndpoint>, bool), NetCfgError> {
    let out = Command::new("networksetup")
        .args([flag, service])
        .output()
        .map_err(|err| NetCfgError::SystemProxy(format!("invoke networksetup {flag}: {err}")))?;
    if !out.status.success() {
        return Err(NetCfgError::SystemProxy(format!(
            "networksetup {flag} `{service}` failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    let text = String::from_utf8_lossy(&out.stdout);
    Ok(parse_macos_endpoint_output(&text))
}

#[cfg(target_os = "macos")]
fn read_macos_auto_discovery_strict(service: &str) -> Result<bool, NetCfgError> {
    let out = Command::new("networksetup")
        .args(["-getproxyautodiscovery", service])
        .output()
        .map_err(|err| {
            NetCfgError::SystemProxy(format!("invoke networksetup -getproxyautodiscovery: {err}"))
        })?;
    if !out.status.success() {
        return Err(NetCfgError::SystemProxy(format!(
            "networksetup -getproxyautodiscovery `{service}` failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    let text = String::from_utf8_lossy(&out.stdout);
    Ok(text.lines().any(|line| {
        line.split_once(':')
            .is_some_and(|(_, v)| v.trim().eq_ignore_ascii_case("On"))
    }))
}

#[cfg(target_os = "macos")]
fn read_macos_raw_service_state(service: &str) -> Result<(NativeProxyBackup, bool), NetCfgError> {
    let (http, http_auth) = read_macos_service_endpoint_strict("-getwebproxy", service)?;
    let (https, https_auth) = read_macos_service_endpoint_strict("-getsecurewebproxy", service)?;
    let (socks5, socks_auth) = read_macos_service_endpoint_strict("-getsocksfirewallproxy", service)?;
    let any_authenticated = http_auth || https_auth || socks_auth;

    let pac_out = Command::new("networksetup")
        .args(["-getautoproxyurl", service])
        .output()
        .map_err(|err| NetCfgError::SystemProxy(format!("invoke networksetup -getautoproxyurl: {err}")))?;
    if !pac_out.status.success() {
        return Err(NetCfgError::SystemProxy(format!(
            "networksetup -getautoproxyurl `{service}` failed: {}",
            String::from_utf8_lossy(&pac_out.stderr).trim()
        )));
    }
    let pac_text = String::from_utf8_lossy(&pac_out.stdout);
    let mut pac_enabled = false;
    let mut pac_url = None;
    for line in pac_text.lines() {
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        match k.trim() {
            "Enabled" => pac_enabled = v.trim().eq_ignore_ascii_case("Yes"),
            "URL" => {
                let val = v.trim();
                if !val.is_empty() && !val.eq_ignore_ascii_case("(null)") {
                    pac_url = Some(val.to_owned());
                }
            },
            _ => {},
        }
    }
    let auto_discovery_enabled = read_macos_auto_discovery_strict(service)?;

    let bypass_out = Command::new("networksetup")
        .args(["-getproxybypassdomains", service])
        .output()
        .map_err(|err| {
            NetCfgError::SystemProxy(format!("invoke networksetup -getproxybypassdomains: {err}"))
        })?;
    if !bypass_out.status.success() {
        return Err(NetCfgError::SystemProxy(format!(
            "networksetup -getproxybypassdomains `{service}` failed: {}",
            String::from_utf8_lossy(&bypass_out.stderr).trim()
        )));
    }
    let bypass = String::from_utf8_lossy(&bypass_out.stdout)
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with("There aren't any"))
        .map(str::to_owned)
        .collect::<Vec<_>>();

    Ok((
        NativeProxyBackup::Macos {
            service: service.to_owned(),
            http,
            https,
            socks5,
            pac_url,
            pac_enabled,
            auto_discovery_enabled,
            bypass,
        },
        any_authenticated,
    ))
}

#[cfg(target_os = "macos")]
fn capture_macos_backup(service: &str) -> Result<NativeProxyBackup, NetCfgError> {
    let (backup, any_authenticated) = read_macos_raw_service_state(service)?;
    if any_authenticated {
        return Err(NetCfgError::SystemProxy(format!(
            "refusing to overwrite macOS network service `{service}` with authenticated proxy settings because networksetup cannot restore credentials losslessly"
        )));
    }
    Ok(backup)
}

#[cfg(target_os = "macos")]
fn restore_macos_backup(backup: &NativeProxyBackup) -> Result<(), NetCfgError> {
    let NativeProxyBackup::Macos {
        service,
        http,
        https,
        socks5,
        pac_url,
        pac_enabled,
        auto_discovery_enabled,
        bypass,
    } = backup
    else {
        return Ok(());
    };
    for (set_flag, state_flag, endpoint) in [
        ("-setwebproxy", "-setwebproxystate", http),
        ("-setsecurewebproxy", "-setsecurewebproxystate", https),
        ("-setsocksfirewallproxy", "-setsocksfirewallproxystate", socks5),
    ] {
        if let Some(ep) = endpoint
            && !ep.host.trim().is_empty()
            && ep.port > 0
        {
            let port = ep.port.to_string();
            let host = ep.host.trim().trim_matches(['[', ']']);
            run_networksetup(&[set_flag, service, host, &port])?;
            run_networksetup(&[state_flag, service, if ep.enabled { "on" } else { "off" }])?;
        } else {
            let _ = run_networksetup(&[set_flag, service, "", "0"]);
            run_networksetup(&[state_flag, service, "off"])?;
        }
    }
    if let Some(url) = pac_url {
        run_networksetup(&["-setautoproxyurl", service, url])?;
    } else {
        let _ = run_networksetup(&["-setautoproxyurl", service, ""]);
    }
    run_networksetup(&[
        "-setautoproxystate",
        service,
        if *pac_enabled { "on" } else { "off" },
    ])?;
    run_networksetup(&[
        "-setproxyautodiscovery",
        service,
        if *auto_discovery_enabled { "on" } else { "off" },
    ])?;
    if bypass.is_empty() {
        run_networksetup(&["-setproxybypassdomains", service, "Empty"])?;
    } else {
        let mut args: Vec<&str> = vec!["-setproxybypassdomains", service];
        args.extend(bypass.iter().map(String::as_str));
        run_networksetup(&args)?;
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn read_macos_service_proxy_strict(service: &str) -> Result<SystemProxyConfig, NetCfgError> {
    let (
        NativeProxyBackup::Macos {
            service,
            http,
            https,
            socks5,
            pac_url,
            pac_enabled,
            auto_discovery_enabled,
            bypass,
        },
        _,
    ) = read_macos_raw_service_state(service)?
    else {
        unreachable!();
    };
    let active_pac = pac_enabled.then_some(pac_url).flatten();
    let enabled = http.as_ref().is_some_and(|e| e.enabled)
        || https.as_ref().is_some_and(|e| e.enabled)
        || socks5.as_ref().is_some_and(|e| e.enabled)
        || active_pac.is_some()
        || auto_discovery_enabled;

    Ok(SystemProxyConfig {
        enabled,
        source: ProxySource::MacosSc,
        http,
        https,
        socks5,
        pac_url: active_pac,
        bypass,
        network_service: Some(service),
    })
}

#[cfg(target_os = "macos")]
fn apply_macos_system_proxy(update: &SystemProxyUpdate) -> Result<SystemProxyConfig, NetCfgError> {
    let service = update
        .network_service
        .clone()
        .or_else(detect_macos_primary_service)
        .ok_or_else(|| {
            NetCfgError::SystemProxy("unable to detect active macOS network service".to_owned())
        })?;

    if let Ok((_, true)) = read_macos_raw_service_state(&service) {
        return Err(NetCfgError::SystemProxy(format!(
            "refusing to overwrite macOS network service `{service}` with authenticated proxy settings because networksetup cannot restore credentials losslessly"
        )));
    }

    if !update.enabled {
        run_networksetup(&["-setwebproxystate", &service, "off"])?;
        run_networksetup(&["-setsecurewebproxystate", &service, "off"])?;
        run_networksetup(&["-setsocksfirewallproxystate", &service, "off"])?;
        run_networksetup(&["-setautoproxystate", &service, "off"])?;
        run_networksetup(&["-setproxyautodiscovery", &service, "off"])?;
    } else {
        for (set_flag, state_flag, endpoint) in [
            ("-setwebproxy", "-setwebproxystate", &update.http),
            ("-setsecurewebproxy", "-setsecurewebproxystate", &update.https),
            ("-setsocksfirewallproxy", "-setsocksfirewallproxystate", &update.socks5),
        ] {
            if let Some(ep) = endpoint
                && ep.enabled
            {
                let port = ep.port.to_string();
                let host = ep.host.trim().trim_matches(['[', ']']);
                run_networksetup(&[set_flag, &service, host, &port])?;
                run_networksetup(&[state_flag, &service, "on"])?;
            } else {
                run_networksetup(&[state_flag, &service, "off"])?;
            }
        }
        if let Some(pac) = update.pac_url.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            run_networksetup(&["-setautoproxyurl", &service, pac])?;
            run_networksetup(&["-setautoproxystate", &service, "on"])?;
        } else {
            run_networksetup(&["-setautoproxystate", &service, "off"])?;
        }
        run_networksetup(&["-setproxyautodiscovery", &service, "off"])?;
    }

    if update.bypass.is_empty() {
        run_networksetup(&["-setproxybypassdomains", &service, "Empty"])?;
    } else {
        let mut args: Vec<&str> = vec!["-setproxybypassdomains", &service];
        args.extend(update.bypass.iter().map(String::as_str));
        run_networksetup(&args)?;
    }

    let mut cfg = config_from_update(update, ProxySource::MacosSc);
    cfg.network_service = Some(service);
    Ok(cfg)
}

// ---------------------------------------------------------------------------
// Windows Registry + InternetSetOptionW notification
// ---------------------------------------------------------------------------

#[cfg(windows)]
mod win_proxy {
    use std::ptr::{null, null_mut};

    use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_SUCCESS};
    use windows_sys::Win32::Networking::WinInet::{
        INTERNET_OPTION_PER_CONNECTION_OPTION, INTERNET_OPTION_REFRESH, INTERNET_OPTION_SETTINGS_CHANGED,
        INTERNET_PER_CONN_FLAGS, INTERNET_PER_CONN_FLAGS_UI, INTERNET_PER_CONN_OPTION_LISTW,
        INTERNET_PER_CONN_OPTIONW, INTERNET_PER_CONN_OPTIONW_0, InternetQueryOptionW, InternetSetOptionW,
        PROXY_TYPE_AUTO_DETECT, PROXY_TYPE_AUTO_PROXY_URL, PROXY_TYPE_DIRECT, PROXY_TYPE_PROXY,
    };
    use windows_sys::Win32::System::Registry::{
        HKEY, HKEY_CURRENT_USER, KEY_READ, KEY_WRITE, REG_DWORD, REG_SZ, RegCloseKey, RegDeleteValueW,
        RegOpenKeyExW, RegQueryValueExW, RegSetValueExW,
    };

    use super::{format_windows_proxy_server, parse_windows_proxy_values};
    use crate::error::NetCfgError;
    use crate::types::{ProxySource, SystemProxyConfig, SystemProxyUpdate};

    const INTERNET_SETTINGS_KEY: &str = "Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings";

    fn to_wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn read_reg_dword_strict(hkey: HKEY, name: &str) -> Result<Option<u32>, NetCfgError> {
        let wide = to_wide(name);
        let mut value: u32 = 0;
        let mut size = std::mem::size_of::<u32>() as u32;
        let mut kind = 0u32;
        // SAFETY: `hkey` is a valid opened registry key, `wide` is NUL-terminated, and `value`/`size`
        // point to valid writable stack memory.
        let status = unsafe {
            RegQueryValueExW(
                hkey,
                wide.as_ptr(),
                null_mut(),
                &mut kind,
                (&mut value as *mut u32).cast::<u8>(),
                &mut size,
            )
        };
        if status == ERROR_FILE_NOT_FOUND {
            return Ok(None);
        }
        if status != ERROR_SUCCESS {
            return Err(NetCfgError::SystemProxy(format!(
                "RegQueryValueExW({name}) failed with Win32 status {status}"
            )));
        }
        if kind != REG_DWORD || size != std::mem::size_of::<u32>() as u32 {
            return Ok(None);
        }
        Ok(Some(value))
    }

    fn read_reg_string_strict(hkey: HKEY, name: &str) -> Result<Option<String>, NetCfgError> {
        let wide = to_wide(name);
        let mut size = 0u32;
        let mut kind = 0u32;
        // SAFETY: first query retrieves required buffer byte length.
        let status =
            unsafe { RegQueryValueExW(hkey, wide.as_ptr(), null_mut(), &mut kind, null_mut(), &mut size) };
        if status == ERROR_FILE_NOT_FOUND {
            return Ok(None);
        }
        if status != ERROR_SUCCESS {
            return Err(NetCfgError::SystemProxy(format!(
                "RegQueryValueExW({name}) failed with Win32 status {status}"
            )));
        }
        if kind != REG_SZ || size == 0 {
            return Ok(None);
        }
        let mut buf = vec![0u16; (size as usize).div_ceil(2)];
        let mut buf_bytes = u32::try_from(buf.len() * std::mem::size_of::<u16>())
            .map_err(|_| NetCfgError::SystemProxy(format!("registry value `{name}` size overflow")))?;
        // SAFETY: `buf` is allocated to hold `buf_bytes` bytes of UTF-16 output.
        let status = unsafe {
            RegQueryValueExW(
                hkey,
                wide.as_ptr(),
                null_mut(),
                &mut kind,
                buf.as_mut_ptr().cast::<u8>(),
                &mut buf_bytes,
            )
        };
        if status == ERROR_FILE_NOT_FOUND {
            return Ok(None);
        }
        if status != ERROR_SUCCESS {
            return Err(NetCfgError::SystemProxy(format!(
                "RegQueryValueExW({name}) failed with Win32 status {status}"
            )));
        }
        if kind != REG_SZ {
            return Ok(None);
        }
        let written_u16s = (buf_bytes as usize / 2).min(buf.len());
        let slice = &buf[..written_u16s];
        let len = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
        Ok(Some(String::from_utf16_lossy(&slice[..len])))
    }

    fn write_reg_dword(hkey: HKEY, name: &str, value: u32) -> Result<(), NetCfgError> {
        let wide = to_wide(name);
        // SAFETY: `value` is a valid 4-byte DWORD and `wide` is NUL-terminated.
        let status = unsafe {
            RegSetValueExW(
                hkey,
                wide.as_ptr(),
                0,
                REG_DWORD,
                (&value as *const u32).cast::<u8>(),
                std::mem::size_of::<u32>() as u32,
            )
        };
        if status != ERROR_SUCCESS {
            return Err(NetCfgError::SystemProxy(format!(
                "RegSetValueExW({name}) failed with Win32 status {status}"
            )));
        }
        Ok(())
    }

    fn write_reg_string(hkey: HKEY, name: &str, value: &str) -> Result<(), NetCfgError> {
        let wide_name = to_wide(name);
        let wide_val = to_wide(value);
        let byte_len = u32::try_from(wide_val.len() * std::mem::size_of::<u16>())
            .map_err(|_| NetCfgError::InvalidInput(format!("registry value `{name}` is too large")))?;
        // SAFETY: `wide_name` and `wide_val` are NUL-terminated UTF-16 buffers valid for the call.
        let status = unsafe {
            RegSetValueExW(hkey, wide_name.as_ptr(), 0, REG_SZ, wide_val.as_ptr().cast::<u8>(), byte_len)
        };
        if status != ERROR_SUCCESS {
            return Err(NetCfgError::SystemProxy(format!(
                "RegSetValueExW({name}) failed with Win32 status {status}"
            )));
        }
        Ok(())
    }

    fn delete_reg_value(hkey: HKEY, name: &str) {
        let wide_name = to_wide(name);
        // SAFETY: `hkey` is a valid opened key and `wide_name` is NUL-terminated.
        let _ = unsafe { RegDeleteValueW(hkey, wide_name.as_ptr()) };
    }

    fn query_per_conn_flags() -> Option<u32> {
        for opt_id in [INTERNET_PER_CONN_FLAGS_UI, INTERNET_PER_CONN_FLAGS] {
            let mut option = INTERNET_PER_CONN_OPTIONW {
                dwOption: opt_id,
                Value: INTERNET_PER_CONN_OPTIONW_0 { dwValue: 0 },
            };
            let mut list = INTERNET_PER_CONN_OPTION_LISTW {
                dwSize: std::mem::size_of::<INTERNET_PER_CONN_OPTION_LISTW>() as u32,
                pszConnection: null_mut(),
                dwOptionCount: 1,
                dwOptionError: 0,
                pOptions: &mut option,
            };
            let mut size = list.dwSize;
            // SAFETY: `list` and `option` are valid stack structs sized by `dwSize`.
            let ok = unsafe {
                InternetQueryOptionW(
                    null(),
                    INTERNET_OPTION_PER_CONNECTION_OPTION,
                    (&mut list as *mut INTERNET_PER_CONN_OPTION_LISTW).cast(),
                    &mut size,
                )
            };
            if ok != 0 {
                // SAFETY: `INTERNET_PER_CONN_FLAGS(_UI)` populates `dwValue`.
                return Some(unsafe { option.Value.dwValue });
            }
        }
        None
    }

    fn set_per_conn_flags(flags: u32) -> Result<(), NetCfgError> {
        let mut option = INTERNET_PER_CONN_OPTIONW {
            dwOption: INTERNET_PER_CONN_FLAGS,
            Value: INTERNET_PER_CONN_OPTIONW_0 { dwValue: flags },
        };
        let mut list = INTERNET_PER_CONN_OPTION_LISTW {
            dwSize: std::mem::size_of::<INTERNET_PER_CONN_OPTION_LISTW>() as u32,
            pszConnection: null_mut(),
            dwOptionCount: 1,
            dwOptionError: 0,
            pOptions: &mut option,
        };
        // SAFETY: `list` and `option` are valid stack structs sized by `dwSize`.
        let ok = unsafe {
            InternetSetOptionW(
                null_mut(),
                INTERNET_OPTION_PER_CONNECTION_OPTION,
                (&mut list as *mut INTERNET_PER_CONN_OPTION_LISTW).cast(),
                list.dwSize,
            )
        };
        if ok == 0 {
            return Err(NetCfgError::SystemProxy(
                "InternetSetOptionW(INTERNET_OPTION_PER_CONNECTION_OPTION) failed".to_owned(),
            ));
        }
        Ok(())
    }

    pub(super) fn read_windows_registry_proxy_strict() -> Result<SystemProxyConfig, NetCfgError> {
        let subkey = to_wide(INTERNET_SETTINGS_KEY);
        let mut hkey: HKEY = null_mut();
        // SAFETY: `subkey` is NUL-terminated; `hkey` receives the opened handle.
        let status = unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, subkey.as_ptr(), 0, KEY_READ, &mut hkey) };
        if status != ERROR_SUCCESS {
            return Err(NetCfgError::SystemProxy(format!(
                "RegOpenKeyExW failed with Win32 status {status}"
            )));
        }
        let read_result: Result<SystemProxyConfig, NetCfgError> = (|| {
            let enabled = read_reg_dword_strict(hkey, "ProxyEnable")?.unwrap_or(0) != 0;
            let server = read_reg_string_strict(hkey, "ProxyServer")?;
            let override_str = read_reg_string_strict(hkey, "ProxyOverride")?;
            let pac = read_reg_string_strict(hkey, "AutoConfigURL")?;
            let mut cfg = parse_windows_proxy_values(
                enabled,
                server.as_deref(),
                override_str.as_deref(),
                pac.as_deref(),
            );
            if query_per_conn_flags().is_some_and(|f| (f & PROXY_TYPE_AUTO_DETECT) != 0) {
                cfg.enabled = true;
            }
            Ok(cfg)
        })();
        // SAFETY: closing the handle opened above.
        unsafe { RegCloseKey(hkey) };
        read_result
    }

    pub(super) fn capture_windows_backup() -> Result<super::NativeProxyBackup, NetCfgError> {
        let subkey = to_wide(INTERNET_SETTINGS_KEY);
        let mut hkey: HKEY = null_mut();
        // SAFETY: `subkey` is NUL-terminated; `hkey` receives the opened handle.
        let status = unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, subkey.as_ptr(), 0, KEY_READ, &mut hkey) };
        if status != ERROR_SUCCESS {
            return Err(NetCfgError::SystemProxy(format!(
                "RegOpenKeyExW failed with Win32 status {status}"
            )));
        }
        let read_result: Result<super::NativeProxyBackup, NetCfgError> = (|| {
            Ok(super::NativeProxyBackup::Windows {
                proxy_enable: read_reg_dword_strict(hkey, "ProxyEnable")?,
                proxy_server: read_reg_string_strict(hkey, "ProxyServer")?,
                proxy_override: read_reg_string_strict(hkey, "ProxyOverride")?,
                auto_config_url: read_reg_string_strict(hkey, "AutoConfigURL")?,
                per_conn_flags: query_per_conn_flags(),
            })
        })();
        // SAFETY: closing the handle opened above.
        unsafe { RegCloseKey(hkey) };
        read_result
    }

    pub(super) fn restore_windows_backup(backup: &super::NativeProxyBackup) -> Result<(), NetCfgError> {
        let super::NativeProxyBackup::Windows {
            proxy_enable,
            proxy_server,
            proxy_override,
            auto_config_url,
            per_conn_flags,
        } = backup
        else {
            return Ok(());
        };
        let subkey = to_wide(INTERNET_SETTINGS_KEY);
        let mut hkey: HKEY = null_mut();
        // SAFETY: `subkey` is NUL-terminated; `hkey` receives the opened handle.
        let status = unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, subkey.as_ptr(), 0, KEY_WRITE, &mut hkey) };
        if status != ERROR_SUCCESS {
            return Err(NetCfgError::SystemProxy(format!(
                "RegOpenKeyExW failed with Win32 status {status}"
            )));
        }
        let result: Result<(), NetCfgError> = (|| {
            match proxy_server {
                Some(s) => write_reg_string(hkey, "ProxyServer", s)?,
                None => delete_reg_value(hkey, "ProxyServer"),
            }
            match proxy_override {
                Some(s) => write_reg_string(hkey, "ProxyOverride", s)?,
                None => delete_reg_value(hkey, "ProxyOverride"),
            }
            match auto_config_url {
                Some(s) => write_reg_string(hkey, "AutoConfigURL", s)?,
                None => delete_reg_value(hkey, "AutoConfigURL"),
            }
            match proxy_enable {
                Some(v) => write_reg_dword(hkey, "ProxyEnable", *v)?,
                None => delete_reg_value(hkey, "ProxyEnable"),
            }
            Ok(())
        })();
        // SAFETY: closing the handle opened above.
        unsafe { RegCloseKey(hkey) };
        result?;
        if let Some(flags) = per_conn_flags {
            set_per_conn_flags(*flags)?;
        }
        // SAFETY: NULL handle with NULL buffer and 0 length is the documented broadcast invocation.
        unsafe {
            InternetSetOptionW(null_mut(), INTERNET_OPTION_SETTINGS_CHANGED, null(), 0);
            InternetSetOptionW(null_mut(), INTERNET_OPTION_REFRESH, null(), 0);
        }
        Ok(())
    }

    pub(super) fn read_windows_registry_proxy() -> Option<SystemProxyConfig> {
        read_windows_registry_proxy_strict().ok()
    }

    pub(super) fn apply_windows_system_proxy(
        update: &SystemProxyUpdate,
    ) -> Result<SystemProxyConfig, NetCfgError> {
        let subkey = to_wide(INTERNET_SETTINGS_KEY);
        let mut hkey: HKEY = null_mut();
        // SAFETY: `subkey` is NUL-terminated; `hkey` receives the opened handle.
        let status = unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, subkey.as_ptr(), 0, KEY_WRITE, &mut hkey) };
        if status != ERROR_SUCCESS {
            return Err(NetCfgError::SystemProxy(format!(
                "RegOpenKeyExW failed with Win32 status {status}"
            )));
        }

        let mut manual_enabled = false;
        let mut pac_enabled = false;
        let result: Result<(), NetCfgError> = (|| {
            let server = if update.enabled {
                format_windows_proxy_server(update)
            } else {
                None
            };
            manual_enabled = update.enabled && server.is_some();
            if let Some(s) = &server {
                write_reg_string(hkey, "ProxyServer", s)?;
            } else {
                delete_reg_value(hkey, "ProxyServer");
            }

            if !update.bypass.is_empty() {
                write_reg_string(hkey, "ProxyOverride", &update.bypass.join(";"))?;
            } else {
                delete_reg_value(hkey, "ProxyOverride");
            }

            if update.enabled
                && let Some(pac) = update.pac_url.as_deref().map(str::trim).filter(|s| !s.is_empty())
            {
                pac_enabled = true;
                write_reg_string(hkey, "AutoConfigURL", pac)?;
            } else {
                delete_reg_value(hkey, "AutoConfigURL");
            }

            write_reg_dword(hkey, "ProxyEnable", u32::from(manual_enabled))?;
            Ok(())
        })();

        // SAFETY: closing the handle opened above.
        unsafe { RegCloseKey(hkey) };
        result?;

        // Update WinINet per-connection flags explicitly so WPAD (`PROXY_TYPE_AUTO_DETECT`) is
        // disabled when clearing or setting an explicit proxy configuration.
        let mut flags = PROXY_TYPE_DIRECT;
        if manual_enabled {
            flags |= PROXY_TYPE_PROXY;
        }
        if pac_enabled {
            flags |= PROXY_TYPE_AUTO_PROXY_URL;
        }
        set_per_conn_flags(flags)?;

        // Notify WinINet and listening Windows applications that proxy settings changed.
        // SAFETY: NULL handle with NULL buffer and 0 length is the documented broadcast invocation.
        unsafe {
            InternetSetOptionW(null_mut(), INTERNET_OPTION_SETTINGS_CHANGED, null(), 0);
            InternetSetOptionW(null_mut(), INTERNET_OPTION_REFRESH, null(), 0);
        }

        Ok(super::config_from_update(update, ProxySource::WindowsReg))
    }
}

#[cfg(windows)]
use win_proxy::{
    apply_windows_system_proxy, read_windows_registry_proxy, read_windows_registry_proxy_strict,
};
