//! Native Shell (`nshm`) bindings exposing the `NetCfg` module and capability sandbox to TSX.

#![forbid(unsafe_code)]

use std::cell::{Cell, RefCell};
use std::net::IpAddr;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use libnetcfg::diagnostics::canonicalize_connect_host;
use libnetcfg::{
    DnsConfig, DnsResolveResult, HostEntry, HttpProbeResult, ListeningSocket, NetCfgError,
    NetworkStackSnapshot, ProxyDecision, ProxyGuard, ProxyOverrideInfo, ProxyRule, RouteEntry,
    SystemProxyConfig, SystemProxyUpdate, TcpPingResult, TlsInspectOptions, TlsInspectResult,
};
use nsh_core::access::Capabilities;
use nsh_core::element::{JsError, Local, System, module};

const DEFAULT_DIAGNOSTIC_TIMEOUT_MS: u32 = 5_000;

static NEXT_VM_ID: AtomicU64 = AtomicU64::new(1);

/// Tracks process-wide ownership of active system proxy overrides so two concurrent VMs cannot
/// interleave acquisition and restoration on the same host proxy store.
#[derive(Default)]
struct GlobalProxyOwner {
    owner_vm_id: Option<u64>,
    active_count: usize,
}

static GLOBAL_PROXY_OWNER: Mutex<GlobalProxyOwner> = Mutex::new(GlobalProxyOwner {
    owner_vm_id: None,
    active_count: 0,
});

struct ActiveOverride {
    info: ProxyOverrideInfo,
    guard: ProxyGuard,
}

struct NetCfgLocal {
    vm_id: u64,
    next_id: Cell<u64>,
    overrides: RefCell<Vec<ActiveOverride>>,
}

impl Default for NetCfgLocal {
    fn default() -> Self {
        Self {
            vm_id: NEXT_VM_ID.fetch_add(1, Ordering::Relaxed),
            next_id: Cell::new(0),
            overrides: RefCell::new(Vec::new()),
        }
    }
}

impl NetCfgLocal {
    fn drain_and_restore(&self) {
        let mut stack = self.overrides.borrow_mut();
        // Restore overrides in exact reverse acquisition order (LIFO).
        while let Some(mut entry) = stack.pop() {
            let _ = entry.guard.restore();
            // Ensure any Drop retry completes BEFORE releasing global ownership to other VMs.
            drop(entry);
            release_global_proxy_owner(self.vm_id);
        }
    }
}

impl Local for NetCfgLocal {
    fn close(&self) {
        self.drain_and_restore();
    }
}

impl Drop for NetCfgLocal {
    fn drop(&mut self) {
        self.drain_and_restore();
    }
}

fn with_global_proxy_write_access<T>(
    vm_id: u64,
    op: impl FnOnce() -> Result<T, NetCfgError>,
) -> Result<T, NetCfgError> {
    let owner = GLOBAL_PROXY_OWNER
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(existing) = owner.owner_vm_id
        && existing != vm_id
    {
        return Err(NetCfgError::SystemProxy(
            "another VM currently holds an active system proxy override".to_owned(),
        ));
    }
    op()
}

fn acquire_global_proxy_owner(vm_id: u64) -> Result<(), NetCfgError> {
    let mut owner = GLOBAL_PROXY_OWNER
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    match owner.owner_vm_id {
        None => {
            owner.owner_vm_id = Some(vm_id);
            owner.active_count = 1;
            Ok(())
        },
        Some(existing) if existing == vm_id => {
            owner.active_count += 1;
            Ok(())
        },
        Some(_) => Err(NetCfgError::SystemProxy(
            "another VM currently holds an active system proxy override".to_owned(),
        )),
    }
}

fn release_global_proxy_owner(vm_id: u64) {
    let mut owner = GLOBAL_PROXY_OWNER
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if owner.owner_vm_id == Some(vm_id) {
        owner.active_count = owner.active_count.saturating_sub(1);
        if owner.active_count == 0 {
            owner.owner_vm_id = None;
        }
    }
}

/// Authorizes host network stack inspection and system proxy operations against `capabilities.application`.
pub fn authorize_application_access(sys: &System, operation: &str) -> Result<(), NetCfgError> {
    if sys.access.is_unrestricted() || sys.access.allows_application() {
        return Ok(());
    }
    Err(NetCfgError::AccessDenied {
        message: format!(
            "nsh-netcfg.{operation}() is not granted: add `\"application\": true` to capabilities in nsh.json"
        ),
        permission: "application".to_owned(),
        resource: operation.to_owned(),
    })
}

/// Authorizes raw TCP socket probes (`tcpPing`) against `capabilities.network.sockets`.
pub fn authorize_tcp_socket_access(sys: &System, host: &str, port: u16) -> Result<(), NetCfgError> {
    authorize_tcp_socket_target(sys, host, port).map(|_| ())
}

fn authorize_tcp_socket_target(sys: &System, host: &str, port: u16) -> Result<String, NetCfgError> {
    let (auth_host, connect_host) = canonicalize_connect_host(host)?;
    if sys.access.is_unrestricted() {
        return Ok(connect_host);
    }
    if connect_host.contains('%') {
        let resource = format_host_port(&connect_host, port);
        return Err(NetCfgError::AccessDenied {
            message: format!(
                "nsh-netcfg.tcpPing({resource}) is not permitted: scoped IPv6 zone targets require unrestricted network access"
            ),
            permission: "network".to_owned(),
            resource,
        });
    }
    if allows_socket_target(sys, &auth_host, port) {
        return Ok(connect_host);
    }
    let resource = format_host_port(&auth_host, port);
    Err(NetCfgError::AccessDenied {
        message: format!(
            "nsh-netcfg.tcpPing({resource}) is not granted: add `{resource}` to capabilities.network.sockets in nsh.json"
        ),
        permission: "network".to_owned(),
        resource,
    })
}

/// Authorizes TLS inspection against either `capabilities.network.sockets` or
/// `capabilities.network.hosts`.
pub fn authorize_tls_inspect_access(sys: &System, host: &str, port: u16) -> Result<(), NetCfgError> {
    authorize_tls_inspect_target(sys, host, port).map(|_| ())
}

fn authorize_tls_inspect_target(sys: &System, host: &str, port: u16) -> Result<String, NetCfgError> {
    let (auth_host, connect_host) = canonicalize_connect_host(host)?;
    if sys.access.is_unrestricted() {
        return Ok(connect_host);
    }
    if connect_host.contains('%') {
        let resource = format_host_port(&connect_host, port);
        return Err(NetCfgError::AccessDenied {
            message: format!(
                "nsh-netcfg.tlsInspect({resource}) is not permitted: scoped IPv6 zone targets require unrestricted network access"
            ),
            permission: "network".to_owned(),
            resource,
        });
    }
    let tls_allowed_by_caps = |caps: &Capabilities| {
        caps_allow_socket(caps, &auth_host, port) || caps_allow_network_host(caps, &auth_host)
    };
    if tls_allowed_by_caps(&sys.access.declared)
        && sys.access.granted.as_ref().is_none_or(tls_allowed_by_caps)
    {
        return Ok(connect_host);
    }
    let resource = format_host_port(&auth_host, port);
    Err(NetCfgError::AccessDenied {
        message: format!(
            "nsh-netcfg.tlsInspect({resource}) is not granted: allow `{resource}` in capabilities.network.sockets or `{auth_host}` in capabilities.network.hosts"
        ),
        permission: "network".to_owned(),
        resource,
    })
}

fn caps_allow_socket(caps: &Capabilities, auth_host: &str, port: u16) -> bool {
    let target_ip = auth_host.parse::<IpAddr>().ok();
    caps.network.sockets.iter().any(|grant| {
        if grant.port() != port {
            return false;
        }
        if grant.host().eq_ignore_ascii_case(auth_host) {
            return true;
        }
        // Also match semantically equal IPv6 socket grants (e.g. `[0:0:0:0:0:0:0:1]:443` vs `::1`).
        target_ip.is_some_and(|ip| grant.host().parse::<IpAddr>().ok() == Some(ip))
    })
}

fn allows_socket_target(sys: &System, auth_host: &str, port: u16) -> bool {
    if sys.access.allows_socket(auth_host, port) {
        return true;
    }
    caps_allow_socket(&sys.access.declared, auth_host, port)
        && sys
            .access
            .granted
            .as_ref()
            .is_none_or(|g| caps_allow_socket(g, auth_host, port))
}

/// Authorizes HTTP connectivity probing (`httpProbe`) against `capabilities.network` (`hosts`/`http`)
/// using the WHATWG-canonicalized URL that the probe will connect to.
pub fn authorize_http_probe_access(sys: &System, url: &str) -> Result<(), NetCfgError> {
    authorize_http_probe_url(sys, url).map(|_| ())
}

fn authorize_http_probe_url(sys: &System, url: &str) -> Result<String, NetCfgError> {
    if url.starts_with("asset:") {
        return Err(NetCfgError::AccessDenied {
            message: format!(
                "nsh-netcfg.httpProbe({url}) is not granted by capabilities.network in nsh.json"
            ),
            permission: "network".to_owned(),
            resource: url.to_owned(),
        });
    }
    if sys.access.is_unrestricted() {
        return Ok(url.to_owned());
    }
    if let Some(canonical) = sys.access.http_url("GET", url) {
        return Ok(canonical.into_owned());
    }
    Err(NetCfgError::AccessDenied {
        message: format!("nsh-netcfg.httpProbe({url}) is not granted by capabilities.network in nsh.json"),
        permission: "network".to_owned(),
        resource: url.to_owned(),
    })
}

/// Authorizes DNS resolution (`dnsResolve`) against `capabilities.network.hosts` or
/// `capabilities.application`.
pub fn authorize_dns_resolve_access(sys: &System, host: &str) -> Result<(), NetCfgError> {
    authorize_dns_resolve_target(sys, host).map(|_| ())
}

fn authorize_dns_resolve_target(sys: &System, host: &str) -> Result<String, NetCfgError> {
    let (auth_host, connect_host) = canonicalize_connect_host(host)?;
    if sys.access.is_unrestricted() || sys.access.allows_application() {
        return Ok(connect_host);
    }
    if connect_host.contains('%') {
        return Err(NetCfgError::AccessDenied {
            message: format!(
                "nsh-netcfg.dnsResolve({connect_host}) is not permitted: scoped IPv6 zone targets require unrestricted or application access"
            ),
            permission: "network".to_owned(),
            resource: connect_host,
        });
    }
    let dns_allowed_by_caps =
        |caps: &Capabilities| caps.application || caps_allow_network_host(caps, &auth_host);
    if dns_allowed_by_caps(&sys.access.declared)
        && sys.access.granted.as_ref().is_none_or(dns_allowed_by_caps)
    {
        return Ok(connect_host);
    }
    Err(NetCfgError::AccessDenied {
        message: format!(
            "nsh-netcfg.dnsResolve({auth_host}) is not granted: allow `{auth_host}` in capabilities.network.hosts or grant `\"application\": true`"
        ),
        permission: "network".to_owned(),
        resource: auth_host,
    })
}

fn caps_allow_network_host(caps: &Capabilities, host: &str) -> bool {
    let normalized = host.trim_end_matches('.').to_ascii_lowercase();
    let target_ip = normalized.parse::<IpAddr>().ok();
    caps.network.hosts.iter().any(|p| {
        if p.matches(&normalized) {
            return true;
        }
        if let Some(ip) = target_ip {
            let raw = p.as_str().trim();
            let unbracketed = raw
                .strip_prefix('[')
                .and_then(|s| s.strip_suffix(']'))
                .unwrap_or(raw);
            if unbracketed.parse::<IpAddr>().ok() == Some(ip) {
                return true;
            }
        }
        false
    })
}

fn format_host_port(host: &str, port: u16) -> String {
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

/// Network configuration, proxy management, PAC rule engine, host stack inspection, and active
/// network diagnostics module exposed to Native Shell JS/TSX applications.
#[module]
#[derive(Default)]
#[non_exhaustive]
pub struct NetCfg;

#[module]
impl NetCfg {
    // -----------------------------------------------------------------------
    // 1. System Proxy Inspection, Mutation & Transactional ProxyGuard
    // -----------------------------------------------------------------------

    /// Reads the active host system proxy configuration (HTTP, HTTPS, SOCKS5, PAC URL, bypass list).
    pub fn get_system_proxy(sys: System) -> Result<SystemProxyConfig, JsError> {
        authorize_application_access(&sys, "getSystemProxy").map_err(JsError::from)?;
        libnetcfg::get_system_proxy().map_err(JsError::from)
    }

    /// Applies a new host system proxy configuration.
    pub fn set_system_proxy(update: SystemProxyUpdate, sys: System) -> Result<SystemProxyConfig, JsError> {
        authorize_application_access(&sys, "setSystemProxy").map_err(JsError::from)?;
        let local = sys.locals.get::<NetCfgLocal>();
        with_global_proxy_write_access(local.vm_id, || libnetcfg::set_system_proxy(&update))
            .map_err(JsError::from)
    }

    /// Disables and clears the host system proxy configuration.
    pub fn clear_system_proxy(
        network_service: Option<String>,
        sys: System,
    ) -> Result<SystemProxyConfig, JsError> {
        authorize_application_access(&sys, "clearSystemProxy").map_err(JsError::from)?;
        let local = sys.locals.get::<NetCfgLocal>();
        with_global_proxy_write_access(local.vm_id, || libnetcfg::clear_system_proxy(network_service))
            .map_err(JsError::from)
    }

    /// Snapshots the prior system proxy configuration, applies `update`, and returns a handle that
    /// restores the snapshot when [`Self::restore_proxy_override`] is called or when the VM exits.
    pub fn acquire_proxy_override(
        update: SystemProxyUpdate,
        sys: System,
    ) -> Result<ProxyOverrideInfo, JsError> {
        authorize_application_access(&sys, "acquireProxyOverride").map_err(JsError::from)?;
        let local = sys.locals.get::<NetCfgLocal>();
        acquire_global_proxy_owner(local.vm_id).map_err(JsError::from)?;
        let guard = match ProxyGuard::acquire(&update) {
            Ok(g) => g,
            Err(err) => {
                release_global_proxy_owner(local.vm_id);
                return Err(JsError::from(err));
            },
        };
        let seq = local.next_id.get().wrapping_add(1);
        local.next_id.set(seq);
        let guard_id = format!("proxy-guard-{seq}");
        let info = ProxyOverrideInfo {
            guard_id: guard_id.clone(),
            previous: guard.previous().clone(),
            applied: guard.applied().clone(),
            active: guard.is_active(),
        };
        local.overrides.borrow_mut().push(ActiveOverride {
            info: info.clone(),
            guard,
        });
        Ok(info)
    }

    /// Restores the snapshotted system proxy configuration for `guard_id` and releases the guard.
    ///
    /// Overrides must be restored in reverse acquisition order (LIFO) so nested overrides cannot
    /// clobber an already-restored baseline.
    pub fn restore_proxy_override(guard_id: String, sys: System) -> Result<SystemProxyConfig, JsError> {
        authorize_application_access(&sys, "restoreProxyOverride").map_err(JsError::from)?;
        let local = sys.locals.get::<NetCfgLocal>();
        let mut entry = {
            let mut stack = local.overrides.borrow_mut();
            let Some(pos) = stack.iter().position(|item| item.info.guard_id == guard_id) else {
                return Err(JsError::from(NetCfgError::InvalidInput(format!(
                    "unknown or already restored proxy override `{guard_id}`"
                ))));
            };
            if pos + 1 != stack.len() {
                let newer = &stack[stack.len() - 1].info.guard_id;
                return Err(JsError::from(NetCfgError::InvalidInput(format!(
                    "cannot restore proxy override `{guard_id}` while newer override `{newer}` is still active; restore in LIFO order"
                ))));
            }
            stack.pop().expect("checked non-empty")
        };

        match entry.guard.restore() {
            Ok(restored) => {
                release_global_proxy_owner(local.vm_id);
                Ok(restored)
            },
            Err(err) => {
                // Keep the handle active so callers can retry or VM close can compensate.
                local.overrides.borrow_mut().push(entry);
                Err(JsError::from(err))
            },
        }
    }

    /// Lists all currently active transactional proxy override handles in this VM session.
    pub fn active_proxy_overrides(sys: System) -> Result<Vec<ProxyOverrideInfo>, JsError> {
        authorize_application_access(&sys, "activeProxyOverrides").map_err(JsError::from)?;
        let local = sys.locals.get::<NetCfgLocal>();
        let list = local
            .overrides
            .borrow()
            .iter()
            .map(|entry| entry.info.clone())
            .collect();
        Ok(list)
    }

    // -----------------------------------------------------------------------
    // 2. Pure-Rust Bypass Matcher & PAC Rule Engine (no I/O, always permitted)
    // -----------------------------------------------------------------------

    /// Returns `true` if `host_or_url` matches any rule in `bypass_list` (`no_proxy` / CIDR / `<local>`),
    /// enforcing a deterministic work budget on wildcard patterns.
    pub fn should_bypass(host_or_url: String, bypass_list: Vec<String>) -> Result<bool, JsError> {
        libnetcfg::rules::try_should_bypass(&host_or_url, &bypass_list).map_err(JsError::from)
    }

    /// Evaluates `url` against an ordered list of proxy routing rules.
    pub fn evaluate_proxy_rules(url: String, rules: Vec<ProxyRule>) -> Result<ProxyDecision, JsError> {
        libnetcfg::evaluate_proxy_rules(&url, &rules).map_err(JsError::from)
    }

    /// PAC helper `shExpMatch(text, pattern)` supporting `*` and `?` shell wildcards with a bounded
    /// work budget to prevent VM stalls on adversarial patterns.
    pub fn sh_exp_match(text: String, pattern: String) -> Result<bool, JsError> {
        libnetcfg::rules::try_sh_exp_match(&text, &pattern).map_err(JsError::from)
    }

    /// PAC helper `isInNet(hostOrIp, pattern, mask)` supporting IPv4/IPv6 masks and CIDR.
    pub fn is_in_net(host_or_ip: String, pattern: String, mask: String) -> bool {
        libnetcfg::is_in_net(&host_or_ip, &pattern, &mask)
    }

    /// Returns `true` if IPv4 or IPv6 address `ip` belongs to `cidr`.
    pub fn is_in_cidr(ip: String, cidr: String) -> bool {
        libnetcfg::is_in_cidr(&ip, &cidr)
    }

    /// PAC helper `dnsDomainIs(host, domain)` (case-insensitive domain suffix match).
    pub fn dns_domain_is(host: String, domain: String) -> bool {
        libnetcfg::dns_domain_is(&host, &domain)
    }

    /// PAC helper `isPlainHostName(host)` (true when hostname has no dots and is not an IPv6 literal).
    pub fn is_plain_host_name(host: String) -> bool {
        libnetcfg::is_plain_host_name(&host)
    }

    /// PAC helper `localHostOrDomainIs(host, hostdom)`.
    pub fn local_host_or_domain_is(host: String, hostdom: String) -> bool {
        libnetcfg::local_host_or_domain_is(&host, &hostdom)
    }

    // -----------------------------------------------------------------------
    // 3. Host Network Stack Inspection
    // -----------------------------------------------------------------------

    /// Returns active host IPv4 and IPv6 routing table entries.
    pub fn routes(sys: System) -> Result<Vec<RouteEntry>, JsError> {
        authorize_application_access(&sys, "routes").map_err(JsError::from)?;
        Ok(libnetcfg::routes())
    }

    /// Returns host DNS resolver configuration (nameservers, search domains, options).
    pub fn dns_config(sys: System) -> Result<DnsConfig, JsError> {
        authorize_application_access(&sys, "dnsConfig").map_err(JsError::from)?;
        Ok(libnetcfg::dns_config())
    }

    /// Returns parsed entries from the system hosts file (`/etc/hosts` or Windows `hosts`).
    pub fn hosts_entries(sys: System) -> Result<Vec<HostEntry>, JsError> {
        authorize_application_access(&sys, "hostsEntries").map_err(JsError::from)?;
        Ok(libnetcfg::hosts_entries())
    }

    /// Looks up `hostname` in the system hosts file and returns matching IP addresses.
    pub fn lookup_hosts(hostname: String, sys: System) -> Result<Vec<String>, JsError> {
        authorize_application_access(&sys, "lookupHosts").map_err(JsError::from)?;
        Ok(libnetcfg::lookup_hosts(&hostname))
    }

    /// Returns local listening TCP sockets and bound UDP sockets.
    pub fn listening_ports(sys: System) -> Result<Vec<ListeningSocket>, JsError> {
        authorize_application_access(&sys, "listeningPorts").map_err(JsError::from)?;
        Ok(libnetcfg::listening_ports())
    }

    /// Returns a combined snapshot of system proxy, routing tables, DNS config, hosts, and listening sockets.
    pub fn snapshot(sys: System) -> Result<NetworkStackSnapshot, JsError> {
        authorize_application_access(&sys, "snapshot").map_err(JsError::from)?;
        Ok(libnetcfg::network_stack_snapshot())
    }

    // -----------------------------------------------------------------------
    // 4. Active Async Network Diagnostics
    // -----------------------------------------------------------------------

    /// Performs an active async TCP connect latency probe to `host:port`.
    pub async fn tcp_ping(
        host: String,
        port: u16,
        timeout_ms: Option<u32>,
        sys: System,
    ) -> Result<TcpPingResult, JsError> {
        let target_host = authorize_tcp_socket_target(&sys, &host, port).map_err(JsError::from)?;
        let timeout = timeout_ms.unwrap_or(DEFAULT_DIAGNOSTIC_TIMEOUT_MS);
        libnetcfg::tcp_ping(&target_host, port, timeout)
            .await
            .map_err(JsError::from)
    }

    /// Performs an active async DNS resolution lookup for `host`.
    pub async fn dns_resolve(host: String, sys: System) -> Result<DnsResolveResult, JsError> {
        let target_host = authorize_dns_resolve_target(&sys, &host).map_err(JsError::from)?;
        libnetcfg::dns_resolve(&target_host).await.map_err(JsError::from)
    }

    /// Performs a live TLS handshake to `host:port` and returns negotiated protocol, cipher suite,
    /// and parsed peer X.509 certificate metadata.
    pub async fn tls_inspect(
        host: String,
        port: u16,
        options: Option<TlsInspectOptions>,
        sys: System,
    ) -> Result<TlsInspectResult, JsError> {
        let target_host = authorize_tls_inspect_target(&sys, &host, port).map_err(JsError::from)?;
        libnetcfg::tls_inspect(&target_host, port, options.unwrap_or_default())
            .await
            .map_err(JsError::from)
    }

    /// Performs a lightweight HTTP/1.1 connectivity or captive-portal probe without auto-following redirects.
    pub async fn http_probe(
        url: String,
        timeout_ms: Option<u32>,
        sys: System,
    ) -> Result<HttpProbeResult, JsError> {
        let authorized_url = authorize_http_probe_url(&sys, &url).map_err(JsError::from)?;
        let timeout = timeout_ms.unwrap_or(DEFAULT_DIAGNOSTIC_TIMEOUT_MS);
        libnetcfg::http_probe(&authorized_url, timeout)
            .await
            .map_err(JsError::from)
    }
}
