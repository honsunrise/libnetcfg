//! Pure-Rust cross-platform network configuration, system proxy management, PAC rule engine,
//! host network stack inspection, and active network diagnostics.
//!
//! By default `libnetcfg` has zero `nsh-core` dependency. Enable the optional `nsh` feature to
//! derive `JsObject` and `PropEnum` bindings for Native Shell modules.

#![deny(missing_docs)]
#![deny(unsafe_op_in_unsafe_fn)]

pub mod diagnostics;
pub mod error;
pub mod proxy;
pub mod rules;
pub mod stack;
pub mod types;

pub use diagnostics::{
    dns_resolve, http_probe, parse_http_response_head, parse_x509_der, run_on_tokio, tcp_ping, tls_inspect,
};
pub use error::NetCfgError;
pub use proxy::{
    FileProxyBackend, ProxyBackend, ProxyGuard, SystemProxyBackend, clear_system_proxy,
    format_windows_proxy_server, get_system_proxy, parse_bypass_list, parse_gsettings_string_array,
    parse_proxy_url, parse_scutil_proxy_output, parse_windows_proxy_values, read_env_proxy,
    read_proxy_from_env_map, set_system_proxy, validate_proxy_update,
};
pub use rules::{
    dns_domain_is, evaluate_proxy_rules, is_in_cidr, is_in_net, is_plain_host_name, local_host_or_domain_is,
    sh_exp_match, should_bypass,
};
pub use stack::{
    dns_config, hosts_entries, listening_ports, lookup_host_in_entries, lookup_hosts,
    parse_bsd_netstat_routes, parse_hosts_file, parse_netstat_listening, parse_proc_net_ipv6_route,
    parse_proc_net_route, parse_proc_net_sockets, parse_resolv_conf, parse_scutil_dns,
    parse_windows_route_print, routes, system_hosts_path,
};
pub use types::{
    DnsConfig, DnsResolveResult, HostEntry, HttpHeaderEntry, HttpProbeResult, IpFamily, ListeningSocket,
    NetworkStackSnapshot, ProxyActionKind, ProxyDecision, ProxyEndpoint, ProxyOverrideInfo, ProxyRule,
    ProxyRuleKind, ProxySource, RouteEntry, SocketProtocol, SystemProxyConfig, SystemProxyUpdate,
    TcpPingResult, TlsCertInfo, TlsInspectOptions, TlsInspectResult,
};

/// Collects a combined snapshot of the host system proxy, routing tables, DNS config, hosts file,
/// and local listening sockets.
pub fn network_stack_snapshot() -> NetworkStackSnapshot {
    NetworkStackSnapshot {
        proxy: get_system_proxy().unwrap_or_default(),
        routes: routes(),
        dns: dns_config(),
        hosts: hosts_entries(),
        listening_ports: listening_ports(),
    }
}
