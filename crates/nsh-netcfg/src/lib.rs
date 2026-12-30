//! Native Shell (`nshm`) network configuration, system proxy management, PAC rule engine,
//! host network stack inspection, and active diagnostics module backed by [`libnetcfg`].
//!
//! Re-exports the pure-Rust [`libnetcfg`] API and exposes the [`NetCfg`] JS/TSX module under
//! `"nsh-netcfg"` with Native Shell capability sandbox enforcement.

#![deny(missing_docs)]
#![forbid(unsafe_code)]
#![deny(unsafe_op_in_unsafe_fn)]

#[cfg(feature = "nsh")]
pub mod nsh_api;

pub use libnetcfg::{
    DnsConfig, DnsResolveResult, FileProxyBackend, HostEntry, HttpHeaderEntry, HttpProbeResult, IpFamily,
    ListeningSocket, NetCfgError, NetworkStackSnapshot, ProxyActionKind, ProxyBackend, ProxyDecision,
    ProxyEndpoint, ProxyGuard, ProxyOverrideInfo, ProxyRule, ProxyRuleKind, ProxySource, RouteEntry,
    SocketProtocol, SystemProxyBackend, SystemProxyConfig, SystemProxyUpdate, TcpPingResult, TlsCertInfo,
    TlsInspectOptions, TlsInspectResult, clear_system_proxy, diagnostics, dns_config, dns_domain_is,
    dns_resolve, error, evaluate_proxy_rules, format_windows_proxy_server, get_system_proxy, hosts_entries,
    http_probe, is_in_cidr, is_in_net, is_plain_host_name, listening_ports, local_host_or_domain_is,
    lookup_host_in_entries, lookup_hosts, network_stack_snapshot, parse_bsd_netstat_routes,
    parse_bypass_list, parse_gsettings_string_array, parse_hosts_file, parse_http_response_head,
    parse_netstat_listening, parse_proc_net_ipv6_route, parse_proc_net_route, parse_proc_net_sockets,
    parse_proxy_url, parse_resolv_conf, parse_scutil_dns, parse_scutil_proxy_output,
    parse_windows_proxy_values, parse_windows_route_print, parse_x509_der, proxy, read_env_proxy,
    read_proxy_from_env_map, routes, rules, run_on_tokio, set_system_proxy, sh_exp_match, should_bypass,
    stack, system_hosts_path, tcp_ping, tls_inspect, types, validate_proxy_update,
};
#[cfg(feature = "nsh")]
pub use nsh_api::{
    NetCfg, authorize_application_access, authorize_dns_resolve_access, authorize_http_probe_access,
    authorize_tcp_socket_access, authorize_tls_inspect_access,
};

/// Native Shell (`nshm`) entry point exporting `NetCfg` under `"nsh-netcfg"`.
#[cfg(feature = "nsh")]
#[nsh_core::element::native_module("nsh-netcfg")]
fn native(registry: &mut nsh_core::element::Registry) {
    registry.module::<nsh_api::NetCfg>();
}
