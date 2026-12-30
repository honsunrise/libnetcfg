//! Normalized network configuration, proxy, PAC rule, host stack, and diagnostic data models.
//!
//! All numeric fields use `u16`, `u32`, `u64`, `i32`, `i64`, or `f64` for full compatibility with
//! Native Shell `JsObject` bindings when the optional `nsh` feature is enabled.

#[cfg(feature = "nsh")]
use nsh_core::element::{JsObject, PropEnum};
use serde::{Deserialize, Serialize};

/// Origin backend for system proxy settings.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[cfg_attr(feature = "nsh", derive(PropEnum))]
pub enum ProxySource {
    /// Standard environment variables (`HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`, `NO_PROXY`).
    Env,
    /// Linux GNOME desktop settings (`org.gnome.system.proxy` via `gsettings`).
    Gnome,
    /// Linux KDE Plasma settings (`kioslaverc` via `kreadconfig`/`kwriteconfig`).
    Kde,
    /// macOS SystemConfiguration / `networksetup` settings.
    #[cfg_attr(feature = "nsh", prop(rename = "macos-sc"))]
    MacosSc,
    /// Windows Internet Settings registry key (`HKCU\...\Internet Settings`).
    #[cfg_attr(feature = "nsh", prop(rename = "windows-reg"))]
    WindowsReg,
    /// File-backed transactional store (used for isolated profiles and recovery journals).
    File,
    /// No active proxy source configured.
    #[default]
    None,
}

/// Host and port endpoint for a single proxy protocol.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "nsh", derive(JsObject))]
pub struct ProxyEndpoint {
    /// Proxy hostname or IP address.
    pub host: String,
    /// Proxy TCP port (`1..=65535`).
    pub port: u16,
    /// Whether this protocol proxy endpoint is currently enabled.
    pub enabled: bool,
}

/// Current host system proxy configuration snapshot.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "nsh", derive(JsObject))]
pub struct SystemProxyConfig {
    /// Whether any proxy mode (manual or PAC) is enabled.
    pub enabled: bool,
    /// Backend that supplied this proxy configuration.
    pub source: ProxySource,
    /// HTTP proxy endpoint, if configured.
    pub http: Option<ProxyEndpoint>,
    /// HTTPS proxy endpoint, if configured.
    pub https: Option<ProxyEndpoint>,
    /// SOCKS5 proxy endpoint, if configured.
    pub socks5: Option<ProxyEndpoint>,
    /// Proxy Auto-Config (PAC) script URL, if configured.
    pub pac_url: Option<String>,
    /// Host, domain, CIDR, and `<local>` bypass patterns (`no_proxy`).
    pub bypass: Vec<String>,
    /// Platform network service name when applicable (for example `"Wi-Fi"` on macOS).
    pub network_service: Option<String>,
}

/// Desired system proxy configuration to apply via `set_system_proxy` or `ProxyGuard`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "nsh", derive(JsObject))]
pub struct SystemProxyUpdate {
    /// Whether system proxy routing should be enabled.
    pub enabled: bool,
    /// Optional HTTP proxy endpoint.
    pub http: Option<ProxyEndpoint>,
    /// Optional HTTPS proxy endpoint.
    pub https: Option<ProxyEndpoint>,
    /// Optional SOCKS5 proxy endpoint.
    pub socks5: Option<ProxyEndpoint>,
    /// Optional PAC auto-configuration URL.
    pub pac_url: Option<String>,
    /// Bypass host/domain/CIDR patterns (`no_proxy`).
    pub bypass: Vec<String>,
    /// Optional target network service name (for example `"Wi-Fi"` on macOS).
    pub network_service: Option<String>,
    /// Optional explicit backend selection; auto-detected when omitted.
    pub backend: Option<ProxySource>,
}

/// Metadata describing an active transactional system proxy override handle.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "nsh", derive(JsObject))]
pub struct ProxyOverrideInfo {
    /// Stable identifier for restoring this override handle.
    pub guard_id: String,
    /// Snapshot of the system proxy state prior to acquiring the override.
    pub previous: SystemProxyConfig,
    /// Effective proxy configuration applied by the override.
    pub applied: SystemProxyConfig,
    /// Whether the override is still active (not yet restored).
    pub active: bool,
}

/// Match predicate kind for a proxy routing rule.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[cfg_attr(feature = "nsh", derive(PropEnum))]
pub enum ProxyRuleKind {
    /// Exact hostname match (case-insensitive).
    #[cfg_attr(feature = "nsh", prop(rename = "exact-domain"))]
    ExactDomain,
    /// Domain suffix match (matches the domain itself and all subdomains).
    #[default]
    #[cfg_attr(feature = "nsh", prop(rename = "domain-suffix"))]
    DomainSuffix,
    /// Case-insensitive substring match against the hostname.
    #[cfg_attr(feature = "nsh", prop(rename = "domain-keyword"))]
    DomainKeyword,
    /// Shell wildcard pattern (`*`, `?`) matched against the hostname.
    #[cfg_attr(feature = "nsh", prop(rename = "host-glob"))]
    HostGlob,
    /// IPv4 or IPv6 CIDR network match (for example `"10.0.0.0/8"` or `"fc00::/7"`).
    Cidr,
    /// Exact IPv4 or IPv6 address match.
    #[cfg_attr(feature = "nsh", prop(rename = "ip-exact"))]
    IpExact,
    /// Exact port, comma-separated ports, or inclusive range (for example `"443"`, `"8000-8090"`).
    Port,
    /// URL scheme match (for example `"https"`, `"wss"`).
    Scheme,
    /// Unconditional fallback rule matching every request.
    All,
}

/// Routing action returned by proxy rule evaluation.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[cfg_attr(feature = "nsh", derive(PropEnum))]
pub enum ProxyActionKind {
    /// Connect directly without a proxy.
    #[default]
    Direct,
    /// Forward through the rule's target proxy endpoint.
    Proxy,
    /// Reject/block the connection.
    Reject,
}

/// Single ordered rule evaluated by [`crate::evaluate_proxy_rules`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "nsh", derive(JsObject))]
pub struct ProxyRule {
    /// Optional human-readable label for diagnostics.
    pub name: Option<String>,
    /// Match predicate kind.
    pub kind: ProxyRuleKind,
    /// Pattern string interpreted according to `kind`.
    pub pattern: String,
    /// Action taken when this rule matches.
    pub action: ProxyActionKind,
    /// Upstream proxy specification when `action` is `Proxy` (for example `"http://127.0.0.1:7890"`).
    pub proxy: Option<String>,
}

/// Result of evaluating a URL against an ordered list of [`ProxyRule`]s.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "nsh", derive(JsObject))]
pub struct ProxyDecision {
    /// Normalized input URL.
    pub url: String,
    /// Normalized target host (lowercase, brackets stripped for IPv6).
    pub host: String,
    /// Effective target TCP port.
    pub port: u16,
    /// Normalized lowercase URL scheme.
    pub scheme: String,
    /// Decided routing action.
    pub action: ProxyActionKind,
    /// Selected proxy endpoint when `action` is `Proxy`.
    pub proxy: Option<String>,
    /// Zero-based index of the matching rule, if any.
    pub matched_rule_index: Option<u32>,
    /// Optional name of the matching rule, if any.
    pub matched_rule_name: Option<String>,
    /// Pattern string of the matching rule, if any.
    pub matched_pattern: Option<String>,
}

/// IP address family.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[cfg_attr(feature = "nsh", derive(PropEnum))]
pub enum IpFamily {
    /// Internet Protocol version 4.
    #[default]
    Ipv4,
    /// Internet Protocol version 6.
    Ipv6,
}

/// Normalized host routing table entry.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "nsh", derive(JsObject))]
pub struct RouteEntry {
    /// Address family (`ipv4` or `ipv6`).
    pub family: IpFamily,
    /// Destination network address.
    pub destination: String,
    /// Network prefix length (`0..=32` for IPv4, `0..=128` for IPv6).
    pub prefix_len: u16,
    /// Dotted netmask when applicable (IPv4 routes).
    pub netmask: Option<String>,
    /// Next-hop gateway address, or `None` for on-link routes.
    pub gateway: Option<String>,
    /// Outgoing network interface name or index.
    pub interface: String,
    /// Route metric / priority (lower values are preferred).
    pub metric: u32,
    /// True when this entry represents a default route (`0.0.0.0/0` or `::/0`).
    pub is_default: bool,
    /// Normalized route flags string (for example `"UG"` or `"U"`).
    pub flags: String,
}

/// Host DNS resolver configuration.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "nsh", derive(JsObject))]
pub struct DnsConfig {
    /// Ordered list of configured DNS nameserver IP addresses.
    pub nameservers: Vec<String>,
    /// Ordered list of DNS search domains.
    pub search_domains: Vec<String>,
    /// Resolver options (for example `"edns0"`, `"trust-ad"`, `"ndots:5"`).
    pub options: Vec<String>,
    /// Configuration source identifier (for example `"/etc/resolv.conf"`, `"scutil"`, `"win32-iphelper"`).
    pub source: String,
}

/// Parsed entry from the system hosts file (`/etc/hosts` or Windows `hosts`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "nsh", derive(JsObject))]
pub struct HostEntry {
    /// Mapped IPv4 or IPv6 address.
    pub ip: String,
    /// Canonical hostname and aliases mapped to `ip`.
    pub hostnames: Vec<String>,
    /// Optional trailing `#` comment on the same line.
    pub comment: Option<String>,
}

/// Transport protocol for a local listening socket.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[cfg_attr(feature = "nsh", derive(PropEnum))]
pub enum SocketProtocol {
    /// IPv4 TCP socket.
    #[default]
    Tcp,
    /// IPv6 TCP socket.
    Tcp6,
    /// IPv4 UDP socket.
    Udp,
    /// IPv6 UDP socket.
    Udp6,
}

/// Local listening or bound TCP/UDP socket entry.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "nsh", derive(JsObject))]
pub struct ListeningSocket {
    /// Socket protocol and address family.
    pub protocol: SocketProtocol,
    /// Bound local IP address.
    pub local_address: String,
    /// Bound local port number.
    pub port: u16,
    /// Normalized socket state (for example `"LISTEN"` or `"BOUND"`).
    pub state: String,
}

/// Result of an active async TCP connectivity probe.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "nsh", derive(JsObject))]
pub struct TcpPingResult {
    /// Requested target hostname or IP.
    pub host: String,
    /// Requested target TCP port.
    pub port: u16,
    /// Whether the TCP three-way handshake succeeded.
    pub reachable: bool,
    /// Resolved peer IP address, if resolution succeeded.
    pub resolved_ip: Option<String>,
    /// Elapsed round-trip connect latency in milliseconds.
    pub latency_ms: f64,
    /// Classified error category when `reachable` is `false`.
    pub error_kind: Option<String>,
    /// Detailed error message when `reachable` is `false`.
    pub error_message: Option<String>,
}

/// Result of an active async DNS resolution lookup.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "nsh", derive(JsObject))]
pub struct DnsResolveResult {
    /// Queried hostname.
    pub host: String,
    /// Resolved IPv4 addresses.
    pub ipv4: Vec<String>,
    /// Resolved IPv6 addresses.
    pub ipv6: Vec<String>,
    /// Resolution latency in milliseconds.
    pub elapsed_ms: f64,
}

/// Options controlling [`crate::tls_inspect`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "nsh", derive(JsObject))]
pub struct TlsInspectOptions {
    /// Handshake timeout in milliseconds (defaults to `5000`).
    pub timeout_ms: Option<u32>,
    /// Optional SNI server name override (defaults to target `host`).
    pub server_name: Option<String>,
    /// Diagnostic mode: accept untrusted/self-signed peer certificates so their metadata can be inspected.
    pub insecure_skip_verify: Option<bool>,
}

/// Parsed X.509 leaf certificate metadata returned by [`crate::tls_inspect`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "nsh", derive(JsObject))]
pub struct TlsCertInfo {
    /// Certificate subject distinguished name.
    pub subject: String,
    /// Certificate issuer distinguished name.
    pub issuer: String,
    /// Subject Alternative Names (DNS names, IP addresses, URIs, email addresses).
    pub subject_alt_names: Vec<String>,
    /// Colon-separated uppercase hexadecimal serial number.
    pub serial_hex: String,
    /// Colon-separated uppercase SHA-256 fingerprint of the DER-encoded certificate.
    pub sha256_fingerprint: String,
    /// Validity start timestamp (Unix seconds).
    pub not_before_unix: i64,
    /// Validity end timestamp (Unix seconds).
    pub not_after_unix: i64,
    /// Validity start timestamp formatted in UTC ISO-8601.
    pub not_before_iso: String,
    /// Validity end timestamp formatted in UTC ISO-8601.
    pub not_after_iso: String,
    /// Whole days remaining until expiration (negative if expired).
    pub days_remaining: i64,
    /// Whether the certificate is currently outside its validity window.
    pub is_expired: bool,
    /// Whether the certificate subject equals its issuer.
    pub is_self_signed: bool,
    /// X.509 version number (`1`, `2`, or `3`).
    pub version: u16,
    /// Signature algorithm OID string.
    pub signature_algorithm: String,
}

/// Result of a live TLS handshake and certificate inspection.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "nsh", derive(JsObject))]
pub struct TlsInspectResult {
    /// Target host connected to.
    pub host: String,
    /// Target TCP port connected to.
    pub port: u16,
    /// Effective SNI server name presented in the ClientHello.
    pub server_name: String,
    /// Resolved peer IP address.
    pub resolved_ip: String,
    /// Whether peer certificate verification succeeded against trusted roots (`false` in insecure diagnostic mode).
    pub verified: bool,
    /// Negotiated TLS protocol version (for example `"TLSv1.3"` or `"TLSv1.2"`).
    pub protocol_version: String,
    /// Negotiated TLS cipher suite name.
    pub cipher_suite: String,
    /// Negotiated ALPN protocol, if any.
    pub alpn_protocol: Option<String>,
    /// Total TCP + TLS handshake latency in milliseconds.
    pub handshake_ms: f64,
    /// Parsed leaf peer certificate details.
    pub certificate: TlsCertInfo,
    /// Total number of certificates presented in the peer chain.
    pub chain_length: u32,
}

/// Single HTTP response header name/value pair.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "nsh", derive(JsObject))]
pub struct HttpHeaderEntry {
    /// Header name as sent by the server.
    pub name: String,
    /// Trimmed header value.
    pub value: String,
}

/// Result of an HTTP/1.1 connectivity or captive-portal probe.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "nsh", derive(JsObject))]
pub struct HttpProbeResult {
    /// Probed URL.
    pub url: String,
    /// Resolved peer IP address, if known.
    pub resolved_ip: Option<String>,
    /// HTTP response status code (for example `200`, `204`, `302`).
    pub status_code: u16,
    /// HTTP reason phrase (for example `"OK"`, `"Found"`).
    pub status_text: String,
    /// HTTP version string (for example `"HTTP/1.1"`).
    pub http_version: String,
    /// `Location` header value when the response is a redirect.
    pub redirect_location: Option<String>,
    /// `Content-Type` header value, if present.
    pub content_type: Option<String>,
    /// Parsed `Content-Length` header value, if present.
    pub content_length: Option<u64>,
    /// Total request-to-headers latency in milliseconds.
    pub latency_ms: f64,
    /// Response headers summary.
    pub headers: Vec<HttpHeaderEntry>,
    /// Negotiated TLS protocol version when probing an `https://` URL.
    pub tls_protocol: Option<String>,
}

/// Combined snapshot of host proxy configuration, routing table, DNS, hosts file, and listening sockets.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "nsh", derive(JsObject))]
pub struct NetworkStackSnapshot {
    /// Current system proxy configuration.
    pub proxy: SystemProxyConfig,
    /// Host IPv4 and IPv6 routing table entries.
    pub routes: Vec<RouteEntry>,
    /// Host DNS resolver configuration.
    pub dns: DnsConfig,
    /// Parsed entries from the system hosts file.
    pub hosts: Vec<HostEntry>,
    /// Local listening TCP and bound UDP sockets.
    pub listening_ports: Vec<ListeningSocket>,
}
