//! Host network stack inspection: IPv4/IPv6 routing table, DNS resolver configuration,
//! system hosts file parsing & lookup, and local listening TCP/UDP sockets.

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;
#[cfg(any(target_os = "macos", windows))]
use std::process::Command;

use crate::types::{DnsConfig, HostEntry, IpFamily, ListeningSocket, RouteEntry, SocketProtocol};

/// Reads the active host IPv4 and IPv6 routing tables.
pub fn routes() -> Vec<RouteEntry> {
    #[cfg(target_os = "linux")]
    {
        let mut out = Vec::new();
        if let Ok(v4) = std::fs::read_to_string("/proc/net/route") {
            out.extend(parse_proc_net_route_endian(&v4, true));
        }
        if let Ok(v6) = std::fs::read_to_string("/proc/net/ipv6_route") {
            out.extend(parse_proc_net_ipv6_route(&v6));
        }
        out
    }

    #[cfg(target_os = "macos")]
    {
        Command::new("netstat")
            .args(["-rn"])
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| parse_bsd_netstat_routes(&String::from_utf8_lossy(&o.stdout)))
            .unwrap_or_default()
    }

    #[cfg(windows)]
    {
        win_dns::read_windows_routes().unwrap_or_else(|| {
            Command::new("route")
                .args(["print"])
                .output()
                .ok()
                .filter(|o| o.status.success())
                .map(|o| parse_windows_route_print(&String::from_utf8_lossy(&o.stdout)))
                .unwrap_or_default()
        })
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        Vec::new()
    }
}

/// Reads the active host DNS resolver configuration (nameservers, search domains, options).
pub fn dns_config() -> DnsConfig {
    #[cfg(target_os = "linux")]
    {
        if let Ok(raw) = std::fs::read("/etc/resolv.conf") {
            return parse_resolv_conf(&String::from_utf8_lossy(&raw), "/etc/resolv.conf");
        }
        DnsConfig {
            source: "/etc/resolv.conf".to_owned(),
            ..Default::default()
        }
    }

    #[cfg(target_os = "macos")]
    {
        if let Ok(out) = Command::new("scutil").arg("--dns").output()
            && out.status.success()
        {
            let parsed = parse_scutil_dns(&String::from_utf8_lossy(&out.stdout));
            if !parsed.nameservers.is_empty() || !parsed.search_domains.is_empty() {
                return parsed;
            }
        }
        if let Ok(raw) = std::fs::read("/etc/resolv.conf") {
            return parse_resolv_conf(&String::from_utf8_lossy(&raw), "/etc/resolv.conf");
        }
        DnsConfig {
            source: "scutil".to_owned(),
            ..Default::default()
        }
    }

    #[cfg(windows)]
    {
        win_dns::read_windows_dns_config()
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        DnsConfig::default()
    }
}

/// Returns the platform default path to the system hosts file.
pub fn system_hosts_path() -> PathBuf {
    #[cfg(windows)]
    {
        let root = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".to_owned());
        PathBuf::from(root)
            .join("System32")
            .join("drivers")
            .join("etc")
            .join("hosts")
    }

    #[cfg(not(windows))]
    {
        PathBuf::from("/etc/hosts")
    }
}

/// Reads and parses entries from the system hosts file (`/etc/hosts` or Windows `hosts`).
pub fn hosts_entries() -> Vec<HostEntry> {
    let path = system_hosts_path();
    std::fs::read(path)
        .map(|raw| parse_hosts_bytes(&raw))
        .unwrap_or_default()
}

/// Looks up `hostname` (case-insensitive) in the live system hosts file and returns matching IPs.
pub fn lookup_hosts(hostname: &str) -> Vec<String> {
    let entries = hosts_entries();
    lookup_host_in_entries(&entries, hostname)
}

/// Looks up `hostname` (case-insensitive) in a parsed slice of [`HostEntry`] items.
pub fn lookup_host_in_entries(entries: &[HostEntry], hostname: &str) -> Vec<String> {
    let needle = hostname.trim().trim_end_matches('.').to_ascii_lowercase();
    if needle.is_empty() {
        return Vec::new();
    }
    let mut seen = BTreeSet::new();
    let mut ips = Vec::new();
    for entry in entries {
        if entry
            .hostnames
            .iter()
            .any(|h| h.trim_end_matches('.').eq_ignore_ascii_case(&needle))
            && seen.insert(entry.ip.clone())
        {
            ips.push(entry.ip.clone());
        }
    }
    ips
}

/// Returns local listening TCP sockets and bound UDP sockets.
pub fn listening_ports() -> Vec<ListeningSocket> {
    #[cfg(target_os = "linux")]
    {
        let mut out = Vec::new();
        for (path, proto) in [
            ("/proc/net/tcp", SocketProtocol::Tcp),
            ("/proc/net/tcp6", SocketProtocol::Tcp6),
            ("/proc/net/udp", SocketProtocol::Udp),
            ("/proc/net/udp6", SocketProtocol::Udp6),
        ] {
            if let Ok(raw) = std::fs::read_to_string(path) {
                out.extend(parse_proc_net_sockets_endian(&raw, proto, true));
            }
        }
        out.sort_by(|a, b| {
            a.port
                .cmp(&b.port)
                .then_with(|| a.local_address.cmp(&b.local_address))
        });
        out
    }

    #[cfg(target_os = "macos")]
    {
        let mut out = Vec::new();
        for proto in ["tcp", "udp"] {
            if let Ok(res) = Command::new("netstat").args(["-an", "-p", proto]).output()
                && res.status.success()
            {
                out.extend(parse_netstat_listening(&String::from_utf8_lossy(&res.stdout)));
            }
        }
        out.sort_by(|a, b| {
            a.port
                .cmp(&b.port)
                .then_with(|| a.local_address.cmp(&b.local_address))
        });
        out
    }

    #[cfg(windows)]
    {
        if let Some(mut sockets) = win_dns::read_windows_listening_sockets() {
            sockets.sort_by(|a, b| {
                a.port
                    .cmp(&b.port)
                    .then_with(|| a.local_address.cmp(&b.local_address))
            });
            return sockets;
        }
        Command::new("netstat")
            .args(["-ano"])
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| parse_netstat_listening(&String::from_utf8_lossy(&o.stdout)))
            .unwrap_or_default()
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        Vec::new()
    }
}

// ---------------------------------------------------------------------------
// Pure parsers (cross-platform, deterministic, zero-mock testable)
// ---------------------------------------------------------------------------

/// Parses Linux `/proc/net/route` table contents into normalized IPv4 [`RouteEntry`] values
/// (little-endian host byte order for deterministic cross-platform fixtures).
pub fn parse_proc_net_route(content: &str) -> Vec<RouteEntry> {
    parse_proc_net_route_endian(content, false)
}

fn parse_proc_net_route_endian(content: &str, native_endian: bool) -> Vec<RouteEntry> {
    let mut entries = Vec::new();
    for line in content.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 8 {
            continue;
        }
        let iface = cols[0].to_owned();
        let Some(dest_ip) = parse_proc_ipv4_hex(cols[1], native_endian) else {
            continue;
        };
        let Some(gw_ip) = parse_proc_ipv4_hex(cols[2], native_endian) else {
            continue;
        };
        let flags_num = u32::from_str_radix(cols[3], 16).unwrap_or(0);
        // Only include active (`RTF_UP = 0x1`) routes.
        if (flags_num & 0x1) == 0 {
            continue;
        }
        let metric = cols[6].parse::<u32>().unwrap_or(0);
        let Some(mask_ip) = parse_proc_ipv4_hex(cols[7], native_endian) else {
            continue;
        };
        let prefix_len = u32::from(mask_ip).count_ones() as u16;
        let has_gateway = (flags_num & 0x2) != 0 && !gw_ip.is_unspecified();
        let is_default = dest_ip.is_unspecified() && prefix_len == 0;

        entries.push(RouteEntry {
            family: IpFamily::Ipv4,
            destination: dest_ip.to_string(),
            prefix_len,
            netmask: Some(mask_ip.to_string()),
            gateway: has_gateway.then(|| gw_ip.to_string()),
            interface: iface,
            metric,
            is_default,
            flags: format_linux_route_flags(flags_num),
        });
    }
    entries
}

/// Parses Linux `/proc/net/ipv6_route` table contents into normalized IPv6 [`RouteEntry`] values.
pub fn parse_proc_net_ipv6_route(content: &str) -> Vec<RouteEntry> {
    let mut entries = Vec::new();
    for line in content.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 10 {
            continue;
        }
        let Some(dest_ip) = parse_be_ipv6_hex(cols[0]) else {
            continue;
        };
        let Ok(prefix_len) = u16::from_str_radix(cols[1], 16) else {
            continue;
        };
        if prefix_len > 128 {
            continue;
        }
        let Ok(src_prefix_len) = u16::from_str_radix(cols[3], 16) else {
            continue;
        };
        let Some(gw_ip) = parse_be_ipv6_hex(cols[4]) else {
            continue;
        };
        let metric = u32::from_str_radix(cols[5], 16).unwrap_or(0);
        let flags_num = u32::from_str_radix(cols[8], 16).unwrap_or(0);
        if (flags_num & 0x1) == 0 {
            continue;
        }
        let iface = cols[9].to_owned();
        let has_gateway = (flags_num & 0x2) != 0 && !gw_ip.is_unspecified();
        // Source-specific IPv6 routes (`src_prefix_len > 0`, e.g. `default from 2001:db8:1::/64`)
        // only match traffic from that source prefix and are NOT unconditional default routes.
        let is_default = dest_ip.is_unspecified() && prefix_len == 0 && src_prefix_len == 0;
        let mut flags = format_linux_route_flags(flags_num);
        if src_prefix_len > 0 {
            flags.push('S');
        }

        entries.push(RouteEntry {
            family: IpFamily::Ipv6,
            destination: dest_ip.to_string(),
            prefix_len,
            netmask: None,
            gateway: has_gateway.then(|| gw_ip.to_string()),
            interface: iface,
            metric,
            is_default,
            flags,
        });
    }
    entries
}

/// Parses BSD / macOS `netstat -rn` output into normalized [`RouteEntry`] values.
pub fn parse_bsd_netstat_routes(content: &str) -> Vec<RouteEntry> {
    let mut entries = Vec::new();
    let mut current_family = IpFamily::Ipv4;

    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with("Internet6:") {
            current_family = IpFamily::Ipv6;
            continue;
        }
        if line.starts_with("Internet:") {
            current_family = IpFamily::Ipv4;
            continue;
        }
        if line.starts_with("Destination") || line.starts_with("Routing tables") {
            continue;
        }

        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 4 {
            continue;
        }
        let dest_raw = cols[0];
        let gw_raw = cols[1];
        let flags = cols[2].to_owned();
        let iface = cols[3].to_owned();

        let (destination, prefix_len, is_default) = if dest_raw == "default" {
            match current_family {
                IpFamily::Ipv4 => ("0.0.0.0".to_owned(), 0u16, true),
                IpFamily::Ipv6 => ("::".to_owned(), 0u16, true),
            }
        } else if let Some((addr, plen)) = dest_raw.split_once('/') {
            let Ok(prefix) = plen.parse::<u16>() else {
                continue;
            };
            let max_prefix = match current_family {
                IpFamily::Ipv4 => 32,
                IpFamily::Ipv6 => 128,
            };
            if prefix > max_prefix {
                continue;
            }
            let clean_addr = addr.split('%').next().unwrap_or(addr);
            let normalized_dest = if current_family == IpFamily::Ipv4 {
                normalize_bsd_ipv4_dest(clean_addr, Some(prefix))
                    .map(|(ip, _)| ip)
                    .unwrap_or_else(|| clean_addr.to_owned())
            } else {
                clean_addr.to_owned()
            };
            let is_def = prefix == 0 && (normalized_dest == "0.0.0.0" || normalized_dest == "::");
            (normalized_dest, prefix, is_def)
        } else {
            let clean_addr = dest_raw.split('%').next().unwrap_or(dest_raw);
            match current_family {
                IpFamily::Ipv4 => {
                    if let Some((ip, inferred_prefix)) = normalize_bsd_ipv4_dest(clean_addr, None) {
                        let is_def = inferred_prefix == 0 && ip == "0.0.0.0";
                        (ip, inferred_prefix, is_def)
                    } else {
                        (clean_addr.to_owned(), 32, false)
                    }
                },
                IpFamily::Ipv6 => (clean_addr.to_owned(), 128, false),
            }
        };

        let gateway =
            if !flags.contains('G') || gw_raw.starts_with("link#") || gw_raw == "lo0" || gw_raw == "*" {
                None
            } else {
                Some(gw_raw.split('%').next().unwrap_or(gw_raw).to_owned())
            };

        entries.push(RouteEntry {
            family: current_family,
            destination,
            prefix_len,
            netmask: (current_family == IpFamily::Ipv4).then(|| prefix_to_ipv4_mask(prefix_len)),
            gateway,
            interface: iface,
            metric: 0,
            is_default,
            flags,
        });
    }
    entries
}

/// Parses Windows `route print` output into normalized [`RouteEntry`] values.
pub fn parse_windows_route_print(content: &str) -> Vec<RouteEntry> {
    let mut entries = Vec::new();
    let mut in_v4 = false;
    let mut in_v6 = false;

    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.contains("IPv4 Route Table") {
            in_v4 = true;
            in_v6 = false;
            continue;
        }
        if line.contains("IPv6 Route Table") {
            in_v4 = false;
            in_v6 = true;
            continue;
        }
        if line.starts_with("Persistent Routes:") {
            in_v4 = false;
            in_v6 = false;
            continue;
        }
        if line.starts_with("====") {
            continue;
        }
        let cols: Vec<&str> = line.split_whitespace().collect();
        if in_v4 && cols.len() >= 5 {
            let Ok(dest) = cols[0].parse::<Ipv4Addr>() else {
                continue;
            };
            let Ok(mask) = cols[1].parse::<Ipv4Addr>() else {
                continue;
            };
            let prefix_len = u32::from(mask).count_ones() as u16;
            let gateway = if cols[2].eq_ignore_ascii_case("On-link") {
                None
            } else {
                Some(cols[2].to_owned())
            };
            let iface = cols[3].to_owned();
            let metric = cols[4].parse::<u32>().unwrap_or(0);
            let is_default = dest.is_unspecified() && prefix_len == 0;
            entries.push(RouteEntry {
                family: IpFamily::Ipv4,
                destination: dest.to_string(),
                prefix_len,
                netmask: Some(mask.to_string()),
                gateway: gateway.clone(),
                interface: iface,
                metric,
                is_default,
                flags: if gateway.is_some() {
                    "UG".to_owned()
                } else {
                    "U".to_owned()
                },
            });
        } else if in_v6 && cols.len() >= 4 {
            let Ok(iface_idx) = cols[0].parse::<u32>() else {
                continue;
            };
            let Ok(metric) = cols[1].parse::<u32>() else {
                continue;
            };
            let Some((dest_str, plen_str)) = cols[2].split_once('/') else {
                continue;
            };
            let Ok(dest) = dest_str.parse::<Ipv6Addr>() else {
                continue;
            };
            let Ok(prefix_len) = plen_str.parse::<u16>() else {
                continue;
            };
            if prefix_len > 128 {
                continue;
            }
            let gateway = if cols[3].eq_ignore_ascii_case("On-link") {
                None
            } else {
                Some(cols[3].to_owned())
            };
            let is_default = dest.is_unspecified() && prefix_len == 0;
            entries.push(RouteEntry {
                family: IpFamily::Ipv6,
                destination: dest.to_string(),
                prefix_len,
                netmask: None,
                gateway: gateway.clone(),
                interface: format!("if{iface_idx}"),
                metric,
                is_default,
                flags: if gateway.is_some() {
                    "UG".to_owned()
                } else {
                    "U".to_owned()
                },
            });
        }
    }
    entries
}

/// Parses Unix `/etc/resolv.conf` contents into a [`DnsConfig`].
pub fn parse_resolv_conf(content: &str, source: &str) -> DnsConfig {
    let mut nameservers = Vec::new();
    let mut search_domains = Vec::new();
    let mut options = Vec::new();

    for raw_line in content.lines() {
        let stripped = raw_line.split(['#', ';']).next().unwrap_or("").trim();
        if stripped.is_empty() {
            continue;
        }
        let mut parts = stripped.split_whitespace();
        let Some(directive) = parts.next() else {
            continue;
        };
        match directive {
            "nameserver" => {
                if let Some(ns) = parts.next()
                    && ns.split('%').next().unwrap_or(ns).parse::<IpAddr>().is_ok()
                    && !nameservers.iter().any(|existing| existing == ns)
                {
                    nameservers.push(ns.to_owned());
                }
            },
            "search" => {
                // Per resolv.conf(5), `search` and `domain` are mutually exclusive; last one wins.
                search_domains.clear();
                for dom in parts {
                    let clean = dom.trim_end_matches('.');
                    if !clean.is_empty() && !search_domains.iter().any(|d| d == clean) {
                        search_domains.push(clean.to_owned());
                    }
                }
            },
            "domain" => {
                search_domains.clear();
                if let Some(dom) = parts.next() {
                    let clean = dom.trim_end_matches('.');
                    if !clean.is_empty() {
                        search_domains.push(clean.to_owned());
                    }
                }
            },
            "options" => {
                for opt in parts {
                    if !options.iter().any(|o| o == opt) {
                        options.push(opt.to_owned());
                    }
                }
            },
            _ => {},
        }
    }

    DnsConfig {
        nameservers,
        search_domains,
        options,
        source: source.to_owned(),
    }
}

/// Parses macOS `scutil --dns` output into a [`DnsConfig`].
pub fn parse_scutil_dns(content: &str) -> DnsConfig {
    let mut nameservers = Vec::new();
    let mut search_domains = Vec::new();

    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.starts_with("nameserver[")
            && let Some((_, val)) = line.split_once(':')
        {
            let ns = val.trim();
            if !ns.is_empty() && !nameservers.iter().any(|x| x == ns) {
                nameservers.push(ns.to_owned());
            }
        } else if line.starts_with("search domain[")
            && let Some((_, val)) = line.split_once(':')
        {
            let dom = val.trim().trim_end_matches('.');
            if !dom.is_empty() && !search_domains.iter().any(|x| x == dom) {
                search_domains.push(dom.to_owned());
            }
        }
    }

    DnsConfig {
        nameservers,
        search_domains,
        options: Vec::new(),
        source: "scutil".to_owned(),
    }
}

/// Parses `/etc/hosts` or Windows `hosts` file contents into [`HostEntry`] values.
pub fn parse_hosts_file(content: &str) -> Vec<HostEntry> {
    parse_hosts_bytes(content.as_bytes())
}

/// Parses raw `/etc/hosts` bytes tolerating non-UTF-8 trailing comments without dropping valid
/// host mappings.
pub fn parse_hosts_bytes(content: &[u8]) -> Vec<HostEntry> {
    let mut entries = Vec::new();
    for raw_line in content.split(|&b| b == b'\n') {
        let line = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
        let (body_bytes, comment) = match line.iter().position(|&b| b == b'#') {
            Some(pos) => {
                let comment_str = String::from_utf8_lossy(&line[pos + 1..]);
                let trimmed_comment = comment_str.trim();
                (&line[..pos], (!trimmed_comment.is_empty()).then(|| trimmed_comment.to_owned()))
            },
            None => (line, None),
        };
        let Ok(body_str) = std::str::from_utf8(body_bytes) else {
            continue;
        };
        let body = body_str.trim();
        if body.is_empty() {
            continue;
        }
        let mut tokens = body.split_whitespace();
        let Some(ip_raw) = tokens.next() else {
            continue;
        };
        // Accept valid IPv4/IPv6 addresses (including link-local zone suffix like `fe80::1%lo0`).
        let ip_no_zone = ip_raw.split('%').next().unwrap_or(ip_raw);
        if ip_no_zone.parse::<IpAddr>().is_err() {
            continue;
        }
        let hostnames: Vec<String> = tokens.map(str::to_owned).collect();
        if hostnames.is_empty() {
            continue;
        }
        entries.push(HostEntry {
            ip: ip_raw.to_owned(),
            hostnames,
            comment,
        });
    }
    entries
}

/// Parses Linux `/proc/net/{tcp,tcp6,udp,udp6}` socket tables for listening TCP (`0A`) and bound
/// UDP (`07` or `0A`) sockets (little-endian host byte order for deterministic cross-platform fixtures).
pub fn parse_proc_net_sockets(content: &str, protocol: SocketProtocol) -> Vec<ListeningSocket> {
    parse_proc_net_sockets_endian(content, protocol, false)
}

fn parse_proc_net_sockets_endian(
    content: &str,
    protocol: SocketProtocol,
    native_endian: bool,
) -> Vec<ListeningSocket> {
    let mut sockets = Vec::new();
    let is_tcp = matches!(protocol, SocketProtocol::Tcp | SocketProtocol::Tcp6);
    let is_v6 = matches!(protocol, SocketProtocol::Tcp6 | SocketProtocol::Udp6);

    for line in content.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 4 {
            continue;
        }
        let state_hex = cols[3];
        let state_name = if is_tcp {
            if !state_hex.eq_ignore_ascii_case("0A") {
                continue;
            }
            "LISTEN"
        } else {
            // In Linux /proc/net/udp*, bound UDP sockets appear as 07 (unconnected TCP_CLOSE),
            // 01 (connected TCP_ESTABLISHED), or 0A.
            if !state_hex.eq_ignore_ascii_case("07")
                && !state_hex.eq_ignore_ascii_case("01")
                && !state_hex.eq_ignore_ascii_case("0A")
            {
                continue;
            }
            "BOUND"
        };

        let Some((addr_hex, port_hex)) = cols[1].split_once(':') else {
            continue;
        };
        let Ok(port) = u16::from_str_radix(port_hex, 16) else {
            continue;
        };
        if port == 0 {
            continue;
        }

        let local_address = if is_v6 {
            let Some(ip) = parse_proc_ipv6_hex(addr_hex, native_endian) else {
                continue;
            };
            ip.to_string()
        } else {
            let Some(ip) = parse_proc_ipv4_hex(addr_hex, native_endian) else {
                continue;
            };
            ip.to_string()
        };

        sockets.push(ListeningSocket {
            protocol,
            local_address,
            port,
            state: state_name.to_owned(),
        });
    }
    sockets
}

/// Parses `netstat -an` / `netstat -ano` output into [`ListeningSocket`] entries.
pub fn parse_netstat_listening(content: &str) -> Vec<ListeningSocket> {
    let mut sockets = Vec::new();
    for raw_line in content.lines() {
        let cols: Vec<&str> = raw_line.split_whitespace().collect();
        if cols.len() < 4 {
            continue;
        }
        let proto_lower = cols[0].to_ascii_lowercase();
        let is_tcp = proto_lower.starts_with("tcp");
        let is_udp = proto_lower.starts_with("udp");
        if !is_tcp && !is_udp {
            continue;
        }

        let has_listen_state = cols
            .iter()
            .any(|c| c.eq_ignore_ascii_case("LISTEN") || c.eq_ignore_ascii_case("LISTENING"));
        if is_tcp && !has_listen_state {
            continue;
        }

        // Local address column is col[3] on macOS/Linux netstat and col[1] on Windows netstat.
        let local_token = if cols[1].contains(':') || cols[1].contains('.') {
            cols[1]
        } else if cols.len() > 3 {
            cols[3]
        } else {
            continue;
        };

        let proto_v6 = proto_lower.contains('6');
        let Some((addr, port)) = split_netstat_addr_port(local_token, proto_v6) else {
            continue;
        };
        if port == 0 {
            continue;
        }
        let is_v6 = proto_v6 || addr.contains(':');
        let protocol = match (is_tcp, is_v6) {
            (true, false) => SocketProtocol::Tcp,
            (true, true) => SocketProtocol::Tcp6,
            (false, false) => SocketProtocol::Udp,
            (false, true) => SocketProtocol::Udp6,
        };
        sockets.push(ListeningSocket {
            protocol,
            local_address: addr,
            port,
            state: if is_tcp {
                "LISTEN".to_owned()
            } else {
                "BOUND".to_owned()
            },
        });
    }
    sockets
}

fn split_netstat_addr_port(token: &str, is_v6: bool) -> Option<(String, u16)> {
    let trimmed = token.trim();
    let wildcard_addr = if is_v6 { "::" } else { "0.0.0.0" };
    if let Some(rest) = trimmed.strip_prefix('[')
        && let Some((v6, after)) = rest.split_once("]:")
    {
        let port = after.parse::<u16>().ok()?;
        return Some((v6.to_owned(), port));
    }
    if let Some((addr, port_str)) = trimmed.rsplit_once(':')
        && let Ok(port) = port_str.parse::<u16>()
    {
        let clean = if addr == "*" { wildcard_addr } else { addr };
        return Some((clean.to_owned(), port));
    }
    // macOS `netstat -an` uses dot separator `127.0.0.1.8080` or `*.8080`.
    if let Some((addr, port_str)) = trimmed.rsplit_once('.')
        && let Ok(port) = port_str.parse::<u16>()
    {
        let clean = if addr == "*" { wildcard_addr } else { addr };
        return Some((clean.to_owned(), port));
    }
    None
}

fn normalize_bsd_ipv4_dest(dest: &str, explicit_prefix: Option<u16>) -> Option<(String, u16)> {
    let parts: Vec<&str> = dest.split('.').collect();
    if parts.is_empty() || parts.len() > 4 {
        return None;
    }
    let mut octets = [0u8; 4];
    for (i, part) in parts.iter().enumerate() {
        octets[i] = part.parse::<u8>().ok()?;
    }
    let prefix = explicit_prefix.unwrap_or((parts.len() as u16) * 8);
    Some((Ipv4Addr::from(octets).to_string(), prefix))
}

fn parse_proc_ipv4_hex(hex: &str, native_endian: bool) -> Option<Ipv4Addr> {
    if hex.len() != 8 || !hex.is_ascii() {
        return None;
    }
    let val = u32::from_str_radix(hex, 16).ok()?;
    let bytes = if native_endian {
        val.to_ne_bytes()
    } else {
        val.to_le_bytes()
    };
    Some(Ipv4Addr::from(bytes))
}

fn parse_be_ipv6_hex(hex: &str) -> Option<Ipv6Addr> {
    if hex.len() != 32 || !hex.is_ascii() {
        return None;
    }
    let mut bytes = [0u8; 16];
    for (i, slot) in bytes.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(Ipv6Addr::from(bytes))
}

/// Parses Linux `/proc/net/tcp6` and `/proc/net/udp6` 32-char hex IPv6 address (four 32-bit
/// host-endian words).
fn parse_proc_ipv6_hex(hex: &str, native_endian: bool) -> Option<Ipv6Addr> {
    if hex.len() != 32 || !hex.is_ascii() {
        return None;
    }
    let mut bytes = [0u8; 16];
    for word_idx in 0..4 {
        let word_hex = &hex[word_idx * 8..(word_idx + 1) * 8];
        let word = u32::from_str_radix(word_hex, 16).ok()?;
        let word_bytes = if native_endian {
            word.to_ne_bytes()
        } else {
            word.to_le_bytes()
        };
        bytes[word_idx * 4..(word_idx + 1) * 4].copy_from_slice(&word_bytes);
    }
    Some(Ipv6Addr::from(bytes))
}

fn format_linux_route_flags(flags: u32) -> String {
    let mut out = String::new();
    if (flags & 0x0001) != 0 {
        out.push('U');
    }
    if (flags & 0x0002) != 0 {
        out.push('G');
    }
    if (flags & 0x0004) != 0 {
        out.push('H');
    }
    if (flags & 0x0008) != 0 {
        out.push('R');
    }
    if (flags & 0x0010) != 0 {
        out.push('D');
    }
    if (flags & 0x0020) != 0 {
        out.push('M');
    }
    out
}

fn prefix_to_ipv4_mask(prefix_len: u16) -> String {
    let mask = if prefix_len == 0 {
        0u32
    } else if prefix_len >= 32 {
        u32::MAX
    } else {
        !0u32 << (32 - u32::from(prefix_len))
    };
    Ipv4Addr::from(mask).to_string()
}

// ---------------------------------------------------------------------------
// Windows DNS via GetAdaptersAddresses
// ---------------------------------------------------------------------------

#[cfg(windows)]
mod win_dns {
    use std::collections::BTreeMap;
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::ptr::null_mut;

    use windows_sys::Win32::Foundation::{
        ERROR_BUFFER_OVERFLOW, ERROR_INSUFFICIENT_BUFFER, ERROR_SUCCESS, NO_ERROR,
    };
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        FreeMibTable, GAA_FLAG_INCLUDE_PREFIX, GetAdaptersAddresses, GetIpForwardTable2, GetIpInterfaceEntry,
        GetTcp6Table2, GetTcpTable2, GetUdp6Table, GetUdpTable, IP_ADAPTER_ADDRESSES_LH, MIB_IPFORWARD_ROW2,
        MIB_IPFORWARD_TABLE2, MIB_IPINTERFACE_ROW, MIB_TCP_STATE_LISTEN, MIB_TCP6ROW2, MIB_TCP6TABLE2,
        MIB_TCPROW2, MIB_TCPTABLE2, MIB_UDP6ROW, MIB_UDP6TABLE, MIB_UDPROW, MIB_UDPTABLE,
    };
    use windows_sys::Win32::Networking::WinSock::{
        ADDRESS_FAMILY, AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR_IN, SOCKADDR_IN6,
    };

    use super::prefix_to_ipv4_mask;
    use crate::types::{DnsConfig, IpFamily, ListeningSocket, RouteEntry, SocketProtocol};

    #[repr(C, align(16))]
    #[derive(Clone, Copy)]
    struct AlignedBlock([u8; 16]);

    fn interface_metric(
        cache: &mut BTreeMap<(u32, ADDRESS_FAMILY), u32>,
        iface_index: u32,
        family: ADDRESS_FAMILY,
    ) -> u32 {
        if let Some(&metric) = cache.get(&(iface_index, family)) {
            return metric;
        }
        let mut row = MIB_IPINTERFACE_ROW {
            Family: family,
            InterfaceIndex: iface_index,
            ..Default::default()
        };
        // SAFETY: `row` is a valid initialized `MIB_IPINTERFACE_ROW` queried by family + index.
        let status = unsafe { GetIpInterfaceEntry(&mut row) };
        let metric = if status == ERROR_SUCCESS { row.Metric } else { 0 };
        cache.insert((iface_index, family), metric);
        metric
    }

    pub(super) fn read_windows_routes() -> Option<Vec<RouteEntry>> {
        let mut table_ptr: *mut MIB_IPFORWARD_TABLE2 = null_mut();
        // SAFETY: `table_ptr` receives an IpHelper-allocated routing table freed via `FreeMibTable`.
        let status = unsafe { GetIpForwardTable2(AF_UNSPEC, &mut table_ptr) };
        if status != ERROR_SUCCESS || table_ptr.is_null() {
            return None;
        }
        let mut entries = Vec::new();
        let mut iface_metrics = BTreeMap::new();
        // SAFETY: `table_ptr` is non-null and initialized by `GetIpForwardTable2`.
        let num_entries = unsafe { (*table_ptr).NumEntries as usize };
        // SAFETY: derive raw pointer to the flexible tail array without creating an intermediate
        // `&[MIB_IPFORWARD_ROW2; 1]` reference.
        let rows_ptr = unsafe { std::ptr::addr_of!((*table_ptr).Table).cast::<MIB_IPFORWARD_ROW2>() };
        // SAFETY: `rows_ptr` points to `num_entries` contiguous `MIB_IPFORWARD_ROW2` elements.
        let rows = unsafe { std::slice::from_raw_parts(rows_ptr, num_entries) };
        for row in rows {
            // SAFETY: reading `si_family` tag from `SOCKADDR_INET` union.
            let family = unsafe { row.DestinationPrefix.Prefix.si_family };
            let prefix_len = u16::from(row.DestinationPrefix.PrefixLength);
            if family == AF_INET && prefix_len <= 32 {
                // SAFETY: family is AF_INET so `Ipv4` union member is active.
                let dest_raw = unsafe { row.DestinationPrefix.Prefix.Ipv4.sin_addr.S_un.S_addr };
                let dest_ip = Ipv4Addr::from(dest_raw.to_ne_bytes());
                // SAFETY: reading `NextHop` family and IPv4 address when present.
                let gw = if unsafe { row.NextHop.si_family } == AF_INET {
                    let gw_raw = unsafe { row.NextHop.Ipv4.sin_addr.S_un.S_addr };
                    let gw_ip = Ipv4Addr::from(gw_raw.to_ne_bytes());
                    (!gw_ip.is_unspecified()).then(|| gw_ip.to_string())
                } else {
                    None
                };
                let effective_metric = row.Metric.saturating_add(interface_metric(
                    &mut iface_metrics,
                    row.InterfaceIndex,
                    AF_INET,
                ));
                let is_default = dest_ip.is_unspecified() && prefix_len == 0;
                entries.push(RouteEntry {
                    family: IpFamily::Ipv4,
                    destination: dest_ip.to_string(),
                    prefix_len,
                    netmask: Some(prefix_to_ipv4_mask(prefix_len)),
                    gateway: gw.clone(),
                    interface: format!("if{}", row.InterfaceIndex),
                    metric: effective_metric,
                    is_default,
                    flags: if gw.is_some() {
                        "UG".to_owned()
                    } else {
                        "U".to_owned()
                    },
                });
            } else if family == AF_INET6 && prefix_len <= 128 {
                // SAFETY: family is AF_INET6 so `Ipv6` union member is active.
                let dest_bytes = unsafe { row.DestinationPrefix.Prefix.Ipv6.sin6_addr.u.Byte };
                let dest_ip = Ipv6Addr::from(dest_bytes);
                // SAFETY: reading `NextHop` family and IPv6 address when present.
                let gw = if unsafe { row.NextHop.si_family } == AF_INET6 {
                    let gw_bytes = unsafe { row.NextHop.Ipv6.sin6_addr.u.Byte };
                    let gw_ip = Ipv6Addr::from(gw_bytes);
                    (!gw_ip.is_unspecified()).then(|| gw_ip.to_string())
                } else {
                    None
                };
                let effective_metric = row.Metric.saturating_add(interface_metric(
                    &mut iface_metrics,
                    row.InterfaceIndex,
                    AF_INET6,
                ));
                let is_default = dest_ip.is_unspecified() && prefix_len == 0;
                entries.push(RouteEntry {
                    family: IpFamily::Ipv6,
                    destination: dest_ip.to_string(),
                    prefix_len,
                    netmask: None,
                    gateway: gw.clone(),
                    interface: format!("if{}", row.InterfaceIndex),
                    metric: effective_metric,
                    is_default,
                    flags: if gw.is_some() {
                        "UG".to_owned()
                    } else {
                        "U".to_owned()
                    },
                });
            }
        }
        // SAFETY: freeing table allocated by `GetIpForwardTable2`.
        unsafe { FreeMibTable(table_ptr.cast()) };
        Some(entries)
    }

    pub(super) fn read_windows_dns_config() -> DnsConfig {
        let mut nameservers = Vec::new();
        let mut search_domains = Vec::new();
        let mut blocks = vec![AlignedBlock([0u8; 16]); 1024];

        for _ in 0..3 {
            let Ok(mut buf_len) = u32::try_from(blocks.len() * std::mem::size_of::<AlignedBlock>()) else {
                break;
            };
            // SAFETY: `blocks` is 16-byte aligned (satisfying `IP_ADAPTER_ADDRESSES_LH` alignment)
            // and holds `buf_len` writable bytes for `GetAdaptersAddresses`.
            let status = unsafe {
                GetAdaptersAddresses(
                    AF_UNSPEC as u32,
                    GAA_FLAG_INCLUDE_PREFIX,
                    null_mut(),
                    blocks.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>(),
                    &mut buf_len,
                )
            };
            if status == ERROR_BUFFER_OVERFLOW {
                let needed_blocks = (buf_len as usize).div_ceil(std::mem::size_of::<AlignedBlock>());
                blocks.resize(needed_blocks.max(1), AlignedBlock([0u8; 16]));
                continue;
            }
            if status != ERROR_SUCCESS || buf_len == 0 {
                break;
            }

            let mut cur = blocks.as_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
            while !cur.is_null() {
                // SAFETY: `cur` is properly aligned and points within `blocks` populated by
                // `GetAdaptersAddresses`.
                let adapter = unsafe { &*cur };
                if !adapter.DnsSuffix.is_null() {
                    let suffix = wide_ptr_to_string(adapter.DnsSuffix);
                    if !suffix.is_empty() && !search_domains.iter().any(|s| s == &suffix) {
                        search_domains.push(suffix);
                    }
                }
                let mut dns = adapter.FirstDnsServerAddress;
                while !dns.is_null() {
                    // SAFETY: `dns` is a valid node in the linked list inside `blocks`.
                    let node = unsafe { &*dns };
                    let sa = node.Address.lpSockaddr;
                    let sa_len = node.Address.iSockaddrLength;
                    if !sa.is_null() && sa_len >= std::mem::size_of::<u16>() as i32 {
                        // SAFETY: reading only the 2-byte `sa_family` field covered by `sa_len`.
                        let family = unsafe { std::ptr::read_unaligned(std::ptr::addr_of!((*sa).sa_family)) };
                        let ip = if family == AF_INET && sa_len >= std::mem::size_of::<SOCKADDR_IN>() as i32 {
                            // SAFETY: family is AF_INET and `sa_len` covers `SOCKADDR_IN`.
                            let sin = unsafe { std::ptr::read_unaligned(sa.cast::<SOCKADDR_IN>()) };
                            // SAFETY: reading S_addr from WinSock union.
                            let addr = unsafe { sin.sin_addr.S_un.S_addr };
                            Some(Ipv4Addr::from(addr.to_ne_bytes()).to_string())
                        } else if family == AF_INET6 && sa_len >= std::mem::size_of::<SOCKADDR_IN6>() as i32 {
                            // SAFETY: family is AF_INET6 and `sa_len` covers `SOCKADDR_IN6`.
                            let sin6 = unsafe { std::ptr::read_unaligned(sa.cast::<SOCKADDR_IN6>()) };
                            // SAFETY: reading Byte array and scope ID from WinSock union.
                            let bytes = unsafe { sin6.sin6_addr.u.Byte };
                            let scope_id = unsafe { sin6.Anonymous.sin6_scope_id };
                            let ip6 = Ipv6Addr::from(bytes);
                            if scope_id != 0 {
                                Some(format!("{ip6}%{scope_id}"))
                            } else {
                                Some(ip6.to_string())
                            }
                        } else {
                            None
                        };
                        if let Some(ip_str) = ip
                            && !nameservers.iter().any(|existing| existing == &ip_str)
                        {
                            nameservers.push(ip_str);
                        }
                    }
                    dns = node.Next;
                }
                cur = adapter.Next;
            }
            break;
        }

        DnsConfig {
            nameservers,
            search_domains,
            options: Vec::new(),
            source: "win32-iphelper".to_owned(),
        }
    }

    pub(super) fn read_windows_listening_sockets() -> Option<Vec<ListeningSocket>> {
        let mut out = Vec::new();
        let mut any_ok = false;

        // IPv4 TCP listening sockets (locale-independent numeric `MIB_TCP_STATE_LISTEN`).
        if let Some(mut blocks) = query_iphelper_table(|ptr, len| {
            // SAFETY: `ptr` is 16-byte aligned with `*len` writable bytes.
            unsafe { GetTcpTable2(ptr.cast::<MIB_TCPTABLE2>(), len, 1) }
        }) {
            any_ok = true;
            let buf_bytes = blocks.len() * std::mem::size_of::<AlignedBlock>();
            if buf_bytes >= std::mem::size_of::<u32>() {
                let table_ptr = blocks.as_mut_ptr().cast::<MIB_TCPTABLE2>();
                // SAFETY: `buf_bytes` covers `dwNumEntries`.
                let count = unsafe { std::ptr::read_unaligned(std::ptr::addr_of!((*table_ptr).dwNumEntries)) }
                    as usize;
                let first_row = unsafe { std::ptr::addr_of!((*table_ptr).table).cast::<MIB_TCPROW2>() };
                let header_bytes = (first_row as usize).saturating_sub(table_ptr as usize);
                let max_rows = buf_bytes.saturating_sub(header_bytes) / std::mem::size_of::<MIB_TCPROW2>();
                for i in 0..count.min(max_rows) {
                    // SAFETY: index `i` is bounded by both `count` and `max_rows`.
                    let row = unsafe { std::ptr::read_unaligned(first_row.add(i)) };
                    if row.dwState != MIB_TCP_STATE_LISTEN as u32 {
                        continue;
                    }
                    let port = u16::from_be(row.dwLocalPort as u16);
                    if port == 0 {
                        continue;
                    }
                    out.push(ListeningSocket {
                        protocol: SocketProtocol::Tcp,
                        local_address: Ipv4Addr::from(row.dwLocalAddr.to_ne_bytes()).to_string(),
                        port,
                        state: "LISTEN".to_owned(),
                    });
                }
            }
        }

        // IPv6 TCP listening sockets.
        if let Some(mut blocks) = query_iphelper_table(|ptr, len| {
            // SAFETY: `ptr` is 16-byte aligned with `*len` writable bytes.
            unsafe { GetTcp6Table2(ptr.cast::<MIB_TCP6TABLE2>(), len, 1) }
        }) {
            any_ok = true;
            let buf_bytes = blocks.len() * std::mem::size_of::<AlignedBlock>();
            if buf_bytes >= std::mem::size_of::<u32>() {
                let table_ptr = blocks.as_mut_ptr().cast::<MIB_TCP6TABLE2>();
                // SAFETY: `buf_bytes` covers `dwNumEntries`.
                let count = unsafe { std::ptr::read_unaligned(std::ptr::addr_of!((*table_ptr).dwNumEntries)) }
                    as usize;
                let first_row = unsafe { std::ptr::addr_of!((*table_ptr).table).cast::<MIB_TCP6ROW2>() };
                let header_bytes = (first_row as usize).saturating_sub(table_ptr as usize);
                let max_rows = buf_bytes.saturating_sub(header_bytes) / std::mem::size_of::<MIB_TCP6ROW2>();
                for i in 0..count.min(max_rows) {
                    // SAFETY: index `i` is bounded by both `count` and `max_rows`.
                    let row = unsafe { std::ptr::read_unaligned(first_row.add(i)) };
                    if row.State != MIB_TCP_STATE_LISTEN {
                        continue;
                    }
                    let port = u16::from_be(row.dwLocalPort as u16);
                    if port == 0 {
                        continue;
                    }
                    // SAFETY: reading raw 16-byte IPv6 address from WinSock union.
                    let addr_bytes = unsafe { row.LocalAddr.u.Byte };
                    out.push(ListeningSocket {
                        protocol: SocketProtocol::Tcp6,
                        local_address: Ipv6Addr::from(addr_bytes).to_string(),
                        port,
                        state: "LISTEN".to_owned(),
                    });
                }
            }
        }

        // IPv4 UDP bound sockets.
        if let Some(mut blocks) = query_iphelper_table(|ptr, len| {
            // SAFETY: `ptr` is 16-byte aligned with `*len` writable bytes.
            unsafe { GetUdpTable(ptr.cast::<MIB_UDPTABLE>(), len, 1) }
        }) {
            any_ok = true;
            let buf_bytes = blocks.len() * std::mem::size_of::<AlignedBlock>();
            if buf_bytes >= std::mem::size_of::<u32>() {
                let table_ptr = blocks.as_mut_ptr().cast::<MIB_UDPTABLE>();
                // SAFETY: `buf_bytes` covers `dwNumEntries`.
                let count = unsafe { std::ptr::read_unaligned(std::ptr::addr_of!((*table_ptr).dwNumEntries)) }
                    as usize;
                let first_row = unsafe { std::ptr::addr_of!((*table_ptr).table).cast::<MIB_UDPROW>() };
                let header_bytes = (first_row as usize).saturating_sub(table_ptr as usize);
                let max_rows = buf_bytes.saturating_sub(header_bytes) / std::mem::size_of::<MIB_UDPROW>();
                for i in 0..count.min(max_rows) {
                    // SAFETY: index `i` is bounded by both `count` and `max_rows`.
                    let row = unsafe { std::ptr::read_unaligned(first_row.add(i)) };
                    let port = u16::from_be(row.dwLocalPort as u16);
                    if port == 0 {
                        continue;
                    }
                    out.push(ListeningSocket {
                        protocol: SocketProtocol::Udp,
                        local_address: Ipv4Addr::from(row.dwLocalAddr.to_ne_bytes()).to_string(),
                        port,
                        state: "BOUND".to_owned(),
                    });
                }
            }
        }

        // IPv6 UDP bound sockets.
        if let Some(mut blocks) = query_iphelper_table(|ptr, len| {
            // SAFETY: `ptr` is 16-byte aligned with `*len` writable bytes.
            unsafe { GetUdp6Table(ptr.cast::<MIB_UDP6TABLE>(), len, 1) }
        }) {
            any_ok = true;
            let buf_bytes = blocks.len() * std::mem::size_of::<AlignedBlock>();
            if buf_bytes >= std::mem::size_of::<u32>() {
                let table_ptr = blocks.as_mut_ptr().cast::<MIB_UDP6TABLE>();
                // SAFETY: `buf_bytes` covers `dwNumEntries`.
                let count = unsafe { std::ptr::read_unaligned(std::ptr::addr_of!((*table_ptr).dwNumEntries)) }
                    as usize;
                let first_row = unsafe { std::ptr::addr_of!((*table_ptr).table).cast::<MIB_UDP6ROW>() };
                let header_bytes = (first_row as usize).saturating_sub(table_ptr as usize);
                let max_rows = buf_bytes.saturating_sub(header_bytes) / std::mem::size_of::<MIB_UDP6ROW>();
                for i in 0..count.min(max_rows) {
                    // SAFETY: index `i` is bounded by both `count` and `max_rows`.
                    let row = unsafe { std::ptr::read_unaligned(first_row.add(i)) };
                    let port = u16::from_be(row.dwLocalPort as u16);
                    if port == 0 {
                        continue;
                    }
                    // SAFETY: reading raw 16-byte IPv6 address from WinSock union.
                    let addr_bytes = unsafe { row.dwLocalAddr.u.Byte };
                    out.push(ListeningSocket {
                        protocol: SocketProtocol::Udp6,
                        local_address: Ipv6Addr::from(addr_bytes).to_string(),
                        port,
                        state: "BOUND".to_owned(),
                    });
                }
            }
        }

        any_ok.then_some(out)
    }

    fn query_iphelper_table(mut f: impl FnMut(*mut u8, *mut u32) -> u32) -> Option<Vec<AlignedBlock>> {
        let mut size = 0u32;
        let first = f(null_mut(), &mut size);
        if first != ERROR_INSUFFICIENT_BUFFER || size == 0 {
            return None;
        }
        let mut blocks = vec![
            AlignedBlock([0u8; 16]);
            (size as usize)
                .div_ceil(std::mem::size_of::<AlignedBlock>())
                .max(1)
        ];
        for _ in 0..3 {
            let Ok(mut buf_len) = u32::try_from(blocks.len() * std::mem::size_of::<AlignedBlock>()) else {
                return None;
            };
            let status = f(blocks.as_mut_ptr().cast::<u8>(), &mut buf_len);
            if status == NO_ERROR {
                return Some(blocks);
            }
            if status == ERROR_INSUFFICIENT_BUFFER && buf_len > 0 {
                let needed = (buf_len as usize).div_ceil(std::mem::size_of::<AlignedBlock>());
                blocks.resize(needed.max(1), AlignedBlock([0u8; 16]));
                continue;
            }
            return None;
        }
        None
    }

    fn wide_ptr_to_string(ptr: *const u16) -> String {
        let mut len = 0usize;
        // SAFETY: `ptr` is a NUL-terminated UTF-16 string from `GetAdaptersAddresses`.
        while unsafe { *ptr.add(len) } != 0 {
            len += 1;
        }
        // SAFETY: `len` UTF-16 units precede the NUL terminator.
        let slice = unsafe { std::slice::from_raw_parts(ptr, len) };
        String::from_utf16_lossy(slice)
    }
}
