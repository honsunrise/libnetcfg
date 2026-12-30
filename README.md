# libnetcfg

Pure-Rust cross-platform network configuration, system proxy management, PAC rule evaluation, host network stack inspection, and active network diagnostics library (`libnetcfg`), together with its Native Shell (`nshm`) module wrapper (`nsh-netcfg`).

Repository: <https://github.com/honsunrise/libnetcfg>

## Workspace Layout

- Root crate (`libnetcfg`): pure-Rust library (`default = []` has zero `nsh-core` dependency; optional `nsh` feature derives `JsObject` and `PropEnum`).
- `crates/nsh-netcfg` (`nsh-netcfg`): Native Shell module wrapper (`#![forbid(unsafe_code)]`, `crates/nsh-netcfg/nsh.json` targeting `^0.12.0`) exporting `NetCfg` under `"nsh-netcfg"` with NSH capability sandbox enforcement.
- `crates/nsh-netcfg/examples/net-inspector`: responsive multi-tab Network Control Center example application (`Overview`, `System Proxy`, `PAC Rules`, `Stack & Sockets`, `Diagnostics`) verified via headless E2E testing.

## Features

1. **System Proxy Inspection & Management with Crash-Safe Restore**
   - `getSystemProxy()`, `setSystemProxy(update)`, `clearSystemProxy(networkService?)`
   - Transactional RAII `ProxyGuard` (`acquireProxyOverride`, `restoreProxyOverride`, `activeProxyOverrides`): snapshots the prior system proxy before mutating, restores on explicit release or VM close/drop, and supports crash-recovery snapshot journals in `libnetcfg`.
   - Native support across Linux (GNOME `gsettings`, KDE `kreadconfig`/`kwriteconfig`, environment variables), macOS (`scutil --proxy`, `networksetup`), and Windows (`HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings` + `InternetSetOptionW` broadcast).
2. **Pure-Rust Bypass & PAC Rule Engine**
   - `shouldBypass(hostOrUrl, bypassList)` supporting IPv4/IPv6 CIDR, `*.example.com`, `.example.com`, `<local>`, ports, and globs.
   - `evaluateProxyRules(url, rules)` supporting exact domain, domain suffix, keyword, host glob, CIDR, exact IP, port/range, scheme, and fallback rules.
   - Standard PAC helper primitives: `shExpMatch`, `isInNet`, `isInCidr`, `dnsDomainIs`, `isPlainHostName`, `localHostOrDomainIs`.
3. **Host Network Stack Inspection**
   - `routes()` (IPv4 & IPv6 routing tables), `dnsConfig()`, `hostsEntries()`, `lookupHosts(hostname)`, `listeningPorts()` (TCP/UDP), and combined `snapshot()`.
4. **Active Async Network Diagnostics**
   - `tcpPing(host, port, timeoutMs?)`: real async TCP connect latency and error classification.
   - `dnsResolve(host)`: real async OS DNS resolution separating IPv4 and IPv6 addresses.
   - `tlsInspect(host, port, options?)`: live TLS handshake via `tokio-rustls` + `x509-parser` returning protocol version, cipher suite, ALPN, subject, issuer, SANs, validity dates, SHA-256 fingerprint, and optional diagnostic `insecureSkipVerify` mode.
   - `httpProbe(url, timeoutMs?)`: HTTP/1.1 connectivity and captive-portal probe without auto-following redirects.

## NSH Capability Sandbox

| Operations | Required Capability in `nsh.json` |
| --- | --- |
| `shouldBypass`, `evaluateProxyRules`, PAC helpers | None (pure computation) |
| `getSystemProxy`, `setSystemProxy`, `clearSystemProxy`, `acquireProxyOverride`, `restoreProxyOverride`, `activeProxyOverrides`, `routes`, `dnsConfig`, `hostsEntries`, `lookupHosts`, `listeningPorts`, `snapshot` | `"application": true` |
| `tcpPing(host, port)` | `"network": { "sockets": ["host:port"] }` |
| `tlsInspect(host, port)` | `"network": { "sockets": ["host:port"] }` or `"network": { "hosts": ["host"] }` |
| `httpProbe(url)` | `"network": { "hosts": [...] }` or `"network": { "http": [...] }` |
| `dnsResolve(host)` | `"network": { "hosts": ["host"] }` or `"application": true` |

Unrestricted standalone apps without a `"capabilities"` declaration retain full access.

## Quick Example (TSX)

```tsx
import { NetCfg } from "nsh-netcfg";

const snap = NetCfg.snapshot();
const bypassed = NetCfg.shouldBypass("192.168.1.20", ["<local>", "192.168.0.0/16"]);
const decision = NetCfg.evaluateProxyRules("https://api.example.com", [
  { kind: "domain-suffix", pattern: "example.com", action: "proxy", proxy: "http://127.0.0.1:7890" },
]);
const dns = await NetCfg.dnsResolve("localhost");
```

## Development Verification

```bash
devenv shell -- bash -lc 'export CARGO_BUILD_JOBS=4; cargo fmt --all && taplo format --check && cargo fmt --all -- --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace && RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps'
```

## License

Apache-2.0. See [LICENSE-APACHE](LICENSE-APACHE).
