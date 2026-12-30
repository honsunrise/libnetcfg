//! Real, async active network diagnostics: TCP connect latency ping, DNS resolution,
//! live TLS handshake & X.509 certificate inspection, and HTTP/1.1 connectivity probing.

use std::collections::BTreeSet;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use url::Url;
use x509_parser::extensions::GeneralName;
use x509_parser::prelude::*;

use crate::error::NetCfgError;
use crate::types::{
    DnsResolveResult, HttpHeaderEntry, HttpProbeResult, TcpPingResult, TlsCertInfo, TlsInspectOptions,
    TlsInspectResult,
};

const DEFAULT_TIMEOUT_MS: u32 = 5_000;
const MAX_HTTP_HEADER_BYTES: usize = 64 * 1024;
const MAX_INTERIM_RESPONSES: usize = 8;
const MAX_CONCURRENT_DNS_LOOKUPS: usize = 64;

static SHARED_RUNTIME: OnceLock<tokio::runtime::Runtime> = OnceLock::new();
static SHARED_RUNTIME_INIT: Mutex<()> = Mutex::new(());
static ROOT_CERT_STORE: OnceLock<Arc<RootCertStore>> = OnceLock::new();
static ROOT_CERT_INIT_LOCK: Mutex<()> = Mutex::new(());
static ACTIVE_DNS_LOOKUPS: AtomicUsize = AtomicUsize::new(0);

struct AbortOnDrop<T>(tokio::task::JoinHandle<T>);

impl<T> Drop for AbortOnDrop<T> {
    fn drop(&mut self) {
        self.0.abort();
    }
}

struct DnsPermit;

impl DnsPermit {
    fn try_acquire() -> Result<Self, NetCfgError> {
        let mut current = ACTIVE_DNS_LOOKUPS.load(Ordering::Acquire);
        loop {
            if current >= MAX_CONCURRENT_DNS_LOOKUPS {
                return Err(NetCfgError::Io("too many concurrent DNS lookups in flight".to_owned()));
            }
            match ACTIVE_DNS_LOOKUPS.compare_exchange_weak(
                current,
                current + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Ok(Self),
                Err(actual) => current = actual,
            }
        }
    }
}

impl Drop for DnsPermit {
    fn drop(&mut self) {
        ACTIVE_DNS_LOOKUPS.fetch_sub(1, Ordering::Release);
    }
}

fn build_shared_runtime() -> std::io::Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .thread_name("netcfg-tokio")
        .build()
}

/// Runs a Tokio-dependent future on a lazily initialized shared multi-threaded Tokio runtime with
/// I/O and timer drivers enabled, so callers on non-Tokio executors or driverless Tokio runtimes
/// never panic.
///
/// Dropping the returned future aborts the spawned Tokio task so cancelled probes do not leak I/O.
pub async fn run_on_tokio<F, T>(future: F) -> Result<T, NetCfgError>
where
    F: std::future::Future<Output = Result<T, NetCfgError>> + Send + 'static,
    T: Send + 'static,
{
    let rt = if let Some(existing) = SHARED_RUNTIME.get() {
        existing
    } else {
        let _init_guard = SHARED_RUNTIME_INIT
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(existing) = SHARED_RUNTIME.get() {
            existing
        } else {
            let built = build_shared_runtime()
                .map_err(|err| NetCfgError::Io(format!("initialize async network runtime: {err}")))?;
            if let Err(extra) = SHARED_RUNTIME.set(built) {
                extra.shutdown_background();
            }
            SHARED_RUNTIME
                .get()
                .ok_or_else(|| NetCfgError::Io("shared async network runtime unavailable".to_owned()))?
        }
    };
    let mut guard = AbortOnDrop(rt.spawn(future));
    (&mut guard.0)
        .await
        .map_err(|err| NetCfgError::Io(format!("network task failed: {err}")))?
}

/// Performs a real async TCP connect probe to `host:port` within `timeout_ms`.
///
/// Returns connectivity status, resolved IP, elapsed latency in milliseconds, and classified
/// failure kind (`timeout`, `connection_refused`, `dns_failed`, `network_unreachable`, `io_error`)
/// instead of failing on unreachable hosts.
pub async fn tcp_ping(host: &str, port: u16, timeout_ms: u32) -> Result<TcpPingResult, NetCfgError> {
    let host_trimmed = host.trim().to_owned();
    if host_trimmed.is_empty() {
        return Err(NetCfgError::InvalidInput("host must not be empty".to_owned()));
    }
    if port == 0 {
        return Err(NetCfgError::InvalidInput("port must be in 1..=65535".to_owned()));
    }
    let timeout = effective_timeout(timeout_ms)?;

    run_on_tokio(async move {
        let started = Instant::now();
        let deadline = started + timeout;

        let addrs = match resolve_addrs(&host_trimmed, port, timeout).await {
            Ok(list) => list,
            Err(err) => {
                let (kind, msg) = classify_netcfg_error(&err);
                return Ok(TcpPingResult {
                    host: host_trimmed,
                    port,
                    reachable: false,
                    resolved_ip: None,
                    latency_ms: elapsed_ms(started),
                    error_kind: Some(kind.to_owned()),
                    error_message: Some(msg),
                });
            },
        };

        match connect_any_addr(&addrs, deadline, timeout).await {
            Ok((_stream, connected_addr)) => Ok(TcpPingResult {
                host: host_trimmed,
                port,
                reachable: true,
                resolved_ip: Some(connected_addr.ip().to_string()),
                latency_ms: elapsed_ms(started),
                error_kind: None,
                error_message: None,
            }),
            Err((last_addr, kind, err)) => Ok(TcpPingResult {
                host: host_trimmed,
                port,
                reachable: false,
                resolved_ip: last_addr.map(|a| a.ip().to_string()),
                latency_ms: elapsed_ms(started),
                error_kind: Some(kind.to_owned()),
                error_message: Some(err.to_string()),
            }),
        }
    })
    .await
}

const DEFAULT_DNS_TIMEOUT_MS: u32 = 15_000;

/// Performs real async OS DNS resolution for `host` with a default 15-second deadline, returning
/// separated IPv4 and IPv6 addresses.
pub async fn dns_resolve(host: &str) -> Result<DnsResolveResult, NetCfgError> {
    dns_resolve_with_timeout(host, DEFAULT_DNS_TIMEOUT_MS).await
}

/// Performs real async OS DNS resolution for `host` with an explicit timeout in milliseconds
/// (`1..=120_000`).
pub async fn dns_resolve_with_timeout(host: &str, timeout_ms: u32) -> Result<DnsResolveResult, NetCfgError> {
    if timeout_ms == 0 {
        return Err(NetCfgError::InvalidInput("timeout_ms must be greater than 0".to_owned()));
    }
    let timeout = effective_timeout(timeout_ms)?;
    let (_, connect_host) = canonicalize_connect_host(host)?;

    run_on_tokio(async move {
        let started = Instant::now();
        if let Ok(ip) = connect_host.parse::<IpAddr>() {
            let (ipv4, ipv6) = match ip {
                IpAddr::V4(v4) => (vec![v4.to_string()], Vec::new()),
                IpAddr::V6(v6) => (Vec::new(), vec![v6.to_string()]),
            };
            return Ok(DnsResolveResult {
                host: connect_host,
                ipv4,
                ipv6,
                elapsed_ms: elapsed_ms(started),
            });
        }

        let addrs = lookup_host_bounded(&connect_host, 0, Some(timeout)).await?;

        let mut seen_v4 = BTreeSet::new();
        let mut seen_v6 = BTreeSet::new();
        let mut ipv4 = Vec::new();
        let mut ipv6 = Vec::new();

        for sock in addrs {
            match sock.ip() {
                IpAddr::V4(v4) => {
                    let s = v4.to_string();
                    if seen_v4.insert(s.clone()) {
                        ipv4.push(s);
                    }
                },
                IpAddr::V6(v6) => {
                    let s = v6.to_string();
                    if seen_v6.insert(s.clone()) {
                        ipv6.push(s);
                    }
                },
            }
        }

        if ipv4.is_empty() && ipv6.is_empty() {
            return Err(NetCfgError::Dns(format!("no DNS records found for `{connect_host}`")));
        }

        Ok(DnsResolveResult {
            host: connect_host,
            ipv4,
            ipv6,
            elapsed_ms: elapsed_ms(started),
        })
    })
    .await
}

/// Performs a live TLS handshake to `host:port` and inspects the peer X.509 leaf certificate,
/// negotiated TLS protocol version, cipher suite, and ALPN protocol.
///
/// Set `options.insecure_skip_verify = Some(true)` for diagnostic inspection of self-signed or
/// expired certificates (the returned `verified` flag is set to `false`).
pub async fn tls_inspect(
    host: &str,
    port: u16,
    options: TlsInspectOptions,
) -> Result<TlsInspectResult, NetCfgError> {
    let (auth_host, connect_host) = canonicalize_connect_host(host)?;
    if port == 0 {
        return Err(NetCfgError::InvalidInput("port must be in 1..=65535".to_owned()));
    }
    let timeout = effective_timeout(options.timeout_ms.unwrap_or(DEFAULT_TIMEOUT_MS))?;
    let sni_name = match options
        .server_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(custom) => canonicalize_connect_host(custom)?.0,
        None => auth_host,
    };
    let server_name = parse_server_name(&sni_name)?;
    // RFC 6066 §3 forbids literal IPs in the TLS SNI extension; rustls omits SNI for IP targets.
    let reported_sni = match &server_name {
        ServerName::DnsName(dns) => dns.as_ref().to_owned(),
        _ => String::new(),
    };
    let insecure = options.insecure_skip_verify.unwrap_or(false);

    run_on_tokio(async move {
        let started = Instant::now();
        let deadline = started + timeout;

        let config = build_tls_client_config(insecure, &[b"h2", b"http/1.1"], deadline, timeout).await?;
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(NetCfgError::Timeout(format!(
                "TLS inspect timed out before DNS resolve after {} ms",
                timeout.as_millis()
            )));
        }

        let addrs = resolve_addrs(&connect_host, port, remaining).await?;
        let (stream, addr) = connect_any_addr(&addrs, deadline, timeout)
            .await
            .map_err(|(_, _, err)| err)?;

        let connector = TlsConnector::from(Arc::new(config));

        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(NetCfgError::Timeout(format!(
                "TLS handshake timed out after {} ms",
                timeout.as_millis()
            )));
        }

        let tls_stream = tokio::time::timeout(remaining, connector.connect(server_name, stream))
            .await
            .map_err(|_| {
                NetCfgError::Timeout(format!("TLS handshake timed out after {} ms", timeout.as_millis()))
            })?
            .map_err(|err| NetCfgError::Tls(format!("TLS handshake failed: {err}")))?;

        let handshake_ms = elapsed_ms(started);
        let (_, conn) = tls_stream.get_ref();

        let protocol_version = conn
            .protocol_version()
            .map(|v| format!("{v:?}"))
            .unwrap_or_else(|| "Unknown".to_owned());
        let cipher_suite = conn
            .negotiated_cipher_suite()
            .map(|cs| format!("{:?}", cs.suite()))
            .unwrap_or_else(|| "Unknown".to_owned());
        let alpn_protocol = conn
            .alpn_protocol()
            .map(|bytes| String::from_utf8_lossy(bytes).into_owned());

        let certs = conn
            .peer_certificates()
            .ok_or_else(|| NetCfgError::Tls("peer presented no TLS certificate chain".to_owned()))?;
        let leaf = certs
            .first()
            .ok_or_else(|| NetCfgError::Tls("peer certificate chain is empty".to_owned()))?;
        let cert_info = parse_x509_der(leaf.as_ref())?;

        Ok(TlsInspectResult {
            host: connect_host,
            port,
            server_name: reported_sni,
            resolved_ip: addr.ip().to_string(),
            verified: !insecure,
            protocol_version,
            cipher_suite,
            alpn_protocol,
            handshake_ms,
            certificate: cert_info,
            chain_length: u32::try_from(certs.len()).unwrap_or(u32::MAX),
        })
    })
    .await
}

/// Performs a lightweight HTTP/1.1 connectivity or captive-portal probe to `raw_url` without
/// automatically following redirects.
pub async fn http_probe(raw_url: &str, timeout_ms: u32) -> Result<HttpProbeResult, NetCfgError> {
    // Parse with WHATWG URL semantics directly (without Rust Unicode `.trim()`) so the requested
    // path matches NSH `allows_http` URL authorization identically.
    let parsed = Url::parse(raw_url)
        .map_err(|err| NetCfgError::InvalidInput(format!("invalid HTTP probe URL `{raw_url}`: {err}")))?;
    let canonical_url = parsed.as_str().to_owned();
    let scheme = parsed.scheme().to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return Err(NetCfgError::InvalidInput(format!(
            "unsupported URL scheme `{scheme}`: expected `http` or `https`"
        )));
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| NetCfgError::InvalidInput(format!("URL `{canonical_url}` has no host")))?
        .trim_matches(['[', ']'])
        .to_owned();
    let port = parsed
        .port_or_known_default()
        .ok_or_else(|| NetCfgError::InvalidInput("unable to determine target port".to_owned()))?;
    let tls_server_name = if scheme == "https" {
        Some(parse_server_name(&host)?)
    } else {
        None
    };
    let path_and_query = match parsed.query() {
        Some(q) => format!("{}?{q}", parsed.path()),
        None => parsed.path().to_owned(),
    };
    let host_header = match parsed.port() {
        Some(explicit_port) => {
            if host.contains(':') {
                format!("[{host}]:{explicit_port}")
            } else {
                format!("{host}:{explicit_port}")
            }
        },
        None => {
            if host.contains(':') {
                format!("[{host}]")
            } else {
                host.clone()
            }
        },
    };
    let timeout = effective_timeout(timeout_ms)?;

    run_on_tokio(async move {
        let started = Instant::now();
        let deadline = started + timeout;

        let tls_config = if scheme == "https" {
            // HTTP probe always speaks HTTP/1.1; only advertise `http/1.1` in ALPN.
            Some(build_tls_client_config(false, &[b"http/1.1"], deadline, timeout).await?)
        } else {
            None
        };

        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(NetCfgError::Timeout(format!(
                "HTTP probe timed out after {} ms",
                timeout.as_millis()
            )));
        }
        let addrs = resolve_addrs(&host, port, remaining).await?;
        let (stream, addr) = connect_any_addr(&addrs, deadline, timeout)
            .await
            .map_err(|(_, _, err)| err)?;

        let request = format!(
            "GET {path_and_query} HTTP/1.1\r\nHost: {host_header}\r\nUser-Agent: nsh-netcfg/0.1\r\nAccept: */*\r\nConnection: close\r\n\r\n"
        );

        let ((http_version, status_code, status_text, headers), tls_protocol) =
            if let (Some(config), Some(server_name)) = (tls_config, tls_server_name) {
                let connector = TlsConnector::from(Arc::new(config));
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    return Err(NetCfgError::Timeout(format!(
                        "TLS handshake timed out after {} ms",
                        timeout.as_millis()
                    )));
                }
                let mut tls_stream = tokio::time::timeout(remaining, connector.connect(server_name, stream))
                    .await
                    .map_err(|_| {
                        NetCfgError::Timeout(format!("TLS handshake timed out after {} ms", timeout.as_millis()))
                    })?
                    .map_err(|err| NetCfgError::Tls(format!("TLS handshake failed: {err}")))?;
                let tls_ver = tls_stream.get_ref().1.protocol_version().map(|v| format!("{v:?}"));
                let remaining = deadline.saturating_duration_since(Instant::now());
                let parsed_head = exchange_http_head(&mut tls_stream, request.as_bytes(), remaining).await?;
                (parsed_head, tls_ver)
            } else {
                let mut tcp = stream;
                let remaining = deadline.saturating_duration_since(Instant::now());
                let parsed_head = exchange_http_head(&mut tcp, request.as_bytes(), remaining).await?;
                (parsed_head, None)
            };

        let latency_ms = elapsed_ms(started);

        let redirect_location = if (300..=399).contains(&status_code) {
            find_header_ci(&headers, "location")
        } else {
            None
        };
        let content_type = find_header_ci(&headers, "content-type");
        let content_length = find_header_ci(&headers, "content-length").and_then(|v| v.parse::<u64>().ok());

        Ok(HttpProbeResult {
            url: canonical_url,
            resolved_ip: Some(addr.ip().to_string()),
            status_code,
            status_text,
            http_version,
            redirect_location,
            content_type,
            content_length,
            latency_ms,
            headers,
            tls_protocol,
        })
    })
    .await
}

/// Parses a DER-encoded X.509 certificate into [`TlsCertInfo`].
pub fn parse_x509_der(der: &[u8]) -> Result<TlsCertInfo, NetCfgError> {
    let (rem, cert) = X509Certificate::from_der(der)
        .map_err(|err| NetCfgError::Tls(format!("parse X.509 certificate: {err}")))?;
    if !rem.is_empty() {
        return Err(NetCfgError::Tls(format!(
            "trailing {} byte(s) after X.509 DER certificate",
            rem.len()
        )));
    }

    let subject = cert.subject().to_string();
    let issuer = cert.issuer().to_string();
    let is_self_signed = cert.subject() == cert.issuer();

    let mut subject_alt_names = Vec::new();
    if let Ok(Some(san_ext)) = cert.subject_alternative_name() {
        for name in &san_ext.value.general_names {
            let formatted = match name {
                GeneralName::DNSName(dns) => format!("DNS:{dns}"),
                GeneralName::IPAddress(bytes) => {
                    if bytes.len() == 4 {
                        let ip = std::net::Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3]);
                        format!("IP:{ip}")
                    } else if bytes.len() == 16 {
                        let mut octets = [0u8; 16];
                        octets.copy_from_slice(bytes);
                        let ip = std::net::Ipv6Addr::from(octets);
                        format!("IP:{ip}")
                    } else {
                        format!("IP:{}", format_colon_hex(bytes))
                    }
                },
                GeneralName::URI(uri) => format!("URI:{uri}"),
                GeneralName::RFC822Name(email) => format!("EMAIL:{email}"),
                other => format!("{other:?}"),
            };
            subject_alt_names.push(formatted);
        }
    }

    let serial_hex = format_colon_hex(cert.raw_serial());
    let digest = Sha256::digest(der);
    let sha256_fingerprint = format_colon_hex(&digest);

    let validity = cert.validity();
    let not_before_unix = validity.not_before.timestamp();
    let not_after_unix = validity.not_after.timestamp();
    let not_before_iso = format_unix_iso8601(not_before_unix);
    let not_after_iso = format_unix_iso8601(not_after_unix);

    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let days_remaining = not_after_unix.saturating_sub(now_unix).div_euclid(86_400);
    let is_expired = now_unix < not_before_unix || now_unix > not_after_unix;

    let version = match cert.version() {
        X509Version::V1 => 1,
        X509Version::V2 => 2,
        X509Version::V3 => 3,
        X509Version(v) => u16::try_from(v.saturating_add(1)).unwrap_or(u16::MAX),
    };
    let signature_algorithm = cert.signature_algorithm.algorithm.to_id_string();

    Ok(TlsCertInfo {
        subject,
        issuer,
        subject_alt_names,
        serial_hex,
        sha256_fingerprint,
        not_before_unix,
        not_after_unix,
        not_before_iso,
        not_after_iso,
        days_remaining,
        is_expired,
        is_self_signed,
        version,
        signature_algorithm,
    })
}

/// Parses raw HTTP/1.1 response header bytes into `(version, status_code, status_text, headers)`.
pub fn parse_http_response_head(
    raw: &[u8],
) -> Result<(String, u16, String, Vec<HttpHeaderEntry>), NetCfgError> {
    let text = String::from_utf8_lossy(raw);
    let head = text.split("\r\n\r\n").next().unwrap_or(&text);
    let mut lines = head.lines();
    let status_line = lines
        .next()
        .ok_or_else(|| NetCfgError::Parse("empty HTTP response".to_owned()))?
        .trim_end_matches('\r');

    let mut parts = status_line.splitn(3, ' ');
    let version = parts
        .next()
        .filter(|s| is_valid_http_version(s))
        .ok_or_else(|| NetCfgError::Parse(format!("invalid HTTP status line `{status_line}`")))?
        .to_owned();
    let status_code = parts
        .next()
        .filter(|s| s.len() == 3 && s.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|s| s.parse::<u16>().ok())
        .filter(|&code| (100..=599).contains(&code))
        .ok_or_else(|| NetCfgError::Parse(format!("invalid HTTP status code in `{status_line}`")))?;
    let status_text = parts.next().unwrap_or("").trim().to_owned();

    let mut headers: Vec<HttpHeaderEntry> = Vec::new();
    for line in lines {
        let clean = line.trim_end_matches('\r');
        if clean.is_empty() {
            break;
        }
        // RFC 9112 §5.2 obs-fold: a line starting with SP or HTAB continues the previous header,
        // never introducing a new header field (such as a forged `Location`).
        if clean.starts_with(' ') || clean.starts_with('\t') {
            let Some(prev) = headers.last_mut() else {
                return Err(NetCfgError::Parse(format!("unexpected folded HTTP header line `{clean}`")));
            };
            let folded = clean.trim();
            if !folded.is_empty() {
                if !prev.value.is_empty() {
                    prev.value.push(' ');
                }
                prev.value.push_str(folded);
            }
            continue;
        }
        if let Some((name, value)) = clean.split_once(':') {
            headers.push(HttpHeaderEntry {
                name: name.trim().to_owned(),
                value: value.trim().to_owned(),
            });
        }
    }
    Ok((version, status_code, status_text, headers))
}

async fn exchange_http_head<S>(
    stream: &mut S,
    request: &[u8],
    timeout: Duration,
) -> Result<(String, u16, String, Vec<HttpHeaderEntry>), NetCfgError>
where
    S: AsyncReadExt + AsyncWriteExt + Unpin,
{
    if timeout.is_zero() {
        return Err(NetCfgError::Timeout("HTTP probe timed out before request".to_owned()));
    }
    tokio::time::timeout(timeout, async {
        stream.write_all(request).await.map_err(NetCfgError::from)?;
        stream.flush().await.map_err(NetCfgError::from)?;

        let mut buf = Vec::with_capacity(4096);
        let mut chunk = [0u8; 2048];
        let mut total_read = 0usize;
        let mut interim_count = 0usize;

        loop {
            while let Some(end_pos) = find_crlf_crlf(&buf) {
                let head_bytes = &buf[..end_pos + 4];
                let parsed = parse_http_response_head(head_bytes)?;
                let is_interim = (100..=199).contains(&parsed.1) && parsed.1 != 101;
                buf.drain(..end_pos + 4);
                if !is_interim {
                    return Ok(parsed);
                }
                interim_count += 1;
                if interim_count > MAX_INTERIM_RESPONSES {
                    return Err(NetCfgError::Parse("too many interim 1xx HTTP responses".to_owned()));
                }
            }

            if total_read >= MAX_HTTP_HEADER_BYTES {
                return Err(NetCfgError::Parse("HTTP response headers exceeded maximum size".to_owned()));
            }
            let remaining_budget = MAX_HTTP_HEADER_BYTES - total_read;
            let to_read = chunk.len().min(remaining_budget);
            let n = stream
                .read(&mut chunk[..to_read])
                .await
                .map_err(NetCfgError::from)?;
            if n == 0 {
                return Err(NetCfgError::Parse("incomplete HTTP response headers before EOF".to_owned()));
            }
            total_read += n;
            buf.extend_from_slice(&chunk[..n]);
        }
    })
    .await
    .map_err(|_| NetCfgError::Timeout(format!("HTTP probe timed out after {} ms", timeout.as_millis())))?
}

fn find_crlf_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn find_header_ci(headers: &[HttpHeaderEntry], name: &str) -> Option<String> {
    headers
        .iter()
        .find(|h| h.name.eq_ignore_ascii_case(name))
        .map(|h| h.value.clone())
}

/// Canonicalizes a host target for capability authorization and socket connection.
///
/// Returns `(auth_host, connect_host)` where `auth_host` is the WHATWG-normalized IP or ASCII
/// Punycode domain (preventing shorthand IPv4 bypasses such as `127.0x1`), while `connect_host`
/// preserves an IPv6 link-local scope ID (such as `fe80::1%eth0`) for OS socket connection.
pub fn canonicalize_connect_host(host: &str) -> Result<(String, String), NetCfgError> {
    let trimmed = host.trim();
    if trimmed.is_empty() {
        return Err(NetCfgError::InvalidInput("host must not be empty".to_owned()));
    }
    let unbracketed = if let Some(inner) = trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        inner
    } else if trimmed.contains('[') || trimmed.contains(']') {
        return Err(NetCfgError::InvalidInput(format!("invalid host `{trimmed}`")));
    } else {
        trimmed
    };

    if unbracketed.is_empty()
        || unbracketed.chars().any(|c| {
            c.is_control() || c.is_whitespace() || matches!(c, '@' | '/' | '\\' | '?' | '#' | '[' | ']')
        })
    {
        return Err(NetCfgError::InvalidInput(format!("invalid host `{trimmed}`")));
    }

    // Scoped IPv6 literal (for example `fe80::1%eth0` or `[fe80::1%eth0]`).
    if let Some((ip_part, zone)) = unbracketed.split_once('%') {
        let v6 = ip_part
            .parse::<std::net::Ipv6Addr>()
            .map_err(|_| NetCfgError::InvalidInput(format!("invalid scoped IPv6 host `{trimmed}`")))?;
        if zone.is_empty()
            || !zone
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        {
            return Err(NetCfgError::InvalidInput(format!(
                "invalid IPv6 scope identifier in `{trimmed}`"
            )));
        }
        let ip_str = v6.to_string();
        return Ok((ip_str.clone(), format!("{ip_str}%{zone}")));
    }

    // Bare IPv6 literal.
    if unbracketed.contains(':') {
        let v6 = unbracketed
            .parse::<std::net::Ipv6Addr>()
            .map_err(|_| NetCfgError::InvalidInput(format!("invalid host `{trimmed}`")))?;
        let ip_str = v6.to_string();
        return Ok((ip_str.clone(), ip_str));
    }

    // Use WHATWG `url::Host::parse` so non-standard IPv4 forms (`127.0x1`, `2130706433`) and IDNs
    // normalize identically to URL parsing before capability authorization.
    let parsed = url::Host::parse(unbracketed)
        .map_err(|err| NetCfgError::InvalidInput(format!("invalid host `{trimmed}`: {err}")))?;
    match parsed {
        url::Host::Ipv4(v4) => {
            let s = v4.to_string();
            Ok((s.clone(), s))
        },
        url::Host::Ipv6(v6) => {
            let s = v6.to_string();
            Ok((s.clone(), s))
        },
        url::Host::Domain(dom) => {
            // Check trailing dot AFTER IDNA normalization so Unicode root dots (`。`, `．`, `｡`)
            // are preserved as an explicit absolute FQDN root label.
            let has_root_dot = dom.ends_with('.');
            let auth = dom.trim_end_matches('.').to_ascii_lowercase();
            if auth.is_empty() {
                return Err(NetCfgError::InvalidInput(format!("invalid host `{trimmed}`")));
            }
            let connect = if has_root_dot {
                format!("{auth}.")
            } else {
                auth.clone()
            };
            Ok((auth, connect))
        },
    }
}

fn strip_ipv6_brackets(host: &str) -> &str {
    host.strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host)
}

fn parse_server_name(sni: &str) -> Result<ServerName<'static>, NetCfgError> {
    let clean = strip_ipv6_brackets(sni.trim());
    // Strip any IPv6 link-local scope ID (`fe80::1%eth0` -> `fe80::1`) for TLS certificate verification.
    let ip_candidate = clean.split('%').next().unwrap_or(clean);
    if let Ok(ip) = ip_candidate.parse::<IpAddr>() {
        return Ok(ServerName::IpAddress(ip.into()));
    }
    ServerName::try_from(clean.to_owned())
        .map_err(|err| NetCfgError::InvalidInput(format!("invalid TLS server name `{sni}`: {err}")))
}

fn is_valid_http_version(version: &str) -> bool {
    let Some(rest) = version.strip_prefix("HTTP/") else {
        return false;
    };
    let bytes = rest.as_bytes();
    matches!(bytes, [major] if major.is_ascii_digit())
        || matches!(bytes, [major, b'.', minor] if major.is_ascii_digit() && minor.is_ascii_digit())
}

async fn lookup_host_bounded(
    host: &str,
    port: u16,
    timeout: Option<Duration>,
) -> Result<Vec<SocketAddr>, NetCfgError> {
    let permit = DnsPermit::try_acquire()?;
    let host_owned = host.to_owned();
    let lookup_task = tokio::task::spawn_blocking(move || {
        // Hold `permit` until the OS resolver call finishes even if the caller times out or cancels.
        let _permit = permit;
        std::net::ToSocketAddrs::to_socket_addrs(&(host_owned.as_str(), port))
            .map(Iterator::collect::<Vec<SocketAddr>>)
    });
    let res = match timeout {
        Some(limit) => tokio::time::timeout(limit, lookup_task)
            .await
            .map_err(|_| NetCfgError::Timeout(format!("DNS lookup timed out for `{host}`")))?,
        None => lookup_task.await,
    };
    res.map_err(|err| NetCfgError::Dns(format!("DNS lookup task failed for `{host}`: {err}")))?
        .map_err(|err| NetCfgError::Dns(format!("DNS lookup failed for `{host}`: {err}")))
}

async fn resolve_addrs(host: &str, port: u16, timeout: Duration) -> Result<Vec<SocketAddr>, NetCfgError> {
    let clean = strip_ipv6_brackets(host.trim());
    if let Ok(ip) = clean.parse::<IpAddr>() {
        return Ok(vec![SocketAddr::new(ip, port)]);
    }
    let addrs = lookup_host_bounded(clean, port, Some(timeout)).await?;
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for addr in addrs {
        if seen.insert(addr) {
            out.push(addr);
        }
    }
    if out.is_empty() {
        return Err(NetCfgError::Dns(format!("no addresses resolved for `{host}`")));
    }
    Ok(out)
}

async fn connect_any_addr(
    addrs: &[SocketAddr],
    deadline: Instant,
    total_timeout: Duration,
) -> Result<(TcpStream, SocketAddr), (Option<SocketAddr>, &'static str, NetCfgError)> {
    let mut last_err: Option<(SocketAddr, &'static str, NetCfgError)> = None;
    for (idx, &addr) in addrs.iter().enumerate() {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            let err =
                NetCfgError::Timeout(format!("TCP connect timed out after {} ms", total_timeout.as_millis()));
            return Err((last_err.map(|(a, _, _)| a).or(Some(addr)), "timeout", err));
        }
        let remaining_candidates = (addrs.len() - idx) as u32;
        let attempt_budget = if remaining_candidates > 1 {
            (remaining / remaining_candidates)
                .max(Duration::from_millis(1))
                .min(remaining)
        } else {
            remaining
        };
        match tokio::time::timeout(attempt_budget, TcpStream::connect(addr)).await {
            Ok(Ok(stream)) => return Ok((stream, addr)),
            Ok(Err(io_err)) => {
                let (kind, err) = match io_err.kind() {
                    std::io::ErrorKind::TimedOut => ("timeout", NetCfgError::Timeout(io_err.to_string())),
                    std::io::ErrorKind::ConnectionRefused => {
                        ("connection_refused", NetCfgError::ConnectionRefused(io_err.to_string()))
                    },
                    std::io::ErrorKind::NetworkUnreachable | std::io::ErrorKind::HostUnreachable => {
                        ("network_unreachable", NetCfgError::Io(io_err.to_string()))
                    },
                    _ => ("io_error", NetCfgError::Io(io_err.to_string())),
                };
                last_err = Some((addr, kind, err));
            },
            Err(_) => {
                last_err = Some((
                    addr,
                    "timeout",
                    NetCfgError::Timeout(format!(
                        "TCP connect timed out after {} ms",
                        total_timeout.as_millis()
                    )),
                ));
            },
        }
    }

    match last_err {
        Some((addr, kind, err)) => Err((Some(addr), kind, err)),
        None => Err((
            None,
            "dns_failed",
            NetCfgError::Dns("no candidate addresses to connect".to_owned()),
        )),
    }
}

fn format_unix_iso8601(timestamp: i64) -> String {
    let days = timestamp.div_euclid(86_400);
    let secs_of_day = timestamp.rem_euclid(86_400);
    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;

    // Howard Hinnant's civil-from-days algorithm (proleptic Gregorian calendar, UTC).
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(m <= 2);

    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{minute:02}:{second:02}Z")
}

fn effective_timeout(timeout_ms: u32) -> Result<Duration, NetCfgError> {
    const MAX_TIMEOUT_MS: u32 = 120_000;
    if timeout_ms == 0 {
        return Ok(Duration::from_millis(u64::from(DEFAULT_TIMEOUT_MS)));
    }
    if timeout_ms > MAX_TIMEOUT_MS {
        return Err(NetCfgError::InvalidInput(format!(
            "timeout_ms ({timeout_ms}) exceeds maximum allowed {MAX_TIMEOUT_MS} ms"
        )));
    }
    Ok(Duration::from_millis(u64::from(timeout_ms)))
}

fn elapsed_ms(started: Instant) -> f64 {
    (started.elapsed().as_secs_f64() * 1_000.0 * 100.0).round() / 100.0
}

fn classify_netcfg_error(err: &NetCfgError) -> (&'static str, String) {
    match err {
        NetCfgError::Timeout(msg) => ("timeout", msg.clone()),
        NetCfgError::ConnectionRefused(msg) => ("connection_refused", msg.clone()),
        NetCfgError::Dns(msg) => ("dns_failed", msg.clone()),
        other => ("io_error", other.to_string()),
    }
}

fn format_colon_hex(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(":")
}

#[allow(deprecated)]
fn ring_provider() -> rustls::crypto::CryptoProvider {
    rustls::crypto::ring::default_provider()
}

async fn load_root_cert_store(
    deadline: Instant,
    total_timeout: Duration,
) -> Result<Arc<RootCertStore>, NetCfgError> {
    if let Some(cached) = ROOT_CERT_STORE.get() {
        return Ok(Arc::clone(cached));
    }
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err(NetCfgError::Timeout(format!(
            "loading TLS root certificates timed out after {} ms",
            total_timeout.as_millis()
        )));
    }
    let store = tokio::time::timeout(
        remaining,
        tokio::task::spawn_blocking(|| {
            let _guard = ROOT_CERT_INIT_LOCK
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(cached) = ROOT_CERT_STORE.get() {
                return Arc::clone(cached);
            }
            let mut roots = RootCertStore::empty();
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            let native = rustls_native_certs::load_native_certs();
            for cert in native.certs {
                let _ = roots.add(cert);
            }
            let arc = Arc::new(roots);
            let _ = ROOT_CERT_STORE.set(Arc::clone(&arc));
            arc
        }),
    )
    .await
    .map_err(|_| {
        NetCfgError::Timeout(format!(
            "loading TLS root certificates timed out after {} ms",
            total_timeout.as_millis()
        ))
    })?
    .map_err(|err| NetCfgError::Tls(format!("load TLS root certificates: {err}")))?;

    Ok(store)
}

async fn build_tls_client_config(
    insecure_skip_verify: bool,
    alpn_protocols: &[&[u8]],
    deadline: Instant,
    total_timeout: Duration,
) -> Result<ClientConfig, NetCfgError> {
    let provider = Arc::new(ring_provider());
    let builder = ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_safe_default_protocol_versions()
        .map_err(|err| NetCfgError::Tls(format!("configure TLS protocol versions: {err}")))?;

    let mut cfg = if insecure_skip_verify {
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(InsecureDiagnosticVerifier { provider }))
            .with_no_client_auth()
    } else {
        let roots = load_root_cert_store(deadline, total_timeout).await?;
        builder.with_root_certificates(roots).with_no_client_auth()
    };
    cfg.alpn_protocols = alpn_protocols.iter().map(|p| p.to_vec()).collect();
    Ok(cfg)
}

#[derive(Debug)]
struct InsecureDiagnosticVerifier {
    provider: Arc<rustls::crypto::CryptoProvider>,
}

impl ServerCertVerifier for InsecureDiagnosticVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}
