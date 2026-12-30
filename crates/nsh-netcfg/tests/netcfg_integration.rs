//! Zero-mock integration tests for the `nsh-netcfg` NSH module wrapper, capability sandbox,
//! live diagnostics, and TypeScript declaration generation.

use nsh_netcfg::{ProxyActionKind, ProxyRule, ProxyRuleKind};

#[test]
fn reexported_libnetcfg_apis_and_snapshot_round_trip() {
    assert!(nsh_netcfg::should_bypass("localhost", &["<local>".to_owned()]));
    assert!(nsh_netcfg::sh_exp_match("proxy.internal", "*.internal"));
    assert!(nsh_netcfg::is_in_net("192.168.1.10", "192.168.0.0", "255.255.0.0"));
    assert!(nsh_netcfg::dns_domain_is("api.example.com", ".example.com"));
    assert!(nsh_netcfg::is_plain_host_name("localhost"));
    assert!(nsh_netcfg::local_host_or_domain_is("app", "app.corp.local"));

    let decision = nsh_netcfg::evaluate_proxy_rules(
        "https://api.example.com/v1",
        &[ProxyRule {
            name: Some("example".to_owned()),
            kind: ProxyRuleKind::DomainSuffix,
            pattern: "example.com".to_owned(),
            action: ProxyActionKind::Proxy,
            proxy: Some("http://127.0.0.1:7890".to_owned()),
        }],
    )
    .expect("evaluate_proxy_rules");
    assert_eq!(decision.action, ProxyActionKind::Proxy);
    assert_eq!(decision.proxy.as_deref(), Some("http://127.0.0.1:7890"));

    let snap = nsh_netcfg::network_stack_snapshot();
    let encoded = serde_json::to_string(&snap).expect("serialize NetworkStackSnapshot");
    let decoded: nsh_netcfg::NetworkStackSnapshot =
        serde_json::from_str(&encoded).expect("deserialize NetworkStackSnapshot");
    assert_eq!(decoded, snap);
}

#[cfg(feature = "nsh")]
mod nsh_capability_tests {
    use std::sync::Arc;

    use nsh_core::access::{Access, Capabilities, HostPattern, SocketGrant, TrustedPaths};
    use nsh_core::element::{Quotas, System, codes, declarations};
    use nsh_netcfg::{
        NetCfg, ProxyActionKind, ProxyRule, ProxyRuleKind, SystemProxyUpdate, TlsInspectOptions,
        authorize_application_access, authorize_dns_resolve_access, authorize_http_probe_access,
        authorize_tcp_socket_access, authorize_tls_inspect_access,
    };
    use rcgen::{CertificateParams, DnType, KeyPair, SanType};
    use rustls::ServerConfig;
    use rustls::pki_types::PrivateKeyDer;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;

    fn make_system(caps: Capabilities) -> System {
        System::new(
            Arc::new(Access {
                declared: caps,
                granted: None,
            }),
            None,
            TrustedPaths::default(),
            Quotas::default(),
        )
    }

    fn make_unrestricted_system() -> System {
        System::new(Arc::new(Access::all()), None, TrustedPaths::default(), Quotas::default())
    }

    #[test]
    fn application_capability_gates_host_inspection_and_proxy_mutation() {
        let denied = make_system(Capabilities::default());
        let err = authorize_application_access(&denied, "snapshot").expect_err("must deny");
        assert_eq!(err.code(), codes::ACCESS_DENIED);

        assert!(NetCfg::get_system_proxy(make_system(Capabilities::default())).is_err());
        assert!(NetCfg::routes(make_system(Capabilities::default())).is_err());
        assert!(NetCfg::dns_config(make_system(Capabilities::default())).is_err());
        assert!(NetCfg::hosts_entries(make_system(Capabilities::default())).is_err());
        assert!(NetCfg::lookup_hosts("localhost".to_owned(), make_system(Capabilities::default())).is_err());
        assert!(NetCfg::listening_ports(make_system(Capabilities::default())).is_err());
        assert!(NetCfg::snapshot(make_system(Capabilities::default())).is_err());
        assert!(
            NetCfg::set_system_proxy(SystemProxyUpdate::default(), make_system(Capabilities::default()))
                .is_err()
        );
        assert!(NetCfg::clear_system_proxy(None, make_system(Capabilities::default())).is_err());
        assert!(
            NetCfg::acquire_proxy_override(
                SystemProxyUpdate::default(),
                make_system(Capabilities::default())
            )
            .is_err()
        );

        // Pure rule engine calls require no capabilities.
        assert!(
            NetCfg::should_bypass("192.168.1.5".to_owned(), vec!["192.168.0.0/16".to_owned()])
                .expect("should_bypass")
        );
        assert!(NetCfg::sh_exp_match("a.b.com".to_owned(), "*.b.com".to_owned()).expect("sh_exp_match"));
        assert!(NetCfg::is_in_net(
            "10.1.2.3".to_owned(),
            "10.0.0.0".to_owned(),
            "255.0.0.0".to_owned()
        ));
        assert!(NetCfg::dns_domain_is("sub.dev.io".to_owned(), ".dev.io".to_owned()));
        assert!(NetCfg::is_plain_host_name("myhost".to_owned()));
        assert!(NetCfg::local_host_or_domain_is("web".to_owned(), "web.local".to_owned()));
        let dec = NetCfg::evaluate_proxy_rules(
            "https://example.com".to_owned(),
            vec![ProxyRule {
                name: None,
                kind: ProxyRuleKind::All,
                pattern: "*".to_owned(),
                action: ProxyActionKind::Direct,
                proxy: None,
            }],
        )
        .expect("pure rule eval");
        assert_eq!(dec.action, ProxyActionKind::Direct);

        // Granted via `capabilities.application: true`.
        let mut app_caps = Capabilities::default();
        app_caps.application = true;
        let _ = NetCfg::get_system_proxy(make_system(app_caps.clone())).expect("granted get_system_proxy");
        let _ = NetCfg::routes(make_system(app_caps.clone())).expect("granted routes");
        let _ = NetCfg::dns_config(make_system(app_caps.clone())).expect("granted dns_config");
        let _ = NetCfg::hosts_entries(make_system(app_caps.clone())).expect("granted hosts_entries");
        let _ = NetCfg::listening_ports(make_system(app_caps.clone())).expect("granted listening_ports");
        let _ = NetCfg::snapshot(make_system(app_caps.clone())).expect("granted snapshot");
        let active = NetCfg::active_proxy_overrides(make_system(app_caps)).expect("active overrides");
        assert!(active.is_empty());

        // Unrestricted standalone mode.
        let _ = NetCfg::snapshot(make_unrestricted_system()).expect("unrestricted snapshot");
    }

    #[tokio::test]
    async fn network_capabilities_gate_tcp_ping_tls_inspect_http_probe_and_dns_resolve() {
        // Real loopback HTTP server.
        let http_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind http");
        let http_port = http_listener.local_addr().expect("addr").port();
        let http_task = tokio::spawn(async move {
            for _ in 0..2 {
                if let Ok((mut sock, _)) = http_listener.accept().await {
                    let mut buf = [0u8; 512];
                    let _ = sock.read(&mut buf).await;
                    let _ = sock
                        .write_all(b"HTTP/1.1 204 No Content\r\nX-Test: ok\r\nConnection: close\r\n\r\n")
                        .await;
                    let _ = sock.shutdown().await;
                }
            }
        });

        let http_url = format!("http://127.0.0.1:{http_port}/generate_204");

        // Denied without capabilities.
        let denied = make_system(Capabilities::default());
        assert_eq!(
            authorize_tcp_socket_access(&denied, "127.0.0.1", http_port)
                .expect_err("tcp denied")
                .code(),
            codes::ACCESS_DENIED
        );
        assert_eq!(
            authorize_http_probe_access(&denied, &http_url)
                .expect_err("http denied")
                .code(),
            codes::ACCESS_DENIED
        );
        assert_eq!(
            authorize_dns_resolve_access(&denied, "localhost")
                .expect_err("dns denied")
                .code(),
            codes::ACCESS_DENIED
        );

        assert!(
            NetCfg::tcp_ping(
                "127.0.0.1".to_owned(),
                http_port,
                Some(2_000),
                make_system(Capabilities::default())
            )
            .await
            .is_err()
        );
        assert!(
            NetCfg::http_probe(http_url.clone(), Some(2_000), make_system(Capabilities::default()))
                .await
                .is_err()
        );
        assert!(
            NetCfg::dns_resolve("localhost".to_owned(), make_system(Capabilities::default()))
                .await
                .is_err()
        );

        // Granted exact socket for tcpPing.
        let mut sock_caps = Capabilities::default();
        sock_caps
            .network
            .sockets
            .push(SocketGrant::new(&format!("127.0.0.1:{http_port}")).expect("socket grant"));
        let ping = NetCfg::tcp_ping("127.0.0.1".to_owned(), http_port, Some(2_000), make_system(sock_caps))
            .await
            .expect("granted tcp_ping");
        assert!(ping.reachable);

        // Granted host for httpProbe.
        let mut http_caps = Capabilities::default();
        http_caps
            .network
            .hosts
            .push(HostPattern::new("127.0.0.1").expect("host pattern"));
        let probe = NetCfg::http_probe(http_url, Some(2_000), make_system(http_caps))
            .await
            .expect("granted http_probe");
        assert_eq!(probe.status_code, 204);
        let _ = http_task.await;

        // Granted host for dnsResolve.
        let mut dns_caps = Capabilities::default();
        dns_caps
            .network
            .hosts
            .push(HostPattern::new("localhost").expect("localhost pattern"));
        let dns = NetCfg::dns_resolve("localhost".to_owned(), make_system(dns_caps))
            .await
            .expect("granted dns_resolve");
        assert!(!dns.ipv4.is_empty() || !dns.ipv6.is_empty());

        // Real loopback TLS server for tlsInspect capability test.
        let mut params = CertificateParams::default();
        params.distinguished_name.push(DnType::CommonName, "localhost");
        params.subject_alt_names = vec![
            SanType::DnsName("localhost".try_into().expect("dns")),
            SanType::IpAddress(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)),
        ];
        let kp = KeyPair::generate().expect("keypair");
        let cert = params.self_signed(&kp).expect("cert");
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let server_cfg = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("versions")
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.der().clone()],
                PrivateKeyDer::try_from(kp.serialize_der()).expect("key"),
            )
            .expect("server_cfg");
        let acceptor = TlsAcceptor::from(Arc::new(server_cfg));
        let tls_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind tls");
        let tls_port = tls_listener.local_addr().expect("tls addr").port();
        let tls_server = tokio::spawn(async move {
            if let Ok((stream, _)) = tls_listener.accept().await {
                let _ = acceptor.accept(stream).await;
            }
        });

        assert_eq!(
            authorize_tls_inspect_access(&denied, "127.0.0.1", tls_port)
                .expect_err("tls denied")
                .code(),
            codes::ACCESS_DENIED
        );

        let mut tls_caps = Capabilities::default();
        tls_caps
            .network
            .hosts
            .push(HostPattern::new("127.0.0.1").expect("host grant"));
        let tls_res = NetCfg::tls_inspect(
            "127.0.0.1".to_owned(),
            tls_port,
            Some(TlsInspectOptions {
                timeout_ms: Some(3_000),
                server_name: Some("localhost".to_owned()),
                insecure_skip_verify: Some(true),
            }),
            make_system(tls_caps),
        )
        .await
        .expect("granted tls_inspect");
        let _ = tls_server.await;
        assert!(tls_res.certificate.subject.contains("localhost"));

        // Regression: URL trailing non-ASCII whitespace must NOT bypass exact-path HTTP capability.
        let path_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind path server");
        let path_port = path_listener.local_addr().expect("path addr").port();
        let (seen_tx, mut seen_rx) = tokio::sync::mpsc::unbounded_channel::<String>();
        let path_server = tokio::spawn(async move {
            if let Ok((mut sock, _)) = path_listener.accept().await {
                let mut buf = [0u8; 512];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let first_line = String::from_utf8_lossy(&buf[..n])
                    .lines()
                    .next()
                    .unwrap_or("")
                    .to_owned();
                let _ = seen_tx.send(first_line);
                let _ = sock
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .await;
                let _ = sock.shutdown().await;
            }
        });

        let exact_path_caps = Capabilities::from_json(&serde_json::json!({
            "network": {
                "http": [
                    {
                        "host": "127.0.0.1",
                        "port": path_port,
                        "paths": ["/secret%C2%A0"],
                        "methods": ["GET"]
                    }
                ]
            }
        }))
        .expect("parse exact path caps");

        // Exact `/secret` (without trailing NBSP) must be denied.
        let denied_exact = NetCfg::http_probe(
            format!("http://127.0.0.1:{path_port}/secret"),
            Some(2_000),
            make_system(exact_path_caps.clone()),
        )
        .await;
        assert!(
            denied_exact.is_err(),
            "/secret must be denied when only /secret%C2%A0 is granted"
        );

        // Trailing NBSP URL is authorized for `/secret%C2%A0` AND must request `/secret%C2%A0`, NOT `/secret`.
        let allowed_nbsp = NetCfg::http_probe(
            format!("http://127.0.0.1:{path_port}/secret\u{00A0}"),
            Some(2_000),
            make_system(exact_path_caps),
        )
        .await
        .expect("authorized NBSP path must succeed");
        assert_eq!(allowed_nbsp.status_code, 200);
        let _ = path_server.await;
        let received_req_line = seen_rx.recv().await.expect("server received request");
        assert!(
            received_req_line.starts_with("GET /secret%C2%A0 HTTP/1.1"),
            "server must receive authorized path, got: {received_req_line}"
        );

        // Regression: host authority confusion in authorize_tls_inspect_access / authorize_dns_resolve_access.
        let mut allowed_host_caps = Capabilities::default();
        allowed_host_caps
            .network
            .hosts
            .push(HostPattern::new("allowed.example").expect("host grant"));
        let host_sys = make_system(allowed_host_caps);
        assert_eq!(
            authorize_tls_inspect_access(&host_sys, "evil.example@allowed.example", 443)
                .expect_err("authority confusion must be rejected")
                .code(),
            "EINVAL"
        );
        assert_eq!(
            authorize_dns_resolve_access(&host_sys, "evil.example@allowed.example")
                .expect_err("authority confusion must be rejected")
                .code(),
            "EINVAL"
        );

        // Regression: narrow `network.http` path grant must NOT authorize tlsInspect or dnsResolve.
        let http_only_caps = Capabilities::from_json(&serde_json::json!({
            "network": {
                "http": [
                    {
                        "host": "127.0.0.1",
                        "port": 443,
                        "paths": ["/"],
                        "methods": ["GET"]
                    }
                ]
            }
        }))
        .expect("parse http-only caps");
        let http_only_sys = make_system(http_only_caps);
        assert_eq!(
            authorize_tls_inspect_access(&http_only_sys, "127.0.0.1", 443)
                .expect_err("http-only grant must not allow tlsInspect")
                .code(),
            codes::ACCESS_DENIED
        );
        assert_eq!(
            authorize_dns_resolve_access(&http_only_sys, "127.0.0.1")
                .expect_err("http-only grant must not allow dnsResolve")
                .code(),
            codes::ACCESS_DENIED
        );

        // Regression: shorthand IP `127.0x1` canonicalizes to `127.0.0.1` and must NOT bypass `*.0x1` grant.
        let shorthand_caps = Capabilities::from_json(&serde_json::json!({
            "network": {
                "hosts": ["*.0x1"]
            }
        }))
        .expect("parse shorthand caps");
        let shorthand_err = NetCfg::http_probe(
            format!("http://127.0x1:{path_port}/"),
            Some(2_000),
            make_system(shorthand_caps),
        )
        .await;
        assert!(
            shorthand_err.is_err(),
            "shorthand 127.0x1 canonicalized to 127.0.0.1 must be denied by *.0x1 host grant"
        );

        // Regression: shorthand IP `127.0x1` must ALSO be denied for dnsResolve and tlsInspect under `*.0x1`.
        let shorthand_sys = make_system(
            Capabilities::from_json(&serde_json::json!({
                "network": { "hosts": ["*.0x1"] }
            }))
            .expect("caps"),
        );
        assert_eq!(
            authorize_dns_resolve_access(&shorthand_sys, "127.0x1")
                .expect_err("127.0x1 dnsResolve must be denied by *.0x1")
                .code(),
            codes::ACCESS_DENIED
        );
        assert_eq!(
            authorize_tls_inspect_access(&shorthand_sys, "127.0x1", 443)
                .expect_err("127.0x1 tlsInspect must be denied by *.0x1")
                .code(),
            codes::ACCESS_DENIED
        );

        // Regression: scoped IPv6 link-local target `fe80::1%eth0` is accepted for unrestricted / matching grant.
        assert!(authorize_dns_resolve_access(&make_unrestricted_system(), "fe80::1%eth0").is_ok());
        assert!(authorize_tls_inspect_access(&make_unrestricted_system(), "[fe80::1%eth0]", 443).is_ok());

        // Regression: expanded IPv6 socket grant `[0:0:0:0:0:0:0:1]:443` authorizes canonical `::1:443`.
        let mut expanded_v6_caps = Capabilities::default();
        expanded_v6_caps
            .network
            .sockets
            .push(SocketGrant::new("[0:0:0:0:0:0:0:1]:443").expect("expanded v6 socket grant"));
        let expanded_v6_sys = make_system(expanded_v6_caps);
        assert!(authorize_tcp_socket_access(&expanded_v6_sys, "::1", 443).is_ok());
        assert!(authorize_tls_inspect_access(&expanded_v6_sys, "[::1]", 443).is_ok());
        assert_eq!(
            authorize_tcp_socket_access(&expanded_v6_sys, "::1", 8443)
                .expect_err("different port must be denied")
                .code(),
            codes::ACCESS_DENIED
        );

        // Regression (Round 5): `network.hosts = ["[::1]"]` must work consistently across HTTP, TLS, and DNS
        // while still denying other IPv6 addresses.
        let v6_host_caps = Capabilities::from_json(&serde_json::json!({
            "network": { "hosts": ["[::1]"] }
        }))
        .expect("v6 host caps");
        let v6_host_sys = make_system(v6_host_caps);
        assert!(authorize_http_probe_access(&v6_host_sys, "http://[::1]:8080/health").is_ok());
        assert!(authorize_tls_inspect_access(&v6_host_sys, "::1", 443).is_ok());
        assert!(authorize_dns_resolve_access(&v6_host_sys, "::1").is_ok());
        assert_eq!(
            authorize_tls_inspect_access(&v6_host_sys, "::2", 443)
                .expect_err("::2 must be denied")
                .code(),
            codes::ACCESS_DENIED
        );

        // Regression (Round 5): restricted mode rejects scoped IPv6 zone targets even when `[fe80::1]:443`
        // or `fe80::1` is granted, because grants do not express interface scope.
        let mut scoped_v6_caps = Capabilities::default();
        scoped_v6_caps
            .network
            .sockets
            .push(SocketGrant::new("[fe80::1]:443").expect("fe80 socket grant"));
        scoped_v6_caps
            .network
            .hosts
            .push(HostPattern::new("[fe80::1]").expect("fe80 host grant"));
        let scoped_v6_sys = make_system(scoped_v6_caps);
        assert_eq!(
            authorize_tcp_socket_access(&scoped_v6_sys, "fe80::1%eth0", 443)
                .expect_err("scoped zone must be denied in restricted tcpPing")
                .code(),
            codes::ACCESS_DENIED
        );
        assert_eq!(
            authorize_tls_inspect_access(&scoped_v6_sys, "[fe80::1%eth0]", 443)
                .expect_err("scoped zone must be denied in restricted tlsInspect")
                .code(),
            codes::ACCESS_DENIED
        );
        assert_eq!(
            authorize_dns_resolve_access(&scoped_v6_sys, "fe80::1%eth0")
                .expect_err("scoped zone must be denied in restricted dnsResolve")
                .code(),
            codes::ACCESS_DENIED
        );
        // Unrestricted mode still permits scoped IPv6 targets, and non-scoped `[fe80::1]:443` still matches.
        assert!(authorize_tcp_socket_access(&scoped_v6_sys, "fe80::1", 443).is_ok());
        assert!(authorize_tcp_socket_access(&make_unrestricted_system(), "fe80::1%eth0", 443).is_ok());

        // Regression (Round 5): NSH shExpMatch returns rapidly on 100k literal miss and errors on
        // adversarial `?`-dense budget overflow.
        let long_a = "a".repeat(100_000);
        let pat_b = format!("*{}b", "a".repeat(50_000));
        assert!(!NetCfg::sh_exp_match(long_a, pat_b).expect("linear sh_exp_match"));
        assert!(
            NetCfg::sh_exp_match("a".repeat(10_000), format!("*{}b*", "a?".repeat(2_000))).is_err(),
            "adversarial ?-dense pattern must return explicit error"
        );

        // Regression (Round 6): NSH shouldBypass enforces wildcard budget and cross-capability
        // intersection between `declared` and `granted` works per side (hosts vs sockets, app vs hosts).
        assert!(
            NetCfg::should_bypass("a".repeat(10_000), vec![format!("*{}b*", "a?".repeat(2_000))]).is_err(),
            "adversarial ?-dense bypass pattern must return explicit error"
        );
        let mut declared_tls = Capabilities::default();
        declared_tls
            .network
            .hosts
            .push(HostPattern::new("localhost").expect("declared host"));
        let mut granted_tls = Capabilities::default();
        granted_tls
            .network
            .sockets
            .push(SocketGrant::new("localhost:443").expect("granted socket"));
        let cross_tls_sys = System::new(
            Arc::new(Access {
                declared: declared_tls,
                granted: Some(granted_tls),
            }),
            None,
            TrustedPaths::default(),
            Quotas::default(),
        );
        assert!(authorize_tls_inspect_access(&cross_tls_sys, "localhost", 443).is_ok());
        assert_eq!(
            authorize_tls_inspect_access(&cross_tls_sys, "localhost", 8443)
                .expect_err("port outside granted socket must be denied")
                .code(),
            codes::ACCESS_DENIED
        );

        let mut declared_dns = Capabilities::default();
        declared_dns.application = true;
        let mut granted_dns = Capabilities::default();
        granted_dns
            .network
            .hosts
            .push(HostPattern::new("localhost").expect("granted dns host"));
        let cross_dns_sys = System::new(
            Arc::new(Access {
                declared: declared_dns,
                granted: Some(granted_dns),
            }),
            None,
            TrustedPaths::default(),
            Quotas::default(),
        );
        assert!(authorize_dns_resolve_access(&cross_dns_sys, "localhost").is_ok());
        assert_eq!(
            authorize_dns_resolve_access(&cross_dns_sys, "other.example")
                .expect_err("host outside granted hosts must be denied")
                .code(),
            codes::ACCESS_DENIED
        );
    }

    #[test]
    fn typescript_declarations_export_netcfg_and_all_apis() {
        let ui_set = nsh_netcfg::registry();
        let dts = declarations(&ui_set, &[]);
        for symbol in [
            "NetCfg",
            "getSystemProxy",
            "setSystemProxy",
            "clearSystemProxy",
            "acquireProxyOverride",
            "restoreProxyOverride",
            "activeProxyOverrides",
            "shouldBypass",
            "evaluateProxyRules",
            "shExpMatch",
            "isInNet",
            "isInCidr",
            "dnsDomainIs",
            "isPlainHostName",
            "localHostOrDomainIs",
            "routes",
            "dnsConfig",
            "hostsEntries",
            "lookupHosts",
            "listeningPorts",
            "snapshot",
            "tcpPing",
            "dnsResolve",
            "tlsInspect",
            "httpProbe",
            "SystemProxyConfig",
            "ProxyRule",
            "ProxyDecision",
            "RouteEntry",
            "DnsConfig",
            "HostEntry",
            "ListeningSocket",
            "TcpPingResult",
            "DnsResolveResult",
            "TlsInspectResult",
            "HttpProbeResult",
            "NetworkStackSnapshot",
        ] {
            assert!(dts.contains(symbol), "declarations must export {symbol}:\n{dts}");
        }
    }
}
