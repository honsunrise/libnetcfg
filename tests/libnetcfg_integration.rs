//! Zero-mock integration tests for `libnetcfg`.

use std::collections::BTreeMap;
use std::sync::Arc;

use libnetcfg::{
    FileProxyBackend, IpFamily, NetCfgError, ProxyActionKind, ProxyBackend, ProxyEndpoint, ProxyGuard,
    ProxyRule, ProxyRuleKind, ProxySource, SocketProtocol, SystemProxyConfig, SystemProxyUpdate,
    TlsInspectOptions, dns_config, dns_domain_is, dns_resolve, evaluate_proxy_rules,
    format_windows_proxy_server, hosts_entries, http_probe, is_in_cidr, is_in_net, is_plain_host_name,
    local_host_or_domain_is, lookup_host_in_entries, network_stack_snapshot, parse_bsd_netstat_routes,
    parse_gsettings_string_array, parse_hosts_file, parse_netstat_listening, parse_proc_net_ipv6_route,
    parse_proc_net_route, parse_proc_net_sockets, parse_resolv_conf, parse_scutil_dns,
    parse_scutil_proxy_output, parse_windows_proxy_values, parse_windows_route_print,
    read_proxy_from_env_map, routes, sh_exp_match, should_bypass, tcp_ping, tls_inspect,
    validate_proxy_update,
};
use rcgen::{CertificateParams, DnType, KeyPair, SanType};
use rustls::ServerConfig;
use rustls::pki_types::PrivateKeyDer;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

#[test]
fn pac_helpers_and_bypass_matcher_cover_cidr_wildcards_local_and_ipv6() {
    assert!(sh_exp_match("api.service.local", "*.service.*"));
    assert!(sh_exp_match("node-1.internal", "node-?.internal"));
    assert!(!sh_exp_match("node-12.internal", "node-?.internal"));

    assert!(dns_domain_is("www.example.com", ".example.com"));
    assert!(dns_domain_is("example.com", "example.com"));
    assert!(!dns_domain_is("badexample.com", ".example.com"));

    assert!(is_plain_host_name("intranet"));
    assert!(!is_plain_host_name("intranet.corp"));
    assert!(!is_plain_host_name("::1"));

    assert!(local_host_or_domain_is("www.example.com", "www.example.com"));
    assert!(local_host_or_domain_is("www", "www.example.com"));
    assert!(!local_host_or_domain_is("api.example.com", "www.example.com"));

    assert!(is_in_net("192.168.12.5", "192.168.0.0", "255.255.0.0"));
    assert!(!is_in_net("10.0.0.1", "192.168.0.0", "255.255.0.0"));
    assert!(is_in_net("10.24.0.9", "10.0.0.0/8", ""));
    assert!(is_in_cidr("fc00::1234", "fc00::/7"));
    assert!(!is_in_cidr("2001:db8::1", "fc00::/7"));

    let bypass = vec![
        "<local>".to_owned(),
        "192.168.0.0/16".to_owned(),
        "fc00::/7".to_owned(),
        "*.corp.internal".to_owned(),
        ".example.org".to_owned(),
        "pinned.test:8443".to_owned(),
        "[::1]".to_owned(),
    ];

    assert!(should_bypass("localhost", &bypass));
    assert!(should_bypass("devbox", &bypass));
    assert!(should_bypass("127.0.0.1", &bypass));
    assert!(should_bypass("http://192.168.42.10:8080/health", &bypass));
    assert!(should_bypass("http://[fd12::1]:9000/", &bypass));
    assert!(should_bypass("api.corp.internal", &bypass));
    assert!(!should_bypass("corp.internal", &bypass));
    assert!(should_bypass("example.org", &bypass));
    assert!(should_bypass("sub.example.org", &bypass));
    assert!(should_bypass("https://pinned.test:8443/v1", &bypass));
    assert!(!should_bypass("https://pinned.test:443/v1", &bypass));
    assert!(should_bypass("http://[::1]:3000", &bypass));
    assert!(!should_bypass("https://public.example.com", &bypass));
}

#[test]
fn proxy_rule_engine_evaluates_all_rule_kinds_in_priority_order() {
    let rules = vec![
        ProxyRule {
            name: Some("block-ads".to_owned()),
            kind: ProxyRuleKind::DomainKeyword,
            pattern: "tracker".to_owned(),
            action: ProxyActionKind::Reject,
            proxy: None,
        },
        ProxyRule {
            name: Some("lan-direct".to_owned()),
            kind: ProxyRuleKind::Cidr,
            pattern: "10.0.0.0/8".to_owned(),
            action: ProxyActionKind::Direct,
            proxy: None,
        },
        ProxyRule {
            name: Some("exact-api".to_owned()),
            kind: ProxyRuleKind::ExactDomain,
            pattern: "api.github.com".to_owned(),
            action: ProxyActionKind::Proxy,
            proxy: Some("http://127.0.0.1:7890".to_owned()),
        },
        ProxyRule {
            name: Some("corp-suffix".to_owned()),
            kind: ProxyRuleKind::DomainSuffix,
            pattern: ".corp.example".to_owned(),
            action: ProxyActionKind::Proxy,
            proxy: Some("socks5://127.0.0.1:1080".to_owned()),
        },
        ProxyRule {
            name: Some("alt-port".to_owned()),
            kind: ProxyRuleKind::Port,
            pattern: "8080-8090,9443".to_owned(),
            action: ProxyActionKind::Proxy,
            proxy: Some("http://127.0.0.1:8888".to_owned()),
        },
        ProxyRule {
            name: Some("wss-scheme".to_owned()),
            kind: ProxyRuleKind::Scheme,
            pattern: "wss".to_owned(),
            action: ProxyActionKind::Proxy,
            proxy: Some("http://127.0.0.1:7891".to_owned()),
        },
    ];

    let blocked = evaluate_proxy_rules("https://metrics.tracker.example/ping", &rules).expect("eval");
    assert_eq!(blocked.action, ProxyActionKind::Reject);
    assert_eq!(blocked.matched_rule_index, Some(0));
    assert_eq!(blocked.matched_rule_name.as_deref(), Some("block-ads"));

    let lan = evaluate_proxy_rules("http://10.1.2.3:8080/status", &rules).expect("eval");
    assert_eq!(lan.action, ProxyActionKind::Direct);
    assert_eq!(lan.matched_rule_index, Some(1));

    let api = evaluate_proxy_rules("https://api.github.com/repos", &rules).expect("eval");
    assert_eq!(api.action, ProxyActionKind::Proxy);
    assert_eq!(api.proxy.as_deref(), Some("http://127.0.0.1:7890"));
    assert_eq!(api.port, 443);

    let suffix = evaluate_proxy_rules("https://git.corp.example/", &rules).expect("eval");
    assert_eq!(suffix.action, ProxyActionKind::Proxy);
    assert_eq!(suffix.proxy.as_deref(), Some("socks5://127.0.0.1:1080"));

    let port_match = evaluate_proxy_rules("http://service.dev:8085/api", &rules).expect("eval");
    assert_eq!(port_match.action, ProxyActionKind::Proxy);
    assert_eq!(port_match.proxy.as_deref(), Some("http://127.0.0.1:8888"));

    let scheme_match = evaluate_proxy_rules("wss://stream.example.net/ws", &rules).expect("eval");
    assert_eq!(scheme_match.action, ProxyActionKind::Proxy);
    assert_eq!(scheme_match.proxy.as_deref(), Some("http://127.0.0.1:7891"));

    let fallback = evaluate_proxy_rules("https://unmatched.example.net/", &rules).expect("eval");
    assert_eq!(fallback.action, ProxyActionKind::Direct);
    assert_eq!(fallback.matched_rule_index, None);

    let err = evaluate_proxy_rules("   ", &rules).expect_err("empty URL must fail");
    assert_eq!(err.code(), "EINVAL");
}

#[test]
fn system_proxy_parsers_and_transactional_proxy_guard_with_crash_recovery() {
    let mut env = BTreeMap::new();
    env.insert("HTTP_PROXY".to_owned(), "http://127.0.0.1:7890".to_owned());
    env.insert("HTTPS_PROXY".to_owned(), "http://127.0.0.1:7890".to_owned());
    env.insert("ALL_PROXY".to_owned(), "socks5://127.0.0.1:7891".to_owned());
    env.insert("NO_PROXY".to_owned(), "localhost,127.0.0.1,.corp.local".to_owned());
    let env_cfg = read_proxy_from_env_map(&env);
    assert!(env_cfg.enabled);
    assert_eq!(env_cfg.source, ProxySource::Env);
    assert_eq!(env_cfg.http.as_ref().map(|e| e.port), Some(7890));
    assert_eq!(env_cfg.socks5.as_ref().map(|e| e.port), Some(7891));
    assert_eq!(env_cfg.bypass, vec!["localhost", "127.0.0.1", ".corp.local"]);

    let scutil_sample = r#"
<dictionary> {
  ExceptionsList : <array> {
    0 : *.local
    1 : 169.254/16
  }
  HTTPEnable : 1
  HTTPPort : 7890
  HTTPProxy : 127.0.0.1
  HTTPSEnable : 1
  HTTPSPort : 7890
  HTTPSProxy : 127.0.0.1
  ProxyAutoConfigEnable : 1
  ProxyAutoConfigURLString : http://127.0.0.1:9000/proxy.pac
  SOCKSEnable : 1
  SOCKSPort : 7891
  SOCKSProxy : 127.0.0.1
}
"#;
    let mac_cfg = parse_scutil_proxy_output(scutil_sample);
    assert!(mac_cfg.enabled);
    assert_eq!(mac_cfg.source, ProxySource::MacosSc);
    assert_eq!(mac_cfg.pac_url.as_deref(), Some("http://127.0.0.1:9000/proxy.pac"));
    assert_eq!(mac_cfg.bypass, vec!["*.local", "169.254/16"]);

    let win_cfg = parse_windows_proxy_values(
        true,
        Some("http=127.0.0.1:8080;https=127.0.0.1:8443;socks=127.0.0.1:1080"),
        Some("localhost;127.*;<local>"),
        Some("http://proxy.corp/wpad.dat"),
    );
    assert!(win_cfg.enabled);
    assert_eq!(win_cfg.source, ProxySource::WindowsReg);
    assert_eq!(win_cfg.http.as_ref().map(|e| e.port), Some(8080));
    assert_eq!(win_cfg.https.as_ref().map(|e| e.port), Some(8443));
    assert_eq!(win_cfg.socks5.as_ref().map(|e| e.port), Some(1080));
    assert_eq!(win_cfg.bypass, vec!["localhost", "127.*", "<local>"]);

    assert_eq!(
        parse_gsettings_string_array("@as ['localhost', '127.0.0.0/8', '::1']"),
        vec!["localhost", "127.0.0.0/8", "::1"]
    );

    let invalid = SystemProxyUpdate {
        enabled: true,
        http: Some(ProxyEndpoint {
            host: "".to_owned(),
            port: 8080,
            enabled: true,
        }),
        ..Default::default()
    };
    assert_eq!(validate_proxy_update(&invalid).expect_err("empty host").code(), "EINVAL");

    let formatted = format_windows_proxy_server(&SystemProxyUpdate {
        enabled: true,
        http: Some(ProxyEndpoint {
            host: "127.0.0.1".to_owned(),
            port: 7890,
            enabled: true,
        }),
        socks5: Some(ProxyEndpoint {
            host: "127.0.0.1".to_owned(),
            port: 7891,
            enabled: true,
        }),
        ..Default::default()
    });
    assert_eq!(formatted.as_deref(), Some("http=127.0.0.1:7890;socks=127.0.0.1:7891"));

    // Transactional ProxyGuard lifecycle backed by a real JSON file + crash-recovery journal.
    let dir = tempfile::tempdir().expect("tempdir");
    let state_path = dir.path().join("system-proxy.json");
    let journal_path = dir.path().join("proxy-guard.journal.json");
    let backend = Arc::new(FileProxyBackend::new(&state_path));

    let initial = SystemProxyUpdate {
        enabled: true,
        http: Some(ProxyEndpoint {
            host: "10.0.0.1".to_owned(),
            port: 3128,
            enabled: true,
        }),
        bypass: vec!["localhost".to_owned()],
        ..Default::default()
    };
    let baseline: SystemProxyConfig = backend.set(&initial).expect("write initial state");

    let override_update = SystemProxyUpdate {
        enabled: true,
        http: Some(ProxyEndpoint {
            host: "127.0.0.1".to_owned(),
            port: 7890,
            enabled: true,
        }),
        https: Some(ProxyEndpoint {
            host: "127.0.0.1".to_owned(),
            port: 7890,
            enabled: true,
        }),
        bypass: vec!["<local>".to_owned(), "10.0.0.0/8".to_owned()],
        ..Default::default()
    };

    // 1) Explicit restore + idempotency.
    {
        let mut guard =
            ProxyGuard::acquire_with_backend(backend.clone(), &override_update, Some(journal_path.clone()))
                .expect("acquire guard");
        assert!(guard.is_active());
        assert!(journal_path.exists());
        assert_eq!(backend.get().expect("read active").http.as_ref().map(|e| e.port), Some(7890));

        let restored = guard.restore().expect("restore");
        assert!(!guard.is_active());
        assert!(!journal_path.exists());
        assert_eq!(restored, baseline);
        assert_eq!(backend.get().expect("read restored"), baseline);

        // Idempotent second call.
        let again = guard.restore().expect("second restore");
        assert_eq!(again, baseline);
    }

    // 2) RAII Drop auto-restore without explicit restore() call.
    {
        let _guard =
            ProxyGuard::acquire_with_backend(backend.clone(), &override_update, Some(journal_path.clone()))
                .expect("acquire guard for drop");
        assert_eq!(
            backend
                .get()
                .expect("read overridden")
                .http
                .as_ref()
                .map(|e| e.port),
            Some(7890)
        );
    }
    assert_eq!(backend.get().expect("restored on drop"), baseline);
    assert!(!journal_path.exists());

    // 3) Live guard cannot be hijacked by recover_from_journal, replaying a journal from an
    //    already-restored guard is rejected as stale, and post-crash recovery on an unrestored
    //    backend restores baseline.
    let stale_journal_bytes = {
        let guard =
            ProxyGuard::acquire_with_backend(backend.clone(), &override_update, Some(journal_path.clone()))
                .expect("acquire guard for crash recovery");
        assert!(journal_path.exists());
        // While guard is still alive, recovery must be refused via active guard + backend OS lock.
        let hijack_err = ProxyGuard::recover_from_journal(backend.clone(), &journal_path)
            .expect_err("active guard journal must not be hijacked");
        assert_eq!(hijack_err.code(), "ERR_SYSTEM_PROXY");
        let bytes = std::fs::read(&journal_path).expect("read journal snapshot");
        drop(guard);
        bytes
    };
    // Because `guard` cleanly restored above, replaying its stale journal must be rejected and
    // the verified stale file cleaned up without touching backend state.
    std::fs::write(&journal_path, &stale_journal_bytes).expect("rewrite stale journal");
    let stale_err = ProxyGuard::recover_from_journal(backend.clone(), &journal_path)
        .expect_err("replaying an already-restored journal must be refused");
    assert_eq!(stale_err.code(), "ERR_SYSTEM_PROXY");
    assert!(
        !journal_path.exists(),
        "verified stale journal should be cleaned up so the path is not deadlocked"
    );

    // Simulate a genuine post-SIGKILL crash state on a fresh backend (journal persisted on disk,
    // override written to state file, process exited without running Drop/restore).
    let crash_state_path = dir.path().join("crash-proxy-state.json");
    let crash_journal_path = dir.path().join("crash-proxy.journal.json");
    let crash_backend = Arc::new(FileProxyBackend::new(&crash_state_path));
    crash_backend
        .set(&override_update)
        .expect("apply override before crash");
    let crash_record = serde_json::json!({
        "transaction_id": 1,
        "backend_key": crash_backend.backend_key(),
        "previous": baseline,
    });
    std::fs::write(&crash_journal_path, serde_json::to_string_pretty(&crash_record).expect("json"))
        .expect("persist post-crash journal");
    assert_eq!(
        crash_backend
            .get()
            .expect("still overridden")
            .http
            .as_ref()
            .map(|e| e.port),
        Some(7890)
    );
    let recovered =
        ProxyGuard::recover_from_journal(crash_backend.clone(), &crash_journal_path).expect("recover");
    assert_eq!(recovered, baseline);
    assert_eq!(crash_backend.get().expect("recovered baseline"), baseline);
    assert!(!crash_journal_path.exists());
}

#[test]
fn host_stack_parsers_with_real_temp_fixtures_and_live_inspection() {
    let dir = tempfile::tempdir().expect("tempdir");

    let proc_route_path = dir.path().join("route");
    std::fs::write(
        &proc_route_path,
        concat!(
            "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n",
            "eth0\t00000000\t0100A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0\n",
            "eth0\t0000A8C0\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0\n",
        ),
    )
    .expect("write route fixture");
    let v4_routes = parse_proc_net_route(&std::fs::read_to_string(&proc_route_path).expect("read"));
    assert_eq!(v4_routes.len(), 2);
    assert!(v4_routes[0].is_default);
    assert_eq!(v4_routes[0].gateway.as_deref(), Some("192.168.0.1"));
    assert_eq!(v4_routes[0].flags, "UG");
    assert_eq!(v4_routes[1].destination, "192.168.0.0");
    assert_eq!(v4_routes[1].prefix_len, 24);
    assert_eq!(v4_routes[1].gateway, None);

    let v6_fixture = concat!(
        "00000000000000000000000000000000 00 00000000000000000000000000000000 00 fe800000000000000000000000000001 00000064 00000001 00000000 00000003 eth0\n",
        "20010db8000000000000000000000000 40 00000000000000000000000000000000 00 00000000000000000000000000000000 00000100 00000001 00000000 00000001 eth0\n",
    );
    let v6_routes = parse_proc_net_ipv6_route(v6_fixture);
    assert_eq!(v6_routes.len(), 2);
    assert_eq!(v6_routes[0].family, IpFamily::Ipv6);
    assert!(v6_routes[0].is_default);
    assert_eq!(v6_routes[0].gateway.as_deref(), Some("fe80::1"));
    assert_eq!(v6_routes[1].destination, "2001:db8::");
    assert_eq!(v6_routes[1].prefix_len, 64);

    let bsd_routes = parse_bsd_netstat_routes(
        "Internet:\nDestination Gateway Flags Netif\ndefault 192.168.1.1 UGScg en0\nInternet6:\ndefault fe80::1%en0 UGc en0\n",
    );
    assert_eq!(bsd_routes.len(), 2);
    assert!(bsd_routes[0].is_default);
    assert_eq!(bsd_routes[1].family, IpFamily::Ipv6);

    let win_routes = parse_windows_route_print(
        "IPv4 Route Table\n0.0.0.0 0.0.0.0 192.168.1.1 192.168.1.25 25\n127.0.0.0 255.0.0.0 On-link 127.0.0.1 331\n",
    );
    assert_eq!(win_routes.len(), 2);
    assert!(win_routes[0].is_default);
    assert_eq!(win_routes[0].gateway.as_deref(), Some("192.168.1.1"));

    let resolv_path = dir.path().join("resolv.conf");
    std::fs::write(
        &resolv_path,
        "# generated\nnameserver 1.1.1.1\nnameserver 8.8.8.8 # backup\nsearch corp.local dev.local\noptions edns0 ndots:2\n",
    )
    .expect("write resolv");
    let dns = parse_resolv_conf(&std::fs::read_to_string(&resolv_path).expect("read"), "fixture");
    assert_eq!(dns.nameservers, vec!["1.1.1.1", "8.8.8.8"]);
    assert_eq!(dns.search_domains, vec!["corp.local", "dev.local"]);
    assert_eq!(dns.options, vec!["edns0", "ndots:2"]);

    let scutil_dns =
        parse_scutil_dns("resolver #1\n  search domain[0] : corp.local\n  nameserver[0] : 9.9.9.9\n");
    assert_eq!(scutil_dns.nameservers, vec!["9.9.9.9"]);
    assert_eq!(scutil_dns.search_domains, vec!["corp.local"]);

    let hosts_path = dir.path().join("hosts");
    std::fs::write(
        &hosts_path,
        "127.0.0.1 localhost dev.local # loopback\n::1 localhost ip6-localhost\n10.2.3.4 api.internal\n",
    )
    .expect("write hosts");
    let parsed_hosts = parse_hosts_file(&std::fs::read_to_string(&hosts_path).expect("read"));
    assert_eq!(parsed_hosts.len(), 3);
    assert_eq!(parsed_hosts[0].comment.as_deref(), Some("loopback"));
    assert_eq!(lookup_host_in_entries(&parsed_hosts, "LOCALHOST"), vec!["127.0.0.1", "::1"]);
    assert_eq!(lookup_host_in_entries(&parsed_hosts, "api.internal"), vec!["10.2.3.4"]);

    let proc_tcp = concat!(
        "  sl  local_address rem_address   st tx_queue rx_queue\n",
        "   0: 0100007F:1F90 00000000:0000 0A 00000000:00000000\n",
        "   1: 0100007F:9C40 0100007F:1F90 01 00000000:00000000\n",
    );
    let tcp_sockets = parse_proc_net_sockets(proc_tcp, SocketProtocol::Tcp);
    assert_eq!(tcp_sockets.len(), 1);
    assert_eq!(tcp_sockets[0].local_address, "127.0.0.1");
    assert_eq!(tcp_sockets[0].port, 8080);
    assert_eq!(tcp_sockets[0].state, "LISTEN");

    let netstat_sample = "tcp4 0 0 127.0.0.1.9090 *.* LISTEN\nTCP 0.0.0.0:443 0.0.0.0:0 LISTENING 1234\n";
    let ns_sockets = parse_netstat_listening(netstat_sample);
    assert_eq!(ns_sockets.len(), 2);
    assert_eq!(ns_sockets[0].port, 9090);
    assert_eq!(ns_sockets[1].port, 443);

    // Live OS stack probes must succeed cleanly.
    let _live_routes = routes();
    let _live_dns = dns_config();
    let _live_hosts = hosts_entries();
    let snap = network_stack_snapshot();
    let encoded = serde_json::to_string(&snap).expect("serialize snapshot");
    assert!(encoded.contains("listening_ports"));
}

#[tokio::test]
async fn live_tcp_ping_listening_ports_dns_resolve_and_http_probe_against_real_loopback_servers() {
    // 1) Real TCP listener for tcp_ping + listening_ports.
    let tcp_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind tcp listener");
    let tcp_port = tcp_listener.local_addr().expect("local_addr").port();
    let accept_task = tokio::spawn(async move {
        let _ = tcp_listener.accept().await;
    });

    #[cfg(target_os = "linux")]
    {
        let ports = libnetcfg::listening_ports();
        assert!(
            ports
                .iter()
                .any(|s| s.port == tcp_port && s.protocol == SocketProtocol::Tcp),
            "expected live listening socket on port {tcp_port}"
        );
    }

    let ok_ping = tcp_ping("127.0.0.1", tcp_port, 2_000).await.expect("tcp_ping");
    assert!(ok_ping.reachable);
    assert_eq!(ok_ping.resolved_ip.as_deref(), Some("127.0.0.1"));
    assert_eq!(ok_ping.error_kind, None);
    let _ = accept_task.await;

    // 2) Closed port returns reachable=false with connection_refused classification.
    let closed_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind temp port");
    let closed_port = closed_listener.local_addr().expect("local_addr").port();
    drop(closed_listener);
    let refused_ping = tcp_ping("127.0.0.1", closed_port, 5_000)
        .await
        .expect("closed tcp_ping");
    assert!(!refused_ping.reachable);
    assert_eq!(refused_ping.error_kind.as_deref(), Some("connection_refused"));

    // 3) Real DNS resolution for localhost.
    let resolved = dns_resolve("localhost").await.expect("dns_resolve localhost");
    assert!(!resolved.ipv4.is_empty() || !resolved.ipv6.is_empty());

    // 4) Real HTTP/1.1 captive-portal redirect probe (does NOT auto-follow redirects).
    let http_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind http server");
    let http_port = http_listener.local_addr().expect("http addr").port();
    let http_server = tokio::spawn(async move {
        if let Ok((mut sock, _)) = http_listener.accept().await {
            let mut req_buf = [0u8; 1024];
            let _ = sock.read(&mut req_buf).await;
            let resp = concat!(
                "HTTP/1.1 302 Found\r\n",
                "Location: https://portal.netcfg.local/login\r\n",
                "Content-Type: text/plain\r\n",
                "Content-Length: 2\r\n",
                "X-Probe-Server: netcfg-test\r\n",
                "Connection: close\r\n\r\n",
                "OK"
            );
            let _ = sock.write_all(resp.as_bytes()).await;
            let _ = sock.shutdown().await;
        }
    });

    let probe = http_probe(&format!("http://127.0.0.1:{http_port}/generate_204"), 2_000)
        .await
        .expect("http_probe");
    let _ = http_server.await;
    assert_eq!(probe.status_code, 302);
    assert_eq!(probe.status_text, "Found");
    assert_eq!(probe.http_version, "HTTP/1.1");
    assert_eq!(probe.redirect_location.as_deref(), Some("https://portal.netcfg.local/login"));
    assert_eq!(probe.content_type.as_deref(), Some("text/plain"));
    assert_eq!(probe.content_length, Some(2));
    assert_eq!(probe.resolved_ip.as_deref(), Some("127.0.0.1"));
    assert!(
        probe
            .headers
            .iter()
            .any(|h| h.name == "X-Probe-Server" && h.value == "netcfg-test")
    );
}

#[tokio::test]
async fn live_tls_inspect_verifies_strict_rejection_and_diagnostic_certificate_extraction() {
    let mut params = CertificateParams::default();
    params
        .distinguished_name
        .push(DnType::CommonName, "api.netcfg.local");
    params.subject_alt_names = vec![
        SanType::DnsName("api.netcfg.local".try_into().expect("dns san")),
        SanType::DnsName("localhost".try_into().expect("localhost san")),
        SanType::IpAddress(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)),
    ];
    let key_pair = KeyPair::generate().expect("generate keypair");
    let cert = params.self_signed(&key_pair).expect("self-signed cert");
    let cert_der = cert.der().clone();
    let key_der = PrivateKeyDer::try_from(key_pair.serialize_der()).expect("private key der");

    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let server_cfg = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("protocol versions")
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .expect("server cert");
    let acceptor = TlsAcceptor::from(Arc::new(server_cfg));

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind tls listener");
    let port = listener.local_addr().expect("tls addr").port();

    // Accept two real TLS connections: first strict (fails verification), second diagnostic (succeeds).
    let server = tokio::spawn(async move {
        for _ in 0..2 {
            if let Ok((stream, _)) = listener.accept().await {
                let acc = acceptor.clone();
                tokio::spawn(async move {
                    let _ = acc.accept(stream).await;
                });
            }
        }
    });

    let strict_err = tls_inspect(
        "127.0.0.1",
        port,
        TlsInspectOptions {
            timeout_ms: Some(3_000),
            server_name: Some("api.netcfg.local".to_owned()),
            insecure_skip_verify: Some(false),
        },
    )
    .await
    .expect_err("self-signed cert must be rejected in strict mode");
    assert!(matches!(strict_err, NetCfgError::Tls(_)), "got {strict_err:?}");

    let info = tls_inspect(
        "127.0.0.1",
        port,
        TlsInspectOptions {
            timeout_ms: Some(3_000),
            server_name: Some("api.netcfg.local".to_owned()),
            insecure_skip_verify: Some(true),
        },
    )
    .await
    .expect("diagnostic tls_inspect must succeed");
    let _ = server.await;

    assert!(!info.verified);
    assert_eq!(info.server_name, "api.netcfg.local");
    assert_eq!(info.resolved_ip, "127.0.0.1");
    assert!(info.protocol_version.contains("TLS"), "protocol={}", info.protocol_version);
    assert!(!info.cipher_suite.is_empty());
    assert_eq!(info.chain_length, 1);
    assert!(info.certificate.subject.contains("api.netcfg.local"));
    assert!(info.certificate.is_self_signed);
    assert!(!info.certificate.is_expired);
    assert_eq!(info.certificate.version, 3);
    assert_eq!(info.certificate.sha256_fingerprint.len(), 95);
    assert!(
        info.certificate
            .subject_alt_names
            .iter()
            .any(|san| san == "DNS:api.netcfg.local")
    );
    assert!(
        info.certificate
            .subject_alt_names
            .iter()
            .any(|san| san == "IP:127.0.0.1")
    );
    // Validity dates must be formatted as UTC ISO-8601 (`YYYY-MM-DDTHH:MM:SSZ`), not RFC 2822.
    assert!(
        info.certificate.not_before_iso.ends_with('Z') && info.certificate.not_before_iso.contains('T'),
        "expected ISO-8601 not_before_iso, got {}",
        info.certificate.not_before_iso
    );
    assert!(
        info.certificate.not_after_iso.ends_with('Z') && info.certificate.not_after_iso.contains('T'),
        "expected ISO-8601 not_after_iso, got {}",
        info.certificate.not_after_iso
    );
}

#[test]
fn regression_rules_proxy_and_stack_parsers_handle_edge_cases() {
    // 1) Invalid bracketed IPv6 ports must not degrade to match-all-ports.
    assert!(!should_bypass("http://[::1]:8080/", &["[::1]:99999".to_owned()]));
    assert!(!should_bypass("http://[::1]:8080/", &["[::1]:bad".to_owned()]));
    assert!(!should_bypass("http://[::1]:8080/", &["[::1]garbage".to_owned()]));
    assert!(!should_bypass("http://[::1]:8080/", &["[::1]:0".to_owned()]));
    assert!(should_bypass("http://[::1]:8080/", &["[::1]:8080".to_owned()]));
    assert!(should_bypass("http://[::1]:8080/", &["[::1]".to_owned()]));

    // 2) macOS scutil abbreviated CIDR `169.254/16` works in should_bypass while is_in_cidr stays strict.
    let scutil_cfg = parse_scutil_proxy_output(
        "<dictionary> {\n  ExceptionsList : <array> {\n    0 : *.local\n    1 : 169.254/16\n  }\n  HTTPEnable : 1\n  HTTPPort : 7890\n  HTTPProxy : 127.0.0.1\n  __SCOPED__ : <dictionary> {\n    utun0 : <dictionary> {\n      HTTPEnable : 0\n      HTTPProxy : 10.99.99.99\n    }\n  }\n}\n",
    );
    assert_eq!(scutil_cfg.http.as_ref().map(|e| e.host.as_str()), Some("127.0.0.1"));
    assert!(scutil_cfg.http.as_ref().is_some_and(|e| e.enabled));
    assert!(should_bypass("169.254.12.34", &scutil_cfg.bypass));
    assert!(!should_bypass("169.255.12.34", &scutil_cfg.bypass));
    assert!(!is_in_cidr("169.254.12.34", "169.254/16"));

    // 3) Compound globs starting with `*.` use glob matching; simple `*.example` still excludes apex.
    assert!(should_bypass("api.dev-1.example", &["*.dev-?.example".to_owned()]));
    assert!(!should_bypass("api.dev-12.example", &["*.dev-?.example".to_owned()]));
    assert!(!should_bypass("example.org", &["*.example.org".to_owned()]));
    assert!(should_bypass("sub.example.org", &["*.example.org".to_owned()]));

    // 4) Schemeless parse_proxy_url respects caller default_port while preserving explicit :80.
    let socks = libnetcfg::parse_proxy_url("socks.corp.local", 1080).expect("schemeless socks");
    assert_eq!(socks.port, 1080);
    let explicit_80 = libnetcfg::parse_proxy_url("proxy.corp.local:80", 8080).expect("explicit 80");
    assert_eq!(explicit_80.port, 80);
    assert!(libnetcfg::parse_proxy_url("http://127.0.0.1:0", 8080).is_none());

    // 5) Bare IPv6 proxy host round-trips through Windows ProxyServer format & parse.
    let v6_update = SystemProxyUpdate {
        enabled: true,
        http: Some(ProxyEndpoint {
            host: "::1".to_owned(),
            port: 7890,
            enabled: true,
        }),
        socks5: Some(ProxyEndpoint {
            host: "2001:db8::1".to_owned(),
            port: 1080,
            enabled: true,
        }),
        ..Default::default()
    };
    let formatted = format_windows_proxy_server(&v6_update).expect("formatted v6");
    assert_eq!(formatted, "http=[::1]:7890;socks=[2001:db8::1]:1080");
    let parsed_v6 = parse_windows_proxy_values(true, Some(&formatted), None, None);
    assert_eq!(parsed_v6.http.as_ref().map(|e| (e.host.as_str(), e.port)), Some(("::1", 7890)));
    assert_eq!(
        parsed_v6.socks5.as_ref().map(|e| (e.host.as_str(), e.port)),
        Some(("2001:db8::1", 1080))
    );

    // 6) validate_proxy_update rejects injection characters in host, bypass, PAC, and service.
    let bad_host = SystemProxyUpdate {
        enabled: true,
        http: Some(ProxyEndpoint {
            host: "127.0.0.1:8080;https=evil.com".to_owned(),
            port: 8080,
            enabled: true,
        }),
        ..Default::default()
    };
    assert_eq!(
        validate_proxy_update(&bad_host)
            .expect_err("injection host")
            .code(),
        "EINVAL"
    );
    let bad_service = SystemProxyUpdate {
        enabled: false,
        network_service: Some("-setwebproxy".to_owned()),
        ..Default::default()
    };
    assert_eq!(
        validate_proxy_update(&bad_service)
            .expect_err("flag injection")
            .code(),
        "EINVAL"
    );

    // 7) Non-ASCII 32-byte UTF-8 input in IPv6 /proc parsers must not panic.
    let non_ascii_32 = "é".repeat(16);
    assert_eq!(non_ascii_32.len(), 32);
    let route_line = format!(
        "{non_ascii_32} 40 00000000000000000000000000000000 00 {non_ascii_32} 00000001 00000001 00000000 00000001 eth0\n"
    );
    assert!(parse_proc_net_ipv6_route(&route_line).is_empty());
    let sock_line = format!(
        "  sl  local_address rem_address st\n   0: {non_ascii_32}:1F90 00000000000000000000000000000000:0000 0A\n"
    );
    assert!(parse_proc_net_sockets(&sock_line, SocketProtocol::Tcp6).is_empty());

    // 8) BSD abbreviated routes, non-gateway MAC lines, Windows persistent routes, and IPv6 netstat `*`.
    let bsd_routes = parse_bsd_netstat_routes(concat!(
        "Internet:\n",
        "Destination Gateway Flags Netif\n",
        "default 192.168.1.1 UGScg en0\n",
        "127 127.0.0.1 UCS lo0\n",
        "169.254 link#14 UCS en0\n",
        "192.168.1 link#14 UCS en0\n",
        "192.168.1.50 aa:bb:cc:dd:ee:ff UHLWI en0\n",
    ));
    assert_eq!(bsd_routes.len(), 5);
    assert_eq!((bsd_routes[1].destination.as_str(), bsd_routes[1].prefix_len), ("127.0.0.0", 8));
    assert_eq!(
        (bsd_routes[2].destination.as_str(), bsd_routes[2].prefix_len),
        ("169.254.0.0", 16)
    );
    assert_eq!(
        (bsd_routes[3].destination.as_str(), bsd_routes[3].prefix_len),
        ("192.168.1.0", 24)
    );
    assert_eq!(bsd_routes[4].gateway, None);

    let win_routes = parse_windows_route_print(concat!(
        "IPv4 Route Table\n",
        "Active Routes:\n",
        "0.0.0.0 0.0.0.0 192.168.1.1 192.168.1.25 25\n",
        "Persistent Routes:\n",
        "0.0.0.0 0.0.0.0 10.0.0.1 10.0.0.2 1\n",
    ));
    assert_eq!(win_routes.len(), 1);
    assert_eq!(win_routes[0].gateway.as_deref(), Some("192.168.1.1"));

    let v6_wild = parse_netstat_listening("tcp6 0 0 *.8443 *.* LISTEN\n");
    assert_eq!(v6_wild.len(), 1);
    assert_eq!(v6_wild[0].protocol, SocketProtocol::Tcp6);
    assert_eq!(v6_wild[0].local_address, "::");

    // 9) resolv.conf last search/domain directive wins.
    let resolv =
        parse_resolv_conf("search old.example other.example\ndomain new.example ignored.example\n", "test");
    assert_eq!(resolv.search_domains, vec!["new.example"]);
    let resolv2 = parse_resolv_conf("domain old.example\nsearch a.example b.example\n", "test");
    assert_eq!(resolv2.search_domains, vec!["a.example", "b.example"]);

    // 10) Non-UTF-8 trailing comment in hosts file must not drop valid ASCII entries.
    let mut raw_hosts = b"127.0.0.1 localhost # legacy ".to_vec();
    raw_hosts.extend_from_slice(&[0xFF, 0xFE]);
    raw_hosts.extend_from_slice(b"\n10.0.0.5 api.local\n");
    let entries = libnetcfg::stack::parse_hosts_bytes(&raw_hosts);
    assert_eq!(entries.len(), 2);
    assert_eq!(lookup_host_in_entries(&entries, "localhost"), vec!["127.0.0.1"]);
    assert_eq!(lookup_host_in_entries(&entries, "api.local"), vec!["10.0.0.5"]);
}

#[test]
fn regression_proxy_guard_journal_exclusivity_and_partial_failure_rollback() {
    let dir = tempfile::tempdir().expect("tempdir");
    let state_path = dir.path().join("proxy.tmp");
    let journal_path = dir.path().join("guard.journal.json");
    let backend = Arc::new(FileProxyBackend::new(&state_path));

    let baseline = backend
        .set(&SystemProxyUpdate {
            enabled: true,
            http: Some(ProxyEndpoint {
                host: "10.0.0.1".to_owned(),
                port: 3128,
                enabled: true,
            }),
            ..Default::default()
        })
        .expect("set baseline");

    // 1) Simulate genuine post-SIGKILL crash leaving unrecovered journal (lock released by OS on exit,
    //    no Drop/restore ran); second acquire must NOT overwrite it, and recover_from_journal restores baseline.
    let override_a = SystemProxyUpdate {
        enabled: true,
        http: Some(ProxyEndpoint {
            host: "127.0.0.1".to_owned(),
            port: 7890,
            enabled: true,
        }),
        ..Default::default()
    };
    backend.set(&override_a).expect("leave override_a active");
    std::fs::write(
        &journal_path,
        serde_json::to_string_pretty(&serde_json::json!({
            "transaction_id": 1,
            "backend_key": backend.backend_key(),
            "previous": baseline,
        }))
        .expect("serialize post-crash journal"),
    )
    .expect("leave unrecovered journal");

    let override_b = SystemProxyUpdate {
        enabled: true,
        http: Some(ProxyEndpoint {
            host: "127.0.0.1".to_owned(),
            port: 9999,
            enabled: true,
        }),
        ..Default::default()
    };
    let err = ProxyGuard::acquire_with_backend(backend.clone(), &override_b, Some(journal_path.clone()))
        .err()
        .expect("must refuse to overwrite unrecovered journal");
    assert_eq!(err.code(), "ERR_SYSTEM_PROXY");
    assert_eq!(backend.get().expect("unchanged").http.as_ref().map(|e| e.port), Some(7890));

    // Recovering still restores the true original baseline (port 3128).
    let recovered = ProxyGuard::recover_from_journal(backend.clone(), &journal_path).expect("recover");
    assert_eq!(recovered, baseline);
    assert_eq!(backend.get().expect("restored").http.as_ref().map(|e| e.port), Some(3128));

    // 1b) Out-of-order explicit restore on same backend is rejected; out-of-order Drop defers until top finishes.
    let j1 = dir.path().join("nested1.journal.json");
    let j2 = dir.path().join("nested2.journal.json");
    {
        let mut g1 =
            ProxyGuard::acquire_with_backend(backend.clone(), &override_a, Some(j1.clone())).expect("g1");
        let g2 =
            ProxyGuard::acquire_with_backend(backend.clone(), &override_b, Some(j2.clone())).expect("g2");
        assert_eq!(g1.restore().expect_err("out-of-order restore must fail").code(), "EINVAL");
        // Drop g1 before g2: restoration is deferred until g2 drops, restoring true baseline (3128).
        drop(g1);
        assert_eq!(backend.get().expect("still g2").http.as_ref().map(|e| e.port), Some(9999));
        drop(g2);
    }
    assert_eq!(
        backend
            .get()
            .expect("baseline after nested drop")
            .http
            .as_ref()
            .map(|e| e.port),
        Some(3128)
    );
    assert!(!j1.exists());
    assert!(!j2.exists());

    // 1c) Mismatched native-backup journal cannot bypass FileProxyBackend.
    let foreign_journal = dir.path().join("gnome-foreign.journal.json");
    std::fs::write(
        &foreign_journal,
        r#"{"transaction_id":999,"previous":{"enabled":false,"source":"gnome","http":null,"https":null,"socks5":null,"pac_url":null,"bypass":[],"network_service":null},"native_backup":{"kind":"gnome","mode":"'none'","autoconfig_url":"''","ignore_hosts":"@as []","http_host":"''","http_port":"0","https_host":"''","https_port":"0","socks_host":"''","socks_port":"0"}}"#,
    )
    .expect("write foreign journal");
    let mismatch_err = ProxyGuard::recover_from_journal(backend.clone(), &foreign_journal)
        .expect_err("native journal must be rejected by FileProxyBackend");
    assert_eq!(mismatch_err.code(), "EINVAL");
    assert!(foreign_journal.exists());

    // 2) Partial set failure must roll back to previous state and clean journal when rollback succeeds.
    struct FailingAfterPartialMutation {
        inner: Arc<FileProxyBackend>,
    }
    impl ProxyBackend for FailingAfterPartialMutation {
        fn get(&self) -> Result<SystemProxyConfig, NetCfgError> {
            self.inner.get()
        }
        fn set(&self, update: &SystemProxyUpdate) -> Result<SystemProxyConfig, NetCfgError> {
            if update.http.as_ref().is_some_and(|e| e.port == 9999) {
                // Simulate partial mutation before failing.
                let _ = self.inner.set(update);
                return Err(NetCfgError::SystemProxy("simulated partial write error".to_owned()));
            }
            self.inner.set(update)
        }
    }
    let flaky = Arc::new(FailingAfterPartialMutation {
        inner: backend.clone(),
    });
    let fail_err = ProxyGuard::acquire_with_backend(flaky, &override_b, Some(journal_path.clone()))
        .err()
        .expect("flaky acquire must fail");
    assert_eq!(fail_err.code(), "ERR_SYSTEM_PROXY");
    assert!(!journal_path.exists());
    assert_eq!(backend.get().expect("rolled back").http.as_ref().map(|e| e.port), Some(3128));
}

#[tokio::test]
async fn regression_http_probe_interim_103_premature_eof_and_h2_alpn_server() {
    // 1) 103 Early Hints followed by 200 OK must return 200 OK (not 103).
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let server = tokio::spawn(async move {
        if let Ok((mut sock, _)) = listener.accept().await {
            let mut req = [0u8; 512];
            let _ = sock.read(&mut req).await;
            let _ = sock
                .write_all(b"HTTP/1.1 103 Early Hints\r\nLink: </style.css>; rel=preload\r\n\r\n")
                .await;
            let _ = sock.flush().await;
            let _ = sock
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 2\r\n\r\nhi")
                .await;
            let _ = sock.shutdown().await;
        }
    });
    let res = http_probe(&format!("http://127.0.0.1:{port}/hints"), 2_000)
        .await
        .expect("103 -> 200 must succeed");
    let _ = server.await;
    assert_eq!(res.status_code, 200);
    assert_eq!(res.content_type.as_deref(), Some("text/html"));

    // 2) Premature EOF before `\r\n\r\n` must fail with EPARSE.
    let eof_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let eof_port = eof_listener.local_addr().expect("addr").port();
    let eof_server = tokio::spawn(async move {
        if let Ok((mut sock, _)) = eof_listener.accept().await {
            let mut req = [0u8; 512];
            let _ = sock.read(&mut req).await;
            let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nX-Trunc: yes").await;
            let _ = sock.shutdown().await;
        }
    });
    let eof_err = http_probe(&format!("http://127.0.0.1:{eof_port}/eof"), 2_000)
        .await
        .expect_err("truncated response must fail");
    let _ = eof_server.await;
    assert_eq!(eof_err.code(), "EPARSE");

    // 3) Bracketed IPv6 in dns_resolve and tls_inspect.
    let v6_dns = dns_resolve("[::1]").await.expect("dns_resolve [::1]");
    assert_eq!(v6_dns.ipv6, vec!["::1"]);

    // 4) TLS server preferring `h2` over `http/1.1`: tls_inspect negotiates `h2`.
    let mut params = CertificateParams::default();
    params.distinguished_name.push(DnType::CommonName, "localhost");
    params.subject_alt_names = vec![
        SanType::DnsName("localhost".try_into().expect("dns")),
        SanType::IpAddress(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)),
    ];
    let kp = KeyPair::generate().expect("kp");
    let cert = params.self_signed(&kp).expect("cert");
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut scfg = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("vers")
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.der().clone()],
            PrivateKeyDer::try_from(kp.serialize_der()).expect("key"),
        )
        .expect("scfg");
    scfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let acceptor = TlsAcceptor::from(Arc::new(scfg));
    let tls_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind tls");
    let tls_port = tls_listener.local_addr().expect("addr").port();
    let tls_server = tokio::spawn(async move {
        if let Ok((stream, _)) = tls_listener.accept().await {
            let _ = acceptor.accept(stream).await;
        }
    });
    let tls_info = tls_inspect(
        "127.0.0.1",
        tls_port,
        TlsInspectOptions {
            timeout_ms: Some(3_000),
            server_name: Some("localhost".to_owned()),
            insecure_skip_verify: Some(true),
        },
    )
    .await
    .expect("tls_inspect with h2 server");
    let _ = tls_server.await;
    assert_eq!(tls_info.alpn_protocol.as_deref(), Some("h2"));
}

#[test]
fn regression_run_on_tokio_aborts_on_drop_outside_tokio() {
    use std::future::Future;
    use std::pin::pin;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::task::{Context, Poll, Waker};

    let completed = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&completed);
    {
        let mut fut = pin!(libnetcfg::run_on_tokio(async move {
            tokio::time::sleep(std::time::Duration::from_millis(80)).await;
            flag.store(true, Ordering::SeqCst);
            Ok(())
        }));
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
        assert!(matches!(fut.as_mut().poll(&mut cx), Poll::Pending));
        // Dropping `fut` here must abort the background task on SHARED_RUNTIME.
    }
    std::thread::sleep(std::time::Duration::from_millis(160));
    assert!(
        !completed.load(Ordering::SeqCst),
        "dropped run_on_tokio future must abort its background task"
    );
}

#[test]
fn regression_round2_sh_exp_idn_brackets_http_head_cert_expiry_resolv_and_driverless_rt() {
    // 1) sh_exp_match with literal `*` in text.
    assert!(sh_exp_match("*abc", "*"));
    assert!(sh_exp_match("*", "*"));
    assert!(sh_exp_match("", "*"));
    assert!(sh_exp_match("a*b", "a*b"));
    assert!(!sh_exp_match("*abc", "*z"));

    // 2) Bracketed non-IPv6 host must be rejected by should_bypass.
    assert!(!should_bypass("https://example.com:443/", &["[example.com]:443".to_owned()]));
    assert!(should_bypass("https://[::1]:443/", &["[::1]:443".to_owned()]));

    // 3) IDN / Punycode consistency across ExactDomain, DomainSuffix, and should_bypass.
    let idn_rules = vec![
        ProxyRule {
            name: Some("idn-exact".to_owned()),
            kind: ProxyRuleKind::ExactDomain,
            pattern: "bücher.example".to_owned(),
            action: ProxyActionKind::Proxy,
            proxy: Some("http://127.0.0.1:7890".to_owned()),
        },
        ProxyRule {
            name: Some("idn-suffix".to_owned()),
            kind: ProxyRuleKind::DomainSuffix,
            pattern: "münchen.example".to_owned(),
            action: ProxyActionKind::Reject,
            proxy: None,
        },
    ];
    let exact_idn = evaluate_proxy_rules("https://bücher.example/shop", &idn_rules).expect("idn exact");
    assert_eq!(exact_idn.action, ProxyActionKind::Proxy);
    let sub_idn = evaluate_proxy_rules("https://api.münchen.example/", &idn_rules).expect("idn suffix");
    assert_eq!(sub_idn.action, ProxyActionKind::Reject);
    let other_idn = evaluate_proxy_rules("https://other.example/", &idn_rules).expect("non-match");
    assert_eq!(other_idn.action, ProxyActionKind::Direct);
    assert!(should_bypass("https://bücher.example/", &["bücher.example".to_owned()]));
    assert!(should_bypass("https://xn--bcher-kva.example/", &["bücher.example".to_owned()]));

    // 4) validate_proxy_update rejects host:port in host field, allows IPv6 & hostnames.
    let host_with_port = SystemProxyUpdate {
        enabled: true,
        http: Some(ProxyEndpoint {
            host: "proxy.example:3128".to_owned(),
            port: 8080,
            enabled: true,
        }),
        ..Default::default()
    };
    assert_eq!(
        validate_proxy_update(&host_with_port)
            .expect_err("host:port")
            .code(),
        "EINVAL"
    );
    let valid_v6 = SystemProxyUpdate {
        enabled: true,
        http: Some(ProxyEndpoint {
            host: "::1".to_owned(),
            port: 8080,
            enabled: true,
        }),
        https: Some(ProxyEndpoint {
            host: "[::1]".to_owned(),
            port: 8443,
            enabled: true,
        }),
        ..Default::default()
    };
    assert!(validate_proxy_update(&valid_v6).is_ok());

    // 5) parse_http_response_head validates HTTP version syntax and 100..=599 status range.
    assert!(libnetcfg::parse_http_response_head(b"HTTP/invalid 200 OK\r\n\r\n").is_err());
    assert!(libnetcfg::parse_http_response_head(b"HTTP/1.1 999 Weird\r\n\r\n").is_err());
    let (ver, code, _, _) = libnetcfg::parse_http_response_head(b"HTTP/1.0 200 OK\r\n\r\n").expect("1.0");
    assert_eq!((ver.as_str(), code), ("HTTP/1.0", 200));

    // 6) Certificate expired 1 hour ago must have is_expired == true and days_remaining == -1.
    let mut expired_params = CertificateParams::default();
    let now = rcgen::date_time_ymd(2025, 1, 1);
    expired_params.not_before = rcgen::date_time_ymd(2024, 1, 1);
    expired_params.not_after = now;
    let kp = KeyPair::generate().expect("kp");
    let expired_cert = expired_params.self_signed(&kp).expect("expired cert");
    let parsed_cert = libnetcfg::parse_x509_der(expired_cert.der().as_ref()).expect("parse expired");
    assert!(parsed_cert.is_expired);
    assert!(
        parsed_cert.days_remaining < 0,
        "expected negative days_remaining, got {}",
        parsed_cert.days_remaining
    );

    // 7) resolv.conf preserves IPv6 zone IDs on link-local nameservers.
    let scoped = parse_resolv_conf(
        "nameserver fe80::1%eth0\nnameserver fe80::1%eth1\nnameserver 1.1.1.1\nnameserver 1.1.1.1\n",
        "test",
    );
    assert_eq!(scoped.nameservers, vec!["fe80::1%eth0", "fe80::1%eth1", "1.1.1.1"]);

    // 8) Driverless Tokio runtime (no enable_io / enable_time) must not panic in run_on_tokio.
    let driverless = tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("build driverless runtime");
    let resolved = driverless
        .block_on(dns_resolve("127.0.0.1"))
        .expect("dns_resolve on driverless tokio runtime");
    assert_eq!(resolved.ipv4, vec!["127.0.0.1"]);
}

#[tokio::test]
async fn regression_round2_http_probe_201_location_is_not_redirect() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let server = tokio::spawn(async move {
        if let Ok((mut sock, _)) = listener.accept().await {
            let mut buf = [0u8; 512];
            let _ = sock.read(&mut buf).await;
            let _ = sock
                .write_all(b"HTTP/1.1 201 Created\r\nLocation: /items/42\r\nContent-Length: 0\r\n\r\n")
                .await;
            let _ = sock.shutdown().await;
        }
    });
    let res = http_probe(&format!("http://127.0.0.1:{port}/items"), 2_000)
        .await
        .expect("201 probe");
    let _ = server.await;
    assert_eq!(res.status_code, 201);
    assert_eq!(res.redirect_location, None);
    assert!(
        res.headers
            .iter()
            .any(|h| h.name.eq_ignore_ascii_case("location") && h.value == "/items/42")
    );
}

#[tokio::test]
async fn regression_round3_idn_glob_obs_fold_der_trailing_udp_state_timeout_and_ip_sni() {
    // 1) IDN in dns_domain_is and glob rules.
    assert!(dns_domain_is("api.bücher.example", ".bücher.example"));
    assert!(dns_domain_is("api.xn--bcher-kva.example", ".bücher.example"));
    assert!(should_bypass(
        "https://api-1.bücher.example/",
        &["api-?.bücher.example".to_owned()]
    ));
    assert!(!should_bypass(
        "https://api-12.bücher.example/",
        &["api-?.bücher.example".to_owned()]
    ));

    // 2) Linux /proc/net/udp* connected bound socket (state 01) must be reported.
    let proc_udp = concat!(
        "  sl  local_address rem_address   st tx_queue rx_queue\n",
        "   0: 0100007F:14EB 0100007F:0035 01 00000000:00000000\n",
        "   1: 00000000:14EC 00000000:0000 07 00000000:00000000\n",
    );
    let udp_socks = parse_proc_net_sockets(proc_udp, SocketProtocol::Udp);
    assert_eq!(udp_socks.len(), 2);
    assert_eq!(udp_socks[0].port, 0x14EB);
    assert_eq!(udp_socks[1].port, 0x14EC);

    // 3) HTTP obs-fold line must NOT be parsed as a separate `Location` header.
    let (_, code, _, headers) = libnetcfg::parse_http_response_head(
        b"HTTP/1.1 302 Found\r\nX-Note: hello\r\n Location: /forged\r\n\r\n",
    )
    .expect("parse obs-fold");
    assert_eq!(code, 302);
    assert!(!headers.iter().any(|h| h.name.eq_ignore_ascii_case("location")));
    assert_eq!(headers[0].name, "X-Note");
    assert!(headers[0].value.contains("Location: /forged"));

    // 4) X.509 DER parser must reject trailing bytes instead of hashing them into fingerprint.
    let mut params = CertificateParams::default();
    params.distinguished_name.push(DnType::CommonName, "test.local");
    params.subject_alt_names = vec![SanType::IpAddress(std::net::IpAddr::V4(
        std::net::Ipv4Addr::LOCALHOST,
    ))];
    let kp = KeyPair::generate().expect("kp");
    let cert = params.self_signed(&kp).expect("cert");
    let mut trailing = cert.der().as_ref().to_vec();
    trailing.push(0x00);
    assert!(libnetcfg::parse_x509_der(&trailing).is_err());

    // 5) Timeout bounds: > 120_000 ms is explicitly rejected; 10 ms is honored (not silently clamped to 50 ms).
    let over_err = tcp_ping("127.0.0.1", 80, 200_000)
        .await
        .expect_err("timeout > 120000 ms must be rejected");
    assert_eq!(over_err.code(), "EINVAL");

    let slow_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind slow");
    let slow_port = slow_listener.local_addr().expect("addr").port();
    let slow_server = tokio::spawn(async move {
        if let Ok((mut sock, _)) = slow_listener.accept().await {
            let mut buf = [0u8; 256];
            let _ = sock.read(&mut buf).await;
            tokio::time::sleep(std::time::Duration::from_millis(35)).await;
            let _ = sock
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                .await;
        }
    });
    let short_timeout = http_probe(&format!("http://127.0.0.1:{slow_port}/slow"), 10)
        .await
        .expect_err("10 ms timeout must fire before 35 ms response");
    assert_eq!(short_timeout.code(), "ETIMEDOUT");
    let _ = slow_server.await;

    // 6) TLS inspect against literal IP with no server_name override reports empty SNI (no SNI sent).
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let scfg = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("vers")
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.der().clone()],
            PrivateKeyDer::try_from(kp.serialize_der()).expect("key"),
        )
        .expect("scfg");
    let acceptor = TlsAcceptor::from(Arc::new(scfg));
    let ip_tls_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind ip tls");
    let ip_tls_port = ip_tls_listener.local_addr().expect("addr").port();
    let ip_tls_server = tokio::spawn(async move {
        if let Ok((stream, _)) = ip_tls_listener.accept().await {
            let _ = acceptor.accept(stream).await;
        }
    });
    let ip_tls = tls_inspect(
        "127.0.0.1",
        ip_tls_port,
        TlsInspectOptions {
            timeout_ms: Some(3_000),
            server_name: None,
            insecure_skip_verify: Some(true),
        },
    )
    .await
    .expect("ip tls inspect");
    let _ = ip_tls_server.await;
    assert_eq!(ip_tls.server_name, "");

    // 7) canonicalize_connect_host normalizes 127.0x1 -> 127.0.0.1 and preserves scoped IPv6.
    assert_eq!(
        libnetcfg::diagnostics::canonicalize_connect_host("127.0x1").expect("127.0x1"),
        ("127.0.0.1".to_owned(), "127.0.0.1".to_owned())
    );
    assert_eq!(
        libnetcfg::diagnostics::canonicalize_connect_host("fe80::1%eth0").expect("scoped v6"),
        ("fe80::1".to_owned(), "fe80::1%eth0".to_owned())
    );
}

#[test]
fn regression_round4_gsettings_idn_glob_resolv_fqdn_macos_service_order_and_guard_recovery() {
    // 1) GVariant string array parser preserves embedded commas and escapes inside quotes.
    assert_eq!(
        parse_gsettings_string_array("['one.example,two.example', 'localhost', \"a'b\", 'c\\'d']"),
        vec![
            "one.example,two.example".to_owned(),
            "localhost".to_owned(),
            "a'b".to_owned(),
            "c'd".to_owned(),
        ]
    );
    assert!(parse_gsettings_string_array("@as []").is_empty());

    // 2) Mixed Unicode + wildcard glob matches Punycode and Unicode hosts.
    assert!(should_bypass("https://bücher.example/", &["büch*.example".to_owned()]));
    assert!(should_bypass("https://xn--bcher-kva.example/", &["büch*.example".to_owned()]));
    assert!(!should_bypass("https://other.example/", &["büch*.example".to_owned()]));
    let idn_decision = evaluate_proxy_rules(
        "https://xn--bcher-kva.example/shop",
        &[ProxyRule {
            name: Some("idn-glob".to_owned()),
            kind: ProxyRuleKind::HostGlob,
            pattern: "büch*.example".to_owned(),
            action: ProxyActionKind::Proxy,
            proxy: Some("http://127.0.0.1:7890".to_owned()),
        }],
    )
    .expect("idn glob rule");
    assert_eq!(idn_decision.action, ProxyActionKind::Proxy);
    assert_eq!(idn_decision.matched_rule_name.as_deref(), Some("idn-glob"));

    // 3) parse_resolv_conf ignores malformed non-IP nameserver lines while retaining valid IPs.
    let dns = parse_resolv_conf(
        "nameserver not-an-ip\nnameserver 1.1.1.1\nnameserver fe80::1%eth0\nnameserver bad::ip::addr\n",
        "fixture",
    );
    assert_eq!(dns.nameservers, vec!["1.1.1.1", "fe80::1%eth0"]);

    // 4) canonicalize_connect_host preserves FQDN trailing dot on connect_host while stripping auth_host.
    assert_eq!(
        libnetcfg::diagnostics::canonicalize_connect_host("service.example.").expect("fqdn"),
        ("service.example".to_owned(), "service.example.".to_owned())
    );

    // 5) macOS -listnetworkserviceorder parser maps device to renamed active service and skips disabled (*).
    let macos_order = concat!(
        "An asterisk (*) denotes that a network service is disabled.\n",
        "(*) Disabled Wi-Fi\n",
        "(Hardware Port: Wi-Fi, Device: en0)\n\n",
        "(1) Corp Wi-Fi\n",
        "(Hardware Port: Wi-Fi, Device: en0)\n\n",
        "(2) Office Dock LAN\n",
        "(Hardware Port: USB 10/100/1000 LAN, Device: en5)\n",
    );
    assert_eq!(
        libnetcfg::proxy::parse_macos_service_order_for_device(macos_order, "en0").as_deref(),
        Some("Corp Wi-Fi")
    );
    assert_eq!(
        libnetcfg::proxy::parse_macos_service_order_for_device(macos_order, "en5").as_deref(),
        Some("Office Dock LAN")
    );
    assert_eq!(libnetcfg::proxy::parse_macos_service_order_for_device(macos_order, "en9"), None);

    // 6) recover_from_journal must reject recovery while an active guard exists on the same backend
    //    even if a different journal path is supplied.
    let dir = tempfile::tempdir().expect("tempdir");
    let state_path = dir.path().join("proxy-state.json");
    let backend = Arc::new(FileProxyBackend::new(&state_path));
    let baseline = SystemProxyUpdate {
        enabled: true,
        http: Some(ProxyEndpoint {
            host: "127.0.0.1".to_owned(),
            port: 8000,
            enabled: true,
        }),
        ..Default::default()
    };
    backend.set(&baseline).expect("seed baseline");

    let active_journal = dir.path().join("active.journal.json");
    let other_journal = dir.path().join("other.journal.json");
    std::fs::write(
        &other_journal,
        serde_json::to_string(&backend.get().expect("read baseline")).expect("json"),
    )
    .expect("write other journal");

    let override1 = SystemProxyUpdate {
        enabled: true,
        http: Some(ProxyEndpoint {
            host: "127.0.0.1".to_owned(),
            port: 8001,
            enabled: true,
        }),
        ..Default::default()
    };
    let mut guard1 =
        ProxyGuard::acquire_with_backend(backend.clone(), &override1, Some(active_journal.clone()))
            .expect("acquire guard1");
    let active_err = ProxyGuard::recover_from_journal(backend.clone(), &other_journal)
        .expect_err("recover_from_journal must refuse while active guard exists on backend");
    assert_eq!(active_err.code(), "ERR_SYSTEM_PROXY");
    assert!(other_journal.exists());
    guard1.restore().expect("restore guard1");

    // 7) Deferred guard restore failure preserves the deferred journal and surfaces Err,
    //    and a failing top-guard Drop still pops its LIFO slot so outer guard can restore cleanly.
    let state_dir = dir.path().join("blocked-backend");
    std::fs::create_dir_all(&state_dir).expect("mkdir");
    let guarded_state = state_dir.join("state.json");
    let guarded_backend = Arc::new(FileProxyBackend::new(&guarded_state));
    guarded_backend.set(&baseline).expect("seed guarded baseline");

    let j_outer = dir.path().join("outer.journal.json");
    let j_inner = dir.path().join("inner.journal.json");
    let override2 = SystemProxyUpdate {
        enabled: true,
        http: Some(ProxyEndpoint {
            host: "127.0.0.1".to_owned(),
            port: 8002,
            enabled: true,
        }),
        ..Default::default()
    };

    let mut outer =
        ProxyGuard::acquire_with_backend(guarded_backend.clone(), &override1, Some(j_outer.clone()))
            .expect("acquire outer");
    let inner = ProxyGuard::acquire_with_backend(guarded_backend.clone(), &override2, Some(j_inner.clone()))
        .expect("acquire inner");

    // Replace state.json with a directory so inner's Drop restore fails with a real OS I/O error.
    std::fs::remove_file(&guarded_state).expect("remove state file");
    std::fs::create_dir(&guarded_state).expect("block state path with dir");
    drop(inner);
    // Inner's journal must remain preserved on disk because restore failed, AND its LIFO slot must
    // have been popped so outer can restore once the filesystem obstacle is cleared.
    assert!(j_inner.exists(), "failed inner Drop must preserve its journal");
    let copied_inner_journal = dir.path().join("copied-inner.journal.json");
    std::fs::copy(&j_inner, &copied_inner_journal).expect("copy inner journal");
    std::fs::remove_dir(&guarded_state).expect("unblock state path");
    let restored_outer = outer
        .restore()
        .expect("outer must not be deadlocked after failing inner Drop");
    assert_eq!(restored_outer.http.as_ref().map(|e| e.port), Some(8000));
    assert!(!j_outer.exists());
    // Outer restore supersedes inner's stale journal: original file is cleaned up and even a copy
    // cannot replay override1 (8001) over restored baseline (8000).
    assert!(!j_inner.exists(), "outer restore must clean up superseded inner journal");
    let stale_replay_err = ProxyGuard::recover_from_journal(guarded_backend.clone(), &copied_inner_journal)
        .expect_err("superseded inner journal must not replay after outer restore");
    assert_eq!(stale_replay_err.code(), "ERR_SYSTEM_PROXY");
    assert_eq!(
        guarded_backend
            .get()
            .expect("still baseline")
            .http
            .as_ref()
            .map(|e| e.port),
        Some(8000)
    );

    // 8) Deferred guard journal cleanup failure surfaces Err from inner.restore() instead of Ok.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let ro_dir = dir.path().join("ro-deferred-journal");
        std::fs::create_dir_all(&ro_dir).expect("mkdir ro_dir");
        let j_def_outer = ro_dir.join("deferred-outer.journal.json");
        let j_def_inner = dir.path().join("deferred-inner.journal.json");

        let def_outer =
            ProxyGuard::acquire_with_backend(guarded_backend.clone(), &override1, Some(j_def_outer.clone()))
                .expect("acquire deferred outer");
        let mut def_inner =
            ProxyGuard::acquire_with_backend(guarded_backend.clone(), &override2, Some(j_def_inner.clone()))
                .expect("acquire deferred inner");

        // Drop outer out of order -> deferred until inner restores.
        drop(def_outer);
        // Make deferred journal directory read-only so unlinking j_def_outer fails on real OS FS.
        std::fs::set_permissions(&ro_dir, std::fs::Permissions::from_mode(0o500)).expect("chmod 500");
        let readonly_enforced = std::fs::write(ro_dir.join(".probe"), b"x").is_err();
        let res = def_inner.restore();
        // Restore permissions immediately so tempdir cleanup succeeds even on assertion failure.
        std::fs::set_permissions(&ro_dir, std::fs::Permissions::from_mode(0o700)).expect("chmod 700");

        if readonly_enforced {
            let err = res.expect_err("deferred journal removal failure must return Err");
            assert_eq!(err.code(), "ERR_SYSTEM_PROXY");
            assert!(j_def_outer.exists());
        }
    }
}

#[tokio::test]
async fn regression_round5_path_collision_cross_backend_lock_scoped_cidr_idna_root_glob_budget_and_dns_timeout()
 {
    let dir = tempfile::tempdir().expect("tempdir");

    // 1) Journal colliding with FileProxyBackend state path (including lexical alias) must fail
    //    without writing either file.
    let collide_state = dir.path().join("collide.json");
    let collide_alias = dir.path().join(".").join("collide.json");
    let collide_backend = Arc::new(FileProxyBackend::new(&collide_state));
    let update = SystemProxyUpdate {
        enabled: true,
        http: Some(ProxyEndpoint {
            host: "127.0.0.1".to_owned(),
            port: 9001,
            enabled: true,
        }),
        ..Default::default()
    };
    let err_same =
        ProxyGuard::acquire_with_backend(collide_backend.clone(), &update, Some(collide_state.clone()))
            .err()
            .expect("same path as state must be rejected");
    assert_eq!(err_same.code(), "EINVAL");
    let err_alias = ProxyGuard::acquire_with_backend(collide_backend.clone(), &update, Some(collide_alias))
        .err()
        .expect("aliased path as state must be rejected");
    assert_eq!(err_alias.code(), "EINVAL");
    assert!(!collide_state.exists());

    // 2) Cross-backend journal recovery must reject mismatching FileProxyBackend without touching either.
    let state_a = dir.path().join("backend-a.json");
    let state_b = dir.path().join("backend-b.json");
    let backend_a = Arc::new(FileProxyBackend::new(&state_a));
    let backend_b = Arc::new(FileProxyBackend::new(&state_b));
    let baseline_a = SystemProxyUpdate {
        enabled: true,
        http: Some(ProxyEndpoint {
            host: "127.0.0.1".to_owned(),
            port: 7001,
            enabled: true,
        }),
        ..Default::default()
    };
    let baseline_b = SystemProxyUpdate {
        enabled: true,
        http: Some(ProxyEndpoint {
            host: "127.0.0.1".to_owned(),
            port: 7002,
            enabled: true,
        }),
        ..Default::default()
    };
    let cfg_a = backend_a.set(&baseline_a).expect("seed a");
    let cfg_b = backend_b.set(&baseline_b).expect("seed b");
    let journal_a = dir.path().join("a.journal.json");
    std::fs::write(
        &journal_a,
        serde_json::to_string(&serde_json::json!({
            "transaction_id": 1,
            "backend_key": backend_a.backend_key(),
            "previous": cfg_a,
        }))
        .expect("json"),
    )
    .expect("write journal_a");
    let mismatch_err = ProxyGuard::recover_from_journal(backend_b.clone(), &journal_a)
        .expect_err("cross-backend recovery must fail");
    assert_eq!(mismatch_err.code(), "EINVAL");
    assert!(journal_a.exists(), "journal_a must stay intact on mismatch");
    assert_eq!(backend_b.get().expect("b untouched"), cfg_b);
    let recovered_a = ProxyGuard::recover_from_journal(backend_a.clone(), &journal_a)
        .expect("matching backend_a recovery must succeed");
    assert_eq!(recovered_a, cfg_a);
    assert!(!journal_a.exists());

    // 3) Cross-process OS advisory lock is bound to the backend lock path (not journal filename).
    let lock_state = dir.path().join("locked-backend.json");
    let lock_backend = Arc::new(FileProxyBackend::new(&lock_state));
    let lock_path = lock_backend.backend_lock_path().expect("lock path");
    let journal_1 = dir.path().join("j1.journal.json");
    let mut active_guard = ProxyGuard::acquire_with_backend(lock_backend.clone(), &update, Some(journal_1))
        .expect("acquire locked guard");
    let probe_lock = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&lock_path)
        .expect("open backend lock file");
    assert!(
        matches!(probe_lock.try_lock(), Err(std::fs::TryLockError::WouldBlock)),
        "active guard must hold exclusive OS advisory lock on backend lock file"
    );
    drop(probe_lock);
    active_guard.restore().expect("restore releases backend lock");
    let probe_after = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&lock_path)
        .expect("open backend lock file after restore");
    probe_after
        .try_lock()
        .expect("backend OS lock must be released after guard restores");

    // 4) Scoped IPv6 CIDR matching (valid zone accepted for CIDR, invalid zone rejected, exact IP unchanged).
    assert!(is_in_cidr("fe80::1%eth0", "fe80::/10"));
    assert!(is_in_cidr("[fe80::1%en0]", "fe80::/10"));
    assert!(!is_in_cidr("fe80::1%", "fe80::/10"));
    assert!(!is_in_cidr("fe80::1%bad zone", "fe80::/10"));
    assert!(should_bypass("fe80::1%eth0", &["fe80::/10".to_owned()]));
    assert!(should_bypass("[fe80::1%eth0]:443", &["fe80::/10".to_owned()]));
    assert!(!should_bypass("fe80::1%bad zone", &["fe80::/10".to_owned()]));
    assert!(!should_bypass("fe80::1%eth0", &["fe80::1".to_owned()]));

    // 5) IDNA Unicode root dot (`。`) preserves absolute FQDN trailing dot on connect_host.
    assert_eq!(
        libnetcfg::diagnostics::canonicalize_connect_host("service.example。").expect("ideographic dot"),
        ("service.example".to_owned(), "service.example.".to_owned())
    );
    assert!(libnetcfg::diagnostics::canonicalize_connect_host("。").is_err());

    // 6) Glob linear-time scan + explicit work budget error.
    let long_text = "a".repeat(100_000);
    let long_pat_miss = format!("*{}b", "a".repeat(50_000));
    let long_pat_hit = format!("*{}b", "a".repeat(50_000));
    let started = std::time::Instant::now();
    assert!(!libnetcfg::rules::try_sh_exp_match(&long_text, &long_pat_miss).expect("linear miss"));
    assert!(
        started.elapsed() < std::time::Duration::from_millis(500),
        "linear literal glob scan must finish rapidly without quadratic blowup"
    );
    assert!(libnetcfg::rules::try_sh_exp_match(&format!("{long_text}b"), &long_pat_hit).expect("linear hit"));
    let q_dense_pat = format!("*{}b*", "a?".repeat(2_000));
    let budget_err = libnetcfg::rules::try_sh_exp_match(&"a".repeat(10_000), &q_dense_pat)
        .expect_err("adversarial ?-dense pattern must fail with explicit budget error");
    assert_eq!(budget_err.code(), "EINVAL");

    // 7) macOS authenticated proxy endpoint parser detects `Authenticated Proxy Enabled: 1`.
    let (ep, auth) = libnetcfg::proxy::parse_macos_endpoint_output(
        "Enabled: Yes\nServer: proxy.corp.internal\nPort: 8080\nAuthenticated Proxy Enabled: 1\n",
    );
    assert!(auth);
    assert_eq!(ep.as_ref().map(|e| e.port), Some(8080));
    let (_, no_auth) = libnetcfg::proxy::parse_macos_endpoint_output(
        "Enabled: Yes\nServer: proxy.corp.internal\nPort: 8080\nAuthenticated Proxy Enabled: 0\n",
    );
    assert!(!no_auth);

    // 8) dns_resolve_with_timeout enforces explicit timeout bounds.
    assert_eq!(
        libnetcfg::diagnostics::dns_resolve_with_timeout("127.0.0.1", 0)
            .await
            .expect_err("0ms must fail")
            .code(),
        "EINVAL"
    );
    let resolved = libnetcfg::diagnostics::dns_resolve_with_timeout("127.0.0.1", 2_000)
        .await
        .expect("ip literal resolves immediately");
    assert_eq!(resolved.ipv4, vec!["127.0.0.1"]);
}

#[tokio::test]
async fn regression_round6_symlink_ledger_isolation_ipv6_zone_anchor_budget_src_route_gvariant_and_idn_tls() {
    let dir = tempfile::tempdir().expect("tempdir");

    // 1) FileProxyBackend preserves symlinks on write so lock & backend_key identity never drift.
    #[cfg(unix)]
    {
        let real_state = dir.path().join("real-state.json");
        let link_state = dir.path().join("alias-state.json");
        std::fs::write(&real_state, "{}").expect("seed real file");
        std::os::unix::fs::symlink(&real_state, &link_state).expect("create symlink");
        let b_real = Arc::new(FileProxyBackend::new(&real_state));
        let b_link = Arc::new(FileProxyBackend::new(&link_state));
        assert_eq!(b_real.backend_key(), b_link.backend_key());
        assert_eq!(b_real.backend_lock_path(), b_link.backend_lock_path());

        let base = SystemProxyUpdate {
            enabled: true,
            http: Some(ProxyEndpoint {
                host: "127.0.0.1".to_owned(),
                port: 8111,
                enabled: true,
            }),
            ..Default::default()
        };
        let ov = SystemProxyUpdate {
            enabled: true,
            http: Some(ProxyEndpoint {
                host: "127.0.0.1".to_owned(),
                port: 8112,
                enabled: true,
            }),
            ..Default::default()
        };
        b_real.set(&base).expect("write real baseline");
        let j_link = dir.path().join("link.journal.json");
        let mut g =
            ProxyGuard::acquire_with_backend(b_link.clone(), &ov, Some(j_link)).expect("acquire via symlink");
        assert!(
            std::fs::symlink_metadata(&link_state)
                .expect("symlink metadata")
                .file_type()
                .is_symlink(),
            "FileProxyBackend::set must write to target and preserve symlink"
        );
        assert_eq!(b_real.get().expect("read via real").http.as_ref().map(|e| e.port), Some(8112));
        g.restore().expect("restore via symlink");
        assert_eq!(b_real.get().expect("restored").http.as_ref().map(|e| e.port), Some(8111));
    }

    // 2) Ledger never evicts invalidated ranges after >65 disjoint gaps: old inner journal stays rejected.
    let gap_state = dir.path().join("gap-state.json");
    let gap_backend = Arc::new(FileProxyBackend::new(&gap_state));
    let u1 = SystemProxyUpdate {
        enabled: true,
        http: Some(ProxyEndpoint {
            host: "127.0.0.1".to_owned(),
            port: 8201,
            enabled: true,
        }),
        ..Default::default()
    };
    let u2 = SystemProxyUpdate {
        enabled: true,
        http: Some(ProxyEndpoint {
            host: "127.0.0.1".to_owned(),
            port: 8202,
            enabled: true,
        }),
        ..Default::default()
    };
    gap_backend.set(&u1).expect("seed u1");
    let j_outer = dir.path().join("gap-outer.journal.json");
    let j_inner = dir.path().join("gap-inner.journal.json");
    let copied_inner = dir.path().join("gap-inner-copy.journal.json");
    let mut g_outer =
        ProxyGuard::acquire_with_backend(gap_backend.clone(), &u2, Some(j_outer)).expect("outer");
    let mut g_inner =
        ProxyGuard::acquire_with_backend(gap_backend.clone(), &u2, Some(j_inner.clone())).expect("inner");
    std::fs::copy(&j_inner, &copied_inner).expect("copy inner");
    g_inner.restore().expect("restore inner");
    g_outer.restore().expect("restore outer");

    // Generate 70 disjoint sequence gaps (failed journal write to a directory + normal acquire/restore).
    let blocked_journal_dir = dir.path().join("not-a-file");
    std::fs::create_dir_all(&blocked_journal_dir).expect("mkdir");
    for idx in 0..70u32 {
        let _ = ProxyGuard::acquire_with_backend(
            gap_backend.clone(),
            &u2,
            Some(blocked_journal_dir.join("nested").join("fail.json")),
        );
        // Create an actual gap: allocate tx via blocked journal path (journal path is an existing dir).
        let _ = ProxyGuard::acquire_with_backend(gap_backend.clone(), &u2, Some(blocked_journal_dir.clone()));
        let mut g = ProxyGuard::acquire_with_backend(
            gap_backend.clone(),
            &u2,
            Some(dir.path().join(format!("gap-cycle-{idx}.journal.json"))),
        )
        .expect("cycle guard");
        g.restore().expect("cycle restore");
    }
    let still_rejected = ProxyGuard::recover_from_journal(gap_backend.clone(), &copied_inner)
        .expect_err("old inner journal must remain invalidated after >65 disjoint ledger intervals");
    assert_eq!(still_rejected.code(), "ERR_SYSTEM_PROXY");

    // 3) Per-target backend keys isolate distinct macOS services and Linux desktop backends.
    let sys_backend = libnetcfg::SystemProxyBackend;
    let wifi_snap = SystemProxyConfig {
        source: ProxySource::MacosSc,
        network_service: Some("Wi-Fi".to_owned()),
        ..Default::default()
    };
    let eth_snap = SystemProxyConfig {
        source: ProxySource::MacosSc,
        network_service: Some("Ethernet".to_owned()),
        ..Default::default()
    };
    let wifi_key = sys_backend
        .backend_key_for_snapshot(&wifi_snap)
        .expect("wifi key");
    let eth_key = sys_backend.backend_key_for_snapshot(&eth_snap).expect("eth key");
    assert_ne!(wifi_key, eth_key);
    assert_ne!(
        sys_backend.backend_lock_path_for_key(&wifi_key),
        sys_backend.backend_lock_path_for_key(&eth_key)
    );

    // 4) Scoped IPv6 bypass preserves zone case-sensitivity while canonicalizing IPv6 address.
    assert!(!should_bypass("[fe80::1%IoT]:443", &["[fe80::1%iot]:443".to_owned()]));
    assert!(should_bypass("[fe80:0:0:0::1%IoT]:443", &["[fe80::1%IoT]:443".to_owned()]));
    assert!(!should_bypass("[fe80::1%IoT]:8443", &["[fe80::1%IoT]:443".to_owned()]));

    // 5) Glob anchor preprocessing is O(M) (no quadratic scan) and try_should_bypass enforces budget.
    let start = std::time::Instant::now();
    assert!(
        !libnetcfg::rules::try_sh_exp_match("x", &format!("*{}?*", "a".repeat(50_000))).expect("fast anchor")
    );
    assert!(
        start.elapsed() < std::time::Duration::from_millis(500),
        "anchor preprocessing on 50k literal segment must be linear"
    );
    assert_eq!(
        libnetcfg::rules::try_should_bypass(&"a".repeat(10_000), &[format!("*{}b*", "a?".repeat(2_000))])
            .expect_err("try_should_bypass must enforce wildcard budget")
            .code(),
        "EINVAL"
    );

    // 6) Linux /proc/net/ipv6_route source-specific route is NOT reported as an unconditional default route.
    let v6_src_routes = parse_proc_net_ipv6_route(concat!(
        "00000000000000000000000000000000 00 20010db8000000010000000000000000 40 fe800000000000000000000000000001 00000064 00000001 00000000 00000003 eth0\n",
        "00000000000000000000000000000000 00 00000000000000000000000000000000 00 fe800000000000000000000000000002 00000064 00000001 00000000 00000003 eth1\n",
    ));
    assert_eq!(v6_src_routes.len(), 2);
    assert!(
        !v6_src_routes[0].is_default,
        "source-specific default route must not set is_default=true"
    );
    assert!(v6_src_routes[0].flags.contains('S'));
    assert!(v6_src_routes[1].is_default);

    // 7) GNOME GVariant scalar string decoder handles single/double quotes and escapes.
    assert_eq!(
        libnetcfg::proxy::parse_gsettings_string("\"https://proxy.example/a'b.pac\""),
        "https://proxy.example/a'b.pac"
    );
    assert_eq!(
        libnetcfg::proxy::parse_gsettings_string("'https://proxy.example/a\\'b.pac'"),
        "https://proxy.example/a'b.pac"
    );

    // 8) Standalone libnetcfg::tls_inspect accepts Unicode IDN server_name via IDNA normalization.
    let mut params = CertificateParams::default();
    params
        .distinguished_name
        .push(DnType::CommonName, "xn--bcher-kva.example");
    params.subject_alt_names = vec![SanType::DnsName(
        "xn--bcher-kva.example".try_into().expect("punycode san"),
    )];
    let kp = KeyPair::generate().expect("kp");
    let cert = params.self_signed(&kp).expect("cert");
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let scfg = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("vers")
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.der().clone()],
            PrivateKeyDer::try_from(kp.serialize_der()).expect("key"),
        )
        .expect("scfg");
    let acceptor = TlsAcceptor::from(Arc::new(scfg));
    let idn_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind idn tls");
    let idn_port = idn_listener.local_addr().expect("addr").port();
    let idn_server = tokio::spawn(async move {
        if let Ok((stream, _)) = idn_listener.accept().await {
            let _ = acceptor.accept(stream).await;
        }
    });
    let idn_res = tls_inspect(
        "127.0.0.1",
        idn_port,
        TlsInspectOptions {
            timeout_ms: Some(3_000),
            server_name: Some("bücher.example".to_owned()),
            insecure_skip_verify: Some(true),
        },
    )
    .await
    .expect("Unicode IDN server_name must normalize to Punycode");
    let _ = idn_server.await;
    assert_eq!(idn_res.server_name, "xn--bcher-kva.example");
}

#[test]
fn regression_round7_pinned_symlink_target_stale_reacquire_owner_only_journal_and_punycode_budget() {
    // 1) Retargeting a symlink mid-guard must NOT divert restore() to a different file.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().expect("tempdir");

        let state_a = dir.path().join("state-a.json");
        let state_b = dir.path().join("state-b.json");
        let link = dir.path().join("active-link.json");
        let base_a = SystemProxyUpdate {
            enabled: true,
            http: Some(ProxyEndpoint {
                host: "127.0.0.1".to_owned(),
                port: 7101,
                enabled: true,
            }),
            ..Default::default()
        };
        let base_b = SystemProxyUpdate {
            enabled: true,
            http: Some(ProxyEndpoint {
                host: "127.0.0.1".to_owned(),
                port: 7202,
                enabled: true,
            }),
            ..Default::default()
        };
        let override_u = SystemProxyUpdate {
            enabled: true,
            http: Some(ProxyEndpoint {
                host: "127.0.0.1".to_owned(),
                port: 7999,
                enabled: true,
            }),
            ..Default::default()
        };
        let backend_a = Arc::new(FileProxyBackend::new(&state_a));
        let backend_b = Arc::new(FileProxyBackend::new(&state_b));
        backend_a.set(&base_a).expect("seed a");
        backend_b.set(&base_b).expect("seed b");
        std::os::unix::fs::symlink(&state_a, &link).expect("link -> a");

        let link_backend = Arc::new(FileProxyBackend::new(&link));
        let journal = dir.path().join("pinned.journal.json");
        let mut guard =
            ProxyGuard::acquire_with_backend(link_backend.clone(), &override_u, Some(journal.clone()))
                .expect("acquire via symlink");

        // 2) Recovery journal on Unix must be owner-only (0600) regardless of umask.
        let mode = std::fs::metadata(&journal)
            .expect("journal meta")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "recovery journal must be created with 0600 permissions");

        // Retarget symlink from A to B while guard is active.
        std::fs::remove_file(&link).expect("unlink");
        std::os::unix::fs::symlink(&state_b, &link).expect("relink -> b");

        // Restoring must write ONLY to pinned target A, leaving B untouched.
        let stale_copy = std::fs::read(&journal).expect("copy journal before restore");
        guard.restore().expect("restore pinned target a");
        assert_eq!(backend_a.get().expect("a restored").http.as_ref().map(|e| e.port), Some(7101));
        assert_eq!(
            backend_b
                .get()
                .expect("b untouched")
                .http
                .as_ref()
                .map(|e| e.port),
            Some(7202)
        );

        // 3) Leftover journal from an already-completed tx on this backend must NOT permanently
        //    block acquiring a new guard on the same journal path.
        std::fs::write(&journal, &stale_copy).expect("recreate leftover completed journal");
        let mut reacquired =
            ProxyGuard::acquire_with_backend(backend_a.clone(), &override_u, Some(journal.clone()))
                .expect("acquire must auto-clean verified stale completed journal");
        reacquired.restore().expect("restore reacquired");
        assert!(!journal.exists());
    }

    // 4) Oversized Punycode label alongside Unicode wildcard must not suffer quadratic insert stalls.
    let huge_puny = format!("büch*.xn--{}-{}", "a".repeat(20_000), "a".repeat(20_000));
    let started = std::time::Instant::now();
    let res = libnetcfg::rules::try_should_bypass("bücher.example", &[huge_puny]);
    assert!(
        started.elapsed() < std::time::Duration::from_millis(500),
        "oversized Punycode label in Unicode wildcard must complete rapidly"
    );
    assert!(res.is_ok() || res.as_ref().is_err_and(|e| e.code() == "EINVAL"));
    // Valid IDN wildcard still matches cleanly.
    assert!(
        libnetcfg::rules::try_should_bypass("xn--bcher-kva.example", &["büch*.example".to_owned()])
            .expect("valid idn")
    );
}

#[test]
fn regression_round8_foreign_platform_journal_shared_list_budget_star_oom_and_journal_lock() {
    let dir = tempfile::tempdir().expect("tempdir");

    // 1) Foreign-platform native journal must be rejected by SystemProxyBackend BEFORE mutation or deletion.
    #[cfg(target_os = "linux")]
    let (foreign_source, foreign_backup) = (
        ProxySource::WindowsReg,
        serde_json::json!({
            "kind": "windows",
            "proxy_enable": 1,
            "proxy_server": "127.0.0.1:8080",
            "proxy_override": null,
            "auto_config_url": null
        }),
    );
    #[cfg(not(target_os = "linux"))]
    let (foreign_source, foreign_backup) = (
        ProxySource::Gnome,
        serde_json::json!({
            "kind": "gnome",
            "mode": "'manual'",
            "autoconfig_url": "''",
            "ignore_hosts": "[]",
            "http_host": "'127.0.0.1'",
            "http_port": "8080",
            "https_host": "''",
            "https_port": "0",
            "socks_host": "''",
            "socks_port": "0"
        }),
    );
    let foreign_journal = dir.path().join("foreign-os.journal.json");
    let foreign_snapshot = SystemProxyConfig {
        enabled: true,
        source: foreign_source,
        ..Default::default()
    };
    std::fs::write(
        &foreign_journal,
        serde_json::to_string(&serde_json::json!({
            "transaction_id": 1,
            "backend_key": "system:foreign",
            "previous": foreign_snapshot,
            "native_backup": foreign_backup,
        }))
        .expect("json"),
    )
    .expect("write foreign journal");
    let foreign_err =
        ProxyGuard::recover_from_journal(Arc::new(libnetcfg::SystemProxyBackend), &foreign_journal)
            .expect_err("foreign-platform native journal must be rejected");
    assert_eq!(foreign_err.code(), "EINVAL");
    assert!(
        foreign_journal.exists(),
        "rejected foreign journal must remain untouched on disk"
    );

    // 2) Shared journal path lock blocks another backend from touching an active guard's journal.
    let backend_x = Arc::new(FileProxyBackend::new(dir.path().join("x.json")));
    let backend_y = Arc::new(FileProxyBackend::new(dir.path().join("y.json")));
    let shared_journal = dir.path().join("shared.journal.json");
    let u = SystemProxyUpdate {
        enabled: true,
        http: Some(ProxyEndpoint {
            host: "127.0.0.1".to_owned(),
            port: 8881,
            enabled: true,
        }),
        ..Default::default()
    };
    let mut guard_x = ProxyGuard::acquire_with_backend(backend_x, &u, Some(shared_journal.clone()))
        .expect("acquire x on shared journal");
    let collide_y = ProxyGuard::acquire_with_backend(backend_y.clone(), &u, Some(shared_journal.clone()))
        .err()
        .expect("backend_y must not acquire journal locked by backend_x");
    assert_eq!(collide_y.code(), "ERR_SYSTEM_PROXY");
    let rec_y = ProxyGuard::recover_from_journal(backend_y, &shared_journal)
        .expect_err("backend_y must not recover journal locked by backend_x");
    assert_eq!(rec_y.code(), "ERR_SYSTEM_PROXY");
    guard_x.restore().expect("restore x");

    // 3) Single shared work budget across multi-rule lists in try_should_bypass and evaluate_proxy_rules.
    let text_10k = "a".repeat(10_000);
    let medium_pat = format!("*{}b*", "a?".repeat(60));
    let many_bypass = vec![medium_pat.clone(); 50];
    let bypass_err = libnetcfg::rules::try_should_bypass(&text_10k, &many_bypass)
        .expect_err("cumulative work across many bypass rules must hit shared budget");
    assert_eq!(bypass_err.code(), "EINVAL");

    let many_rules: Vec<ProxyRule> = (0..50)
        .map(|_| ProxyRule {
            name: None,
            kind: ProxyRuleKind::HostGlob,
            pattern: medium_pat.clone(),
            action: ProxyActionKind::Proxy,
            proxy: Some("http://127.0.0.1:7890".to_owned()),
        })
        .collect();
    let eval_err = evaluate_proxy_rules(&format!("https://{text_10k}/"), &many_rules)
        .expect_err("cumulative work across many host-glob rules must hit shared budget");
    assert_eq!(eval_err.code(), "EINVAL");

    // 4) Millions of consecutive `*` must be rejected upfront by budget without Vec amplification.
    let star_err = libnetcfg::rules::try_sh_exp_match("abc", &"*".repeat(2_500_000))
        .expect_err("oversized star-run pattern must be rejected by upfront budget");
    assert_eq!(star_err.code(), "EINVAL");
    assert!(libnetcfg::rules::try_sh_exp_match("abc.example", "*.*").expect("normal star match"));

    // 5) Lossless non-UTF-8 FileProxyBackend identity: two filenames with identical `Path::display()`
    //    must get distinct backend keys and lock paths and reject cross-recovery.
    #[cfg(unix)]
    {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;

        let path_a = dir.path().join(OsStr::from_bytes(b"proxy-\x80.json"));
        let path_b = dir.path().join(OsStr::from_bytes(b"proxy-\xff.json"));
        assert_eq!(path_a.display().to_string(), path_b.display().to_string());

        let ba = Arc::new(FileProxyBackend::new(&path_a));
        let bb = Arc::new(FileProxyBackend::new(&path_b));
        assert_ne!(ba.backend_key(), bb.backend_key());
        assert_ne!(ba.backend_lock_path(), bb.backend_lock_path());

        // macOS APFS rejects non-UTF-8 filenames at the kernel VFS layer with EILSEQ.
        #[cfg(not(target_os = "macos"))]
        {
            let base_a = SystemProxyUpdate {
                enabled: true,
                http: Some(ProxyEndpoint {
                    host: "127.0.0.1".to_owned(),
                    port: 7401,
                    enabled: true,
                }),
                ..Default::default()
            };
            let base_b = SystemProxyUpdate {
                enabled: true,
                http: Some(ProxyEndpoint {
                    host: "127.0.0.1".to_owned(),
                    port: 7402,
                    enabled: true,
                }),
                ..Default::default()
            };
            let cfg_a = ba.set(&base_a).expect("seed non-utf8 a");
            let cfg_b = bb.set(&base_b).expect("seed non-utf8 b");
            let non_utf8_journal = dir.path().join("non-utf8-a.journal.json");
            std::fs::write(
                &non_utf8_journal,
                serde_json::to_string(&serde_json::json!({
                    "transaction_id": 1,
                    "backend_key": ba.backend_key(),
                    "previous": cfg_a,
                }))
                .expect("json"),
            )
            .expect("write non-utf8 journal");

            let cross_err = ProxyGuard::recover_from_journal(bb.clone(), &non_utf8_journal)
                .expect_err("non-utf8 backend B must reject non-utf8 backend A's journal");
            assert_eq!(cross_err.code(), "EINVAL");
            assert!(non_utf8_journal.exists());
            assert_eq!(bb.get().expect("b unchanged"), cfg_b);

            let ok_a = ProxyGuard::recover_from_journal(ba.clone(), &non_utf8_journal)
                .expect("matching non-utf8 backend A must recover");
            assert_eq!(ok_a, cfg_a);
            assert!(!non_utf8_journal.exists());
        }
    }

    // 6) DomainKeyword charges host length against shared budget, and repeated `<local>` is O(1).
    let keyword_rules: Vec<ProxyRule> = (0..300)
        .map(|_| ProxyRule {
            name: None,
            kind: ProxyRuleKind::DomainKeyword,
            pattern: "z".to_owned(),
            action: ProxyActionKind::Proxy,
            proxy: Some("http://127.0.0.1:7890".to_owned()),
        })
        .collect();
    let kw_err = evaluate_proxy_rules(&format!("https://{text_10k}/"), &keyword_rules)
        .expect_err("repeated DomainKeyword scans on 10k host must hit shared budget");
    assert_eq!(kw_err.code(), "EINVAL");

    let many_locals = vec!["<local>".to_owned(); 5_000];
    let local_start = std::time::Instant::now();
    assert!(
        !libnetcfg::rules::try_should_bypass(&format!("{text_10k}.example"), &many_locals)
            .expect("many locals")
    );
    assert!(
        local_start.elapsed() < std::time::Duration::from_millis(200),
        "precomputed <local> check must avoid rescanning hostname per entry"
    );
    assert!(libnetcfg::rules::try_should_bypass("localhost", &many_locals).expect("localhost still local"));
}
