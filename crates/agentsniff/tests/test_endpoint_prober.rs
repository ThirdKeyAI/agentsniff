use agentsniff::config::ScanConfig;
use agentsniff::detectors::endpoint_prober::{
    match_mcp_client_name, match_request_user_agent, EndpointProberDetector,
};
use agentsniff::detectors::Detector;
use agentsniff::models::DetectorType;

#[test]
fn test_endpoint_prober_name() {
    let config = ScanConfig::default();
    let detector = EndpointProberDetector::new(&config);
    assert_eq!(detector.name(), "endpoint_prober");
    assert_eq!(detector.detector_type(), DetectorType::EndpointProber);
}

#[test]
fn test_passive_framework_indicators_use_their_own_fields() {
    let signatures = serde_json::json!({
        "client": {
            "mcp_client_names": ["Example MCP"],
            "request_user_agents": ["example-agent/"]
        }
    });
    assert_eq!(
        match_mcp_client_name(&signatures, "example mcp"),
        vec!["client"]
    );
    assert_eq!(
        match_request_user_agent(&signatures, "example-agent/1.2"),
        vec!["client"]
    );
}

#[test]
fn test_probe_ports_defined() {
    use agentsniff::detectors::endpoint_prober::PROBE_PORTS;
    assert!(PROBE_PORTS.contains(&8080));
    assert!(PROBE_PORTS.contains(&3000));
    assert!(PROBE_PORTS.contains(&11434));
}

#[tokio::test]
async fn test_scan_unreachable_host() {
    let config = ScanConfig::default();
    let detector = EndpointProberDetector::new(&config);
    let targets = vec!["192.0.2.1".parse().unwrap()];
    let signals = detector.scan(&targets).await.unwrap();
    assert!(signals.is_empty());
}

#[test]
fn murmur3_32_reference_vectors() {
    use agentsniff::detectors::endpoint_prober::murmur3_32;
    assert_eq!(murmur3_32(b"", 0), 0);
    assert_eq!(murmur3_32(b"", 1), 0x514E_28B7_u32 as i32);
    assert_eq!(murmur3_32(b"", 0xffff_ffff), 0x81F1_6F39_u32 as i32);
    assert_eq!(murmur3_32(b"test", 0), 0xba6b_d213_u32 as i32);
    assert_eq!(murmur3_32(b"Hello, world!", 0), 0xc036_3e43_u32 as i32);
    assert_eq!(
        murmur3_32(b"The quick brown fox jumps over the lazy dog", 0),
        0x2e4f_f723_u32 as i32
    );
    assert_eq!(murmur3_32(b"hello", 0), 613_153_351);
    assert_eq!(murmur3_32(b"foo", 0), -156_908_512);
}

#[test]
fn favicon_hash_wraps_base64_like_python_encodebytes() {
    use agentsniff::detectors::endpoint_prober::{favicon_hash, murmur3_32};
    // 100 bytes encode to 136 base64 characters: one 76-character line and
    // one 60-character line, each newline-terminated, as Python's
    // base64.encodebytes (and therefore Shodan's favicon hash) produces.
    let bytes: Vec<u8> = (0u8..100).collect();
    let b64 = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8gISIjJCUmJygpKissLS4vMDEyMzQ1Njc4OTo7PD0+P0BBQkNERUZHSElKS0xNTk9QUVJTVFVWV1hZWltcXV5fYGFiYw==";
    let wrapped = format!("{}\n{}\n", &b64[..76], &b64[76..]);
    assert_eq!(favicon_hash(&bytes), murmur3_32(wrapped.as_bytes(), 0));
    assert_eq!(favicon_hash(b""), 0);
}

#[test]
fn icon_links_collects_same_origin_icon_hrefs() {
    use agentsniff::detectors::endpoint_prober::icon_links;
    let html = r#"<html><head>
      <link rel="stylesheet" href="/app.css">
      <LINK REL="Icon" HREF="/assets/favicon-CBc3_nbG.ico">
      <link rel='shortcut icon' href='favicon.svg'>
      <link rel="apple-touch-icon" href="/nebula-icon-180.png" />
      <link
        rel="icon" type="image/svg+xml" href="/logo.svg">
    </head></html>"#;
    assert_eq!(
        icon_links(html),
        vec![
            "/assets/favicon-CBc3_nbG.ico",
            "/favicon.svg",
            "/nebula-icon-180.png",
            "/logo.svg"
        ]
    );
}

#[test]
fn icon_links_skips_absolute_and_data_hrefs() {
    use agentsniff::detectors::endpoint_prober::icon_links;
    let html = r#"<link rel="icon" href="https://cdn.example/x.ico"><link rel="icon" href="//cdn.example/y.ico"><link rel="icon" href="data:image/png;base64,AAAA"><link rel="icon">"#;
    assert!(icon_links(html).is_empty());
}

/// A console whose page links its icon at /logo.svg; everything else is 404.
fn console_server() -> u16 {
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            let mut buf = [0u8; 4096];
            let _ = stream.set_read_timeout(Some(std::time::Duration::from_millis(200)));
            let n = stream.read(&mut buf).unwrap_or(0);
            let request = String::from_utf8_lossy(&buf[..n]);
            let path = request.split_whitespace().nth(1).unwrap_or("");
            let (status, body): (&str, &[u8]) = match path {
                "/" => (
                    "200 OK",
                    b"<html><head><link rel=\"icon\" href=\"/logo.svg\"></head></html>",
                ),
                "/logo.svg" => ("200 OK", b"<svg/>"),
                _ => ("404 Not Found", b""),
            };
            let _ = write!(
                stream,
                "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = stream.write_all(body);
        }
    });
    port
}

#[tokio::test]
async fn favicon_match_from_link_rel_icon() {
    use agentsniff::detectors::endpoint_prober::favicon_hash;
    use agentsniff::models::Confidence;
    let port = console_server();
    let expected = favicon_hash(b"<svg/>");
    let mut config = ScanConfig::default();
    config.probe_port = Some(port);
    config.custom_framework_signatures =
        serde_json::json!({ "console_x": { "favicon_mmh3": [expected] } });
    let detector = EndpointProberDetector::new(&config);
    let signals = detector
        .scan(&["127.0.0.1".parse().unwrap()])
        .await
        .unwrap();
    let favicon: Vec<_> = signals
        .iter()
        .filter(|s| s.signal_type == "framework_favicon_match")
        .collect();
    assert_eq!(favicon.len(), 1, "{signals:?}");
    assert_eq!(favicon[0].confidence, Confidence::Medium);
    assert_eq!(favicon[0].evidence["framework"], "console_x");
    assert_eq!(favicon[0].evidence["path"], "/logo.svg");
    assert_eq!(favicon[0].evidence["favicon_mmh3"], expected);
    assert_eq!(favicon[0].evidence["port"], port);
}

#[test]
fn shipped_catalog_carries_console_favicon_hashes() {
    let sigs = agentsniff::signatures::SignatureData::load_embedded();
    let hashes = |name: &str| -> Vec<i64> {
        sigs.frameworks[name]["favicon_mmh3"]
            .as_array()
            .map(|a| a.iter().filter_map(|v| v.as_i64()).collect())
            .unwrap_or_default()
    };
    assert_eq!(
        hashes("artex"),
        vec![-576220750, -1356779733, -397770841, -1898746557]
    );
    assert_eq!(hashes("pentagi"), vec![-1596753120]);
    assert_eq!(hashes("agent_zero"), vec![240024025]);
    assert_eq!(hashes("zerosecurity"), vec![221077541]);
}

#[test]
fn request_user_agent_markers_match_on_token_boundaries() {
    let sigs = serde_json::json!({
        "jan": { "request_user_agents": ["jan"] },
        "ag2": { "request_user_agents": ["ag2"] },
        "crush": { "request_user_agents": ["crush"] },
        "vercel": { "request_user_agents": ["ai-sdk"] },
        "artex": { "request_user_agents": ["artex/"] },
        "empty": { "request_user_agents": [""] }
    });
    let none: Vec<String> = Vec::new();
    assert_eq!(match_request_user_agent(&sigs, "Django/4.2"), none);
    assert_eq!(
        match_request_user_agent(&sigs, "Mozilla/5.0 (MAG200 stbapp ver: 2)"),
        none
    );
    assert_eq!(match_request_user_agent(&sigs, "CandyCrushSaga/1.0"), none);
    assert_eq!(match_request_user_agent(&sigs, "ag2/0.9.1"), vec!["ag2"]);
    assert_eq!(
        match_request_user_agent(&sigs, "charmbracelet/crush 1.2"),
        vec!["crush"]
    );
    assert_eq!(
        match_request_user_agent(&sigs, "ai-sdk/5.0.1"),
        vec!["vercel"]
    );
    assert_eq!(match_request_user_agent(&sigs, "artex/1.0"), vec!["artex"]);
    assert_eq!(match_request_user_agent(&sigs, "(jan)"), vec!["jan"]);
}
