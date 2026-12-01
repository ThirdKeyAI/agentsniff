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
