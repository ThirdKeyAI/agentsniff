//! Integration traits and shared record types for external data sources and enrichers.

pub mod enrich;
pub mod nmap;
pub mod zeek;

use std::net::IpAddr;
use std::time::Duration;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};

use crate::models::DetectedAgent;

/// A record of network traffic between two hosts.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrafficRecord {
    pub timestamp: f64,
    pub src_ip: IpAddr,
    pub dst_ip: IpAddr,
    pub src_port: u16,
    pub dst_port: u16,
    pub protocol: String,
    pub duration: Option<f64>,
    pub bytes_sent: u64,
    pub bytes_recv: u64,
}

/// A DNS query record.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DnsRecord {
    pub timestamp: f64,
    pub query: String,
    pub qtype: String,
    pub response_ips: Vec<IpAddr>,
    pub src_ip: IpAddr,
}

/// A TLS handshake record.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TlsRecord {
    pub timestamp: f64,
    pub src_ip: IpAddr,
    pub dst_ip: IpAddr,
    pub server_name: Option<String>,
    pub ja3_hash: Option<String>,
    pub subject: Option<String>,
    pub issuer: Option<String>,
}

/// An HTTP request record (Zeek `http.log`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HttpRecord {
    pub timestamp: f64,
    pub src_ip: IpAddr,
    pub dst_ip: IpAddr,
    pub dst_port: u16,
    pub method: String,
    pub host: String,
    pub uri: String,
    pub user_agent: String,
    pub request_body_len: u64,
    pub status_code: Option<u16>,
}

/// Trait for external data sources that provide historical network records.
#[async_trait]
pub trait DataSource: Send + Sync {
    async fn load_traffic(
        &self,
        targets: &[IpAddr],
        time_window: Duration,
    ) -> anyhow::Result<Vec<TrafficRecord>>;

    async fn load_dns(
        &self,
        targets: &[IpAddr],
        time_window: Duration,
    ) -> anyhow::Result<Vec<DnsRecord>>;

    async fn load_tls(
        &self,
        targets: &[IpAddr],
        time_window: Duration,
    ) -> anyhow::Result<Vec<TlsRecord>>;

    /// HTTP request records. Sources written before `http.log` support
    /// inherit an empty result, so adding this method broke no implementor.
    async fn load_http(
        &self,
        _targets: &[IpAddr],
        _time_window: Duration,
    ) -> anyhow::Result<Vec<HttpRecord>> {
        Ok(Vec::new())
    }
}

/// Trait for post-scan enrichers that add metadata or adjust confidence.
#[async_trait]
pub trait Enricher: Send + Sync {
    async fn enrich(&self, agents: Vec<DetectedAgent>) -> anyhow::Result<Vec<DetectedAgent>>;
}
