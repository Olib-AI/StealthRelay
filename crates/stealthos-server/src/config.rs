//! Server configuration with TOML file loading, environment variable overlay,
//! and sensible defaults.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use stealthos_core::ratelimit::RateLimitConfig;
use stealthos_transport::{BudgetLimit, TrustedProxy};

/// Top-level server configuration.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ServerConfig {
    #[serde(default)]
    pub server: ServerSection,
    #[serde(default)]
    pub pool: PoolSection,
    #[serde(default)]
    pub transport: TransportSection,
    #[serde(default)]
    pub crypto: CryptoSection,
    #[serde(default)]
    pub logging: LogSection,
    #[serde(default)]
    pub rate_limit: RateLimitSection,
    #[serde(default)]
    pub trusted_proxy: TrustedProxySection,
    #[serde(default)]
    pub tunnel: TunnelSection,
}

// ---------------------------------------------------------------------------
// Section structs with defaults
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerSection {
    /// WebSocket listener bind address.
    #[serde(default = "default_ws_bind")]
    pub ws_bind: String,
    /// Health/metrics HTTP bind address (should be internal-only).
    #[serde(default = "default_metrics_bind")]
    pub metrics_bind: String,
    /// Setup/claim page bind address.
    ///
    /// This listener serves the page that displays the claim secret, so it
    /// is deliberately separate from `metrics_bind`: exposing health and
    /// metrics to a load balancer must not also expose server ownership.
    /// Defaults to loopback -- reach it over `ssh -L` / `fly proxy` rather
    /// than by binding it to a public interface.
    ///
    /// Setting it equal to `metrics_bind` merges the two onto one listener
    /// (the pre-0.5.3 behaviour), which is supported but warned about at
    /// startup.
    #[serde(default = "default_setup_bind")]
    pub setup_bind: String,
    /// How long after startup the setup page will hand out the claim secret,
    /// in seconds. `0` disables the expiry.
    ///
    /// Bounds the damage of a setup URL that leaks through a log aggregator:
    /// once the window closes, claiming needs a server restart.
    #[serde(default = "default_setup_window_secs")]
    pub setup_window_secs: u64,
    /// Print the claim code to stderr even when stderr is not a terminal.
    ///
    /// Off by default: the claim code is valid until the server is claimed,
    /// so a captured log keeps a working credential for as long as the server
    /// stays unclaimed. When stderr is a terminal the code is printed
    /// regardless -- nothing is collecting it there. Turn this on only if the
    /// deployment offers no way to run `stealth-relay claim-code`.
    #[serde(default)]
    pub print_claim_code_to_log: bool,
    /// Maximum concurrent WebSocket connections.
    #[serde(default = "default_max_connections")]
    pub max_connections: usize,
    /// Maximum size of a single WebSocket message in bytes.
    #[serde(default = "default_max_message_size")]
    pub max_message_size: usize,
    /// Seconds of inactivity before a connection is closed.
    #[serde(default = "default_idle_timeout")]
    pub idle_timeout: u64,
    /// Seconds allowed for the WebSocket handshake to complete.
    #[serde(default = "default_handshake_timeout")]
    pub handshake_timeout: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PoolSection {
    /// Maximum number of active pools.
    #[serde(default = "default_max_pools")]
    pub max_pools: usize,
    /// Maximum peers per pool.
    #[serde(default = "default_max_pool_size")]
    pub max_pool_size: usize,
    /// No longer used, and still accepted so that existing config files load. It removed a pool
    /// that stood empty while its host stayed connected, and that host heard nothing. A pool now
    /// lasts as long as its host is connected, then as [`Self::host_offline_ttl_secs`] and
    /// [`Self::empty_grace_secs`] below say.
    #[serde(default = "default_pool_idle_timeout")]
    pub pool_idle_timeout: u64,
    /// Maximum number of seconds the host may stay offline before the
    /// pool is destroyed regardless of guest count.
    ///
    /// Bounded above so a host that loses their device permanently
    /// doesn't leave a pool occupying server state forever. Default 24h.
    #[serde(default = "default_host_offline_ttl_secs")]
    pub host_offline_ttl_secs: u64,
    /// When the host is offline AND the pool is empty (no guests), tear
    /// down after this many seconds. Lets the relay reclaim state
    /// quickly for abandoned-and-empty pools while still allowing
    /// briefly-empty pools to survive a host blip. Default 5min.
    #[serde(default = "default_empty_grace_secs")]
    pub empty_grace_secs: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TransportSection {
    /// Optional path to a PEM-encoded TLS certificate chain.
    /// When both `tls_cert_path` and `tls_key_path` are set, the server
    /// terminates TLS directly on the WebSocket listener.
    pub tls_cert_path: Option<String>,
    /// Optional path to a PEM-encoded TLS private key.
    pub tls_key_path: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CryptoSection {
    /// Directory for host identity key files.
    #[serde(default = "default_key_dir")]
    pub key_dir: String,
    /// Whether to auto-generate a host keypair on first start.
    #[serde(default = "default_auto_generate")]
    pub auto_generate_keys: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogSection {
    /// Tracing filter directive (e.g., `"info"`, `"stealthos_server=debug"`).
    #[serde(default = "default_log_level")]
    pub level: String,
    /// Output format: `"json"` or `"pretty"`.
    #[serde(default = "default_log_format")]
    pub format: String,
}

/// Server-side tunnel-exit gateway configuration.
///
/// Each request to open a tunnel stream is gated by THREE checks (in order):
/// 1. Server-wide kill switch: `enabled = true`.
/// 2. Per-pool host approval: `Pool::tunnel_exit_enabled()`.
/// 3. The connection has completed `host_auth` or `join_accepted`.
///
/// The gateway is on by default: only the claimed host, and members the host
/// explicitly allows, can use it. Set `enabled = false` to turn it off.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TunnelSection {
    /// Server-wide kill switch. Defaults to `true`; the per-pool host approval
    /// and connection authentication still gate every stream.
    #[serde(default = "default_tunnel_enabled")]
    pub enabled: bool,
    /// Maximum number of simultaneously-open tunnel streams per WebSocket
    /// connection.
    #[serde(default = "default_tunnel_max_streams_per_connection")]
    pub max_streams_per_connection: u32,
    /// Maximum number of simultaneously-open tunnel streams across the whole
    /// server.
    #[serde(default = "default_tunnel_max_streams_global")]
    pub max_streams_global: u32,
    /// Connect-timeout for outbound TCP / DNS lookups, in seconds.
    #[serde(default = "default_tunnel_connect_timeout_secs")]
    pub connect_timeout_secs: u64,
    /// Idle-stream timeout, in seconds.
    #[serde(default = "default_tunnel_idle_stream_timeout_secs")]
    pub idle_stream_timeout_secs: u64,
    /// Maximum payload size of a single binary tunnel data frame, in bytes.
    #[serde(default = "default_tunnel_max_payload_bytes")]
    pub max_payload_bytes: u32,
    /// Initial receive window the server grants the member, in bytes.
    /// This bounds how much data the member may push into the server's
    /// per-stream destination-write queue without an explicit ack.
    #[serde(default = "default_tunnel_initial_receive_window")]
    pub initial_receive_window: u32,
    /// Bytes consumed by the destination since the last `tunnel_window_update`
    /// before the server emits a fresh window update upstream.
    #[serde(default = "default_tunnel_window_update_threshold")]
    pub window_update_threshold: u32,
    /// Destination ports the relay refuses to dial. Defaults block SMTP and IRC
    /// — common abuse vectors.
    #[serde(default = "default_tunnel_denied_ports")]
    pub denied_destination_ports: Vec<u16>,
    /// Optional allowlist of destination CIDRs. When non-empty, only addresses
    /// in one of these CIDRs are reachable.
    #[serde(default)]
    pub allowed_destination_cidrs: Vec<String>,
    /// Always-blocked CIDRs. The defaults block private and link-local space.
    #[serde(default = "default_tunnel_denied_cidrs")]
    pub denied_destination_cidrs: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RateLimitSection {
    /// Maximum new connections per IP per minute.
    #[serde(default = "default_connections_per_minute")]
    pub connections_per_minute: u32,
    /// Maximum messages per second from one IP, outside a pool.
    #[serde(default = "default_messages_per_second")]
    pub messages_per_second: u32,
    /// Messages per second one connection may send, in a pool or not. `0`
    /// for no limit.
    #[serde(default = "default_connection_messages_per_second")]
    pub connection_messages_per_second: u32,
    /// Bytes per second one connection may send, in a pool or not. `0` for
    /// no limit.
    #[serde(default = "default_connection_bytes_per_second")]
    pub connection_bytes_per_second: u32,
    /// Maximum failed auth attempts before IP block.
    #[serde(default = "default_max_failed_auth")]
    pub max_failed_auth: u32,
    /// Duration in seconds an IP stays blocked after exceeding limits.
    #[serde(default = "default_block_duration")]
    pub block_duration_secs: u64,
}

/// A proxy in front of the relay that states the client's address in a header.
/// Off while both are empty.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TrustedProxySection {
    /// Addresses the proxy connects from, single or as CIDR. The header is
    /// ignored from anyone else.
    #[serde(default)]
    pub addresses: Vec<String>,
    /// Name of the header, such as `CF-Connecting-IP`.
    #[serde(default)]
    pub header: String,
}

// ---------------------------------------------------------------------------
// Default value functions
// ---------------------------------------------------------------------------

fn default_ws_bind() -> String {
    "0.0.0.0:9090".to_owned()
}
fn default_metrics_bind() -> String {
    "127.0.0.1:9091".to_owned()
}
fn default_setup_bind() -> String {
    "127.0.0.1:9092".to_owned()
}
const fn default_setup_window_secs() -> u64 {
    // One hour is long enough for an unattended first boot to be claimed by
    // hand, short enough that a leaked setup URL goes stale before it is
    // scraped out of a log archive.
    3600
}
const fn default_max_connections() -> usize {
    500
}
const fn default_max_message_size() -> usize {
    2_097_152
}
const fn default_idle_timeout() -> u64 {
    600
}
const fn default_handshake_timeout() -> u64 {
    10
}
const fn default_max_pools() -> usize {
    100
}
const fn default_max_pool_size() -> usize {
    16
}
const fn default_pool_idle_timeout() -> u64 {
    300
}
const fn default_host_offline_ttl_secs() -> u64 {
    86_400 // 24 hours
}
const fn default_empty_grace_secs() -> u64 {
    300 // 5 minutes
}
fn default_key_dir() -> String {
    "/var/stealth-relay/keys".to_owned()
}
const fn default_auto_generate() -> bool {
    true
}
fn default_log_level() -> String {
    "info".to_owned()
}
fn default_log_format() -> String {
    "json".to_owned()
}
const fn default_connections_per_minute() -> u32 {
    30
}
const fn default_messages_per_second() -> u32 {
    500
}
const fn default_connection_messages_per_second() -> u32 {
    3000
}
const fn default_connection_bytes_per_second() -> u32 {
    8_388_608
}
const fn default_tunnel_enabled() -> bool {
    true
}
const fn default_max_failed_auth() -> u32 {
    5
}
const fn default_block_duration() -> u64 {
    600
}
const fn default_tunnel_max_streams_per_connection() -> u32 {
    64
}
const fn default_tunnel_max_streams_global() -> u32 {
    4096
}
const fn default_tunnel_connect_timeout_secs() -> u64 {
    15
}
const fn default_tunnel_idle_stream_timeout_secs() -> u64 {
    120
}
const fn default_tunnel_max_payload_bytes() -> u32 {
    32_768
}
const fn default_tunnel_initial_receive_window() -> u32 {
    262_144
}
const fn default_tunnel_window_update_threshold() -> u32 {
    65_536
}
fn default_tunnel_denied_ports() -> Vec<u16> {
    // SMTP submission and IRC abuse vectors. Operators can override with `[]`.
    vec![25, 465, 587, 6667]
}
fn default_tunnel_denied_cidrs() -> Vec<String> {
    vec![
        // RFC 1918 private space.
        "10.0.0.0/8".to_owned(),
        "172.16.0.0/12".to_owned(),
        "192.168.0.0/16".to_owned(),
        // Loopback, link-local (which covers the 169.254.169.254 cloud
        // metadata service), and "this network".
        "127.0.0.0/8".to_owned(),
        "169.254.0.0/16".to_owned(),
        "0.0.0.0/8".to_owned(),
        // Carrier-grade NAT, IETF protocol assignments, benchmarking.
        "100.64.0.0/10".to_owned(),
        "192.0.0.0/24".to_owned(),
        "198.18.0.0/15".to_owned(),
        // Multicast, and reserved space (which includes 255.255.255.255).
        "224.0.0.0/4".to_owned(),
        "240.0.0.0/4".to_owned(),
        // IPv6 loopback, unique-local and link-local.
        "::1/128".to_owned(),
        "fc00::/7".to_owned(),
        "fe80::/10".to_owned(),
        // IPv4-in-IPv6 transition space. The matcher already resolves the
        // IPv4 inside these and applies the blocks above to it; listing the
        // prefixes keeps them blocked even when an operator replaces the
        // IPv4 entries with an allowlist of their own.
        "::/96".to_owned(),
        "64:ff9b::/96".to_owned(),
        "64:ff9b:1::/48".to_owned(),
        "2002::/16".to_owned(),
        "2001::/32".to_owned(),
    ]
}

// ---------------------------------------------------------------------------
// Default impls
// ---------------------------------------------------------------------------

impl Default for ServerSection {
    fn default() -> Self {
        Self {
            ws_bind: default_ws_bind(),
            metrics_bind: default_metrics_bind(),
            setup_bind: default_setup_bind(),
            setup_window_secs: default_setup_window_secs(),
            print_claim_code_to_log: false,
            max_connections: default_max_connections(),
            max_message_size: default_max_message_size(),
            idle_timeout: default_idle_timeout(),
            handshake_timeout: default_handshake_timeout(),
        }
    }
}

impl Default for PoolSection {
    fn default() -> Self {
        Self {
            max_pools: default_max_pools(),
            max_pool_size: default_max_pool_size(),
            pool_idle_timeout: default_pool_idle_timeout(),
            host_offline_ttl_secs: default_host_offline_ttl_secs(),
            empty_grace_secs: default_empty_grace_secs(),
        }
    }
}

impl Default for CryptoSection {
    fn default() -> Self {
        Self {
            key_dir: default_key_dir(),
            auto_generate_keys: default_auto_generate(),
        }
    }
}

impl Default for LogSection {
    fn default() -> Self {
        Self {
            level: default_log_level(),
            format: default_log_format(),
        }
    }
}

impl Default for RateLimitSection {
    fn default() -> Self {
        Self {
            connections_per_minute: default_connections_per_minute(),
            messages_per_second: default_messages_per_second(),
            connection_messages_per_second: default_connection_messages_per_second(),
            connection_bytes_per_second: default_connection_bytes_per_second(),
            max_failed_auth: default_max_failed_auth(),
            block_duration_secs: default_block_duration(),
        }
    }
}

impl Default for TunnelSection {
    fn default() -> Self {
        Self {
            enabled: default_tunnel_enabled(),
            max_streams_per_connection: default_tunnel_max_streams_per_connection(),
            max_streams_global: default_tunnel_max_streams_global(),
            connect_timeout_secs: default_tunnel_connect_timeout_secs(),
            idle_stream_timeout_secs: default_tunnel_idle_stream_timeout_secs(),
            max_payload_bytes: default_tunnel_max_payload_bytes(),
            initial_receive_window: default_tunnel_initial_receive_window(),
            window_update_threshold: default_tunnel_window_update_threshold(),
            denied_destination_ports: default_tunnel_denied_ports(),
            allowed_destination_cidrs: Vec::new(),
            denied_destination_cidrs: default_tunnel_denied_cidrs(),
        }
    }
}

impl RateLimitSection {
    /// Build a [`RateLimitConfig`] from the configuration section.
    ///
    /// Derived fields (`escalation_block_secs`, `failed_attempt_penalty`,
    /// `global_max_per_minute`) are computed from the base values so there
    /// is exactly one source of truth for these formulas.
    pub const fn to_rate_limit_config(&self) -> RateLimitConfig {
        RateLimitConfig {
            connections_per_minute: self.connections_per_minute,
            messages_per_second: self.messages_per_second,
            max_failed_auth: self.max_failed_auth,
            block_duration_secs: self.block_duration_secs,
            escalation_block_secs: self.block_duration_secs * 2,
            failed_attempt_penalty: 3,
            global_max_per_minute: self.connections_per_minute * 10,
        }
    }

    /// What the transport lets one connection send.
    pub const fn connection_budget(&self) -> BudgetLimit {
        BudgetLimit {
            messages_per_second: self.connection_messages_per_second,
            bytes_per_second: self.connection_bytes_per_second,
        }
    }
}

impl TrustedProxySection {
    /// The proxy to trust, or `None` when there is none.
    pub fn to_trusted_proxy(&self) -> anyhow::Result<Option<TrustedProxy>> {
        if self.addresses.is_empty() && self.header.is_empty() {
            return Ok(None);
        }
        TrustedProxy::new(&self.addresses, &self.header)
            .map(Some)
            .map_err(|e| anyhow::anyhow!("trusted_proxy: {e}"))
    }
}

impl TransportSection {
    /// Convert to a pair of optional [`PathBuf`] values for the transport layer.
    pub fn tls_paths(&self) -> (Option<PathBuf>, Option<PathBuf>) {
        (
            self.tls_cert_path.as_ref().map(PathBuf::from),
            self.tls_key_path.as_ref().map(PathBuf::from),
        )
    }
}

// ---------------------------------------------------------------------------
// Loading
// ---------------------------------------------------------------------------

impl ServerConfig {
    /// Load configuration from an optional TOML file, with environment
    /// variable overlay and built-in defaults.
    ///
    /// Precedence (highest to lowest):
    /// 1. Environment variables with `STEALTH_` prefix (double-underscore for nesting,
    ///    e.g., `STEALTH_SERVER__WS_BIND=0.0.0.0:443`)
    /// 2. TOML file at `path`
    /// 3. Compiled-in defaults
    pub fn load(path: Option<&Path>) -> anyhow::Result<Self> {
        let mut config = if let Some(p) = path {
            let content = std::fs::read_to_string(p)
                .map_err(|e| anyhow::anyhow!("failed to read config file {}: {e}", p.display()))?;
            toml::from_str::<Self>(&content)
                .map_err(|e| anyhow::anyhow!("failed to parse config file {}: {e}", p.display()))?
        } else {
            Self::default()
        };

        // Environment variable overlay with STEALTH_ prefix.
        config.apply_env_overrides();
        Ok(config)
    }

    /// Apply environment variable overrides.
    ///
    /// Uses the convention `STEALTH_<SECTION>__<FIELD>` (double underscore
    /// separates section from field, matching serde's nested structure).
    #[allow(clippy::too_many_lines)] // Long but trivially linear; one line per env var.
    fn apply_env_overrides(&mut self) {
        if let Ok(v) = std::env::var("STEALTH_SERVER__WS_BIND") {
            self.server.ws_bind = v;
        }
        if let Ok(v) = std::env::var("STEALTH_SERVER__METRICS_BIND") {
            self.server.metrics_bind = v;
        }
        if let Ok(v) = std::env::var("STEALTH_SERVER__SETUP_BIND") {
            self.server.setup_bind = v;
        }
        if let Ok(v) = std::env::var("STEALTH_SERVER__SETUP_WINDOW_SECS")
            && let Ok(n) = v.parse()
        {
            self.server.setup_window_secs = n;
        }
        if let Ok(v) = std::env::var("STEALTH_SERVER__PRINT_CLAIM_CODE_TO_LOG")
            && let Ok(b) = v.parse()
        {
            self.server.print_claim_code_to_log = b;
        }
        if let Ok(v) = std::env::var("STEALTH_SERVER__MAX_CONNECTIONS")
            && let Ok(n) = v.parse()
        {
            self.server.max_connections = n;
        }
        if let Ok(v) = std::env::var("STEALTH_SERVER__MAX_MESSAGE_SIZE")
            && let Ok(n) = v.parse()
        {
            self.server.max_message_size = n;
        }
        if let Ok(v) = std::env::var("STEALTH_SERVER__IDLE_TIMEOUT")
            && let Ok(n) = v.parse()
        {
            self.server.idle_timeout = n;
        }
        if let Ok(v) = std::env::var("STEALTH_SERVER__HANDSHAKE_TIMEOUT")
            && let Ok(n) = v.parse()
        {
            self.server.handshake_timeout = n;
        }
        if let Ok(v) = std::env::var("STEALTH_POOL__MAX_POOLS")
            && let Ok(n) = v.parse()
        {
            self.pool.max_pools = n;
        }
        if let Ok(v) = std::env::var("STEALTH_POOL__MAX_POOL_SIZE")
            && let Ok(n) = v.parse()
        {
            self.pool.max_pool_size = n;
        }
        if let Ok(v) = std::env::var("STEALTH_POOL__POOL_IDLE_TIMEOUT")
            && let Ok(n) = v.parse()
        {
            self.pool.pool_idle_timeout = n;
        }
        if let Ok(v) = std::env::var("STEALTH_POOL__HOST_OFFLINE_TTL_SECS")
            && let Ok(n) = v.parse()
        {
            self.pool.host_offline_ttl_secs = n;
        }
        if let Ok(v) = std::env::var("STEALTH_POOL__EMPTY_GRACE_SECS")
            && let Ok(n) = v.parse()
        {
            self.pool.empty_grace_secs = n;
        }
        if let Ok(v) = std::env::var("STEALTH_TRANSPORT__TLS_CERT_PATH") {
            self.transport.tls_cert_path = Some(v);
        }
        if let Ok(v) = std::env::var("STEALTH_TRANSPORT__TLS_KEY_PATH") {
            self.transport.tls_key_path = Some(v);
        }
        if let Ok(v) = std::env::var("STEALTH_CRYPTO__KEY_DIR") {
            self.crypto.key_dir = v;
        }
        if let Ok(v) = std::env::var("STEALTH_CRYPTO__AUTO_GENERATE_KEYS")
            && let Ok(b) = v.parse()
        {
            self.crypto.auto_generate_keys = b;
        }
        if let Ok(v) = std::env::var("STEALTH_LOGGING__LEVEL") {
            self.logging.level = v;
        }
        if let Ok(v) = std::env::var("STEALTH_LOGGING__FORMAT") {
            self.logging.format = v;
        }
        if let Ok(v) = std::env::var("STEALTH_TRUSTED_PROXY__ADDRESSES") {
            self.trusted_proxy.addresses = v
                .split(',')
                .map(|address| address.trim().to_owned())
                .filter(|address| !address.is_empty())
                .collect();
        }
        if let Ok(v) = std::env::var("STEALTH_TRUSTED_PROXY__HEADER") {
            self.trusted_proxy.header = v;
        }
        if let Ok(v) = std::env::var("STEALTH_RATE_LIMIT__CONNECTIONS_PER_MINUTE")
            && let Ok(n) = v.parse()
        {
            self.rate_limit.connections_per_minute = n;
        }
        if let Ok(v) = std::env::var("STEALTH_RATE_LIMIT__MESSAGES_PER_SECOND")
            && let Ok(n) = v.parse()
        {
            self.rate_limit.messages_per_second = n;
        }
        if let Ok(v) = std::env::var("STEALTH_RATE_LIMIT__CONNECTION_MESSAGES_PER_SECOND")
            && let Ok(n) = v.parse()
        {
            self.rate_limit.connection_messages_per_second = n;
        }
        if let Ok(v) = std::env::var("STEALTH_RATE_LIMIT__CONNECTION_BYTES_PER_SECOND")
            && let Ok(n) = v.parse()
        {
            self.rate_limit.connection_bytes_per_second = n;
        }
        if let Ok(v) = std::env::var("STEALTH_RATE_LIMIT__MAX_FAILED_AUTH")
            && let Ok(n) = v.parse()
        {
            self.rate_limit.max_failed_auth = n;
        }
        if let Ok(v) = std::env::var("STEALTH_RATE_LIMIT__BLOCK_DURATION_SECS")
            && let Ok(n) = v.parse()
        {
            self.rate_limit.block_duration_secs = n;
        }
        if let Ok(v) = std::env::var("STEALTH_TUNNEL__ENABLED")
            && let Ok(b) = v.parse()
        {
            self.tunnel.enabled = b;
        }
        if let Ok(v) = std::env::var("STEALTH_TUNNEL__MAX_STREAMS_PER_CONNECTION")
            && let Ok(n) = v.parse()
        {
            self.tunnel.max_streams_per_connection = n;
        }
        if let Ok(v) = std::env::var("STEALTH_TUNNEL__MAX_STREAMS_GLOBAL")
            && let Ok(n) = v.parse()
        {
            self.tunnel.max_streams_global = n;
        }
        if let Ok(v) = std::env::var("STEALTH_TUNNEL__CONNECT_TIMEOUT_SECS")
            && let Ok(n) = v.parse()
        {
            self.tunnel.connect_timeout_secs = n;
        }
        if let Ok(v) = std::env::var("STEALTH_TUNNEL__IDLE_STREAM_TIMEOUT_SECS")
            && let Ok(n) = v.parse()
        {
            self.tunnel.idle_stream_timeout_secs = n;
        }
        if let Ok(v) = std::env::var("STEALTH_TUNNEL__MAX_PAYLOAD_BYTES")
            && let Ok(n) = v.parse()
        {
            self.tunnel.max_payload_bytes = n;
        }
        if let Ok(v) = std::env::var("STEALTH_TUNNEL__INITIAL_RECEIVE_WINDOW")
            && let Ok(n) = v.parse()
        {
            self.tunnel.initial_receive_window = n;
        }
        if let Ok(v) = std::env::var("STEALTH_TUNNEL__WINDOW_UPDATE_THRESHOLD")
            && let Ok(n) = v.parse()
        {
            self.tunnel.window_update_threshold = n;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_are_sane() {
        let cfg = ServerConfig::default();
        assert_eq!(cfg.server.ws_bind, "0.0.0.0:9090");
        assert_eq!(cfg.server.metrics_bind, "127.0.0.1:9091");
        assert_eq!(cfg.server.max_connections, 500);
        assert_eq!(cfg.pool.max_pools, 100);
        assert_eq!(cfg.pool.max_pool_size, 16);
        assert!(cfg.crypto.auto_generate_keys);
        assert_eq!(cfg.logging.level, "info");
        assert_eq!(cfg.logging.format, "json");
        assert_eq!(cfg.rate_limit.connections_per_minute, 30);
    }

    #[test]
    fn load_defaults_without_file() {
        let cfg = ServerConfig::load(None).unwrap();
        assert_eq!(cfg.server.max_connections, 500);
    }

    #[test]
    fn toml_round_trip() {
        let cfg = ServerConfig::default();
        let serialized = toml::to_string_pretty(&cfg).unwrap();
        let deserialized: ServerConfig = toml::from_str(&serialized).unwrap();
        assert_eq!(deserialized.server.ws_bind, cfg.server.ws_bind);
        assert_eq!(deserialized.pool.max_pools, cfg.pool.max_pools);
    }

    fn repo_file(path: &str) -> String {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        std::fs::read_to_string(root.join(path)).expect(path)
    }

    /// The config an installer writes, between `start` and `end` in the
    /// script, with the values the script fills in left as `true`.
    fn installer_config(script: &str, start: &str, end: &str) -> String {
        let script = repo_file(script);
        let (_, rest) = script.split_once(start).expect("start of the config");
        let (config, _) = rest.split_once(end).expect("end of the config");
        config
            .lines()
            .map(|line| match line.split_once(" = $") {
                Some((key, _)) => format!("{key} = true\n"),
                None => format!("{line}\n"),
            })
            .collect()
    }

    /// Installers write their own copy of the defaults, so a default that
    /// changes must change there too, or an installed relay keeps the old one.
    #[test]
    fn installers_write_the_default_values() {
        // Chosen at install time, or different on purpose: a person reads
        // the log of an installed relay, not a log collector.
        const DIFFERENT: [&str; 3] = ["server.setup_bind", "crypto.key_dir", "logging.format"];
        let defaults: toml::Table = toml::from_str(&repo_file("config/default.toml")).unwrap();

        for (script, start, end) in [
            ("scripts/install.sh", "<< TOML\n", "\nTOML\n"),
            ("scripts/install.ps1", "$configContent = @\"\n", "\n\"@\n"),
        ] {
            let config = installer_config(script, start, end);
            let written: toml::Table = toml::from_str(&config).unwrap();
            let mut compared = 0;
            for (section, keys) in &written {
                for (key, value) in keys.as_table().expect("a section") {
                    let name = format!("{section}.{key}");
                    let default = defaults.get(section).and_then(|keys| keys.get(key));
                    if let Some(default) = default
                        && !DIFFERENT.contains(&name.as_str())
                    {
                        assert_eq!(value, default, "{name} in {script}");
                        compared += 1;
                    }
                }
            }
            assert!(compared > 10, "only {compared} keys found in {script}");
        }
    }

    #[test]
    fn rate_limit_config_derived_fields() {
        let section = RateLimitSection::default();
        let rlc = section.to_rate_limit_config();
        assert_eq!(rlc.connections_per_minute, 30);
        assert_eq!(rlc.block_duration_secs, 600);
        assert_eq!(rlc.escalation_block_secs, 1200);
        assert_eq!(rlc.failed_attempt_penalty, 3);
        assert_eq!(rlc.global_max_per_minute, 300);
    }

    /// The transport's tests check calls and photos against its own default.
    #[test]
    fn the_default_budget_is_the_transports() {
        let budget = RateLimitSection::default().connection_budget();
        assert_eq!(budget, BudgetLimit::default());
    }

    #[test]
    fn no_proxy_is_trusted_unless_both_settings_say_so() {
        let parse = |toml: &str| toml::from_str::<ServerConfig>(toml).unwrap().trusted_proxy;
        let defaults: ServerConfig = toml::from_str(&repo_file("config/default.toml")).unwrap();
        assert!(defaults.trusted_proxy.to_trusted_proxy().unwrap().is_none());
        assert!(parse("").to_trusted_proxy().unwrap().is_none());

        let both = parse("[trusted_proxy]\naddresses = [\"10.0.0.7\"]\nheader = \"X-Real-IP\"");
        assert!(both.to_trusted_proxy().unwrap().is_some());
        for half in ["addresses = [\"10.0.0.7\"]", "header = \"X-Real-IP\""] {
            let half = parse(&format!("[trusted_proxy]\n{half}"));
            assert!(half.to_trusted_proxy().is_err());
        }
    }

    #[test]
    fn transport_tls_defaults_to_none() {
        let cfg = ServerConfig::default();
        assert!(cfg.transport.tls_cert_path.is_none());
        assert!(cfg.transport.tls_key_path.is_none());
    }

    #[test]
    fn parse_minimal_toml() {
        let toml_str = r#"
            [server]
            ws_bind = "0.0.0.0:443"
        "#;
        let cfg: ServerConfig = toml::from_str(toml_str).unwrap();
        assert_eq!(cfg.server.ws_bind, "0.0.0.0:443");
        // Other fields should be defaults.
        assert_eq!(cfg.server.max_connections, 500);
        assert_eq!(cfg.pool.max_pools, 100);
    }

    #[test]
    fn tunnel_exit_on_by_default_and_can_be_turned_off() {
        // No [tunnel] section (configs written by older installers): on.
        let cfg: ServerConfig = toml::from_str("[server]\nws_bind = \"0.0.0.0:443\"\n").unwrap();
        assert!(cfg.tunnel.enabled);
        // A [tunnel] section without `enabled`: on.
        let cfg: ServerConfig = toml::from_str("[tunnel]\nmax_streams_global = 8\n").unwrap();
        assert!(cfg.tunnel.enabled);
        assert!(TunnelSection::default().enabled);
        // Explicitly off.
        let cfg: ServerConfig = toml::from_str("[tunnel]\nenabled = false\n").unwrap();
        assert!(!cfg.tunnel.enabled);
        assert_eq!(RateLimitSection::default().messages_per_second, 500);
    }

    #[test]
    fn parse_full_toml_from_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("test.toml");
        std::fs::write(
            &path,
            r#"
            [server]
            ws_bind = "127.0.0.1:8080"
            max_connections = 100

            [pool]
            max_pools = 10
            max_pool_size = 8

            [transport]
            tls_cert_path = "/etc/cert.pem"
            tls_key_path = "/etc/key.pem"

            [crypto]
            key_dir = "/tmp/keys"
            auto_generate_keys = false

            [logging]
            level = "debug"
            format = "pretty"

            [rate_limit]
            connections_per_minute = 10
            messages_per_second = 20
            max_failed_auth = 3
            block_duration_secs = 300
            "#,
        )
        .unwrap();

        let cfg = ServerConfig::load(Some(&path)).unwrap();
        assert_eq!(cfg.server.ws_bind, "127.0.0.1:8080");
        assert_eq!(cfg.server.max_connections, 100);
        assert_eq!(cfg.pool.max_pools, 10);
        assert_eq!(cfg.pool.max_pool_size, 8);
        assert_eq!(
            cfg.transport.tls_cert_path,
            Some("/etc/cert.pem".to_owned())
        );
        assert_eq!(cfg.crypto.key_dir, "/tmp/keys");
        assert!(!cfg.crypto.auto_generate_keys);
        assert_eq!(cfg.logging.level, "debug");
        assert_eq!(cfg.rate_limit.connections_per_minute, 10);
    }

    #[test]
    fn tls_paths_conversion() {
        let section = TransportSection {
            tls_cert_path: Some("/etc/cert.pem".into()),
            tls_key_path: Some("/etc/key.pem".into()),
        };
        let (cert, key) = section.tls_paths();
        assert_eq!(cert, Some(PathBuf::from("/etc/cert.pem")));
        assert_eq!(key, Some(PathBuf::from("/etc/key.pem")));

        let empty = TransportSection::default();
        let (cert, key) = empty.tls_paths();
        assert!(cert.is_none());
        assert!(key.is_none());
    }

    #[test]
    fn rate_limit_config_custom_values() {
        let section = RateLimitSection {
            connections_per_minute: 10,
            messages_per_second: 20,
            max_failed_auth: 3,
            block_duration_secs: 300,
            ..RateLimitSection::default()
        };
        let rlc = section.to_rate_limit_config();
        assert_eq!(rlc.connections_per_minute, 10);
        assert_eq!(rlc.messages_per_second, 20);
        assert_eq!(rlc.max_failed_auth, 3);
        assert_eq!(rlc.block_duration_secs, 300);
        assert_eq!(rlc.escalation_block_secs, 600); // 2x base
        assert_eq!(rlc.failed_attempt_penalty, 3);
        assert_eq!(rlc.global_max_per_minute, 100); // 10x connections
    }

    #[test]
    fn load_nonexistent_file_errors() {
        let result = ServerConfig::load(Some(Path::new("/nonexistent/config.toml")));
        assert!(result.is_err());
    }
}
