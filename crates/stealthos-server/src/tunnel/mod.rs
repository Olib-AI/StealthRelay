//! Server-side tunnel-exit gateway.
//!
//! Authenticated pool members open TCP/UDP streams that the relay
//! terminates on real `tokio::net` sockets and bridges back over the
//! existing WebSocket. **The relay itself is the exit** — the pool host
//! plays no role in carrying tunnel traffic; its `tunnel_exit_enabled`
//! flag merely signals the host's per-pool approval, which is one of
//! three AND-gates on every `tunnel_open`.
//!
//! Authorization (cheapest first):
//! 1. Server-wide `tunnel.enabled = true`.
//! 2. Per-pool `Pool::tunnel_exit_enabled()`.
//! 3. The connection has authenticated to a pool (host or guest).
//!
//! Hot-path data uses **binary** WebSocket frames; control-plane frames
//! (open/close/window/DNS/error) ride the existing JSON `ServerFrame`
//! variants.

pub mod dns;
pub mod stream;
mod upload;

use std::sync::Arc;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};

use bytes::{BufMut, Bytes, BytesMut};
use dashmap::DashMap;
use stealthos_core::PoolRegistry;
use stealthos_core::cidr;
use stealthos_core::server_frame::{
    CloseReason, DnsAnswer, DnsError, DnsErrorCode, ServerFrame, TUNNEL_DATA_CHANNEL,
    TUNNEL_DATA_HEADER_LEN, TUNNEL_UDP_CHANNEL, TUNNEL_UDP_HEADER_LEN, TunnelCloseData,
    TunnelDestination, TunnelDnsQueryData, TunnelDnsResponseData, TunnelErrorCode, TunnelErrorData,
    TunnelNetwork, TunnelOpenData, TunnelWindowUpdateData,
};
use stealthos_core::types::{ConnectionId, PoolId};
use stealthos_transport::ConnectionRegistry;
use stealthos_transport::connection::OutboundMessage;
use tokio::sync::{Notify, mpsc};
use tracing::{debug, trace};

use self::upload::Upload;
use crate::config::TunnelSection;

/// Datagrams that may wait for one destination. More are dropped, which is
/// what UDP is prepared for.
const DATAGRAM_QUEUE_CAPACITY: usize = 16;

/// Maximum length of a tunnel error message string. Caps memory usage of a
/// pathological "message" that the operator could otherwise echo to clients.
const MAX_ERROR_MESSAGE_LEN: usize = 256;

/// Snapshot of the immutable subset of `TunnelSection` actually consulted on
/// the hot path. Cloning the section in full would clone two `Vec<String>`
/// per stream-open; we precompute parsed CIDRs into [`cidr::CidrSet`] once.
#[derive(Debug, Clone)]
pub struct TunnelConfig {
    pub enabled: bool,
    pub max_streams_per_connection: u32,
    pub max_streams_global: u32,
    pub connect_timeout: std::time::Duration,
    pub idle_stream_timeout: std::time::Duration,
    pub max_payload_bytes: usize,
    pub initial_receive_window: u32,
    pub window_update_threshold: u32,
    pub denied_destination_ports: Vec<u16>,
    pub allowed_destination_cidrs: cidr::CidrSet,
    pub denied_destination_cidrs: cidr::CidrSet,
}

impl TunnelConfig {
    /// Build a hot-path config from the loaded `[tunnel]` section.
    ///
    /// Returns the parsed config plus a list of human-readable warnings for
    /// each malformed CIDR in the input (the malformed CIDR is dropped, so
    /// a typo in the deny list silently weakening server policy is logged
    /// but not a startup error).
    pub fn from_section(section: &TunnelSection) -> (Self, Vec<String>) {
        let mut warnings = Vec::new();
        let allowed =
            cidr::CidrSet::from_strings(&section.allowed_destination_cidrs, &mut warnings);
        let denied = cidr::CidrSet::from_strings(&section.denied_destination_cidrs, &mut warnings);
        let cfg = Self {
            enabled: section.enabled,
            max_streams_per_connection: section.max_streams_per_connection,
            max_streams_global: section.max_streams_global,
            connect_timeout: std::time::Duration::from_secs(section.connect_timeout_secs),
            idle_stream_timeout: std::time::Duration::from_secs(section.idle_stream_timeout_secs),
            max_payload_bytes: section.max_payload_bytes as usize,
            initial_receive_window: section.initial_receive_window,
            window_update_threshold: section.window_update_threshold,
            denied_destination_ports: section.denied_destination_ports.clone(),
            allowed_destination_cidrs: allowed,
            denied_destination_cidrs: denied,
        };
        (cfg, warnings)
    }
}

/// Per-stream record stored in the [`TunnelGateway`].
struct StreamEntry {
    /// Pool the connection that owns this stream is authenticated to.
    pool_id: PoolId,
    /// `true` when the stream is owned by the pool host (so it's not
    /// affected by the per-pool `tunnel_exit_enabled` flag flipping off).
    owned_by_host: bool,
    /// What the member sends toward the destination.
    to_destination: ToDestination,
    /// Cancel signal: tripping this `Notify` ends the stream's background
    /// task and tears the destination socket down. Always `notify_one`, which
    /// is remembered if the task is busy.
    cancel: Arc<Notify>,
    /// Wake signal — tripped when the member tops up the server's
    /// outbound credit so the bridge can resume reading from the destination.
    /// Distinct from `cancel` so a credit refill does not abort the stream.
    wake: Arc<Notify>,
    /// Outbound credit (bytes) the *server* may still send to the *member*.
    /// Decrements on every binary `tunnel_data` we emit; member's
    /// `tunnel_window_update` adds to it.
    member_credit: Arc<AtomicI64>,
}

enum ToDestination {
    Tcp(Arc<Upload>),
    Udp(mpsc::Sender<Vec<u8>>),
}

/// Shared tunnel-gateway state.
pub struct TunnelGateway {
    /// Snapshot of the parsed `[tunnel]` config.
    config: TunnelConfig,
    /// `(connection_id, stream_id) -> StreamEntry`.
    streams: DashMap<(ConnectionId, u32), StreamEntry>,
    /// Global open-stream counter for `max_streams_global`.
    open_streams: AtomicU64,
    /// Per-connection open-stream counter for `max_streams_per_connection`.
    streams_per_conn: DashMap<ConnectionId, u32>,
    /// Where to send outbound frames to clients.
    connection_registry: Arc<ConnectionRegistry>,
    /// Pool registry for the per-pool gate.
    pool_registry: Arc<PoolRegistry>,
}

impl TunnelGateway {
    /// Build a new gateway. The caller wraps the result in `Arc`.
    pub fn new(
        config: TunnelConfig,
        connection_registry: Arc<ConnectionRegistry>,
        pool_registry: Arc<PoolRegistry>,
    ) -> Self {
        Self {
            config,
            streams: DashMap::new(),
            open_streams: AtomicU64::new(0),
            streams_per_conn: DashMap::new(),
            connection_registry,
            pool_registry,
        }
    }

    /// Read-only view of the config the gateway was built with.
    #[allow(dead_code)] // Diagnostic accessor.
    pub const fn config(&self) -> &TunnelConfig {
        &self.config
    }

    /// Number of currently-open streams across the whole gateway.
    #[allow(dead_code)] // Diagnostic accessor used by tests / metrics.
    pub fn open_stream_count(&self) -> u64 {
        self.open_streams.load(Ordering::Acquire)
    }

    // ------------------------------------------------------------------
    // Control-plane handlers (called from `MessageHandler::dispatch`)
    // ------------------------------------------------------------------

    /// Handle a `tunnel_open` frame. All authorization happens here.
    ///
    /// The stream takes data as soon as this returns: a member sends its first
    /// bytes right behind the open, before the destination has even been looked
    /// up. The spawned task holds the gateway to give the stream's slot back.
    pub fn handle_open(self: &Arc<Self>, connection_id: ConnectionId, data: TunnelOpenData) {
        // Gate 1: server-wide kill switch.
        if !self.config.enabled {
            self.send_close(connection_id, data.stream_id, CloseReason::PolicyDenied);
            return;
        }

        // Gate 3 (cheap dashmap lookup): the connection must be authenticated
        // to a pool. Doing this BEFORE the per-pool flag check keeps the cost
        // of unauthenticated probes minimal.
        let Some(pool) = self.pool_registry.get_pool_for_connection(connection_id) else {
            self.send_close(connection_id, data.stream_id, CloseReason::PolicyDenied);
            return;
        };

        let owned_by_host = pool.is_host(connection_id);

        // Gate 2: per-pool approval. Members are gated by the host's
        // `tunnel_exit_enabled` toggle. The host themselves bypasses this gate —
        // the toggle controls whether *members* can use the relay, not whether
        // the host themselves can. (Server-wide `tunnel.enabled` already gated
        // above; that's what controls the host.)
        if !owned_by_host && !pool.tunnel_exit_enabled() {
            self.send_close(connection_id, data.stream_id, CloseReason::PolicyDenied);
            return;
        }

        let pool_id = pool.id;

        // Reject zero-port immediately — saves DNS / connect latency.
        let port = match &data.destination {
            TunnelDestination::Hostname { port, .. }
            | TunnelDestination::Ipv4 { port, .. }
            | TunnelDestination::Ipv6 { port, .. } => *port,
        };
        if port == 0 {
            self.send_close(connection_id, data.stream_id, CloseReason::PolicyDenied);
            return;
        }

        // Port deny list.
        if self.config.denied_destination_ports.contains(&port) {
            self.send_close(connection_id, data.stream_id, CloseReason::PolicyDenied);
            return;
        }

        // Per-connection stream cap.
        let new_per_conn = {
            let mut entry = self.streams_per_conn.entry(connection_id).or_insert(0);
            if *entry.value() >= self.config.max_streams_per_connection {
                self.send_error(
                    connection_id,
                    Some(data.stream_id),
                    TunnelErrorCode::ResourceExhausted,
                    "per-connection stream limit reached",
                );
                self.send_close(connection_id, data.stream_id, CloseReason::StreamLimit);
                return;
            }
            *entry.value_mut() += 1;
            *entry.value()
        };

        // Global stream cap.
        let prev_total = self.open_streams.fetch_add(1, Ordering::AcqRel);
        if prev_total >= u64::from(self.config.max_streams_global) {
            // Roll back both counters.
            self.open_streams.fetch_sub(1, Ordering::AcqRel);
            self.dec_per_conn(connection_id);
            self.send_error(
                connection_id,
                Some(data.stream_id),
                TunnelErrorCode::ResourceExhausted,
                "global stream limit reached",
            );
            self.send_close(connection_id, data.stream_id, CloseReason::StreamLimit);
            return;
        }
        let _ = new_per_conn; // value is informational

        // Reject duplicate stream_id on the same connection.
        let key = (connection_id, data.stream_id);
        if self.streams.contains_key(&key) {
            self.open_streams.fetch_sub(1, Ordering::AcqRel);
            self.dec_per_conn(connection_id);
            self.send_error(
                connection_id,
                Some(data.stream_id),
                TunnelErrorCode::ProtocolError,
                "duplicate stream_id",
            );
            self.send_close(connection_id, data.stream_id, CloseReason::ProtocolError);
            return;
        }

        let (to_destination, from_member) = match data.network {
            TunnelNetwork::Tcp => {
                let upload = Arc::new(Upload::new(self.config.initial_receive_window));
                (
                    ToDestination::Tcp(Arc::clone(&upload)),
                    stream::FromMember::Tcp(upload),
                )
            }
            TunnelNetwork::Udp => {
                let (tx, rx) = mpsc::channel(DATAGRAM_QUEUE_CAPACITY);
                (ToDestination::Udp(tx), stream::FromMember::Udp(rx))
            }
        };
        let cancel = Arc::new(Notify::new());
        let wake = Arc::new(Notify::new());
        let member_credit = Arc::new(AtomicI64::new(i64::from(data.initial_window)));
        self.streams.insert(
            key,
            StreamEntry {
                pool_id,
                owned_by_host,
                to_destination,
                cancel: Arc::clone(&cancel),
                wake: Arc::clone(&wake),
                member_credit: Arc::clone(&member_credit),
            },
        );

        let bridge = stream::StreamHandle {
            connection_id,
            stream_id: data.stream_id,
            wake,
            member_credit,
            connect_timeout: self.config.connect_timeout,
            idle_timeout: self.config.idle_stream_timeout,
            max_payload_bytes: self.config.max_payload_bytes,
            initial_receive_window: self.config.initial_receive_window,
            window_update_threshold: self.config.window_update_threshold,
            connection_registry: Arc::clone(&self.connection_registry),
        };
        let gateway = Arc::clone(self);
        tokio::spawn(async move {
            let carry = async {
                match gateway.resolve(&data.destination).await {
                    Ok(destinations) => bridge.run(&destinations, from_member).await,
                    Err(reason) => reason,
                }
            };
            let reason = tokio::select! {
                biased;
                () = cancel.notified() => CloseReason::Aborted,
                reason = carry => reason,
            };
            // Only this stream: the member may have closed it and used its
            // number again.
            let ended = gateway
                .streams
                .remove_if(&key, |_, entry| Arc::ptr_eq(&entry.cancel, &cancel));
            if ended.is_some() {
                gateway.open_streams.fetch_sub(1, Ordering::AcqRel);
                gateway.dec_per_conn(connection_id);
            }
            bridge.say_closed(reason).await;
        });
    }

    /// The addresses of a destination that the policy allows. The check runs
    /// on the *resolved* IP, not on the hostname the member gave, to defeat
    /// DNS-rebinding attacks against the deny list.
    async fn resolve(
        &self,
        destination: &TunnelDestination,
    ) -> Result<Vec<std::net::SocketAddr>, CloseReason> {
        let resolved = dns::resolve_destination(destination, self.config.connect_timeout)
            .await
            .map_err(|e| match e {
                dns::ResolveError::Timeout => CloseReason::Timeout,
                dns::ResolveError::NotFound | dns::ResolveError::Invalid => {
                    CloseReason::DestinationUnreachable
                }
            })?;
        // Canonicalize before filtering so the socket that gets dialled is the
        // exact address the policy check passed -- no room for the check and
        // the connect to disagree about what `::ffff:a.b.c.d` means.
        let allowed: Vec<_> = resolved
            .into_iter()
            .map(canonical_socket_addr)
            .filter(|addr| self.is_address_allowed(addr.ip()))
            .collect();
        if allowed.is_empty() {
            return Err(CloseReason::PolicyDenied);
        }
        Ok(allowed)
    }

    /// Handle `tunnel_close` from the member. What it sent before still goes to
    /// the destination.
    pub fn handle_close(&self, connection_id: ConnectionId, data: &TunnelCloseData) {
        let key = (connection_id, data.stream_id);
        if data.reason == CloseReason::PeerClosed
            && let Some(entry) = self.streams.get(&key)
            && let ToDestination::Tcp(upload) = &entry.to_destination
            && upload.end()
        {
            return;
        }
        self.abort_stream(key);
    }

    /// End a stream now. Returns false if there is none.
    fn abort_stream(&self, key: (ConnectionId, u32)) -> bool {
        let Some((_, entry)) = self.streams.remove(&key) else {
            return false;
        };
        self.open_streams.fetch_sub(1, Ordering::AcqRel);
        self.dec_per_conn(key.0);
        entry.cancel.notify_one();
        true
    }

    /// Handle `tunnel_window_update` from the member: grant the server more
    /// outbound credit for the named stream.
    pub fn handle_window_update(&self, connection_id: ConnectionId, data: &TunnelWindowUpdateData) {
        let key = (connection_id, data.stream_id);
        if let Some(entry) = self.streams.get(&key) {
            // additional_credit is u32 — cast to i64 is lossless.
            entry
                .member_credit
                .fetch_add(i64::from(data.additional_credit), Ordering::AcqRel);
            // Wake (NOT cancel) the bridge so it can resume reading from the
            // destination. Using a separate Notify keeps cancellation strictly
            // distinct from credit-refill wake-ups.
            entry.wake.notify_one();
        }
    }

    /// Handle `tunnel_dns_query` from the member.
    pub async fn handle_dns_query(&self, connection_id: ConnectionId, data: TunnelDnsQueryData) {
        if !self.config.enabled {
            self.send_dns_error(
                connection_id,
                data.query_id,
                DnsErrorCode::PolicyDenied,
                "tunnel disabled",
            );
            return;
        }

        // The connection must be authenticated to a pool. The pool host can
        // resolve names without flipping their own per-pool approval flag —
        // that flag is the *member* gate, not a self-gate (mirrors `tunnel_open`).
        let Some(pool) = self.pool_registry.get_pool_for_connection(connection_id) else {
            self.send_dns_error(
                connection_id,
                data.query_id,
                DnsErrorCode::PolicyDenied,
                "not authenticated",
            );
            return;
        };
        if !pool.is_host(connection_id) && !pool.tunnel_exit_enabled() {
            self.send_dns_error(
                connection_id,
                data.query_id,
                DnsErrorCode::PolicyDenied,
                "pool denies tunnel exit",
            );
            return;
        }

        match dns::resolve_query(&data, self.config.connect_timeout).await {
            Ok(answers) => {
                // Drop answers pointing at addresses the policy would refuse
                // to dial. Otherwise the resolver doubles as an internal
                // address scanner: the stream open fails, but the reply has
                // already told the member what lives behind the relay.
                let answers = self.filter_dns_answers(answers);
                if answers.is_empty() {
                    self.send_dns_error(
                        connection_id,
                        data.query_id,
                        DnsErrorCode::PolicyDenied,
                        "destination denied by policy",
                    );
                    return;
                }
                self.send_dns_response(connection_id, data.query_id, Some(answers), None);
            }
            Err(dns::ResolveError::Timeout) => {
                self.send_dns_error(
                    connection_id,
                    data.query_id,
                    DnsErrorCode::Timeout,
                    "lookup timed out",
                );
            }
            Err(dns::ResolveError::NotFound) => {
                self.send_dns_error(
                    connection_id,
                    data.query_id,
                    DnsErrorCode::NxDomain,
                    "no such host",
                );
            }
            Err(dns::ResolveError::Invalid) => {
                self.send_dns_error(
                    connection_id,
                    data.query_id,
                    DnsErrorCode::ProtocolError,
                    "invalid query",
                );
            }
        }
    }

    /// Dispatch a binary WebSocket frame.
    ///
    /// Called from the main event loop for every binary frame received.
    /// Returns `BinaryDispatch::Reject` if the frame is malformed enough
    /// that the WebSocket should be closed with policy-violation code.
    pub fn handle_binary(&self, connection_id: ConnectionId, payload: &[u8]) -> BinaryDispatch {
        // The connection MUST be authenticated to a pool. Binary frames
        // before authentication are a protocol violation per the brief.
        if self
            .pool_registry
            .get_pool_for_connection(connection_id)
            .is_none()
        {
            return BinaryDispatch::Unauthenticated;
        }

        if payload.is_empty() {
            return BinaryDispatch::Reject;
        }
        match payload[0] {
            // Reserved sentinel.
            0x00 => BinaryDispatch::Reject,
            TUNNEL_DATA_CHANNEL => self.handle_binary_tunnel_data(connection_id, payload),
            TUNNEL_UDP_CHANNEL => self.handle_binary_tunnel_udp(connection_id, payload),
            // 0x03..=0xFF reserved for future channels.
            _ => BinaryDispatch::Reject,
        }
    }

    fn handle_binary_tunnel_data(
        &self,
        connection_id: ConnectionId,
        payload: &[u8],
    ) -> BinaryDispatch {
        if payload.len() < TUNNEL_DATA_HEADER_LEN {
            return BinaryDispatch::Reject;
        }
        let data_len = payload.len() - TUNNEL_DATA_HEADER_LEN;
        if data_len > self.config.max_payload_bytes {
            return BinaryDispatch::Reject;
        }
        let mut sid_buf = [0u8; 4];
        sid_buf.copy_from_slice(&payload[1..5]);
        let stream_id = u32::from_be_bytes(sid_buf);
        // `sequence` (bytes 5..9) is informational from the member; the server
        // does not reorder TCP byte-stream payloads (TCP itself orders).
        let _ = &payload[5..9];

        let key = (connection_id, stream_id);
        let Some(entry) = self.streams.get(&key) else {
            self.send_error(
                connection_id,
                Some(stream_id),
                TunnelErrorCode::ProtocolError,
                "unknown stream_id",
            );
            return BinaryDispatch::Handled;
        };

        let ToDestination::Tcp(upload) = &entry.to_destination else {
            self.send_error(
                connection_id,
                Some(stream_id),
                TunnelErrorCode::ProtocolError,
                "tunnel_data on non-tcp stream",
            );
            return BinaryDispatch::Handled;
        };

        if upload.push(&payload[TUNNEL_DATA_HEADER_LEN..]).is_err() {
            drop(entry);
            self.abort_stream(key);
            self.send_error(
                connection_id,
                Some(stream_id),
                TunnelErrorCode::ProtocolError,
                "more data than the window allows",
            );
        }
        BinaryDispatch::Handled
    }

    fn handle_binary_tunnel_udp(
        &self,
        connection_id: ConnectionId,
        payload: &[u8],
    ) -> BinaryDispatch {
        if payload.len() < TUNNEL_UDP_HEADER_LEN {
            return BinaryDispatch::Reject;
        }
        let data_len = payload.len() - TUNNEL_UDP_HEADER_LEN;
        if data_len > self.config.max_payload_bytes {
            return BinaryDispatch::Reject;
        }
        let mut sid_buf = [0u8; 4];
        sid_buf.copy_from_slice(&payload[1..5]);
        let stream_id = u32::from_be_bytes(sid_buf);

        let key = (connection_id, stream_id);
        let Some(entry) = self.streams.get(&key) else {
            self.send_error(
                connection_id,
                Some(stream_id),
                TunnelErrorCode::ProtocolError,
                "unknown stream_id",
            );
            return BinaryDispatch::Handled;
        };

        let ToDestination::Udp(datagrams) = &entry.to_destination else {
            self.send_error(
                connection_id,
                Some(stream_id),
                TunnelErrorCode::ProtocolError,
                "tunnel_udp on non-udp stream",
            );
            return BinaryDispatch::Handled;
        };

        if data_len == 0 {
            return BinaryDispatch::Handled;
        }

        let datagram = payload[TUNNEL_UDP_HEADER_LEN..].to_vec();
        match datagrams.try_send(datagram) {
            Ok(()) => {}
            Err(mpsc::error::TrySendError::Full(_)) => {
                trace!(
                    connection = %connection_id,
                    stream = stream_id,
                    "udp outbound queue full, dropping datagram"
                );
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {
                self.send_error(
                    connection_id,
                    Some(stream_id),
                    TunnelErrorCode::ProtocolError,
                    "stream closed",
                );
            }
        }
        BinaryDispatch::Handled
    }

    // ------------------------------------------------------------------
    // Lifecycle hooks
    // ------------------------------------------------------------------

    /// Abort all streams owned by `connection_id`. Called on disconnect,
    /// kick, or any other connection-fatal event.
    pub fn abort_connection_streams(&self, connection_id: ConnectionId) {
        // Collect first to avoid holding shard locks while notifying.
        let keys: Vec<(ConnectionId, u32)> = self
            .streams
            .iter()
            .filter(|e| e.key().0 == connection_id)
            .map(|e| *e.key())
            .collect();
        for key in keys {
            self.abort_stream(key);
        }
        self.streams_per_conn.remove(&connection_id);
    }

    /// Abort all streams owned by guests of `pool_id`. Called when the
    /// pool host flips `tunnel_exit_enabled` to `false`. Host-owned streams
    /// remain unaffected (the per-pool flag only gates *member* approval,
    /// the host's own streams are still gated by `tunnel.enabled`).
    pub fn abort_pool_guest_streams(&self, pool_id: PoolId) {
        let keys: Vec<(ConnectionId, u32)> = self
            .streams
            .iter()
            .filter(|e| {
                let v = e.value();
                v.pool_id == pool_id && !v.owned_by_host
            })
            .map(|e| *e.key())
            .collect();
        for key in keys {
            if self.abort_stream(key) {
                // Inform the guest that its stream was forcibly closed.
                self.send_close(key.0, key.1, CloseReason::PolicyDenied);
            }
        }
    }

    // ------------------------------------------------------------------
    // Outbound-frame helpers
    // ------------------------------------------------------------------

    fn send_close(&self, connection_id: ConnectionId, stream_id: u32, reason: CloseReason) {
        let frame = ServerFrame::TunnelClose(TunnelCloseData { stream_id, reason });
        self.send_json(connection_id, &frame);
    }

    fn send_error(
        &self,
        connection_id: ConnectionId,
        stream_id: Option<u32>,
        code: TunnelErrorCode,
        message: &str,
    ) {
        let mut msg = message.to_owned();
        if msg.len() > MAX_ERROR_MESSAGE_LEN {
            msg.truncate(MAX_ERROR_MESSAGE_LEN);
        }
        let frame = ServerFrame::TunnelError(TunnelErrorData {
            stream_id,
            code,
            message: msg,
        });
        self.send_json(connection_id, &frame);
    }

    fn send_dns_response(
        &self,
        connection_id: ConnectionId,
        query_id: u32,
        answers: Option<Vec<DnsAnswer>>,
        error: Option<DnsError>,
    ) {
        let frame = ServerFrame::TunnelDnsResponse(TunnelDnsResponseData {
            query_id,
            answers,
            error,
        });
        self.send_json(connection_id, &frame);
    }

    fn send_dns_error(
        &self,
        connection_id: ConnectionId,
        query_id: u32,
        code: DnsErrorCode,
        message: &str,
    ) {
        self.send_dns_response(
            connection_id,
            query_id,
            None,
            Some(DnsError {
                code,
                message: message.to_owned(),
            }),
        );
    }

    fn send_json(&self, connection_id: ConnectionId, frame: &ServerFrame) {
        let Ok(json) = serde_json::to_string(frame) else {
            return;
        };
        if let Err(e) = self
            .connection_registry
            .send_to(connection_id, OutboundMessage::Text(json))
        {
            debug!(
                connection = %connection_id,
                "tunnel: failed to send control-plane frame: {e}"
            );
        }
    }

    /// Predicate for the destination-address check.
    ///
    /// - If `allowed_destination_cidrs` is non-empty, only addresses in the
    ///   allowlist pass.
    /// - Addresses in `denied_destination_cidrs` are blocked, in every
    ///   spelling that reaches the same host.
    ///
    /// The address is canonicalized first, so the IPv6 spellings of an IPv4
    /// host (`::ffff:10.0.0.1` and friends) are judged as that IPv4 host
    /// rather than sliding past an IPv4-only deny list on a family mismatch.
    pub fn is_address_allowed(&self, addr: std::net::IpAddr) -> bool {
        let addr = cidr::canonicalize(addr);
        if !self.config.allowed_destination_cidrs.is_empty()
            && !self.config.allowed_destination_cidrs.contains(addr)
        {
            return false;
        }
        if self.config.denied_destination_cidrs.contains_any_form(addr) {
            return false;
        }
        true
    }

    /// Keep only the answers whose address passes [`Self::is_address_allowed`].
    ///
    /// An answer whose value does not parse as an IP is dropped: the client
    /// cannot act on it and it is not something the OS resolver should have
    /// produced for an A/AAAA query.
    fn filter_dns_answers(&self, answers: Vec<DnsAnswer>) -> Vec<DnsAnswer> {
        answers
            .into_iter()
            .filter(|answer| {
                answer
                    .value
                    .parse::<std::net::IpAddr>()
                    .is_ok_and(|ip| self.is_address_allowed(ip))
            })
            .collect()
    }

    fn dec_per_conn(&self, connection_id: ConnectionId) {
        if let dashmap::mapref::entry::Entry::Occupied(mut e) =
            self.streams_per_conn.entry(connection_id)
        {
            let v = e.get_mut();
            *v = v.saturating_sub(1);
            if *v == 0 {
                e.remove();
            }
        }
    }
}

/// Result of dispatching a binary frame to the gateway.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BinaryDispatch {
    /// Frame was processed (successfully or with a control-plane error reply).
    Handled,
    /// Frame was malformed enough to warrant rejecting.
    Reject,
    /// Frame arrived on a connection that has not authenticated.
    Unauthenticated,
}

/// Rewrite a resolved destination into the canonical form the policy check
/// and the outbound socket both agree on. See [`cidr::canonicalize`].
fn canonical_socket_addr(addr: std::net::SocketAddr) -> std::net::SocketAddr {
    std::net::SocketAddr::new(cidr::canonicalize(addr.ip()), addr.port())
}

/// Build a binary `TUNNEL_DATA` frame for emission.
///
/// Layout: `[0x01][stream_id BE u32][sequence BE u32][payload...]`.
fn encode_tunnel_data(stream_id: u32, sequence: u32, payload: &[u8]) -> Bytes {
    let mut buf = BytesMut::with_capacity(TUNNEL_DATA_HEADER_LEN + payload.len());
    buf.put_u8(TUNNEL_DATA_CHANNEL);
    buf.put_u32(stream_id);
    buf.put_u32(sequence);
    buf.put_slice(payload);
    buf.freeze()
}

/// Build a binary `TUNNEL_UDP` frame for emission.
///
/// Layout: `[0x02][stream_id BE u32][datagram...]`.
fn encode_tunnel_udp(stream_id: u32, datagram: &[u8]) -> Bytes {
    let mut buf = BytesMut::with_capacity(TUNNEL_UDP_HEADER_LEN + datagram.len());
    buf.put_u8(TUNNEL_UDP_CHANNEL);
    buf.put_u32(stream_id);
    buf.put_slice(datagram);
    buf.freeze()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encode_tunnel_data_layout() {
        let bytes = encode_tunnel_data(0x0102_0304, 0x0506_0708, b"hi");
        assert_eq!(bytes.len(), TUNNEL_DATA_HEADER_LEN + 2);
        assert_eq!(bytes[0], TUNNEL_DATA_CHANNEL);
        assert_eq!(&bytes[1..5], &[0x01, 0x02, 0x03, 0x04]);
        assert_eq!(&bytes[5..9], &[0x05, 0x06, 0x07, 0x08]);
        assert_eq!(&bytes[9..], b"hi");
    }

    #[test]
    fn encode_tunnel_udp_layout() {
        let bytes = encode_tunnel_udp(0xDEAD_BEEF, b"abc");
        assert_eq!(bytes.len(), TUNNEL_UDP_HEADER_LEN + 3);
        assert_eq!(bytes[0], TUNNEL_UDP_CHANNEL);
        assert_eq!(&bytes[1..5], &[0xDE, 0xAD, 0xBE, 0xEF]);
        assert_eq!(&bytes[5..], b"abc");
    }

    #[test]
    fn binary_dispatch_rejects_short_and_reserved() {
        // Empty
        assert_eq!(short_dispatch(&[]), BinaryDispatch::Reject);
        // Reserved sentinel
        assert_eq!(short_dispatch(&[0x00]), BinaryDispatch::Reject);
        // Reserved high range
        assert_eq!(short_dispatch(&[0x80, 0, 0, 0, 0]), BinaryDispatch::Reject);
        // TUNNEL_DATA too short
        assert_eq!(
            short_dispatch(&[TUNNEL_DATA_CHANNEL, 0, 0, 0, 0]),
            BinaryDispatch::Reject
        );
        // TUNNEL_UDP too short
        assert_eq!(
            short_dispatch(&[TUNNEL_UDP_CHANNEL, 0, 0]),
            BinaryDispatch::Reject
        );
    }

    /// Helper that exercises only the framing-level rejection (no streams
    /// inserted). Authentication is bypassed by using a gateway whose
    /// pool registry contains a fake mapping for connection 1.
    fn short_dispatch(bytes: &[u8]) -> BinaryDispatch {
        use std::sync::Arc;
        let pool_registry = Arc::new(PoolRegistry::new(8));
        let connection_registry = Arc::new(ConnectionRegistry::new(8));
        // Authenticate connection 1 to a fake pool so the framing path is
        // exercised rather than the auth gate.
        let pool_id = PoolId(uuid::Uuid::nil());
        let _ = pool_registry.create_pool(
            pool_id,
            "t".into(),
            ConnectionId(1),
            stealthos_core::types::PeerId("h".into()),
            [0u8; 32],
            "h".into(),
            4,
        );
        let cfg = TunnelConfig {
            enabled: true,
            max_streams_per_connection: 64,
            max_streams_global: 4096,
            connect_timeout: std::time::Duration::from_secs(1),
            idle_stream_timeout: std::time::Duration::from_secs(1),
            max_payload_bytes: 32_768,
            initial_receive_window: 65_536,
            window_update_threshold: 16_384,
            denied_destination_ports: vec![],
            allowed_destination_cidrs: cidr::CidrSet::default(),
            denied_destination_cidrs: cidr::CidrSet::default(),
        };
        let gw = TunnelGateway::new(cfg, connection_registry, pool_registry);
        gw.handle_binary(ConnectionId(1), bytes)
    }

    // ── Harness-based gateway tests ──────────────────────────────────

    use std::net::SocketAddr;
    use stealthos_core::pool::PoolPeer;
    use stealthos_core::types::PeerId;
    use stealthos_transport::ConnectionHandle;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::sync::mpsc;
    use tokio::time::{Duration as TokioDuration, Instant as TokioInstant};

    /// Small wrapper holding the gateway, registries, and the receivers
    /// for two connections (host + guest). Tests drain the receivers to
    /// inspect frames the gateway enqueued.
    struct GwHarness {
        gateway: Arc<TunnelGateway>,
        pool_registry: Arc<PoolRegistry>,
        pool_id: PoolId,
        host_conn: ConnectionId,
        guest_conn: ConnectionId,
        host_rx: mpsc::Receiver<OutboundMessage>,
        guest_rx: mpsc::Receiver<OutboundMessage>,
    }

    /// Permissive baseline config: every gate the tests care about is opened
    /// so each test can close exactly the one it exercises.
    fn base_config() -> TunnelConfig {
        TunnelConfig {
            enabled: true,
            max_streams_per_connection: 64,
            max_streams_global: 4096,
            connect_timeout: TokioDuration::from_secs(2),
            idle_stream_timeout: TokioDuration::from_secs(60),
            max_payload_bytes: 32_768,
            initial_receive_window: 65_536,
            window_update_threshold: 16_384,
            denied_destination_ports: vec![25],
            allowed_destination_cidrs: cidr::CidrSet::default(),
            denied_destination_cidrs: cidr::CidrSet::default(),
        }
    }

    fn build_gw(custom_config: impl FnOnce(&mut TunnelConfig)) -> GwHarness {
        let pool_registry = Arc::new(PoolRegistry::new(8));
        let connection_registry = Arc::new(ConnectionRegistry::new(16));

        let host_conn = ConnectionId(1);
        let guest_conn = ConnectionId(2);
        let (host_tx, host_rx) = mpsc::channel(64);
        let (guest_tx, guest_rx) = mpsc::channel(64);
        connection_registry
            .register(ConnectionHandle {
                connection_id: host_conn,
                remote_addr: SocketAddr::from(([127, 0, 0, 1], 0)).into(),
                bulk_tx: host_tx.clone(),
                outbound_tx: host_tx,
                queued_bytes: Arc::default(),
                connected_at: TokioInstant::now(),
            })
            .expect("register host");
        connection_registry
            .register(ConnectionHandle {
                connection_id: guest_conn,
                remote_addr: SocketAddr::from(([127, 0, 0, 1], 0)).into(),
                bulk_tx: guest_tx.clone(),
                outbound_tx: guest_tx,
                queued_bytes: Arc::default(),
                connected_at: TokioInstant::now(),
            })
            .expect("register guest");

        let pool_id = PoolId(uuid::Uuid::now_v7());
        let pool = pool_registry
            .create_pool(
                pool_id,
                "test".into(),
                host_conn,
                PeerId("host".into()),
                [0u8; 32],
                "host".into(),
                8,
            )
            .expect("create_pool");
        pool.add_peer(PoolPeer {
            peer_id: PeerId("guest".into()),
            connection_id: guest_conn,
            display_name: "guest".into(),
            public_key: [0u8; 32],
            connected_at: TokioInstant::now(),
            last_activity: TokioInstant::now(),
        })
        .expect("add_peer");
        pool_registry.register_connection(guest_conn, pool_id, PeerId("guest".into()));
        // Default to per-pool tunnel approval ON.
        pool.set_tunnel_exit_enabled(true);

        let mut cfg = base_config();
        custom_config(&mut cfg);
        let gateway = Arc::new(TunnelGateway::new(
            cfg,
            connection_registry,
            Arc::clone(&pool_registry),
        ));
        GwHarness {
            gateway,
            pool_registry,
            pool_id,
            host_conn,
            guest_conn,
            host_rx,
            guest_rx,
        }
    }

    fn drain(rx: &mut mpsc::Receiver<OutboundMessage>) -> Vec<ServerFrame> {
        let mut out = Vec::new();
        while let Ok(msg) = rx.try_recv() {
            if let OutboundMessage::Text(t) = msg
                && let Ok(f) = serde_json::from_str::<ServerFrame>(&t)
            {
                out.push(f);
            }
        }
        out
    }

    /// For answers that come from the stream's own task.
    async fn wait_for_close(
        rx: &mut mpsc::Receiver<OutboundMessage>,
        stream_id: u32,
    ) -> CloseReason {
        let deadline = TokioInstant::now() + TokioDuration::from_secs(5);
        while let Ok(Some(message)) = tokio::time::timeout_at(deadline, rx.recv()).await {
            if let OutboundMessage::Text(text) = message
                && let Ok(ServerFrame::TunnelClose(d)) = serde_json::from_str(&text)
                && d.stream_id == stream_id
            {
                return d.reason;
            }
        }
        panic!("no tunnel_close for stream {stream_id}");
    }

    fn expect_close(frames: &[ServerFrame], stream_id: u32) -> CloseReason {
        for f in frames {
            if let ServerFrame::TunnelClose(d) = f
                && d.stream_id == stream_id
            {
                return d.reason;
            }
        }
        panic!("no tunnel_close for stream {stream_id} in {frames:?}");
    }

    #[tokio::test]
    async fn tunnel_open_rejected_when_server_disabled() {
        let mut h = build_gw(|c| c.enabled = false);
        let data = TunnelOpenData {
            stream_id: 1,
            destination: TunnelDestination::Ipv4 {
                address: "127.0.0.1".into(),
                port: 9999,
            },
            network: TunnelNetwork::Tcp,
            initial_window: 4096,
        };
        h.gateway.handle_open(h.guest_conn, data);
        let frames = drain(&mut h.guest_rx);
        let reason = expect_close(&frames, 1);
        assert_eq!(reason, CloseReason::PolicyDenied);
        assert_eq!(h.gateway.open_stream_count(), 0);
        let _ = h.pool_registry; // keep alive
    }

    #[tokio::test]
    async fn tunnel_open_rejected_when_pool_flag_off() {
        let mut h = build_gw(|_| {});
        // Flip the per-pool flag off after the harness built it.
        let pool = h.pool_registry.get_pool(h.pool_id).unwrap();
        pool.set_tunnel_exit_enabled(false);

        let data = TunnelOpenData {
            stream_id: 5,
            destination: TunnelDestination::Ipv4 {
                address: "127.0.0.1".into(),
                port: 9999,
            },
            network: TunnelNetwork::Tcp,
            initial_window: 4096,
        };
        h.gateway.handle_open(h.guest_conn, data);
        let frames = drain(&mut h.guest_rx);
        assert_eq!(expect_close(&frames, 5), CloseReason::PolicyDenied);
    }

    #[tokio::test]
    async fn tunnel_open_rejected_when_unauthenticated() {
        let h = build_gw(|_| {});
        // Connection 99 is not registered to any pool.
        let unauth = ConnectionId(99);
        // Register a connection-handle for connection 99 so the gateway
        // can deliver the rejection. Reuse the guest channel.
        let (tx, mut rx) = mpsc::channel(8);
        h.gateway
            .connection_registry
            .register(ConnectionHandle {
                connection_id: unauth,
                remote_addr: SocketAddr::from(([127, 0, 0, 1], 0)).into(),
                bulk_tx: tx.clone(),
                outbound_tx: tx,
                queued_bytes: Arc::default(),
                connected_at: TokioInstant::now(),
            })
            .unwrap();

        let data = TunnelOpenData {
            stream_id: 7,
            destination: TunnelDestination::Ipv4 {
                address: "127.0.0.1".into(),
                port: 80,
            },
            network: TunnelNetwork::Tcp,
            initial_window: 4096,
        };
        h.gateway.handle_open(unauth, data);
        let frames = drain(&mut rx);
        assert_eq!(expect_close(&frames, 7), CloseReason::PolicyDenied);
    }

    #[tokio::test]
    async fn tunnel_open_rejected_for_denied_cidr() {
        let mut h = build_gw(|c| {
            let mut warns = Vec::new();
            c.denied_destination_cidrs =
                cidr::CidrSet::from_strings(&["192.168.0.0/16".to_owned()], &mut warns);
        });
        let data = TunnelOpenData {
            stream_id: 11,
            destination: TunnelDestination::Ipv4 {
                address: "192.168.1.1".into(),
                port: 80,
            },
            network: TunnelNetwork::Tcp,
            initial_window: 1024,
        };
        h.gateway.handle_open(h.guest_conn, data);
        assert_eq!(
            wait_for_close(&mut h.guest_rx, 11).await,
            CloseReason::PolicyDenied
        );
    }

    /// Regression test: an IPv4 deny entry must also stop the IPv6 spellings
    /// of the same host. Before the fix the CIDR check compared within an
    /// address family, so an authenticated member reached any internal host
    /// by asking for `::ffff:<internal v4>` instead of the v4 literal.
    #[tokio::test]
    async fn tunnel_open_rejected_for_ipv4_mapped_ipv6_of_denied_cidr() {
        let spellings = [
            "::ffff:192.168.1.1",     // IPv4-mapped
            "::ffff:169.254.169.254", // cloud metadata, via mapped form
            "::192.168.1.1",          // IPv4-compatible (deprecated)
            "2002:c0a8:0101::",       // 6to4
            "64:ff9b::192.168.1.1",   // NAT64 well-known prefix
        ];
        for (i, address) in spellings.iter().enumerate() {
            let mut h = build_gw(|c| {
                let mut warns = Vec::new();
                c.denied_destination_cidrs = cidr::CidrSet::from_strings(
                    &["192.168.0.0/16".to_owned(), "169.254.0.0/16".to_owned()],
                    &mut warns,
                );
            });
            let stream_id = 900 + u32::try_from(i).unwrap();
            let data = TunnelOpenData {
                stream_id,
                destination: TunnelDestination::Ipv6 {
                    address: (*address).into(),
                    port: 80,
                },
                network: TunnelNetwork::Tcp,
                initial_window: 1024,
            };
            h.gateway.handle_open(h.guest_conn, data);
            assert_eq!(
                wait_for_close(&mut h.guest_rx, stream_id).await,
                CloseReason::PolicyDenied,
                "{address} must be denied"
            );
        }
    }

    /// The mirror of the above: an allowlist must not be widened by an
    /// alternate spelling, and the mapped form of an allowed host still works.
    #[tokio::test]
    async fn allowlist_judges_the_canonical_address() {
        let make = || {
            build_gw(|c| {
                let mut warns = Vec::new();
                c.allowed_destination_cidrs =
                    cidr::CidrSet::from_strings(&["203.0.113.0/24".to_owned()], &mut warns);
                c.denied_destination_cidrs = cidr::CidrSet::default();
            })
        };

        // 6to4 wrapping an allowed IPv4 is a different host (a relay): denied.
        let mut h = make();
        h.gateway.handle_open(
            h.guest_conn,
            TunnelOpenData {
                stream_id: 921,
                destination: TunnelDestination::Ipv6 {
                    address: "2002:cb00:7101::".into(),
                    port: 80,
                },
                network: TunnelNetwork::Tcp,
                initial_window: 1024,
            },
        );
        assert_eq!(
            wait_for_close(&mut h.guest_rx, 921).await,
            CloseReason::PolicyDenied
        );

        // An address outside the allowlist is denied in either spelling.
        let mut h = make();
        h.gateway.handle_open(
            h.guest_conn,
            TunnelOpenData {
                stream_id: 922,
                destination: TunnelDestination::Ipv6 {
                    address: "::ffff:198.51.100.7".into(),
                    port: 80,
                },
                network: TunnelNetwork::Tcp,
                initial_window: 1024,
            },
        );
        assert_eq!(
            wait_for_close(&mut h.guest_rx, 922).await,
            CloseReason::PolicyDenied
        );
    }

    /// `is_address_allowed` is the shared predicate; check it directly for the
    /// spellings the open-path tests exercise end to end.
    #[test]
    fn is_address_allowed_canonicalizes_before_matching() {
        let mut warns = Vec::new();
        let cfg = TunnelConfig {
            denied_destination_cidrs: cidr::CidrSet::from_strings(
                &["10.0.0.0/8".to_owned()],
                &mut warns,
            ),
            ..base_config()
        };
        let gw = TunnelGateway::new(
            cfg,
            Arc::new(ConnectionRegistry::new(8)),
            Arc::new(PoolRegistry::new(4)),
        );
        assert!(!gw.is_address_allowed("10.0.0.1".parse().unwrap()));
        assert!(!gw.is_address_allowed("::ffff:10.0.0.1".parse().unwrap()));
        assert!(gw.is_address_allowed("203.0.113.1".parse().unwrap()));
        assert!(gw.is_address_allowed("::ffff:203.0.113.1".parse().unwrap()));
        assert!(gw.is_address_allowed("2001:db8::1".parse().unwrap()));
    }

    #[tokio::test]
    async fn tunnel_open_rejected_for_denied_port() {
        let mut h = build_gw(|c| c.denied_destination_ports = vec![25, 587]);
        let data = TunnelOpenData {
            stream_id: 13,
            destination: TunnelDestination::Ipv4 {
                address: "1.2.3.4".into(),
                port: 25,
            },
            network: TunnelNetwork::Tcp,
            initial_window: 1024,
        };
        h.gateway.handle_open(h.guest_conn, data);
        let frames = drain(&mut h.guest_rx);
        assert_eq!(expect_close(&frames, 13), CloseReason::PolicyDenied);
    }

    #[tokio::test]
    async fn tunnel_open_rejected_when_per_connection_limit_reached() {
        // Spawn a local TCP echo so the streams actually open.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        // Drop the listener so connect attempts fail-fast, but the open
        // path is what we want to exercise — the limit check is BEFORE
        // resolution. To make resolution succeed we keep the listener alive
        // by accepting all connections in a background task.
        tokio::spawn(async move {
            loop {
                let _ = listener.accept().await;
            }
        });

        let mut h = build_gw(|c| {
            c.max_streams_per_connection = 2;
        });
        // Open 2 streams successfully.
        for sid in 0..2 {
            let data = TunnelOpenData {
                stream_id: sid,
                destination: TunnelDestination::Ipv4 {
                    address: "127.0.0.1".into(),
                    port,
                },
                network: TunnelNetwork::Tcp,
                initial_window: 4096,
            };
            h.gateway.handle_open(h.guest_conn, data);
        }
        // The 3rd should hit the per-connection cap.
        let data = TunnelOpenData {
            stream_id: 99,
            destination: TunnelDestination::Ipv4 {
                address: "127.0.0.1".into(),
                port,
            },
            network: TunnelNetwork::Tcp,
            initial_window: 4096,
        };
        h.gateway.handle_open(h.guest_conn, data);
        let frames = drain(&mut h.guest_rx);
        // Look for the resource_exhausted error and the stream_limit close.
        let saw_err = frames.iter().any(|f| {
            matches!(
                f,
                ServerFrame::TunnelError(d)
                    if matches!(d.code, TunnelErrorCode::ResourceExhausted)
                        && d.stream_id == Some(99)
            )
        });
        assert!(saw_err, "expected ResourceExhausted error, got {frames:?}");
        let saw_close = frames.iter().any(|f| {
            matches!(
                f,
                ServerFrame::TunnelClose(d)
                    if d.stream_id == 99 && d.reason == CloseReason::StreamLimit
            )
        });
        assert!(saw_close, "expected StreamLimit close, got {frames:?}");

        // Cleanup
        h.gateway.abort_connection_streams(h.guest_conn);
    }

    #[tokio::test]
    async fn tunnel_open_rejected_when_global_limit_reached() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let _ = listener.accept().await;
            }
        });

        let mut h = build_gw(|c| {
            c.max_streams_global = 1;
        });
        // First open succeeds.
        let data = TunnelOpenData {
            stream_id: 1,
            destination: TunnelDestination::Ipv4 {
                address: "127.0.0.1".into(),
                port,
            },
            network: TunnelNetwork::Tcp,
            initial_window: 4096,
        };
        h.gateway.handle_open(h.guest_conn, data);
        // Second open is rejected.
        let data = TunnelOpenData {
            stream_id: 2,
            destination: TunnelDestination::Ipv4 {
                address: "127.0.0.1".into(),
                port,
            },
            network: TunnelNetwork::Tcp,
            initial_window: 4096,
        };
        h.gateway.handle_open(h.guest_conn, data);
        let frames = drain(&mut h.guest_rx);
        let saw = frames.iter().any(|f| {
            matches!(
                f,
                ServerFrame::TunnelError(d)
                    if matches!(d.code, TunnelErrorCode::ResourceExhausted)
                        && d.stream_id == Some(2)
            )
        });
        assert!(saw, "expected resource_exhausted on stream 2: {frames:?}");

        h.gateway.abort_connection_streams(h.guest_conn);
    }

    #[tokio::test]
    async fn tcp_round_trip_through_gateway() {
        // Spawn a local echo server.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    return;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    loop {
                        let n = match sock.read(&mut buf).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => n,
                        };
                        if sock.write_all(&buf[..n]).await.is_err() {
                            return;
                        }
                    }
                });
            }
        });

        // Build a gateway with no deny list (CIDR cleared by default in the
        // harness; explicitly clear the SMTP port deny too in case 25 is in
        // use somewhere).
        let mut h = build_gw(|c| {
            c.denied_destination_ports = vec![];
            c.idle_stream_timeout = TokioDuration::from_secs(5);
        });

        let data = TunnelOpenData {
            stream_id: 42,
            destination: TunnelDestination::Ipv4 {
                address: "127.0.0.1".into(),
                port,
            },
            network: TunnelNetwork::Tcp,
            initial_window: 1_000_000, // big enough to receive the echo
        };
        h.gateway.handle_open(h.guest_conn, data);

        // Push a chunk of data into the stream via a binary tunnel_data frame.
        let chunk: Vec<u8> = (0..8_000u32).map(|i| (i & 0xFF) as u8).collect();
        let mut frame = Vec::with_capacity(TUNNEL_DATA_HEADER_LEN + chunk.len());
        frame.push(TUNNEL_DATA_CHANNEL);
        frame.extend_from_slice(&42u32.to_be_bytes());
        frame.extend_from_slice(&0u32.to_be_bytes());
        frame.extend_from_slice(&chunk);
        let dispatch = h.gateway.handle_binary(h.guest_conn, &frame);
        assert_eq!(dispatch, BinaryDispatch::Handled);

        // Wait for echoed bytes to come back as binary frames. Drain the
        // guest_rx looking for at least `chunk.len()` bytes of payload.
        let mut received: Vec<u8> = Vec::new();
        let deadline = TokioInstant::now() + TokioDuration::from_secs(5);
        while received.len() < chunk.len() && TokioInstant::now() < deadline {
            tokio::select! {
                () = tokio::time::sleep(TokioDuration::from_millis(50)) => {}
                msg = h.guest_rx.recv() => {
                    let Some(msg) = msg else { break };
                    if let OutboundMessage::Binary(b) = msg
                        && !b.is_empty() && b[0] == TUNNEL_DATA_CHANNEL && b.len() >= TUNNEL_DATA_HEADER_LEN
                    {
                        received.extend_from_slice(&b[TUNNEL_DATA_HEADER_LEN..]);
                    }
                }
            }
        }
        assert!(
            received.len() >= chunk.len(),
            "did not receive echo: got {} bytes",
            received.len()
        );
        assert_eq!(&received[..chunk.len()], chunk.as_slice());

        // Tear down the stream.
        h.gateway.handle_close(
            h.guest_conn,
            &TunnelCloseData {
                stream_id: 42,
                reason: CloseReason::PeerClosed,
            },
        );
    }

    #[tokio::test]
    async fn binary_frame_unauthenticated_is_signaled() {
        let h = build_gw(|_| {});
        // Connection 99 has not authenticated to any pool.
        let dispatch = h.gateway.handle_binary(
            ConnectionId(99),
            &[TUNNEL_DATA_CHANNEL, 0, 0, 0, 1, 0, 0, 0, 0, b'x'],
        );
        assert_eq!(dispatch, BinaryDispatch::Unauthenticated);
        let _ = h; // keep harness alive
    }

    #[tokio::test]
    async fn unknown_stream_id_emits_protocol_error() {
        let mut h = build_gw(|_| {});
        // Authenticated connection sends data for a stream that doesn't exist.
        let frame: Vec<u8> = [
            TUNNEL_DATA_CHANNEL,
            0,
            0,
            0,
            7, // stream_id = 7 (unopened)
            0,
            0,
            0,
            0, // sequence = 0
            b'h',
            b'i',
        ]
        .to_vec();
        let dispatch = h.gateway.handle_binary(h.guest_conn, &frame);
        assert_eq!(dispatch, BinaryDispatch::Handled);
        let frames = drain(&mut h.guest_rx);
        let saw = frames.iter().any(|f| {
            matches!(
                f,
                ServerFrame::TunnelError(d)
                    if matches!(d.code, TunnelErrorCode::ProtocolError)
                        && d.stream_id == Some(7)
            )
        });
        assert!(saw, "expected protocol_error: {frames:?}");
    }

    #[tokio::test]
    async fn connection_disconnect_cleans_streams() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let _ = listener.accept().await;
            }
        });
        let mut h = build_gw(|c| c.idle_stream_timeout = TokioDuration::from_secs(60));

        for sid in 0..3u32 {
            let data = TunnelOpenData {
                stream_id: sid,
                destination: TunnelDestination::Ipv4 {
                    address: "127.0.0.1".into(),
                    port,
                },
                network: TunnelNetwork::Tcp,
                initial_window: 4096,
            };
            h.gateway.handle_open(h.guest_conn, data);
        }
        // Allow the spawn to register entries.
        tokio::time::sleep(TokioDuration::from_millis(50)).await;
        assert_eq!(h.gateway.open_stream_count(), 3);

        h.gateway.abort_connection_streams(h.guest_conn);
        // Allow tasks to complete cleanup.
        tokio::time::sleep(TokioDuration::from_millis(100)).await;
        assert_eq!(h.gateway.open_stream_count(), 0);
        let _ = drain(&mut h.guest_rx);
    }

    #[tokio::test]
    async fn pool_flag_flip_aborts_guest_streams_only() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let _ = listener.accept().await;
            }
        });
        let mut h = build_gw(|c| c.idle_stream_timeout = TokioDuration::from_secs(60));

        // Open one host-owned and one guest-owned stream.
        h.gateway.handle_open(
            h.host_conn,
            TunnelOpenData {
                stream_id: 1,
                destination: TunnelDestination::Ipv4 {
                    address: "127.0.0.1".into(),
                    port,
                },
                network: TunnelNetwork::Tcp,
                initial_window: 4096,
            },
        );
        h.gateway.handle_open(
            h.guest_conn,
            TunnelOpenData {
                stream_id: 2,
                destination: TunnelDestination::Ipv4 {
                    address: "127.0.0.1".into(),
                    port,
                },
                network: TunnelNetwork::Tcp,
                initial_window: 4096,
            },
        );
        tokio::time::sleep(TokioDuration::from_millis(50)).await;
        assert_eq!(h.gateway.open_stream_count(), 2);

        // Pool host revokes member approval — only the guest stream is torn down.
        h.gateway.abort_pool_guest_streams(h.pool_id);
        tokio::time::sleep(TokioDuration::from_millis(100)).await;
        assert_eq!(h.gateway.open_stream_count(), 1);

        // Drain & cleanup.
        h.gateway.abort_connection_streams(h.host_conn);
        let _ = drain(&mut h.host_rx);
        let _ = drain(&mut h.guest_rx);
    }

    #[tokio::test]
    async fn guest_tunnel_stream_survives_host_disconnect() {
        // The host's WebSocket dropping must NOT tear down a guest's
        // authenticated tunnel stream. We open a guest-owned TCP stream
        // through the gateway, simulate the host's disconnect by
        // calling `abort_connection_streams(host_conn)` and flipping the
        // pool's host-online state to offline, then push more bytes from
        // the guest and verify the stream still echoes them back.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    return;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    loop {
                        let n = match sock.read(&mut buf).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => n,
                        };
                        if sock.write_all(&buf[..n]).await.is_err() {
                            return;
                        }
                    }
                });
            }
        });

        let mut h = build_gw(|c| {
            c.denied_destination_ports = vec![];
            c.idle_stream_timeout = TokioDuration::from_secs(5);
        });

        // Open a guest-owned stream.
        let stream_id: u32 = 77;
        h.gateway.handle_open(
            h.guest_conn,
            TunnelOpenData {
                stream_id,
                destination: TunnelDestination::Ipv4 {
                    address: "127.0.0.1".into(),
                    port,
                },
                network: TunnelNetwork::Tcp,
                initial_window: 1_000_000,
            },
        );
        tokio::time::sleep(TokioDuration::from_millis(50)).await;
        assert_eq!(h.gateway.open_stream_count(), 1);

        // Simulate host disconnect: the production handler invokes
        // `abort_connection_streams(host_conn)` and then
        // `pool.mark_host_offline()`. Reproduce both.
        h.gateway.abort_connection_streams(h.host_conn);
        let pool = h
            .pool_registry
            .get_pool(h.pool_id)
            .expect("pool still exists");
        pool.mark_host_offline();
        tokio::time::sleep(TokioDuration::from_millis(50)).await;

        // Guest stream still alive.
        assert_eq!(
            h.gateway.open_stream_count(),
            1,
            "guest stream must survive host disconnect"
        );

        // Push bytes from the guest after the host is offline.
        let chunk: Vec<u8> = (0..256u32).map(|i| (i & 0xFF) as u8).collect();
        let mut frame = Vec::with_capacity(TUNNEL_DATA_HEADER_LEN + chunk.len());
        frame.push(TUNNEL_DATA_CHANNEL);
        frame.extend_from_slice(&stream_id.to_be_bytes());
        frame.extend_from_slice(&0u32.to_be_bytes());
        frame.extend_from_slice(&chunk);
        let dispatch = h.gateway.handle_binary(h.guest_conn, &frame);
        assert_eq!(dispatch, BinaryDispatch::Handled);

        // Echo must come back as binary frames.
        let mut received: Vec<u8> = Vec::new();
        let deadline = TokioInstant::now() + TokioDuration::from_secs(3);
        while received.len() < chunk.len() && TokioInstant::now() < deadline {
            tokio::select! {
                () = tokio::time::sleep(TokioDuration::from_millis(50)) => {}
                msg = h.guest_rx.recv() => {
                    let Some(msg) = msg else { break };
                    if let OutboundMessage::Binary(b) = msg
                        && !b.is_empty() && b[0] == TUNNEL_DATA_CHANNEL && b.len() >= TUNNEL_DATA_HEADER_LEN
                    {
                        received.extend_from_slice(&b[TUNNEL_DATA_HEADER_LEN..]);
                    }
                }
            }
        }
        assert!(
            received.len() >= chunk.len(),
            "guest tunnel should still echo after host went offline; got {} bytes",
            received.len()
        );

        // Crucially: NO `policy_denied` was emitted on the guest's pipe.
        let frames = drain(&mut h.guest_rx);
        let policy_denied = frames.iter().any(|f| {
            matches!(
                f,
                ServerFrame::TunnelClose(d) if matches!(d.reason, CloseReason::PolicyDenied)
            )
        });
        assert!(
            !policy_denied,
            "guest must not see a policy_denied close after host disconnect"
        );

        // Cleanup.
        h.gateway.handle_close(
            h.guest_conn,
            &TunnelCloseData {
                stream_id,
                reason: CloseReason::PeerClosed,
            },
        );
    }

    /// A stream to a server on this machine, and the server's end of it.
    async fn open_to_local_server(h: &GwHarness, window: u32) -> tokio::net::TcpStream {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        h.gateway.handle_open(
            h.guest_conn,
            TunnelOpenData {
                stream_id: 7,
                destination: TunnelDestination::Ipv4 {
                    address: "127.0.0.1".into(),
                    port,
                },
                network: TunnelNetwork::Tcp,
                initial_window: window,
            },
        );
        listener.accept().await.unwrap().0
    }

    fn close(h: &GwHarness, reason: CloseReason) {
        let data = TunnelCloseData {
            stream_id: 7,
            reason,
        };
        h.gateway.handle_close(h.guest_conn, &data);
    }

    fn numbered(length: usize) -> Vec<u8> {
        (0..=250_u8)
            .flat_map(|byte| [byte; 7])
            .cycle()
            .take(length)
            .collect()
    }

    #[tokio::test]
    async fn a_destination_that_reads_slowly_gets_the_whole_upload() {
        // What a relay uses unless told otherwise.
        let mut h = build_gw(|c| {
            c.initial_receive_window = 262_144;
            c.window_update_threshold = 65_536;
        });
        let mut server = open_to_local_server(&h, 1024).await;
        let sent = numbered(2 * 1024 * 1024);
        let expected = sent.clone();
        let reader = tokio::spawn(async move {
            let mut received = Vec::new();
            let mut buffer = vec![0; 20_000];
            while received.len() < expected.len() {
                tokio::time::sleep(TokioDuration::from_millis(2)).await;
                let n = server.read(&mut buffer).await.unwrap();
                assert_ne!(n, 0, "ended after {} bytes", received.len());
                received.extend_from_slice(&buffer[..n]);
            }
            assert!(received == expected, "the upload arrived damaged");
        });

        // Like the app: small pieces, as many as the credit allows.
        let mut credit = 0;
        for (sequence, piece) in (0..).zip(sent.chunks(4096)) {
            while credit < piece.len() {
                let Some(OutboundMessage::Text(text)) = h.guest_rx.recv().await else {
                    panic!("only credit comes back");
                };
                match serde_json::from_str(&text).unwrap() {
                    ServerFrame::TunnelWindowUpdate(d) => credit += d.additional_credit as usize,
                    other => panic!("unexpected: {other:?}"),
                }
            }
            credit -= piece.len();
            h.gateway
                .handle_binary(h.guest_conn, &encode_tunnel_data(7, sequence, piece));
        }
        tokio::time::timeout(TokioDuration::from_secs(20), reader)
            .await
            .expect("the upload never completes")
            .unwrap();
    }

    #[tokio::test]
    async fn a_member_that_reads_slowly_gets_the_whole_download() {
        let mut h = build_gw(|c| c.max_payload_bytes = 512);
        let server = open_to_local_server(&h, 10_000_000).await;
        let sent = numbered(400_000);
        let expected = sent.clone();
        tokio::spawn(async move {
            let mut server = server;
            server.write_all(&sent).await.unwrap();
        });

        // Long enough for more pieces than the member's queue takes.
        tokio::time::sleep(TokioDuration::from_millis(200)).await;
        let mut received = Vec::new();
        let mut next_sequence = 0;
        let reason = loop {
            let message = tokio::time::timeout(TokioDuration::from_secs(10), h.guest_rx.recv())
                .await
                .expect("the download never ends")
                .unwrap();
            match message {
                OutboundMessage::Binary(b) => {
                    assert_eq!(b[5..9], u32::to_be_bytes(next_sequence));
                    next_sequence += 1;
                    received.extend_from_slice(&b[TUNNEL_DATA_HEADER_LEN..]);
                }
                OutboundMessage::Text(text) => {
                    if let ServerFrame::TunnelClose(d) = serde_json::from_str(&text).unwrap() {
                        break d.reason;
                    }
                }
                other => panic!("unexpected: {other:?}"),
            }
        };
        assert_eq!(received.len(), expected.len());
        assert!(received == expected, "the download arrived damaged");
        assert_eq!(reason, CloseReason::PeerClosed);
        assert!(h.gateway.streams.is_empty());
        assert_eq!(h.gateway.open_streams.load(Ordering::Acquire), 0);
    }

    #[tokio::test]
    async fn what_a_member_sent_before_closing_still_arrives() {
        let h = build_gw(|_| {});
        let mut server = open_to_local_server(&h, 1024).await;
        let sent = numbered(300_000);
        for (sequence, piece) in (0..).zip(sent.chunks(30_000)) {
            h.gateway
                .handle_binary(h.guest_conn, &encode_tunnel_data(7, sequence, piece));
        }
        close(&h, CloseReason::PeerClosed);

        let mut received = Vec::new();
        server.read_to_end(&mut received).await.unwrap();
        assert_eq!(received.len(), sent.len());
        assert!(received == sent, "the upload arrived damaged");
    }

    #[tokio::test]
    async fn a_stream_whose_destination_takes_nothing_can_be_ended() {
        let mut h = build_gw(|c| c.initial_receive_window = 16 * 1024 * 1024);
        let _server = open_to_local_server(&h, 1024).await;
        // More than the system's own buffers take: the write waits.
        for sequence in 0..400 {
            h.gateway.handle_binary(
                h.guest_conn,
                &encode_tunnel_data(7, sequence, &vec![0; 32_768]),
            );
            tokio::task::yield_now().await;
        }
        tokio::time::sleep(TokioDuration::from_millis(100)).await;
        close(&h, CloseReason::Aborted);
        assert!(h.gateway.streams.is_empty());

        let deadline = TokioInstant::now() + TokioDuration::from_secs(5);
        loop {
            let message = tokio::time::timeout_at(deadline, h.guest_rx.recv())
                .await
                .expect("the stream still runs");
            if let Some(OutboundMessage::Text(text)) = message
                && let ServerFrame::TunnelClose(d) = serde_json::from_str(&text).unwrap()
            {
                assert_eq!(d.reason, CloseReason::Aborted);
                break;
            }
        }
    }

    #[tokio::test]
    async fn a_member_that_sends_more_than_its_credit_loses_the_stream() {
        let mut h = build_gw(|_| {});
        let _server = open_to_local_server(&h, 1024).await;
        for sequence in 0..400 {
            h.gateway.handle_binary(
                h.guest_conn,
                &encode_tunnel_data(7, sequence, &vec![0; 32_768]),
            );
        }
        assert!(h.gateway.streams.is_empty());
        let frames = drain(&mut h.guest_rx);
        assert!(frames.iter().any(|f| matches!(
            f,
            ServerFrame::TunnelError(d) if d.code == TunnelErrorCode::ProtocolError
        )));
    }

    #[tokio::test]
    async fn window_update_ratchet_throttles_destination_reads() {
        // Spawn an echo that will respond with 200 KiB. Initial member
        // credit is 8 KiB so the gateway must stop reading from the
        // destination once the credit is exhausted, and only resume after
        // a window_update.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    return;
                };
                tokio::spawn(async move {
                    // Consume any inbound data so the OS write buffer doesn't
                    // backpressure us, then send 200 KiB unsolicited.
                    let payload: Vec<u8> = (0..200 * 1024_u32).map(|i| (i & 0xFF) as u8).collect();
                    let _ = sock.write_all(&payload).await;
                    // Then read until close.
                    let mut buf = [0u8; 1024];
                    while let Ok(n) = sock.read(&mut buf).await {
                        if n == 0 {
                            break;
                        }
                    }
                });
            }
        });

        let mut h = build_gw(|c| {
            c.denied_destination_ports = vec![];
            c.idle_stream_timeout = TokioDuration::from_secs(30);
            c.max_payload_bytes = 4096;
        });

        let initial_window: u32 = 8 * 1024; // 8 KiB
        h.gateway.handle_open(
            h.guest_conn,
            TunnelOpenData {
                stream_id: 1,
                destination: TunnelDestination::Ipv4 {
                    address: "127.0.0.1".into(),
                    port,
                },
                network: TunnelNetwork::Tcp,
                initial_window,
            },
        );

        // Drain frames for ~250ms; we expect the gateway to send no more
        // than `initial_window` bytes before stopping.
        let deadline = TokioInstant::now() + TokioDuration::from_millis(300);
        let mut bytes_received: u64 = 0;
        while TokioInstant::now() < deadline {
            tokio::select! {
                () = tokio::time::sleep(TokioDuration::from_millis(20)) => {}
                msg = h.guest_rx.recv() => {
                    if let Some(OutboundMessage::Binary(b)) = msg
                        && b.len() >= TUNNEL_DATA_HEADER_LEN && b[0] == TUNNEL_DATA_CHANNEL
                    {
                        bytes_received +=
                            u64::try_from(b.len() - TUNNEL_DATA_HEADER_LEN).unwrap_or(u64::MAX);
                    }
                }
            }
        }
        let max_payload = u32::try_from(h.gateway.config.max_payload_bytes).unwrap_or(u32::MAX);
        assert!(
            bytes_received <= u64::from(initial_window) + u64::from(max_payload),
            "gateway should stop reading after credit exhausted; got {bytes_received} bytes"
        );

        // Top up credit and assert more data flows.
        h.gateway.handle_window_update(
            h.guest_conn,
            &TunnelWindowUpdateData {
                stream_id: 1,
                additional_credit: 200 * 1024,
            },
        );
        let deadline = TokioInstant::now() + TokioDuration::from_secs(2);
        while bytes_received < 50 * 1024 && TokioInstant::now() < deadline {
            tokio::select! {
                () = tokio::time::sleep(TokioDuration::from_millis(20)) => {}
                msg = h.guest_rx.recv() => {
                    if let Some(OutboundMessage::Binary(b)) = msg
                        && b.len() >= TUNNEL_DATA_HEADER_LEN && b[0] == TUNNEL_DATA_CHANNEL
                    {
                        bytes_received +=
                            u64::try_from(b.len() - TUNNEL_DATA_HEADER_LEN).unwrap_or(u64::MAX);
                    }
                }
            }
        }
        assert!(
            bytes_received >= 50 * 1024,
            "after credit refill, should receive more bytes; got {bytes_received}"
        );

        h.gateway.handle_close(
            h.guest_conn,
            &TunnelCloseData {
                stream_id: 1,
                reason: CloseReason::PeerClosed,
            },
        );
    }

    #[tokio::test]
    async fn dns_query_authenticated_resolves_loopback() {
        // Loopback should resolve to 127.0.0.1 on essentially every system.
        let mut h = build_gw(|_| {});
        let q = TunnelDnsQueryData {
            query_id: 1,
            name: "localhost".into(),
            record_type: stealthos_core::server_frame::DnsRecordType::A,
        };
        h.gateway.handle_dns_query(h.guest_conn, q).await;
        let frames = drain(&mut h.guest_rx);
        // We accept either an answer or NotFound depending on host
        // configuration; we only assert that *something* was emitted.
        let saw_response = frames
            .iter()
            .any(|f| matches!(f, ServerFrame::TunnelDnsResponse(_)));
        assert!(saw_response, "expected DNS response, got {frames:?}");
    }

    #[tokio::test]
    async fn tunnel_open_from_host_bypasses_pool_flag() {
        let mut h = build_gw(|_| {});
        // Member gate is off — but the host themselves must still reach the relay.
        let pool = h.pool_registry.get_pool(h.pool_id).unwrap();
        pool.set_tunnel_exit_enabled(false);

        let data = TunnelOpenData {
            stream_id: 7,
            destination: TunnelDestination::Ipv4 {
                address: "127.0.0.1".into(),
                port: 1, // no listener — connect will fail, but NOT with policy_denied
            },
            network: TunnelNetwork::Tcp,
            initial_window: 4096,
        };
        h.gateway.handle_open(h.host_conn, data);
        // Give the spawned connect task a moment to fail.
        tokio::time::sleep(TokioDuration::from_millis(100)).await;
        let frames = drain(&mut h.host_rx);
        let saw_policy_denied = frames.iter().any(|f| {
            matches!(f, ServerFrame::TunnelClose(c)
                if c.stream_id == 7 && c.reason == CloseReason::PolicyDenied)
        });
        assert!(
            !saw_policy_denied,
            "host should bypass per-pool gate but got policy_denied: {frames:?}"
        );
    }

    #[tokio::test]
    async fn dns_query_from_host_bypasses_pool_flag() {
        let mut h = build_gw(|_| {});
        let pool = h.pool_registry.get_pool(h.pool_id).unwrap();
        pool.set_tunnel_exit_enabled(false);

        let q = TunnelDnsQueryData {
            query_id: 11,
            name: "localhost".into(),
            record_type: stealthos_core::server_frame::DnsRecordType::A,
        };
        h.gateway.handle_dns_query(h.host_conn, q).await;
        let frames = drain(&mut h.host_rx);
        let saw_policy_denied = frames.iter().any(|f| {
            matches!(f, ServerFrame::TunnelDnsResponse(d)
                if d.error.as_ref().is_some_and(|e| matches!(e.code, DnsErrorCode::PolicyDenied)))
        });
        assert!(
            !saw_policy_denied,
            "host should bypass DNS pool gate but got policy_denied: {frames:?}"
        );
    }

    #[tokio::test]
    async fn dns_query_unauthenticated_is_policy_denied() {
        let mut h = build_gw(|_| {});
        // Pool host revokes approval.
        let pool = h.pool_registry.get_pool(h.pool_id).unwrap();
        pool.set_tunnel_exit_enabled(false);
        let q = TunnelDnsQueryData {
            query_id: 2,
            name: "example.com".into(),
            record_type: stealthos_core::server_frame::DnsRecordType::A,
        };
        h.gateway.handle_dns_query(h.guest_conn, q).await;
        let frames = drain(&mut h.guest_rx);
        let saw = frames.iter().any(|f| matches!(
            f,
            ServerFrame::TunnelDnsResponse(d)
                if d.error.as_ref().is_some_and(|e| matches!(e.code, DnsErrorCode::PolicyDenied))
        ));
        assert!(saw, "expected policy_denied DNS response, got {frames:?}");
    }
}
