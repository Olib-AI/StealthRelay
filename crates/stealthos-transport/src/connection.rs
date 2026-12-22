//! Per-connection actor.
//!
//! Each accepted WebSocket connection is driven by its own tokio task
//! running [`ConnectionActor::run`]. The actor manages:
//!
//! - Inbound message dispatch to the server via a shared event channel.
//! - Outbound message delivery from a bounded per-connection channel.
//! - Heartbeat (ping/pong) monitoring.
//! - Idle-timeout enforcement.
//! - Slow-consumer detection and eviction.
//! - Slowing down a client that sends more than its budget.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use futures_util::stream::{SplitSink, SplitStream};
use futures_util::{SinkExt, StreamExt};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::mpsc;
use tokio::time::{self, Instant};
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::Message as WsMessage;
use tokio_tungstenite::tungstenite::protocol::CloseFrame;
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;
use tracing::{info, warn};

use crate::budget::{Budget, BudgetLimit};
use crate::remote_addr::RemoteAddr;
use crate::types::ConnectionId;

/// Binary frames carry the tunnel, where a long upload or download is normal
/// and the streams have windows of their own. They get this many times the
/// budget, and going over it slows them down without ever closing.
const TUNNEL_BUDGET_FACTOR: u32 = 8;

// ---------------------------------------------------------------------------
// Public message types
// ---------------------------------------------------------------------------

/// A message destined for a connected client, enqueued by the server layer.
#[derive(Debug)]
pub enum OutboundMessage {
    /// Send a UTF-8 text frame.
    Text(String),
    /// Send a UTF-8 text frame backed by a shared `Arc<str>`.
    /// Cloning this variant is O(1) (reference count bump), avoiding
    /// per-recipient heap allocation in broadcast scenarios.
    SharedText(Arc<str>),
    /// Send a binary frame.
    Binary(Vec<u8>),
    /// Initiate a graceful close with the given status code and reason.
    Close(u16, String),
}

impl OutboundMessage {
    /// Bytes of payload.
    pub(crate) fn len(&self) -> usize {
        match self {
            Self::Text(text) => text.len(),
            Self::SharedText(text) => text.len(),
            Self::Binary(data) => data.len(),
            Self::Close(_, reason) => reason.len(),
        }
    }
}

/// Events emitted by a connection actor back to the server layer.
#[derive(Debug)]
pub enum ConnectionEvent {
    /// A new WebSocket connection has been established and registered.
    ///
    /// Emitted immediately after registration so the server layer can
    /// send initial frames (e.g., auth challenge nonces) before the
    /// client sends any messages.
    Connected {
        /// The newly assigned connection identifier.
        connection_id: ConnectionId,
        /// Where the connection comes from.
        remote_addr: RemoteAddr,
    },
    /// A text message was received from the client.
    MessageReceived {
        /// The connection that produced this message.
        connection_id: ConnectionId,
        /// Raw text payload (unparsed).
        message: String,
        /// Where the connection comes from.
        remote_addr: RemoteAddr,
    },
    /// A binary message was received from the client.
    ///
    /// The application layer routes the payload by inspecting byte 0
    /// (the channel discriminator). Currently used only by the tunnel-exit
    /// gateway hot path; binary frames received before authentication are
    /// rejected by the application layer with WebSocket close code 1008.
    BinaryReceived {
        /// The connection that produced this message.
        connection_id: ConnectionId,
        /// Raw binary payload, owned (per-connection actor decoded the
        /// `tungstenite` frame and we move ownership to avoid a copy).
        payload: bytes::Bytes,
        /// Where the connection comes from.
        remote_addr: RemoteAddr,
    },
    /// The connection has been closed (cleanly or due to error).
    Disconnected {
        /// The connection that disconnected.
        connection_id: ConnectionId,
        /// Human-readable reason for the disconnection.
        reason: String,
    },
}

// ---------------------------------------------------------------------------
// Actor
// ---------------------------------------------------------------------------

/// Parameters for constructing a [`ConnectionActor`].
///
/// Grouped to avoid excessive constructor arguments.
pub struct ConnectionActorParams {
    /// Unique connection identifier.
    pub connection_id: ConnectionId,
    /// Where the connection comes from.
    pub remote_addr: RemoteAddr,
    /// Receiver for outbound messages from the server layer.
    pub outbound_rx: mpsc::Receiver<OutboundMessage>,
    /// Receiver for long transfers, sent when nothing else waits.
    pub bulk_rx: mpsc::Receiver<OutboundMessage>,
    /// Bytes in the outbound channel, shared with the
    /// [`ConnectionHandle`](crate::connection_registry::ConnectionHandle).
    pub queued_bytes: Arc<AtomicUsize>,
    /// Sender for events back to the server layer.
    pub event_tx: mpsc::Sender<ConnectionEvent>,
    /// Maximum allowed message size in bytes.
    pub max_message_size: usize,
    /// Duration of inactivity before disconnect.
    pub idle_timeout: Duration,
    /// Interval between heartbeat pings.
    pub heartbeat_interval: Duration,
    /// Maximum time to wait for a pong response.
    pub heartbeat_timeout: Duration,
    /// What the client may send per second.
    pub budget: BudgetLimit,
    /// How long the client may stay over its budget before disconnect.
    pub over_budget_timeout: Duration,
}

/// The per-connection actor.
///
/// Created by [`WebSocketListener`](crate::listener::WebSocketListener) for
/// every accepted connection and driven on its own tokio task.
pub struct ConnectionActor {
    connection_id: ConnectionId,
    remote_addr: RemoteAddr,
    outbound_rx: mpsc::Receiver<OutboundMessage>,
    bulk_rx: mpsc::Receiver<OutboundMessage>,
    queued_bytes: Arc<AtomicUsize>,
    event_tx: mpsc::Sender<ConnectionEvent>,
    max_message_size: usize,
    idle_timeout: Duration,
    heartbeat_interval: Duration,
    heartbeat_timeout: Duration,
    budget: BudgetLimit,
    over_budget_timeout: Duration,
}

impl ConnectionActor {
    /// Create a new connection actor from the given parameters.
    ///
    /// The caller retains the sending half of `outbound_rx` (wrapped in
    /// a [`ConnectionHandle`](crate::connection_registry::ConnectionHandle))
    /// so that the server layer can push frames to this connection.
    #[must_use]
    pub fn new(params: ConnectionActorParams) -> Self {
        Self {
            connection_id: params.connection_id,
            remote_addr: params.remote_addr,
            outbound_rx: params.outbound_rx,
            bulk_rx: params.bulk_rx,
            queued_bytes: params.queued_bytes,
            event_tx: params.event_tx,
            max_message_size: params.max_message_size,
            idle_timeout: params.idle_timeout,
            heartbeat_interval: params.heartbeat_interval,
            heartbeat_timeout: params.heartbeat_timeout,
            budget: params.budget,
            over_budget_timeout: params.over_budget_timeout,
        }
    }

    /// Drive the connection to completion.
    ///
    /// This method takes ownership of `self` and the WebSocket stream,
    /// running until the connection is closed (cleanly, by error, or by
    /// timeout). On exit it always emits a [`ConnectionEvent::Disconnected`].
    pub async fn run<S>(mut self, ws_stream: WebSocketStream<S>)
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let (ws_sink, ws_source) = ws_stream.split();
        let reason = self.event_loop(ws_sink, ws_source).await;

        info!(
            connection_id = %self.connection_id,
            remote_addr = %self.remote_addr,
            %reason,
            "connection closed",
        );

        // Best-effort notification — if the receiver is gone we just drop it.
        let _ = self
            .event_tx
            .send(ConnectionEvent::Disconnected {
                connection_id: self.connection_id,
                reason,
            })
            .await;
    }

    /// The core select loop. Returns the disconnection reason.
    #[allow(clippy::cognitive_complexity, clippy::too_many_lines)] // Inherent complexity of a 5-arm select loop
    async fn event_loop<S>(
        &mut self,
        mut ws_sink: SplitSink<WebSocketStream<S>, WsMessage>,
        mut ws_source: SplitStream<WebSocketStream<S>>,
    ) -> String
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let mut heartbeat_interval = time::interval(self.heartbeat_interval);
        // The first tick fires immediately — consume it so the first
        // real ping goes out after one full interval.
        heartbeat_interval.tick().await;

        let mut last_activity = Instant::now();
        let mut last_pong = Instant::now();

        let mut pool_budget = Budget::new(self.budget);
        let mut tunnel_budget = Budget::new(self.budget.times(TUNNEL_BUDGET_FACTOR));
        let mut read_again_at: Option<Instant> = None;

        loop {
            tokio::select! {
                biased;

                // ---- Inbound from client ----
                frame = ws_source.next(), if read_again_at.is_none() => {
                    match frame {
                        Some(Ok(msg)) => {
                            last_activity = Instant::now();

                            if msg.is_binary() {
                                read_again_at = tunnel_budget.spend(msg.len());
                            } else {
                                read_again_at = pool_budget.spend(msg.len());
                                if pool_budget.over_for() > self.over_budget_timeout {
                                    warn!(
                                        connection_id = %self.connection_id,
                                        "client keeps sending more than its budget, closing",
                                    );
                                    let _ = send_close(
                                        &mut ws_sink,
                                        CloseCode::Policy,
                                        "sending too much",
                                    ).await;
                                    return "sending too much".to_owned();
                                }
                            }

                            match msg {
                                WsMessage::Text(text) => {
                                    if text.len() > self.max_message_size {
                                        warn!(
                                            connection_id = %self.connection_id,
                                            size = text.len(),
                                            max = self.max_message_size,
                                            "message too large, closing",
                                        );
                                        let _ = send_close(
                                            &mut ws_sink,
                                            CloseCode::Size,
                                            "message too large",
                                        ).await;
                                        return format!(
                                            "message too large: {} > {}",
                                            text.len(),
                                            self.max_message_size,
                                        );
                                    }
                                    if self.emit_message_received(text.to_string()).await.is_err() {
                                        return "event channel closed".to_owned();
                                    }
                                }
                                WsMessage::Binary(data) => {
                                    if data.len() > self.max_message_size {
                                        let _ = send_close(
                                            &mut ws_sink,
                                            CloseCode::Size,
                                            "message too large",
                                        ).await;
                                        return format!(
                                            "binary message too large: {} > {}",
                                            data.len(),
                                            self.max_message_size,
                                        );
                                    }
                                    // Forward the binary frame to the application layer
                                    // unmodified. The tunnel gateway dispatches by inspecting
                                    // byte 0 (channel discriminator). `data` is already a
                                    // `bytes::Bytes`-equivalent in tungstenite's `Payload`.
                                    if self.emit_binary_received(data).await.is_err() {
                                        return "event channel closed".to_owned();
                                    }
                                }
                                WsMessage::Ping(payload) => {
                                    // RFC 6455: respond with matching Pong.
                                    if ws_sink.send(WsMessage::Pong(payload)).await.is_err() {
                                        return "failed to send pong".to_owned();
                                    }
                                }
                                WsMessage::Pong(_) => {
                                    last_pong = Instant::now();
                                }
                                WsMessage::Close(_) => {
                                    return "client initiated close".to_owned();
                                }
                                // Raw frame — not expected in normal
                                // operation; silently ignore.
                                WsMessage::Frame(_) => {}
                            }
                        }
                        Some(Err(e)) => {
                            return format!("websocket read error: {e}");
                        }
                        None => {
                            return "websocket stream ended".to_owned();
                        }
                    }
                }

                // ---- Over budget: the client's data waits in its socket ----
                () = time::sleep_until(read_again_at.unwrap_or_else(Instant::now)),
                    if read_again_at.is_some() =>
                {
                    read_again_at = None;
                }

                // ---- Outbound to client ----
                msg = self.outbound_rx.recv() => {
                    if let Some(outbound) = msg {
                        self.queued_bytes.fetch_sub(outbound.len(), Ordering::AcqRel);
                        if let Err(reason) = send_outbound(&mut ws_sink, outbound).await {
                            return reason;
                        }
                    } else {
                        // The server dropped our outbound sender — shut down.
                        let _ = send_close(
                            &mut ws_sink,
                            CloseCode::Away,
                            "server shutting down",
                        ).await;
                        return "outbound channel closed".to_owned();
                    }
                }

                // ---- Heartbeat tick ----
                _ = heartbeat_interval.tick() => {
                    // Check if the peer has responded to previous pings.
                    let since_pong = Instant::now().duration_since(last_pong);
                    if since_pong > self.heartbeat_timeout {
                        warn!(
                            connection_id = %self.connection_id,
                            elapsed = ?since_pong,
                            timeout = ?self.heartbeat_timeout,
                            "heartbeat timeout",
                        );
                        let _ = send_close(
                            &mut ws_sink,
                            CloseCode::Away,
                            "heartbeat timeout",
                        ).await;
                        return "heartbeat timeout".to_owned();
                    }

                    // Send a ping.
                    if ws_sink.send(WsMessage::Ping(Vec::new().into())).await.is_err() {
                        return "failed to send ping".to_owned();
                    }
                }

                // ---- Idle timeout ----
                () = tokio::time::sleep_until(last_activity + self.idle_timeout) => {
                    info!(
                        connection_id = %self.connection_id,
                        timeout = ?self.idle_timeout,
                        "idle timeout",
                    );
                    let _ = send_close(
                        &mut ws_sink,
                        CloseCode::Away,
                        "idle timeout",
                    ).await;
                    return "idle timeout".to_owned();
                }

                // ---- Long transfers, when nothing else waits ----
                Some(piece) = self.bulk_rx.recv() => {
                    if let Err(reason) = send_outbound(&mut ws_sink, piece).await {
                        return reason;
                    }
                }
            }
        }
    }

    /// Forward a received text message to the server event channel.
    async fn emit_message_received(&self, message: String) -> Result<(), ()> {
        self.event_tx
            .send(ConnectionEvent::MessageReceived {
                connection_id: self.connection_id,
                message,
                remote_addr: self.remote_addr,
            })
            .await
            .map_err(|_| ())
    }

    /// Forward a received binary message to the server event channel.
    async fn emit_binary_received(&self, payload: bytes::Bytes) -> Result<(), ()> {
        self.event_tx
            .send(ConnectionEvent::BinaryReceived {
                connection_id: self.connection_id,
                payload,
                remote_addr: self.remote_addr,
            })
            .await
            .map_err(|_| ())
    }
}

/// Send a queued message. An error is the reason why the connection ends.
async fn send_outbound<S>(
    sink: &mut SplitSink<WebSocketStream<S>, WsMessage>,
    message: OutboundMessage,
) -> Result<(), String>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let message = match message {
        OutboundMessage::Text(t) => WsMessage::text(t),
        OutboundMessage::SharedText(t) => WsMessage::text(t.as_ref()),
        OutboundMessage::Binary(b) => WsMessage::binary(b),
        OutboundMessage::Close(code, reason) => {
            let _ = send_close(sink, CloseCode::from(code), &reason).await;
            return Err(format!("server close: {reason}"));
        }
    };
    sink.send(message)
        .await
        .map_err(|_| "failed to send outbound frame".to_owned())
}

/// Send a WebSocket close frame. Best-effort — errors are ignored.
async fn send_close<S>(
    sink: &mut SplitSink<WebSocketStream<S>, WsMessage>,
    code: CloseCode,
    reason: &str,
) -> Result<(), ()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let frame = CloseFrame {
        code,
        reason: reason.to_owned().into(),
    };
    sink.send(WsMessage::Close(Some(frame)))
        .await
        .map_err(|_| ())
}

#[cfg(test)]
mod budget_tests {
    use std::net::{Ipv4Addr, SocketAddr};

    use tokio::io::DuplexStream;
    use tokio_tungstenite::tungstenite::protocol::Role;

    use super::*;
    use crate::connection_registry::ConnectionHandle;

    const LIMIT: BudgetLimit = BudgetLimit {
        messages_per_second: 50,
        bytes_per_second: 0,
    };
    const PATIENCE: Duration = Duration::from_secs(30);

    /// A client and the actor that serves it, over an in-memory socket.
    async fn connect(
        id: u64,
        event_tx: &mpsc::Sender<ConnectionEvent>,
    ) -> (WebSocketStream<DuplexStream>, ConnectionHandle) {
        let (client, server) = tokio::io::duplex(4096);
        let (outbound_tx, outbound_rx) = mpsc::channel(16);
        let (bulk_tx, bulk_rx) = mpsc::channel(4);
        let handle = ConnectionHandle {
            connection_id: ConnectionId(id),
            remote_addr: SocketAddr::from((Ipv4Addr::LOCALHOST, 0)).into(),
            outbound_tx,
            bulk_tx,
            queued_bytes: Arc::default(),
            connected_at: Instant::now(),
        };
        let actor = ConnectionActor::new(ConnectionActorParams {
            connection_id: handle.connection_id,
            remote_addr: handle.remote_addr,
            outbound_rx,
            bulk_rx,
            queued_bytes: Arc::clone(&handle.queued_bytes),
            event_tx: event_tx.clone(),
            max_message_size: 1024,
            idle_timeout: Duration::from_mins(10),
            heartbeat_interval: Duration::from_mins(10),
            heartbeat_timeout: Duration::from_mins(20),
            budget: LIMIT,
            over_budget_timeout: PATIENCE,
        });
        let server = WebSocketStream::from_raw_socket(server, Role::Server, None).await;
        tokio::spawn(actor.run(server));
        let client = WebSocketStream::from_raw_socket(client, Role::Client, None).await;
        (client, handle)
    }

    /// Sends as fast as the relay reads, until it closes the connection.
    async fn flood(client: WebSocketStream<DuplexStream>, message: WsMessage) {
        let (mut sink, _source) = client.split();
        while sink.send(message.clone()).await.is_ok() {}
    }

    #[tokio::test(start_paused = true)]
    async fn who_floods_is_slowed_then_closed_and_nobody_else_notices() {
        let (event_tx, mut events) = mpsc::channel(16);
        let start = Instant::now();

        let (client, _handle) = connect(1, &event_tx).await;
        tokio::spawn(flood(client, WsMessage::text("x")));

        // The other member says when each message left.
        let (mut member, _member_handle) = connect(2, &event_tx).await;
        tokio::spawn(async move {
            loop {
                let sent = start.elapsed().as_millis().to_string();
                if member.send(WsMessage::text(sent)).await.is_err() {
                    return;
                }
                time::sleep(Duration::from_millis(100)).await;
            }
        });

        let (mut received, mut heard) = (0, 0);
        let closed_after = loop {
            match events.recv().await.expect("an actor is running") {
                ConnectionEvent::MessageReceived {
                    connection_id: ConnectionId(1),
                    ..
                } => {
                    received += 1;
                    let allowed = 50 * (start.elapsed().as_millis() + 2000) / 1000 + 2;
                    assert!(received <= allowed, "{received} > {allowed}");
                }
                ConnectionEvent::MessageReceived { message, .. } => {
                    let late = start.elapsed().as_millis() - message.parse::<u128>().unwrap();
                    assert!(late < 5, "a member waited {late} ms");
                    heard += 1;
                }
                ConnectionEvent::Disconnected {
                    connection_id: ConnectionId(1),
                    reason,
                } => {
                    assert_eq!(reason, "sending too much");
                    break start.elapsed();
                }
                other => panic!("unexpected: {other:?}"),
            }
        };

        assert!(closed_after > PATIENCE && closed_after < PATIENCE + Duration::from_secs(5));
        assert!(heard > 290, "the member got {heard} messages through");
    }

    /// While a client is not read, what the relay has for it still goes out.
    #[tokio::test(start_paused = true)]
    async fn a_slowed_client_still_receives() {
        let (event_tx, mut events) = mpsc::channel(16);
        tokio::spawn(async move { while events.recv().await.is_some() {} });
        let (client, handle) = connect(1, &event_tx).await;
        let (mut sink, mut source) = client.split();
        tokio::spawn(async move { while sink.send(WsMessage::text("x")).await.is_ok() {} });

        time::sleep(Duration::from_secs(5)).await;
        for _ in 0..10 {
            let asked = Instant::now();
            handle
                .try_send(OutboundMessage::Text("hello".to_owned()))
                .unwrap();
            let received = source.next().await.unwrap().unwrap();
            assert_eq!(received, WsMessage::text("hello"));
            assert!(asked.elapsed() < Duration::from_millis(50));
        }
        assert_eq!(handle.queued_bytes.load(Ordering::Acquire), 0);
    }

    /// A long upload through the tunnel is slowed at most.
    #[tokio::test(start_paused = true)]
    async fn the_tunnel_is_never_closed_for_its_volume() {
        let (event_tx, mut events) = mpsc::channel(16);
        let start = Instant::now();
        let (client, _handle) = connect(1, &event_tx).await;
        tokio::spawn(flood(client, WsMessage::binary(vec![1_u8; 32])));

        let mut frames = 0;
        while start.elapsed() < PATIENCE * 4 {
            match events.recv().await.expect("the actor is running") {
                ConnectionEvent::BinaryReceived { .. } => frames += 1,
                other => panic!("unexpected: {other:?}"),
            }
        }
        assert!(frames > 50 * 8 * 100, "only {frames} frames");
    }

    #[tokio::test]
    async fn a_long_transfer_waits_for_room_and_lets_messages_go_first() {
        let (event_tx, _events) = mpsc::channel(16);
        let (mut client, handle) = connect(1, &event_tx).await;
        let registry = Arc::new(crate::ConnectionRegistry::new(4));
        let id = handle.connection_id;
        registry.register(handle).unwrap();

        let sender = tokio::spawn({
            let registry = Arc::clone(&registry);
            async move {
                for number in 0..100_u8 {
                    let piece = OutboundMessage::Binary(vec![number; 2048]);
                    registry.send_bulk(id, piece).await.unwrap();
                }
            }
        });
        time::sleep(Duration::from_millis(50)).await;
        assert!(!sender.is_finished(), "nobody has read anything yet");
        for _ in 0..10 {
            let chat = OutboundMessage::Text("chat".to_owned());
            registry.send_to(id, chat).unwrap();
        }

        let mut pieces = Vec::new();
        let mut pieces_before_last_chat = 0;
        while pieces.len() < 100 {
            match client.next().await.unwrap().unwrap() {
                WsMessage::Binary(piece) => pieces.push(piece[0]),
                WsMessage::Text(_) => pieces_before_last_chat = pieces.len(),
                other => panic!("unexpected: {other:?}"),
            }
        }
        assert!(pieces.into_iter().eq(0..100));
        assert!(pieces_before_last_chat < 5, "{pieces_before_last_chat}");
        sender.await.unwrap();
    }
}
