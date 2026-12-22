//! Per-stream bridge between the WebSocket and a real `tokio::net` socket.
//!
//! Each open stream owns one of these tasks. Both directions run side by
//! side, so a destination that reads slowly does not stop its own answer, and
//! a member on a slow network does not stop its upload.
//!
//! Flow control:
//!
//! - **Server -> Member**: the member sends `tunnel_open.initial_window` as
//!   the initial credit. Every `TUNNEL_DATA` frame the server emits subtracts
//!   `payload.len()` from `member_credit`. Without credit, or while the
//!   member's connection has enough waiting, the server does not read from
//!   the destination, and TCP backpressure propagates upstream. The member
//!   tops up via `tunnel_window_update`.
//! - **Member -> Server**: what the destination has not taken waits in
//!   [`Upload`]. Every `window_update_threshold` bytes written, the server
//!   emits `tunnel_window_update` so the member knows it can keep sending.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use bytes::Bytes;
use stealthos_core::server_frame::{
    CloseReason, ServerFrame, TunnelCloseData, TunnelWindowUpdateData,
};
use stealthos_core::types::ConnectionId;
use stealthos_transport::ConnectionRegistry;
use stealthos_transport::connection::OutboundMessage;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::{Notify, mpsc};
use tokio::time::{Instant, sleep_until, timeout};
use tracing::debug;

use super::upload::Upload;
use super::{encode_tunnel_data, encode_tunnel_udp};

/// How long a stream stays open after the destination finished sending, while
/// the member sends nothing either. The app closes it at once from 1.7.0 on;
/// earlier versions wait for the relay, with the page still loading.
const QUIET_AFTER_END: Duration = Duration::from_secs(5);

/// What the member sends toward the destination.
pub enum FromMember {
    Tcp(Arc<Upload>),
    Udp(mpsc::Receiver<Vec<u8>>),
}

/// Owned per-stream state passed into the spawned bridge task.
pub struct StreamHandle {
    pub connection_id: ConnectionId,
    pub stream_id: u32,
    /// Wake signal, tripped on member-credit refill.
    pub wake: Arc<Notify>,
    /// Credit (in bytes) the server may still send to the member.
    pub member_credit: Arc<AtomicI64>,
    pub connect_timeout: Duration,
    pub idle_timeout: Duration,
    pub max_payload_bytes: usize,
    pub initial_receive_window: u32,
    pub window_update_threshold: u32,
    pub connection_registry: Arc<ConnectionRegistry>,
}

/// When a stream last carried something.
struct Activity(Mutex<Instant>);

impl Activity {
    fn now() -> Self {
        Self(Mutex::new(Instant::now()))
    }

    fn touch(&self) {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = Instant::now();
    }

    /// Returns once nothing has happened for this long.
    async fn quiet_for(&self, limit: Duration) {
        loop {
            let deadline = *self.0.lock().unwrap_or_else(PoisonError::into_inner) + limit;
            if deadline <= Instant::now() {
                return;
            }
            sleep_until(deadline).await;
        }
    }
}

impl StreamHandle {
    /// Connect to the first of `destinations` (resolved and policy-checked)
    /// that answers, and carry data until either side ends.
    pub async fn run(&self, destinations: &[SocketAddr], from_member: FromMember) -> CloseReason {
        match from_member {
            FromMember::Tcp(upload) => match self.connect(destinations).await {
                Ok(tcp) => self.bridge_tcp(tcp, &upload).await,
                Err(reason) => reason,
            },
            FromMember::Udp(datagrams) => self.run_udp(destinations, datagrams).await,
        }
    }

    /// Tell the member that the stream has ended, after everything sent on it.
    pub async fn say_closed(&self, reason: CloseReason) {
        let frame = ServerFrame::TunnelClose(TunnelCloseData {
            stream_id: self.stream_id,
            reason,
        });
        if let Ok(json) = serde_json::to_string(&frame) {
            let _ = self
                .connection_registry
                .send_bulk(self.connection_id, OutboundMessage::Text(json))
                .await;
        }
    }

    async fn connect(&self, destinations: &[SocketAddr]) -> Result<TcpStream, CloseReason> {
        let mut reason = CloseReason::DestinationUnreachable;
        for addr in destinations {
            match timeout(self.connect_timeout, TcpStream::connect(addr)).await {
                Ok(Ok(stream)) => {
                    if let Err(e) = stream.set_nodelay(true) {
                        self.note(&format!("set_nodelay failed: {e}"));
                    }
                    return Ok(stream);
                }
                Ok(Err(e)) => {
                    self.note(&format!("tcp connect failed: {e}"));
                    reason = if e.kind() == std::io::ErrorKind::ConnectionRefused {
                        CloseReason::ConnectionRefused
                    } else {
                        CloseReason::DestinationUnreachable
                    };
                }
                Err(_) => return Err(CloseReason::Timeout),
            }
        }
        Err(reason)
    }

    async fn bridge_tcp(&self, tcp: TcpStream, upload: &Upload) -> CloseReason {
        // Also what tells the member that the destination has answered.
        self.send_window_update(self.initial_receive_window);

        let (read_half, write_half) = tcp.into_split();
        let activity = Activity::now();
        tokio::select! {
            reason = self.upload_tcp(write_half, upload, &activity) => reason,
            reason = self.download_tcp(read_half, &activity) => reason,
            () = activity.quiet_for(self.idle_timeout) => CloseReason::IdleTimeout,
        }
    }

    async fn upload_tcp(
        &self,
        mut destination: OwnedWriteHalf,
        upload: &Upload,
        activity: &Activity,
    ) -> CloseReason {
        let mut ungranted = 0;
        while let Some(piece) = upload.next().await {
            if let Err(e) = destination.write_all(&piece).await {
                self.note(&format!("write to destination failed: {e}"));
                return CloseReason::Aborted;
            }
            activity.touch();
            self.grant(&mut ungranted, piece.len());
        }
        let _ = destination.shutdown().await;
        CloseReason::PeerClosed
    }

    async fn download_tcp(
        &self,
        mut destination: OwnedReadHalf,
        activity: &Activity,
    ) -> CloseReason {
        let mut buffer = vec![0; self.max_payload_bytes];
        let mut sequence: u32 = 0;
        loop {
            self.wait_for_credit().await;
            let length = match destination.read(&mut buffer).await {
                Ok(length) => length,
                Err(e) => {
                    self.note(&format!("read from destination failed: {e}"));
                    return CloseReason::Aborted;
                }
            };
            activity.touch();
            self.spend_credit(length);
            // An empty piece says that the destination finished sending.
            let frame = encode_tunnel_data(self.stream_id, sequence, &buffer[..length]);
            if !self.send_binary(frame).await {
                return CloseReason::Aborted;
            }
            if length == 0 {
                break;
            }
            sequence = sequence.wrapping_add(1);
        }
        activity.touch();
        activity.quiet_for(QUIET_AFTER_END).await;
        CloseReason::PeerClosed
    }

    async fn run_udp(
        &self,
        destinations: &[SocketAddr],
        mut datagrams: mpsc::Receiver<Vec<u8>>,
    ) -> CloseReason {
        // For UDP, "connect" is binding a local socket. Use the resolver's
        // first address as the peer; any datagrams received from a different
        // peer are silently dropped.
        let Some(peer) = destinations.first() else {
            return CloseReason::DestinationUnreachable;
        };
        let local: SocketAddr = if peer.is_ipv4() {
            (std::net::Ipv4Addr::UNSPECIFIED, 0).into()
        } else {
            (std::net::Ipv6Addr::UNSPECIFIED, 0).into()
        };
        let socket = match UdpSocket::bind(local).await {
            Ok(socket) => socket,
            Err(e) => {
                self.note(&format!("udp bind failed: {e}"));
                return CloseReason::DestinationUnreachable;
            }
        };
        if socket.connect(peer).await.is_err() {
            return CloseReason::DestinationUnreachable;
        }
        self.send_window_update(self.initial_receive_window);

        let activity = Activity::now();
        let upload = async {
            let mut ungranted = 0;
            while let Some(datagram) = datagrams.recv().await {
                if let Err(e) = socket.send(&datagram).await {
                    self.note(&format!("udp send failed: {e}"));
                    return CloseReason::Aborted;
                }
                activity.touch();
                self.grant(&mut ungranted, datagram.len());
            }
            CloseReason::PeerClosed
        };
        let download = async {
            let mut buffer = vec![0; self.max_payload_bytes];
            loop {
                self.wait_for_credit().await;
                let length = match socket.recv(&mut buffer).await {
                    Ok(length) => length,
                    Err(e) => {
                        self.note(&format!("udp recv failed: {e}"));
                        return CloseReason::Aborted;
                    }
                };
                activity.touch();
                self.spend_credit(length);
                let frame = encode_tunnel_udp(self.stream_id, &buffer[..length]);
                if !self.send_binary(frame).await {
                    return CloseReason::Aborted;
                }
            }
        };
        tokio::select! {
            reason = upload => reason,
            reason = download => reason,
            () = activity.quiet_for(self.idle_timeout) => CloseReason::IdleTimeout,
        }
    }

    async fn wait_for_credit(&self) {
        while self.member_credit.load(Ordering::Acquire) <= 0 {
            self.wake.notified().await;
        }
    }

    fn spend_credit(&self, length: usize) {
        let cost = i64::try_from(length).unwrap_or(i64::MAX);
        self.member_credit.fetch_sub(cost, Ordering::AcqRel);
    }

    /// The destination took this much: the member may send as much again.
    fn grant(&self, ungranted: &mut u32, length: usize) {
        *ungranted = ungranted.saturating_add(u32::try_from(length).unwrap_or(u32::MAX));
        if *ungranted >= self.window_update_threshold {
            self.send_window_update(*ungranted);
            *ungranted = 0;
        }
    }

    fn send_window_update(&self, additional_credit: u32) {
        let frame = ServerFrame::TunnelWindowUpdate(TunnelWindowUpdateData {
            stream_id: self.stream_id,
            additional_credit,
        });
        if let Ok(json) = serde_json::to_string(&frame) {
            let _ = self
                .connection_registry
                .send_to(self.connection_id, OutboundMessage::Text(json));
        }
    }

    /// Waits while the member's connection has enough to send already.
    async fn send_binary(&self, frame: Bytes) -> bool {
        self.connection_registry
            .send_bulk(self.connection_id, OutboundMessage::Binary(frame.into()))
            .await
            .is_ok()
    }

    fn note(&self, message: &str) {
        debug!(connection = %self.connection_id, stream = self.stream_id, "{message}");
    }
}
