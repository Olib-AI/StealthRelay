//! Active connection registry.
//!
//! Provides O(1) lookup, registration, removal, and targeted send for
//! all live connections. Built on [`DashMap`] for lock-free concurrent
//! reads.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use dashmap::DashMap;
use tokio::sync::mpsc;
use tokio::time::Instant;
use tracing::warn;

use crate::connection::OutboundMessage;
use crate::error::TransportError;
use crate::remote_addr::RemoteAddr;
use crate::types::ConnectionId;

/// Bytes that may wait for a client that reads slowly or not at all. The
/// queue also has a limit in messages, but those can be 2 MiB each.
const MAX_QUEUED_BYTES: usize = 64 * 1024 * 1024;

/// Pieces of long transfers (32 KiB each) that wait for one client. Whoever
/// has more waits with it, so this only has to keep the client's socket busy.
pub(crate) const BULK_QUEUE_CAPACITY: usize = 32;

/// A handle to a live connection, held by the registry.
///
/// Cloning is cheap — the `mpsc::Sender` uses an `Arc` internally.
#[derive(Debug, Clone)]
pub struct ConnectionHandle {
    /// Unique identifier for this connection.
    pub connection_id: ConnectionId,
    /// Where the connection comes from.
    pub remote_addr: RemoteAddr,
    /// Sender half of the bounded outbound channel.
    pub outbound_tx: mpsc::Sender<OutboundMessage>,
    /// Sender half of the channel for long transfers. Everything in
    /// `outbound_tx` goes first.
    pub bulk_tx: mpsc::Sender<OutboundMessage>,
    /// Bytes in the outbound channel. The connection actor takes off what it
    /// sends.
    pub queued_bytes: Arc<AtomicUsize>,
    /// When this connection was accepted.
    pub connected_at: Instant,
}

impl ConnectionHandle {
    /// Queue a message without waiting. Fails when the queue is full or the
    /// connection is gone.
    pub(crate) fn try_send(&self, message: OutboundMessage) -> Result<(), &'static str> {
        let size = message.len();
        let queued = self.queued_bytes.fetch_add(size, Ordering::AcqRel);
        let sent = if queued > 0 && queued + size > MAX_QUEUED_BYTES {
            Err("too many bytes waiting")
        } else {
            self.outbound_tx.try_send(message).map_err(|e| match e {
                mpsc::error::TrySendError::Full(_) => "no available capacity",
                mpsc::error::TrySendError::Closed(_) => "channel closed",
            })
        };
        if sent.is_err() {
            self.queued_bytes.fetch_sub(size, Ordering::AcqRel);
        }
        sent
    }
}

/// Thread-safe registry of all active connections.
pub struct ConnectionRegistry {
    connections: DashMap<ConnectionId, ConnectionHandle>,
    active_count: AtomicUsize,
    max_connections: usize,
}

impl ConnectionRegistry {
    /// Create a new registry with the given capacity limit.
    #[must_use]
    pub fn new(max_connections: usize) -> Self {
        Self {
            connections: DashMap::with_capacity(max_connections),
            active_count: AtomicUsize::new(0),
            max_connections,
        }
    }

    /// Register a new connection.
    ///
    /// Uses a compare-and-swap loop to atomically reserve a slot before
    /// inserting into the `DashMap`. This eliminates the TOCTOU race where
    /// concurrent `register` calls could all pass the capacity check and
    /// exceed `max_connections`.
    ///
    /// # Errors
    ///
    /// Returns [`TransportError::ConnectionLimitReached`] if the registry
    /// is at capacity.
    pub fn register(&self, handle: ConnectionHandle) -> Result<(), TransportError> {
        // Atomically reserve a slot via CAS loop.
        loop {
            let current = self.active_count.load(Ordering::Acquire);
            if current >= self.max_connections {
                return Err(TransportError::ConnectionLimitReached {
                    current,
                    max: self.max_connections,
                });
            }
            if self
                .active_count
                .compare_exchange_weak(current, current + 1, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                break;
            }
            // CAS failed due to contention, retry.
        }

        // Slot reserved. Insert the handle into the map.
        self.connections.insert(handle.connection_id, handle);
        Ok(())
    }

    /// Remove a connection from the registry, returning the handle if
    /// it existed.
    pub fn unregister(&self, connection_id: ConnectionId) -> Option<ConnectionHandle> {
        let removed = self.connections.remove(&connection_id).map(|(_, h)| h);
        if removed.is_some() {
            self.active_count.fetch_sub(1, Ordering::Release);
        }
        removed
    }

    /// Look up a connection by ID, returning a cloned handle.
    #[must_use]
    pub fn get(&self, connection_id: ConnectionId) -> Option<ConnectionHandle> {
        self.connections.get(&connection_id).map(|r| r.clone())
    }

    /// Send a message to a specific connection.
    ///
    /// Uses `try_send` to avoid blocking; if the outbound channel is full
    /// (slow consumer), returns [`TransportError::SendFailed`].
    ///
    /// # Errors
    ///
    /// - [`TransportError::ConnectionNotFound`] if no connection with the
    ///   given ID exists.
    /// - [`TransportError::SendFailed`] if the outbound channel is full
    ///   or closed.
    pub fn send_to(
        &self,
        connection_id: ConnectionId,
        message: OutboundMessage,
    ) -> Result<(), TransportError> {
        let handle = self
            .connections
            .get(&connection_id)
            .ok_or(TransportError::ConnectionNotFound(connection_id))?;

        handle.try_send(message).map_err(|e| {
            warn!(
                connection_id = %connection_id,
                "outbound channel full or closed: {e}",
            );
            TransportError::SendFailed
        })
    }

    /// Queue a piece of a long transfer, waiting for room: it goes as fast as
    /// the client reads, and takes no room from the pool's messages. Pieces
    /// arrive in order, but anything sent with [`Self::send_to`] overtakes them.
    ///
    /// # Errors
    ///
    /// - [`TransportError::ConnectionNotFound`] if no connection with the
    ///   given ID exists.
    /// - [`TransportError::SendFailed`] if the connection ended meanwhile.
    pub async fn send_bulk(
        &self,
        connection_id: ConnectionId,
        message: OutboundMessage,
    ) -> Result<(), TransportError> {
        let bulk_tx = self
            .connections
            .get(&connection_id)
            .map(|handle| handle.bulk_tx.clone())
            .ok_or(TransportError::ConnectionNotFound(connection_id))?;
        bulk_tx
            .send(message)
            .await
            .map_err(|_| TransportError::SendFailed)
    }

    /// Broadcast a message to all connections except those in `exclude`.
    ///
    /// Connections whose outbound channels are full are skipped with a
    /// warning — they are not evicted here (eviction is handled by the
    /// connection actor's own backpressure logic).
    pub fn broadcast(&self, message: &str, exclude: &[ConnectionId]) {
        for entry in &self.connections {
            if exclude.contains(entry.key()) {
                continue;
            }
            let msg = OutboundMessage::Text(message.to_owned());
            if let Err(e) = entry.try_send(msg) {
                warn!(
                    connection_id = %entry.connection_id,
                    "broadcast: outbound channel full or closed: {e}",
                );
            }
        }
    }

    /// Number of currently active connections.
    #[must_use]
    pub fn active_count(&self) -> usize {
        self.active_count.load(Ordering::Acquire)
    }

    /// Snapshot of all active connection IDs.
    #[must_use]
    pub fn connection_ids(&self) -> Vec<ConnectionId> {
        self.connections.iter().map(|r| *r.key()).collect()
    }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, SocketAddr};

    use super::*;

    /// A client that stopped reading costs the relay a bounded amount of
    /// memory, and one message always fits.
    #[test]
    fn what_waits_for_a_client_is_limited_in_bytes() {
        let registry = ConnectionRegistry::new(1);
        let connection_id = ConnectionId(1);
        let (outbound_tx, _outbound_rx) = mpsc::channel(256);
        registry
            .register(ConnectionHandle {
                connection_id,
                remote_addr: SocketAddr::from((Ipv4Addr::LOCALHOST, 0)).into(),
                bulk_tx: outbound_tx.clone(),
                outbound_tx,
                queued_bytes: Arc::default(),
                connected_at: Instant::now(),
            })
            .unwrap();

        let photo: Arc<str> = "x".repeat(2 * 1024 * 1024).into();
        let sent = (0..256)
            .filter(|_| {
                let message = OutboundMessage::SharedText(Arc::clone(&photo));
                registry.send_to(connection_id, message).is_ok()
            })
            .count();
        assert_eq!(sent, 32);

        let handle = registry.unregister(connection_id).unwrap();
        assert_eq!(
            handle.queued_bytes.load(Ordering::Acquire),
            MAX_QUEUED_BYTES
        );
    }
}
