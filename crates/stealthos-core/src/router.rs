use crate::pool::Pool;
use crate::server_frame::ServerFrame;
use crate::types::{ConnectionId, PeerId};

/// Result of routing a `Forward` frame.
///
/// Contains a single `ServerFrame` and the list of `ConnectionId`s that
/// should receive it. The caller serializes the frame once and sends the
/// same JSON bytes to every recipient, avoiding N redundant serializations
/// AND N redundant String allocations for the data/from_peer_id fields.
pub struct RouteResult {
    /// The `Relayed` frame to deliver. Only one copy is constructed.
    pub frame: ServerFrame,
    /// Connection IDs that should receive this frame.
    pub recipients: Vec<ConnectionId>,
}

/// Stateless message router.
///
/// Given a pool and a forward request, produces a single `ServerFrame` and
/// the list of `ConnectionId`s that should receive it. The caller serializes
/// the frame once and reuses the JSON string for all recipients.
pub struct Router;

impl Router {
    /// Route a `Forward` frame from `sender_peer_id` to the appropriate recipients.
    ///
    /// Returns `None` if none of the recipients is connected.
    ///
    /// # Performance
    ///
    /// Only one `ServerFrame` is allocated regardless of recipient count.
    /// Previous versions created N copies of the data `String` (one per
    /// recipient), which was wasteful since the handler pre-serializes the
    /// frame and clones the JSON string instead.
    pub fn route(
        pool: &Pool,
        sender_peer_id: &PeerId,
        sender_connection_id: ConnectionId,
        data: &str,
        target_peer_ids: Option<&[String]>,
        sequence: u64,
    ) -> Option<RouteResult> {
        let recipients = match target_peer_ids {
            None => Self::broadcast_recipients(pool, sender_peer_id, sender_connection_id),
            Some(targets) => Self::targeted_recipients(pool, targets),
        };

        if recipients.is_empty() {
            return None;
        }

        // Construct exactly ONE Relayed frame for all recipients.
        let frame = ServerFrame::Relayed {
            data: data.to_owned(),
            from_peer_id: sender_peer_id.0.clone(),
            sequence,
        };

        Some(RouteResult { frame, recipients })
    }

    /// Collect broadcast recipients (all connected peers except the sender).
    ///
    /// When the host is offline, the host is simply skipped — the
    /// `host_connection_id_snapshot` returns `None` and we never push a
    /// stale or sentinel id into the recipient list. Guest-to-guest
    /// forwards continue to work unchanged.
    fn broadcast_recipients(
        pool: &Pool,
        sender_peer_id: &PeerId,
        sender_connection_id: ConnectionId,
    ) -> Vec<ConnectionId> {
        let mut recipients = Vec::new();

        // Deliver to the host if the host is currently attached AND the
        // sender is not the host.
        if let Some(host_conn) = pool.host_connection_id_snapshot()
            && host_conn != sender_connection_id
        {
            recipients.push(host_conn);
        }

        // Deliver to all guest peers except the sender.
        for (peer_id, conn_id) in pool.guest_connection_ids() {
            if peer_id != *sender_peer_id {
                recipients.push(conn_id);
            }
        }

        recipients
    }

    /// Collect targeted recipients.
    ///
    /// A target that is not connected is skipped: the relay keeps nothing
    /// for later, whoever missed something asks the other members for it.
    fn targeted_recipients(pool: &Pool, targets: &[String]) -> Vec<ConnectionId> {
        let mut recipients = Vec::new();

        for target_id_str in targets {
            let target_peer_id = PeerId(target_id_str.clone());

            let connection_id = if pool.host_peer_id == target_peer_id {
                pool.host_connection_id_snapshot()
            } else {
                pool.get_peer(&target_peer_id)
                    .map(|peer| peer.connection_id)
            };
            // Naming someone twice does not send it twice.
            if let Some(connection_id) = connection_id
                && !recipients.contains(&connection_id)
            {
                recipients.push(connection_id);
            }
        }

        recipients
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pool::{Pool, PoolPeer};
    use crate::types::{ConnectionId, PeerId, PoolId};
    use tokio::time::Instant;
    use uuid::Uuid;

    fn make_pool_with_peers() -> Pool {
        let pool = Pool::new(
            PoolId(Uuid::nil()),
            "test".into(),
            ConnectionId(1),
            PeerId("host".into()),
            [0u8; 32],
            "TestHost".into(),
            10,
        );

        pool.add_peer(PoolPeer {
            peer_id: PeerId("p1".into()),
            connection_id: ConnectionId(10),
            display_name: "Peer1".into(),
            public_key: [0u8; 32],
            connected_at: Instant::now(),
            last_activity: Instant::now(),
        })
        .unwrap();

        pool.add_peer(PoolPeer {
            peer_id: PeerId("p2".into()),
            connection_id: ConnectionId(11),
            display_name: "Peer2".into(),
            public_key: [0u8; 32],
            connected_at: Instant::now(),
            last_activity: Instant::now(),
        })
        .unwrap();

        pool
    }

    #[test]
    fn broadcast_excludes_sender() {
        let pool = make_pool_with_peers();
        let result = Router::route(
            &pool,
            &PeerId("p1".into()),
            ConnectionId(10),
            "data",
            None,
            1,
        );

        // Should deliver to host (conn 1) and p2 (conn 11), not p1 (conn 10).
        let result = result.expect("should have recipients");
        assert_eq!(result.recipients.len(), 2);
        let conn_ids: Vec<u64> = result.recipients.iter().map(|c| c.0).collect();
        assert!(conn_ids.contains(&1));
        assert!(conn_ids.contains(&11));
        assert!(!conn_ids.contains(&10));
    }

    #[test]
    fn targeted_delivery() {
        let pool = make_pool_with_peers();
        let result = Router::route(
            &pool,
            &PeerId("host".into()),
            ConnectionId(1),
            "data",
            Some(&["p2".into()]),
            1,
        );

        let result = result.expect("should have recipients");
        assert_eq!(result.recipients.len(), 1);
        assert_eq!(result.recipients[0], ConnectionId(11));
    }

    #[test]
    fn broadcast_from_host_excludes_host() {
        let pool = make_pool_with_peers();
        let result = Router::route(
            &pool,
            &PeerId("host".into()),
            ConnectionId(1),
            "broadcast",
            None,
            1,
        );

        let result = result.expect("should have recipients");
        // Host broadcasts to p1 (10) and p2 (11), not to itself (1).
        assert_eq!(result.recipients.len(), 2);
        let conn_ids: Vec<u64> = result.recipients.iter().map(|c| c.0).collect();
        assert!(!conn_ids.contains(&1));
        assert!(conn_ids.contains(&10));
        assert!(conn_ids.contains(&11));
    }

    #[test]
    fn targeted_to_host() {
        let pool = make_pool_with_peers();
        let result = Router::route(
            &pool,
            &PeerId("p1".into()),
            ConnectionId(10),
            "to host",
            Some(&["host".into()]),
            5,
        );

        let result = result.expect("should have host as recipient");
        assert_eq!(result.recipients.len(), 1);
        assert_eq!(result.recipients[0], ConnectionId(1));
    }

    /// Targets that are gone or never existed get nothing, and nothing is
    /// kept for them: only the message itself is in memory.
    #[test]
    fn absent_targets_are_skipped() {
        let pool = make_pool_with_peers();
        pool.mark_host_offline();
        let data = "x".repeat(2 * 1024 * 1024);

        let invented: Vec<String> = (0..64).map(|i| format!("nobody-{i}")).collect();
        for targets in [invented.as_slice(), &["host".to_owned()]] {
            let result = Router::route(
                &pool,
                &PeerId("p2".into()),
                ConnectionId(11),
                &data,
                Some(targets),
                1,
            );
            assert!(result.is_none());
        }
    }

    #[test]
    fn targeted_reaches_who_is_there_once() {
        let pool = make_pool_with_peers();
        let result = Router::route(
            &pool,
            &PeerId("host".into()),
            ConnectionId(1),
            "mixed",
            Some(&["p1".into(), "offline-peer".into(), "p1".into()]),
            10,
        );

        let result = result.expect("p1 is connected");
        assert_eq!(result.recipients, vec![ConnectionId(10)]);
    }

    #[test]
    fn route_returns_none_with_no_peers() {
        let pool = Pool::new(
            PoolId(Uuid::nil()),
            "empty".into(),
            ConnectionId(1),
            PeerId("host".into()),
            [0u8; 32],
            "Host".into(),
            10,
        );

        // Host broadcasts with no guests -- should return None.
        let result = Router::route(
            &pool,
            &PeerId("host".into()),
            ConnectionId(1),
            "lonely",
            None,
            1,
        );
        assert!(result.is_none());
    }
}
