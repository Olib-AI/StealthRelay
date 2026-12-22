//! Hands each connection's frames to the handler in the order they arrived.
//!
//! A client sends its frames in an order that means something: a host says yes to a join and then
//! ends the link it used. Handling each frame in its own task lets the second overtake the first,
//! and the person the host just let in is told their link is no longer valid. So one connection's
//! frames run one at a time, while different connections still run side by side.
//!
//! Tunnel frames have an order of their own. A stream's first bytes come right behind the frame that
//! opens it, and must find it open. Neither they nor a pool's messages wait for the other.

use std::collections::HashMap;
use std::future::Future;
use std::sync::Arc;

use stealthos_core::types::ConnectionId;
use stealthos_transport::RemoteAddr;
use tokio::sync::mpsc;

/// One frame from one connection.
pub struct Frame {
    pub connection_id: ConnectionId,
    pub remote_addr: RemoteAddr,
    pub message: Message,
}

pub enum Message {
    Text(String),
    /// Always the tunnel's.
    Binary(bytes::Bytes),
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum Lane {
    Pool,
    Tunnel,
}

impl Message {
    fn lane(&self) -> Lane {
        match self {
            Self::Text(text) if !text.contains("tunnel_") => Lane::Pool,
            _ => Lane::Tunnel,
        }
    }
}

/// Runs `handle` for each frame, in arrival order per connection.
pub struct ConnectionDispatcher<H> {
    handle: Arc<H>,
    queues: HashMap<(ConnectionId, Lane), mpsc::UnboundedSender<Frame>>,
}

impl<H, Fut> ConnectionDispatcher<H>
where
    H: Fn(Frame) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    pub fn new(handle: H) -> Self {
        Self {
            handle: Arc::new(handle),
            queues: HashMap::new(),
        }
    }

    /// Queues a frame behind the ones its connection already sent.
    pub fn dispatch(&mut self, frame: Frame) {
        let key = (frame.connection_id, frame.message.lane());
        let queue = self.queues.entry(key).or_insert_with(|| {
            let (sender, mut receiver) = mpsc::unbounded_channel::<Frame>();
            let handle = Arc::clone(&self.handle);
            tokio::spawn(async move {
                while let Some(frame) = receiver.recv().await {
                    handle(frame).await;
                }
            });
            sender
        });
        // The worker lives as long as its sender, so this can't fail while the entry exists.
        let _ = queue.send(frame);
    }

    /// The connection is gone. What it already sent still runs, then its worker ends.
    pub fn forget(&mut self, connection_id: ConnectionId) {
        self.queues.remove(&(connection_id, Lane::Pool));
        self.queues.remove(&(connection_id, Lane::Tunnel));
    }

    #[cfg(test)]
    fn queue_count(&self) -> usize {
        self.queues.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    use std::time::Duration;

    fn frame(connection: u64, message: &str) -> Frame {
        Frame {
            connection_id: ConnectionId(connection),
            remote_addr: RemoteAddr::from(std::net::SocketAddr::from(([127, 0, 0, 1], 1))),
            message: Message::Text(message.to_owned()),
        }
    }

    /// A frame called "slow" takes a while. Records when each finishes.
    fn recording_dispatcher(
        log: &Arc<Mutex<Vec<String>>>,
    ) -> ConnectionDispatcher<
        impl Fn(Frame) -> std::pin::Pin<Box<dyn Future<Output = ()> + Send>> + Send + Sync + 'static,
    > {
        let log = Arc::clone(log);
        ConnectionDispatcher::new(move |frame: Frame| {
            let log = Arc::clone(&log);
            Box::pin(async move {
                let text = match frame.message {
                    Message::Text(text) => text,
                    Message::Binary(data) => format!("{} bytes", data.len()),
                };
                if text.contains("slow") {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                log.lock().unwrap().push(text);
            }) as std::pin::Pin<Box<dyn Future<Output = ()> + Send>>
        })
    }

    #[tokio::test]
    async fn a_connections_frames_run_in_the_order_they_came() {
        let log = Arc::new(Mutex::new(Vec::new()));
        let mut dispatcher = recording_dispatcher(&log);
        dispatcher.dispatch(frame(1, "slow join_approval"));
        dispatcher.dispatch(frame(1, "revoke_invitation"));
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(
            *log.lock().unwrap(),
            vec!["slow join_approval", "revoke_invitation"]
        );
    }

    #[tokio::test]
    async fn one_connection_does_not_wait_for_another() {
        let log = Arc::new(Mutex::new(Vec::new()));
        let mut dispatcher = recording_dispatcher(&log);
        dispatcher.dispatch(frame(1, "slow first"));
        dispatcher.dispatch(frame(2, "second"));
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(*log.lock().unwrap(), vec!["second", "slow first"]);
    }

    #[tokio::test]
    async fn tunnel_frames_do_not_hold_up_a_pools_messages() {
        let log = Arc::new(Mutex::new(Vec::new()));
        let mut dispatcher = recording_dispatcher(&log);
        dispatcher.dispatch(frame(1, "slow tunnel_open"));
        dispatcher.dispatch(frame(1, "forward"));
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(*log.lock().unwrap(), vec!["forward", "slow tunnel_open"]);
    }

    #[tokio::test]
    async fn a_streams_first_bytes_do_not_overtake_its_open() {
        let log = Arc::new(Mutex::new(Vec::new()));
        let mut dispatcher = recording_dispatcher(&log);
        dispatcher.dispatch(frame(1, "slow tunnel_open"));
        dispatcher.dispatch(Frame {
            message: Message::Binary(vec![0; 9].into()),
            ..frame(1, "")
        });
        dispatcher.dispatch(frame(1, "tunnel_close"));
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(
            *log.lock().unwrap(),
            vec!["slow tunnel_open", "9 bytes", "tunnel_close"]
        );
        dispatcher.forget(ConnectionId(1));
        assert_eq!(dispatcher.queue_count(), 0);
    }

    #[tokio::test]
    async fn what_a_gone_connection_sent_still_runs_and_its_queue_goes() {
        let log = Arc::new(Mutex::new(Vec::new()));
        let mut dispatcher = recording_dispatcher(&log);
        dispatcher.dispatch(frame(1, "slow last words"));
        assert_eq!(dispatcher.queue_count(), 1);
        dispatcher.forget(ConnectionId(1));
        assert_eq!(dispatcher.queue_count(), 0);
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(*log.lock().unwrap(), vec!["slow last words"]);
    }
}
