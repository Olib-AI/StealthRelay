//! What a member sent toward one destination and the destination has not
//! taken yet.

use std::sync::{Mutex, PoisonError};

use bytes::{Bytes, BytesMut};
use tokio::sync::Notify;

/// Credit a member takes for granted when it opens a stream. The relay grants
/// `initial_receive_window` on top once the destination has answered.
const WINDOW_BEFORE_THE_FIRST_GRANT: usize = 256 * 1024;

/// Written to the destination in one go. Credit is granted after each.
const PIECE: usize = 32 * 1024;

/// Bytes of a TCP stream, in order. None is ever dropped: that would damage
/// the stream without anyone noticing.
pub struct Upload {
    state: Mutex<State>,
    changed: Notify,
    limit: usize,
}

#[derive(Default)]
struct State {
    waiting: BytesMut,
    /// The piece handed out last is still being written.
    writing: bool,
    ended: bool,
}

/// The member sent more than its credit allows.
#[derive(Debug, PartialEq, Eq)]
pub struct Overflow;

impl Upload {
    pub fn new(initial_receive_window: u32) -> Self {
        Self {
            state: Mutex::default(),
            changed: Notify::new(),
            limit: WINDOW_BEFORE_THE_FIRST_GRANT + initial_receive_window as usize,
        }
    }

    pub fn push(&self, data: &[u8]) -> Result<(), Overflow> {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if state.ended {
            return Ok(());
        }
        if state.waiting.len() + data.len() > self.limit {
            return Err(Overflow);
        }
        state.waiting.extend_from_slice(data);
        drop(state);
        self.changed.notify_one();
        Ok(())
    }

    /// The member closed the stream. Returns whether something it sent before
    /// still has to be written.
    pub fn end(&self) -> bool {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.ended = true;
        let is_unfinished = state.writing || !state.waiting.is_empty();
        drop(state);
        self.changed.notify_one();
        is_unfinished
    }

    /// The next piece, once there is one. `None` after the last. Asking for it
    /// means the one before has been written.
    pub async fn next(&self) -> Option<Bytes> {
        loop {
            {
                let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
                state.writing = !state.waiting.is_empty();
                if state.writing {
                    let length = state.waiting.len().min(PIECE);
                    return Some(state.waiting.split_to(length).freeze());
                }
                if state.ended {
                    return None;
                }
            }
            self.changed.notified().await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn hands_out_every_byte_in_order_and_then_ends() {
        let upload = Upload::new(0);
        let sent: Vec<u8> = (0..100_000_u32).map(|i| (i % 251) as u8).collect();
        for piece in sent.chunks(7) {
            upload.push(piece).unwrap();
        }
        assert!(upload.end());
        upload.push(b"after the end").unwrap();

        let mut written = Vec::new();
        while let Some(piece) = upload.next().await {
            assert!(piece.len() <= PIECE);
            written.extend_from_slice(&piece);
        }
        assert_eq!(written, sent);
        assert!(!upload.end());
    }

    #[test]
    fn takes_what_a_member_may_send_and_refuses_more() {
        let upload = Upload::new(1000);
        upload
            .push(&vec![0; WINDOW_BEFORE_THE_FIRST_GRANT])
            .unwrap();
        upload.push(&[0; 1000]).unwrap();
        assert_eq!(upload.push(&[0]), Err(Overflow));
    }

    #[tokio::test]
    async fn a_piece_being_written_is_unfinished() {
        let upload = Upload::new(0);
        upload.push(b"last words").unwrap();
        upload.next().await.unwrap();
        assert!(upload.end());
        assert_eq!(upload.next().await, None);
        assert!(!upload.end());
    }
}
