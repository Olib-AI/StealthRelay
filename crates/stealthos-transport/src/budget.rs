//! How much one connection may send.
//!
//! Members of a pool are trusted by their host, not by the relay, which other
//! pools share. A connection over its budget is read more slowly: what it
//! sends waits in its own socket, and nobody else notices.

use std::time::Duration;

use tokio::time::Instant;

/// Seconds of budget a connection can save up and spend at once.
const BURST_SECS: f64 = 2.0;

/// What a connection may send per second. `0` means no limit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BudgetLimit {
    pub messages_per_second: u32,
    pub bytes_per_second: u32,
}

impl BudgetLimit {
    pub(crate) const fn times(self, factor: u32) -> Self {
        Self {
            messages_per_second: self.messages_per_second.saturating_mul(factor),
            bytes_per_second: self.bytes_per_second.saturating_mul(factor),
        }
    }
}

impl Default for BudgetLimit {
    /// A video call with 15 others is about 1,200 messages and 2.5 MB per
    /// second, since the app sends each frame to each of them.
    fn default() -> Self {
        Self {
            messages_per_second: 3000,
            bytes_per_second: 8 * 1024 * 1024,
        }
    }
}

/// Seconds of budget left for messages or for bytes. Negative when a message
/// took more than there was.
struct Allowance {
    per_second: f64,
    left: f64,
}

impl Allowance {
    fn new(per_second: u32) -> Self {
        Self {
            per_second: f64::from(per_second),
            left: BURST_SECS,
        }
    }

    fn spend(&mut self, amount: f64) {
        if self.per_second > 0.0 {
            self.left -= amount / self.per_second;
        }
    }
}

pub(crate) struct Budget {
    messages: Allowance,
    bytes: Allowance,
    updated: Instant,
    over_since: Option<Instant>,
}

impl Budget {
    pub(crate) fn new(limit: BudgetLimit) -> Self {
        Self {
            messages: Allowance::new(limit.messages_per_second),
            bytes: Allowance::new(limit.bytes_per_second),
            updated: Instant::now(),
            over_since: None,
        }
    }

    const fn left(&self) -> f64 {
        self.messages.left.min(self.bytes.left)
    }

    /// Account for a message that has arrived. It always counts as received;
    /// if it took more than there was, returns when to read the next one.
    pub(crate) fn spend(&mut self, bytes: usize) -> Option<Instant> {
        let now = Instant::now();
        let earned = now.duration_since(self.updated).as_secs_f64();
        self.updated = now;
        for allowance in [&mut self.messages, &mut self.bytes] {
            allowance.left = (allowance.left + earned).min(BURST_SECS);
        }
        if self.left() > BURST_SECS / 2.0 {
            self.over_since = None;
        }

        self.messages.spend(1.0);
        #[allow(clippy::cast_precision_loss)] // A message is far below 2^52 bytes.
        self.bytes.spend(bytes as f64);

        let owed = Duration::from_secs_f64((-self.left()).max(0.0));
        if owed.is_zero() {
            return None;
        }
        self.over_since.get_or_insert(now);
        Some(now + owed)
    }

    /// How long the connection has kept going over its budget, without a
    /// break to save up half of a burst again.
    pub(crate) fn over_for(&self) -> Duration {
        self.over_since
            .map_or(Duration::ZERO, |since| self.updated.duration_since(since))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PHOTO: usize = 2 * 1024 * 1024;

    /// The most a person can send: a video call with a full pool, in 16,000
    /// byte pieces that are 40,191 bytes on the wire, and a photo now and then.
    #[tokio::test(start_paused = true)]
    async fn a_video_call_and_photos_are_never_slowed() {
        const OTHERS: usize = 15;
        let mut budget = Budget::new(BudgetLimit::default());

        for tick in 0..50 * 60 {
            tokio::time::advance(Duration::from_millis(20)).await;
            for _ in 0..OTHERS {
                assert!(budget.spend(1_300).is_none(), "audio at {tick}");
            }
            // 15 frames per second, 300 kbit/s: a piece of 2.5 KB each.
            if tick % 3 == 0 {
                for _ in 0..OTHERS {
                    assert!(budget.spend(6_500).is_none(), "video at {tick}");
                }
            }
            // A key frame.
            if tick % 100 == 0 {
                for _ in 0..OTHERS {
                    assert!(budget.spend(40_191).is_none(), "key frame at {tick}");
                }
            }
            if tick % 250 == 0 {
                assert!(budget.spend(PHOTO).is_none(), "photo at {tick}");
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn more_than_the_budget_waits_until_it_is_paid_for() {
        let mut budget = Budget::new(BudgetLimit {
            messages_per_second: 10,
            bytes_per_second: 1000,
        });

        for _ in 0..20 {
            assert!(budget.spend(1).is_none());
        }
        let wait = budget.spend(1).expect("the 21st is over") - Instant::now();
        assert!(wait > Duration::from_millis(99) && wait < Duration::from_millis(101));

        tokio::time::advance(Duration::from_mins(1)).await;
        assert!(budget.spend(2000).is_none());
        let wait = budget.spend(500).expect("too many bytes") - Instant::now();
        assert!(wait > Duration::from_millis(499) && wait < Duration::from_millis(501));
    }

    #[tokio::test(start_paused = true)]
    async fn a_break_ends_the_count_of_going_over() {
        let mut budget = Budget::new(BudgetLimit {
            messages_per_second: 10,
            bytes_per_second: 0,
        });
        for _ in 0..100 {
            if let Some(until) = budget.spend(PHOTO) {
                tokio::time::sleep_until(until).await;
            }
        }
        assert!(budget.over_for() > Duration::from_secs(7));

        tokio::time::advance(Duration::from_secs(2)).await;
        budget.spend(PHOTO);
        assert_eq!(budget.over_for(), Duration::ZERO);
    }
}
