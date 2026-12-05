//! How long a node waits before trying again to join the Tor network.

use std::time::Duration;

/// The wait before the first retry.
const INITIAL_DELAY: Duration = Duration::from_secs(1);
/// The wait never grows past this.
const MAX_DELAY: Duration = Duration::from_secs(60);

/// Doubling backoff with a random share added, capped at one minute.
///
/// Every relay restarts at once after a deployment, so retries without jitter
/// would all land on the Tor network in the same second. Each wait is its
/// base delay plus up to half of it again, chosen at random.
#[derive(Debug)]
pub struct Backoff {
    delay: Duration,
}

impl Default for Backoff {
    fn default() -> Self {
        Self {
            delay: INITIAL_DELAY,
        }
    }
}

impl Backoff {
    /// How long to wait before the next try: at least the current delay and
    /// less than one and a half times it. Each call doubles the delay, up to
    /// the cap.
    pub fn wait(&mut self) -> Duration {
        let jitter = rand::random_range(Duration::ZERO..self.delay / 2);
        let wait = self.delay + jitter;
        self.delay = (self.delay * 2).min(MAX_DELAY);
        wait
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_wait_is_at_least_the_delay_and_under_one_and_a_half() {
        let mut backoff = Backoff::default();
        for _ in 0..200 {
            let before = backoff.delay;
            let wait = backoff.wait();
            assert!(wait >= before, "{wait:?} < {before:?}");
            assert!(wait < before + before / 2, "{wait:?} is out of range");
        }
    }

    #[test]
    fn delays_double_then_stop_growing() {
        let mut backoff = Backoff::default();
        assert_eq!(backoff.delay, Duration::from_secs(1));
        for expected in [2, 4, 8, 16, 32, 60, 60, 60] {
            backoff.wait();
            assert_eq!(backoff.delay, Duration::from_secs(expected));
        }
    }

    #[test]
    fn jitter_actually_varies() {
        let mut seen = std::collections::HashSet::new();
        for _ in 0..64 {
            let mut backoff = Backoff {
                delay: Duration::from_secs(60),
            };
            seen.insert(backoff.wait());
        }
        assert!(seen.len() > 1, "jitter never varied across 64 draws");
    }
}
