//! Settings for an embedded Tor client.

use std::path::PathBuf;
use std::time::Duration;

/// How long one bounded wait on the client joining the Tor network may take
/// by default.
pub const DEFAULT_BOOTSTRAP_TIMEOUT: Duration = Duration::from_secs(60);
/// How many bounded waits on the client joining the Tor network a node makes
/// before it reports that it has stopped waiting.
pub const DEFAULT_BOOTSTRAP_ATTEMPTS: u32 = 5;
/// The most onion services one node hosts. Each costs its own circuits and
/// periodic descriptor uploads.
pub const MAX_ONION_SERVICES: usize = 8;

/// Where a node keeps its state and how hard it tries to join the network.
///
/// The client creates `state_dir` and `cache_dir` when they are missing, with
/// the private permissions Tor requires, so they need only a parent that
/// exists. `state_dir` holds guards and connection history; `cache_dir`
/// holds the directory documents downloaded from the network. Neither holds
/// an identity key.
#[derive(Clone, Debug)]
pub struct TorNodeConfig {
    /// Client state: guards and connection history.
    pub state_dir: PathBuf,
    /// Downloaded directory documents.
    pub cache_dir: PathBuf,
    /// How long one bounded wait on the client joining the network may take.
    pub bootstrap_timeout: Duration,
    /// How many bounded waits to make before the node reports
    /// [`crate::TorStatus::Failed`]. The client goes on joining either way.
    pub bootstrap_attempts: u32,
}

impl TorNodeConfig {
    /// Use these directories and the default bootstrap limits.
    #[must_use]
    pub fn new(state_dir: impl Into<PathBuf>, cache_dir: impl Into<PathBuf>) -> Self {
        Self {
            state_dir: state_dir.into(),
            cache_dir: cache_dir.into(),
            bootstrap_timeout: DEFAULT_BOOTSTRAP_TIMEOUT,
            bootstrap_attempts: DEFAULT_BOOTSTRAP_ATTEMPTS,
        }
    }

    /// Bound each wait for the network to `timeout` and stop waiting after
    /// `attempts` of them. Both must be nonzero, or the node could never
    /// report a result.
    pub fn bootstrap(mut self, timeout: Duration, attempts: u32) -> Result<Self, String> {
        if timeout.is_zero() {
            return Err("bootstrap timeout must be greater than zero".to_owned());
        }
        if attempts == 0 {
            return Err("bootstrap attempts must be at least one".to_owned());
        }
        self.bootstrap_timeout = timeout;
        self.bootstrap_attempts = attempts;
        Ok(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_are_the_documented_limits() {
        let config = TorNodeConfig::new("/state", "/cache");
        assert_eq!(config.bootstrap_timeout, DEFAULT_BOOTSTRAP_TIMEOUT);
        assert_eq!(config.bootstrap_attempts, DEFAULT_BOOTSTRAP_ATTEMPTS);
        assert_eq!(config.state_dir, PathBuf::from("/state"));
        assert_eq!(config.cache_dir, PathBuf::from("/cache"));
    }

    #[test]
    fn bootstrap_bounds_must_be_usable() {
        let config = TorNodeConfig::new("/state", "/cache")
            .bootstrap(Duration::from_secs(5), 2)
            .expect("valid bounds");
        assert_eq!(config.bootstrap_timeout, Duration::from_secs(5));
        assert_eq!(config.bootstrap_attempts, 2);
        assert!(TorNodeConfig::new("/state", "/cache")
            .bootstrap(Duration::ZERO, 2)
            .is_err());
        assert!(TorNodeConfig::new("/state", "/cache")
            .bootstrap(Duration::from_secs(5), 0)
            .is_err());
    }
}
