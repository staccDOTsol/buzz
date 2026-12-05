//! The embedded Tor client: lifecycle, bootstrap supervision, and status.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use arti_client::config::TorClientConfigBuilder;
use arti_client::{HasKind, TorClient};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tor_keymgr::config::ArtiKeystoreKind;
use tor_rtcompat::tokio::TokioRustlsRuntime;
use tracing::{error, warn};

use crate::config::{TorNodeConfig, MAX_ONION_SERVICES};
use crate::retry::Backoff;
use crate::service::{host_service, OnionService};

/// The async runtime arti runs on: tokio with rustls.
pub type TorRuntime = TokioRustlsRuntime;

/// Why a Tor node could not start or host a service.
#[derive(Debug, Error)]
pub enum TorError {
    /// The directories or bootstrap limits are not usable.
    #[error("invalid Tor configuration: {0}")]
    Config(String),
    /// This thread is not running on a tokio runtime.
    #[error("Tor needs a tokio runtime: {0}")]
    Runtime(String),
    /// The client could not be created.
    #[error("could not start the Tor client: {0}")]
    Client(String),
    /// The onion service could not be launched.
    #[error("could not launch the onion service: {0}")]
    Service(String),
    /// The forwarder from the onion to the local service could not be built.
    #[error("could not build the onion forwarder: {0}")]
    Forwarder(String),
    /// The service nickname is not accepted.
    #[error("invalid onion service nickname: {0}")]
    Nickname(String),
    /// The node already hosts [`MAX_ONION_SERVICES`] onion services.
    #[error("this node already hosts {MAX_ONION_SERVICES} onion services")]
    AtCapacity,
}

/// Where the node is in joining the Tor network.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "state")]
pub enum TorStatus {
    /// Joining the network; this is attempt number `attempt`.
    Bootstrapping {
        /// The attempt count, starting at 1.
        attempt: u32,
    },
    /// On the network. Onion services are reachable and stay so.
    Bootstrapped,
    /// An attempt failed. The next begins after `delay_ms`.
    Retrying {
        /// The attempt that just failed.
        attempt: u32,
        /// Milliseconds until the next attempt.
        delay_ms: u64,
    },
    /// Every attempt failed. Nothing is reachable until the node restarts.
    Failed {
        /// How many attempts were made. Zero means the supervisor itself
        /// stopped before reporting a result.
        attempts: u32,
    },
}

/// An embedded Tor client that hosts onion services.
///
/// Starting a node does not wait for the network. It begins joining in the
/// background and reports progress through [`Self::status`], so a relay can
/// serve over its public URL while Tor connects, and still comes up where Tor
/// is unreachable.
///
/// A node holds its services' state for the life of the process: start one
/// node per state directory per process, the way a relay restart does.
pub struct TorNode {
    client: Arc<TorClient<TorRuntime>>,
    runtime: TorRuntime,
    status: watch::Receiver<TorStatus>,
    tasks: Mutex<Vec<JoinHandle<()>>>,
    hosted: AtomicUsize,
}

impl TorNode {
    /// Create the client and begin joining the Tor network in the background.
    pub async fn start(config: TorNodeConfig) -> Result<Self, TorError> {
        let mut builder =
            TorClientConfigBuilder::from_directories(&config.state_dir, &config.cache_dir);
        // An in-memory keystore: each service is handed its identity key
        // explicitly, so a copy on disk could only collide with that key on
        // restart or outlive a rotation.
        builder
            .storage()
            .keystore()
            .primary()
            .kind(ArtiKeystoreKind::Ephemeral.into());
        let tor_config = builder
            .build()
            .map_err(|error| TorError::Config(error.to_string()))?;
        let runtime =
            TorRuntime::current().map_err(|error| TorError::Runtime(error.to_string()))?;
        let client = TorClient::with_runtime(runtime.clone())
            .config(tor_config)
            .create_unbootstrapped_async()
            .await
            .map_err(|error| TorError::Client(error.to_string()))?;

        let (status, status_rx) = watch::channel(TorStatus::Bootstrapping { attempt: 1 });
        let supervisor = tokio::spawn(supervise(
            Arc::clone(&client),
            config.bootstrap_timeout,
            config.bootstrap_attempts,
            status,
        ));
        Ok(Self {
            client,
            runtime,
            status: status_rx,
            tasks: Mutex::new(vec![supervisor]),
            hosted: AtomicUsize::new(0),
        })
    }

    /// Host every port of `identity`'s onion address at the local `target`.
    ///
    /// The service runs until the node drops. Its address is known at once,
    /// before the network is joined: it is derived from the key alone.
    pub fn host(
        &self,
        identity: &buzz_identity::Ed25519KeyPair,
        target: std::net::SocketAddr,
        nickname: &str,
    ) -> Result<OnionService, TorError> {
        // Take a slot before launching, so two callers cannot both pass the cap.
        if self.hosted.fetch_add(1, Ordering::AcqRel) >= MAX_ONION_SERVICES {
            self.hosted.fetch_sub(1, Ordering::AcqRel);
            return Err(TorError::AtCapacity);
        }
        match host_service(
            &self.client,
            self.runtime.clone(),
            identity,
            target,
            nickname,
        ) {
            Ok(forward) => {
                self.track(forward.task);
                Ok(forward.service)
            }
            Err(error) => {
                self.hosted.fetch_sub(1, Ordering::AcqRel);
                Err(error)
            }
        }
    }

    /// The latest known progress joining the network.
    pub fn status(&self) -> TorStatus {
        *self.status.borrow()
    }

    /// A receiver of progress joining the network, for a caller that reports
    /// the node's status without holding the node. It keeps the last state
    /// after the node is dropped.
    #[must_use]
    pub fn bootstrap_progress(&self) -> watch::Receiver<TorStatus> {
        self.status.clone()
    }

    /// Resolve once the node is on the network, or when it has given up.
    pub async fn bootstrapped(&self) -> Result<(), TorStatus> {
        let mut status = self.status.clone();
        loop {
            let current = *status.borrow_and_update();
            match current {
                TorStatus::Bootstrapped => return Ok(()),
                TorStatus::Failed { .. } => return Err(current),
                TorStatus::Bootstrapping { .. } | TorStatus::Retrying { .. } => {}
            }
            if status.changed().await.is_err() {
                // Only the supervisor holds the sender; it ended without a result.
                return Err(TorStatus::Failed { attempts: 0 });
            }
        }
    }

    /// Keep a background task alive for as long as the node.
    fn track(&self, task: JoinHandle<()>) {
        self.tasks
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(task);
    }
}

impl Drop for TorNode {
    fn drop(&mut self) {
        let mut tasks = self.tasks.lock().unwrap_or_else(PoisonError::into_inner);
        for task in tasks.drain(..) {
            task.abort();
        }
    }
}

/// Join the Tor network, retrying with backoff until it works or the attempts
/// run out. Reports each step on `status`; the final state is always either
/// `Bootstrapped` or `Failed`.
async fn supervise(
    client: Arc<TorClient<TorRuntime>>,
    timeout: Duration,
    attempts: u32,
    status: watch::Sender<TorStatus>,
) {
    let mut backoff = Backoff::default();
    for attempt in 1..=attempts {
        let _ = status.send(TorStatus::Bootstrapping { attempt });
        match tokio::time::timeout(timeout, client.bootstrap()).await {
            Ok(Ok(())) => {
                let _ = status.send(TorStatus::Bootstrapped);
                return;
            }
            Ok(Err(error)) => warn!(
                attempt,
                attempts,
                kind = %error.kind(),
                "Tor bootstrap attempt failed"
            ),
            Err(_) => warn!(attempt, attempts, "Tor bootstrap attempt timed out"),
        }
        if attempt < attempts {
            let delay = backoff.wait();
            let _ = status.send(TorStatus::Retrying {
                attempt,
                delay_ms: u64::try_from(delay.as_millis()).unwrap_or(u64::MAX),
            });
            tokio::time::sleep(delay).await;
        }
    }
    error!(
        attempts,
        "Tor bootstrap failed on every attempt; no onion service is reachable"
    );
    let _ = status.send(TorStatus::Failed { attempts });
}

#[cfg(test)]
mod tests {
    use tor_hscrypto::pk::{HsId, HsIdKey, HsIdKeypair};

    use super::*;

    #[test]
    fn the_latest_status_wins() {
        let (tx, rx) = watch::channel(TorStatus::Bootstrapping { attempt: 1 });
        assert_eq!(rx.borrow().clone(), TorStatus::Bootstrapping { attempt: 1 });
        let _ = tx.send(TorStatus::Bootstrapped);
        assert_eq!(rx.borrow().clone(), TorStatus::Bootstrapped);
    }

    #[test]
    fn status_serializes_as_a_tagged_state() {
        let json = serde_json::to_value(TorStatus::Retrying {
            attempt: 2,
            delay_ms: 1500,
        })
        .expect("serialize");
        assert_eq!(
            json,
            serde_json::json!({ "state": "retrying", "attempt": 2, "delay_ms": 1500 })
        );
    }

    /// Offline: the address we derive and the address arti derives from one
    /// key are the same bytes. arti logs onion addresses through `safelog`,
    /// so its own rendering is the reference.
    #[test]
    fn our_onion_address_is_arti_onion_address() {
        for seed in [0u8, 7, 255] {
            let identity = buzz_identity::Ed25519KeyPair::from_seed([seed; 32]);
            let keypair = tor_llcrypto::pk::ed25519::Keypair::from_bytes(&identity.to_seed());
            let keypair =
                HsIdKeypair::from(tor_llcrypto::pk::ed25519::ExpandedKeypair::from(&keypair));
            let arti =
                safelog::DisplayRedacted::display_unredacted(&HsId::from(HsIdKey::from(&keypair)))
                    .to_string();
            assert_eq!(arti, identity.public_key().onion_address());
        }
    }

    /// Joins the real Tor network, hosts a local port, then does it again in a
    /// new process on the same directories — the shape of a relay restart.
    ///
    /// Ignored by default: it needs network egress to Tor. Run with
    /// `cargo test -p buzz-tor -- --ignored`.
    #[tokio::test]
    #[ignore = "joins the live Tor network"]
    async fn live_node_joins_hosts_and_survives_a_process_restart() {
        const PHASE: &str = "BUZZ_TOR_LIVE_PHASE";
        const DIRS: &str = "BUZZ_TOR_LIVE_DIRS";
        match std::env::var(PHASE).as_deref() {
            Err(_) => {
                let dirs = tempfile::tempdir().expect("temp dir");
                live_phase(dirs.path()).await;
                let restart =
                    std::process::Command::new(std::env::current_exe().expect("test binary"))
                        .args([
                            "--exact",
                            "node::tests::live_node_joins_hosts_and_survives_a_process_restart",
                        ])
                        .env(PHASE, "2")
                        .env(DIRS, dirs.path())
                        .env("RUST_BACKTRACE", "1")
                        .output()
                        .expect("run the restart phase");
                assert!(
                    restart.status.success(),
                    "the restart phase failed:\n{}{}",
                    String::from_utf8_lossy(&restart.stdout),
                    String::from_utf8_lossy(&restart.stderr)
                );
            }
            Ok("2") => {
                let dirs = std::env::var_os(DIRS).expect("the first phase names the directories");
                live_phase(std::path::Path::new(&dirs)).await;
            }
            Ok(other) => panic!("unknown {PHASE} {other}"),
        }
    }

    /// Start a node in `dirs`, host an onion, join the network, and check that
    /// arti publishes the address our key derives.
    async fn live_phase(dirs: &std::path::Path) {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let node = TorNode::start(TorNodeConfig::new(dirs.join("state"), dirs.join("cache")))
            .await
            .expect("start");
        let identity = buzz_identity::Ed25519KeyPair::from_seed([7u8; 32]);
        let target: std::net::SocketAddr = "127.0.0.1:18099".parse().expect("addr");
        let service = node.host(&identity, target, "buzz-test").expect("host");
        assert_eq!(
            service.onion_address(),
            identity.public_key().onion_address()
        );
        assert_eq!(service.target(), target);
        tokio::time::timeout(Duration::from_secs(90), node.bootstrapped())
            .await
            .expect("bootstrap within 90s")
            .expect("bootstrapped");
        assert_eq!(node.status(), TorStatus::Bootstrapped);
        let mut published = None;
        for _ in 0..40 {
            published = service.published_onion_address();
            if published.is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        assert_eq!(
            published.as_deref(),
            Some(identity.public_key().onion_address().as_str())
        );
    }
}
