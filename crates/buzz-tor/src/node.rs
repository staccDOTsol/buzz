//! The embedded Tor client: lifecycle, bootstrap supervision, and status.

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
use crate::service::{host_service, OnionService, Running};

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
    /// On the network. Each hosted onion reports its own progress from here,
    /// in [`OnionService::state`].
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
///
/// The node also holds the services themselves. One stays up for exactly as
/// long as the node does, whatever a caller does with the
/// [`OnionService`] describing it.
pub struct TorNode {
    client: Arc<TorClient<TorRuntime>>,
    runtime: TorRuntime,
    status: watch::Receiver<TorStatus>,
    /// What keeps the node's work going: the bootstrap supervisor, and each
    /// service's forwarder.
    tasks: Mutex<Vec<JoinHandle<()>>>,
    /// Every service this node hosts. Dropping the node drops these, and that
    /// is what ends a service.
    services: Mutex<Vec<Running>>,
}

impl TorNode {
    /// Create the client and begin joining the Tor network in the background.
    pub async fn start(config: TorNodeConfig) -> Result<Self, TorError> {
        let (status, status_rx) = watch::channel(TorStatus::Bootstrapping { attempt: 1 });
        let node = Self::create(&config, status_rx).await?;
        let supervisor = tokio::spawn(supervise(
            Arc::clone(&node.client),
            config.bootstrap_timeout,
            config.bootstrap_attempts,
            status,
        ));
        node.track([supervisor]);
        Ok(node)
    }

    /// Create the client. It makes no connection until something joins the
    /// network for it, and reports `status` unchanged.
    async fn create(
        config: &TorNodeConfig,
        status: watch::Receiver<TorStatus>,
    ) -> Result<Self, TorError> {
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

        Ok(Self {
            client,
            runtime,
            status,
            tasks: Mutex::new(Vec::new()),
            services: Mutex::new(Vec::new()),
        })
    }

    /// Host every port of `identity`'s onion address at the local `target`.
    ///
    /// The service runs until the node is dropped, however the returned
    /// service is used or dropped. Its address is known at once, before the
    /// network is joined: it is derived from the key alone.
    pub fn host(
        &self,
        identity: &buzz_identity::Ed25519KeyPair,
        target: std::net::SocketAddr,
        nickname: &str,
    ) -> Result<OnionService, TorError> {
        // One lock takes the slot and keeps what fills it, so the node never
        // hosts past the cap and never loses a service by forgetting it.
        let mut services = self.services.lock().unwrap_or_else(PoisonError::into_inner);
        if services.len() >= MAX_ONION_SERVICES {
            return Err(TorError::AtCapacity);
        }
        let hosted = host_service(
            &self.client,
            self.runtime.clone(),
            identity,
            target,
            nickname,
        )?;
        self.track([hosted.forward]);
        services.push(hosted.running);
        Ok(hosted.view)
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

    /// Keep background tasks alive for as long as the node.
    fn track(&self, tasks: impl IntoIterator<Item = JoinHandle<()>>) {
        self.tasks
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .extend(tasks);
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
    use crate::OnionState;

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

    /// Wait for a hosted onion to reach `state`. Returns the state it was
    /// last seen in if it does not within `within`, or if nothing reports on
    /// it any more.
    async fn reaches(
        progress: &mut watch::Receiver<OnionState>,
        state: OnionState,
        within: Duration,
    ) -> Result<(), OnionState> {
        let deadline = tokio::time::Instant::now() + within;
        loop {
            let seen = *progress.borrow_and_update();
            if seen == state {
                return Ok(());
            }
            match tokio::time::timeout_at(deadline, progress.changed()).await {
                Ok(Ok(())) => {}
                Ok(Err(_)) | Err(_) => return Err(seen),
            }
        }
    }

    /// A node that never joins the network. A service it hosts can do no more
    /// than start and wait for a directory, which is all these tests need.
    async fn offline_node(dirs: &std::path::Path) -> TorNode {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let config = TorNodeConfig::new(dirs.join("state"), dirs.join("cache"));
        TorNode::create(
            &config,
            watch::channel(TorStatus::Bootstrapping { attempt: 1 }).1,
        )
        .await
        .expect("a client")
    }

    /// The relay keeps the address and a receiver of the state, not the
    /// service it was handed. Losing the service must not lose the onion:
    /// only the node ends it.
    #[tokio::test]
    async fn a_hosted_onion_ends_with_the_node_not_with_the_handle() {
        let dirs = tempfile::tempdir().expect("temp dir");
        let node = offline_node(dirs.path()).await;
        let identity = buzz_identity::Ed25519KeyPair::from_seed([7u8; 32]);
        let target: std::net::SocketAddr = "127.0.0.1:18099".parse().expect("addr");
        let service = node.host(&identity, target, "relay").expect("hosted");
        assert_eq!(service.state(), OnionState::Starting);
        let mut state = service.progress();
        drop(service);
        // Let anything that would end the service take its turn before reading.
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(*state.borrow(), OnionState::Starting, "with the node alive");
        drop(node);
        assert_eq!(
            reaches(&mut state, OnionState::Down, Duration::from_secs(30)).await,
            Ok(()),
            "with the node gone"
        );
    }

    #[tokio::test]
    async fn the_node_hosts_no_more_onions_than_the_cap() {
        let dirs = tempfile::tempdir().expect("temp dir");
        let node = offline_node(dirs.path()).await;
        let identity = buzz_identity::Ed25519KeyPair::from_seed([7u8; 32]);
        let target: std::net::SocketAddr = "127.0.0.1:18099".parse().expect("addr");
        for hosted in 0..MAX_ONION_SERVICES {
            node.host(&identity, target, &format!("relay-{hosted}"))
                .expect("within the cap");
        }
        assert!(matches!(
            node.host(&identity, target, "one-too-many"),
            Err(TorError::AtCapacity)
        ));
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

    /// Start a node in `dirs`, host an onion, join the network, and wait for
    /// Tor to report the service reachable.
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
        // `Reachable` is Tor's own report that its introduction points are up
        // and its descriptor is published. On a slow network that takes a
        // minute and more after the client is on the network.
        let mut state = service.progress();
        assert_eq!(
            reaches(&mut state, OnionState::Reachable, Duration::from_secs(180)).await,
            Ok(()),
            "once the node is on the network"
        );
        assert_eq!(service.state(), OnionState::Reachable);
    }
}
