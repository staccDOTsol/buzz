//! The embedded Tor client: lifecycle, bootstrap supervision, and status.

use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use arti_client::config::TorClientConfigBuilder;
use arti_client::TorClient;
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
    /// Joining the network. This is attempt number `attempt`: one of the
    /// bounded waits the node makes on the client's own joining, which goes
    /// on across all of them.
    Bootstrapping {
        /// The attempt count, starting at 1.
        attempt: u32,
    },
    /// On the network. Each hosted onion reports its own progress from here,
    /// in [`OnionService::state`].
    Bootstrapped,
    /// A wait ended without joining. The next begins after `delay_ms`.
    Retrying {
        /// The attempt that just ended.
        attempt: u32,
        /// Milliseconds until the next attempt.
        delay_ms: u64,
    },
    /// Every attempt ended without joining. The client keeps joining in the
    /// background, and this becomes [`Self::Bootstrapped`] if it gets
    /// through; nothing is reachable until then. A node that is dropped here
    /// stays here.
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
        let client = Arc::clone(&node.client);
        let supervisor = tokio::spawn(async move {
            join_with(
                || async { client.bootstrap().await.map_err(|error| error.to_string()) },
                config.bootstrap_timeout,
                config.bootstrap_attempts,
                status,
            )
            .await
        });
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

    /// Resolve once the node is on the network, or when it has stopped
    /// waiting to be.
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

/// Join the Tor network, waiting on the client's bootstrap in `attempts`
/// bounded stretches of at most `timeout` each, spaced by backoff. Reports
/// each step on `status`.
///
/// One call to `bootstrap` is awaited to completion, whatever the stretches:
/// a stretch that ends does not end the call. arti's bootstrap cannot be
/// cancelled and called again. A call dropped while it waits leaves its
/// download running, and the next call sees that download, answers "Attempted
/// to bootstrap twice; ignoring." with success, and leaves the client off the
/// network. Only a call that itself failed is made again.
///
/// When every stretch ends first, the status is [`TorStatus::Failed`], and it
/// becomes [`TorStatus::Bootstrapped`] if the call gets through after all.
async fn join_with<F, Fut>(
    bootstrap: F,
    timeout: Duration,
    attempts: u32,
    status: watch::Sender<TorStatus>,
) where
    F: Fn() -> Fut,
    Fut: Future<Output = Result<(), String>>,
{
    let mut backoff = Backoff::default();
    let mut call: Option<Pin<Box<Fut>>> = None;
    for attempt in 1..=attempts {
        let waiting = call.get_or_insert_with(|| Box::pin(bootstrap()));
        let _ = status.send(TorStatus::Bootstrapping { attempt });
        match tokio::time::timeout(timeout, waiting.as_mut()).await {
            Ok(Ok(())) => {
                let _ = status.send(TorStatus::Bootstrapped);
                return;
            }
            Ok(Err(error)) => {
                warn!(
                    attempt,
                    attempts,
                    error = %error,
                    "Tor bootstrap call failed"
                );
                // The call is over, so the next attempt makes a new one.
                call = None;
            }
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
        "Tor bootstrap failed on every attempt; the client keeps joining in the background"
    );
    let _ = status.send(TorStatus::Failed { attempts });
    // The last stretch ended, not the call: the client goes on joining, and the
    // status has to say so if it gets through.
    if let Some(call) = call {
        match call.await {
            Ok(()) => {
                let _ = status.send(TorStatus::Bootstrapped);
            }
            Err(error) => warn!(
                %error,
                "Tor bootstrap call failed after every attempt timed out"
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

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

    /// A bootstrap call that behaves like arti's: the first one waits until
    /// `through` says the client is on the network, and any later one answers
    /// success at once, because the first one's download is still running.
    fn arti_like(
        calls: Arc<AtomicUsize>,
        through: watch::Receiver<bool>,
    ) -> impl Fn() -> Pin<Box<dyn Future<Output = Result<(), String>> + Send>> {
        move || {
            let first = calls.fetch_add(1, Ordering::SeqCst) == 0;
            let mut through = through.clone();
            Box::pin(async move {
                if !first {
                    return Ok(());
                }
                loop {
                    if *through.borrow_and_update() {
                        return Ok(());
                    }
                    through
                        .changed()
                        .await
                        .map_err(|_| "the test stopped reporting".to_owned())?;
                }
            })
        }
    }

    /// Join under `join_with` and return the supervisor, the status after
    /// `for_seconds` of virtual time have run, and every state seen by then.
    async fn joined_for<F, Fut>(
        bootstrap: F,
        timeout: Duration,
        attempts: u32,
        for_seconds: u64,
    ) -> (
        tokio::task::JoinHandle<()>,
        watch::Receiver<TorStatus>,
        Vec<TorStatus>,
    )
    where
        F: Fn() -> Fut + Send + 'static,
        Fut: Future<Output = Result<(), String>> + Send + 'static,
    {
        let (status, mut seen) = watch::channel(TorStatus::Bootstrapping { attempt: 1 });
        let supervisor = tokio::spawn(join_with(bootstrap, timeout, attempts, status));
        let deadline = tokio::time::Instant::now() + Duration::from_secs(for_seconds);
        let mut log = vec![*seen.borrow_and_update()];
        while let Ok(Ok(())) = tokio::time::timeout_at(deadline, seen.changed()).await {
            // A receiver keeps the latest value, so a state that was replaced
            // before this task ran is not in `log`, and a repeated one is.
            let state = *seen.borrow_and_update();
            if log.last() != Some(&state) {
                log.push(state);
            }
        }
        (supervisor, seen, log)
    }

    /// Pin: a wait that ends does not end the call, and nothing short of the
    /// call completing says the node is on the network.
    ///
    /// Mutation: call `bootstrap` again on each attempt, as a retry loop
    /// naturally would → the arti-like second call answers success at once,
    /// the call count is 2, and the log claims `Bootstrapped` before `through`
    /// → RED.
    #[tokio::test(start_paused = true)]
    async fn a_wait_that_ends_neither_ends_the_call_nor_joins_the_network() {
        let calls = Arc::new(AtomicUsize::new(0));
        let (through, through_rx) = watch::channel(false);
        let (supervisor, mut seen, log) = joined_for(
            arti_like(Arc::clone(&calls), through_rx),
            Duration::from_secs(30),
            3,
            200,
        )
        .await;
        assert_eq!(calls.load(Ordering::SeqCst), 1, "a call was made again");
        assert_eq!(
            log.last(),
            Some(&TorStatus::Failed { attempts: 3 }),
            "{log:?}"
        );
        assert!(!log.contains(&TorStatus::Bootstrapped), "{log:?}");
        assert_eq!(
            log.iter()
                .filter(|state| matches!(state, TorStatus::Retrying { .. }))
                .count(),
            2,
            "{log:?}"
        );
        assert!(!supervisor.is_finished(), "the call is still out there");

        // The client gets through after every wait ended: the status says so.
        through.send(true).expect("a supervisor");
        let deadline = tokio::time::Instant::now() + Duration::from_secs(1);
        while *seen.borrow() != TorStatus::Bootstrapped {
            tokio::time::timeout_at(deadline, seen.changed())
                .await
                .expect("the late join is reported")
                .expect("a supervisor");
        }
        assert_eq!(calls.load(Ordering::SeqCst), 1, "still one call");
        supervisor.await.expect("the supervisor ends");
    }

    /// Pin: a join slower than one wait is still the first call, reported on
    /// the wait during which it completes.
    ///
    /// Mutation: call `bootstrap` again on each attempt → the count is 2, and
    /// `Bootstrapped` arrives during the first wait after the timeout rather
    /// than at the 45th second → RED.
    #[tokio::test(start_paused = true)]
    async fn a_slow_join_is_reported_on_a_later_wait_from_the_same_call() {
        let calls = Arc::new(AtomicUsize::new(0));
        let (through, through_rx) = watch::channel(false);
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(45)).await;
            let _ = through.send(true);
        });
        let (supervisor, seen, log) = joined_for(
            arti_like(Arc::clone(&calls), through_rx),
            Duration::from_secs(30),
            3,
            60,
        )
        .await;
        assert_eq!(*seen.borrow(), TorStatus::Bootstrapped);
        assert_eq!(log.last(), Some(&TorStatus::Bootstrapped), "{log:?}");
        assert_eq!(
            log.iter()
                .filter(|state| matches!(state, TorStatus::Bootstrapping { .. }))
                .count(),
            2,
            "{log:?}"
        );
        assert!(
            log.iter()
                .any(|state| matches!(state, TorStatus::Retrying { attempt: 1, .. })),
            "{log:?}"
        );
        assert_eq!(calls.load(Ordering::SeqCst), 1, "a call was made again");
        assert!(supervisor.is_finished(), "nothing is left to wait for");
    }

    /// Pin: a call the client itself gave up is made again on the next
    /// attempt, because that call is over.
    #[tokio::test(start_paused = true)]
    async fn a_call_that_failed_is_made_again() {
        let calls = Arc::new(AtomicUsize::new(0));
        let bootstrap = {
            let calls = Arc::clone(&calls);
            move || {
                let first = calls.fetch_add(1, Ordering::SeqCst) == 0;
                Box::pin(async move {
                    if first {
                        Err("cannot advance the directory state".to_owned())
                    } else {
                        Ok(())
                    }
                })
            }
        };
        let (supervisor, seen, log) = joined_for(bootstrap, Duration::from_secs(30), 3, 60).await;
        assert_eq!(*seen.borrow(), TorStatus::Bootstrapped);
        assert_eq!(
            calls.load(Ordering::SeqCst),
            2,
            "the failed call was not made again"
        );
        assert_eq!(log.first(), Some(&TorStatus::Bootstrapping { attempt: 1 }));
        assert!(
            log.iter()
                .any(|state| matches!(state, TorStatus::Retrying { attempt: 1, .. })),
            "{log:?}"
        );
        assert!(supervisor.is_finished());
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
