//! Relay startup wiring for the onion service (`BUZZ_TOR` seam).
//!
//! [`boot_onion`] is the only place the relay constructs a Tor client. It
//! returns `None` — and touches nothing — when `BUZZ_TOR=off`, so a relay
//! with Tor off behaves exactly like one built before this module existed.
//! When on, it:
//!
//! 1. loads the onion identity: `BUZZ_ONION_SEED`, else the key it wrote to
//!    `BUZZ_TOR_DIR` on an earlier start, else a new key it writes there,
//! 2. starts an embedded Tor client and hosts the relay's own listener under
//!    that key's onion address, and
//! 3. binds the relay's Nostr key to the same Ed25519 key (NIP-EI).
//!
//! Joining the Tor network happens in the background under a bounded retry.
//! The onion address is known at once, because it is derived from the key
//! alone, so the relay advertises it before the network is joined and still
//! comes up where Tor is unreachable.

use std::io::{ErrorKind, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use buzz_core::kind::KIND_ED25519_IDENTITY;
use buzz_core::TenantContext;
use buzz_identity::Ed25519KeyPair;
use buzz_tor::{OnionState, TorNode, TorNodeConfig, TorStatus};
use tracing::{error, info, warn};

use crate::config::TorConfig;
use crate::state::AppState;

/// How long one bounded wait on the Tor client joining the network may take.
const BOOTSTRAP_TIMEOUT: Duration = Duration::from_secs(30);
/// How many bounded waits on the client joining the network the relay makes
/// before `/_status` reports that it has stopped waiting.
const BOOTSTRAP_ATTEMPTS: u32 = 3;
/// Attempts to store the relay's identity link, spaced by the retry backoff.
const LINK_ATTEMPTS: u32 = 5;
/// The file holding a generated onion identity inside `BUZZ_TOR_DIR`, as hex.
const IDENTITY_FILE: &str = "onion_identity";
/// The service nickname the Tor client files its service state under.
const SERVICE_NICKNAME: &str = "relay";

/// The relay's onion as request handling sees it: its address, the community
/// it serves, whether the relay's identity link is published, how far the
/// Tor client has got, and how far the hosted service has got.
///
/// It holds no client and no service, only their progress channels, so
/// admission, host resolution and the NIP-11 document read it without a Tor
/// network.
#[derive(Clone, Debug)]
pub struct OnionService {
    onion_address: String,
    community: Option<buzz_core::CommunityId>,
    link_published: Arc<AtomicBool>,
    bootstrap: tokio::sync::watch::Receiver<TorStatus>,
    hosted: tokio::sync::watch::Receiver<OnionState>,
}

impl OnionService {
    /// A service at `onion_address` that serves `community`, reporting
    /// `bootstrap` as its progress joining the Tor network and `hosted` as
    /// the state of the service itself.
    pub(crate) fn new(
        onion_address: impl Into<String>,
        community: Option<buzz_core::CommunityId>,
        bootstrap: tokio::sync::watch::Receiver<TorStatus>,
        hosted: tokio::sync::watch::Receiver<OnionState>,
    ) -> Self {
        Self {
            onion_address: onion_address.into(),
            community,
            link_published: Arc::new(AtomicBool::new(false)),
            bootstrap,
            hosted,
        }
    }

    /// The onion address of this relay, such as `example…onion`.
    #[must_use]
    pub fn onion_address(&self) -> &str {
        &self.onion_address
    }

    /// The community a request for the onion host resolves to: the
    /// deployment community, which the public URL serves too.
    #[must_use]
    pub fn community(&self) -> Option<buzz_core::CommunityId> {
        self.community
    }

    /// Whether the relay has bound its Nostr key to its onion key (NIP-EI).
    #[must_use]
    pub fn link_published(&self) -> bool {
        self.link_published.load(Ordering::Acquire)
    }

    /// Whether a request for `normalized_host` (see
    /// [`buzz_core::tenant::normalize_host`]) is for this onion.
    ///
    /// The onion service forwards every port to the relay, so any port on the
    /// onion address is the relay; another onion, or a name that merely ends
    /// with this one, is not.
    #[must_use]
    pub fn serves_host(&self, normalized_host: &str) -> bool {
        if normalized_host == self.onion_address {
            return true;
        }
        normalized_host
            .rsplit_once(':')
            .is_some_and(|(host, port)| {
                !port.is_empty()
                    && port.bytes().all(|byte| byte.is_ascii_digit())
                    && host == self.onion_address
            })
    }

    /// Progress joining the Tor network.
    #[must_use]
    pub fn status(&self) -> TorStatus {
        *self.bootstrap.borrow()
    }

    /// Where the hosted service is between starting and being reached. The
    /// client can be on the network while the service is not up yet.
    #[must_use]
    pub fn hosted(&self) -> OnionState {
        *self.hosted.borrow()
    }

    /// The `/_status` view of the onion service.
    #[must_use]
    pub fn status_payload(&self) -> serde_json::Value {
        serde_json::json!({
            "onion": self.onion_address,
            "bootstrap": self.status(),
            "service": self.hosted(),
            "identity_link_published": self.link_published(),
        })
    }

    /// Record that the relay's identity link is stored (NIP-EI).
    pub(crate) fn mark_link_published(&self) {
        self.link_published.store(true, Ordering::Release);
    }
}

/// A running onion service: the [`OnionService`] the relay advertises, and
/// the Tor client that keeps it reachable. Dropping this stops the client, so
/// the caller keeps it for as long as the relay serves.
pub struct OnionHandle {
    service: OnionService,
    /// Held, never read: dropping the client is what stops the onion.
    _node: TorNode,
}

impl OnionHandle {
    /// What the relay advertises. Store it on [`AppState::onion`].
    #[must_use]
    pub fn service(&self) -> OnionService {
        self.service.clone()
    }
}

/// Host the relay's own listener, reachable locally at `local`, as an onion.
///
/// `deployment_community` is the community the public URL serves; a request
/// for the onion host resolves to it as well. The caller stores the returned
/// handle's service on [`AppState::onion`], which is what admits the onion
/// host, and keeps the handle itself alive.
pub async fn boot_onion(
    state: &Arc<AppState>,
    deployment_community: Option<&TenantContext>,
    local: SocketAddr,
) -> anyhow::Result<Option<OnionHandle>> {
    let config = &state.config.tor;
    if !config.enabled {
        return Ok(None);
    }
    let identity = load_identity(config)?;
    let directories = TorNodeConfig::new(config.dir.join("client"), config.dir.join("cache"))
        .bootstrap(BOOTSTRAP_TIMEOUT, BOOTSTRAP_ATTEMPTS)
        .map_err(|error| anyhow::anyhow!("invalid Tor bootstrap limits: {error}"))?;
    let node = TorNode::start(directories)
        .await
        .map_err(|error| anyhow::anyhow!("could not start the Tor client: {error}"))?;
    let hosted = node
        .host(&identity, local, SERVICE_NICKNAME)
        .map_err(|error| anyhow::anyhow!("could not host the relay over Tor: {error}"))?;

    let service = OnionService::new(
        hosted.onion_address(),
        deployment_community.map(|tenant| tenant.community()),
        node.bootstrap_progress(),
        hosted.progress(),
    );
    info!(
        onion = %service.onion_address(),
        target = %local,
        "Onion service started; joining the Tor network in the background"
    );
    publish_relay_link(
        Arc::clone(state),
        deployment_community,
        &identity,
        service.clone(),
    );
    Ok(Some(OnionHandle {
        service,
        _node: node,
    }))
}

/// The local address the onion forwards to for a listener bound at `bind`.
///
/// A listener on every interface is reached over loopback; any other bind
/// address is used as it is.
#[must_use]
pub fn onion_target(bind: SocketAddr) -> SocketAddr {
    match bind.ip() {
        IpAddr::V4(ip) if ip.is_unspecified() => {
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), bind.port())
        }
        IpAddr::V6(ip) if ip.is_unspecified() => {
            SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), bind.port())
        }
        _ => bind,
    }
}

/// The onion identity: the configured seed, else the key on disk, else a new
/// key written to disk before it is used, so one start cannot mint an onion
/// the next start forgets.
fn load_identity(config: &TorConfig) -> anyhow::Result<Ed25519KeyPair> {
    if let Some(seed) = config.onion_seed.as_deref() {
        return Ed25519KeyPair::from_hex(seed)
            .map_err(|_| anyhow::anyhow!("BUZZ_ONION_SEED is not 64 hexadecimal characters"));
    }
    std::fs::create_dir_all(&config.dir)
        .map_err(|error| anyhow::anyhow!("could not create BUZZ_TOR_DIR: {error}"))?;
    let path = config.dir.join(IDENTITY_FILE);
    match read_identity(&path)? {
        Some(identity) => Ok(identity),
        None => create_identity(&path),
    }
}

fn read_identity(path: &Path) -> anyhow::Result<Option<Ed25519KeyPair>> {
    let text = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(anyhow::anyhow!(
                "could not read the onion identity at {}: {error}",
                path.display()
            ));
        }
    };
    // Never name the file's content in an error: it is a private key.
    Ed25519KeyPair::from_hex(text.trim())
        .map(Some)
        .map_err(|_| anyhow::anyhow!("the onion identity at {} is not a hex seed", path.display()))
}

fn create_identity(path: &Path) -> anyhow::Result<Ed25519KeyPair> {
    let identity = Ed25519KeyPair::generate();
    let mut text = identity.to_seed_hex();
    text.push('\n');
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    // Another process starting on the same directory can win the create.
    // It then owns the identity, and this one reads it instead.
    let written = match options.open(path) {
        Ok(mut file) => file
            .write_all(text.as_bytes())
            .and_then(|()| file.sync_all()),
        Err(error) if error.kind() == ErrorKind::AlreadyExists => {
            return match read_identity(path)? {
                Some(identity) => Ok(identity),
                None => Err(anyhow::anyhow!(
                    "the onion identity at {} appeared and then vanished",
                    path.display()
                )),
            };
        }
        Err(error) => Err(error),
    };
    written.map_err(|error| anyhow::anyhow!("could not store the onion identity: {error}"))?;
    Ok(identity)
}

/// Bind the relay's Nostr key to its onion key, retrying a failed store.
///
/// The link is replaceable, so storing it again on a later start is
/// idempotent. A relay without a stable Nostr key has nothing to bind and a
/// relay without a deployment community has nowhere to store it; both skip.
/// A store that keeps failing is reported on [`OnionService::link_published`]
/// rather than forgotten.
fn publish_relay_link(
    state: Arc<AppState>,
    tenant: Option<&TenantContext>,
    identity: &Ed25519KeyPair,
    service: OnionService,
) {
    let Some(tenant) = tenant else {
        return;
    };
    if state.config.relay_private_key.is_none() {
        warn!("Relay has no stable signing key; its onion is not linked to a Nostr key");
        return;
    }
    let tenant = tenant.clone();
    let identity = identity.clone();
    tokio::spawn(async move {
        let mut backoff = buzz_tor::Backoff::default();
        for attempt in 1..=LINK_ATTEMPTS {
            match store_relay_link(&state, &tenant, &identity).await {
                Ok(()) => {
                    service.mark_link_published();
                    info!("Relay bound its Nostr key to its onion key (NIP-EI)");
                    return;
                }
                Err(error) => {
                    warn!(
                        attempt,
                        attempts = LINK_ATTEMPTS,
                        error = %error,
                        "could not store the relay's identity link"
                    );
                }
            }
            if attempt < LINK_ATTEMPTS {
                tokio::time::sleep(backoff.wait()).await;
            }
        }
        error!(
            "The relay's identity link was not stored; the onion works but is not bound to a Nostr key"
        );
    });
}

async fn store_relay_link(
    state: &Arc<AppState>,
    tenant: &TenantContext,
    identity: &Ed25519KeyPair,
) -> anyhow::Result<()> {
    let tags = buzz_identity::link_tags(identity, state.relay_keypair.public_key().as_bytes());
    let tags = tags
        .iter()
        .map(|tag| nostr::Tag::parse(tag.iter().map(String::as_str)))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| anyhow::anyhow!("identity link tag: {error}"))?;
    let event = nostr::EventBuilder::new(nostr::Kind::Custom(KIND_ED25519_IDENTITY as u16), "")
        .tags(tags)
        .sign_with_keys(&state.relay_keypair)
        .map_err(|error| anyhow::anyhow!("identity link signature: {error}"))?;
    let (stored, was_inserted) = state
        .db
        .replace_addressable_event(buzz_db::Scope::Home(tenant.community()), &event)
        .await
        .map_err(|error| anyhow::anyhow!("identity link store: {}", error.kind()))?;
    if was_inserted {
        crate::handlers::event::dispatch_persistent_event(
            tenant,
            state,
            &stored,
            KIND_ED25519_IDENTITY,
            &state.relay_keypair.public_key().to_hex(),
            None,
        )
        .await;
    }
    Ok(())
}

/// An onion service for tests of what reads one.
#[cfg(test)]
pub(crate) mod test_support {
    use super::{OnionService, TorStatus};
    use buzz_tor::OnionState;

    /// The onion of the pinned NIP-EI test identity.
    pub(crate) const ONION: &str = "6a3coysgu5nz3yzut3kcwfpcgl3fdd6cb5p42ty5mtub7g6sld35qlid.onion";

    /// A service as `boot_onion` builds one, minus the Tor client and the
    /// hosted service: nothing runs behind it.
    pub(crate) fn hosted(community: Option<uuid::Uuid>) -> OnionService {
        let (_progress, progress) =
            tokio::sync::watch::channel(TorStatus::Bootstrapping { attempt: 1 });
        let (_state, state) = tokio::sync::watch::channel(OnionState::Down);
        OnionService::new(
            ONION,
            community.map(buzz_core::CommunityId::from_uuid),
            progress,
            state,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_wildcard_bind_is_reached_over_loopback() {
        let any: SocketAddr = "0.0.0.0:3000".parse().expect("addr");
        assert_eq!(
            onion_target(any),
            "127.0.0.1:3000".parse::<SocketAddr>().expect("addr")
        );
        let any_v6: SocketAddr = "[::]:3000".parse().expect("addr");
        assert_eq!(
            onion_target(any_v6),
            "[::1]:3000".parse::<SocketAddr>().expect("addr")
        );
    }

    #[test]
    fn a_specific_bind_is_used_as_it_is() {
        for text in ["127.0.0.1:8080", "10.0.0.5:3000", "[fd00::5]:443"] {
            let bind: SocketAddr = text.parse().expect("addr");
            assert_eq!(onion_target(bind), bind);
        }
    }

    use super::test_support::{hosted, ONION};

    /// Mutation: compare the bare address only → a relay reached on another
    /// port of its onion is refused → RED.
    #[test]
    fn a_service_is_its_own_host_on_any_port_and_no_other() {
        let service = hosted(None);
        for host in [
            ONION.to_owned(),
            format!("{ONION}:80"),
            format!("{ONION}:3000"),
        ] {
            assert!(service.serves_host(&host), "{host}");
        }
        let others = [
            "2v7o3bkbihajwn3eieyngplltc2equw5igrq7m7bjqvwqgt7ati5eicaid.onion".to_owned(),
            format!("x{ONION}"),
            format!("{ONION}.example.org"),
            format!("{ONION}:"),
            format!("{ONION}:abc"),
            String::new(),
        ];
        for other in &others {
            assert!(!service.serves_host(other), "{other}");
        }
    }

    /// Mutation: give a clone its own link flag → `main`'s copy never shows
    /// the link published → RED.
    #[test]
    fn a_service_reports_what_it_serves_and_shares_one_link_flag() {
        let community = uuid::Uuid::from_u128(7);
        let service = hosted(Some(community));
        assert_eq!(service.onion_address(), ONION);
        assert_eq!(
            service.community(),
            Some(buzz_core::CommunityId::from_uuid(community))
        );
        assert_eq!(service.status(), TorStatus::Bootstrapping { attempt: 1 });
        assert_eq!(service.hosted(), OnionState::Down);
        assert!(!service.link_published());

        // The link publisher holds a clone of the service `main` stored.
        service.clone().mark_link_published();
        assert!(service.link_published());
        let payload = service.status_payload();
        assert_eq!(payload["onion"], ONION);
        assert_eq!(payload["identity_link_published"], true);
        assert_eq!(payload["bootstrap"]["state"], "bootstrapping");
        assert_eq!(payload["bootstrap"]["attempt"], 1);
        assert_eq!(payload["service"], "down");
    }

    /// Mutation: report the client's progress as the service's → `/_status`
    /// says the onion is up while the service behind it is not → RED.
    #[tokio::test]
    async fn a_bootstrapped_client_does_not_make_the_service_reachable() {
        let (progress, bootstrap) =
            tokio::sync::watch::channel(TorStatus::Bootstrapping { attempt: 1 });
        let (state, hosted) = tokio::sync::watch::channel(OnionState::Starting);
        let service = OnionService::new(ONION, None, bootstrap, hosted);

        progress.send(TorStatus::Bootstrapped).expect("a receiver");
        assert_eq!(
            service.status_payload()["bootstrap"]["state"],
            "bootstrapped"
        );
        assert_eq!(service.status_payload()["service"], "starting");

        state.send(OnionState::Reachable).expect("a receiver");
        assert_eq!(service.hosted(), OnionState::Reachable);
        assert_eq!(service.status_payload()["service"], "reachable");
    }

    #[test]
    fn a_service_keeps_reporting_after_the_client_stops() {
        let (progress, receiver) = tokio::sync::watch::channel(TorStatus::Retrying {
            attempt: 2,
            delay_ms: 1500,
        });
        let (_state, state) = tokio::sync::watch::channel(OnionState::Reachable);
        let service = OnionService::new(ONION, None, receiver, state);
        progress.send(TorStatus::Bootstrapped).expect("a receiver");
        // The relay's state can outlive the client; the last state stands.
        drop(progress);
        assert_eq!(service.status(), TorStatus::Bootstrapped);
        assert_eq!(
            service.status_payload()["bootstrap"]["state"],
            "bootstrapped"
        );
        assert_eq!(service.hosted(), OnionState::Reachable);
    }

    /// Boots the relay's onion the way `main` does, against the real Tor
    /// network: the configured seed decides the address, the listener is
    /// hosted, the node joins the network, and Tor reports the service
    /// reachable.
    ///
    /// Ignored by default: it needs outbound access to Tor. Run with
    /// `cargo test -p buzz-relay --lib onion_boot -- --ignored`.
    #[tokio::test]
    #[ignore = "joins the live Tor network"]
    async fn live_boot_hosts_the_listener_as_the_configured_onion() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let dir = tempfile::tempdir().expect("temp dir");
        let seed = Ed25519KeyPair::from_seed([5u8; 32]);
        let mut state = crate::state::tests::test_state_with_unreachable_database_url(
            "postgres://127.0.0.1:1/none",
        )
        .await;
        {
            let config = Arc::make_mut(&mut Arc::get_mut(&mut state).expect("exclusive").config);
            config.tor = TorConfig {
                enabled: true,
                dir: dir.path().to_path_buf(),
                onion_seed: Some(seed.to_seed_hex()),
            };
        }
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("a listener to host");
        let local = listener.local_addr().expect("address");

        let handle = boot_onion(&state, None, local)
            .await
            .expect("the onion boots")
            .expect("Tor is on");
        let service = handle.service();
        assert_eq!(service.onion_address(), seed.public_key().onion_address());
        assert_eq!(service.community(), None);
        assert!(!service.link_published());
        assert!(matches!(service.status(), TorStatus::Bootstrapping { .. }));
        assert_eq!(service.hosted(), OnionState::Starting);

        // The service `main` stores is the one the handle serves.
        state.onion.set(service).expect("set once");
        let onion = state.onion().expect("set");
        let joined = tokio::time::timeout(Duration::from_secs(120), async {
            loop {
                match onion.status() {
                    TorStatus::Bootstrapped => break,
                    TorStatus::Failed { attempts } => {
                        panic!("Tor gave up after {attempts} attempts")
                    }
                    TorStatus::Bootstrapping { .. } | TorStatus::Retrying { .. } => {
                        tokio::time::sleep(Duration::from_millis(250)).await
                    }
                }
            }
        })
        .await;
        assert!(
            joined.is_ok(),
            "the node did not join the Tor network in 120s: {:?}",
            onion.status()
        );
        assert_eq!(onion.status_payload()["bootstrap"]["state"], "bootstrapped");

        // Being on the network is not hosting: the service is up only once
        // Tor says its introduction points and descriptor are. On a slow
        // network that takes a minute and more after the client is on.
        let reachable = tokio::time::timeout(Duration::from_secs(180), async {
            while onion.hosted() != OnionState::Reachable {
                tokio::time::sleep(Duration::from_millis(250)).await;
            }
        })
        .await;
        assert!(
            reachable.is_ok(),
            "the service did not become reachable in 180s: {}",
            onion.status_payload()
        );
        assert_eq!(onion.status_payload()["service"], "reachable");
    }

    fn temp_tor_dir() -> (tempfile::TempDir, TorConfig) {
        let dir = tempfile::tempdir().expect("temp dir");
        let config = TorConfig {
            enabled: true,
            dir: dir.path().to_path_buf(),
            onion_seed: None,
        };
        (dir, config)
    }

    #[test]
    fn the_first_start_writes_an_identity_the_next_start_reads() {
        let (_dir, config) = temp_tor_dir();
        let first = load_identity(&config).expect("create");
        let second = load_identity(&config).expect("read");
        assert_eq!(first.public_key(), second.public_key());

        let path = config.dir.join(IDENTITY_FILE);
        let stored = std::fs::read_to_string(&path).expect("seed file");
        assert_eq!(stored.trim(), first.to_seed_hex());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(&path)
                .expect("metadata")
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600, "the seed is private to its owner");
        }
    }

    #[test]
    fn a_configured_seed_wins_and_nothing_is_written() {
        let (dir, mut config) = temp_tor_dir();
        let seed = Ed25519KeyPair::from_seed([9u8; 32]);
        config.onion_seed = Some(seed.to_seed_hex());
        assert_eq!(
            load_identity(&config).expect("seed").public_key(),
            seed.public_key()
        );
        assert!(!dir.path().join(IDENTITY_FILE).exists());
    }

    #[test]
    fn a_corrupt_identity_file_is_an_error_that_does_not_echo_it() {
        let (dir, config) = temp_tor_dir();
        std::fs::write(dir.path().join(IDENTITY_FILE), "hunter2").expect("write");
        let error = load_identity(&config).expect_err("corrupt file");
        let message = error.to_string();
        assert!(message.contains("is not a hex seed"), "{message}");
        assert!(!message.contains("hunter2"), "{message}");
    }

    #[test]
    fn the_tor_debug_output_redacts_the_seed() {
        let config = TorConfig {
            enabled: true,
            dir: "/tmp/tor".into(),
            onion_seed: Some("a-secret-seed".to_owned()),
        };
        let debug = format!("{config:?}");
        assert!(!debug.contains("a-secret-seed"));
        assert!(debug.contains("[REDACTED]"));
    }
}
