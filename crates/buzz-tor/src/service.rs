//! Hosting one local TCP service as a Tor v3 onion.

use std::net::SocketAddr;
use std::sync::Arc;

use arti_client::TorClient;
use futures_util::StreamExt;
use tokio::sync::{oneshot, watch};
use tokio::task::JoinHandle;
use tor_hscrypto::pk::HsIdKeypair;
use tor_hsrproxy::config::{
    Encapsulation, ProxyAction, ProxyConfig, ProxyPattern, ProxyRule, TargetAddr,
};
use tor_hsrproxy::OnionServiceReverseProxy;
use tor_hsservice::status::State;
use tor_hsservice::{HsNickname, OnionServiceConfig, RunningOnionService};
use tor_llcrypto::pk::ed25519::Keypair;
use tracing::error;

use crate::node::{TorError, TorRuntime};

/// Where a hosted onion is between starting and being reached.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OnionState {
    /// The service is not running. Nothing reaches the local service.
    Down,
    /// It is setting up its introduction points and publishing its
    /// descriptor. Clients cannot reach it yet.
    Starting,
    /// Tor believes it is fully reachable.
    Reachable,
    /// It is up but in trouble: recovering from a fault, failing to publish
    /// its descriptor, or broken.
    Degraded,
}

/// The names are the same spoken and serialized.
impl std::fmt::Display for OnionState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Down => "down",
            Self::Starting => "starting",
            Self::Reachable => "reachable",
            Self::Degraded => "degraded",
        })
    }
}

impl OnionState {
    fn of(state: State) -> Self {
        if state.is_fully_reachable() {
            return Self::Reachable;
        }
        match state {
            State::Shutdown => Self::Down,
            State::Bootstrapping => Self::Starting,
            _ => Self::Degraded,
        }
    }
}

/// A service the node is hosting over Tor.
///
/// This describes the service; it is not what keeps it running. The node
/// keeps every service it hosts up for as long as the node itself lives, so
/// a caller may drop this at any time.
pub struct OnionService {
    onion_address: String,
    target: SocketAddr,
    state: watch::Receiver<OnionState>,
}

impl OnionService {
    /// The onion address of this service, derived from the identity key.
    #[must_use]
    pub fn onion_address(&self) -> &str {
        &self.onion_address
    }

    /// The local address every port of the onion forwards to.
    #[must_use]
    pub fn target(&self) -> SocketAddr {
        self.target
    }

    /// Where the service is between starting and being reached.
    #[must_use]
    pub fn state(&self) -> OnionState {
        *self.state.borrow()
    }

    /// A receiver of the service's state, for a caller that reports it
    /// without holding the service. It reads [`OnionState::Down`] once the
    /// service has ended.
    #[must_use]
    pub fn progress(&self) -> watch::Receiver<OnionState> {
        self.state.clone()
    }
}

/// A hosted service as the node keeps it.
pub(crate) struct Hosted {
    /// arti's handle, and what tells the state report the service ended.
    pub(crate) running: Running,
    /// What callers read.
    pub(crate) view: OnionService,
    /// The task forwarding its connections. It ends only with the node.
    pub(crate) forward: JoinHandle<()>,
}

/// arti's handle to a running service.
///
/// The service runs exactly as long as this is held. Dropping it is also
/// what ends the service's state report.
#[expect(dead_code, reason = "held only for what dropping each field does")]
pub(crate) struct Running {
    service: Arc<RunningOnionService>,
    ended: oneshot::Sender<()>,
}

/// Launch `identity`'s onion, forwarding every port to `target`.
pub(crate) fn host_service(
    client: &Arc<TorClient<TorRuntime>>,
    runtime: TorRuntime,
    identity: &buzz_identity::Ed25519KeyPair,
    target: SocketAddr,
    nickname: &str,
) -> Result<Hosted, TorError> {
    let nickname: HsNickname = nickname
        .parse()
        .map_err(|_| TorError::Nickname(nickname.to_owned()))?;
    let onion_address = identity.public_key().onion_address();
    // The seed is the same 32 bytes a Solana wallet holds. tor expands it
    // into its own key form; the public key, and so the address, are the same.
    let keypair = Keypair::from_bytes(&identity.to_seed());
    let keypair = HsIdKeypair::from(tor_llcrypto::pk::ed25519::ExpandedKeypair::from(&keypair));
    let config = OnionServiceConfig::builder()
        .nickname(nickname.clone())
        .build()
        .map_err(|error| TorError::Service(error.to_string()))?;
    let (service, requests) = client
        .launch_onion_service_with_hsid(config, keypair)
        .map_err(|error| TorError::Service(error.to_string()))?
        .ok_or_else(|| TorError::Service("the service is disabled".to_owned()))?;
    // arti looked the key up again to launch under it, so the address it
    // derived tells which key the service really has.
    let launched = service
        .onion_address()
        .map(|key| buzz_identity::onion_address(key.as_ref()));
    if launched.as_deref() != Some(onion_address.as_str()) {
        return Err(TorError::Service(
            "the service did not start under the identity key".to_owned(),
        ));
    }

    let mut forwarder = ProxyConfig::builder();
    forwarder.proxy_ports().push(ProxyRule::new(
        ProxyPattern::all_ports(),
        ProxyAction::Forward(Encapsulation::Simple, TargetAddr::Inet(target)),
    ));
    let forwarder = forwarder
        .build()
        .map_err(|error| TorError::Forwarder(error.to_string()))?;
    let proxy = OnionServiceReverseProxy::new(forwarder);
    let forward = tokio::spawn(async move {
        if let Err(error) = proxy.handle_requests(runtime, nickname, requests).await {
            error!(%error, "onion forwarder stopped; the onion no longer reaches its service");
        }
    });

    // Launched is as far as a service has got until Tor reports on it, and
    // Tor reports nothing before it has a network directory.
    let (state, state_rx) = watch::channel(OnionState::Starting);
    let (ended, mut ended_rx) = oneshot::channel();
    let mut changes = service.status_events();
    // The one writer of the state, so nothing overwrites the end. It ends
    // itself when the service does, which can be after the node is gone.
    tokio::spawn(async move {
        let mut reported = false;
        loop {
            tokio::select! {
                // The node dropped the service.
                _ = &mut ended_rx => break,
                status = changes.next() => {
                    // Tor stopped reporting: the service is gone.
                    let Some(status) = status else { break };
                    reported |= status.state() != State::Shutdown;
                    let current = match status.state() {
                        // Launched, and not yet reported on: Tor calls that
                        // shut down, but nothing has ended it.
                        State::Shutdown if !reported => OnionState::Starting,
                        other => OnionState::of(other),
                    };
                    let _ = state.send(current);
                }
            }
        }
        let _ = state.send(OnionState::Down);
    });

    Ok(Hosted {
        running: Running { service, ended },
        view: OnionService {
            onion_address,
            target,
            state: state_rx,
        },
        forward,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_of_arti_s_states_has_one_meaning_for_callers() {
        for (arti, ours) in [
            (State::Shutdown, OnionState::Down),
            (State::Bootstrapping, OnionState::Starting),
            (State::Running, OnionState::Reachable),
            (State::DegradedReachable, OnionState::Reachable),
            (State::Recovering, OnionState::Degraded),
            (State::Broken, OnionState::Degraded),
            (State::DegradedUnreachable, OnionState::Degraded),
        ] {
            assert_eq!(OnionState::of(arti), ours, "{arti:?}");
            assert_eq!(
                OnionState::of(arti) == OnionState::Reachable,
                arti.is_fully_reachable(),
                "{arti:?}"
            );
        }
    }

    #[test]
    fn a_state_serializes_as_its_name() {
        for state in [
            OnionState::Down,
            OnionState::Starting,
            OnionState::Reachable,
            OnionState::Degraded,
        ] {
            let json = serde_json::to_value(state).expect("serialize");
            assert_eq!(json, serde_json::json!(state.to_string()), "{state:?}");
            let back: OnionState = serde_json::from_value(json).expect("parse");
            assert_eq!(back, state);
        }
    }
}
