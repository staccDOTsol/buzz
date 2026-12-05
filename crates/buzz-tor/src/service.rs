//! Hosting one local TCP service as a Tor v3 onion.

use std::net::SocketAddr;
use std::sync::Arc;

use arti_client::TorClient;
use tokio::task::JoinHandle;
use tor_hscrypto::pk::HsIdKeypair;
use tor_hsrproxy::config::{
    Encapsulation, ProxyAction, ProxyConfig, ProxyPattern, ProxyRule, TargetAddr,
};
use tor_hsrproxy::OnionServiceReverseProxy;
use tor_hsservice::{HsNickname, OnionServiceConfig, RunningOnionService};
use tor_llcrypto::pk::ed25519::Keypair;
use tracing::error;

use crate::node::{TorError, TorRuntime};

/// A service the node is hosting over Tor.
pub struct OnionService {
    onion_address: String,
    target: SocketAddr,
    running: Arc<RunningOnionService>,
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

    /// The address arti derived for the running service, once it has one.
    ///
    /// It equals [`Self::onion_address`]. A difference would mean the service
    /// is not running under the key it was handed.
    #[must_use]
    pub fn published_onion_address(&self) -> Option<String> {
        let key = self.running.onion_address()?;
        Some(buzz_identity::onion_address(key.as_ref()))
    }
}

/// A hosted service and the task forwarding its connections.
pub(crate) struct Forward {
    pub(crate) service: OnionService,
    pub(crate) task: JoinHandle<()>,
}

/// Launch `identity`'s onion, forwarding every port to `target`.
pub(crate) fn host_service(
    client: &Arc<TorClient<TorRuntime>>,
    runtime: TorRuntime,
    identity: &buzz_identity::Ed25519KeyPair,
    target: SocketAddr,
    nickname: &str,
) -> Result<Forward, TorError> {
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
    let (running, requests) = client
        .launch_onion_service_with_hsid(config, keypair)
        .map_err(|error| TorError::Service(error.to_string()))?
        .ok_or_else(|| TorError::Service("the service is disabled".to_owned()))?;

    let mut forwarder = ProxyConfig::builder();
    forwarder.proxy_ports().push(ProxyRule::new(
        ProxyPattern::all_ports(),
        ProxyAction::Forward(Encapsulation::Simple, TargetAddr::Inet(target)),
    ));
    let forwarder = forwarder
        .build()
        .map_err(|error| TorError::Forwarder(error.to_string()))?;
    let proxy = OnionServiceReverseProxy::new(forwarder);
    let task = tokio::spawn(async move {
        if let Err(error) = proxy.handle_requests(runtime, nickname, requests).await {
            error!(%error, "onion forwarder stopped; the onion no longer reaches its service");
        }
    });

    Ok(Forward {
        service: OnionService {
            onion_address,
            target,
            running,
        },
        task,
    })
}
