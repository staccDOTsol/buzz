//! `buzz tor` subcommands — find a relay's onion, and run a Tor node yourself.
//!
//! A Buzz relay hosts itself as a Tor v3 onion (NIP-EI) unless its operator
//! turns Tor off. `status` reads that address from the relay's NIP-11 document.
//! `serve` makes this install a Tor node too: it fronts a local port as the
//! onion of your Ed25519 identity and links that identity to your Nostr key,
//! so others can reach you over Tor and check it is you.

use std::io::Write;
use std::net::{Ipv4Addr, SocketAddr};

use nostr::PublicKey;
use serde_json::{json, Value};

use buzz_sdk::kind::KIND_ED25519_IDENTITY;
use buzz_tor::{TorNode, TorNodeConfig, TorStatus};

use crate::client::BuzzClient;
use crate::commands::identity::{check_link, publish_link, LinkCheck};
use crate::error::CliError;
use crate::identity_key;
use crate::TorCmd;

/// The onion service's own name for its state.
const SERVICE_NICKNAME: &str = "serve";

/// Run a `buzz tor` subcommand.
pub async fn dispatch(cmd: TorCmd, client: &BuzzClient) -> Result<(), CliError> {
    match cmd {
        TorCmd::Status => status(client, &mut std::io::stdout()).await,
        TorCmd::Serve { port } => serve(client, port).await,
    }
}

/// What a relay's NIP-11 document says about Tor and identity links.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct RelayOnion {
    /// The relay's onion address, when it hosts one.
    pub onion_address: Option<String>,
    /// Whether the relay validates kind:10101 identity links (`nip-ei`).
    pub validates_identity_links: bool,
    /// The relay's own signing key (NIP-11 `self`), when it has a stable one.
    pub signing_key: Option<PublicKey>,
}

/// Read the Tor facts out of a NIP-11 document.
pub(crate) fn relay_onion(document: &Value) -> RelayOnion {
    let onion_address = document
        .get("onion")
        .and_then(Value::as_str)
        .filter(|onion| buzz_identity::Ed25519PublicKey::parse(onion).is_ok())
        // Base32 is case-insensitive; the address is spoken in lowercase.
        .map(|onion| onion.to_ascii_lowercase());
    let validates_identity_links = document
        .get("supported_extensions")
        .and_then(Value::as_array)
        .is_some_and(|extensions| extensions.iter().any(|ext| ext == "nip-ei"));
    RelayOnion {
        onion_address,
        validates_identity_links,
        signing_key: document
            .get("self")
            .and_then(Value::as_str)
            .and_then(|key| PublicKey::parse(key).ok()),
    }
}

/// What the relay's identity link proves about the onion it advertises.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum RelayLink {
    /// No signing key was published to check a link against.
    Unknown,
    /// The relay has no link event on record.
    Missing,
    /// The link event is not signed by the relay's key, or does not verify.
    Invalid(String),
    /// Both keys signed a link, but to an onion other than the one advertised.
    /// Holding it would reach a key the relay's Nostr key never bound.
    Mismatch(String),
    /// Both keys signed a link to the advertised onion.
    Verified { solana_address: String },
}

impl RelayLink {
    /// The link as a JSON object.
    #[must_use]
    pub(crate) fn to_json(&self) -> Value {
        match self {
            Self::Unknown => json!({ "state": "unknown" }),
            Self::Missing => json!({ "state": "missing" }),
            Self::Invalid(error) => json!({ "state": "invalid", "error": error }),
            Self::Mismatch(onion) => json!({ "state": "mismatch", "onion_address": onion }),
            Self::Verified { solana_address } => {
                json!({ "state": "verified", "solana_address": solana_address })
            }
        }
    }
}

/// Compare the link checked for the relay's signing key with the onion it
/// advertises.
pub(crate) fn relay_link(check: &LinkCheck, advertised: Option<&str>) -> RelayLink {
    match check {
        LinkCheck::Missing => RelayLink::Missing,
        LinkCheck::Unsigned => {
            RelayLink::Invalid("the relay's link event is not signed by the relay's key".to_owned())
        }
        LinkCheck::Invalid(error) => RelayLink::Invalid(error.clone()),
        LinkCheck::Verified(view) => {
            if advertised == Some(view.onion_address.as_str()) {
                RelayLink::Verified {
                    solana_address: view.solana_address.clone(),
                }
            } else {
                RelayLink::Mismatch(view.onion_address.clone())
            }
        }
    }
}

async fn status(client: &BuzzClient, out: &mut dyn Write) -> Result<(), CliError> {
    let document = client.get_public("/info").await?;
    let document: Value = serde_json::from_str(&document)
        .map_err(|e| CliError::Other(format!("relay did not return a NIP-11 document: {e}")))?;
    let onion = relay_onion(&document);
    let mut result = json!({
        "relay_url": client.relay_url(),
        "onion_address": onion.onion_address,
        "validates_identity_links": onion.validates_identity_links,
        "your_onion_address": Value::Null,
    });
    if let Some(keypair) = identity_key::load()? {
        result["your_onion_address"] = json!(keypair.public_key().onion_address());
    }
    // NIP-29 already has clients trust `self` as the relay's identity key, so
    // that key's link is what vouches for the onion in the same document.
    let link = match onion.signing_key {
        // Without `self` there is no key whose link could vouch for anything.
        None => RelayLink::Unknown,
        Some(signing_key) => {
            let filter =
                json!({ "kinds": [KIND_ED25519_IDENTITY], "authors": [signing_key.to_hex()] });
            let response = client.query(&filter).await?;
            let events: Vec<Value> = serde_json::from_str(&response)
                .map_err(|e| CliError::Other(format!("failed to parse query response: {e}")))?;
            relay_link(
                &check_link(&events, &signing_key),
                onion.onion_address.as_deref(),
            )
        }
    };
    result["relay_link"] = link.to_json();
    writeln!(out, "{result}").map_err(|e| CliError::Other(format!("write failed: {e}")))
}

async fn serve(client: &BuzzClient, port: u16) -> Result<(), CliError> {
    let keypair = identity_key::load()?.ok_or_else(identity_key::missing)?;
    let target: SocketAddr = (Ipv4Addr::LOCALHOST, port).into();
    let base = dirs::data_local_dir()
        .ok_or_else(|| CliError::Other("this platform has no local data directory".into()))?
        .join("tor");
    let node = TorNode::start(TorNodeConfig::new(base.join("client"), base.join("cache")))
        .await
        .map_err(|error| CliError::Other(format!("could not start a Tor node: {error}")))?;
    let service = node
        .host(&keypair, target, SERVICE_NICKNAME)
        .map_err(|error| CliError::Other(format!("could not host an onion: {error}")))?;

    // The link is what lets anyone who knows your Nostr key find this onion,
    // and it is signed offline: publish it before waiting on the network.
    let mut link = Vec::new();
    publish_link(client, &keypair, &mut link).await?;

    let mut out = std::io::stdout();
    writeln!(
        out,
        "{}",
        json!({
            "onion_address": service.onion_address(),
            "target": target.to_string(),
            "solana_address": keypair.public_key().solana_address(),
            "link": serde_json::from_slice::<Value>(&link)
                .map_err(|e| CliError::Other(format!("link result is not JSON: {e}")))?,
        })
    )
    .map_err(|e| CliError::Other(format!("write failed: {e}")))?;
    out.flush()
        .map_err(|e| CliError::Other(format!("write failed: {e}")))?;

    // Report each change until Ctrl-C. The node keeps the directory current
    // by itself once it is on the network.
    let mut last = String::new();
    loop {
        let status = node.status();
        // The client being on the network is not the onion being up: the
        // service reports its own state from there.
        let line = match status {
            TorStatus::Bootstrapped => format!(
                "on the Tor network; onion {} is {}\n",
                service.onion_address(),
                service.state()
            ),
            TorStatus::Bootstrapping { attempt } => {
                format!("joining the Tor network (attempt {attempt})\n")
            }
            TorStatus::Retrying { attempt, delay_ms } => {
                format!("attempt {attempt} failed; retrying in {delay_ms} ms\n")
            }
            TorStatus::Failed { attempts } => {
                format!("gave up joining the Tor network after {attempts} attempts\n")
            }
        };
        if line != last {
            eprint!("tor: {line}");
            last = line;
        }
        if matches!(status, TorStatus::Failed { .. }) {
            return Err(CliError::Other(
                "could not join the Tor network; this onion is unreachable until `buzz tor serve` is run again where Tor is reachable".into(),
            ));
        }
        tokio::select! {
            _ = tokio::signal::ctrl_c() => return Ok(()),
            _ = tokio::time::sleep(std::time::Duration::from_millis(500)) => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ONION: &str = "6a3coysgu5nz3yzut3kcwfpcgl3fdd6cb5p42ty5mtub7g6sld35qlid.onion";
    const KEY: &str = "f036276246a75b9de3349ed42b15e232f6518fc20f5fcd4f1d64e81f9bd258f7";

    #[test]
    fn an_onion_relay_advertises_its_address_and_link_validation() {
        let onion = relay_onion(&json!({
            "onion": ONION,
            "supported_extensions": ["nip-cl", "nip-ei"],
            "self": KEY,
        }));
        assert_eq!(
            onion,
            RelayOnion {
                onion_address: Some(ONION.to_owned()),
                validates_identity_links: true,
                signing_key: Some(PublicKey::parse(KEY).expect("key")),
            }
        );
    }

    #[test]
    fn an_onion_is_spoken_in_lowercase() {
        let onion = relay_onion(&json!({ "onion": ONION.to_ascii_uppercase() }));
        assert_eq!(onion.onion_address.as_deref(), Some(ONION));
    }

    #[test]
    fn a_relay_without_tor_reports_none() {
        assert_eq!(
            relay_onion(&json!({ "supported_extensions": ["nip-cl"] })),
            RelayOnion {
                onion_address: None,
                validates_identity_links: false,
                signing_key: None,
            }
        );
        assert_eq!(
            relay_onion(&json!({})),
            RelayOnion {
                onion_address: None,
                validates_identity_links: false,
                signing_key: None,
            }
        );
        // A `self` that is not a key is not taken as one.
        assert_eq!(relay_onion(&json!({ "self": "relay" })).signing_key, None);
    }

    #[test]
    fn a_malformed_onion_is_not_repeated_as_an_address() {
        let onion = relay_onion(&json!({ "onion": "https://example.org" }));
        assert_eq!(onion.onion_address, None);
    }

    #[test]
    fn the_local_port_is_served_over_loopback() {
        let target: SocketAddr = (Ipv4Addr::LOCALHOST, 8080).into();
        assert_eq!(target.to_string(), "127.0.0.1:8080");
    }

    fn view() -> buzz_identity::IdentityView {
        buzz_identity::IdentityView::of(
            &buzz_identity::Ed25519PublicKey::from_hex(KEY).expect("key"),
        )
    }

    #[test]
    fn a_link_to_the_advertised_onion_verifies() {
        assert_eq!(
            relay_link(&LinkCheck::Verified(view()), Some(ONION)),
            RelayLink::Verified {
                solana_address: "HAgk14JpMQLgt6rVgv7cBQFJWFto5Dqxi472uT3DKpqk".to_owned(),
            }
        );
    }

    #[test]
    fn a_link_to_another_onion_is_a_mismatch() {
        // The relay advertises one onion but its key is bound to another: the
        // advertised one is not vouched for, and the bound one is reported.
        let other = "2v7o3bkbihajwn3eieyngplltc2equw5igrq7m7bjqvwqgt7ati5eicaid.onion";
        assert_eq!(
            relay_link(&LinkCheck::Verified(view()), Some(other)),
            RelayLink::Mismatch(ONION.to_owned())
        );
        assert_eq!(
            relay_link(&LinkCheck::Verified(view()), None),
            RelayLink::Mismatch(ONION.to_owned())
        );
    }

    #[test]
    fn a_link_that_does_not_verify_is_reported_not_trusted() {
        assert_eq!(
            relay_link(&LinkCheck::Missing, Some(ONION)),
            RelayLink::Missing
        );
        assert_eq!(
            relay_link(&LinkCheck::Unsigned, Some(ONION)),
            RelayLink::Invalid(
                "the relay's link event is not signed by the relay's key".to_owned()
            )
        );
        assert_eq!(
            relay_link(&LinkCheck::Invalid("bad tag".to_owned()), Some(ONION)),
            RelayLink::Invalid("bad tag".to_owned())
        );
        assert_eq!(
            RelayLink::Mismatch(ONION.to_owned()).to_json()["onion_address"],
            ONION
        );
        assert_eq!(RelayLink::Unknown.to_json()["state"], "unknown");
    }
}
