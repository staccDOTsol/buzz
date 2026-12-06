//! `buzz identity` subcommands — the Ed25519 identity collapse (NIP-EI).
//!
//! One Ed25519 key is a Solana address and a Tor v3 onion address. These
//! commands derive that key from a mnemonic, convert between its encodings,
//! sign with it, and bind it to the CLI's Nostr key so that one identity is
//! all three.

use std::io::Read;
use std::io::Write;

use nostr::nips::nip06::FromMnemonic;
use nostr::{EventBuilder, Keys, Kind, PublicKey, Tag, Timestamp, ToBech32};
use serde_json::{json, Value};

use buzz_identity::{link_tags, parse_link_tags, Ed25519Identity, Ed25519PublicKey, IdentityView};
use buzz_sdk::kind::KIND_ED25519_IDENTITY;

use crate::client::BuzzClient;
use crate::error::CliError;
use crate::identity_key;
use crate::IdentityCmd;

/// Run a subcommand that needs neither a relay nor a Nostr key. `None` means
/// the subcommand needs a connection.
pub(crate) fn run_local(cmd: &IdentityCmd, out: &mut dyn Write) -> Option<Result<(), CliError>> {
    let result = match cmd {
        IdentityCmd::Derive {
            mnemonic,
            passphrase,
            account,
            words,
        } => derive(mnemonic.as_deref(), passphrase, *account, *words, out),
        IdentityCmd::Convert { key } => convert(key, out),
        IdentityCmd::Sign { message } => sign(message, out),
        IdentityCmd::Verify {
            key,
            message,
            signature,
        } => verify(key, message, signature, out),
        IdentityCmd::Show | IdentityCmd::Link | IdentityCmd::Get { .. } => return None,
    };
    Some(result)
}

/// Subcommands that need the CLI's Nostr key and a relay.
pub async fn dispatch(
    cmd: IdentityCmd,
    client: &BuzzClient,
    format: &crate::OutputFormat,
) -> Result<(), CliError> {
    let mut out = std::io::stdout();
    match cmd {
        IdentityCmd::Show => show(client, &mut out),
        IdentityCmd::Link => link(client, &mut out).await,
        IdentityCmd::Get { pubkey } => get(client, &pubkey, format, &mut out).await,
        IdentityCmd::Derive { .. }
        | IdentityCmd::Convert { .. }
        | IdentityCmd::Sign { .. }
        | IdentityCmd::Verify { .. } => unreachable!("handled before connecting"),
    }
}

/// A Nostr public key as `npub1…`, falling back to hex if bech32 fails.
fn npub(public_key: &PublicKey) -> String {
    public_key
        .to_bech32()
        .unwrap_or_else(|_| public_key.to_hex())
}

fn emit(out: &mut dyn Write, value: &Value) -> Result<(), CliError> {
    writeln!(out, "{value}").map_err(|e| CliError::Other(format!("write failed: {e}")))
}

/// Read `input` as given, or all of stdin when it is `-`.
fn read_input(input: &str) -> Result<String, CliError> {
    if input != "-" {
        return Ok(input.to_owned());
    }
    let mut text = String::new();
    std::io::stdin()
        .read_to_string(&mut text)
        .map_err(|e| CliError::Other(format!("failed to read stdin: {e}")))?;
    Ok(text.trim_end_matches(['\r', '\n']).to_owned())
}

fn derive(
    mnemonic: Option<&str>,
    passphrase: &str,
    account: u32,
    words: usize,
    out: &mut dyn Write,
) -> Result<(), CliError> {
    // A mnemonic given on the command line or on stdin is already known to
    // the caller, so it and the Nostr key behind it are never echoed.
    let generated = mnemonic.is_none();
    // Both failures are bad input — a mnemonic the caller passed, or a `--words`
    // count BIP-39 has no list for — so they are usage errors. The detail is
    // bip39's, which names a word's position and never the words themselves.
    let mnemonic = match mnemonic {
        Some(mnemonic) => read_input(mnemonic)?,
        None => Ed25519Identity::generate(words, passphrase)
            .map_err(|e| CliError::Usage(format!("{e}")))?
            .0
            .to_string(),
    };
    let identity = Ed25519Identity::from_mnemonic(&mnemonic, passphrase, account)
        .map_err(|e| CliError::Usage(format!("{e}")))?;
    // NIP-06 reads the same seed at m/44'/1237'/0'/0/0, so the mnemonic the
    // wallet and onion come from is also the one this Nostr key comes from.
    let nostr = Keys::from_mnemonic(mnemonic.as_str(), Some(passphrase))
        .map_err(|e| CliError::Key(format!("NIP-06 derivation failed: {e}")))?;
    let mut view = serde_json::to_value(identity.view())
        .map_err(|e| CliError::Other(format!("serialization failed: {e}")))?;
    view["nostr_pubkey"] = json!(npub(&nostr.public_key()));
    if generated {
        view["mnemonic"] = json!(mnemonic);
    }
    emit(out, &view)
}

fn convert(key: &str, out: &mut dyn Write) -> Result<(), CliError> {
    let public_key = Ed25519PublicKey::parse(key).map_err(|e| CliError::Usage(format!("{e}")))?;
    let view = serde_json::to_value(IdentityView::of(&public_key))
        .map_err(|e| CliError::Other(format!("serialization failed: {e}")))?;
    emit(out, &view)
}

fn sign(message: &str, out: &mut dyn Write) -> Result<(), CliError> {
    let keypair = identity_key::load()?.ok_or_else(identity_key::missing)?;
    let message = read_input(message)?;
    let result = json!({
        "ed25519_pubkey": keypair.public_key().to_hex(),
        "message": message,
        "signature": hex::encode(keypair.sign(message.as_bytes())),
    });
    emit(out, &result)
}

fn verify(key: &str, message: &str, signature: &str, out: &mut dyn Write) -> Result<(), CliError> {
    let public_key = Ed25519PublicKey::parse(key).map_err(|e| CliError::Usage(format!("{e}")))?;
    let message = read_input(message)?;
    let signature = read_input(signature)?;
    let mut signature_bytes = [0u8; 64];
    hex::decode_to_slice(signature.trim(), &mut signature_bytes)
        .map_err(|_| CliError::Usage("signature must be 128 hexadecimal characters".into()))?;
    if !public_key.verify(message.as_bytes(), &signature_bytes) {
        emit(out, &json!({ "valid": false }))?;
        return Err(CliError::Usage(
            "signature does not verify for this key and message".into(),
        ));
    }
    emit(
        out,
        &json!({ "valid": true, "ed25519_pubkey": public_key.to_hex() }),
    )
}

fn show(client: &BuzzClient, out: &mut dyn Write) -> Result<(), CliError> {
    let nostr = client.public_key();
    let mut view = json!({
        "nostr_pubkey": npub(&nostr),
        "nostr_pubkey_hex": nostr.to_hex(),
    });
    match identity_key::load()? {
        Some(keypair) => {
            let identity = serde_json::to_value(IdentityView::of(&keypair.public_key()))
                .map_err(|e| CliError::Other(format!("serialization failed: {e}")))?;
            view["ed25519_pubkey"] = identity["ed25519_pubkey"].clone();
            view["solana_address"] = identity["solana_address"].clone();
            view["onion_address"] = identity["onion_address"].clone();
        }
        None => {
            view["ed25519_pubkey"] = Value::Null;
            view["solana_address"] = Value::Null;
            view["onion_address"] = Value::Null;
        }
    }
    emit(out, &view)
}

async fn link(client: &BuzzClient, out: &mut dyn Write) -> Result<(), CliError> {
    let keypair = identity_key::load()?.ok_or_else(identity_key::missing)?;
    publish_link(client, &keypair, out).await
}

/// The date of the newest link the relay holds for `pubkey`, if it holds one.
///
/// Nothing here turns on whether that link is well signed: its date is all a
/// new link needs to be past.
async fn link_on_record(client: &BuzzClient, pubkey: &PublicKey) -> Result<Option<u64>, CliError> {
    let hex_pubkey = pubkey.to_hex();
    let filter = json!({ "kinds": [KIND_ED25519_IDENTITY], "authors": [hex_pubkey] });
    let response = client.query(&filter).await?;
    let events: Vec<Value> = serde_json::from_str(&response)
        .map_err(|e| CliError::Other(format!("failed to parse query response: {e}")))?;
    Ok(newest_link(&events, &hex_pubkey).and_then(|event| event["created_at"].as_u64()))
}

/// When to date a new link.
///
/// A relay replaces a link only with a newer one, to the second, so a link
/// published again in the second of the one on record would be refused as no
/// newer. That one is dated a second after it; any other is dated now.
fn link_time(now: Timestamp, on_record: Option<u64>) -> Timestamp {
    on_record.map_or(now, |existing| {
        now.max(Timestamp::from_secs(existing.saturating_add(1)))
    })
}

/// Bind the CLI's Nostr key to `keypair` and print the relay's write result
/// with the two addresses the key is now reachable under.
pub(crate) async fn publish_link(
    client: &BuzzClient,
    keypair: &buzz_identity::Ed25519KeyPair,
    out: &mut dyn Write,
) -> Result<(), CliError> {
    let nostr = client.public_key();
    let tags = link_tags(keypair, nostr.as_bytes())
        .iter()
        .map(|tag| Tag::parse(tag.iter().map(String::as_str)))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| CliError::Other(format!("identity link tag is malformed: {e}")))?;
    let created_at = link_time(Timestamp::now(), link_on_record(client, &nostr).await?);
    let event = client
        .sign_event(
            EventBuilder::new(Kind::Custom(KIND_ED25519_IDENTITY as u16), "")
                .tags(tags)
                .custom_created_at(created_at),
        )
        .await?;
    let response = client.submit_event(event).await?;
    let normalized =
        crate::commands::parse_write_response(&response, "a newer identity link already exists")?;
    let mut result: Value = serde_json::from_str(&normalized)
        .map_err(|e| CliError::Other(format!("relay response is not JSON: {e}")))?;
    result["solana_address"] = json!(keypair.public_key().solana_address());
    result["onion_address"] = json!(keypair.public_key().onion_address());
    emit(out, &result)
}

/// The newest link event for one author, as the relay returned it. Only events
/// of the link kind by that author qualify, whatever the filter asked for.
fn newest_link<'a>(events: &'a [Value], pubkey: &str) -> Option<&'a Value> {
    events
        .iter()
        .filter(|event| {
            event["pubkey"].as_str() == Some(pubkey)
                && event["kind"].as_u64() == Some(u64::from(KIND_ED25519_IDENTITY))
        })
        .max_by_key(|event| (event["created_at"].as_u64(), event["id"].as_str()))
}

/// The newest identity link of one Nostr key, as far as its signatures prove.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum LinkCheck {
    /// The author has no identity link among the events checked.
    Missing,
    /// The author signed the link and the Ed25519 key countersigned it.
    Verified(IdentityView),
    /// The event is not signed by its author, so whoever served it composed it.
    Unsigned,
    /// Both keys signed, but what they signed does not bind one Ed25519 key.
    Invalid(String),
}

impl LinkCheck {
    /// The link as a JSON object, with the fields every caller reports.
    #[must_use]
    pub(crate) fn to_json(&self) -> Value {
        match self {
            Self::Missing => json!({ "state": "missing" }),
            Self::Unsigned => json!({
                "state": "unsigned",
                "error": "the link event is not signed by the key it names as its author",
            }),
            Self::Invalid(error) => json!({ "state": "invalid", "error": error }),
            Self::Verified(view) => json!({
                "state": "verified",
                "ed25519_pubkey": view.ed25519_pubkey,
                "solana_address": view.solana_address,
                "onion_address": view.onion_address,
            }),
        }
    }
}

/// Check the newest identity link among `events` for `pubkey`.
///
/// A relay without NIP-EI validation stores whatever it is given, so nothing
/// is taken from the relay's word: the author's Nostr signature is checked
/// before the tags are read, and no address is reported as bound until both
/// signatures verify.
pub(crate) fn check_link(events: &[Value], pubkey: &PublicKey) -> LinkCheck {
    let hex = pubkey.to_hex();
    let Some(event) = newest_link(events, &hex) else {
        return LinkCheck::Missing;
    };
    let Ok(event) = serde_json::from_value::<nostr::Event>(event.clone()) else {
        return LinkCheck::Unsigned;
    };
    if event.pubkey != *pubkey || !event.verify().is_ok() {
        return LinkCheck::Unsigned;
    }
    match parse_link_tags(event.tags.iter().map(Tag::as_slice), pubkey.as_bytes()) {
        Ok(link) => LinkCheck::Verified(IdentityView::of(&link.ed25519)),
        Err(error) => LinkCheck::Invalid(error.to_string()),
    }
}

async fn get(
    client: &BuzzClient,
    pubkey: &str,
    format: &crate::OutputFormat,
    out: &mut dyn Write,
) -> Result<(), CliError> {
    let pubkey = PublicKey::parse(pubkey.trim())
        .map_err(|_| CliError::Usage("pubkey must be 64 hex characters or an npub".into()))?;
    let hex_pubkey = pubkey.to_hex();
    let filter = json!({ "kinds": [KIND_ED25519_IDENTITY], "authors": [hex_pubkey] });
    let response = client.query(&filter).await?;
    let events: Vec<Value> = serde_json::from_str(&response)
        .map_err(|e| CliError::Other(format!("failed to parse query response: {e}")))?;

    let mut result = json!({ "pubkey": hex_pubkey, "linked": false });
    if let Some(event) = newest_link(&events, &hex_pubkey) {
        result["linked"] = json!(true);
        if let Ok(event) = serde_json::from_value::<nostr::Event>(event.clone()) {
            result["event_id"] = json!(event.id.to_hex());
            result["created_at"] = json!(event.created_at.as_secs());
        }
        let check = check_link(&events, &pubkey);
        result["verified"] = json!(matches!(check, LinkCheck::Verified(_)));
        match check {
            LinkCheck::Verified(view) => {
                result["ed25519_pubkey"] = json!(view.ed25519_pubkey);
                result["solana_address"] = json!(view.solana_address);
                result["onion_address"] = json!(view.onion_address);
            }
            LinkCheck::Missing => {}
            LinkCheck::Unsigned | LinkCheck::Invalid(_) => {
                result["error"] = check.to_json()["error"].clone();
            }
        }
    }
    if matches!(format, crate::OutputFormat::Compact) {
        if let Some(object) = result.as_object_mut() {
            object.retain(|key, _| {
                matches!(
                    key.as_str(),
                    "pubkey" | "linked" | "verified" | "solana_address" | "onion_address"
                )
            });
        }
    }
    emit(out, &result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use buzz_identity::Ed25519KeyPair;
    use std::sync::{Arc, Mutex};

    const MNEMONIC: &str =
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

    fn is_relay(cmd: &IdentityCmd) -> bool {
        run_local(cmd, &mut Vec::new()).is_none()
    }

    fn run(cmd: &IdentityCmd) -> (String, Result<(), CliError>) {
        let mut out: Vec<u8> = Vec::new();
        let result = run_local(cmd, &mut out).expect("a local subcommand");
        (String::from_utf8(out).expect("utf8"), result)
    }

    fn derive_cmd(mnemonic: Option<&str>) -> IdentityCmd {
        IdentityCmd::Derive {
            mnemonic: mnemonic.map(str::to_owned),
            passphrase: String::new(),
            account: 0,
            words: 12,
        }
    }

    #[test]
    fn derive_reproduces_the_reference_identity_and_its_nostr_key() {
        let (stdout, result) = run(&derive_cmd(Some(MNEMONIC)));
        result.expect("derive");
        let value: Value = serde_json::from_str(stdout.trim()).expect("json");
        assert_eq!(
            value["solana_address"],
            "HAgk14JpMQLgt6rVgv7cBQFJWFto5Dqxi472uT3DKpqk"
        );
        assert_eq!(
            value["onion_address"],
            "6a3coysgu5nz3yzut3kcwfpcgl3fdd6cb5p42ty5mtub7g6sld35qlid.onion"
        );
        assert!(value["nostr_pubkey"]
            .as_str()
            .is_some_and(|npub| npub.starts_with("npub1")));
        // A supplied mnemonic is already known to the caller: never echo it.
        assert!(value.get("mnemonic").is_none());
    }

    #[test]
    fn derive_reports_an_invalid_mnemonic() {
        // A bad mnemonic is the caller's input to fix, not a failure of the
        // command: an input error, and one that does not echo the words: the
        // wrong word count, an unknown word, and the reference phrase with its
        // checksum word replaced.
        for mnemonic in [
            "zoo zebra zinc",
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon zoo",
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon",
        ] {
            match run(&derive_cmd(Some(mnemonic))).1 {
                Err(CliError::Usage(message)) => {
                    assert!(message.starts_with("invalid mnemonic: "), "{message}");
                    for word in mnemonic.split_whitespace() {
                        assert!(!message.contains(word), "{message}");
                    }
                }
                other => panic!("expected a usage error for {mnemonic:?}, got {other:?}"),
            }
        }
        assert!(matches!(
            run(&derive_cmd(Some(""))).1,
            Err(CliError::Usage(_))
        ));
    }

    #[test]
    fn derive_refuses_a_word_count_bip39_has_no_list_for() {
        let cmd = |words| IdentityCmd::Derive {
            mnemonic: None,
            passphrase: String::new(),
            account: 0,
            words,
        };
        for words in [0, 13, 27] {
            assert!(
                matches!(run(&cmd(words)).1, Err(CliError::Usage(_))),
                "{words} words"
            );
        }
        for words in [12, 15, 18, 21, 24] {
            run(&cmd(words)).1.expect("a word count with a BIP-39 list");
        }
    }

    #[test]
    fn convert_reads_every_encoding() {
        let onion = "6a3coysgu5nz3yzut3kcwfpcgl3fdd6cb5p42ty5mtub7g6sld35qlid.onion";
        let (stdout, result) = run(&IdentityCmd::Convert {
            key: onion.to_owned(),
        });
        result.expect("convert");
        let value: Value = serde_json::from_str(stdout.trim()).expect("json");
        assert_eq!(
            value["solana_address"],
            "HAgk14JpMQLgt6rVgv7cBQFJWFto5Dqxi472uT3DKpqk"
        );
        assert!(run(&IdentityCmd::Convert {
            key: "http://example.org".to_owned(),
        })
        .1
        .is_err());
    }

    #[test]
    fn verify_accepts_the_test_vector_signature_and_rejects_tampering() {
        // RFC 8032 §7.1 TEST 1.
        let key = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
        let signature = "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b";
        let (stdout, result) = run(&IdentityCmd::Verify {
            key: key.to_owned(),
            message: String::new(),
            signature: signature.to_owned(),
        });
        result.expect("valid");
        assert_eq!(
            serde_json::from_str::<Value>(stdout.trim()).expect("json"),
            json!({
                "valid": true,
                "ed25519_pubkey": "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
            })
        );

        let (stdout, result) = run(&IdentityCmd::Verify {
            key: key.to_owned(),
            message: "tampered".to_owned(),
            signature: signature.to_owned(),
        });
        assert!(result.is_err(), "a wrong message must not verify");
        assert_eq!(
            serde_json::from_str::<Value>(stdout.trim()).expect("json"),
            json!({ "valid": false })
        );
    }

    #[test]
    fn relay_subcommands_are_not_local() {
        assert!(is_relay(&IdentityCmd::Show));
        assert!(is_relay(&IdentityCmd::Link));
        assert!(is_relay(&IdentityCmd::Get {
            pubkey: "00".repeat(32)
        }));
    }

    #[test]
    fn newest_link_picks_the_live_event() {
        let pubkey = "aa".repeat(32);
        let events = vec![
            json!({ "id": "b", "pubkey": pubkey, "kind": KIND_ED25519_IDENTITY, "created_at": 10, "tags": [] }),
            json!({ "id": "a", "pubkey": pubkey, "kind": KIND_ED25519_IDENTITY, "created_at": 10, "tags": [] }),
            json!({ "id": "c", "pubkey": "bb".repeat(32), "kind": KIND_ED25519_IDENTITY, "created_at": 99, "tags": [] }),
            json!({ "id": "d", "pubkey": pubkey, "kind": KIND_ED25519_IDENTITY, "created_at": 5, "tags": [] }),
            // Another kind by the author is not a link, however new.
            json!({ "id": "e", "pubkey": pubkey, "kind": 0, "created_at": 99, "tags": [] }),
        ];
        // Same `created_at`: the higher event ID wins, as NIP-01 specifies.
        assert_eq!(newest_link(&events, &pubkey).unwrap()["id"], "b");
        assert!(newest_link(&events, &"cc".repeat(32)).is_none());
    }

    /// A link event signed the way [`publish_link`] signs one.
    async fn signed_link_event(
        keys: &Keys,
        identity: &buzz_identity::Ed25519KeyPair,
    ) -> nostr::Event {
        let tags = link_tags(identity, keys.public_key().as_bytes())
            .iter()
            .map(|tag| Tag::parse(tag.iter().map(String::as_str)))
            .collect::<Result<Vec<_>, _>>()
            .expect("tags");
        EventBuilder::new(Kind::Custom(KIND_ED25519_IDENTITY as u16), "")
            .tags(tags)
            .sign_with_keys(keys)
            .expect("sign")
    }

    #[tokio::test]
    async fn a_link_both_keys_signed_verifies() {
        let keys = Keys::generate();
        let identity = Ed25519KeyPair::from_seed([1u8; 32]);
        let event = signed_link_event(&keys, &identity).await;
        let view = IdentityView::of(&identity.public_key());
        assert_eq!(
            check_link(
                &[serde_json::to_value(&event).expect("json")],
                &keys.public_key()
            ),
            LinkCheck::Verified(view.clone())
        );
        assert_eq!(check_link(&[], &keys.public_key()), LinkCheck::Missing);
        let json = LinkCheck::Verified(view.clone()).to_json();
        assert_eq!(json["state"], "verified");
        assert_eq!(json["onion_address"], view.onion_address);
    }

    #[tokio::test]
    async fn a_link_nobody_signed_by_the_author_is_not_believed() {
        let keys = Keys::generate();
        let impostor = Keys::generate();
        let identity = Ed25519KeyPair::from_seed([2u8; 32]);
        // A third party binds *their* key to the author's name, signs it with
        // their own Nostr key, and publishes it under the author's pubkey.
        let mut event =
            serde_json::to_value(signed_link_event(&impostor, &identity).await).expect("json");
        event["pubkey"] = json!(keys.public_key().to_hex());
        assert_eq!(
            check_link(&[event], &keys.public_key()),
            LinkCheck::Unsigned
        );
    }

    #[tokio::test]
    async fn a_signed_link_with_a_bad_countersignature_is_invalid() {
        let keys = Keys::generate();
        let identity = Ed25519KeyPair::from_seed([3u8; 32]);
        // Well signed by the author, but the Ed25519 signature is noise: the
        // author's key alone, without the onion key, cannot make a link.
        let mut tags: Vec<Vec<String>> = link_tags(&identity, keys.public_key().as_bytes())
            .into_iter()
            .collect();
        let signature = tags
            .iter_mut()
            .find(|tag| tag.first().is_some_and(|name| name == "ed25519-sig"))
            .expect("signature tag");
        signature[1] = "00".repeat(64);
        let event = EventBuilder::new(Kind::Custom(KIND_ED25519_IDENTITY as u16), "")
            .tags(
                tags.iter()
                    .map(|tag| Tag::parse(tag.iter().map(String::as_str)))
                    .collect::<Result<Vec<_>, _>>()
                    .expect("tags"),
            )
            .sign_with_keys(&keys)
            .expect("sign");
        let value = serde_json::to_value(event).expect("json");
        match check_link(&[value], &keys.public_key()) {
            LinkCheck::Invalid(error) => assert!(!error.is_empty()),
            other => panic!("expected Invalid, got {other:?}"),
        }
    }

    #[test]
    fn a_new_link_is_dated_past_whatever_is_on_record() {
        let now = Timestamp::from_secs(1_000);
        for (on_record, dated) in [(None, 1_000), (Some(900), 1_000), (Some(1_000), 1_001)] {
            assert_eq!(
                link_time(now, on_record),
                Timestamp::from_secs(dated),
                "on record: {on_record:?}"
            );
        }
        // Ahead of this clock, a link still has to be dated past it.
        assert_eq!(link_time(now, Some(1_100)), Timestamp::from_secs(1_101));
    }

    /// A relay keeping the newest link per author, as a replaceable event is
    /// kept: only a strictly newer one replaces it.
    #[derive(Clone, Default)]
    struct NewestLink(Arc<Mutex<Option<Value>>>);

    /// A relay keeping the newest link, its URL, and the Nostr key it sees.
    async fn relay_keeping_the_newest_link() -> (String, NewestLink, Keys) {
        use axum::extract::State;
        use axum::http::StatusCode;
        use axum::routing::post;
        let asks_for = |filter: &Value, event: &Value| {
            filter["kinds"]
                .as_array()
                .is_some_and(|kinds| kinds.contains(&json!(KIND_ED25519_IDENTITY)))
                && filter["authors"].as_array().is_some_and(|authors| {
                    event["pubkey"]
                        .as_str()
                        .is_some_and(|author| authors.contains(&json!(author)))
                })
        };
        let newest = NewestLink::default();
        let app = axum::Router::new()
            .route(
                "/query",
                post(
                    move |State(newest): State<NewestLink>, body: axum::body::Bytes| async move {
                        let filters: Vec<Value> =
                            serde_json::from_slice(&body).expect("the request is filters");
                        let held = newest.0.lock().expect("lock").clone();
                        let events: Vec<Value> = held
                            .filter(|event| filters.iter().any(|filter| asks_for(filter, event)))
                            .into_iter()
                            .collect();
                        (StatusCode::OK, axum::Json(events))
                    },
                ),
            )
            .route(
                "/events",
                post(
                    |State(newest): State<NewestLink>, axum::Json(event): axum::Json<Value>| async move {
                        let mut held = newest.0.lock().expect("lock");
                        let newer = held.as_ref().is_none_or(|on_record| {
                            event["created_at"].as_u64() > on_record["created_at"].as_u64()
                        });
                        let reply = if newer {
                            *held = Some(event.clone());
                            json!({ "event_id": event["id"], "accepted": true })
                        } else {
                            json!({
                                "event_id": event["id"],
                                "accepted": true,
                                "message": "duplicate: a newer event is already stored",
                            })
                        };
                        (StatusCode::OK, axum::Json(reply))
                    },
                ),
            )
            .with_state(newest.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("a port");
        let address = listener.local_addr().expect("address");
        tokio::spawn(async move { axum::serve(listener, app).await.expect("the relay serves") });
        (format!("http://{address}"), newest, Keys::generate())
    }

    fn on_record(newest: &NewestLink, keys: &Keys, created_at: Timestamp) -> nostr::Event {
        let event = EventBuilder::new(Kind::Custom(KIND_ED25519_IDENTITY as u16), "")
            .custom_created_at(created_at)
            .sign_with_keys(keys)
            .expect("sign");
        *newest.0.lock().expect("lock") = Some(serde_json::to_value(&event).expect("json"));
        event
    }

    /// Mutation: date a link `now` whatever is on record → publishing again
    /// in the same second is refused as no newer → RED.
    #[tokio::test]
    async fn a_link_published_again_in_the_same_second_is_still_stored() {
        let (url, newest, keys) = relay_keeping_the_newest_link().await;
        let now = Timestamp::now();
        let on_record = on_record(&newest, &keys, now);
        let client = BuzzClient::new(
            url,
            crate::credentials::Credentials::from_keys(keys.clone()),
        )
        .expect("client");
        let identity = Ed25519KeyPair::from_seed([4u8; 32]);
        publish_link(&client, &identity, &mut Vec::new())
            .await
            .expect("the link published again is stored");

        let stored = newest
            .0
            .lock()
            .expect("lock")
            .clone()
            .expect("a link on record");
        assert_ne!(
            stored["id"],
            json!(on_record.id.to_hex()),
            "the new link won"
        );
        let stored_at = stored["created_at"].as_u64().expect("dated");
        assert!(
            stored_at > on_record.created_at.as_secs() && stored_at <= now.as_secs() + 1,
            "dated {stored_at}, on record was {} and it is now {now}",
            on_record.created_at.as_secs()
        );
        match check_link(std::slice::from_ref(&stored), &keys.public_key()) {
            LinkCheck::Verified(view) => {
                assert_eq!(view.onion_address, identity.public_key().onion_address())
            }
            other => panic!("the stored link is {other:?}"),
        }
    }

    #[tokio::test]
    async fn a_first_link_is_dated_now() {
        let (url, newest, keys) = relay_keeping_the_newest_link().await;
        let client = BuzzClient::new(
            url,
            crate::credentials::Credentials::from_keys(keys.clone()),
        )
        .expect("client");
        let identity = Ed25519KeyPair::from_seed([5u8; 32]);
        let before = Timestamp::now().as_secs();
        publish_link(&client, &identity, &mut Vec::new())
            .await
            .expect("the first link is stored");
        let after = Timestamp::now().as_secs();

        let stored = newest
            .0
            .lock()
            .expect("lock")
            .clone()
            .expect("a link on record");
        let stored_at = stored["created_at"].as_u64().expect("dated");
        assert!(
            (before..=after).contains(&stored_at),
            "dated {stored_at}, it is {after}"
        );
    }
}
