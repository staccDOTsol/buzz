//! The signed binding between a Nostr key and an Ed25519 key.
//!
//! A Nostr key cannot sign with Ed25519, so "Nostr = Solana = onion" is a
//! link two keys make rather than one key in three encodings. The Nostr key
//! signs an identity-link event that names the Ed25519 key, and the Ed25519
//! key signs a challenge naming the Nostr key. Each signature proves its key
//! consented, so no third party can link one key to the other.

use std::collections::BTreeMap;

use thiserror::Error;

use crate::key::{Ed25519KeyPair, Ed25519PublicKey};

/// Domain separator in front of the challenge. It keeps a link signature
/// from reading as any other kind of Ed25519 signature.
pub const LINK_CHALLENGE_PREFIX: &str = "buzz:ed25519-link:v1:";
/// Tag naming the Ed25519 public key as lowercase hexadecimal.
pub const TAG_ED25519: &str = "ed25519";
/// Tag carrying the Ed25519 signature of the challenge as lowercase hexadecimal.
pub const TAG_ED25519_SIGNATURE: &str = "ed25519-sig";
/// Tag carrying the linked Solana wallet address.
pub const TAG_SOLANA: &str = "solana";
/// Tag carrying the linked Tor v3 onion address.
pub const TAG_ONION: &str = "onion";

/// Every tag an identity-link event must carry.
const LINK_TAG_NAMES: [&str; 4] = [TAG_ED25519, TAG_ED25519_SIGNATURE, TAG_SOLANA, TAG_ONION];

/// The message an Ed25519 key signs to bind itself to a Nostr key.
///
/// The challenge names the Nostr key, so a signature made for one key can
/// never be replayed into a link for another.
#[must_use]
pub fn link_challenge(nostr_pubkey: &[u8; 32]) -> Vec<u8> {
    format!("{LINK_CHALLENGE_PREFIX}{}", hex::encode(nostr_pubkey)).into_bytes()
}

/// Why an identity-link event's tags do not form a valid link.
#[derive(Debug, Error, PartialEq, Eq, Clone)]
pub enum LinkError {
    /// The event has no tag with this name.
    #[error("missing {0} tag")]
    Missing(&'static str),
    /// The event has more than one tag with this name.
    #[error("more than one {0} tag")]
    Duplicate(&'static str),
    /// The tag's value does not decode.
    #[error("invalid {0} tag")]
    Invalid(&'static str),
    /// The tag's value is not an encoding of the Ed25519 public key.
    #[error("{0} tag does not match the ed25519 public key")]
    Mismatch(&'static str),
    /// The Ed25519 signature does not verify for the Nostr author.
    #[error("ed25519 signature does not verify")]
    Signature,
}

/// A validated link from a Nostr key to an Ed25519 key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IdentityLink {
    /// The Ed25519 key the Nostr author is bound to.
    pub ed25519: Ed25519PublicKey,
}

/// Build the four tags of an identity-link event for `nostr_pubkey`.
///
/// The caller adds them to an event it signs with the Nostr key. The Solana
/// and onion tags are derived from the Ed25519 key, so a client that cannot
/// derive them itself can still show every encoding.
#[must_use]
pub fn link_tags(keypair: &Ed25519KeyPair, nostr_pubkey: &[u8; 32]) -> Vec<Vec<String>> {
    let public_key = keypair.public_key();
    let signature = hex::encode(keypair.sign(&link_challenge(nostr_pubkey)));
    [
        (TAG_ED25519, public_key.to_hex()),
        (TAG_ED25519_SIGNATURE, signature),
        (TAG_SOLANA, public_key.solana_address()),
        (TAG_ONION, public_key.onion_address()),
    ]
    .into_iter()
    .map(|(name, value)| vec![name.to_owned(), value])
    .collect()
}

/// Validate the tags of an identity-link event authored by `nostr_pubkey`.
///
/// Each of the four link tags is required exactly once, the Solana and onion
/// values must be the encodings of the named Ed25519 key, and the signature
/// must verify. Tags with other names are ignored.
pub fn parse_link_tags<'a>(
    tags: impl IntoIterator<Item = &'a [String]>,
    nostr_pubkey: &[u8; 32],
) -> Result<IdentityLink, LinkError> {
    let mut found: BTreeMap<&'static str, &str> = BTreeMap::new();
    for tag in tags {
        let [name, value] = tag else {
            continue;
        };
        let Some(known) = LINK_TAG_NAMES
            .into_iter()
            .find(|known| *known == name.as_str())
        else {
            continue;
        };
        if found.insert(known, value.as_str()).is_some() {
            return Err(LinkError::Duplicate(known));
        }
    }
    let mut value = |name: &'static str| found.remove(name).ok_or(LinkError::Missing(name));

    let ed25519 = Ed25519PublicKey::from_hex(value(TAG_ED25519)?)
        .map_err(|_| LinkError::Invalid(TAG_ED25519))?;
    let signature = decode_signature(value(TAG_ED25519_SIGNATURE)?)?;
    for (name, derived) in [
        (TAG_SOLANA, ed25519.solana_address()),
        (TAG_ONION, ed25519.onion_address()),
    ] {
        if value(name)? != derived {
            return Err(LinkError::Mismatch(name));
        }
    }
    if !ed25519.verify(&link_challenge(nostr_pubkey), &signature) {
        return Err(LinkError::Signature);
    }
    Ok(IdentityLink { ed25519 })
}

/// Decode 128 hexadecimal characters into a signature.
fn decode_signature(value: &str) -> Result<[u8; 64], LinkError> {
    let mut signature = [0u8; 64];
    hex::decode_to_slice(value, &mut signature)
        .map_err(|_| LinkError::Invalid(TAG_ED25519_SIGNATURE))?;
    Ok(signature)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn nostr_pubkey() -> [u8; 32] {
        let mut pubkey = [0u8; 32];
        pubkey[31] = 7;
        pubkey
    }

    fn keypair(seed: u8) -> Ed25519KeyPair {
        Ed25519KeyPair::from_seed([seed; 32])
    }

    fn slices(tags: &[Vec<String>]) -> Vec<&[String]> {
        tags.iter().map(Vec::as_slice).collect()
    }

    fn without(tags: &[Vec<String>], name: &str) -> Vec<Vec<String>> {
        tags.iter()
            .filter(|tag| tag.first().map(String::as_str) != Some(name))
            .cloned()
            .collect()
    }

    fn with(tags: &[Vec<String>], extra: &[&str]) -> Vec<Vec<String>> {
        let mut tags = tags.to_vec();
        tags.push(extra.iter().map(|part| (*part).to_owned()).collect());
        tags
    }

    fn replaced(tags: &[Vec<String>], name: &str, value: &str) -> Vec<Vec<String>> {
        tags.iter()
            .map(|tag| {
                if tag.first().map(String::as_str) == Some(name) {
                    vec![name.to_owned(), value.to_owned()]
                } else {
                    tag.clone()
                }
            })
            .collect()
    }

    fn link(seed: u8) -> IdentityLink {
        IdentityLink {
            ed25519: keypair(seed).public_key(),
        }
    }

    #[test]
    fn a_well_formed_link_validates() {
        let tags = link_tags(&keypair(9), &nostr_pubkey());
        assert_eq!(tags.len(), 4);
        assert_eq!(parse_link_tags(slices(&tags), &nostr_pubkey()), Ok(link(9)));
    }

    #[test]
    fn challenge_names_the_nostr_key_under_a_domain_separator() {
        assert_eq!(
            link_challenge(&nostr_pubkey()),
            format!("buzz:ed25519-link:v1:{}07", "00".repeat(31)).into_bytes()
        );
    }

    #[test]
    fn the_signature_binds_this_nostr_key_only() {
        let tags = link_tags(&keypair(9), &nostr_pubkey());
        let mut other = nostr_pubkey();
        other[31] = 8;
        assert_eq!(
            parse_link_tags(slices(&tags), &other),
            Err(LinkError::Signature)
        );
    }

    #[test]
    fn each_tag_is_required() {
        let tags = link_tags(&keypair(9), &nostr_pubkey());
        for name in LINK_TAG_NAMES {
            assert_eq!(
                parse_link_tags(slices(&without(&tags, name)), &nostr_pubkey()),
                Err(LinkError::Missing(name))
            );
        }
        assert_eq!(
            parse_link_tags([], &nostr_pubkey()),
            Err(LinkError::Missing(TAG_ED25519))
        );
    }

    #[test]
    fn no_tag_may_repeat() {
        let tags = link_tags(&keypair(9), &nostr_pubkey());
        for name in LINK_TAG_NAMES {
            let duplicated = with(&tags, &[name, "again"]);
            assert_eq!(
                parse_link_tags(slices(&duplicated), &nostr_pubkey()),
                Err(LinkError::Duplicate(name))
            );
        }
    }

    #[test]
    fn derived_encodings_must_match_the_ed25519_key() {
        let tags = link_tags(&keypair(9), &nostr_pubkey());
        let other = keypair(10).public_key();
        for (name, value) in [
            (TAG_SOLANA, other.solana_address()),
            (TAG_ONION, other.onion_address()),
        ] {
            assert_eq!(
                parse_link_tags(slices(&replaced(&tags, name, &value)), &nostr_pubkey()),
                Err(LinkError::Mismatch(name))
            );
        }
    }

    #[test]
    fn malformed_values_are_rejected() {
        let tags = link_tags(&keypair(9), &nostr_pubkey());
        for (name, value, expected) in [
            (
                TAG_ED25519,
                "not hex".to_owned(),
                LinkError::Invalid(TAG_ED25519),
            ),
            (
                TAG_ED25519,
                "00".repeat(31),
                LinkError::Invalid(TAG_ED25519),
            ),
            (
                TAG_ED25519_SIGNATURE,
                "f".repeat(64),
                LinkError::Invalid(TAG_ED25519_SIGNATURE),
            ),
            (TAG_ED25519_SIGNATURE, "00".repeat(64), LinkError::Signature),
            (
                TAG_SOLANA,
                "not base58 0OIl".to_owned(),
                LinkError::Mismatch(TAG_SOLANA),
            ),
            (
                TAG_ONION,
                "http://example.org".to_owned(),
                LinkError::Mismatch(TAG_ONION),
            ),
        ] {
            assert_eq!(
                parse_link_tags(slices(&replaced(&tags, name, &value)), &nostr_pubkey()),
                Err(expected),
                "{name} = {value}"
            );
        }
    }

    #[test]
    fn a_signature_cannot_be_moved_to_another_ed25519_key() {
        let tags = link_tags(&keypair(9), &nostr_pubkey());
        let other = keypair(10).public_key();
        let stolen = replaced(&tags, TAG_ED25519, &other.to_hex());
        let stolen = replaced(&stolen, TAG_SOLANA, &other.solana_address());
        let stolen = replaced(&stolen, TAG_ONION, &other.onion_address());
        assert_eq!(
            parse_link_tags(slices(&stolen), &nostr_pubkey()),
            Err(LinkError::Signature)
        );
    }

    #[test]
    fn tags_with_other_names_are_ignored() {
        let tags = link_tags(&keypair(9), &nostr_pubkey());
        let tags = with(&with(&tags, &["alt", "value"]), &["solo"]);
        assert_eq!(parse_link_tags(slices(&tags), &nostr_pubkey()), Ok(link(9)));
    }
}
