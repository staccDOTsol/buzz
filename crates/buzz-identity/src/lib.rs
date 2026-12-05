#![deny(unsafe_code)]
#![warn(missing_docs)]
//! Ed25519 identity collapse for Buzz.
//!
//! One Ed25519 keypair is three identities at once. The same 32 public bytes,
//! encoded three ways:
//!
//! - **Solana wallet** — base58 of the public key. A BIP-39 mnemonic derives it
//!   at the path Phantom and Solflare use, `m/44'/501'/account'/0'`, so an
//!   existing wallet mnemonic is already a Buzz identity.
//! - **Tor v3 onion service** — base32 of the public key, a checksum, and the
//!   version byte (tor's `rend-spec-v3`, `[ONIONADDRESS]`). The seed is the
//!   onion service's identity key as it is the wallet's.
//! - **Nostr** — a Nostr key signs Schnorr over secp256k1, so it cannot share
//!   the Ed25519 key itself. It binds to that key with a signed link instead
//!   ([`link`]): both keys sign, so each provably consents to the other.
//!
//! This crate is pure: no network, no storage, no I/O. It derives, encodes,
//! signs, and verifies. `buzz-tor` runs the onion service, and the relay
//! rejects an identity-link event whose tags fail [`parse_link_tags`].

// Test code may use the production bans in clippy.toml.
#![cfg_attr(test, allow(clippy::disallowed_methods, clippy::disallowed_macros))]

pub mod address;
pub mod identity;
pub mod key;
pub mod link;
pub mod slip10;

pub use address::{onion_address, onion_to_public_key, solana_address, solana_to_public_key};
pub use identity::{Ed25519Identity, IdentityView};
pub use key::{Ed25519KeyPair, Ed25519PublicKey};
pub use link::{
    link_challenge, link_tags, parse_link_tags, IdentityLink, LinkError, LINK_CHALLENGE_PREFIX,
    TAG_ED25519, TAG_ED25519_SIGNATURE, TAG_ONION, TAG_SOLANA,
};

use thiserror::Error;

/// Why an identity could not be derived, decoded, or verified.
#[derive(Debug, Error, PartialEq, Eq, Clone)]
pub enum IdentityError {
    /// The mnemonic is not a valid BIP-39 phrase.
    #[error("invalid mnemonic: {0}")]
    Mnemonic(String),
    /// The secret key is not 32 bytes of hex.
    #[error("invalid secret key: {0}")]
    SecretKey(String),
    /// An address is not a well-formed encoding of a public key.
    #[error("invalid {encoding} address: {reason}")]
    Address {
        /// Which encoding failed: `solana` or `onion`.
        encoding: &'static str,
        /// What is wrong with it.
        reason: &'static str,
    },
    /// Key derivation failed. HMAC-SHA512 accepts every key length, so a
    /// well-formed call does not produce this.
    #[error("key derivation failed")]
    Derivation,
    /// Input matched no encoding of a public key.
    #[error("invalid public key: {0}")]
    Encoding(String),
}

pub(crate) fn address_error(encoding: &'static str, reason: &'static str) -> IdentityError {
    IdentityError::Address { encoding, reason }
}
