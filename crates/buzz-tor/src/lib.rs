#![deny(unsafe_code)]
#![warn(missing_docs)]
//! An embedded Tor client that hosts onion services.
//!
//! A Buzz install can be reached over Tor without a public address or a
//! certificate. This crate embeds arti, the Tor Project's Rust client, and
//! hosts a local TCP service as a Tor v3 onion whose identity is an Ed25519
//! key: the same key that is a Solana address (see `buzz-identity` and
//! NIP-EI).
//!
//! The caller owns the identity key and its storage. The client keeps no key
//! on disk, because its keystore is in memory: the onion address is exactly
//! what the caller's key derives, and nothing on disk can outlive the key or
//! shadow it on restart.
//!
//! Before the first connection the process must have a rustls
//! `CryptoProvider` installed. This workspace compiles both `ring` and
//! `aws-lc-rs`, so rustls cannot choose one by itself.

// Test code may use the production bans in clippy.toml.
#![cfg_attr(test, allow(clippy::disallowed_methods, clippy::disallowed_macros))]

mod config;
mod node;
mod retry;
mod service;

pub use config::{
    TorNodeConfig, DEFAULT_BOOTSTRAP_ATTEMPTS, DEFAULT_BOOTSTRAP_TIMEOUT, MAX_ONION_SERVICES,
};
pub use node::{TorError, TorNode, TorStatus};
pub use retry::Backoff;
pub use service::{OnionService, OnionState};
