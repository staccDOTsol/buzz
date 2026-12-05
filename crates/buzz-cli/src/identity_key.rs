//! Where `buzz identity` and `buzz tor` find the Ed25519 key.
//!
//! The CLI never stores this key. It comes from the environment, so a secret
//! never appears in a process list or a shell history:
//!
//! - `BUZZ_ED25519_SEED` — the 32-byte seed as hexadecimal, or
//! - `BUZZ_MNEMONIC` — a BIP-39 mnemonic, derived at the Solana path, with
//!   optional `BUZZ_MNEMONIC_PASSPHRASE` and `BUZZ_IDENTITY_ACCOUNT`.
//!
//! The seed wins when both are set, so a service key can override a wallet.

use buzz_identity::{Ed25519Identity, Ed25519KeyPair};

use crate::error::CliError;

/// The Ed25519 seed as hexadecimal.
pub(crate) const SEED_ENV: &str = "BUZZ_ED25519_SEED";
/// A BIP-39 mnemonic the identity is derived from.
pub(crate) const MNEMONIC_ENV: &str = "BUZZ_MNEMONIC";
/// The BIP-39 passphrase that goes with [`MNEMONIC_ENV`].
pub(crate) const PASSPHRASE_ENV: &str = "BUZZ_MNEMONIC_PASSPHRASE";
/// The account index in `m/44'/501'/account'/0'` (default `0`).
pub(crate) const ACCOUNT_ENV: &str = "BUZZ_IDENTITY_ACCOUNT";

/// Read the configured Ed25519 key, or `None` when no variable names one.
pub(crate) fn load() -> Result<Option<Ed25519KeyPair>, CliError> {
    resolve(|name| std::env::var(name).ok())
}

/// The error for a command that needs an Ed25519 key and has none. It is a
/// key error, like a missing Nostr key: nothing is wrong with the input.
pub(crate) fn missing() -> CliError {
    CliError::Key(format!(
        "no Ed25519 identity: set {MNEMONIC_ENV} or {SEED_ENV} (see `buzz identity derive`)"
    ))
}

/// [`load`] against any variable lookup, so tests need no process environment.
pub(crate) fn resolve(
    get: impl Fn(&str) -> Option<String>,
) -> Result<Option<Ed25519KeyPair>, CliError> {
    let value = |name: &str| {
        get(name)
            .map(|value| value.trim().to_owned())
            .filter(|value| !value.is_empty())
    };
    if let Some(seed) = value(SEED_ENV) {
        return Ed25519KeyPair::from_hex(&seed)
            .map(Some)
            .map_err(|_| CliError::Key(format!("{SEED_ENV} is not 64 hexadecimal characters")));
    }
    let Some(mnemonic) = value(MNEMONIC_ENV) else {
        return Ok(None);
    };
    let account = match value(ACCOUNT_ENV) {
        Some(account) => account
            .parse::<u32>()
            .map_err(|_| CliError::Key(format!("{ACCOUNT_ENV} must be a whole number")))?,
        None => 0,
    };
    let identity = Ed25519Identity::from_mnemonic(
        &mnemonic,
        &value(PASSPHRASE_ENV).unwrap_or_default(),
        account,
    )
    .map_err(|error| CliError::Key(format!("{MNEMONIC_ENV}: {error}")))?;
    Ok(Some(identity.keypair().clone()))
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;
    use buzz_identity::Ed25519PublicKey;

    const MNEMONIC: &str =
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

    fn vars(pairs: &[(&str, &str)]) -> HashMap<String, String> {
        pairs
            .iter()
            .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
            .collect()
    }

    fn load(vars: &HashMap<String, String>) -> Result<Option<Ed25519KeyPair>, CliError> {
        resolve(|name| vars.get(name).cloned())
    }

    fn reference_key() -> Ed25519PublicKey {
        Ed25519Identity::from_mnemonic(MNEMONIC, "", 0)
            .expect("mnemonic")
            .public_key()
    }

    #[test]
    fn no_variables_means_no_identity() {
        assert!(matches!(load(&vars(&[])), Ok(None)));
    }

    #[test]
    fn mnemonic_derives_the_solana_identity() {
        let keypair = load(&vars(&[(MNEMONIC_ENV, MNEMONIC)]))
            .expect("load")
            .expect("a key");
        assert_eq!(keypair.public_key(), reference_key());
    }

    #[test]
    fn passphrase_and_account_select_other_identities() {
        let expected = Ed25519Identity::from_mnemonic(MNEMONIC, "secret", 3)
            .expect("mnemonic")
            .public_key();
        let keypair = load(&vars(&[
            (MNEMONIC_ENV, MNEMONIC),
            (PASSPHRASE_ENV, "secret"),
            (ACCOUNT_ENV, "3"),
        ]))
        .expect("load")
        .expect("a key");
        assert_eq!(keypair.public_key(), expected);
    }

    #[test]
    fn seed_overrides_the_mnemonic() {
        let seed = Ed25519KeyPair::from_seed([1u8; 32]);
        let keypair = load(&vars(&[
            (MNEMONIC_ENV, MNEMONIC),
            (SEED_ENV, &seed.to_seed_hex()),
        ]))
        .expect("load")
        .expect("a key");
        assert_eq!(keypair.public_key(), seed.public_key());
    }

    #[test]
    fn bad_values_are_rejected_without_echoing_them() {
        assert!(matches!(
            load(&vars(&[(SEED_ENV, "hunter2")])),
            Err(CliError::Key(_))
        ));
        match load(&vars(&[(MNEMONIC_ENV, "not a mnemonic hunter2")])) {
            Err(CliError::Key(message)) => assert!(!message.contains("hunter2")),
            other => panic!("expected Key, got {other:?}"),
        }
        assert!(matches!(
            load(&vars(&[(MNEMONIC_ENV, MNEMONIC), (ACCOUNT_ENV, "first")])),
            Err(CliError::Key(_))
        ));
    }

    #[test]
    fn blank_values_mean_unset() {
        assert!(matches!(
            load(&vars(&[
                (MNEMONIC_ENV, "   "),
                (SEED_ENV, ""),
                (ACCOUNT_ENV, " "),
            ])),
            Ok(None)
        ));
    }

    #[test]
    fn values_are_trimmed() {
        let keypair = load(&vars(&[(MNEMONIC_ENV, &format!("  {MNEMONIC}  "))]))
            .expect("load")
            .expect("a key");
        assert_eq!(keypair.public_key(), reference_key());
    }

    #[test]
    fn missing_explains_how_to_set_an_identity() {
        let message = missing().to_string();
        assert!(message.contains(MNEMONIC_ENV));
        assert!(message.contains(SEED_ENV));
    }
}
