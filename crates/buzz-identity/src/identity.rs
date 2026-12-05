//! One BIP-39 mnemonic as an Ed25519 identity.

use bip39::Mnemonic;
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

use crate::key::{Ed25519KeyPair, Ed25519PublicKey};
use crate::slip10::{derive_ed25519, hardened};
use crate::IdentityError;

/// SLIP-44 coin type of Solana.
pub const SOLANA_COIN_TYPE: u32 = 501;
/// BIP-44 purpose.
const PURPOSE: u32 = 44;
/// Phantom and Solflare only ever use the first change index.
const CHANGE: u32 = 0;
/// The word count Phantom generates by default.
pub const DEFAULT_MNEMONIC_WORDS: usize = 12;

/// An Ed25519 identity: the keypair behind a Solana address and an onion.
///
/// Build one from a mnemonic with [`Self::from_mnemonic`], or hold an
/// existing key with [`Self::from_keypair`].
#[derive(Clone, Debug)]
pub struct Ed25519Identity(Ed25519KeyPair);

impl Ed25519Identity {
    /// Hold an existing keypair as an identity.
    #[must_use]
    pub fn from_keypair(keypair: Ed25519KeyPair) -> Self {
        Self(keypair)
    }

    /// Derive `account` at `m/44'/501'/account'/0'` from a BIP-39 seed.
    ///
    /// This is the path Phantom and Solflare read, so the same seed is the
    /// same wallet and the same onion.
    pub fn from_seed(seed: &[u8], account: u32) -> Result<Self, IdentityError> {
        let path = [
            hardened(PURPOSE),
            hardened(SOLANA_COIN_TYPE),
            hardened(account),
            hardened(CHANGE),
        ];
        let mut secret = derive_ed25519(seed, &path)?;
        let keypair = Ed25519KeyPair::from_seed(secret);
        secret.zeroize();
        Ok(Self(keypair))
    }

    /// Derive `account` from a BIP-39 mnemonic and optional passphrase.
    ///
    /// A NIP-06 client derives its Nostr key from the same seed, so one
    /// recovery phrase can back the Nostr key, the Solana wallet, and the
    /// onion.
    pub fn from_mnemonic(
        mnemonic: &str,
        passphrase: &str,
        account: u32,
    ) -> Result<Self, IdentityError> {
        let mnemonic = Mnemonic::parse(mnemonic)
            .map_err(|error| IdentityError::Mnemonic(error.to_string()))?;
        let mut seed = mnemonic.to_seed(passphrase);
        let identity = Self::from_seed(&seed, account);
        seed.zeroize();
        identity
    }

    /// Generate a fresh mnemonic and the first identity it derives.
    ///
    /// `words` is 12, 15, 18, 21, or 24. The caller is handed the mnemonic
    /// exactly once and must show it to the user: nothing stores it.
    pub fn generate(words: usize, passphrase: &str) -> Result<(Mnemonic, Self), IdentityError> {
        let mnemonic = generate_mnemonic(words)?;
        let identity = Self::from_mnemonic(&mnemonic.to_string(), passphrase, 0)?;
        Ok((mnemonic, identity))
    }

    /// The keypair. Its secret leaves this process only through the
    /// explicitly named export methods.
    #[must_use]
    pub fn keypair(&self) -> &Ed25519KeyPair {
        &self.0
    }

    /// The public half of the identity.
    #[must_use]
    pub fn public_key(&self) -> Ed25519PublicKey {
        self.0.public_key()
    }

    /// The Solana wallet address.
    #[must_use]
    pub fn solana_address(&self) -> String {
        self.public_key().solana_address()
    }

    /// The Tor v3 onion address.
    #[must_use]
    pub fn onion_address(&self) -> String {
        self.public_key().onion_address()
    }

    /// The public half in every encoding.
    #[must_use]
    pub fn view(&self) -> IdentityView {
        IdentityView::of(&self.public_key())
    }
}

/// Generate a BIP-39 mnemonic from operating-system randomness.
fn generate_mnemonic(words: usize) -> Result<Mnemonic, IdentityError> {
    // Entropy is 4 bytes per 3 words, plus one checksum bit per 32 bits.
    let entropy: Vec<u8> = match words {
        12 => rand::random::<[u8; 16]>().to_vec(),
        15 => rand::random::<[u8; 20]>().to_vec(),
        18 => rand::random::<[u8; 24]>().to_vec(),
        21 => rand::random::<[u8; 28]>().to_vec(),
        24 => rand::random::<[u8; 32]>().to_vec(),
        _ => {
            return Err(IdentityError::Mnemonic(
                "word count must be 12, 15, 18, 21, or 24".into(),
            ));
        }
    };
    Mnemonic::from_entropy(&entropy).map_err(|error| IdentityError::Mnemonic(error.to_string()))
}

/// The public half of an identity in all three encodings.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentityView {
    /// The Ed25519 public key as lowercase hexadecimal.
    pub ed25519_pubkey: String,
    /// The Solana wallet address (base58).
    pub solana_address: String,
    /// The Tor v3 onion address.
    pub onion_address: String,
}

impl IdentityView {
    /// Every encoding of one public key.
    #[must_use]
    pub fn of(public_key: &Ed25519PublicKey) -> Self {
        Self {
            ed25519_pubkey: public_key.to_hex(),
            solana_address: public_key.solana_address(),
            onion_address: public_key.onion_address(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The standard BIP-39 test mnemonic.
    const MNEMONIC: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

    #[test]
    fn mnemonic_collapses_to_the_reference_wallet_and_onion() {
        let identity = Ed25519Identity::from_mnemonic(MNEMONIC, "", 0).expect("mnemonic");
        assert_eq!(
            identity.public_key().to_hex(),
            "f036276246a75b9de3349ed42b15e232f6518fc20f5fcd4f1d64e81f9bd258f7"
        );
        assert_eq!(
            identity.solana_address(),
            "HAgk14JpMQLgt6rVgv7cBQFJWFto5Dqxi472uT3DKpqk"
        );
        assert_eq!(
            identity.onion_address(),
            "6a3coysgu5nz3yzut3kcwfpcgl3fdd6cb5p42ty5mtub7g6sld35qlid.onion"
        );
    }

    #[test]
    fn passphrase_and_account_select_other_identities() {
        let base = Ed25519Identity::from_mnemonic(MNEMONIC, "", 0).expect("mnemonic");
        let passphrase = Ed25519Identity::from_mnemonic(MNEMONIC, "secret", 0).expect("mnemonic");
        let second = Ed25519Identity::from_mnemonic(MNEMONIC, "", 1).expect("mnemonic");
        assert_ne!(base.public_key(), passphrase.public_key());
        assert_ne!(base.public_key(), second.public_key());
        assert_ne!(passphrase.public_key(), second.public_key());
        for identity in [&base, &passphrase, &second] {
            let key = identity.public_key();
            // The wallet is Phantom's path, so every encoding parses back.
            assert_eq!(Ed25519PublicKey::parse(&identity.solana_address()), Ok(key));
            assert_eq!(Ed25519PublicKey::parse(&identity.onion_address()), Ok(key));
        }
    }

    #[test]
    fn from_seed_agrees_with_from_mnemonic() {
        let mnemonic = Mnemonic::parse(MNEMONIC).expect("mnemonic");
        let from_seed = Ed25519Identity::from_seed(&mnemonic.to_seed(""), 0).expect("seed");
        let from_mnemonic = Ed25519Identity::from_mnemonic(MNEMONIC, "", 0).expect("mnemonic");
        assert_eq!(from_seed.public_key(), from_mnemonic.public_key());
    }

    #[test]
    fn invalid_mnemonics_are_rejected() {
        for bad in [
            "",
            "not a mnemonic",
            // A word changed: the checksum no longer matches.
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon",
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon",
        ] {
            assert!(
                matches!(
                    Ed25519Identity::from_mnemonic(bad, "", 0),
                    Err(IdentityError::Mnemonic(_))
                ),
                "{bad:?} must be rejected"
            );
        }
    }

    #[test]
    fn generated_mnemonics_restore_the_same_identity() {
        for words in [12, 15, 18, 21, 24] {
            let (mnemonic, identity) = Ed25519Identity::generate(words, "").expect("generate");
            assert_eq!(mnemonic.words().count(), words);
            assert!(identity.public_key().is_on_curve());
            let restored =
                Ed25519Identity::from_mnemonic(&mnemonic.to_string(), "", 0).expect("restore");
            assert_eq!(restored.public_key(), identity.public_key());
        }
        assert!(matches!(
            Ed25519Identity::generate(13, ""),
            Err(IdentityError::Mnemonic(_))
        ));
    }

    #[test]
    fn generated_identities_never_repeat() {
        let first = Ed25519Identity::generate(DEFAULT_MNEMONIC_WORDS, "")
            .expect("generate")
            .1;
        let second = Ed25519Identity::generate(DEFAULT_MNEMONIC_WORDS, "")
            .expect("generate")
            .1;
        assert_ne!(first.public_key(), second.public_key());
    }

    #[test]
    fn view_lists_every_encoding_and_serializes() {
        let identity = Ed25519Identity::from_mnemonic(MNEMONIC, "", 0).expect("mnemonic");
        let view = identity.view();
        assert_eq!(view.ed25519_pubkey, identity.public_key().to_hex());
        assert_eq!(view.solana_address, identity.solana_address());
        assert_eq!(view.onion_address, identity.onion_address());
        let json = serde_json::to_string(&view).expect("serialize");
        assert!(json.contains("HAgk14JpMQLgt6rVgv7cBQFJWFto5Dqxi472uT3DKpqk"));
        let back: IdentityView = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(back, view);
        // A view is public: it never carries the secret.
        assert!(!format!("{view:?}").contains(&identity.keypair().to_seed_hex()));
    }

    #[test]
    fn identity_signs_and_its_public_key_verifies() {
        let identity = Ed25519Identity::from_mnemonic(MNEMONIC, "", 0).expect("mnemonic");
        let signature = identity.keypair().sign(b"buzz");
        assert!(identity.public_key().verify(b"buzz", &signature));
        assert!(!identity.public_key().verify(b"other", &signature));
    }
}
