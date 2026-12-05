//! Ed25519 keys: the signing half of the identity collapse.

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use zeroize::Zeroize;

use crate::address::{onion_address, onion_to_public_key, solana_address, solana_to_public_key};
use crate::IdentityError;

/// The 32-byte Ed25519 public key every identity encoding derives from.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Ed25519PublicKey([u8; 32]);

impl Ed25519PublicKey {
    /// Wrap 32 public bytes without validating them.
    ///
    /// A Solana address can also name a program-derived account, which is not
    /// a signing key, so decoding an address never rejects bytes. Use
    /// [`Self::is_on_curve`] before relying on the key to verify signatures.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// The raw public key bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Lowercase hexadecimal.
    #[must_use]
    pub fn to_hex(&self) -> String {
        hex::encode(self.0)
    }

    /// Decode 64 hexadecimal characters.
    pub fn from_hex(text: &str) -> Result<Self, IdentityError> {
        let mut bytes = [0u8; 32];
        hex::decode_to_slice(text.trim(), &mut bytes)
            .map_err(|_| IdentityError::Encoding("expected 64 hexadecimal characters".into()))?;
        Ok(Self(bytes))
    }

    /// Whether a valid Ed25519 verification key decodes from these bytes.
    #[must_use]
    pub fn is_on_curve(&self) -> bool {
        VerifyingKey::from_bytes(&self.0).is_ok()
    }

    /// Read any one encoding of the key: hexadecimal, Solana base58, or a
    /// `.onion` address.
    pub fn parse(text: &str) -> Result<Self, IdentityError> {
        let text = text.trim();
        if text.to_ascii_lowercase().ends_with(".onion") {
            return Ok(Self::from_bytes(onion_to_public_key(text)?));
        }
        if let Ok(key) = Self::from_hex(text) {
            return Ok(key);
        }
        Ok(Self::from_bytes(solana_to_public_key(text)?))
    }

    /// The Solana wallet address of this key.
    #[must_use]
    pub fn solana_address(&self) -> String {
        solana_address(&self.0)
    }

    /// The Tor v3 onion address of this key.
    #[must_use]
    pub fn onion_address(&self) -> String {
        onion_address(&self.0)
    }

    /// Whether `signature` is a valid Ed25519 signature of `message` by the
    /// matching secret key.
    ///
    /// Only the canonical encoding of a signature verifies, so a signature
    /// cannot be rewritten into a second valid form.
    #[must_use]
    pub fn verify(&self, message: &[u8], signature: &[u8; 64]) -> bool {
        VerifyingKey::from_bytes(&self.0)
            .ok()
            .and_then(|key| {
                key.verify_strict(message, &Signature::from_bytes(signature))
                    .ok()
            })
            .is_some()
    }
}

impl std::fmt::Debug for Ed25519PublicKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Ed25519PublicKey({})", self.to_hex())
    }
}

impl std::fmt::Display for Ed25519PublicKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.to_hex())
    }
}

/// An Ed25519 keypair held as its 32-byte seed.
///
/// The seed is the secret a Solana wallet stores as the first half of its
/// keypair file, so one backup restores the wallet and the onion service
/// alike. The seed is erased when the keypair drops, and [`Debug`] shows only
/// the public key.
#[derive(Clone)]
pub struct Ed25519KeyPair(SigningKey);

impl std::fmt::Debug for Ed25519KeyPair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Ed25519KeyPair")
            .field("public_key", &self.public_key().to_hex())
            .finish()
    }
}

impl Ed25519KeyPair {
    /// A fresh keypair from operating-system randomness.
    #[must_use]
    pub fn generate() -> Self {
        Self::from_seed(rand::random())
    }

    /// Restore a keypair from its 32-byte seed.
    #[must_use]
    pub fn from_seed(seed: [u8; 32]) -> Self {
        Self(SigningKey::from_bytes(&seed))
    }

    /// Restore a keypair from its seed as hexadecimal.
    pub fn from_hex(seed_hex: &str) -> Result<Self, IdentityError> {
        let mut seed = [0u8; 32];
        hex::decode_to_slice(seed_hex.trim(), &mut seed)
            .map_err(|_| IdentityError::SecretKey("expected 64 hexadecimal characters".into()))?;
        let keypair = Self::from_seed(seed);
        seed.zeroize();
        Ok(keypair)
    }

    /// The public half of the keypair.
    #[must_use]
    pub fn public_key(&self) -> Ed25519PublicKey {
        Ed25519PublicKey(self.0.verifying_key().to_bytes())
    }

    /// Sign `message` with Ed25519 (RFC 8032).
    pub fn sign(&self, message: &[u8]) -> [u8; 64] {
        self.0.sign(message).to_bytes()
    }

    /// The seed as lowercase hexadecimal.
    ///
    /// This is the private key. Call it only to persist or export the
    /// identity, and never log or print it unasked.
    #[must_use]
    pub fn to_seed_hex(&self) -> String {
        hex::encode(self.0.to_bytes())
    }

    /// The seed itself.
    ///
    /// This is the private key. Call it only to hand the key to another
    /// implementation, such as a Tor client, and never log or print it.
    #[must_use]
    pub fn to_seed(&self) -> [u8; 32] {
        *self.0.as_bytes()
    }

    /// The keypair in Solana's 64-byte layout: the seed followed by the
    /// public key.
    #[must_use]
    pub fn to_keypair_bytes(&self) -> [u8; 64] {
        let mut bytes = [0u8; 64];
        bytes[..32].copy_from_slice(self.0.as_bytes());
        bytes[32..].copy_from_slice(&self.0.verifying_key().to_bytes());
        bytes
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 8032 §7.1, TEST 1: the empty message.
    const RFC8032_SEED: [u8; 32] = [
        0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60, 0xba, 0x84, 0x4a, 0xf4, 0x92, 0xec, 0x2c,
        0xc4, 0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32, 0x69, 0x19, 0x70, 0x3b, 0xac, 0x03, 0x1c, 0xae,
        0x7f, 0x60,
    ];
    const RFC8032_PUBLIC: [u8; 32] = [
        0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64, 0x07,
        0x3a, 0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07,
        0x51, 0x1a,
    ];
    const RFC8032_SIGNATURE: [u8; 64] = [
        0xe5, 0x56, 0x43, 0x00, 0xc3, 0x60, 0xac, 0x72, 0x90, 0x86, 0xe2, 0xcc, 0x80, 0x6e, 0x82,
        0x8a, 0x84, 0x87, 0x7f, 0x1e, 0xb8, 0xe5, 0xd9, 0x74, 0xd8, 0x73, 0xe0, 0x65, 0x22, 0x49,
        0x01, 0x55, 0x5f, 0xb8, 0x82, 0x15, 0x90, 0xa3, 0x3b, 0xac, 0xc6, 0x1e, 0x39, 0x70, 0x1c,
        0xf9, 0xb4, 0x6b, 0xd2, 0x5b, 0xf5, 0xf0, 0x59, 0x5b, 0xbe, 0x24, 0x65, 0x51, 0x41, 0x43,
        0x8e, 0x7a, 0x10, 0x0b,
    ];

    #[test]
    fn signature_matches_rfc8032() {
        let keypair = Ed25519KeyPair::from_seed(RFC8032_SEED);
        assert_eq!(keypair.public_key().as_bytes(), &RFC8032_PUBLIC);
        assert_eq!(keypair.sign(b""), RFC8032_SIGNATURE);
        assert!(keypair.public_key().verify(b"", &RFC8032_SIGNATURE));
    }

    #[test]
    fn verify_rejects_wrong_message_key_and_malleated_signature() {
        let keypair = Ed25519KeyPair::from_seed(RFC8032_SEED);
        let other = Ed25519KeyPair::from_seed([7u8; 32]);
        let signature = keypair.sign(b"buzz");
        let mut malleated = signature;
        // s' = s + L is the same signature under a non-canonical encoding.
        const L: [u8; 32] = [
            0x10, 0xed, 0xdf, 0x9d, 0x27, 0xeb, 0x0c, 0x53, 0xa1, 0x6d, 0x22, 0xc0, 0xbd, 0x65,
            0xa1, 0x77, 0xe9, 0x0e, 0x71, 0x2c, 0x8e, 0xe4, 0x8a, 0x01, 0x9c, 0x08, 0x9a, 0xa3,
            0x5b, 0x1c, 0xd1, 0x0e,
        ];
        let mut carry = 0u16;
        for (byte, addend) in malleated[32..].iter_mut().zip(L) {
            let sum = u16::from(*byte) + u16::from(addend) + carry;
            *byte = sum as u8;
            carry = sum >> 8;
        }
        assert_ne!(malleated, signature);

        assert!(keypair.public_key().verify(b"buzz", &signature));
        assert!(!keypair.public_key().verify(b"buzx", &signature));
        assert!(!other.public_key().verify(b"buzz", &signature));
        assert!(!keypair.public_key().verify(b"buzz", &malleated));
        assert!(!keypair.public_key().verify(b"buzz", &[0u8; 64]));
    }

    #[test]
    fn debug_redacts_the_seed() {
        let keypair = Ed25519KeyPair::from_seed(RFC8032_SEED);
        let debug = format!("{keypair:?}");
        assert!(!debug.contains(&keypair.to_seed_hex()));
        assert!(debug.contains("d75a980182b10ab7"));
    }

    #[test]
    fn keypair_bytes_are_seed_then_public_key() {
        let keypair = Ed25519KeyPair::generate();
        let bytes = keypair.to_keypair_bytes();
        assert_eq!(&bytes[..32], &keypair.to_seed());
        assert_eq!(&bytes[32..], keypair.public_key().as_bytes());
        let restored = Ed25519KeyPair::from_hex(&keypair.to_seed_hex()).expect("seed is hex");
        assert_eq!(restored.public_key(), keypair.public_key());
        assert_eq!(restored.to_keypair_bytes(), bytes);
    }

    #[test]
    fn from_hex_rejects_malformed_seeds() {
        for bad in ["", "zz", &"00".repeat(31), &"00".repeat(33)] {
            assert!(Ed25519KeyPair::from_hex(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn parse_reads_every_encoding_of_one_key() {
        let public_key = Ed25519KeyPair::from_seed(RFC8032_SEED).public_key();
        for text in [
            public_key.to_hex(),
            public_key.to_hex().to_ascii_uppercase(),
            public_key.solana_address(),
            public_key.onion_address(),
            format!("  {}  ", public_key.solana_address()),
        ] {
            assert_eq!(Ed25519PublicKey::parse(&text), Ok(public_key), "{text}");
        }
        assert!(Ed25519PublicKey::parse("not a key").is_err());
        assert!(Ed25519PublicKey::parse("").is_err());
    }

    #[test]
    fn generated_keys_are_distinct_and_on_curve() {
        let first = Ed25519KeyPair::generate();
        let second = Ed25519KeyPair::generate();
        assert_ne!(first.public_key(), second.public_key());
        assert!(first.public_key().is_on_curve());
        let message = b"identity";
        assert!(first.public_key().verify(message, &first.sign(message)));
        assert!(!second.public_key().verify(message, &first.sign(message)));
    }
}
