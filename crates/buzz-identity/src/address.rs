//! Text encodings of an Ed25519 public key: Solana base58 and Tor v3 onion.

use data_encoding::BASE32_NOPAD_NOCASE;
use sha3::digest::Digest;

use crate::{address_error, IdentityError};

/// Bytes hashed before the public key when computing an onion checksum.
const ONION_CHECKSUM_PREFIX: &[u8] = b".onion checksum";
/// The version byte at the end of every v3 onion address.
const ONION_VERSION: u8 = 3;
/// A v3 onion address is a 32-byte key, a 2-byte checksum, and a version byte.
const ONION_BODY_LEN: usize = 35;
/// 35 bytes are exactly 56 base32 characters, with no padding bits left over.
const ONION_LABEL_LEN: usize = 56;
/// The suffix every onion address carries.
const ONION_SUFFIX: &str = ".onion";

/// The Solana wallet address of an Ed25519 public key: its base58 encoding.
#[must_use]
pub fn solana_address(public_key: &[u8; 32]) -> String {
    bs58::encode(public_key).into_string()
}

/// Decode a Solana wallet address back into its Ed25519 public key.
pub fn solana_to_public_key(address: &str) -> Result<[u8; 32], IdentityError> {
    let bytes = bs58::decode(address.trim())
        .into_vec()
        .map_err(|_| address_error("solana", "not base58"))?;
    bytes
        .try_into()
        .map_err(|_| address_error("solana", "does not encode 32 bytes"))
}

/// The Tor v3 onion address of an Ed25519 public key.
#[must_use]
pub fn onion_address(public_key: &[u8; 32]) -> String {
    let mut body = [0u8; ONION_BODY_LEN];
    body[..32].copy_from_slice(public_key);
    body[32..34].copy_from_slice(&onion_checksum(public_key));
    body[34] = ONION_VERSION;
    format!(
        "{}{ONION_SUFFIX}",
        BASE32_NOPAD_NOCASE.encode(&body).to_ascii_lowercase()
    )
}

/// The first two bytes of `SHA3-256(".onion checksum" ‖ key ‖ version)`.
fn onion_checksum(public_key: &[u8; 32]) -> [u8; 2] {
    let mut hasher = sha3::Sha3_256::new();
    hasher.update(ONION_CHECKSUM_PREFIX);
    hasher.update(public_key);
    hasher.update([ONION_VERSION]);
    let digest = hasher.finalize();
    [digest[0], digest[1]]
}

/// Decode a Tor v3 onion address back into its Ed25519 public key, checking
/// its checksum and version byte. The address is case-insensitive.
pub fn onion_to_public_key(address: &str) -> Result<[u8; 32], IdentityError> {
    let normalized = address.trim().to_ascii_lowercase();
    let Some(label) = normalized.strip_suffix(ONION_SUFFIX) else {
        return Err(address_error("onion", "missing .onion suffix"));
    };
    if label.len() != ONION_LABEL_LEN {
        return Err(address_error(
            "onion",
            "expected 56 characters before .onion",
        ));
    }
    let body = BASE32_NOPAD_NOCASE
        .decode(label.as_bytes())
        .map_err(|_| address_error("onion", "not base32"))?;
    if body.len() != ONION_BODY_LEN {
        return Err(address_error("onion", "wrong length"));
    }
    if body[34] != ONION_VERSION {
        return Err(address_error("onion", "not a version 3 address"));
    }
    let mut public_key = [0u8; 32];
    public_key.copy_from_slice(&body[..32]);
    if onion_checksum(&public_key) != [body[32], body[33]] {
        return Err(address_error("onion", "checksum mismatch"));
    }
    Ok(public_key)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Public key of the standard BIP-39 test mnemonic
    /// (`abandon` × 11 + `about`) at `m/44'/501'/0'/0'`.
    const TEST_KEY: [u8; 32] = [
        0xf0, 0x36, 0x27, 0x62, 0x46, 0xa7, 0x5b, 0x9d, 0xe3, 0x34, 0x9e, 0xd4, 0x2b, 0x15, 0xe2,
        0x32, 0xf6, 0x51, 0x8f, 0xc2, 0x0f, 0x5f, 0xcd, 0x4f, 0x1d, 0x64, 0xe8, 0x1f, 0x9b, 0xd2,
        0x58, 0xf7,
    ];

    #[test]
    fn solana_address_is_base58() {
        assert_eq!(
            solana_address(&TEST_KEY),
            "HAgk14JpMQLgt6rVgv7cBQFJWFto5Dqxi472uT3DKpqk"
        );
        // Every leading zero byte encodes as its own `1`.
        assert_eq!(solana_address(&[0u8; 32]), "1".repeat(32));
        assert_eq!(solana_to_public_key(&"1".repeat(32)), Ok([0u8; 32]));
    }

    #[test]
    fn solana_address_round_trips() {
        let address = solana_address(&TEST_KEY);
        assert_eq!(solana_to_public_key(&address), Ok(TEST_KEY));
        assert_eq!(solana_to_public_key(&format!("  {address} ")), Ok(TEST_KEY));
    }

    #[test]
    fn solana_address_rejects_malformed_input() {
        for bad in ["", "not base58 0OIl", &"z".repeat(44), &"1".repeat(33)] {
            assert!(
                matches!(
                    solana_to_public_key(bad),
                    Err(IdentityError::Address {
                        encoding: "solana",
                        ..
                    })
                ),
                "{bad:?} must be rejected"
            );
        }
    }

    #[test]
    fn onion_address_matches_tor_and_round_trips() {
        // Agreed by an independent derivation and by arti's own `HsId`
        // rendering of the same key.
        assert_eq!(
            onion_address(&TEST_KEY),
            "6a3coysgu5nz3yzut3kcwfpcgl3fdd6cb5p42ty5mtub7g6sld35qlid.onion"
        );
        assert_eq!(
            onion_to_public_key("6a3coysgu5nz3yzut3kcwfpcgl3fdd6cb5p42ty5mtub7g6sld35qlid.onion"),
            Ok(TEST_KEY)
        );
    }

    #[test]
    fn onion_address_is_case_insensitive() {
        let onion = onion_address(&TEST_KEY);
        assert_eq!(
            onion_to_public_key(&onion.to_ascii_uppercase()),
            Ok(TEST_KEY)
        );
        assert_eq!(onion_to_public_key(&format!(" {onion}")), Ok(TEST_KEY));
    }

    /// The error `input` produces, which every rejection test pins exactly.
    fn onion_error(input: &str) -> IdentityError {
        onion_to_public_key(input).expect_err("input must be rejected")
    }

    #[test]
    fn onion_address_rejects_corruption() {
        let onion = onion_address(&TEST_KEY);
        let label = &onion[..ONION_LABEL_LEN];

        // Changing any key character breaks the checksum.
        let flipped_key = format!(
            "{}{}.onion",
            if label.starts_with('a') { "b" } else { "a" },
            &label[1..]
        );
        assert_eq!(
            onion_error(&flipped_key),
            address_error("onion", "checksum mismatch")
        );

        // Changing the final character rewrites the version byte.
        let flipped_version = format!("{}a.onion", &label[..label.len() - 1]);
        assert_eq!(
            onion_error(&flipped_version),
            address_error("onion", "not a version 3 address")
        );

        for (bad, reason) in [
            (label.to_owned(), "missing .onion suffix"),
            (
                format!("{label}a.onion"),
                "expected 56 characters before .onion",
            ),
            (
                format!("{}.onion", "1".repeat(ONION_LABEL_LEN)),
                "not base32",
            ),
        ] {
            assert_eq!(onion_error(&bad), address_error("onion", reason), "{bad:?}");
        }
    }

    #[test]
    fn every_encoding_agrees_on_one_key() {
        let key = TEST_KEY;
        assert_eq!(
            solana_to_public_key(&solana_address(&key)),
            onion_to_public_key(&onion_address(&key))
        );
    }
}
