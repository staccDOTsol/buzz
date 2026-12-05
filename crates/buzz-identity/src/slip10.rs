//! SLIP-0010 Ed25519 hierarchical key derivation.

use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha512;
use zeroize::Zeroize;

use crate::IdentityError;

/// SLIP-0010 master key generation labels the curve with these bytes.
const ED25519_MASTER_LABEL: &[u8] = b"ed25519 seed";
/// The high bit marks a hardened derivation index.
const HARDENED: u32 = 0x8000_0000;

/// Mark a derivation index as hardened.
///
/// SLIP-0010 defines only hardened children for Ed25519, so every index this
/// crate derives is hardened.
#[must_use]
pub const fn hardened(index: u32) -> u32 {
    index | HARDENED
}

/// Derive the Ed25519 private key at a hardened `path` from a seed.
///
/// `path` lists indices as written in a derivation path, so
/// `m/44'/501'/0'/0'` is `[hardened(44), hardened(501), hardened(0),
/// hardened(0)]`. The result is the 32-byte seed an Ed25519 keypair expands,
/// the same 32 bytes a Solana keypair file stores first.
pub fn derive_ed25519(seed: &[u8], path: &[u32]) -> Result<[u8; 32], IdentityError> {
    let (mut key, mut chain_code) = hmac_sha512(ED25519_MASTER_LABEL, seed)?;
    for index in path {
        let mut input = [0u8; 37];
        // The leading zero byte is SLIP-0010's marker for a non-extended key.
        input[1..33].copy_from_slice(&key);
        input[33..].copy_from_slice(&index.to_be_bytes());
        let mut derived = hmac_sha512(&chain_code, &input)?;
        key.copy_from_slice(&derived.0);
        chain_code.copy_from_slice(&derived.1);
        derived.0.zeroize();
        derived.1.zeroize();
    }
    chain_code.zeroize();
    Ok(key)
}

/// `HMAC-SHA512(key, data)` as the `(key, chain code)` pair SLIP-0010 splits it into.
fn hmac_sha512(key: &[u8], data: &[u8]) -> Result<([u8; 32], [u8; 32]), IdentityError> {
    // HMAC-SHA512 accepts every key length, so this only fails on a bug upstream.
    let mut mac = Hmac::<Sha512>::new_from_slice(key).map_err(|_| IdentityError::Derivation)?;
    mac.update(data);
    let output = mac.finalize().into_bytes();
    let output: &[u8] = output.as_ref();
    let (key, chain_code) = output.split_at(32);
    let key: [u8; 32] = key.try_into().map_err(|_| IdentityError::Derivation)?;
    let chain_code: [u8; 32] = chain_code
        .try_into()
        .map_err(|_| IdentityError::Derivation)?;
    Ok((key, chain_code))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// BIP-39 seed of the standard test mnemonic (`abandon` × 11 + `about`,
    /// empty passphrase).
    const SEED: [u8; 64] = [
        0x5e, 0xb0, 0x0b, 0xbd, 0xdc, 0xf0, 0x69, 0x08, 0x48, 0x89, 0xa8, 0xab, 0x91, 0x55, 0x56,
        0x81, 0x65, 0xf5, 0xc4, 0x53, 0xcc, 0xb8, 0x5e, 0x70, 0x81, 0x1a, 0xae, 0xd6, 0xf6, 0xda,
        0x5f, 0xc1, 0x9a, 0x5a, 0xc4, 0x0b, 0x38, 0x9c, 0xd3, 0x70, 0xd0, 0x86, 0x20, 0x6d, 0xec,
        0x8a, 0xa6, 0xc4, 0x3d, 0xae, 0xa6, 0x69, 0x0f, 0x20, 0xad, 0x3d, 0x8d, 0x48, 0xb2, 0xd2,
        0xce, 0x9e, 0x38, 0xe4,
    ];

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    fn derive(path: &[u32]) -> String {
        hex(&derive_ed25519(&SEED, path).expect("derivation"))
    }

    #[test]
    fn phantom_path_matches_the_reference_vector() {
        // m/44'/501'/0'/0': the key Phantom and Solflare derive, confirmed by
        // an independent derivation and by the wallet's public address.
        let path = [hardened(44), hardened(501), hardened(0), hardened(0)];
        assert_eq!(
            derive(&path),
            "37df573b3ac4ad5b522e064e25b63ea16bcbe79d449e81a0268d1047948bb445"
        );
    }

    #[test]
    fn partial_path_matches_the_reference_vector() {
        let path = [hardened(44), hardened(501)];
        assert_eq!(
            derive(&path),
            "a6899d4362c0aad08166f88af1c04bfa7098b2b5da59d503ce65269a9db7b8f6"
        );
    }

    #[test]
    fn each_account_and_change_is_a_distinct_key() {
        let mut keys: Vec<String> = Vec::new();
        for account in [0u32, 1, 2] {
            for change in [0u32, 1] {
                let path = [
                    hardened(44),
                    hardened(501),
                    hardened(account),
                    hardened(change),
                ];
                keys.push(derive(&path));
            }
        }
        let mut unique = keys.clone();
        unique.sort();
        unique.dedup();
        assert_eq!(unique.len(), keys.len(), "accounts collided");
    }

    #[test]
    fn empty_path_is_the_master_key() {
        let master = derive(&[]);
        assert_eq!(master.len(), 64);
        assert_ne!(master, derive(&[hardened(44)]));
        assert_ne!(master, derive(&[hardened(45)]));
    }

    #[test]
    fn hardened_sets_the_high_bit() {
        assert_eq!(hardened(0), 0x8000_0000);
        assert_eq!(hardened(501), 0x8000_01f5);
        assert_eq!(hardened(0x8000_0001), 0x8000_0001);
    }

    #[test]
    fn different_seeds_derive_different_keys() {
        let path = [hardened(44), hardened(501)];
        let mut other = SEED;
        other[0] ^= 1;
        assert_ne!(derive_ed25519(&SEED, &path), derive_ed25519(&other, &path));
    }
}
