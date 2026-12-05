NIP-EI
======

Ed25519 Identity Link
---------------------

`draft` `optional` `relay` `client`

**Protocol dependencies**: NIP-01 (event format, replaceable events), NIP-09 (deletion requests), NIP-11 (relay information document).

## Abstract

One Ed25519 key is two addresses at once. Its 32 public bytes are a Solana
wallet address in base58 and a Tor v3 onion address in base32. A Nostr key
signs Schnorr over secp256k1, so it cannot *be* that key. This NIP defines
`kind:10101`, a replaceable event in which a Nostr key binds itself to an
Ed25519 key. The Ed25519 key countersigns the link, so both keys must consent
to it.

The same mnemonic, the same seed, and the same 32 bytes then name a Nostr
identity, a wallet, and an onion service. We call this the identity collapse.

## Motivation

Buzz identity is a Nostr key. People and agents increasingly already hold an
Ed25519 key: every Solana wallet is one. Linking the two lets one identity
carry its wallet and host an onion service without a second account, a
second login, or a registry anyone operates.

The link is a signed event rather than a relay-side record for the reasons
every Buzz write is: it travels with the key, any relay can verify it, and
the relay needs no new table.

## Derivation

A client deriving a key for a user SHOULD start from a BIP-39 mnemonic and
derive at SLIP-0010 path `m/44'/501'/account'/0'`. This is the path Phantom
and Solflare use, so an existing wallet mnemonic is already a Buzz Ed25519
identity and needs no new backup. `account` is `0` unless the user asks for
another account.

The three encodings of one public key:

| Encoding | Rule |
|---|---|
| Solana address | base58 of the 32 public-key bytes |
| Onion address | `base32(key ‖ checksum ‖ 0x03) ‖ ".onion"`, lowercase, where `checksum` is the first two bytes of `SHA3-256(".onion checksum" ‖ key ‖ 0x03)` (tor `rend-spec-v3`, `[ONIONADDRESS]`) |
| Hexadecimal | lowercase hex of the 32 bytes, used on the wire |

Every encoding decodes back to the same 32 bytes. An onion address is
case-insensitive.

### Test vector

The standard BIP-39 test mnemonic `abandon abandon abandon abandon abandon
abandon abandon abandon abandon abandon abandon about` with an empty
passphrase, at `m/44'/501'/0'/0'`:

| Value | Result |
|---|---|
| BIP-39 seed | `5eb00bbddcf069084889a8ab9155568165f5c453ccb85e70811aaed6f6da5fc19a5ac40b389cd370d086206dec8aa6c43daea6690f20ad3d8d48b2d2ce9e38e4` |
| Ed25519 seed | `37df573b3ac4ad5b522e064e25b63ea16bcbe79d449e81a0268d1047948bb445` |
| Public key | `f036276246a75b9de3349ed42b15e232f6518fc20f5fcd4f1d64e81f9bd258f7` |
| Solana address | `HAgk14JpMQLgt6rVgv7cBQFJWFto5Dqxi472uT3DKpqk` |
| Onion address | `6a3coysgu5nz3yzut3kcwfpcgl3fdd6cb5p42ty5mtub7g6sld35qlid.onion` |

## Event

`kind:10101` is a replaceable event as defined in NIP-01: one live event per
author, the newest `created_at` wins, and the lowest event ID breaks a tie.
It is never scoped to a channel and MUST NOT carry an `h` tag.

`content` MUST be empty.

```jsonc
{
  "kind": 10101,
  "content": "",
  "tags": [
    ["ed25519", "f036276246a75b9de3349ed42b15e232f6518fc20f5fcd4f1d64e81f9bd258f7"],
    ["ed25519-sig", "<128 hex characters>"],
    ["solana", "HAgk14JpMQLgt6rVgv7cBQFJWFto5Dqxi472uT3DKpqk"],
    ["onion", "6a3coysgu5nz3yzut3kcwfpcgl3fdd6cb5p42ty5mtub7g6sld35qlid.onion"]
  ]
}
```

### Tags

Each of these tags is REQUIRED and MUST appear exactly once. A tag with any
other name MAY appear and MUST be ignored.

| Tag | Value |
|---|---|
| `ed25519` | The Ed25519 public key as 64 lowercase or uppercase hexadecimal characters |
| `ed25519-sig` | The Ed25519 signature of the challenge, as 128 hexadecimal characters |
| `solana` | The Solana address of the `ed25519` key |
| `onion` | The onion address of the `ed25519` key |

The `solana` and `onion` values are derived from `ed25519`. They are carried
so that a client which cannot derive them still shows every encoding. They
are never authoritative: a reader MUST recompute them from `ed25519`.

### Challenge

The Ed25519 key signs these ASCII bytes:

```
buzz:ed25519-link:v1:<the author's Nostr public key, 64 lowercase hex characters>
```

The prefix separates a link signature from every other use of the same key.
The author's public key binds the signature to one Nostr key, so a signature
made for one author cannot be replayed into a link for another.

## Validation

A relay advertising `nip-ei` MUST reject a `kind:10101` event that fails any
of these checks, and MUST store one that passes all of them:

1. Each of the four tags appears exactly once and decodes.
2. The `solana` and `onion` values equal the encodings of the `ed25519` key.
3. `ed25519-sig` is a valid Ed25519 signature by the `ed25519` key of the
   challenge for the event's author. A relay MUST reject a non-canonical
   signature encoding.

The relay MUST verify the event's Nostr signature as for any other event. The
two signatures together are the link: the Nostr key consented to the Ed25519
key, and the Ed25519 key consented to the Nostr key.

A relay without this check becomes a claim registry: any member could bind
their name to a wallet they do not hold.

## Replacement and removal

A newer `kind:10101` by the same author replaces the older one. Rotating to a
new Ed25519 key is publishing a new link; the old link stops being live.

To remove a link without replacing it, the author sends a NIP-09 deletion
request naming the link event.

## Reading

To find an author's identity, send:

```jsonc
{ "kinds": [10101], "authors": ["<pubkey hex>"] }
```

At most one live event is returned per author. A client MUST recheck the
checks under *Validation* before showing an address, the event's Nostr
signature included: a relay that does not advertise `nip-ei` may have stored
anything, and a forged event carries any address its forger likes.

## Relay onion

A relay that validates links as above advertises `nip-ei` in the
`supported_extensions` list of its NIP-11 document. A relay that hosts an
onion service also advertises its address there:

```jsonc
{
  "supported_extensions": ["nip-ei"],
  "onion": "6a3coysgu5nz3yzut3kcwfpcgl3fdd6cb5p42ty5mtub7g6sld35qlid.onion"
}
```

`onion` is the bare onion address, with no scheme or port. The relay serves
its WebSocket and HTTP surfaces on port `80` of that address, over `ws://`
and `http://`, and on any other port of it as well; Tor provides the
encryption. A client reaches the same community and authenticates the same
way it does over the clearnet URL.

A relay SHOULD also publish its own `kind:10101`, signed by the key in its
NIP-11 `self` field and naming the Ed25519 key of its onion. A member then
checks the relay's identity the same way it checks another member's.

A client that knows the relay's key from anywhere but the document itself — a
pinned key, or a NIP-42 challenge it has verified — SHOULD treat the advertised
`onion` as vouched for only when the newest `kind:10101` by that key passes
the checks under *Validation* and names that same address. Otherwise the
address is only the relay's say-so.

## Security considerations

**Key reuse.** The same key holds funds and hosts an onion service. Ed25519
signatures are deterministic and do not expose a key through reuse, and tor
and Solana both sign with standard Ed25519. The link challenge carries its
own prefix so it cannot be read as any other signed message. A wallet that
signs arbitrary bytes on request should still be treated as holding funds,
not as a service key.

**Linkability.** The link is public by design: anyone who knows a member's
Nostr key learns their wallet and their onion, and anyone who pays them can
learn their Nostr key. A member who needs separate identities uses separate
Nostr keys.

**Theft.** A stolen mnemonic or seed controls the wallet, the onion, and the
ability to sign new links. It cannot forge a Nostr event, so it cannot change
which Nostr key the Ed25519 key is linked *from*. A stolen Nostr key cannot
produce a new countersignature, so it cannot bind the author to an Ed25519
key the thief does not hold. Each theft is contained to its own key.

**One phrase, three identities.** NIP-06 derives a Nostr key from a BIP-39
seed, and this NIP derives the Ed25519 key from one. A user who starts both
from the same mnemonic has one backup and one point of loss: the phrase
controls all three identities.

**Off-curve keys.** A Solana address can name a program-derived account,
which has no private key. It cannot sign the challenge, so it can never be
linked.
