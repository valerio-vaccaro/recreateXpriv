---
title: Derive from mnemonic
parent: User interface
nav_order: 1
---

# Derive from mnemonic tab

This tab derives the four standard account types from a BIP39 mnemonic and lists the first addresses of each, with
their public and private keys. Results update as soon as any input changes; there is no *Derive* button.

![Derive tab]({{ '/screenshots/derive.png' | relative_url }})

## Inputs

| Control | What it does | Default |
| --- | --- | --- |
| Mnemonic | BIP39 phrase (12–24 words); an invalid phrase shows a red error | the `abandon … about` test phrase |
| Generate 12 / 24 words | Replaces the phrase with a new random one (OS random generator) | – |
| Passphrase | Optional BIP39 passphrase, typed in a hidden field | empty |
| Network | Mainnet, Testnet, Signet or Regtest: sets coin type (0 or 1) and address format | Mainnet |
| Account | Account index in `m/purpose'/coin'/account'` | 0 |
| Chain | `0 · receive` or `1 · change` | 0 |
| Addresses | Number of addresses listed per type (1–100) | 5 |

## Results

**Root block** – BIP39 seed, master fingerprint, root xprv and root xpub (path `m`).

**One collapsible block per address type**:

| Block | Path | Extra keys shown |
| --- | --- | --- |
| BIP44 · Legacy P2PKH | `m/44'/coin'/account'` | – |
| BIP49 · Nested SegWit P2SH-P2WPKH | `m/49'/coin'/account'` | yprv / ypub |
| BIP84 · Native SegWit P2WPKH | `m/84'/coin'/account'` | zprv / zpub |
| BIP86 · Taproot P2TR | `m/86'/coin'/account'` | – |

Each block shows the account xprv and xpub, then **one card per address** with its full path (cyan), the address,
the public key and the private key as WIF and as hex.

**Recover account xprv from this key →** on each card copies the account xpub and that private key into the
[Recover tab](recover.html), runs the recovery and switches tab. It is the quickest way to try the second tab.

{: .note }
For BIP86, the keys shown are the BIP86 *internal* keys; the Taproot address commits to the tweaked output key.

{: .warning }
The **Root xpub (m)** at the top cannot be used in the Recover tab: see [troubleshooting](troubleshooting.html).
