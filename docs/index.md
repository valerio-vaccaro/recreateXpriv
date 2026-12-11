---
title: Home
layout: home
nav_order: 1
---

# recreateXpriv

A desktop GUI, written in Rust, for exploring BIP39/BIP32 key derivation and for showing, step by step, why
**an xpub plus one leaked child private key gives away the whole account**.

![Recover tab]({{ '/screenshots/ok.png' | relative_url }})

{: .warning }
The app handles secret keys. Use it offline and only with test mnemonics or funds you can afford to lose.

## What it does

| Tab | Input | Output |
| --- | --- | --- |
| [Derive from mnemonic](interface/derive.html) | BIP39 mnemonic, optional passphrase | Seed, root keys, BIP44/49/84/86 account xprv/xpub (and ypub/zpub), addresses with public and private keys |
| [Recover xprv](interface/recover.html) | Account xpub/ypub/zpub + one child private key | The address and path of that key, every calculation, and the recovered account xprv |

## Quick start

```sh
cargo install recreate_xpriv
recreate_xpriv
```

Then click **Recover account xprv from this key →** on any address of the Derive tab to see a full recovery.

## Documentation

- [Installation](installation.html)
- [User interface](interface/) – [colours](interface/#colour-coding), [Derive tab](interface/derive.html), [Recover tab](interface/recover.html), [troubleshooting](interface/troubleshooting.html)
- [How the recovery works](how-it-works.html)
- [Security notes](security.html)
