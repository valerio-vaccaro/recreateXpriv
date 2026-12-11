# recreateXpriv

Rust + egui desktop tool for BIP39/BIP32 exploration. **It handles secret keys: use it offline and with test data only.**

📖 Documentation: https://valerio-vaccaro.github.io/recreateXpriv/

## Tabs

**Derive from mnemonic**: takes a BIP39 mnemonic (with optional passphrase, network, account, chain and count). It shows:
- the seed, the master fingerprint and the root xprv/xpub
- for BIP44 (P2PKH), BIP49 (P2SH-P2WPKH), BIP84 (P2WPKH) and BIP86 (P2TR):
  - the account xprv/xpub, plus the ypub/zpub (SLIP-132) form where one exists
  - N addresses, each with its public key and its private key in WIF and hex
- a "Recover account xprv from this key →" button on every address, which fills in the second tab.

**Recover xprv**: takes an xpub/ypub/zpub (or tpub/upub/vpub) and the private key of one derived address. It:
1. searches the paths `i` and `c/i` below the xpub to find the index, and shows the matching addresses
2. shows the forward public derivation: `I = HMAC-SHA512(c_par, serP(K_par) ‖ ser32(i))`, then IL and IR
3. shows the backward step `k_par = (k_child − IL) mod n` at each level, with a check that `k_par·G` matches
4. serializes the result field by field, encodes it with Base58Check as xprv (and yprv/zprv) and checks that it gives back the original xpub.

This only works because the steps below the account are **non-hardened**. Keys derived with a hardened step cannot be linked to the xpub.

## Install

```sh
cargo install recreate_xpriv
recreate_xpriv
```

## Build / run from source

```sh
git clone https://github.com/valerio-vaccaro/recreateXpriv.git
cd recreateXpriv
cargo run --release
cargo test        # BIP44/49/84/86 test vectors + recovery round-trip
```

## Screenshots

Colour legend: red = secret (private key/xprv/seed), green = public key/xpub, blue = address,
purple = chain code, yellow = HMAC/IL, cyan = path, grey = metadata.

| Derive tab | Recover tab |
| --- | --- |
| ![Derive](docs/screenshots/derive.png) | ![Recover](docs/screenshots/ok.png) |
| ![Worked computation](docs/screenshots/calc.png) | ![Root xpub error](docs/screenshots/err.png) |
| ![Sections 1–3](docs/screenshots/sections.png) | ![Sections 4–5](docs/screenshots/sections2.png) |

## License

MIT © Valerio Vaccaro – see [LICENSE](LICENSE).
