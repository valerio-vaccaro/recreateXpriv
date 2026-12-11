# Changelog

## 0.0.1 – 2026-12-11

First release.

- Derive tab: BIP39 mnemonic (+ passphrase) → seed, root keys, BIP44/49/84/86 account xprv/xpub
  (with SLIP-132 ypub/zpub), and N addresses per type with public key and private key (WIF/hex).
- Recover tab: rebuild the account xprv from an xpub/ypub/zpub and one non-hardened child private key;
  identifies the path and address, and shows the HMAC-SHA512 forward pass, the `k − IL mod n`
  backward pass, the BIP32 serialization and the final verification.
- Colour-coded values, recomputation method text and copyable worked-computation transcript.
