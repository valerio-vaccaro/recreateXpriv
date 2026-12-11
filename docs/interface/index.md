---
title: User interface
nav_order: 3
has_children: true
permalink: /interface/
---

# User interface

The window has three parts, from top to bottom:

1. **Tab bar** – *Derive from mnemonic* and *Recover xprv* on the left, a permanent safety warning on the right.
2. **Colour legend** – the meaning of every value colour, shown on both tabs.
3. **Tab content** – inputs at the top, results in a scrollable area below.

![Window overview]({{ '/screenshots/derive.png' | relative_url }})

Every value sits on a full-width row: a coloured label on the left, a selectable monospace value, and a **Copy**
button on the right that puts the value on the clipboard.

## Colour coding

Labels and values are coloured by the kind of data they hold, so secrets stand out and each quantity can be followed
through the calculations. The method text and the worked computation use the same colours.

| Colour | Meaning | Examples |
| --- | --- | --- |
| <span style="color:#ff7373">■ Red</span> | Secret: private key, xprv, seed | Account xprv, Private key (WIF/hex), `k_child`, `k_par`, recovered xprv |
| <span style="color:#6edc87">■ Green</span> | Public key, xpub | Account xpub, Public key, `K_par`, `K_child`, `k_par·G` checks |
| <span style="color:#69afff">■ Blue</span> | Address | P2PKH, P2SH-P2WPKH, P2WPKH, P2TR addresses |
| <span style="color:#c891ff">■ Purple</span> | Chain code | `c_par`, `IR` (= `c_child`), the chain-code field of the xprv |
| <span style="color:#f0c855">■ Yellow</span> | HMAC input and output | HMAC data, `I = HMAC-SHA512`, `IL` |
| <span style="color:#55dcdc">■ Cyan</span> | Derivation path | `m/84'/0'/0'/0/0`, path below the xpub |
| <span style="color:#bebebe">■ Grey</span> | Metadata | Depth, fingerprints, child number, version, curve order `n` |
