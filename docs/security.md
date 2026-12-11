---
title: Security notes
nav_order: 5
---

# Security notes

recreateXpriv shows secret keys on screen by design. It makes no network connections and saves nothing to disk, but
its secrets can still leave the process in the ways listed below. Use it offline and only with test data.

## Dependency audit

`cargo audit` (RustSec advisory database, December 2026) on version 0.0.1 found **no known vulnerabilities** among
381 dependencies. It reports four crates as unmaintained; all come from the GUI stack, none from the key-handling code.

| Crate | Advisory | Pulled in by |
| --- | --- | --- |
| `zbus_names` 4.3.5 | [RUSTSEC-2026-0371](https://rustsec.org/advisories/RUSTSEC-2026-0371) | eframe → accesskit (Linux accessibility, AT-SPI over D-Bus) |
| `zvariant` 5.15.1 | [RUSTSEC-2026-0370](https://rustsec.org/advisories/RUSTSEC-2026-0370) | same |
| `zvariant_derive` 5.15.1 | [RUSTSEC-2026-0372](https://rustsec.org/advisories/RUSTSEC-2026-0372) | same |
| `ttf-parser` 0.25.1 | [RUSTSEC-2026-0192](https://rustsec.org/advisories/RUSTSEC-2026-0192) | winit → Wayland window decorations (font rendering) |

The cryptography comes from [`bitcoin`](https://crates.io/crates/bitcoin) 0.32 (with `secp256k1` 0.29) and
[`bip39`](https://crates.io/crates/bip39) 3.0. New mnemonics use the operating system's random generator (`OsRng`).

## How secrets can leave the app

| Channel | Risk | Mitigation |
| --- | --- | --- |
| Clipboard | **Copy** puts keys on the system clipboard; clipboard managers keep a history and any app can read it | Clear the clipboard and its history after use |
| Accessibility bus | On Linux, accesskit publishes widget text (including keys) on the D-Bus session bus, readable by other processes of the same user | Build eframe without its `accesskit` feature (this also removes three of the four unmaintained crates) |
| Memory | Mnemonic, passphrase and keys are plain `String`s, not zeroized; they can reach swap or core dumps | Disable swap or use encrypted swap; disable core dumps |
| Screen | All keys are shown in clear text, including the seed | Avoid screen sharing and recording |

## Other findings

- **No persistence**: eframe's `persistence` feature is off, so no state is written to disk.
- **Input parsing**: extended keys are checked (Base58Check, 78 bytes, known version); private keys must be valid WIF or 64 hex characters in the curve range. No input can make the app panic.
- **Interface freeze**: the Recover search runs on the interface thread. The maximum limits (101 chains × 1,000,000 indexes) can freeze the window for a long time. It is local only, but annoying.
- **Taproot**: for BIP86 the app shows the internal private key, not the tweaked key that spends the output.

## The weakness the app demonstrates

An account xpub plus **one** private key derived below it without hardening gives away the account xprv, and with it every
address of the account. Never share an xpub together with any of its child private keys; see
[How the recovery works](how-it-works.html).
