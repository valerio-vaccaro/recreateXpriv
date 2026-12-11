---
title: Installation
nav_order: 2
---

# Installation

## From crates.io

```sh
cargo install recreate_xpriv
recreate_xpriv
```

## From source

```sh
git clone https://github.com/valerio-vaccaro/recreateXpriv.git
cd recreateXpriv
cargo run --release
```

The Rust edition is 2024, so a recent stable toolchain is needed (install it with [rustup](https://rustup.rs)).
The GUI uses [egui/eframe](https://github.com/emilk/egui) and runs on Linux (X11 and Wayland), macOS and Windows.

## Tests

```sh
cargo test
```

The tests check:

- the official BIP44, BIP49, BIP84 and BIP86 test vectors for the mnemonic `abandon … about`;
- that the recovery rebuilds the exact account xprv for all four types, on both chains, from WIF and hex keys;
- that the worked-computation transcript ends with a successful verification.
