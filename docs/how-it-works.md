---
title: How the recovery works
nav_order: 4
---

# How the recovery works

BIP32 non-hardened child derivation (index `i < 2^31`) is:

```text
I        = HMAC-SHA512( key = c_par , data = serP(K_par) ‖ ser32(i) )
IL, IR   = I[0..32], I[32..64]
k_child  = (IL + k_par) mod n        ← private derivation
K_child  = IL·G + K_par              ← public derivation (same point as k_child·G)
c_child  = IR
```

The xpub publishes `K_par` and `c_par`, so anyone holding it can compute `IL` for every child. If one child private
key `k_child` leaks, the parent private key follows from a single subtraction:

```text
k_par = (k_child − IL) mod n          n = secp256k1 group order
```

## Procedure

1. **Decode the xpub.** ypub/zpub differ only in the version bytes. Read depth, parent fingerprint, child number,
   chain code `c` and public key `K`.
2. **Compute `P = k·G`** from the given private key.
3. **Identify the key.** Derive public children `K/c/i` (c = 0 receive, 1 change) and `K/i` until one equals `P`.
   This gives the path, e.g. `0/3`, and the addresses.
4. **Forward, top-down.** For each level of that path compute `IL` with HMAC-SHA512, using public data only.
5. **Backward, bottom-up.** Subtract each level's `IL`, mod `n`:
   ```text
   k_chain   = k_address − IL(i)  mod n
   k_account = k_chain   − IL(c)  mod n
   ```
   At each level check that `k·G` equals the public key from the forward pass.
6. **Serialize.** `version ‖ depth ‖ parent fp ‖ child number ‖ chain code ‖ 0x00‖k_account`, with depth,
   fingerprint, child number and chain code copied from the xpub; encode with Base58Check.
7. **Verify.** The xpub of the new xprv must equal the input xpub.

## Why hardened derivation stops it

A hardened step (`i ≥ 2^31`) uses `0x00‖k_par` instead of `serP(K_par)` as HMAC data. Without the parent private
key, `IL` cannot be computed, so the subtraction is impossible. This is why the root xpub cannot be used: the
standard paths `m/purpose'/coin'/account'` are hardened.

## Practical consequence

Never share an account xpub together with any private key derived below it. Anyone holding both controls every
address of the account.
