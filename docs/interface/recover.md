---
title: Recover xprv
parent: User interface
nav_order: 2
---

# Recover xprv tab

This tab rebuilds the **account xprv** from the **account xpub** and the private key of **one** address derived
below it, and shows every calculation. See [How the recovery works](../how-it-works.html) for the maths.

![Recover tab]({{ '/screenshots/ok.png' | relative_url }})

## Inputs

| Control | What it does | Default |
| --- | --- | --- |
| xpub/ypub/zpub (t/u/v) | The account-level extended public key; SLIP-132 prefixes are accepted | empty |
| Child priv (WIF / hex) | Private key of one address derived below that xpub | empty |
| Search chains c = 0 .. | Highest chain tried in paths `c/i` | 1 |
| indexes i = 0 .. < | Number of address indexes tried per chain | 1000 |
| Recover xprv | Runs the search and the recovery | – |

## Recomputation method

A collapsible panel, open by default, that explains the method in seven steps: decode the xpub, compute
`P = k·G`, find the path, compute `IL` top-down, subtract `IL` bottom-up, serialize, verify. Its formula lines are
colour-coded; the closing note explains why hardened steps block the method.

## Result banner

A green **✔ Recovered xprv re-derives exactly the given xpub** when the final check passes, followed by the
recovered xprv and, for ypub/zpub input, the matching yprv/zprv.

## Worked computation

The same method replayed with the actual numbers, as a colour-coded transcript. **Copy transcript** puts it on the
clipboard as plain text.

![Worked computation]({{ '/screenshots/calc.png' | relative_url }})

| Part | Content |
| --- | --- |
| GIVEN | The xpub's depth, child number and fingerprint, `K_xpub`, `c_xpub`; the given `k` and `P = k·G` |
| STEP 1 · IDENTIFY | The path found below the xpub, the number of keys tried, the address |
| STEP 2 · FORWARD | For each level: HMAC key and data, `IL`, `IR`, child public key |
| STEP 3 · BACKWARD | Each subtraction `k_child − IL`, plus `n` when it wraps, and the `k_par·G` check |
| STEP 4 · SERIALIZE | The byte fields, the Base58Check xprv (and yprv/zprv) |
| STEP 5 · VERIFY | The xpub derived from the recovered xprv, compared with the input |

## Calculation sections

The same data as separate, copyable fields, in five collapsible sections.

![Sections 1 to 3]({{ '/screenshots/sections.png' | relative_url }})

| Section | Content |
| --- | --- |
| 1 · Input extended public key | Prefix and network, depth, parent fingerprint, child number, chain code, public key |
| 2 · Identify the derived key | Given key (hex and WIF), its public key, path below the xpub, likely full path, keys tried, the key's address in all four types (★ marks the type implied by the prefix) |
| 3 · Forward: public CKD | One card per level: `K_par`, `c_par`, HMAC data, `I`, `IL`, `IR`, `K_child` |

![Sections 4 and 5]({{ '/screenshots/sections2.png' | relative_url }})

| Section | Content |
| --- | --- |
| 4 · Backward: subtract IL | Curve order `n`, then one card per level: `k_child`, `− IL`, `= k_par`, the wrap note, `k_par·G` against the expected `K_par`, and ✔ when they match |
| 5 · Serialize | version, depth, parent fingerprint, child number, chain code, `0x00‖k`, the 78 bytes, the Base58Check xprv and the xpub derived from it |
