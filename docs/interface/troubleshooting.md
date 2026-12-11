---
title: Troubleshooting
parent: User interface
nav_order: 3
---

# Troubleshooting

When the key is not found, the Recover tab shows a red message with the number of keys tried and the likely cause.
The most common mistake is using the **root xpub (m)** instead of the **account xpub**.

![Error with the root xpub]({{ '/screenshots/err.png' | relative_url }})

| Symptom | Cause | Fix |
| --- | --- | --- |
| "This xpub has depth 0 (the root / master key m)" | Addresses sit below hardened levels (`84'/0'/0'`), which no xpub can cross | Use the account xpub (depth 3) of the same type |
| Not found, xpub depth 3 | xpub and key come from different types, accounts, wallets or passphrases | Take both from the same block of the Derive tab |
| Not found, high address index | The index is beyond the search range | Raise *indexes i* or *Search chains c* |
| "this is a private extended key" | An xprv/zprv was pasted in the xpub field | Paste the public key |
| "private key must be WIF or 64 hex characters" | Key format not recognised | Paste WIF or 64 hex characters |

{: .note }
Large search ranges run on the interface thread: with very high limits the window freezes until the search ends.
