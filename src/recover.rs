//! Recover the account extended private key from (xpub, one non-hardened child private key).
//!
//! BIP32 non-hardened child derivation:
//!   I        = HMAC-SHA512(key = c_par, data = serP(K_par) || ser32(i))
//!   IL, IR   = I[0..32], I[32..64]
//!   k_child  = (IL + k_par) mod n          (private)
//!   K_child  = IL·G + K_par                (public)
//!   c_child  = IR
//! Everything needed to compute IL is public (it is in the xpub), therefore
//!   k_par    = (k_child − IL) mod n

use crate::keys::{Flavor, ScriptType, hex, xprv_as};
use bitcoin::bip32::{ChainCode, ChildNumber, Xpriv, Xpub};
use bitcoin::hashes::{Hash, HashEngine, hmac, sha512};
use bitcoin::secp256k1::{PublicKey, Scalar, Secp256k1, SecretKey};
use bitcoin::{CompressedPublicKey, Network, NetworkKind, PrivateKey};
use std::str::FromStr;

/// secp256k1 group order n.
pub const CURVE_ORDER_HEX: &str =
    "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141";

#[derive(Clone)]
pub struct ForwardStep {
    pub label: String,
    pub index: u32,
    pub parent_pub: String,
    pub parent_cc: String,
    pub hmac_data: String,
    pub hmac_out: String,
    pub il: String,
    pub ir: String,
    pub child_pub: String,
}

#[derive(Clone)]
pub struct BackwardStep {
    pub label: String,
    pub k_child: String,
    pub il: String,
    pub k_parent: String,
    pub wrapped: bool,
    pub expected_pub: String,
    pub computed_pub: String,
    pub ok: bool,
}

#[derive(Clone)]
pub struct RecoverResult {
    // input xpub
    pub flavor_prefix: String,
    pub network: NetworkKind,
    pub depth: u8,
    pub parent_fp: String,
    pub child_number: String,
    pub chain_code: String,
    pub xpub_pubkey: String,
    // input private key
    pub given_priv_hex: String,
    pub given_pub_hex: String,
    pub given_wif: String,
    // identification
    pub rel_path: String,
    pub likely_full_path: Option<String>,
    pub tried: usize,
    pub addresses: Vec<(ScriptType, String, bool)>,
    // calculations
    pub forward: Vec<ForwardStep>,
    pub backward: Vec<BackwardStep>,
    // result
    pub ser_version: String,
    pub ser_depth: String,
    pub ser_parent_fp: String,
    pub ser_child_number: String,
    pub ser_chain_code: String,
    pub ser_key: String,
    pub ser_full: String,
    pub xprv: String,
    pub xprv_flavored: Option<String>,
    pub check_xpub: String,
    pub verified: bool,
    pub transcript: String,
}

fn cpk_of(p: &PublicKey) -> CompressedPublicKey {
    CompressedPublicKey(*p)
}

fn parse_privkey(s: &str) -> Result<SecretKey, String> {
    let s = s.trim();
    if let Ok(pk) = PrivateKey::from_wif(s) {
        return Ok(pk.inner);
    }
    let h = s.strip_prefix("0x").unwrap_or(s);
    if h.len() == 64 {
        return SecretKey::from_str(h).map_err(|e| format!("hex private key: {e}"));
    }
    Err("private key must be WIF or 64 hex characters".into())
}

fn ckd_pub_detailed(
    secp: &Secp256k1<bitcoin::secp256k1::All>,
    parent_pub: &PublicKey,
    parent_cc: &ChainCode,
    index: u32,
    label: String,
) -> Result<(ForwardStep, [u8; 32], PublicKey, ChainCode), String> {
    let mut data = Vec::with_capacity(37);
    data.extend_from_slice(&parent_pub.serialize());
    data.extend_from_slice(&index.to_be_bytes());

    let mut eng = hmac::HmacEngine::<sha512::Hash>::new(parent_cc.as_bytes());
    eng.input(&data);
    let out = hmac::Hmac::<sha512::Hash>::from_engine(eng).to_byte_array();
    let il: [u8; 32] = out[..32].try_into().unwrap();
    let ir: [u8; 32] = out[32..].try_into().unwrap();

    let tweak =
        Scalar::from_be_bytes(il).map_err(|_| "IL ≥ n (invalid index, skip)".to_string())?;
    let child_pub = parent_pub
        .add_exp_tweak(secp, &tweak)
        .map_err(|e| e.to_string())?;

    Ok((
        ForwardStep {
            label,
            index,
            parent_pub: hex(&parent_pub.serialize()),
            parent_cc: hex(parent_cc.as_bytes()),
            hmac_data: hex(&data),
            hmac_out: hex(&out),
            il: hex(&il),
            ir: hex(&ir),
            child_pub: hex(&child_pub.serialize()),
        },
        il,
        child_pub,
        ChainCode::from(ir),
    ))
}

/// Search for the private key's public key below `xpub` within `max_index` indexes,
/// on paths `i` and `c/i` with c in 0..=max_chain. Returns relative path + number of keys tried.
fn search(
    secp: &Secp256k1<bitcoin::secp256k1::All>,
    xpub: &Xpub,
    target: &PublicKey,
    max_chain: u32,
    max_index: u32,
) -> (Option<Vec<u32>>, usize) {
    if &xpub.public_key == target {
        return (Some(vec![]), 1);
    }
    let chains: Vec<(u32, Xpub)> = (0..=max_chain)
        .filter_map(|c| {
            xpub.ckd_pub(secp, ChildNumber::Normal { index: c })
                .ok()
                .map(|x| (c, x))
        })
        .collect();
    let mut tried = 1;
    for i in 0..max_index {
        for (c, cx) in &chains {
            tried += 1;
            if let Ok(k) = cx.ckd_pub(secp, ChildNumber::Normal { index: i })
                && &k.public_key == target
            {
                return (Some(vec![*c, i]), tried);
            }
        }
        tried += 1;
        if let Ok(k) = xpub.ckd_pub(secp, ChildNumber::Normal { index: i })
            && &k.public_key == target
        {
            return (Some(vec![i]), tried);
        }
    }
    (None, tried)
}

pub fn recover(
    xpub_str: &str,
    priv_str: &str,
    max_chain: u32,
    max_index: u32,
) -> Result<RecoverResult, String> {
    let secp = Secp256k1::new();
    let (xpub, flavor) = crate::keys::parse_any_xpub(xpub_str)?;
    let k_child = parse_privkey(priv_str)?;
    let target = PublicKey::from_secret_key(&secp, &k_child);
    let network = match xpub.network {
        NetworkKind::Main => Network::Bitcoin,
        NetworkKind::Test => Network::Testnet,
    };

    let (found, tried) = search(&secp, &xpub, &target, max_chain, max_index);
    let rel = found.ok_or_else(|| {
        let mut msg = format!(
            "Private key NOT found below this {} (tried {tried} keys: paths i and c/i, c ≤ {max_chain}, i < {max_index}).\n",
            flavor.prefix(xpub.network, false)
        );
        if xpub.depth < 3 {
            msg.push_str(&format!(
                "\n→ This xpub has depth {} ({}). Standard addresses live at m/purpose'/coin'/account'/c/i: \
                 the HARDENED levels (') between this key and the address make the link impossible.\n  \
                 Use the ACCOUNT xpub (depth 3, e.g. m/84'/0'/0'), not the root/master xpub.\n",
                xpub.depth,
                if xpub.depth == 0 { "the root / master key m" } else { "an intermediate level" }
            ));
        }
        msg.push_str(
            "\nOther common causes:\n  \
             • xpub and private key come from different address types / accounts \
             (e.g. BIP44 xpub with a BIP84 address key) or from different wallets / passphrases;\n  \
             • the address index is beyond the search range: raise 'indexes i';\n  \
             • the key is from a hardened path below the xpub: it can never be linked.",
        );
        msg
    })?;

    // ---------- forward (public) derivation, recording IL at each level ----------
    let mut forward = Vec::new();
    let mut ils = Vec::new();
    let mut pubs = vec![xpub.public_key];
    let mut cur_pub = xpub.public_key;
    let mut cur_cc = xpub.chain_code;
    let mut path_so_far = String::from("xpub");
    for &i in &rel {
        let label = format!("{path_so_far} → {path_so_far}/{i}");
        let (step, il, child_pub, child_cc) = ckd_pub_detailed(&secp, &cur_pub, &cur_cc, i, label)?;
        forward.push(step);
        ils.push(il);
        pubs.push(child_pub);
        cur_pub = child_pub;
        cur_cc = child_cc;
        path_so_far = format!("{path_so_far}/{i}");
    }
    if cur_pub != target {
        return Err("internal error: forward derivation mismatch".into());
    }

    // ---------- backward (private) subtraction of IL, bottom-up ----------
    let mut backward = Vec::new();
    let mut k = k_child;
    for lvl in (0..rel.len()).rev() {
        let il = ils[lvl];
        let il_sk = SecretKey::from_slice(&il).map_err(|e| e.to_string())?;
        let k_par = k
            .add_tweak(&Scalar::from(il_sk.negate()))
            .map_err(|_| "k_child − IL = 0 (astronomically unlikely)".to_string())?;
        let computed_pub = PublicKey::from_secret_key(&secp, &k_par);
        let parent_label = if lvl == 0 {
            "xpub".to_string()
        } else {
            format!(
                "xpub/{}",
                rel[..lvl]
                    .iter()
                    .map(|x| x.to_string())
                    .collect::<Vec<_>>()
                    .join("/")
            )
        };
        let child_label = format!(
            "xpub/{}",
            rel[..=lvl]
                .iter()
                .map(|x| x.to_string())
                .collect::<Vec<_>>()
                .join("/")
        );
        backward.push(BackwardStep {
            label: format!("k({parent_label}) = k({child_label}) − IL  mod n"),
            k_child: hex(&k.secret_bytes()),
            il: hex(&il),
            k_parent: hex(&k_par.secret_bytes()),
            wrapped: k.secret_bytes() < il,
            expected_pub: hex(&pubs[lvl].serialize()),
            computed_pub: hex(&computed_pub.serialize()),
            ok: computed_pub == pubs[lvl],
        });
        k = k_par;
    }

    // ---------- rebuild the extended private key ----------
    let xprv = Xpriv {
        network: xpub.network,
        depth: xpub.depth,
        parent_fingerprint: xpub.parent_fingerprint,
        child_number: xpub.child_number,
        private_key: k,
        chain_code: xpub.chain_code,
    };
    let raw = xprv.encode();
    let check = Xpub::from_priv(&secp, &xprv);
    let verified = check == xpub;

    // ---------- identification ----------
    let cpk = CompressedPublicKey(target);
    let hint = flavor.script_hint();
    let addresses = ScriptType::ALL
        .iter()
        .map(|st| {
            (
                *st,
                st.address(&secp, &cpk, network).to_string(),
                hint == Some(*st),
            )
        })
        .collect();
    let rel_path = if rel.is_empty() {
        "(the xpub key itself)".to_string()
    } else {
        rel.iter()
            .map(|x| x.to_string())
            .collect::<Vec<_>>()
            .join("/")
    };
    let likely_full_path = if xpub.depth == 3 {
        let purpose = match hint {
            Some(st) => st.purpose().to_string(),
            None => "44|86".to_string(),
        };
        let coin = if xpub.network == NetworkKind::Main {
            0
        } else {
            1
        };
        Some(format!(
            "m/{purpose}'/{coin}'/{}/{}",
            xpub.child_number, rel_path
        ))
    } else {
        None
    };

    let xprv_flavored = if flavor == Flavor::X {
        None
    } else {
        Some(xprv_as(&xprv, flavor))
    };

    // ---------- human-readable transcript with the actual numbers ----------
    let mut t = String::new();
    use std::fmt::Write as _;
    let prefix = flavor.prefix(xpub.network, false);
    let _ = writeln!(t, "GIVEN");
    let _ = writeln!(
        t,
        "  {prefix} (depth {}, child {}, parent fp {})",
        xpub.depth, xpub.child_number, xpub.parent_fingerprint
    );
    let _ = writeln!(t, "    K_xpub = {}", hex(&xpub.public_key.serialize()));
    let _ = writeln!(t, "    c_xpub = {}", hex(xpub.chain_code.as_bytes()));
    let _ = writeln!(t, "  k_given = {}", hex(&k_child.secret_bytes()));
    let _ = writeln!(t, "  P = k_given·G = {}", hex(&target.serialize()));
    let _ = writeln!(t);
    let rel_txt = if rel.is_empty() {
        "(none)".to_string()
    } else {
        rel.iter()
            .map(|x| x.to_string())
            .collect::<Vec<_>>()
            .join("/")
    };
    let _ = writeln!(
        t,
        "STEP 1 · IDENTIFY: public CKD from the xpub matches P at path xpub/{rel_txt} ({tried} keys tried)"
    );
    if let Some(st) = flavor.script_hint() {
        let _ = writeln!(
            t,
            "  address ({}) = {}",
            st.short(),
            st.address(&secp, &cpk_of(&target), network)
        );
    }
    let _ = writeln!(t);
    let _ = writeln!(
        t,
        "STEP 2 · FORWARD (public data only): I = HMAC-SHA512(c_par, serP(K_par) ‖ ser32(i))"
    );
    for (n, f) in forward.iter().enumerate() {
        let _ = writeln!(t, "  level {} · i = {}  ({})", n + 1, f.index, f.label);
        let _ = writeln!(t, "    key  c_par           = {}", f.parent_cc);
        let _ = writeln!(t, "    data K_par ‖ ser32(i)= {}", f.hmac_data);
        let _ = writeln!(t, "    IL                   = {}", f.il);
        let _ = writeln!(t, "    IR (= c_child)       = {}", f.ir);
        let _ = writeln!(t, "    K_child = K_par+IL·G = {}", f.child_pub);
    }
    let _ = writeln!(t);
    let _ = writeln!(t, "STEP 3 · BACKWARD: k_par = (k_child − IL) mod n");
    let _ = writeln!(t, "  n = {CURVE_ORDER_HEX}");
    for (n, b) in backward.iter().enumerate() {
        let _ = writeln!(t, "  {} · {}", n + 1, b.label);
        let _ = writeln!(t, "      {}   (k_child)", b.k_child);
        let _ = writeln!(t, "    − {}   (IL)", b.il);
        if b.wrapped {
            let _ = writeln!(t, "    + {CURVE_ORDER_HEX}   (n, because k_child < IL)");
        }
        let _ = writeln!(t, "    = {}   (k_par)", b.k_parent);
        let _ = writeln!(
            t,
            "    check k_par·G = {} {}",
            b.computed_pub,
            if b.ok { "✔ = K_par" } else { "✘ ≠ K_par" }
        );
    }
    let _ = writeln!(t);
    let _ = writeln!(
        t,
        "STEP 4 · SERIALIZE (metadata copied from the xpub, key replaced by 0x00 ‖ k_account)"
    );
    let _ = writeln!(
        t,
        "  {} ‖ {} ‖ {} ‖ {} ‖ {} ‖ {}",
        hex(&raw[0..4]),
        hex(&raw[4..5]),
        hex(&raw[5..9]),
        hex(&raw[9..13]),
        hex(&raw[13..45]),
        hex(&raw[45..78])
    );
    let _ = writeln!(t, "  version  depth  parent-fp  child#  chain-code  key");
    let _ = writeln!(t, "  Base58Check → {}", xprv);
    if flavor != Flavor::X {
        let _ = writeln!(
            t,
            "  (as {}) → {}",
            flavor.prefix(xpub.network, true),
            xprv_as(&xprv, flavor)
        );
    }
    let _ = writeln!(t);
    let _ = write!(
        t,
        "STEP 5 · VERIFY: xpub(xprv) = {}  {}",
        check,
        if verified {
            "✔ identical to input"
        } else {
            "✘ MISMATCH"
        }
    );

    Ok(RecoverResult {
        flavor_prefix: flavor.prefix(xpub.network, false).to_string(),
        network: xpub.network,
        depth: xpub.depth,
        parent_fp: xpub.parent_fingerprint.to_string(),
        child_number: xpub.child_number.to_string(),
        chain_code: hex(xpub.chain_code.as_bytes()),
        xpub_pubkey: hex(&xpub.public_key.serialize()),
        given_priv_hex: hex(&k_child.secret_bytes()),
        given_pub_hex: hex(&target.serialize()),
        given_wif: PrivateKey::new(k_child, network).to_wif(),
        rel_path,
        likely_full_path,
        tried,
        addresses,
        forward,
        backward,
        ser_version: hex(&raw[0..4]),
        ser_depth: hex(&raw[4..5]),
        ser_parent_fp: hex(&raw[5..9]),
        ser_child_number: hex(&raw[9..13]),
        ser_chain_code: hex(&raw[13..45]),
        ser_key: hex(&raw[45..78]),
        ser_full: hex(&raw),
        xprv: xprv.to_string(),
        xprv_flavored,
        check_xpub: check.to_string(),
        verified,
        transcript: t,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::derive_all;

    #[test]
    fn roundtrip_all_types() {
        let m = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        for change in [0, 1] {
            let d = derive_all(m, "", Network::Bitcoin, 0, change, 5).unwrap();
            for acct in &d.accounts {
                let xpub = acct.slip_xpub.clone().unwrap_or(acct.xpub.clone());
                let row = &acct.addresses[4];
                let r = recover(&xpub, &row.privkey_wif, 1, 100).unwrap();
                assert!(r.verified);
                assert_eq!(r.xprv, acct.xprv);
                assert_eq!(r.rel_path, format!("{change}/4"));
                assert!(r.backward.iter().all(|b| b.ok));
                // hex input as well
                let r2 = recover(&xpub, &row.privkey_hex, 1, 100).unwrap();
                assert_eq!(r2.xprv, acct.xprv);
            }
        }
    }
}

#[cfg(test)]
mod transcript_tests {
    #[test]
    fn transcript_is_complete() {
        let m = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        let d = crate::keys::derive_all(m, "", bitcoin::Network::Bitcoin, 0, 0, 4).unwrap();
        let a = &d.accounts[2];
        let r = super::recover(
            a.slip_xpub.as_ref().unwrap(),
            &a.addresses[3].privkey_wif,
            1,
            100,
        )
        .unwrap();
        println!("{}", r.transcript);
        assert!(r.transcript.contains("✔ identical to input"));
    }
}
