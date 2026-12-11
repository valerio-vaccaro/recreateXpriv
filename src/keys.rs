//! Key helpers: script types, SLIP-132 version bytes, extended key parsing/encoding,
//! and BIP39 → BIP32 derivation for the standard paths.

use bitcoin::base58;
use bitcoin::bip32::{ChildNumber, DerivationPath, Xpriv, Xpub};
use bitcoin::secp256k1::{All, Secp256k1};
use bitcoin::{Address, CompressedPublicKey, Network, NetworkKind, PrivateKey};
use std::str::FromStr;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ScriptType {
    P2pkh,
    P2shP2wpkh,
    P2wpkh,
    P2tr,
}

impl ScriptType {
    pub const ALL: [ScriptType; 4] = [
        ScriptType::P2pkh,
        ScriptType::P2shP2wpkh,
        ScriptType::P2wpkh,
        ScriptType::P2tr,
    ];

    pub fn purpose(self) -> u32 {
        match self {
            ScriptType::P2pkh => 44,
            ScriptType::P2shP2wpkh => 49,
            ScriptType::P2wpkh => 84,
            ScriptType::P2tr => 86,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            ScriptType::P2pkh => "BIP44 · Legacy P2PKH",
            ScriptType::P2shP2wpkh => "BIP49 · Nested SegWit P2SH-P2WPKH",
            ScriptType::P2wpkh => "BIP84 · Native SegWit P2WPKH",
            ScriptType::P2tr => "BIP86 · Taproot P2TR",
        }
    }

    pub fn short(self) -> &'static str {
        match self {
            ScriptType::P2pkh => "P2PKH",
            ScriptType::P2shP2wpkh => "P2SH-P2WPKH",
            ScriptType::P2wpkh => "P2WPKH",
            ScriptType::P2tr => "P2TR",
        }
    }

    pub fn address(
        self,
        secp: &Secp256k1<All>,
        pk: &CompressedPublicKey,
        network: Network,
    ) -> Address {
        match self {
            ScriptType::P2pkh => Address::p2pkh(pk.pubkey_hash(), network),
            ScriptType::P2shP2wpkh => Address::p2shwpkh(pk, network),
            ScriptType::P2wpkh => Address::p2wpkh(pk, network),
            ScriptType::P2tr => {
                let xonly = pk.0.x_only_public_key().0;
                Address::p2tr(secp, xonly, None, network)
            }
        }
    }

    /// SLIP-132 flavour used for this script type, if any (BIP86 has none: plain xpub).
    pub fn slip132(self) -> Flavor {
        match self {
            ScriptType::P2pkh | ScriptType::P2tr => Flavor::X,
            ScriptType::P2shP2wpkh => Flavor::Y,
            ScriptType::P2wpkh => Flavor::Z,
        }
    }
}

/// Extended key "flavour" (SLIP-132 prefix family).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Flavor {
    X,
    Y,
    Z,
}

impl Flavor {
    pub fn version(self, net: NetworkKind, private: bool) -> [u8; 4] {
        let v: u32 = match (self, net, private) {
            (Flavor::X, NetworkKind::Main, false) => 0x0488_B21E, // xpub
            (Flavor::X, NetworkKind::Main, true) => 0x0488_ADE4,  // xprv
            (Flavor::Y, NetworkKind::Main, false) => 0x049D_7CB2, // ypub
            (Flavor::Y, NetworkKind::Main, true) => 0x049D_7878,  // yprv
            (Flavor::Z, NetworkKind::Main, false) => 0x04B2_4746, // zpub
            (Flavor::Z, NetworkKind::Main, true) => 0x04B2_430C,  // zprv
            (Flavor::X, NetworkKind::Test, false) => 0x0435_87CF, // tpub
            (Flavor::X, NetworkKind::Test, true) => 0x0435_8394,  // tprv
            (Flavor::Y, NetworkKind::Test, false) => 0x044A_5262, // upub
            (Flavor::Y, NetworkKind::Test, true) => 0x044A_4E28,  // uprv
            (Flavor::Z, NetworkKind::Test, false) => 0x045F_1CF6, // vpub
            (Flavor::Z, NetworkKind::Test, true) => 0x045F_18BC,  // vprv
        };
        v.to_be_bytes()
    }

    pub fn from_version(v: [u8; 4]) -> Option<(Flavor, NetworkKind, bool)> {
        for f in [Flavor::X, Flavor::Y, Flavor::Z] {
            for n in [NetworkKind::Main, NetworkKind::Test] {
                for p in [false, true] {
                    if f.version(n, p) == v {
                        return Some((f, n, p));
                    }
                }
            }
        }
        None
    }

    pub fn prefix(self, net: NetworkKind, private: bool) -> &'static str {
        match (self, net, private) {
            (Flavor::X, NetworkKind::Main, false) => "xpub",
            (Flavor::X, NetworkKind::Main, true) => "xprv",
            (Flavor::Y, NetworkKind::Main, false) => "ypub",
            (Flavor::Y, NetworkKind::Main, true) => "yprv",
            (Flavor::Z, NetworkKind::Main, false) => "zpub",
            (Flavor::Z, NetworkKind::Main, true) => "zprv",
            (Flavor::X, NetworkKind::Test, false) => "tpub",
            (Flavor::X, NetworkKind::Test, true) => "tprv",
            (Flavor::Y, NetworkKind::Test, false) => "upub",
            (Flavor::Y, NetworkKind::Test, true) => "uprv",
            (Flavor::Z, NetworkKind::Test, false) => "vpub",
            (Flavor::Z, NetworkKind::Test, true) => "vprv",
        }
    }

    /// Script type a SLIP-132 flavour implies (X is ambiguous: P2PKH or P2TR).
    pub fn script_hint(self) -> Option<ScriptType> {
        match self {
            Flavor::X => None,
            Flavor::Y => Some(ScriptType::P2shP2wpkh),
            Flavor::Z => Some(ScriptType::P2wpkh),
        }
    }
}

pub fn encode_with_version(mut raw: [u8; 78], version: [u8; 4]) -> String {
    raw[..4].copy_from_slice(&version);
    base58::encode_check(&raw)
}

pub fn xpub_as(xpub: &Xpub, flavor: Flavor) -> String {
    encode_with_version(xpub.encode(), flavor.version(xpub.network, false))
}

pub fn xprv_as(xprv: &Xpriv, flavor: Flavor) -> String {
    encode_with_version(xprv.encode(), flavor.version(xprv.network, true))
}

/// Parse any xpub/ypub/zpub/tpub/upub/vpub. Returns the key and its flavour.
pub fn parse_any_xpub(s: &str) -> Result<(Xpub, Flavor), String> {
    let data = base58::decode_check(s.trim()).map_err(|e| format!("base58check: {e}"))?;
    if data.len() != 78 {
        return Err(format!("extended key must be 78 bytes, got {}", data.len()));
    }
    let ver: [u8; 4] = data[..4].try_into().unwrap();
    let (flavor, net, private) =
        Flavor::from_version(ver).ok_or_else(|| format!("unknown version bytes {}", hex(&ver)))?;
    if private {
        return Err(
            "this is a private extended key – please provide the public one (xpub/ypub/zpub)"
                .into(),
        );
    }
    let mut raw = data;
    raw[..4].copy_from_slice(&Flavor::X.version(net, false));
    let xpub = Xpub::decode(&raw).map_err(|e| format!("decode: {e}"))?;
    Ok((xpub, flavor))
}

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

pub fn coin_type(network: Network) -> u32 {
    if network == Network::Bitcoin { 0 } else { 1 }
}

#[derive(Clone)]
pub struct AddressRow {
    pub path: String,
    pub index: u32,
    pub address: String,
    pub pubkey_hex: String,
    pub privkey_wif: String,
    pub privkey_hex: String,
}

#[derive(Clone)]
pub struct AccountResult {
    pub script: ScriptType,
    pub path: String,
    pub xprv: String,
    pub xpub: String,
    pub slip_xprv: Option<String>,
    pub slip_xpub: Option<String>,
    pub addresses: Vec<AddressRow>,
}

#[derive(Clone)]
pub struct DeriveResult {
    pub seed_hex: String,
    pub root_xprv: String,
    pub root_xpub: String,
    pub fingerprint: String,
    pub accounts: Vec<AccountResult>,
}

pub fn derive_all(
    mnemonic: &str,
    passphrase: &str,
    network: Network,
    account: u32,
    change: u32,
    count: u32,
) -> Result<DeriveResult, String> {
    let secp = Secp256k1::new();
    let m =
        bip39::Mnemonic::parse_normalized(mnemonic.trim()).map_err(|e| format!("mnemonic: {e}"))?;
    let seed = m.to_seed_normalized(passphrase);
    let root = Xpriv::new_master(network, &seed).map_err(|e| e.to_string())?;
    let root_pub = Xpub::from_priv(&secp, &root);

    let mut accounts = Vec::new();
    for st in ScriptType::ALL {
        let path_str = format!("m/{}'/{}'/{}'", st.purpose(), coin_type(network), account);
        let path = DerivationPath::from_str(&path_str).map_err(|e| e.to_string())?;
        let acct = root.derive_priv(&secp, &path).map_err(|e| e.to_string())?;
        let acct_pub = Xpub::from_priv(&secp, &acct);
        let (slip_xprv, slip_xpub) = match st.slip132() {
            Flavor::X => (None, None),
            f => (Some(xprv_as(&acct, f)), Some(xpub_as(&acct_pub, f))),
        };

        let mut addresses = Vec::new();
        for i in 0..count {
            let rel = [
                ChildNumber::from_normal_idx(change).map_err(|e| e.to_string())?,
                ChildNumber::from_normal_idx(i).map_err(|e| e.to_string())?,
            ];
            let child = acct.derive_priv(&secp, &rel).map_err(|e| e.to_string())?;
            let pk = CompressedPublicKey::from_private_key(&secp, &child.to_priv()).unwrap();
            let addr = st.address(&secp, &pk, network);
            let priv_key = PrivateKey::new(child.private_key, network);
            addresses.push(AddressRow {
                path: format!("{path_str}/{change}/{i}"),
                index: i,
                address: addr.to_string(),
                pubkey_hex: pk.to_string(),
                privkey_wif: priv_key.to_wif(),
                privkey_hex: hex(&child.private_key.secret_bytes()),
            });
        }

        accounts.push(AccountResult {
            script: st,
            path: path_str,
            xprv: acct.to_string(),
            xpub: acct_pub.to_string(),
            slip_xprv,
            slip_xpub,
            addresses,
        });
    }

    Ok(DeriveResult {
        seed_hex: hex(&seed),
        root_xprv: root.to_string(),
        root_xpub: root_pub.to_string(),
        fingerprint: root.fingerprint(&secp).to_string(),
        accounts,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const ABANDON: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

    #[test]
    fn standard_vectors() {
        let r = derive_all(ABANDON, "", Network::Bitcoin, 0, 0, 2).unwrap();
        assert_eq!(r.fingerprint, "73c5da0a");
        assert_eq!(
            r.accounts[0].addresses[0].address,
            "1LqBGSKuX5yYUonjxT5qGfpUsXKYYWeabA"
        );
        assert_eq!(
            r.accounts[1].addresses[0].address,
            "37VucYSaXLCAsxYyAPfbSi9eh4iEcbShgf"
        );
        assert_eq!(
            r.accounts[2].addresses[0].address,
            "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu"
        );
        assert_eq!(
            r.accounts[2].slip_xpub.as_deref(),
            Some(
                "zpub6rFR7y4Q2AijBEqTUquhVz398htDFrtymD9xYYfG1m4wAcvPhXNfE3EfH1r1ADqtfSdVCToUG868RvUUkgDKf31mGDtKsAYz2oz2AGutZYs"
            )
        );
        assert_eq!(
            r.accounts[3].addresses[0].address,
            "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr"
        );
    }
}
