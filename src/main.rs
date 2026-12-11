mod keys;
mod recover;

use bitcoin::Network;
use eframe::egui::{self, Color32, RichText};
use keys::{DeriveResult, ScriptType, derive_all};
use recover::{CURVE_ORDER_HEX, RecoverResult, recover};

const DEFAULT_MNEMONIC: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

#[derive(PartialEq, Clone, Copy)]
enum Tab {
    Derive,
    Recover,
}

struct App {
    tab: Tab,
    // derive tab
    mnemonic: String,
    passphrase: String,
    network: Network,
    account: u32,
    change: u32,
    count: u32,
    derived: Option<Result<DeriveResult, String>>,
    derive_key: Option<(String, String, Network, u32, u32, u32)>,
    // recover tab
    rec_xpub: String,
    rec_priv: String,
    rec_max_chain: u32,
    rec_max_index: u32,
    recovered: Option<Result<RecoverResult, String>>,
}

impl Default for App {
    fn default() -> Self {
        Self {
            tab: Tab::Derive,
            mnemonic: DEFAULT_MNEMONIC.into(),
            passphrase: String::new(),
            network: Network::Bitcoin,
            account: 0,
            change: 0,
            count: 5,
            derived: None,
            derive_key: None,
            rec_xpub: String::new(),
            rec_priv: String::new(),
            rec_max_chain: 1,
            rec_max_index: 1000,
            recovered: None,
        }
    }
}

const LABEL_W: f32 = 170.0;

/// Colour coding for the kind of data shown.
#[derive(Clone, Copy, PartialEq)]
enum Kind {
    Private,
    Public,
    Address,
    ChainCode,
    Hmac,
    Path,
    Meta,
}

impl Kind {
    const LEGEND: [(Kind, &'static str); 7] = [
        (Kind::Private, "private key / xprv / seed (secret)"),
        (Kind::Public, "public key / xpub"),
        (Kind::Address, "address"),
        (Kind::ChainCode, "chain code (c, IR)"),
        (Kind::Hmac, "HMAC input / IL"),
        (Kind::Path, "derivation path"),
        (Kind::Meta, "metadata"),
    ];

    fn color(self) -> Color32 {
        match self {
            Kind::Private => Color32::from_rgb(255, 115, 115),
            Kind::Public => Color32::from_rgb(110, 220, 135),
            Kind::Address => Color32::from_rgb(105, 175, 255),
            Kind::ChainCode => Color32::from_rgb(200, 145, 255),
            Kind::Hmac => Color32::from_rgb(240, 200, 85),
            Kind::Path => Color32::from_rgb(85, 220, 220),
            Kind::Meta => Color32::from_rgb(190, 190, 190),
        }
    }

    /// Classify a field from its label.
    fn of_label(label: &str) -> Kind {
        let l = label.to_lowercase();
        if l.starts_with("check:") || label.contains("·G") || label.contains("K_") {
            Kind::Public
        } else if l.contains("chain code") || l.contains("c_par") || label.starts_with("IR") {
            Kind::ChainCode
        } else if label.contains("IL") || l.contains("hmac") || l == "data" {
            Kind::Hmac
        } else if l.contains("path") {
            Kind::Path
        } else if l.contains("address") || l.contains("p2") {
            Kind::Address
        } else if l.contains("prv")
            || l.contains("priv")
            || l.contains("seed")
            || label.contains("k_")
            || label.contains("‖ k")
            || l.contains("78 bytes")
        {
            Kind::Private
        } else if l.contains("pub") {
            Kind::Public
        } else {
            Kind::Meta
        }
    }

    /// Classify a line of the method / transcript text.
    fn of_line(line: &str) -> Option<Kind> {
        let t = line.trim_start();
        if t.starts_with("STEP")
            || t.starts_with("GIVEN")
            || t.starts_with("HOW")
            || t.starts_with("Procedure")
        {
            return None; // heading
        }
        let k = if t.starts_with("K_")
            || t.starts_with("P = ")
            || t.contains("check k_par·G")
            || t.contains("xpub(xprv)")
        {
            Kind::Public
        } else if t.starts_with("IR")
            || t.starts_with("key  c_par")
            || t.starts_with("c_")
            || t.contains("c_xpub")
        {
            Kind::ChainCode
        } else if t.starts_with("IL")
            || t.starts_with("I ")
            || t.starts_with("data")
            || t.contains("(IL)")
        {
            Kind::Hmac
        } else if t.starts_with("k_") {
            Kind::Private
        } else if t.contains("address") {
            Kind::Address
        } else if t.starts_with("k_")
            || t.contains("(k_child)")
            || t.contains("(k_par)")
            || t.contains("Base58Check →")
            || t.starts_with("(as ")
            || t.contains(" ‖ 00")
            || t.contains("· k(")
        {
            Kind::Private
        } else if t.contains("path xpub/") || t.contains("IDENTIFY") {
            Kind::Path
        } else {
            Kind::Meta
        };
        Some(k)
    }
}

fn legend(ui: &mut egui::Ui) {
    ui.horizontal_wrapped(|ui| {
        ui.label(RichText::new("Colours:").strong());
        for (k, name) in Kind::LEGEND {
            ui.label(RichText::new("■").color(k.color()));
            ui.label(RichText::new(name).color(k.color()));
            ui.add_space(8.0);
        }
    });
}

/// Fixed-width label column followed by a widget filling the rest of the row.
fn row(ui: &mut egui::Ui, label: &str, add: impl FnOnce(&mut egui::Ui)) {
    let color = Kind::of_label(label).color();
    ui.horizontal(|ui| {
        let r = ui.label(RichText::new(label).strong().color(color));
        ui.add_space((LABEL_W - r.rect.width()).max(0.0));
        add(ui);
    });
}

/// A read-only, selectable monospace value spanning the full window width, with a copy button.
fn field(ui: &mut egui::Ui, label: &str, value: &str) {
    row(ui, label, |ui| {
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if ui.small_button("Copy").clicked() {
                ui.ctx().copy_text(value.to_string());
            }
            let mut v = value;
            ui.add(
                egui::TextEdit::singleline(&mut v)
                    .font(egui::TextStyle::Monospace)
                    .text_color(Kind::of_label(label).color())
                    .desired_width(ui.available_width()),
            );
        });
    });
}

/// Editable full-width monospace input.
fn input(ui: &mut egui::Ui, label: &str, value: &mut String) {
    row(ui, label, |ui| {
        ui.add(
            egui::TextEdit::singleline(value)
                .font(egui::TextStyle::Monospace)
                .desired_width(ui.available_width()),
        );
    });
}

/// A block of full-width rows (formerly a grid).
fn grid(ui: &mut egui::Ui, _id: impl std::hash::Hash, add: impl FnOnce(&mut egui::Ui)) {
    ui.vertical(|ui| {
        ui.set_width(ui.available_width());
        add(ui);
    });
}

/// Read-only, selectable multiline monospace text spanning the full width.
/// Colour-coded, selectable monospace text block (one label per line).
/// `formulas_only`: colour only indented `x = ...` formula lines (prose stays neutral).
fn text_block(ui: &mut egui::Ui, text: &str, formulas_only: bool) {
    egui::Frame::group(ui.style()).show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.spacing_mut().item_spacing.y = 1.0;
        for line in text.lines() {
            let rt = RichText::new(if line.is_empty() { " " } else { line }).monospace();
            let is_formula = line.starts_with("    ") && line.contains('=');
            let kind = if formulas_only
                && !is_formula
                && !line.starts_with("HOW")
                && !line.starts_with("Procedure")
            {
                Some(Kind::Meta)
            } else {
                Kind::of_line(line)
            };
            let rt = match kind {
                None => rt.strong().color(Color32::WHITE),
                Some(k) => rt.color(k.color()),
            };
            ui.add(egui::Label::new(rt).wrap_mode(egui::TextWrapMode::Extend));
        }
    });
}

const METHOD_TEXT: &str = "\
HOW THE XPRV IS RECOMPUTED

BIP32 non-hardened child derivation (index i < 2^31) is:
    I        = HMAC-SHA512( key = c_par , data = serP(K_par) ‖ ser32(i) )
    IL, IR   = I[0..32], I[32..64]
    k_child  = (IL + k_par) mod n          ← private derivation
    K_child  = IL·G + K_par                ← public derivation (same result: k_child·G)
    c_child  = IR

The xpub publishes K_par and c_par, so anyone holding it can compute IL for every child.
If one child private key k_child leaks, the parent private key follows by a single subtraction:
    k_par    = (k_child − IL) mod n        n = secp256k1 group order

Procedure used here:
  1. Decode the xpub (ypub/zpub → only the version bytes differ) → depth, parent fingerprint,
     child number, chain code c, public key K.
  2. From the given private key compute its public key P = k·G.
  3. Identify the key: derive public children K/c/i (c = 0 receive, 1 change) and K/i
     until one equals P → this gives the path (e.g. 0/3) and the addresses.
  4. Forward, top-down: for every level of that path compute IL with HMAC-SHA512 (public data only).
  5. Backward, bottom-up: subtract each level's IL from the private key, mod n:
        k_chain   = k_address − IL(i)  mod n
        k_account = k_chain   − IL(c)  mod n
     At each level check k·G == the public key from the forward pass.
  6. Serialize: version ‖ depth ‖ parent fp ‖ child number ‖ chain code ‖ 0x00‖k_account,
     keeping depth/fp/child number/chain code from the xpub, then Base58Check → xprv.
  7. Verify: xpub(xprv) must equal the input xpub.

A hardened step (i ≥ 2^31) uses serP(k_par) instead of K_par in the HMAC, so IL cannot be
computed from the xpub: this attack works only across non-hardened levels.";

fn network_name(n: Network) -> &'static str {
    match n {
        Network::Bitcoin => "Mainnet",
        Network::Testnet => "Testnet",
        Network::Signet => "Signet",
        Network::Regtest => "Regtest",
        _ => "Other",
    }
}

impl App {
    fn derive_tab(&mut self, ui: &mut egui::Ui) {
        ui.heading("BIP39 mnemonic → BIP32 accounts");
        ui.add_space(4.0);
        ui.label("Mnemonic:");
        ui.add(
            egui::TextEdit::multiline(&mut self.mnemonic)
                .font(egui::TextStyle::Monospace)
                .desired_rows(2)
                .desired_width(f32::INFINITY),
        );
        ui.horizontal(|ui| {
            for (words, wc) in [
                (12, bip39::WordCount::Words12),
                (24, bip39::WordCount::Words24),
            ] {
                if ui.button(format!("Generate {words} words")).clicked()
                    && let Ok(m) = bip39::Mnemonic::generate(wc)
                {
                    self.mnemonic = m.to_string();
                }
            }
            ui.separator();
            ui.label("Passphrase:");
            ui.add(
                egui::TextEdit::singleline(&mut self.passphrase)
                    .password(true)
                    .desired_width(180.0),
            );
        });
        ui.horizontal(|ui| {
            ui.label("Network:");
            egui::ComboBox::from_id_salt("network")
                .selected_text(network_name(self.network))
                .show_ui(ui, |ui| {
                    for n in [
                        Network::Bitcoin,
                        Network::Testnet,
                        Network::Signet,
                        Network::Regtest,
                    ] {
                        ui.selectable_value(&mut self.network, n, network_name(n));
                    }
                });
            ui.separator();
            ui.label("Account:");
            ui.add(egui::DragValue::new(&mut self.account).range(0..=0x7fff_ffff));
            ui.separator();
            ui.label("Chain:");
            ui.selectable_value(&mut self.change, 0, "0 · receive");
            ui.selectable_value(&mut self.change, 1, "1 · change");
            ui.separator();
            ui.label("Addresses:");
            ui.add(egui::DragValue::new(&mut self.count).range(1..=100));
        });

        // re-derive automatically when inputs change
        let key = (
            self.mnemonic.clone(),
            self.passphrase.clone(),
            self.network,
            self.account,
            self.change,
            self.count,
        );
        if self.derive_key.as_ref() != Some(&key) {
            self.derived = Some(derive_all(
                &self.mnemonic,
                &self.passphrase,
                self.network,
                self.account,
                self.change,
                self.count,
            ));
            self.derive_key = Some(key);
        }

        ui.separator();
        let mut send_to_recover: Option<(String, String)> = None;
        egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
            match &self.derived {
                Some(Err(e)) => {
                    ui.colored_label(Color32::LIGHT_RED, e);
                }
                Some(Ok(d)) => {
                    grid(ui, "root", |ui| {
                        field(ui, "BIP39 seed", &d.seed_hex);
                        field(ui, "Master fingerprint", &d.fingerprint);
                        field(ui, "Root xprv (m)", &d.root_xprv);
                        field(ui, "Root xpub (m)", &d.root_xpub);
                    });
                    for acct in &d.accounts {
                        ui.add_space(6.0);
                        egui::CollapsingHeader::new(
                            RichText::new(format!("{}   {}", acct.script.name(), acct.path)).heading(),
                        )
                        .id_salt(acct.path.clone())
                        .default_open(true)
                        .show(ui, |ui| {
                            grid(ui, (&acct.path, "keys"), |ui| {
                                field(ui, "Account xprv", &acct.xprv);
                                field(ui, "Account xpub", &acct.xpub);
                                if let Some(s) = &acct.slip_xprv {
                                    field(ui, "SLIP-132 prv", s);
                                }
                                if let Some(s) = &acct.slip_xpub {
                                    field(ui, "SLIP-132 pub", s);
                                }
                            });
                            if acct.script == ScriptType::P2tr {
                                ui.small(
                                    "Taproot: the keys shown are the BIP86 internal keys; \
                                     the address commits to the tweaked output key.",
                                );
                            }
                            for row in &acct.addresses {
                                ui.add_space(4.0);
                                egui::Frame::group(ui.style()).show(ui, |ui| {
                                    ui.horizontal(|ui| {
                                        ui.label(RichText::new(&row.path).monospace().strong().color(Kind::Path.color()));
                                        if ui
                                            .button("Recover account xprv from this key →")
                                            .on_hover_text("Fill the Recover tab with this account's xpub and this private key")
                                            .clicked()
                                        {
                                            let xpub = acct.slip_xpub.clone().unwrap_or_else(|| acct.xpub.clone());
                                            send_to_recover = Some((xpub, row.privkey_wif.clone()));
                                        }
                                    });
                                    grid(ui, (&row.path, "addr"), |ui| {
                                        field(ui, "Address", &row.address);
                                        field(ui, "Public key", &row.pubkey_hex);
                                        field(ui, "Private key (WIF)", &row.privkey_wif);
                                        field(ui, "Private key (hex)", &row.privkey_hex);
                                    });
                                    let _ = row.index;
                                });
                            }
                        });
                    }
                }
                None => {}
            }
        });

        if let Some((xpub, wif)) = send_to_recover {
            self.rec_xpub = xpub;
            self.rec_priv = wif;
            self.recovered = Some(recover(
                &self.rec_xpub,
                &self.rec_priv,
                self.rec_max_chain,
                self.rec_max_index,
            ));
            self.tab = Tab::Recover;
        }
    }

    fn recover_tab(&mut self, ui: &mut egui::Ui) {
        ui.heading("Recover the account xprv from an xpub + one child private key");
        ui.label(
            "Works because non-hardened derivation is k_child = (k_parent + IL) mod n, \
             and IL = HMAC-SHA512(chain code, parent pubkey ‖ index) only needs public data.",
        );
        ui.add_space(4.0);
        input(ui, "xpub/ypub/zpub (t/u/v)", &mut self.rec_xpub);
        input(ui, "Child priv (WIF / hex)", &mut self.rec_priv);
        ui.horizontal(|ui| {
            ui.label("Search chains c = 0 ..");
            ui.add(egui::DragValue::new(&mut self.rec_max_chain).range(0..=100));
            ui.label("  indexes i = 0 .. <");
            ui.add(egui::DragValue::new(&mut self.rec_max_index).range(1..=1_000_000));
            if ui
                .button(RichText::new("  Recover xprv  ").strong())
                .clicked()
            {
                self.recovered = Some(recover(
                    &self.rec_xpub,
                    &self.rec_priv,
                    self.rec_max_chain,
                    self.rec_max_index,
                ));
            }
        });
        ui.separator();

        egui::ScrollArea::vertical()
            .auto_shrink([false, false])
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                egui::CollapsingHeader::new(RichText::new("Recomputation method").heading())
                    .id_salt("method")
                    .default_open(true)
                    .show(ui, |ui| text_block(ui, METHOD_TEXT, true));
                ui.separator();
                match &self.recovered {
                    None => {}
                    Some(Err(e)) => {
                        ui.colored_label(Color32::LIGHT_RED, e);
                    }
                    Some(Ok(r)) => Self::show_recovery(ui, r),
                }
            });
    }

    fn show_recovery(ui: &mut egui::Ui, r: &RecoverResult) {
        let section = |ui: &mut egui::Ui, title: &str, add: &mut dyn FnMut(&mut egui::Ui)| {
            ui.add_space(6.0);
            egui::CollapsingHeader::new(RichText::new(title).heading())
                .default_open(true)
                .show(ui, |ui| add(ui));
        };

        // result banner
        let (txt, col) = if r.verified {
            (
                "✔ Recovered xprv re-derives exactly the given xpub",
                Color32::LIGHT_GREEN,
            )
        } else {
            ("✘ Verification failed", Color32::LIGHT_RED)
        };
        ui.label(RichText::new(txt).color(col).heading());
        grid(ui, "res_top", |ui| {
            field(ui, "Recovered xprv", &r.xprv);
            if let Some(f) = &r.xprv_flavored {
                field(ui, "SLIP-132 prv", f);
            }
        });

        section(
            ui,
            "Worked computation (this key, step by step)",
            &mut |ui| {
                ui.horizontal(|ui| {
                    if ui.button("Copy transcript").clicked() {
                        ui.ctx().copy_text(r.transcript.clone());
                    }
                });
                text_block(ui, &r.transcript, false);
            },
        );

        section(ui, "1 · Input extended public key", &mut |ui| {
            grid(ui, "in_xpub", |ui| {
                field(
                    ui,
                    "Prefix / network",
                    &format!("{} / {:?}", r.flavor_prefix, r.network),
                );
                field(ui, "Depth", &r.depth.to_string());
                field(ui, "Parent fingerprint", &r.parent_fp);
                field(ui, "Child number", &r.child_number);
                field(ui, "Chain code c_par", &r.chain_code);
                field(ui, "Public key K_par", &r.xpub_pubkey);
            });
        });

        section(ui, "2 · Identify the derived key", &mut |ui| {
            grid(ui, "ident", |ui| {
                field(ui, "Given priv (hex)", &r.given_priv_hex);
                field(ui, "Given priv (WIF)", &r.given_wif);
                field(ui, "Pubkey k·G", &r.given_pub_hex);
                field(ui, "Path below xpub", &r.rel_path);
                if let Some(p) = &r.likely_full_path {
                    field(ui, "Likely full path", p);
                }
                field(ui, "Keys tried", &r.tried.to_string());
            });
            ui.add_space(4.0);
            ui.label("Addresses for this key (★ = type implied by the xpub prefix):");
            grid(ui, "ident_addr", |ui| {
                for (st, addr, hinted) in &r.addresses {
                    let label = if *hinted {
                        format!("★ {}", st.short())
                    } else {
                        st.short().to_string()
                    };
                    field(ui, &label, addr);
                }
            });
        });

        section(
            ui,
            "3 · Forward: public CKD from the xpub (computes IL)",
            &mut |ui| {
                ui.label("I = HMAC-SHA512(key = c_par, data = serP(K_par) ‖ ser32(i));  IL = I[0..32], IR = I[32..64];  K_child = K_par + IL·G;  c_child = IR");
                for (n, s) in r.forward.iter().enumerate() {
                    ui.add_space(4.0);
                    egui::Frame::group(ui.style()).show(ui, |ui| {
                        ui.label(
                            RichText::new(format!(
                                "Step {} · {}   (i = {})",
                                n + 1,
                                s.label,
                                s.index
                            ))
                            .strong(),
                        );
                        grid(ui, ("fwd", n), |ui| {
                            field(ui, "K_par", &s.parent_pub);
                            field(ui, "c_par (HMAC key)", &s.parent_cc);
                            field(ui, "data", &s.hmac_data);
                            field(ui, "I = HMAC-SHA512", &s.hmac_out);
                            field(ui, "IL", &s.il);
                            field(ui, "IR = c_child", &s.ir);
                            field(ui, "K_child", &s.child_pub);
                        });
                    });
                }
            },
        );

        section(
            ui,
            "4 · Backward: subtract IL from the private key",
            &mut |ui| {
                ui.label("k_par = (k_child − IL) mod n");
                grid(ui, "order", |ui| {
                    field(ui, "n (curve order)", CURVE_ORDER_HEX)
                });
                for (n, b) in r.backward.iter().enumerate() {
                    ui.add_space(4.0);
                    egui::Frame::group(ui.style()).show(ui, |ui| {
                        ui.label(RichText::new(format!("Step {} · {}", n + 1, b.label)).strong());
                        grid(ui, ("bwd", n), |ui| {
                            field(ui, "k_child", &b.k_child);
                            field(ui, "− IL", &b.il);
                            field(ui, "= k_par", &b.k_parent);
                            field(
                                ui,
                                "mod n",
                                if b.wrapped {
                                    "k_child < IL → result + n (wrapped)"
                                } else {
                                    "k_child ≥ IL → no wrap"
                                },
                            );
                            field(ui, "k_par·G", &b.computed_pub);
                            field(ui, "expected K_par", &b.expected_pub);
                        });
                        if b.ok {
                            ui.colored_label(Color32::LIGHT_GREEN, "✔ k_par·G matches K_par");
                        } else {
                            ui.colored_label(Color32::LIGHT_RED, "✘ mismatch");
                        }
                    });
                }
            },
        );

        section(
            ui,
            "5 · Serialize the extended private key (BIP32)",
            &mut |ui| {
                ui.label("version(4) ‖ depth(1) ‖ parent fingerprint(4) ‖ child number(4) ‖ chain code(32) ‖ 0x00 ‖ k(32) → Base58Check");
                grid(ui, "ser", |ui| {
                    field(ui, "version", &r.ser_version);
                    field(ui, "depth", &r.ser_depth);
                    field(ui, "parent fingerprint", &r.ser_parent_fp);
                    field(ui, "child number", &r.ser_child_number);
                    field(ui, "chain code", &r.ser_chain_code);
                    field(ui, "0x00 ‖ k", &r.ser_key);
                    field(ui, "78 bytes", &r.ser_full);
                    field(ui, "Base58Check xprv", &r.xprv);
                    field(ui, "Check: xpub(xprv)", &r.check_xpub);
                });
            },
        );
    }
}

impl eframe::App for App {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        egui::Panel::top("tabs").show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.selectable_value(
                    &mut self.tab,
                    Tab::Derive,
                    RichText::new("Derive from mnemonic").heading(),
                );
                ui.selectable_value(
                    &mut self.tab,
                    Tab::Recover,
                    RichText::new("Recover xprv").heading(),
                );
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.colored_label(
                        Color32::YELLOW,
                        "⚠ Handles secret keys – use offline / test data only",
                    );
                });
            });
            legend(ui);
        });
        egui::CentralPanel::default().show(ui, |ui| match self.tab {
            Tab::Derive => self.derive_tab(ui),
            Tab::Recover => self.recover_tab(ui),
        });
    }
}

fn main() -> eframe::Result<()> {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1250.0, 900.0])
            .with_title("recreateXpriv – BIP39/BIP32 explorer"),
        ..Default::default()
    };
    eframe::run_native(
        "recreateXpriv",
        options,
        Box::new(|_cc| Ok(Box::new(App::default()))),
    )
}
