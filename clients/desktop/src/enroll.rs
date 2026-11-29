//! Import of a connection link (the QR code of the sheet printed by the
//! central server). The link is untrusted: nothing is saved before the user
//! confirms, and the sign-in is never automatic.

use eframe::egui;
use openvnc_security::enroll::Enrollment;
use openvnc_transport::tls::fingerprint;

use super::catalog;
use super::profiles::{self, Profile};
use super::theme;
use super::App;

/// Link waiting for confirmation and the paste field of the side menu.
#[derive(Default)]
pub(crate) struct EnrollUi {
    pending: Option<Enrollment>,
    pub paste: String,
    pub error: Option<String>,
}

impl EnrollUi {
    /// Reads a link and, if valid, asks for confirmation.
    pub fn open(&mut self, link: &str) -> bool {
        match Enrollment::parse(link) {
            Ok(e) => {
                self.pending = Some(e);
                self.paste.clear();
                self.error = None;
                true
            }
            Err(e) => {
                self.error = Some(e);
                false
            }
        }
    }
}

impl App {
    /// Confirmation screen; returns false when there is nothing to confirm.
    pub(crate) fn enroll_screen(&mut self, ctx: &egui::Context) -> bool {
        let Some(e) = self.enroll.pending.clone() else {
            return false;
        };
        let mut add = false;
        let mut cancel = false;
        egui::CentralPanel::default().show(ctx, |ui| {
            egui::ScrollArea::vertical()
                .auto_shrink(false)
                .show(ui, |ui| {
                    ui.set_max_width(ui.available_width().min(520.0));
                    ui.add_space(12.0);
                    theme::header(ui, 56.0, 24.0);
                    ui.heading("Add this connection?");
                    ui.label(
                        "Only continue if this QR code or link came from your company's IT team.",
                    );
                    let value = |ui: &mut egui::Ui, label: &str, text: &str| {
                        ui.add_space(8.0);
                        ui.label(egui::RichText::new(label).weak());
                        ui.add(egui::Label::new(text).wrap());
                    };
                    value(ui, "Central server", &e.url);
                    value(ui, "User", &e.user);
                    if !e.machine.is_empty() {
                        value(ui, "Computer", machine_label(&e));
                    }
                    if e.ca.is_empty() {
                        value(ui, "Certificates", "system certificates");
                    } else {
                        value(
                            ui,
                            "CA fingerprint (compare with the sheet)",
                            &fingerprint(&e.ca),
                        );
                    }
                    if let Some(m) = &self.enroll.error {
                        ui.add_space(8.0);
                        ui.colored_label(egui::Color32::RED, m);
                    }
                    ui.add_space(16.0);
                    let wide = egui::vec2(ui.available_width(), 44.0);
                    add = ui.add(theme::primary("Add profile", wide.x)).clicked();
                    cancel = ui.add(egui::Button::new("Cancel").min_size(wide)).clicked();
                });
        });
        if add {
            match self.import(&e) {
                Ok(()) => self.enroll.pending = None,
                Err(m) => self.enroll.error = Some(m),
            }
        } else if cancel {
            self.enroll.pending = None;
            self.enroll.error = None;
        }
        true
    }

    /// Saves the profile (and its CA) and opens the sign-in pre-filled.
    fn import(&mut self, e: &Enrollment) -> Result<(), String> {
        let ca = save_ca(&e.ca)?;
        let same = |p: &Profile| {
            p.url == e.url && p.user == e.user && p.machine == e.machine && p.ca == ca
        };
        // scanning the same sheet again keeps the profile and its password;
        // anything different becomes a new profile, never an overwrite
        let profile = match self.prof.list.iter().find(|p| same(p)) {
            Some(p) => p.clone(),
            None => {
                if self.prof.list.len() >= profiles::MAX {
                    return Err(format!("limit of {} profiles", profiles::MAX));
                }
                let base = if e.machine.is_empty() {
                    e.user.clone()
                } else {
                    format!("{} ({})", machine_label(e), e.user)
                };
                let mut p = Profile {
                    name: base.clone(),
                    url: e.url.clone(),
                    ca,
                    user: e.user.clone(),
                    password: String::new(),
                    machine: e.machine.clone(),
                    machine_name: e.machine_name.clone(),
                };
                let mut n = 2;
                while self.prof.list.iter().any(|x| x.key() == p.key()) {
                    p.name = format!("{base} {n}");
                    n += 1;
                }
                self.prof.list.push(p.clone());
                if let Err(err) = profiles::save(&self.prof.list) {
                    self.prof.list.pop();
                    return Err(format!("could not save the profile: {err:#}"));
                }
                p
            }
        };
        self.drawer.reset();
        if self.mobile {
            self.drawer.open = false;
        }
        self.fill_sign_in(&profile);
        self.prof
            .notice("Profile saved. Type your password and sign in.");
        Ok(())
    }
}

fn machine_label(e: &Enrollment) -> &str {
    if e.machine_name.is_empty() {
        &e.machine
    } else {
        &e.machine_name
    }
}

/// Writes the CA as PEM, named after its fingerprint (a different certificate
/// never replaces an existing one). Returns the path; empty without a CA.
fn save_ca(der: &[u8]) -> Result<String, String> {
    if der.is_empty() {
        return Ok(String::new());
    }
    let id: String = fingerprint(der)
        .chars()
        .filter(char::is_ascii_hexdigit)
        .take(32)
        .collect::<String>()
        .to_lowercase();
    let path = catalog::default_path()
        .ok_or("no config folder")?
        .with_file_name(format!("ca-{id}.pem"));
    let write = || -> std::io::Result<()> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        std::fs::write(&path, pem(der))
    };
    write().map_err(|e| format!("could not save the certificate: {e}"))?;
    Ok(path.to_string_lossy().into_owned())
}

/// PEM encoding of a certificate.
fn pem(der: &[u8]) -> String {
    const ABC: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut text = Vec::with_capacity(der.len().div_ceil(3) * 4);
    for chunk in der.chunks(3) {
        let mut b = [0u8; 3];
        b[..chunk.len()].copy_from_slice(chunk);
        let n = u32::from_be_bytes([0, b[0], b[1], b[2]]);
        for i in 0..4 {
            if i <= chunk.len() {
                text.push(ABC[(n >> (18 - 6 * i)) as usize & 63]);
            } else {
                text.push(b'=');
            }
        }
    }
    let mut out = String::from("-----BEGIN CERTIFICATE-----\n");
    for line in text.chunks(64) {
        out.extend(line.iter().map(|&c| char::from(c)));
        out.push('\n');
    }
    out.push_str("-----END CERTIFICATE-----\n");
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pem_padding() {
        let body = |d: &[u8]| pem(d).lines().nth(1).map(str::to_owned);
        assert_eq!(body(b"Ma").as_deref(), Some("TWE="));
        assert_eq!(body(b"M").as_deref(), Some("TQ=="));
        assert_eq!(body(b"Man").as_deref(), Some("TWFu"));
    }
}
