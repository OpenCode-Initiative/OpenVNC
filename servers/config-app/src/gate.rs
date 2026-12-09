//! What has to be shown before the settings open or the server stops: the
//! admin password, a sign-in to the central server with an account allowed to
//! manage this computer (`central_manage = true`), or either of them when
//! both are set.
//!
//! The central server decides and audits every attempt; this app only asks.
//! Passwords are never logged nor kept after the attempt.

use std::path::PathBuf;
use std::sync::mpsc;

use eframe::egui;
use openvnc_security::central::Central;
use openvnc_security::passhash;

/// Where to ask for permission to manage this computer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CentralManage {
    pub url: String,
    pub machine: String,
    /// CA of the central server, if not installed on the system.
    pub ca: Option<PathBuf>,
}

impl CentralManage {
    /// From the server configuration, when `central_manage = true`.
    pub fn from_table(t: &toml::Table) -> Option<Self> {
        let s = |k: &str| t.get(k).and_then(|v| v.as_str()).map(str::to_owned);
        if !t
            .get("central_manage")
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
        {
            return None;
        }
        Some(Self {
            url: s("central_url")?,
            machine: s("central_machine_id")?,
            ca: s("oidc_ca").map(PathBuf::from),
        })
    }

    /// Signs in (`user` empty: the Windows account, through Kerberos) and asks
    /// whether that account may do `action`. Returns the name to show.
    fn ask(&self, user: &str, password: &str, action: &str) -> Result<String, String> {
        let ca = match &self.ca {
            Some(p) => Some(std::fs::read(p).map_err(|e| format!("{}: {e}", p.display()))?),
            None => None,
        };
        let c = Central::new(&self.url, ca.as_deref()).map_err(|e| e.to_string())?;
        if !c
            .features()
            .map_err(|e| e.to_string())?
            .iter()
            .any(|f| f == "manage")
        {
            return Err("the central server is too old for central_manage: update it".into());
        }
        let s = if user.is_empty() {
            c.login_negotiate().map_err(|e| e.to_string())?
        } else {
            c.login(user, password).map_err(|e| e.to_string())?
        };
        let r = c.manage(&s, &self.machine, action);
        c.logout(&s);
        let m = r.map_err(|e| {
            if e.0.contains("403") || e.0.contains("not allowed") {
                format!(
                    "{} may not manage this computer",
                    s.display.as_deref().unwrap_or(&s.user)
                )
            } else {
                e.to_string()
            }
        })?;
        Ok(if m.display.is_empty() {
            m.user
        } else {
            m.display
        })
    }
}

/// The lock screen.
pub struct Gate {
    /// Admin password hash, if there is one.
    hash: Option<String>,
    central: Option<CentralManage>,
    /// `settings` or `stop`.
    action: &'static str,
    password: String,
    user: String,
    user_password: String,
    pending: Option<mpsc::Receiver<Result<String, String>>>,
    msg: Option<(bool, String)>,
}

impl Gate {
    /// `None` when nothing is required.
    pub fn new(t: &toml::Table, action: &'static str) -> Option<Self> {
        let hash = t
            .get("admin_password_hash")
            .and_then(|v| v.as_str())
            .map(str::to_owned);
        let central = CentralManage::from_table(t);
        let manage_on = t
            .get("central_manage")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        // central_manage without a central server to ask: stays locked
        if hash.is_none() && central.is_none() && !manage_on {
            return None;
        }
        Some(Self {
            hash,
            central,
            action,
            password: String::new(),
            user: String::new(),
            user_password: String::new(),
            pending: None,
            msg: None,
        })
    }

    /// Draws the screen. Returns `true` once access was granted.
    pub fn ui(&mut self, ui: &mut egui::Ui) -> bool {
        if let Some(rx) = &self.pending {
            match rx.try_recv() {
                Ok(Ok(who)) => {
                    self.pending = None;
                    self.msg = Some((true, format!("signed in as {who}")));
                    return true;
                }
                Ok(Err(e)) => {
                    self.pending = None;
                    self.msg = Some((false, e));
                }
                Err(mpsc::TryRecvError::Empty) => {
                    ui.horizontal(|ui| {
                        ui.spinner();
                        ui.label("Asking the central server...");
                    });
                    ui.ctx()
                        .request_repaint_after(std::time::Duration::from_millis(100));
                    return false;
                }
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.pending = None;
                    self.msg = Some((false, "the sign-in stopped unexpectedly".into()));
                }
            }
        }
        let mut granted = false;
        if let Some(hash) = &self.hash {
            ui.label("Enter the admin password.");
            let r = crate::secret(ui, &mut self.password, false, "admin password");
            let enter = r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
            let label = if self.action == "stop" {
                "Stop"
            } else {
                "Sign in"
            };
            if ui.button(label).clicked() || enter {
                if passhash::verify(self.password.as_bytes(), hash) {
                    granted = true;
                } else {
                    self.msg = Some((false, "wrong password".into()));
                }
                self.password.clear();
            }
        }
        if let Some(c) = &self.central {
            if self.hash.is_some() {
                ui.add_space(10.0);
                ui.separator();
                ui.label("Or sign in to the central server.");
            } else {
                ui.label(
                    "This computer is managed by the central server: sign in with an \
                     account allowed to manage it.",
                );
            }
            ui.add(
                egui::TextEdit::singleline(&mut self.user)
                    .hint_text("user (maria@corp.local or CORP\\maria)")
                    .desired_width(320.0),
            );
            let r = crate::secret(ui, &mut self.user_password, false, "password");
            let enter = r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
            ui.horizontal(|ui| {
                let ready = !self.user.trim().is_empty() && !self.user_password.is_empty();
                let sign_in =
                    ui.add_enabled(ready, egui::Button::new("Sign in to the central server"));
                let windows = ui.button("Use my Windows account");
                if (sign_in.clicked() || (enter && ready)) || windows.clicked() {
                    let (user, pw) = if windows.clicked() {
                        (String::new(), String::new())
                    } else {
                        (
                            self.user.trim().to_owned(),
                            std::mem::take(&mut self.user_password),
                        )
                    };
                    self.user_password.clear();
                    let (tx, rx) = mpsc::channel();
                    let (c, action) = (c.clone(), self.action);
                    std::thread::spawn(move || {
                        let _ = tx.send(c.ask(&user, &pw, action));
                    });
                    self.pending = Some(rx);
                    self.msg = None;
                }
            });
        } else if self.hash.is_none() {
            ui.label(
                "central_manage is on, but central_url or central_machine_id is missing: \
                 fix the configuration file as an administrator.",
            );
        }
        crate::show_msg(ui, &self.msg);
        granted
    }
}

/// Settings the central server imposes on this computer, from the copy the
/// server saved (`<state_dir>/central-policy.json`). Empty when there is none
/// or `central_policy` is off.
pub fn managed_keys(t: &toml::Table, state_dir: &std::path::Path) -> Vec<String> {
    if !t
        .get("central_policy")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
    {
        return Vec::new();
    }
    let Ok(text) = std::fs::read_to_string(state_dir.join("central-policy.json")) else {
        return Vec::new();
    };
    let Ok(v) = serde_json::from_str::<serde_json::Value>(&text) else {
        return Vec::new();
    };
    openvnc_security::policy::clean(&v).0.into_keys().collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn table(s: &str) -> toml::Table {
        s.parse().unwrap()
    }

    #[test]
    fn what_unlocks_what() {
        assert!(Gate::new(&table(""), "settings").is_none());
        let g = Gate::new(&table(r#"admin_password_hash = "x""#), "stop").unwrap();
        assert!(g.hash.is_some() && g.central.is_none());
        let t = table(
            r#"central_manage = true
central_url = "https://central.corp.local:8443"
central_machine_id = "pc-07""#,
        );
        let g = Gate::new(&t, "settings").unwrap();
        assert!(g.hash.is_none());
        assert_eq!(
            g.central,
            Some(CentralManage {
                url: "https://central.corp.local:8443".into(),
                machine: "pc-07".into(),
                ca: None,
            })
        );
        // on without a central server to ask: still locked
        let g = Gate::new(&table("central_manage = true"), "stop").unwrap();
        assert!(g.hash.is_none() && g.central.is_none());
        // off: the central data alone does not lock
        assert!(Gate::new(&table(r#"central_url = "https://c""#), "stop").is_none());
    }

    #[test]
    fn managed_keys_come_from_the_saved_copy() {
        let dir = std::env::temp_dir().join(format!("openvnc-gate-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("central-policy.json"),
            r#"{"view_only": true, "lan_only": true, "listen": "0.0.0.0:1"}"#,
        )
        .unwrap();
        assert!(
            managed_keys(&table(""), &dir).is_empty(),
            "central_policy off"
        );
        let keys = managed_keys(&table("central_policy = true"), &dir);
        assert_eq!(keys, ["lan_only", "view_only"]);
        let _ = std::fs::remove_dir_all(dir);
    }
}
