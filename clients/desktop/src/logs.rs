//! The client's own activity log: connections, disconnections and company
//! sign-in, on this device only. Either 7 days are kept or nothing is
//! recorded; longer retention is the management server's job. At 00:00
//! (local time), or when the app opens, older days are deleted. It can be
//! cleared and exported. Never passwords, tokens or screen content.

use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use jiff::civil::Date;
use jiff::tz::TimeZone;
use jiff::Zoned;

use eframe::egui;
use openvnc_security::audit::{self, AuditLog, Entry};

use super::catalog;
use super::logview;
use super::App;

/// Days kept, today included.
pub const DAYS: u8 = 7;

/// Choices of the user, saved next to the log.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Settings {
    /// Record activity on this device.
    enabled: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Settings { enabled: true }
    }
}

impl Settings {
    fn load(path: &Path) -> Self {
        let enabled = std::fs::read(path)
            .ok()
            .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok())
            .and_then(|v| v.get("enabled")?.as_bool());
        Settings {
            enabled: enabled.unwrap_or(true),
        }
    }

    fn to_json(self) -> Vec<u8> {
        serde_json::json!({ "enabled": self.enabled })
            .to_string()
            .into_bytes()
    }
}

/// Seconds since 00:00 of the oldest day kept, local time.
fn kept_secs(today: Date, days: u8) -> u64 {
    let mut first = Some(today);
    for _ in 1..days {
        first = first.and_then(|d| d.yesterday().ok());
    }
    let start = first
        .and_then(|d| d.to_zoned(TimeZone::system()).ok())
        .and_then(|t| u64::try_from(t.timestamp().as_second()).ok());
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    // without a valid date: keep whole days
    start.map_or(u64::from(days) * 24 * 3600, |s| now.saturating_sub(s))
}

/// What the log screen is asking.
#[derive(Default, PartialEq, Eq)]
enum Confirm {
    #[default]
    None,
    Clear,
}

/// Log file and screen state.
pub(crate) struct Logs {
    path: Option<PathBuf>,
    out: AuditLog,
    settings: Settings,
    /// Day of the last clean-up.
    day: Option<Date>,
    /// Entries on screen; `None` = screen closed.
    open: Option<Vec<Entry>>,
    confirm: Confirm,
    /// Result of the last action on the screen.
    msg: Option<String>,
}

impl Logs {
    /// Opens the file and deletes the old days.
    pub fn open() -> Self {
        let path = catalog::default_path().map(|p| p.with_file_name("client.log"));
        let settings = path
            .as_deref()
            .map(|p| Settings::load(&p.with_file_name("client-log.json")))
            .unwrap_or_default();
        let mut logs = Logs {
            out: AuditLog::disabled(),
            path,
            settings,
            day: None,
            open: None,
            confirm: Confirm::None,
            msg: None,
        };
        logs.reopen();
        logs.tick();
        logs
    }

    /// Opens the file for writing, or stops writing when turned off.
    fn reopen(&mut self) {
        self.out = match (&self.path, self.settings.enabled) {
            (Some(p), true) => AuditLog::open(p).unwrap_or_else(|_| AuditLog::disabled()),
            _ => AuditLog::disabled(),
        };
    }

    fn save_settings(&mut self) {
        let Some(p) = &self.path else { return };
        let p = p.with_file_name("client-log.json");
        let saved = std::fs::write(&p, self.settings.to_json());
        if let Err(e) = saved {
            self.msg = Some(format!("could not save the log settings: {e}"));
        }
    }

    /// Deletes the old days when the date changes.
    fn tick(&mut self) {
        let today = Zoned::now().date();
        if self.day == Some(today) {
            return;
        }
        self.day = Some(today);
        self.prune(today);
    }

    fn prune(&self, today: Date) {
        let (Some(p), secs) = (&self.path, kept_secs(today, DAYS)) else {
            return;
        };
        // the writer is closed when the log is off: prune through a new handle
        let pruned = if self.settings.enabled {
            self.out.keep_last(secs)
        } else if p.exists() {
            match AuditLog::open(p) {
                Ok(l) => l.keep_last(secs),
                Err(e) => Err(std::io::Error::other(e.to_string())),
            }
        } else {
            Ok(())
        };
        if let Err(e) = pruned {
            tracing::warn!("activity log: {e}");
        }
    }

    /// Adds an event (nothing when the log is off).
    pub fn record(&self, event: &str, fields: &[(&str, &str)]) {
        self.out.record(event, fields);
    }

    /// Opens the screen with what is kept.
    pub fn show(&mut self) {
        self.tick();
        self.confirm = Confirm::None;
        self.msg = None;
        self.reload();
    }

    fn reload(&mut self) {
        let secs = kept_secs(Zoned::now().date(), DAYS);
        let entries = self
            .path
            .as_deref()
            .and_then(|p| audit::read_recent(p, secs).ok())
            .unwrap_or_default();
        self.open = Some(entries);
    }

    /// Turns recording on or off; the change itself is recorded.
    fn set_enabled(&mut self, on: bool) {
        let state = if on { "on" } else { "off" };
        if !on {
            self.record("activity_log", &[("recording", state)]);
        }
        self.settings.enabled = on;
        self.reopen();
        if on {
            self.record("activity_log", &[("recording", state)]);
        }
        self.save_settings();
    }

    /// Erases everything kept on this device.
    fn clear(&mut self) {
        let Some(p) = &self.path else { return };
        // the open handle only appends, so it keeps working
        self.msg = Some(match std::fs::write(p, b"") {
            Ok(()) => "Activity log cleared".into(),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => "Activity log cleared".into(),
            Err(e) => format!("could not clear the activity log: {e}"),
        });
        self.record("activity_log", &[("cleared", "true")]);
    }

    /// Saves what is kept to the Downloads folder, as readable text (the
    /// same lines as the screen, newest first).
    fn export(&mut self) {
        let to = PathBuf::from(catalog::download_path("openvnc-activity-log.txt"));
        let secs = kept_secs(Zoned::now().date(), DAYS);
        let entries = self
            .path
            .as_deref()
            .and_then(|p| audit::read_recent(p, secs).ok())
            .unwrap_or_default();
        if let Some(dir) = to.parent() {
            let _ = std::fs::create_dir_all(dir);
        }
        let copied = std::fs::write(&to, logview::text(&entries));
        self.msg = Some(match copied {
            Ok(()) => format!("Saved to {}", to.display()),
            Err(e) => format!("could not export to {}: {e}", to.display()),
        });
    }
}

impl App {
    /// Called every frame; also wakes an idle window to notice midnight.
    pub(crate) fn log_tick(&mut self, ctx: &egui::Context) {
        self.logs.tick();
        ctx.request_repaint_after(Duration::from_secs(60));
    }

    /// Log screen; returns false when it is closed.
    pub(crate) fn log_screen(&mut self, ctx: &egui::Context) -> bool {
        if self.logs.open.is_none() {
            return false;
        }
        let mut close = false;
        egui::CentralPanel::default().show(ctx, |ui| {
            ui.horizontal(|ui| {
                ui.heading("Activity log");
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    close = super::theme::close_button(ui, "Back to the connection screen");
                });
            });
            settings_ui(ui, &mut self.logs);
            ui.separator();
            let logs = &self.logs;
            ui.label(egui::RichText::new(format!("Last {DAYS} days, on this device")).weak());
            if let Some(entries) = &logs.open {
                logview::show(ui, entries);
            }
        });
        if close {
            self.logs.open = None;
        }
        true
    }
}

/// Recording, export and clear.
fn settings_ui(ui: &mut egui::Ui, logs: &mut Logs) {
    let mut enabled = logs.settings.enabled;
    if ui
        .checkbox(&mut enabled, "Record activity on this device")
        .changed()
    {
        logs.set_enabled(enabled);
        logs.reload();
    }
    ui.horizontal_wrapped(|ui| {
        if ui.button("Export").clicked() {
            logs.export();
        }
        match logs.confirm {
            Confirm::None => {
                if ui.button("Clear").clicked() {
                    logs.confirm = Confirm::Clear;
                }
            }
            Confirm::Clear => {
                ui.label("Erase the whole log of this device?");
                if ui.button("Erase").clicked() {
                    logs.confirm = Confirm::None;
                    logs.clear();
                    logs.reload();
                }
                if ui.button("Cancel").clicked() {
                    logs.confirm = Confirm::None;
                }
            }
        }
    });
    if let Some(m) = &logs.msg {
        ui.label(egui::RichText::new(m).weak());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeps_a_week_counted_from_midnight() {
        let secs = kept_secs(Zoned::now().date(), DAYS);
        assert!((6 * 24 * 3600 - 3600..=7 * 24 * 3600 + 3600).contains(&secs));
        let dir = std::env::temp_dir().join(format!("openvnc-logset-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("client-log.json");
        std::fs::write(&p, br#"{"enabled":false,"days":2}"#).unwrap();
        assert_eq!(Settings::load(&p), Settings { enabled: false });
        assert_eq!(Settings::load(&dir.join("missing")), Settings::default());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
