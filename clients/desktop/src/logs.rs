//! The client's own activity log: connections, disconnections and company
//! sign-in, on this device only. Today and yesterday are kept: at 00:00
//! (local time), or when the app opens, older days are deleted. Never
//! passwords, tokens or screen content.

use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use chrono::{Local, NaiveDate, NaiveTime};

use eframe::egui;
use openvnc_security::audit::{self, AuditLog, Entry};

use super::catalog;
use super::logview;
use super::App;

/// Seconds since yesterday 00:00, local time.
fn kept_secs(today: NaiveDate) -> u64 {
    let start = today
        .pred_opt()
        .and_then(|d| {
            d.and_time(NaiveTime::MIN)
                .and_local_timezone(Local)
                .earliest()
        })
        .map_or(0, |t| u64::try_from(t.timestamp()).unwrap_or(0));
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    match start {
        // a local midnight skipped by a clock change: keep two full days
        0 => 48 * 3600,
        s => now.saturating_sub(s),
    }
}

/// Log file and screen state.
pub(crate) struct Logs {
    path: Option<PathBuf>,
    out: AuditLog,
    /// Day of the last clean-up.
    day: Option<NaiveDate>,
    /// Entries on screen; `None` = screen closed.
    open: Option<Vec<Entry>>,
}

impl Logs {
    /// Opens the file and deletes the old days.
    pub fn open() -> Self {
        let path = catalog::default_path().map(|p| p.with_file_name("client.log"));
        let out = path
            .as_deref()
            .and_then(|p| AuditLog::open(p).ok())
            .unwrap_or_else(AuditLog::disabled);
        let mut logs = Logs {
            path,
            out,
            day: None,
            open: None,
        };
        logs.tick();
        logs
    }

    /// Deletes the old days when the date changes.
    fn tick(&mut self) {
        let today = Local::now().date_naive();
        if self.day == Some(today) {
            return;
        }
        self.day = Some(today);
        if let Err(e) = self.out.keep_last(kept_secs(today)) {
            tracing::warn!("activity log: {e}");
        }
    }

    /// Adds an event.
    pub fn record(&self, event: &str, fields: &[(&str, &str)]) {
        self.out.record(event, fields);
    }

    /// Opens the screen with what is kept.
    pub fn show(&mut self) {
        self.tick();
        let secs = kept_secs(Local::now().date_naive());
        let entries = self
            .path
            .as_deref()
            .and_then(|p| audit::read_recent(p, secs).ok())
            .unwrap_or_default();
        self.open = Some(entries);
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
        let Some(entries) = &self.logs.open else {
            return false;
        };
        let mut close = false;
        egui::CentralPanel::default().show(ctx, |ui| {
            ui.horizontal(|ui| {
                ui.heading("Activity log");
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    close = ui.button("Close").clicked();
                });
            });
            ui.label(egui::RichText::new("Today and yesterday, on this device").weak());
            logview::show(ui, entries);
        });
        if close {
            self.logs.open = None;
        }
        true
    }
}
