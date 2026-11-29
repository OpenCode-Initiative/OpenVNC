//! List of log entries, shared by the client and OpenVNC Config.

use eframe::egui;
use openvnc_security::audit::Entry;

/// `YYYY-MM-DD HH:MM:SS`, local time, of a UNIX time.
fn local(ts: u64) -> String {
    i64::try_from(ts)
        .ok()
        .and_then(|t| jiff::Timestamp::from_second(t).ok())
        .map_or_else(
            || ts.to_string(),
            |t| {
                t.to_zoned(jiff::tz::TimeZone::system())
                    .strftime("%Y-%m-%d %H:%M:%S")
                    .to_string()
            },
        )
}

/// One line of text per entry.
fn line(e: &Entry) -> String {
    let mut s = format!("{}  {}", local(e.ts), e.event.replace('_', " "));
    for (k, v) in &e.fields {
        if !v.is_empty() {
            s.push_str(&format!("  {k}={v}"));
        }
    }
    s
}

/// Entries, newest first, with a button to copy them all.
pub fn show(ui: &mut egui::Ui, entries: &[Entry]) {
    if entries.is_empty() {
        ui.label(egui::RichText::new("No events in this period").weak());
        return;
    }
    ui.horizontal(|ui| {
        ui.label(egui::RichText::new(format!("{} events", entries.len())).weak());
        if ui.button("Copy").clicked() {
            let text: Vec<String> = entries.iter().map(line).collect();
            ui.ctx().copy_text(text.join("\n"));
        }
    });
    egui::ScrollArea::vertical()
        .id_salt("log_lines")
        .auto_shrink(false)
        .show(ui, |ui| {
            for e in entries {
                ui.add(egui::Label::new(egui::RichText::new(line(e)).small()).wrap());
                ui.separator();
            }
        });
}
