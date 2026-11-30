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

/// What an event means, in words; `None` = shown by its name.
fn meaning(e: &Entry) -> Option<&'static str> {
    let field = |k: &str| {
        e.fields
            .iter()
            .find(|(n, _)| n == k)
            .map(|(_, v)| v.as_str())
    };
    Some(match (e.event.as_str(), field("reason"), field("by")) {
        ("connect", ..) => "Connection attempt",
        ("auth_failed", ..) => "FAILED: wrong password or credentials",
        ("lockout", ..) => "BLOCKED: too many wrong passwords from this address",
        ("rejected", Some("lockout"), _) => "REFUSED: address blocked after wrong passwords",
        ("rejected", Some("local_user"), _) => "REFUSED at this computer (No, or no answer)",
        ("rejected", Some("nobody_to_approve"), _) => {
            "REFUSED: nobody signed in to approve a connection without password"
        }
        ("rejected", Some("max_per_ip"), _) => "REFUSED: too many connections from this address",
        ("rejected", Some("max_clients"), _) => "REFUSED: too many connections",
        ("rejected", ..) => "REFUSED",
        ("approved", _, Some("session_ticket")) => "Second channel of an allowed session",
        ("approved", ..) => "ALLOWED at this computer",
        ("session", ..) => "Session started",
        ("disconnect", ..) => "Disconnected",
        ("protocol_error", ..) => "FAILED: connection error",
        _ => return None,
    })
}

/// One line of text per entry.
fn line(e: &Entry) -> String {
    let what = meaning(e).map_or_else(|| e.event.replace('_', " "), str::to_string);
    let mut s = format!("{}  {what}", local(e.ts));
    for (k, v) in &e.fields {
        if !v.is_empty() {
            s.push_str(&format!("  {k}={v}"));
        }
    }
    s
}

/// The entries as plain text, one per line, as shown on screen.
pub fn text(entries: &[Entry]) -> String {
    let mut out: Vec<String> = entries.iter().map(line).collect();
    out.push(String::new());
    out.join("\n")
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
            ui.ctx().copy_text(text(entries));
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
