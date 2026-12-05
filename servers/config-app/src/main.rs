//! OpenVNC Config: first run wizard and server settings screen. Edits
//! `%ProgramData%\OpenVNC\openvnc.toml`, adjusts the firewall and the
//! Windows service and restarts the server. Must run elevated.
//!
//! `openvnc-config --stop` asks for the admin password (if any) and
//! stops the server; it is what the tray calls on "Exit".

#![cfg_attr(windows, windows_subsystem = "windows")]

#[path = "../../../clients/desktop/src/logview.rs"]
mod logview;
#[path = "../../../clients/desktop/src/theme.rs"]
#[allow(dead_code)]
mod theme;

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc;

use anyhow::Context as _;
use eframe::egui;
use openvnc_security::passhash;

/// Scheduled task of previous versions, removed when the service is created.
const LEGACY_TASK: &str = "OpenVNC Server";
/// Service created by setup.ps1 (and recreated here if it is missing).
const SERVICE: &str = "OpenVNCServer";
const RULE: &str = "OpenVNC Server";

fn data_dir() -> PathBuf {
    std::env::var_os("ProgramData")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"))
        .join("OpenVNC")
}

fn config_path() -> PathBuf {
    data_dir().join("openvnc.toml")
}

fn server_exe() -> PathBuf {
    std::env::current_exe()
        .map(|e| e.with_file_name("openvnc-host.exe"))
        .unwrap_or_else(|_| PathBuf::from("openvnc-host.exe"))
}

/// Command without a console window.
fn cmd(program: impl AsRef<std::ffi::OsStr>) -> Command {
    #[allow(unused_mut)]
    let mut c = Command::new(program);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        c.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }
    c
}

/// Meaning of the Windows error codes that sc.exe returns as its exit code.
fn service_error(code: i32) -> &'static str {
    match code {
        2 | 3 => "the service executable was not found",
        5 => "access denied (run as administrator)",
        1053 => "the service did not respond to the start request in time",
        1056 => "the service is already running",
        1058 => "the service is disabled",
        1060 => "the service is not installed",
        1062 => "the service is not running",
        1069 => "the service could not log on",
        1072 => "the service is marked for deletion (restart Windows)",
        _ => "the service manager rejected the request",
    }
}

/// Error text of a failed command. Windows tools print localized text in the
/// OEM code page, so only the output of our own server is shown.
fn command_error(program: &str, code: Option<i32>, output: &[u8]) -> String {
    let code_text = code.map_or_else(|| "unknown".into(), |c| c.to_string());
    match (program, code) {
        ("openvnc-host", _) if !output.trim_ascii().is_empty() => {
            String::from_utf8_lossy(output).trim().to_string()
        }
        ("sc", Some(c)) => format!("Windows error {c}: {}", service_error(c)),
        _ => format!("{program} failed with exit code {code_text}"),
    }
}

/// Runs and returns stdout; on failure, an error in English.
fn run(c: &mut Command, stdin: Option<&str>) -> anyhow::Result<String> {
    use std::io::Write as _;
    let mut child = c
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    if let Some(s) = stdin {
        if let Some(mut i) = child.stdin.take() {
            writeln!(i, "{s}")?;
        }
    } else {
        drop(child.stdin.take());
    }
    let out = child.wait_with_output()?;
    if !out.status.success() {
        let program = Path::new(c.get_program())
            .file_stem()
            .map(|s| s.to_string_lossy().to_ascii_lowercase())
            .unwrap_or_default();
        anyhow::bail!(
            "{}",
            command_error(&program, out.status.code(), &out.stderr)
        );
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

fn server(args: &[&str], stdin: Option<&str>) -> anyhow::Result<String> {
    let cfg = config_path();
    let mut c = cmd(server_exe());
    c.arg("--config").arg(&cfg).args(args);
    run(&mut c, stdin)
}

fn powershell(script: &str) -> anyhow::Result<String> {
    run(
        cmd("powershell.exe").args(["-NoProfile", "-NonInteractive", "-Command", script]),
        None,
    )
}

/// Reopens this program elevated (UAC) if the data folder is not readable.
fn ensure_elevated() -> bool {
    let p = config_path();
    match std::fs::File::open(&p) {
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {}
        _ => return true,
    }
    let exe = std::env::current_exe().unwrap_or_default();
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut script = format!("Start-Process -FilePath '{}' -Verb RunAs", exe.display());
    if !args.is_empty() {
        script.push_str(&format!(" -ArgumentList '{}'", args.join(" ")));
    }
    let _ = powershell(&script);
    false
}

/// Marks the copy reopened through UAC (prevents endless reopening).
const ELEVATED_ARG: &str = "--elevated";

/// Does this process run with an elevated administrator token?
fn is_elevated() -> bool {
    powershell(
        "([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent())\
         .IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)",
    )
    .is_ok_and(|o| o.eq_ignore_ascii_case("true"))
}

/// `--stop` without elevation: reopens elevated (UAC); the elevated copy
/// checks the password and stops the service. Errors if UAC is declined or
/// fails, so the screen warns instead of doing nothing.
fn relaunch_elevated(args: &[&str]) -> anyhow::Result<()> {
    let exe = std::env::current_exe()?;
    let list = args
        .iter()
        .chain([&ELEVATED_ARG])
        .map(|a| format!("'{}'", a.replace('\'', "''")))
        .collect::<Vec<_>>()
        .join(",");
    let script = format!(
        "$ErrorActionPreference='Stop'; Start-Process -FilePath '{}' -Verb RunAs -ArgumentList {list}",
        exe.display().to_string().replace('\'', "''")
    );
    powershell(&script).map(|_| ())
}

/// Does the OpenVNCServer service exist?
fn has_service() -> bool {
    run(cmd("sc.exe").args(["query", SERVICE]), None).is_ok()
}

/// Command line the service manager runs.
fn service_command(server: &Path, config: &Path) -> String {
    format!(
        "\"{}\" service --config \"{}\"",
        server.display(),
        config.display()
    )
}

/// Creates the service if the installer could not, with the same settings
/// as setup.ps1.
fn ensure_service() -> anyhow::Result<()> {
    if has_service() {
        return Ok(());
    }
    let bin = service_command(&server_exe(), &config_path());
    run(
        cmd("sc.exe")
            .args(["create", SERVICE, "binPath=", &bin])
            .args(["start=", "auto", "DisplayName=", "OpenVNC Server"]),
        None,
    )
    .with_context(|| format!("could not create the {SERVICE} service"))?;
    run(
        cmd("sc.exe").args([
            "description",
            SERVICE,
            "OpenVNC remote access: screen, keyboard and mouse of this machine.",
        ]),
        None,
    )?;
    run(
        cmd("sc.exe")
            .args(["failure", SERVICE, "reset=", "86400"])
            .args(["actions=", "restart/5000/restart/30000/restart/60000"]),
        None,
    )?;
    // lets the service generate Ctrl+Alt+Del (SendSAS): 1 = services
    run(
        cmd("reg.exe")
            .args([
                "add",
                r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System",
            ])
            .args(["/v", "SoftwareSASGeneration", "/t", "REG_DWORD"])
            .args(["/d", "1", "/f"]),
        None,
    )?;
    // a leftover task would start a second server; no task is not an error
    let _ = run(
        cmd("schtasks.exe").args(["/Delete", "/TN", LEGACY_TASK, "/F"]),
        None,
    );
    Ok(())
}

/// Stops the server; a clear error (for example without administrator)
/// instead of pretending it stopped.
fn stop_server() -> anyhow::Result<()> {
    if has_service() {
        if let Err(e) = run(cmd("sc.exe").args(["stop", SERVICE]), None) {
            // 1062: the service was already stopped
            let m = e.to_string();
            let out = run(cmd("sc.exe").args(["query", SERVICE]), None).unwrap_or_default();
            if !out.contains("STOPPED") && !m.contains("1062") {
                anyhow::bail!("could not stop the {SERVICE} service (requires administrator): {m}");
            }
        }
        std::thread::sleep(std::time::Duration::from_secs(2));
    }
    // leftover from an old install or a hung process; no process is not an error
    let _ = run(
        cmd("taskkill.exe").args(["/F", "/IM", "openvnc-host.exe"]),
        None,
    );
    Ok(())
}

fn restart_server() -> anyhow::Result<()> {
    ensure_service()?;
    stop_server()?;
    // turned off in the wizard: the service stays stopped until the next change
    if autostart_enabled() != Some(false) {
        run(cmd("sc.exe").args(["start", SERVICE]), None).with_context(|| {
            format!(
                "could not start the {SERVICE} service (details in {} and in the \
                 Windows Event Viewer, System log)",
                data_dir().join("logs").join("service.log").display()
            )
        })?;
    }
    Ok(())
}

/// Firewall rules and service, after the config is written.
fn start_service(port: u16, lan_only: bool, autostart: bool) -> anyhow::Result<()> {
    firewall(port, lan_only)
        .with_context(|| format!("could not update the Windows Firewall rules for port {port}"))?;
    ensure_service()?;
    let start = if autostart { "auto" } else { "demand" };
    run(
        cmd("sc.exe").args(["config", SERVICE, "start=", start]),
        None,
    )
    .with_context(|| format!("could not change the start mode of the {SERVICE} service"))?;
    restart_server()
}

/// What to report when the background task ends.
#[derive(Clone, Copy)]
enum After {
    PasswordSaved(Page),
    Applied,
    Restarted,
}

/// Slow service work running off the UI thread.
struct Task {
    after: After,
    label: &'static str,
    result: mpsc::Receiver<Result<(), String>>,
}

/// Wizard steps (and tabs of the settings screen).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Page {
    Intro,
    Password,
    Admin,
    Access,
    Files,
    Pair,
    Summary,
}

const PAGES: [Page; 7] = [
    Page::Intro,
    Page::Password,
    Page::Admin,
    Page::Access,
    Page::Files,
    Page::Pair,
    Page::Summary,
];

impl Page {
    fn title(self) -> &'static str {
        match self {
            Page::Intro => "Introduction",
            Page::Password => "Remote access password",
            Page::Admin => "Admin password",
            Page::Access => "Remote access",
            Page::Files => "Files",
            Page::Pair => "Pair device",
            Page::Summary => "Summary",
        }
    }

    /// Explanation of the (?) next to the step title.
    fn help(self) -> &'static str {
        match self {
            Page::Intro => "Overview of the wizard and of how the settings work.",
            Page::Password => {
                "The password the other person types in OpenVNC Client to access this \
                 computer. It is stored only as a hash (Argon2): not even this program \
                 can show it later. If you forget it, just set a new one here."
            }
            Page::Admin => {
                "Local password, for whoever uses THIS computer. Without it, any user \
                 here can open these settings or stop the server from the tray. \
                 It is not used for remote access; use one different from the remote password."
            }
            Page::Access => {
                "How and from where connections are accepted. Hover over each (?) \
                 to see what the option changes."
            }
            Page::Files => {
                "File transfer between the client and this computer. Every \
                 file, in either direction, must be accepted by whoever receives it."
            }
            Page::Pair => {
                "Pair and register a specific device (e.g. the support laptop) \
                 with its own credential: a user and a token generated here. That \
                 device signs in with them instead of the remote access password.\n\n\
                 Benefit: if the device is lost or should no longer have access, you \
                 revoke only that one, without changing everyone's password.\n\n\
                 How to use: type a name, click Pair and, in OpenVNC Client on \
                 that device, enter the user in the User field and the token in the \
                 Password field. Entirely optional: you can skip this step."
            }
            Page::Summary => {
                "Check everything before finishing. The fingerprint identifies this \
                 server: on the first connection the client shows the same code. If it \
                 differs, someone may be intercepting the connection."
            }
        }
    }
}

/// (?) marker with an explanation on hover.
fn tip(ui: &mut egui::Ui, text: &str) {
    let r = ui
        .add(
            egui::Button::new(egui::RichText::new("?").strong().size(13.0))
                .corner_radius(10.0)
                .min_size(egui::vec2(22.0, 22.0)),
        )
        .on_hover_cursor(egui::CursorIcon::Help);
    let id = r.id.with("tip");
    if r.clicked() {
        ui.memory_mut(|m| m.toggle_popup(id));
    }
    let open = ui.memory(|m| m.is_popup_open(id));
    let r = if open { r } else { r.on_hover_text(text) };
    #[allow(deprecated)]
    egui::popup_below_widget(
        ui,
        id,
        &r,
        egui::PopupCloseBehavior::CloseOnClickOutside,
        |ui| {
            ui.set_max_width(380.0);
            ui.label(text);
        },
    );
}

/// Option followed by the (?) on the same line.
fn with_tip<R>(ui: &mut egui::Ui, text: &str, f: impl FnOnce(&mut egui::Ui) -> R) -> R {
    ui.horizontal(|ui| {
        let r = f(ui);
        tip(ui, text);
        r
    })
    .inner
}

struct App {
    table: toml::Table,
    wizard: bool,
    page: Page,
    /// Protected settings screen: admin password not yet checked.
    locked: bool,
    unlock: String,
    // remote password
    pw: String,
    pw2: String,
    show_pw: bool,
    generated: bool,
    legacy: bool,
    // administration
    admin: String,
    admin2: String,
    // access
    port: String,
    control: bool,
    tls: bool,
    lan_only: bool,
    ask: bool,
    autostart: bool,
    /// "client", "prefer-optimized" or "force-optimized".
    quality: String,
    /// Share the computer's sound.
    audio: bool,
    /// Game mode (beta), as saved.
    game_mode: bool,
    /// The warning before turning game mode on is open.
    confirm_game: bool,
    /// The "Game mode" screen of the side menu is open.
    game_page: bool,
    // files
    f_recv: bool,
    /// Open the receive folder when files arrive.
    f_open: bool,
    f_send: bool,
    f_dir: String,
    /// Explorer scope: "home", "folders" or "all".
    f_access: String,
    /// Folders the explorer may see (scope "folders").
    f_roots: Vec<String>,
    /// Folder being typed before "Add".
    f_new_root: String,
    /// Name shown to clients; empty = the Windows computer name.
    computer_name: String,
    f_max: String,
    idle_min: u32,
    /// Networks allowed to connect (CIDR, comma separated). Empty = all.
    nets: String,
    // pairing
    pair_name: String,
    pair_out: Option<String>,
    fingerprint: Option<String>,
    msg: Option<(bool, String)>,
    /// Confirmation shown next to the Save button of a password step.
    saved: Option<(Page, &'static str)>,
    done: bool,
    /// Service work in progress; the screen is disabled meanwhile.
    task: Option<Task>,
    /// Log screen, when open.
    logs: Option<Logs>,
}

/// The Windows computer name, used by the server when no name is set.
fn default_name() -> String {
    std::env::var("COMPUTERNAME").unwrap_or_else(|_| "this computer".into())
}

fn get_bool(t: &toml::Table, k: &str, d: bool) -> bool {
    t.get(k).and_then(|v| v.as_bool()).unwrap_or(d)
}

fn get_str(t: &toml::Table, k: &str) -> Option<String> {
    t.get(k).and_then(|v| v.as_str()).map(str::to_string)
}

/// Explorer folders: `files_roots` plus the legacy `files_root`.
fn load_roots(t: &toml::Table) -> Vec<String> {
    let mut v: Vec<String> = get_str(t, "files_root").into_iter().collect();
    for r in t
        .get("files_roots")
        .and_then(|v| v.as_array())
        .into_iter()
        .flatten()
        .filter_map(|x| x.as_str())
    {
        if !v.iter().any(|y| y == r) {
            v.push(r.to_string());
        }
    }
    v
}

impl App {
    fn load() -> anyhow::Result<Self> {
        let text = std::fs::read_to_string(config_path()).unwrap_or_default();
        let table: toml::Table = text.parse()?;
        let wizard = !get_bool(&table, "setup_done", false);
        let port = get_str(&table, "listen")
            .and_then(|l| l.rsplit_once(':').map(|(_, p)| p.to_string()))
            .unwrap_or_else(|| "5900".into());
        let locked = !wizard && table.contains_key("admin_password_hash");
        let autostart = autostart_enabled().unwrap_or(true);
        Ok(App {
            wizard,
            page: Page::Intro,
            locked,
            unlock: String::new(),
            pw: String::new(),
            pw2: String::new(),
            show_pw: false,
            generated: false,
            legacy: table.contains_key("password_protected"),
            admin: String::new(),
            admin2: String::new(),
            port,
            control: !get_bool(&table, "view_only", false),
            tls: get_bool(&table, "require_tls", true),
            lan_only: get_bool(&table, "lan_only", true),
            ask: get_bool(&table, "allow_attended", true),
            autostart,
            quality: get_str(&table, "quality").unwrap_or_else(|| "client".into()),
            audio: get_bool(&table, "audio", false),
            game_mode: get_bool(&table, "game_mode", false),
            confirm_game: false,
            game_page: false,
            f_recv: get_bool(&table, "files_receive", true),
            f_open: get_bool(&table, "open_received_folder", true),
            f_send: get_bool(&table, "files_send", true),
            f_dir: get_str(&table, "files_dir").unwrap_or_default(),
            f_roots: load_roots(&table),
            f_access: get_str(&table, "files_access").unwrap_or_else(|| {
                if load_roots(&table).is_empty() {
                    "home".into()
                } else {
                    "folders".into()
                }
            }),
            f_new_root: String::new(),
            computer_name: get_str(&table, "name").unwrap_or_default(),
            f_max: table
                .get("files_max_mb")
                .and_then(|v| v.as_integer())
                .unwrap_or(4096)
                .to_string(),
            idle_min: (table
                .get("idle_timeout_secs")
                .and_then(|v| v.as_integer())
                .unwrap_or(60)
                .clamp(60, 3600)
                / 60) as u32,
            nets: table
                .get("allowed_networks")
                .and_then(|v| v.as_array())
                .map(|a| {
                    a.iter()
                        .filter_map(|x| x.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                })
                .unwrap_or_default(),
            pair_name: String::new(),
            pair_out: None,
            fingerprint: None,
            msg: None,
            saved: None,
            done: false,
            task: None,
            logs: None,
            table,
        })
    }

    fn has_remote_password(&self) -> bool {
        ["password", "password_hash", "password_protected"]
            .iter()
            .any(|k| self.table.contains_key(*k))
    }

    /// Validates the current step; `Err` with the message for the user.
    fn check(&self, page: Page) -> Result<(), String> {
        match page {
            Page::Password => {
                if self.pw.is_empty() {
                    if self.has_remote_password() || !self.wizard {
                        return Ok(());
                    }
                    return Err("set the remote access password".into());
                }
                if self.pw != self.pw2 {
                    return Err("the passwords do not match".into());
                }
                if self.pw.chars().count() < 5 {
                    return Err("password too short: use at least 5 characters".into());
                }
                Ok(())
            }
            Page::Admin => {
                if self.admin != self.admin2 {
                    return Err("the admin passwords do not match".into());
                }
                // the remote password may already be saved and the field empty
                let same_as_saved = self.pw.is_empty()
                    && get_str(&self.table, "password_hash")
                        .is_some_and(|h| passhash::verify(self.admin.as_bytes(), &h));
                if !self.admin.is_empty() && (self.admin == self.pw || same_as_saved) {
                    return Err("use an admin password different from the remote one".into());
                }
                Ok(())
            }
            Page::Access => match self.port.trim().parse::<u16>() {
                Ok(p) if p > 0 && p < u16::MAX => {
                    if let Some(bad) = net_list(&self.nets).into_iter().find(|n| !valid_cidr(n)) {
                        return Err(format!("invalid network: {bad} (e.g. 10.2.0.0/24)"));
                    }
                    if !self.tls && !self.legacy {
                        return Err("no TLS only works with legacy VNC compatibility".into());
                    }
                    Ok(())
                }
                _ => Err("invalid port".into()),
            },
            Page::Files => match self.f_max.trim().parse::<u64>() {
                Ok(n) if n > 0 => {
                    if self.f_access == "folders" && self.f_roots.is_empty() {
                        return Err("add at least one shared folder".into());
                    }
                    Ok(())
                }
                _ => Err("invalid maximum size".into()),
            },
            Page::Intro | Page::Pair | Page::Summary => Ok(()),
        }
    }

    fn port(&self) -> u16 {
        self.port.trim().parse().unwrap_or(5900)
    }

    /// Replaces the stored remote password with the typed one.
    fn set_password(&mut self) -> anyhow::Result<()> {
        // computed first: on failure the previous password is kept
        let (key, value) = if self.legacy {
            (
                "password_protected",
                server(&["protect-password"], Some(&self.pw))?,
            )
        } else {
            (
                "password_hash",
                passhash::hash(&self.pw).map_err(anyhow::Error::msg)?,
            )
        };
        for k in [
            "password",
            "password_env",
            "password_hash",
            "password_protected",
        ] {
            self.table.remove(k);
        }
        self.table.insert(key.into(), value.into());
        Ok(())
    }

    fn set_admin_password(&mut self) -> anyhow::Result<()> {
        let h = passhash::hash(&self.admin).map_err(anyhow::Error::msg)?;
        self.table.insert("admin_password_hash".into(), h.into());
        Ok(())
    }

    fn write_config(&self) -> anyhow::Result<()> {
        let text = format!(
            "# OpenVNC Server. Generated by OpenVNC Config.\n{}",
            toml::to_string(&self.table)?
        );
        std::fs::write(config_path(), text)
            .with_context(|| format!("could not write {}", config_path().display()))
    }

    /// Save button of the password steps: stores only that password, without
    /// waiting for the last step. Returns `true` if the server must restart.
    fn save_password(&mut self, page: Page) -> anyhow::Result<bool> {
        self.check(page).map_err(anyhow::Error::msg)?;
        if page == Page::Admin {
            self.set_admin_password()?;
            self.write_config()?;
            return Ok(false);
        }
        self.set_password()?;
        self.write_config()?;
        Ok(!self.wizard)
    }

    /// Writes the config. The firewall and service part is `start_service`.
    fn apply(&mut self) -> anyhow::Result<()> {
        for p in PAGES {
            self.check(p).map_err(anyhow::Error::msg)?;
        }
        if !self.pw.is_empty() {
            self.set_password()?;
        } else if !self.legacy && self.table.contains_key("password_protected") {
            anyhow::bail!("to turn off compatibility, type the password again");
        }
        if !self.admin.is_empty() {
            self.set_admin_password()?;
        }
        let port = self.port();
        let t = &mut self.table;
        t.insert("listen".into(), format!("0.0.0.0:{port}").into());
        t.insert(
            "native_listen".into(),
            format!("0.0.0.0:{}", port + 1).into(),
        );
        t.insert("view_only".into(), (!self.control).into());
        t.insert("require_tls".into(), self.tls.into());
        t.insert("tls".into(), self.tls.into());
        t.insert("pairing".into(), self.tls.into());
        t.insert("lan_only".into(), self.lan_only.into());
        t.insert("quality".into(), self.quality.clone().into());
        t.insert("audio".into(), self.audio.into());
        t.remove("ask_before_accept");
        t.insert("allow_attended".into(), self.ask.into());
        t.insert("files_receive".into(), self.f_recv.into());
        t.insert("open_received_folder".into(), self.f_open.into());
        t.insert("files_send".into(), self.f_send.into());
        let name: String = self
            .computer_name
            .trim()
            .chars()
            .filter(|c| !c.is_control())
            .take(64)
            .collect();
        // empty: the Windows name, as the installer sets it
        let name = if name.is_empty() {
            default_name()
        } else {
            name
        };
        t.insert("name".into(), name.into());
        if self.f_dir.trim().is_empty() {
            t.remove("files_dir");
        } else {
            t.insert("files_dir".into(), self.f_dir.trim().to_string().into());
        }
        // files_root is merged into files_roots
        t.remove("files_root");
        t.insert("files_access".into(), self.f_access.clone().into());
        if self.f_roots.is_empty() {
            t.remove("files_roots");
        } else {
            let list: Vec<toml::Value> = self.f_roots.iter().map(|r| r.clone().into()).collect();
            t.insert("files_roots".into(), toml::Value::Array(list));
        }
        let max: i64 = self.f_max.trim().parse().unwrap_or(4096);
        t.insert("files_max_mb".into(), max.into());
        t.insert(
            "idle_timeout_secs".into(),
            (i64::from(self.idle_min.clamp(1, 60)) * 60).into(),
        );
        let nets = net_list(&self.nets);
        if nets.is_empty() {
            t.remove("allowed_networks");
        } else {
            t.insert(
                "allowed_networks".into(),
                toml::Value::Array(nets.into_iter().map(Into::into).collect()),
            );
        }
        t.insert("capture".into(), "native".into());
        t.insert("setup_done".into(), true.into());
        if !t.contains_key("state_dir") {
            t.insert(
                "state_dir".into(),
                data_dir()
                    .join("state")
                    .to_string_lossy()
                    .into_owned()
                    .into(),
            );
        }
        self.write_config()
    }

    /// Runs `work` in a thread; `finish` reports the result.
    fn spawn_task(
        &mut self,
        ctx: &egui::Context,
        after: After,
        label: &'static str,
        work: impl FnOnce() -> anyhow::Result<()> + Send + 'static,
    ) {
        let (tx, result) = mpsc::channel();
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let _ = tx.send(work().map_err(|e| format!("{e:#}")));
            ctx.request_repaint();
        });
        self.task = Some(Task {
            after,
            label,
            result,
        });
    }

    fn poll_task(&mut self) {
        let Some(task) = &self.task else { return };
        let result = match task.result.try_recv() {
            Ok(r) => r,
            Err(mpsc::TryRecvError::Empty) => return,
            Err(mpsc::TryRecvError::Disconnected) => {
                Err("the operation stopped unexpectedly".into())
            }
        };
        let after = task.after;
        self.task = None;
        self.finish(after, result);
    }

    fn finish(&mut self, after: After, result: Result<(), String>) {
        match (after, result) {
            (After::PasswordSaved(page), Ok(())) => {
                self.saved = Some((page, "Password saved and server restarted."));
            }
            (After::PasswordSaved(_), Err(e)) => {
                self.msg = Some((
                    false,
                    format!("Password saved, but the server did not restart: {e}"),
                ));
            }
            (After::Applied, Ok(())) => {
                self.pw.clear();
                self.pw2.clear();
                self.admin.clear();
                self.admin2.clear();
                if self.wizard {
                    self.wizard = false;
                    self.done = true;
                } else {
                    self.msg = Some((true, "Settings saved and server restarted.".into()));
                }
            }
            (After::Applied, Err(e)) => {
                self.msg = Some((
                    false,
                    format!("Settings saved, but the server could not be started: {e}"),
                ));
            }
            (After::Restarted, Ok(())) => {
                self.msg = Some((true, "Server restarted.".into()));
            }
            (After::Restarted, Err(e)) => {
                self.msg = Some((false, format!("The server did not restart: {e}")));
            }
        }
    }

    /// Saves game mode and restarts the server, which ends every connection.
    fn set_game_mode(&mut self, ctx: &egui::Context, on: bool) {
        self.msg = None;
        self.saved = None;
        self.table.insert("game_mode".into(), on.into());
        if let Err(e) = self.write_config() {
            self.msg = Some((false, format!("{e:#}")));
            return;
        }
        self.game_mode = on;
        self.spawn_task(
            ctx,
            After::Restarted,
            "Ending the connections and restarting the server...",
            restart_server,
        );
    }

    /// Switch of the game mode, with the warning before turning it on.
    fn game_ui(&mut self, ui: &mut egui::Ui) {
        ui.add_space(8.0);
        ui.separator();
        ui.label(egui::RichText::new("Game mode (beta)").strong());
        if self.wizard {
            ui.label("Available in the settings after this wizard.");
            return;
        }
        ui.label(if self.game_mode {
            "On: full quality, high frame rate and low delay for every session."
        } else {
            "Off. For playing: full quality, high frame rate and low delay."
        });
        let button = if self.game_mode {
            "Turn off game mode"
        } else {
            "Turn on game mode (beta)"
        };
        if ui.button(button).clicked() {
            self.confirm_game = true;
        }
        if !self.confirm_game {
            return;
        }
        let on = !self.game_mode;
        egui::Window::new(if on {
            "Turn on game mode (beta)?"
        } else {
            "Turn off game mode?"
        })
        .collapsible(false)
        .resizable(false)
        .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
        .show(ui.ctx(), |ui| {
            ui.set_max_width(360.0);
            if on {
                ui.label("Game mode is a BETA: expect problems.");
                ui.label("All connections open now will be ended.");
                ui.label(
                    "It uses much more network: full quality at up to 60 frames per second. \
                     Use it on a fast local network.",
                );
                ui.label("Some online games forbid simulated input and may ban the account.");
            } else {
                ui.label("All connections open now will be ended.");
            }
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                let yes = if on {
                    "I understand, turn it on"
                } else {
                    "Turn it off"
                };
                if ui.button(yes).clicked() {
                    self.confirm_game = false;
                    self.set_game_mode(ui.ctx(), on);
                }
                if ui.button("Cancel").clicked() {
                    self.confirm_game = false;
                }
            });
        });
    }

    /// "Finish" and "Save and restart the server".
    fn apply_and_restart(&mut self, ctx: &egui::Context) {
        self.msg = None;
        self.saved = None;
        if let Err(e) = self.apply() {
            self.msg = Some((false, format!("{e:#}")));
            return;
        }
        let (port, lan_only, autostart) = (self.port(), self.lan_only, self.autostart);
        self.spawn_task(
            ctx,
            After::Applied,
            "Configuring the firewall and restarting the server...",
            move || start_service(port, lan_only, autostart),
        );
    }

    /// Save button and visible confirmation of a password step.
    fn save_row(&mut self, ui: &mut egui::Ui, label: &str, filled: bool) {
        ui.add_space(4.0);
        ui.horizontal_wrapped(|ui| {
            if ui.add_enabled(filled, egui::Button::new(label)).clicked() {
                self.msg = None;
                self.saved = None;
                let page = self.page;
                match self.save_password(page) {
                    Ok(true) => self.spawn_task(
                        ui.ctx(),
                        After::PasswordSaved(page),
                        "Password saved. Restarting the server...",
                        restart_server,
                    ),
                    Ok(false) if page == Page::Admin => {
                        self.saved = Some((page, "Admin password saved."));
                    }
                    Ok(false) => self.saved = Some((page, "Password saved.")),
                    Err(e) => self.msg = Some((false, format!("{e:#}"))),
                }
            }
            if let Some((page, text)) = self.saved {
                if page == self.page {
                    ui.label(
                        egui::RichText::new(format!("\u{2714} {text}"))
                            .strong()
                            .color(egui::Color32::from_rgb(80, 170, 90)),
                    );
                }
            }
        });
    }
}

fn autostart_enabled() -> Option<bool> {
    let out = run(cmd("sc.exe").args(["qc", SERVICE]), None).ok()?;
    Some(out.contains("AUTO_START"))
}

/// Inbound rules: RFB (TCP) and native (TCP, plus UDP for QUIC).
fn firewall(port: u16, lan_only: bool) -> anyhow::Result<()> {
    let exe = server_exe();
    let (profile, remote) = if lan_only {
        ("Private,Domain", "-RemoteAddress LocalSubnet")
    } else {
        ("Any", "")
    };
    let np = port + 1;
    let script = format!(
        "Get-NetFirewallRule -DisplayName '{RULE}','{RULE} (QUIC)','{RULE} (discovery)' -ErrorAction SilentlyContinue | Remove-NetFirewallRule; \
         New-NetFirewallRule -DisplayName '{RULE}' -Direction Inbound -Action Allow -Protocol TCP \
           -LocalPort {port},{np} -Program '{exe}' -Profile {profile} {remote} | Out-Null; \
         New-NetFirewallRule -DisplayName '{RULE} (QUIC)' -Direction Inbound -Action Allow -Protocol UDP \
           -LocalPort {np} -Program '{exe}' -Profile {profile} {remote} | Out-Null; \
         New-NetFirewallRule -DisplayName '{RULE} (discovery)' -Direction Inbound -Action Allow -Protocol UDP \
           -LocalPort {discovery} -Program '{exe}' -Profile {profile} -RemoteAddress LocalSubnet | Out-Null",
        exe = exe.display(),
        discovery = openvnc_security::discovery::PORT
    );
    powershell(&script).map(|_| ())
}

fn strength_bar(ui: &mut egui::Ui, pw: &str) {
    if pw.is_empty() {
        return;
    }
    let s = passhash::strength(pw);
    let (txt, color) = match s {
        0 => ("very weak", egui::Color32::from_rgb(200, 60, 60)),
        1 => ("weak", egui::Color32::from_rgb(220, 120, 50)),
        2 => ("fair", egui::Color32::from_rgb(210, 180, 40)),
        3 => ("good", egui::Color32::from_rgb(120, 180, 60)),
        _ => ("strong", egui::Color32::from_rgb(60, 170, 80)),
    };
    ui.add(
        egui::ProgressBar::new((s as f32 + 1.0) / 5.0)
            .fill(color)
            .text(format!("strength: {txt}")),
    );
    if s < 2 {
        ui.colored_label(
            egui::Color32::from_rgb(220, 120, 50),
            "Strongly NOT recommended: short or simple passwords can be guessed. \
             Prefer 12 characters or more, mixing letters, numbers and symbols.",
        );
    }
}

fn secret(ui: &mut egui::Ui, v: &mut String, show: bool, hint: &str) -> egui::Response {
    ui.add(
        egui::TextEdit::singleline(v)
            .password(!show)
            .hint_text(hint)
            .desired_width(320.0),
    )
}

impl App {
    fn page_ui(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        ui.horizontal(|ui| {
            ui.heading(self.page.title());
            tip(ui, self.page.help());
        });
        ui.add_space(8.0);
        match self.page {
            Page::Intro => {
                ui.label(
                    "This wizard sets up OpenVNC Server, which lets you access and \
                     control this computer from another one, with OpenVNC Client.",
                );
                ui.add_space(6.0);
                for t in [
                    "Nothing here is final: everything can be changed later, through the \
                     \"OpenVNC Config\" shortcut in the Start menu or the tray icon.",
                    "The defaults are the safest: TLS required, local network only, \
                     password-only access and files always confirmed by the receiver.",
                    "Less secure options (legacy VNC compatibility without TLS, access \
                     from any network, passwordless connection with local approval) exist, \
                     but stay off until you turn them on deliberately.",
                    "Every step and every option has a (?): hover over it to see \
                     what it does and what it affects.",
                    "Passwords have their own Save button. Everything else is applied only \
                     by the button on the last step.",
                ] {
                    ui.horizontal_wrapped(|ui| {
                        ui.label("\u{2022}");
                        ui.label(t);
                    });
                    ui.add_space(2.0);
                }
            }
            Page::Password => {
                ui.label("Anyone connecting to this computer will need this password.");
                if self.has_remote_password() {
                    ui.label(
                        egui::RichText::new("A password already exists. Leave blank to keep it.")
                            .weak(),
                    );
                }
                ui.add_space(6.0);
                let a = secret(ui, &mut self.pw, self.show_pw, "password");
                let b = secret(ui, &mut self.pw2, self.show_pw, "repeat the password");
                if a.changed() || b.changed() {
                    self.saved = None;
                }
                strength_bar(ui, &self.pw);
                ui.horizontal(|ui| {
                    if ui.button("Generate strong password").clicked() {
                        self.pw = passhash::generate();
                        self.pw2 = self.pw.clone();
                        self.show_pw = true;
                        self.generated = true;
                        self.saved = None;
                    }
                    ui.checkbox(&mut self.show_pw, "Show");
                    if self.generated && !self.pw.is_empty() && ui.button("Copy").clicked() {
                        ctx.copy_text(self.pw.clone());
                    }
                });
                if self.generated && !self.pw.is_empty() {
                    ui.label(
                        egui::RichText::new(
                            "Write down or copy it now: only its hash is stored, not the password.",
                        )
                        .color(egui::Color32::from_rgb(210, 160, 40)),
                    );
                }
                ui.add_space(8.0);
                with_tip(
                    ui,
                    "LESS SECURE. Allows common VNC clients (TightVNC, RealVNC...) that \
                     do not use TLS: screen and keyboard travel unencrypted. The password \
                     is then stored encrypted (DPAPI), not only as a hash, and these clients \
                     use only the first 8 characters. Leave it off if you only use \
                     OpenVNC Client.",
                    |ui| {
                        ui.checkbox(
                            &mut self.legacy,
                            "Compatibility with legacy VNC clients (no TLS)",
                        )
                    },
                );
                ui.label(
                    egui::RichText::new(
                        "Stores the password encrypted with DPAPI instead of only the hash. \
                         Legacy clients use only the first 8 characters.",
                    )
                    .small()
                    .weak(),
                );
                self.save_row(ui, "Save password", !self.pw.is_empty());
            }
            Page::Admin => {
                ui.label("Optional. Protects this settings screen and the tray \"Exit\" command.");
                ui.add_space(6.0);
                let a = secret(ui, &mut self.admin, false, "admin password (optional)");
                let b = secret(ui, &mut self.admin2, false, "repeat");
                if a.changed() || b.changed() {
                    self.saved = None;
                }
                strength_bar(ui, &self.admin);
                if self.table.contains_key("admin_password_hash") {
                    ui.label(
                        egui::RichText::new("One already exists. Leave blank to keep it.").weak(),
                    );
                }
                self.save_row(ui, "Save admin password", !self.admin.is_empty());
            }
            Page::Access => {
                ui.horizontal(|ui| {
                    ui.label("Computer name:");
                    ui.add(
                        egui::TextEdit::singleline(&mut self.computer_name)
                            .hint_text(default_name())
                            .char_limit(64)
                            .desired_width(220.0),
                    );
                    tip(
                        ui,
                        "Shown to whoever connects: in the list of computers on the network, \
                         on the first connection and on the tab. Empty = this computer's \
                         Windows name.",
                    );
                });
                ui.horizontal(|ui| {
                    ui.label("Port:");
                    ui.add(egui::TextEdit::singleline(&mut self.port).desired_width(70.0));
                    tip(
                        ui,
                        "TCP port the server listens on (default 5900). The next one is used \
                         by the native protocol (files and video). Only change it if 5900 is \
                         already in use or your network requires it; the client must \
                         use the same port.",
                    );
                    ui.label(
                        egui::RichText::new(format!(
                            "(files and native protocol on {})",
                            self.port() as u32 + 1
                        ))
                        .weak(),
                    );
                });
                ui.add_space(4.0);
                with_tip(
                    ui,
                    "Whoever connects can move the mouse and type on this computer.",
                    |ui| ui.radio_value(&mut self.control, true, "Control mouse and keyboard"),
                );
                with_tip(
                    ui,
                    "Whoever connects only sees the screen; remote mouse and keyboard are \
                     ignored. Good for demos and monitoring.",
                    |ui| ui.radio_value(&mut self.control, false, "View only"),
                );
                ui.add_space(4.0);
                with_tip(
                    ui,
                    "Encrypts the whole connection (screen, keyboard, password and files) and \
                     lets the client verify this server's identity. Turning it off only makes \
                     sense with legacy VNC clients. Pairing and file transfer \
                     require TLS.",
                    |ui| ui.checkbox(&mut self.tls, "Require TLS (recommended)"),
                );
                ui.add_space(4.0);
                with_tip(
                    ui,
                    "Accepts only internal network addresses (home or office). Connections \
                     from the internet are refused even if the router forwards them.",
                    |ui| ui.radio_value(&mut self.lan_only, true, "Local network only"),
                );
                with_tip(
                    ui,
                    "LESS SECURE. Accepts connections from any address. Required for \
                     access over the internet (with port forwarding on the router or a \
                     VPN). Use a strong password and keep TLS on.",
                    |ui| {
                        ui.radio_value(
                            &mut self.lan_only,
                            false,
                            "Any network (including the internet, if forwarded)",
                        )
                    },
                );
                ui.add_space(4.0);
                ui.label("Image quality");
                for (value, label, tip) in [
                    (
                        "client",
                        "The viewer chooses",
                        "Full quality unless the viewer turns on the ultra fast mode.",
                    ),
                    (
                        "prefer-optimized",
                        "Prefer speed",
                        "Every session gets up to 15 frames per second and no wallpaper, \
                         animations or shadows. The viewer still chooses the colors.",
                    ),
                    (
                        "force-optimized",
                        "Always optimized",
                        "Like \"Prefer speed\", and always 256 colors. Full quality is \
                         never sent.",
                    ),
                ] {
                    with_tip(ui, tip, |ui| {
                        ui.radio_value(&mut self.quality, value.to_string(), label)
                    });
                }
                ui.add_space(4.0);
                with_tip(
                    ui,
                    "Whoever is connected can hear what this computer is playing, after \
                     turning on \"Sound\" in the app. The microphone is never captured.",
                    |ui| ui.checkbox(&mut self.audio, "Share this computer's sound"),
                );
                ui.add_space(4.0);
                with_tip(
                    ui,
                    "Off: only whoever has the password (or a paired device) gets in.\n\n\
                     On: in addition, whoever does NOT have the password can request access. \
                     A window appears on this computer and it only connects if someone here \
                     accepts, as in AnyDesk. Whoever has the password still gets straight in. \
                     Useful for support with someone in front of the screen.",
                    |ui| {
                        ui.checkbox(
                            &mut self.ask,
                            "Allow passwordless connection, if approved here",
                        )
                    },
                );
                ui.label(
                    egui::RichText::new(
                        "Whoever has the password gets straight in. Without one, a request \
                         appears on this computer and it only connects if someone accepts.",
                    )
                    .weak(),
                );
                ui.horizontal(|ui| {
                    ui.label("Close the connection after client inactivity (minutes):");
                    ui.add(egui::Slider::new(&mut self.idle_min, 1..=60));
                    tip(
                        ui,
                        "If the client neither moves the mouse nor types anything for this long, the connection is closed. Default 1 minute, maximum 1 hour.",
                    );
                });
                ui.horizontal(|ui| {
                    ui.label("Allowed networks:");
                    ui.add(
                        egui::TextEdit::singleline(&mut self.nets)
                            .hint_text("all (e.g. 10.2.0.0/24, 192.168.1.0/24)")
                            .desired_width(260.0),
                    );
                    tip(
                        ui,
                        "Only accepts connections from these networks (CIDR format, comma separated). E.g. 10.2.0.0/24 allows 10.2.0.0 to 10.2.0.255. A single IP allows only that IP. Blank accepts any network.",
                    );
                });
                with_tip(
                    ui,
                    "Starts the server service together with Windows, even before anyone \
                     signs in. When off, the service stays stopped until started manually.",
                    |ui| ui.checkbox(&mut self.autostart, "Start with Windows"),
                );
            }
            Page::Files => {
                with_tip(
                    ui,
                    "Whoever is connected can send files to this computer. \
                     Each one is saved only after someone here accepts it, arrives in the folder \
                     below with its integrity verified, and nothing runs on its own.",
                    |ui| ui.checkbox(&mut self.f_recv, "Receive files sent by clients"),
                );
                with_tip(
                    ui,
                    "When a file arrives, opens the receive folder in Explorer with the \
                     file selected. Several files at once open it only once.",
                    |ui| {
                        ui.add_enabled(
                            self.f_recv,
                            egui::Checkbox::new(
                                &mut self.f_open,
                                "Open the folder when files arrive",
                            ),
                        )
                    },
                );
                with_tip(
                    ui,
                    "Allows sending files from here to whoever is connected, through the \
                     tray icon menu. The client must always accept before receiving.",
                    |ui| ui.checkbox(&mut self.f_send, "Send files to clients (from the tray)"),
                );
                ui.add_space(6.0);
                with_tip(
                    ui,
                    "Where received files are saved. When blank, uses the OpenVNC \
                     folder inside the user's Downloads. The folder button opens \
                     Explorer to choose one.",
                    |ui| ui.label("Receive folder:"),
                );
                ui.horizontal(|ui| {
                    ui.add(
                        egui::TextEdit::singleline(&mut self.f_dir)
                            .hint_text("default: Downloads\\OpenVNC")
                            .desired_width(320.0),
                    );
                    if ui
                        .button("\u{1F4C1}")
                        .on_hover_text("Choose folder")
                        .clicked()
                    {
                        if let Some(d) = pick_folder(&self.f_dir, "OpenVNC receive folder") {
                            self.f_dir = d;
                        }
                    }
                });
                ui.add_space(10.0);
                with_tip(
                    ui,
                    "What the client sees in the file explorer (two panes, like WinSCP). \
                     System folders (Windows, Program Files) are always read-only.",
                    |ui| ui.strong("File explorer access:"),
                );
                ui.radio_value(
                    &mut self.f_access,
                    "home".to_string(),
                    "Only the signed-in user's folder (recommended)",
                );
                ui.radio_value(
                    &mut self.f_access,
                    "folders".to_string(),
                    "Only the folders below",
                );
                ui.radio_value(
                    &mut self.f_access,
                    "all".to_string(),
                    "Everything (all drives, with the user's permissions)",
                );
                if self.f_access == "all" {
                    ui.label(
                        egui::RichText::new(
                            "Whoever connects can browse every drive this user can read.",
                        )
                        .color(egui::Color32::from_rgb(0xd9, 0x8c, 0x1f)),
                    );
                }
                if self.f_access == "folders" {
                    let mut drop = None;
                    egui::Frame::group(ui.style()).show(ui, |ui| {
                        if self.f_roots.is_empty() {
                            ui.label(egui::RichText::new("No folder shared yet.").weak());
                        }
                        for (i, r) in self.f_roots.iter().enumerate() {
                            ui.horizontal(|ui| {
                                ui.label("\u{1F4C1}");
                                ui.label(r);
                                if ui.small_button("Remove").clicked() {
                                    drop = Some(i);
                                }
                            });
                        }
                    });
                    if let Some(i) = drop {
                        self.f_roots.remove(i);
                    }
                    ui.horizontal(|ui| {
                        ui.add(
                            egui::TextEdit::singleline(&mut self.f_new_root)
                                .hint_text("e.g. D:\\Projects")
                                .desired_width(280.0),
                        );
                        if ui
                            .button("\u{1F4C1}")
                            .on_hover_text("Choose folder")
                            .clicked()
                        {
                            if let Some(d) = pick_folder(&self.f_new_root, "Folder to share") {
                                self.f_new_root = d;
                            }
                        }
                        if ui.button("Add").clicked() {
                            let d = self.f_new_root.trim().to_string();
                            if !d.is_empty() && !self.f_roots.contains(&d) {
                                self.f_roots.push(d);
                            }
                            self.f_new_root.clear();
                        }
                    });
                }
                ui.horizontal(|ui| {
                    ui.label("Maximum size per file (MB):");
                    ui.add(egui::TextEdit::singleline(&mut self.f_max).desired_width(80.0));
                    tip(
                        ui,
                        "Offers larger than this are refused automatically, so the disk \
                         does not fill up. 1024 MB = 1 GB.",
                    );
                });
            }
            Page::Pair => {
                ui.label(
                    "Optional, you can skip it. Registers a specific device (e.g. the support \
                     laptop) with its own user and token. It signs in with these \
                     credentials instead of the remote access password and can be blocked \
                     on its own later, without changing everyone's password.",
                );
                ui.label(
                    egui::RichText::new(
                        "In OpenVNC Client on the device: user in the User field and token in \
                         the Password field.",
                    )
                    .weak(),
                );
                ui.add_space(4.0);
                if !self.tls {
                    ui.label(egui::RichText::new("Pairing requires TLS.").weak());
                    return;
                }
                ui.horizontal(|ui| {
                    ui.add(
                        egui::TextEdit::singleline(&mut self.pair_name)
                            .hint_text("device name")
                            .desired_width(240.0),
                    );
                    let ok = !self.pair_name.trim().is_empty();
                    if ui.add_enabled(ok, egui::Button::new("Pair")).clicked() {
                        match server(&["pair", "add", self.pair_name.trim()], None) {
                            Ok(o) => {
                                self.pair_out = Some(o);
                                self.pair_name.clear();
                            }
                            Err(e) => self.msg = Some((false, format!("pairing: {e}"))),
                        }
                    }
                });
                if let Some(o) = &self.pair_out {
                    ui.add_space(6.0);
                    ui.add(
                        egui::TextEdit::multiline(&mut o.as_str())
                            .font(egui::TextStyle::Monospace)
                            .desired_width(f32::INFINITY),
                    );
                    if ui.button("Copy").clicked() {
                        ctx.copy_text(o.clone());
                    }
                    ui.label(
                        egui::RichText::new("The token is shown only now; hand it to the device.")
                            .color(egui::Color32::from_rgb(210, 160, 40)),
                    );
                }
            }
            Page::Summary => {
                if self.fingerprint.is_none() {
                    self.fingerprint = Some(
                        server(&["fingerprint"], None).unwrap_or_else(|e| format!("error: {e}")),
                    );
                }
                let yes = |b: bool| if b { "yes" } else { "no" };
                egui::Grid::new("sum").num_columns(2).show(ui, |ui| {
                    ui.label("Port");
                    ui.label(format!(
                        "{} (native {})",
                        self.port(),
                        self.port() as u32 + 1
                    ));
                    ui.end_row();
                    ui.label("Mode");
                    ui.label(if self.control { "control" } else { "view only" });
                    ui.end_row();
                    ui.label("TLS required");
                    ui.label(yes(self.tls));
                    ui.end_row();
                    ui.label("Network");
                    ui.label(if self.lan_only { "local only" } else { "any" });
                    ui.end_row();
                    ui.label("Passwordless, if approved");
                    ui.label(yes(self.ask));
                    ui.end_row();
                    ui.label("Start with Windows");
                    ui.label(yes(self.autostart));
                    ui.end_row();
                    ui.label("Files");
                    ui.label(format!(
                        "receive: {}, send: {}",
                        yes(self.f_recv),
                        yes(self.f_send)
                    ));
                    ui.end_row();
                    ui.label("File explorer");
                    ui.label(match self.f_access.as_str() {
                        "all" => "everything".to_string(),
                        "folders" => format!("{} folder(s)", self.f_roots.len()),
                        _ => "user's folder".to_string(),
                    });
                    ui.end_row();
                });
                ui.add_space(8.0);
                ui.label("Certificate fingerprint (check it on the client):");
                if let Some(fp) = &self.fingerprint {
                    ui.horizontal(|ui| {
                        ui.monospace(fp);
                        if ui.small_button("Copy").clicked() {
                            ctx.copy_text(fp.clone());
                        }
                    });
                }
            }
        }
    }
}

impl eframe::App for App {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        if self.locked {
            egui::CentralPanel::default().show(ctx, |ui| {
                ui.heading("OpenVNC Config");
                ui.label("Enter the admin password.");
                let r = secret(ui, &mut self.unlock, false, "admin password");
                let enter = r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                if ui.button("Sign in").clicked() || enter {
                    let h = get_str(&self.table, "admin_password_hash").unwrap_or_default();
                    if passhash::verify(self.unlock.as_bytes(), &h) {
                        self.locked = false;
                    } else {
                        self.msg = Some((false, "wrong password".into()));
                    }
                    self.unlock.clear();
                }
                show_msg(ui, &self.msg);
            });
            return;
        }
        if self.done {
            egui::CentralPanel::default().show(ctx, |ui| {
                ui.heading("Done!");
                ui.label("The server was configured and restarted.");
                ui.label("Use OpenVNC Client on another computer to connect.");
                if ui.button("Close").clicked() {
                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                }
            });
            return;
        }
        self.poll_task();
        let busy = self.task.is_some();
        // closing now would leave the service half configured
        if busy && ctx.input(|i| i.viewport().close_requested()) {
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
        }
        egui::SidePanel::left("pages")
            .resizable(false)
            .exact_width(190.0)
            .show(ctx, |ui| {
                if busy {
                    ui.disable();
                }
                ui.add_space(8.0);
                theme::header(ui, 48.0, 22.0);
                if let Some(id) = self.computer_id() {
                    ui.vertical_centered(|ui| {
                        ui.label(egui::RichText::new("This computer's ID").small().weak());
                        ui.label(egui::RichText::new(id).strong().monospace());
                    });
                }
                ui.heading(if self.wizard { "Wizard" } else { "Settings" });
                ui.add_space(8.0);
                let cur = PAGES.iter().position(|p| *p == self.page).unwrap_or(0);
                for (i, p) in PAGES.iter().enumerate() {
                    let label = format!("{i}. {}", p.title());
                    // in the wizard, only go back or stay on the current step
                    let enabled = !self.wizard || i <= cur;
                    if ui
                        .add_enabled(enabled, egui::SelectableLabel::new(*p == self.page, label))
                        .clicked()
                    {
                        self.page = *p;
                        self.msg = None;
                        self.logs = None;
                        self.game_page = false;
                    }
                }
                if !self.wizard {
                    ui.add_space(12.0);
                    ui.separator();
                    let open = self.logs.is_some();
                    if ui
                        .selectable_label(self.game_page, "Game mode (beta)")
                        .clicked()
                    {
                        self.game_page = true;
                        self.logs = None;
                    }
                    if ui.selectable_label(open, "Logs").clicked() {
                        self.logs = Some(self.read_logs());
                        self.game_page = false;
                    }
                }
            });
        if self.logs.is_some() {
            egui::CentralPanel::default().show(ctx, |ui| self.logs_ui(ui));
            return;
        }
        if self.game_page && !self.wizard {
            egui::CentralPanel::default().show(ctx, |ui| {
                ui.heading("Game mode (beta)");
                ui.label(
                    "For playing on this computer from another one: the mouse moves as in a local game, keys stay held, full quality and up to 60 frames per second. Uses much more network; prefer a fast local network.",
                );
                ui.label(
                    "Once it is on here, \"Game mode (beta)\" shows up in the app: in the top bar on a computer, in the menu on a phone.",
                );
                self.game_ui(ui);
            });
            return;
        }
        egui::TopBottomPanel::bottom("nav").show(ctx, |ui| {
            ui.add_space(6.0);
            if let Some(task) = &self.task {
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label(task.label);
                });
            }
            ui.horizontal(|ui| {
                if busy {
                    ui.disable();
                }
                let cur = PAGES.iter().position(|p| *p == self.page).unwrap_or(0);
                if cur > 0 && ui.button("Back").clicked() {
                    self.page = PAGES[cur - 1];
                    self.msg = None;
                }
                if cur + 1 < PAGES.len() {
                    if ui.button("Next").clicked() {
                        match self.check(self.page) {
                            Ok(()) => {
                                self.page = PAGES[cur + 1];
                                self.msg = None;
                            }
                            Err(e) => self.msg = Some((false, e)),
                        }
                    }
                } else if self.wizard {
                    if ui.button("Finish").clicked() {
                        self.apply_and_restart(ui.ctx());
                    }
                } else {
                    if ui.button("Save and restart the server").clicked() {
                        self.apply_and_restart(ui.ctx());
                    }
                    if ui.button("Restart the server").clicked() {
                        self.msg = None;
                        self.saved = None;
                        self.spawn_task(
                            ui.ctx(),
                            After::Restarted,
                            "Restarting the server...",
                            restart_server,
                        );
                    }
                }
            });
            // on its own line, so that long errors wrap instead of being cut off
            show_msg(ui, &self.msg);
            ui.add_space(6.0);
        });
        egui::CentralPanel::default().show(ctx, |ui| {
            if self.task.is_some() {
                ui.disable();
            }
            egui::ScrollArea::vertical().show(ui, |ui| self.page_ui(ui, ctx));
        });
    }
}

/// Retention periods, in days.
const LOG_PERIODS: [(u64, &str); 4] = [
    (1, "24 hours"),
    (7, "7 days"),
    (30, "30 days"),
    (90, "90 days"),
];

/// What the log screen shows.
struct Logs {
    days: u64,
    /// Shorter period waiting for confirmation.
    shorter: Option<u64>,
    entries: Result<Vec<openvnc_security::audit::Entry>, String>,
}

impl App {
    /// ID written by the server the first time it started.
    fn computer_id(&self) -> Option<String> {
        use openvnc_security::discovery;
        let state = self
            .table
            .get("state_dir")
            .and_then(|v| v.as_str())
            .map_or_else(|| data_dir().join("state"), PathBuf::from);
        let text = std::fs::read_to_string(state.join("machine-id")).ok()?;
        discovery::parse_id(text.trim()).map(|id| discovery::format_id(&id))
    }

    fn log_path(&self) -> PathBuf {
        let text = |k: &str| {
            self.table
                .get(k)
                .and_then(|v| v.as_str())
                .map(PathBuf::from)
        };
        text("audit_log").unwrap_or_else(|| {
            text("state_dir")
                .unwrap_or_else(|| data_dir().join("state"))
                .join("audit.log")
        })
    }

    fn read_logs(&self) -> Logs {
        let days = self
            .table
            .get("log_keep_days")
            .and_then(|v| v.as_integer())
            .and_then(|d| u64::try_from(d).ok())
            .unwrap_or(1)
            .clamp(1, 90);
        let path = self.log_path();
        Logs {
            days,
            shorter: None,
            entries: openvnc_security::audit::read_recent(&path, days * 86_400)
                .map_err(|e| format!("could not read {}: {e}", path.display())),
        }
    }

    /// Saves only the retention period, without the unsaved changes of other pages.
    fn save_log_period(&mut self, days: u64) -> anyhow::Result<()> {
        let value = toml::Value::Integer(i64::try_from(days)?);
        let mut stored: toml::Table = std::fs::read_to_string(config_path())?.parse()?;
        stored.insert("log_keep_days".into(), value.clone());
        std::fs::write(
            config_path(),
            format!(
                "# OpenVNC Server. Generated by OpenVNC Config.\n{}",
                toml::to_string(&stored)?
            ),
        )?;
        self.table.insert("log_keep_days".into(), value);
        Ok(())
    }

    fn logs_ui(&mut self, ui: &mut egui::Ui) {
        let Some(mut days) = self.logs.as_ref().map(|l| l.days) else {
            return;
        };
        let before = days;
        let mut shorter = self.logs.as_ref().and_then(|l| l.shorter);
        ui.heading("Logs");
        ui.label("Keep events for (older ones are permanently deleted):");
        let mut refresh = false;
        ui.horizontal(|ui| {
            let selected = LOG_PERIODS
                .iter()
                .find(|(d, _)| *d == days)
                .map_or_else(|| format!("{days} days"), |(_, t)| (*t).to_owned());
            egui::ComboBox::from_id_salt("log_period")
                .selected_text(selected)
                .show_ui(ui, |ui| {
                    for (d, label) in LOG_PERIODS {
                        ui.selectable_value(&mut days, d, label);
                    }
                });
            refresh = ui.button("Refresh").clicked();
        });
        if days < before {
            // deleting cannot be undone: ask first
            shorter = Some(days);
            days = before;
        }
        if let Some(new) = shorter {
            ui.horizontal(|ui| {
                ui.label(format!("Delete events older than {new} day(s)?"));
                if ui.button("Delete").clicked() {
                    days = new;
                    shorter = None;
                }
                if ui.button("Cancel").clicked() {
                    shorter = None;
                }
            });
        }
        if let Some(l) = &mut self.logs {
            l.shorter = shorter;
        }
        if days != before {
            if let Err(e) = self.save_log_period(days) {
                self.msg = Some((false, format!("could not save the period: {e:#}")));
            }
            refresh = true;
        }
        show_msg(ui, &self.msg);
        if refresh {
            self.logs = Some(self.read_logs());
        }
        match self.logs.as_ref().map(|l| &l.entries) {
            Some(Ok(entries)) => logview::show(ui, entries),
            Some(Err(e)) => {
                ui.colored_label(egui::Color32::from_rgb(210, 70, 70), e);
            }
            None => {}
        }
    }
}

fn show_msg(ui: &mut egui::Ui, msg: &Option<(bool, String)>) {
    if let Some((ok, m)) = msg {
        let c = if *ok {
            egui::Color32::from_rgb(80, 170, 90)
        } else {
            egui::Color32::from_rgb(210, 70, 70)
        };
        ui.colored_label(c, m);
    }
}

/// `--stop`: checks the admin password and stops the server.
struct Stop {
    hash: String,
    pw: String,
    msg: Option<(bool, String)>,
}

impl eframe::App for Stop {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        egui::CentralPanel::default().show(ctx, |ui| {
            ui.heading("Stop OpenVNC Server");
            ui.label("Enter the admin password.");
            let r = secret(ui, &mut self.pw, false, "admin password");
            let enter = r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
            if ui.button("Stop").clicked() || enter {
                if passhash::verify(self.pw.as_bytes(), &self.hash) {
                    match stop_server() {
                        Ok(()) => ctx.send_viewport_cmd(egui::ViewportCommand::Close),
                        Err(e) => self.msg = Some((false, format!("{e:#}"))),
                    }
                } else {
                    self.msg = Some((false, "wrong password".into()));
                }
                self.pw.clear();
            }
            show_msg(ui, &self.msg);
        });
    }
}

fn window(title: &str, size: [f32; 2]) -> eframe::NativeOptions {
    eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title(title)
            .with_inner_size(size)
            .with_resizable(true)
            .with_icon(std::sync::Arc::new(
                eframe::icon_data::from_png_bytes(include_bytes!(
                    "../../../assets/brand/openvnc-256.png"
                ))
                .unwrap_or_default(),
            )),
        ..Default::default()
    }
}

fn fail(msg: String) -> eframe::Result {
    eframe::run_simple_native(
        "OpenVNC Config",
        window("OpenVNC", [460.0, 160.0]),
        move |ctx, _| {
            egui::CentralPanel::default().show(ctx, |ui| {
                ui.heading("Could not open the configuration");
                ui.label(&msg);
            });
        },
    )
}

fn main() -> eframe::Result {
    let stop = std::env::args().any(|a| a == "--stop");
    if !stop && !ensure_elevated() {
        return Ok(());
    }
    if stop && !is_elevated() {
        // stopping the service requires administrator: ask for UAC before the password
        if std::env::args().any(|a| a == ELEVATED_ARG) {
            return fail(
                "Stopping OpenVNC Server requires administrator, and this copy \
                 was not elevated. Open it from the menu as administrator."
                    .into(),
            );
        }
        return match relaunch_elevated(&["--stop"]) {
            Ok(()) => Ok(()),
            Err(e) => fail(format!(
                "Stopping OpenVNC Server requires administrator and elevation (UAC) \
                 was declined or failed: {e:#}"
            )),
        };
    }
    let app = match App::load() {
        Ok(a) => a,
        Err(e) => return fail(format!("{}: {e:#}", Path::new(&config_path()).display())),
    };
    if stop {
        let Some(hash) = get_str(&app.table, "admin_password_hash") else {
            return match stop_server() {
                Ok(()) => Ok(()),
                Err(e) => fail(format!("{e:#}")),
            };
        };
        return eframe::run_native(
            "OpenVNC",
            window("OpenVNC: stop", [440.0, 210.0]),
            Box::new(|cc| {
                ui_style(&cc.egui_ctx);
                Ok(Box::new(Stop {
                    hash,
                    pw: String::new(),
                    msg: None,
                }))
            }),
        );
    }
    eframe::run_native(
        "OpenVNC Config",
        window("OpenVNC Config", [900.0, 640.0]),
        Box::new(|cc| {
            ui_style(&cc.egui_ctx);
            Ok(Box::new(app))
        }),
    )
}

/// Larger text and fields, with more breathing room.
fn ui_style(ctx: &egui::Context) {
    use egui::{FontFamily, FontId, TextStyle};
    ctx.all_styles_mut(|s| {
        s.text_styles = [
            (
                TextStyle::Heading,
                FontId::new(26.0, FontFamily::Proportional),
            ),
            (TextStyle::Body, FontId::new(17.0, FontFamily::Proportional)),
            (
                TextStyle::Button,
                FontId::new(17.0, FontFamily::Proportional),
            ),
            (
                TextStyle::Small,
                FontId::new(14.0, FontFamily::Proportional),
            ),
            (
                TextStyle::Monospace,
                FontId::new(15.0, FontFamily::Monospace),
            ),
        ]
        .into();
        s.spacing.item_spacing = egui::vec2(10.0, 9.0);
        s.spacing.button_padding = egui::vec2(12.0, 7.0);
        s.spacing.interact_size.y = 32.0;
        s.spacing.icon_width = 20.0;
        s.visuals.widgets.inactive.corner_radius = 6.0.into();
        s.visuals.widgets.hovered.corner_radius = 6.0.into();
        s.visuals.widgets.active.corner_radius = 6.0.into();
    });
    theme::apply(ctx);
}

/// Native folder picker dialog (via PowerShell, no dependencies).
fn pick_folder(start: &str, title: &str) -> Option<String> {
    let script = "Add-Type -AssemblyName System.Windows.Forms; \
        $d = New-Object System.Windows.Forms.FolderBrowserDialog; \
        $d.Description = $env:OVNC_TITLE; \
        $d.SelectedPath = $env:OVNC_START; \
        if ($d.ShowDialog() -eq 'OK') { [Console]::Out.Write($d.SelectedPath) }";
    let mut cmd = std::process::Command::new("powershell");
    cmd.args(["-NoProfile", "-STA", "-Command", script])
        .env("OVNC_START", start)
        .env("OVNC_TITLE", title);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }
    let out = cmd.output().ok()?;
    let p = String::from_utf8_lossy(&out.stdout).trim().to_string();
    (!p.is_empty()).then_some(p)
}

/// Splits the typed list (comma, semicolon or space).
fn net_list(s: &str) -> Vec<String> {
    s.split([',', ';', ' '])
        .map(str::trim)
        .filter(|x| !x.is_empty())
        .map(String::from)
        .collect()
}

/// `10.2.0.0/24`, `fd00::/8` or a single IP.
fn valid_cidr(s: &str) -> bool {
    let (a, n) = s.split_once('/').unwrap_or((s, ""));
    let Ok(ip) = a.parse::<std::net::IpAddr>() else {
        return false;
    };
    let max = if ip.is_ipv4() { 32 } else { 128 };
    n.is_empty() || n.parse::<u8>().is_ok_and(|n| n <= max)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn app(toml: &str) -> App {
        let table: toml::Table = toml.parse().unwrap();
        App {
            wizard: true,
            page: Page::Intro,
            locked: false,
            unlock: String::new(),
            pw: String::new(),
            pw2: String::new(),
            show_pw: false,
            generated: false,
            legacy: false,
            admin: String::new(),
            admin2: String::new(),
            port: "5900".into(),
            control: true,
            tls: true,
            lan_only: true,
            quality: "client".into(),
            audio: false,
            game_mode: false,
            confirm_game: false,
            game_page: false,
            ask: false,
            autostart: true,
            f_recv: true,
            f_open: true,
            f_send: true,
            f_dir: String::new(),
            f_access: "home".into(),
            f_roots: Vec::new(),
            f_new_root: String::new(),
            computer_name: String::new(),
            f_max: "4096".into(),
            idle_min: 1,
            nets: String::new(),
            pair_name: String::new(),
            pair_out: None,
            fingerprint: None,
            msg: None,
            saved: None,
            done: false,
            task: None,
            logs: None,
            table,
        }
    }

    #[test]
    fn command_errors_are_in_english() {
        // localized sc.exe output is dropped in favor of the exit code
        let m = command_error("sc", Some(1053), b"localized text");
        assert_eq!(
            m,
            "Windows error 1053: the service did not respond to the start request in time"
        );
        assert_eq!(
            command_error("powershell", Some(1), b"localized text"),
            "powershell failed with exit code 1"
        );
        assert_eq!(
            command_error("openvnc-host", Some(2), b"error: bad config\n"),
            "error: bad config"
        );
    }

    #[test]
    fn service_command_quotes_paths_with_spaces() {
        let c = service_command(
            Path::new(r"C:\Program Files\OpenVNC\openvnc-host.exe"),
            Path::new(r"C:\ProgramData\OpenVNC\openvnc.toml"),
        );
        assert_eq!(
            c,
            r#""C:\Program Files\OpenVNC\openvnc-host.exe" service --config "C:\ProgramData\OpenVNC\openvnc.toml""#
        );
    }

    #[test]
    fn admin_password_differs_from_the_saved_one() {
        let h = passhash::hash("remote-pass").unwrap();
        let mut a = app(&format!("password_hash = '{h}'"));
        a.admin = "remote-pass".into();
        a.admin2 = a.admin.clone();
        assert!(a.check(Page::Admin).is_err());
    }

    #[test]
    fn step_validation() {
        let mut a = app("");
        assert!(a.check(Page::Password).is_err());
        a.pw = "abcd".into();
        a.pw2 = "abcd".into();
        assert!(a.check(Page::Password).is_err());
        // 5+ characters: allowed, only discouraged
        a.pw = "short".into();
        a.pw2 = "short".into();
        assert!(a.check(Page::Password).is_ok());
        a.pw = passhash::generate();
        a.pw2 = a.pw.clone();
        assert!(a.check(Page::Password).is_ok());
        a.admin = a.pw.clone();
        a.admin2 = a.pw.clone();
        assert!(a.check(Page::Admin).is_err());
        a.port = "70000".into();
        assert!(a.check(Page::Access).is_err());
        a.port = "5900".into();
        a.tls = false;
        assert!(a.check(Page::Access).is_err());
        a.legacy = true;
        assert!(a.check(Page::Access).is_ok());
        // an existing password can be kept
        let b = app("password_hash = \"x\"");
        assert!(b.check(Page::Password).is_ok());
    }
}
