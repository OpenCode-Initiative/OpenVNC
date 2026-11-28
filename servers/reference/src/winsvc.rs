//! Windows: servico do sistema (`openvnc-server service`) e caixa de erro.
//!
//! O servico roda como LocalSystem na sessao 0, que nao tem tela. Ele so
//! supervisiona: acompanha a sessao do console
//! (`WTSGetActiveConsoleSessionId`) e lanca nela um auxiliar
//! (`--session-helper`) com uma copia do proprio token SYSTEM
//! (`DuplicateTokenEx` + `TokenSessionId` + `CreateProcessAsUserW` em
//! `winsta0\default`). O auxiliar e quem captura, injeta e escuta; por
//! ser SYSTEM na sessao do console ele alcanca a tela de login e o UAC
//! (area de trabalho `Winlogon`) e pode chamar `SendSAS`.
//!
//! Se o auxiliar morre, e relancado com espera crescente (1 s ate 60 s).
//! Se a sessao do console muda (troca de usuario, logoff, RDP no
//! console), o auxiliar e encerrado e outro sobe na sessao nova: as
//! conexoes abertas caem e o cliente precisa reconectar.
//!
//! O auxiliar SYSTEM nao tem nenhuma interface. A bandeja e outro processo
//! (`--tray-agent`) lancado com o token do usuario logado no console
//! (`WTSQueryUserToken` + `CreateEnvironmentBlock` + `CreateProcessAsUserW`
//! em `winsta0\default`); sem usuario logado nao ha bandeja. O agente
//! segue as mesmas regras do auxiliar (relancado com espera crescente,
//! trocado junto com a sessao do console, sobe quando alguem faz logon)
//! e fala com o auxiliar so pelo pipe de [`crate::trayipc`].
#![allow(unsafe_code)]

use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::{Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, ERROR_CALL_NOT_IMPLEMENTED, ERROR_FAILED_SERVICE_CONTROLLER_CONNECT,
    ERROR_NO_TOKEN, HANDLE, NO_ERROR, WAIT_TIMEOUT,
};
use windows_sys::Win32::Security::{
    DuplicateTokenEx, SecurityIdentification, SetTokenInformation, TokenPrimary, TokenSessionId,
    TOKEN_ADJUST_DEFAULT, TOKEN_ADJUST_SESSIONID, TOKEN_ASSIGN_PRIMARY, TOKEN_DUPLICATE,
    TOKEN_QUERY,
};
use windows_sys::Win32::System::Console::{GetConsoleProcessList, GetConsoleWindow};
use windows_sys::Win32::System::Environment::{CreateEnvironmentBlock, DestroyEnvironmentBlock};
use windows_sys::Win32::System::RemoteDesktop::{WTSGetActiveConsoleSessionId, WTSQueryUserToken};
use windows_sys::Win32::System::Services::{
    RegisterServiceCtrlHandlerExW, SetServiceStatus, StartServiceCtrlDispatcherW,
    SERVICE_ACCEPT_SESSIONCHANGE, SERVICE_ACCEPT_SHUTDOWN, SERVICE_ACCEPT_STOP,
    SERVICE_CONTROL_INTERROGATE, SERVICE_CONTROL_SESSIONCHANGE, SERVICE_CONTROL_SHUTDOWN,
    SERVICE_CONTROL_STOP, SERVICE_RUNNING, SERVICE_START_PENDING, SERVICE_STATUS,
    SERVICE_STATUS_CURRENT_STATE, SERVICE_STATUS_HANDLE, SERVICE_STOPPED, SERVICE_STOP_PENDING,
    SERVICE_TABLE_ENTRYW, SERVICE_WIN32_OWN_PROCESS,
};
use windows_sys::Win32::System::Threading::{
    CreateProcessAsUserW, GetCurrentProcess, OpenProcessToken, TerminateProcess,
    WaitForSingleObject, CREATE_NO_WINDOW, CREATE_UNICODE_ENVIRONMENT, PROCESS_INFORMATION,
    STARTUPINFOW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    MessageBoxW, MB_ICONERROR, MB_OK, MB_SETFOREGROUND,
};

/// Nome do servico no SCM (o mesmo de `setup.ps1`).
pub const SERVICE_NAME: &str = "OpenVNCServer";

/// Sem sessao no console (`WTSGetActiveConsoleSessionId`).
const NO_SESSION: u32 = 0xFFFF_FFFF;

fn wide(s: impl AsRef<OsStr>) -> Vec<u16> {
    s.as_ref().encode_wide().chain(Some(0)).collect()
}

/// Mostra o erro numa caixa quando o processo nao tem um console visivel
/// para o usuario (duplo clique no Explorer, atalho, sem console).
pub fn error_box(msg: &str) {
    // SAFETY: sem pre-condicoes; nulo = sem console.
    let has_console = !unsafe { GetConsoleWindow() }.is_null();
    let mut ids = [0u32; 2];
    // SAFETY: buffer com o tamanho informado; so le a contagem.
    let n = unsafe { GetConsoleProcessList(ids.as_mut_ptr(), ids.len() as u32) };
    // console proprio (so este processo nele) some ao sair: mostra a caixa
    if has_console && n > 1 {
        return;
    }
    let text = wide(msg);
    let title = wide("OpenVNC Server");
    // SAFETY: textos terminados em zero que vivem ate o retorno.
    unsafe {
        MessageBoxW(
            std::ptr::null_mut(),
            text.as_ptr(),
            title.as_ptr(),
            MB_OK | MB_ICONERROR | MB_SETFOREGROUND,
        )
    };
}

/// Pedido do SCM para o laco do supervisor.
#[derive(Default)]
struct Signal {
    stop: bool,
    session_changed: bool,
}

struct Ctl {
    sig: Mutex<Signal>,
    cv: Condvar,
}

static CTL: Ctl = Ctl {
    sig: Mutex::new(Signal {
        stop: false,
        session_changed: false,
    }),
    cv: Condvar::new(),
};

/// Configuracao passada ao auxiliar (lida antes do dispatcher).
static CONFIG: OnceLock<Option<PathBuf>> = OnceLock::new();

/// Handle de status (ponteiro opaco do SCM, guardado como usize).
static STATUS: OnceLock<usize> = OnceLock::new();

fn notify(f: impl FnOnce(&mut Signal)) {
    let mut g = CTL.sig.lock().unwrap_or_else(|e| e.into_inner());
    f(&mut g);
    CTL.cv.notify_all();
}

fn report(state: SERVICE_STATUS_CURRENT_STATE, exit: u32, wait_ms: u32) {
    let Some(&h) = STATUS.get() else { return };
    let accepted = if state == SERVICE_RUNNING {
        SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN | SERVICE_ACCEPT_SESSIONCHANGE
    } else {
        0
    };
    let st = SERVICE_STATUS {
        dwServiceType: SERVICE_WIN32_OWN_PROCESS,
        dwCurrentState: state,
        dwControlsAccepted: accepted,
        dwWin32ExitCode: exit,
        dwServiceSpecificExitCode: 0,
        dwCheckPoint: 0,
        dwWaitHint: wait_ms,
    };
    // SAFETY: `h` veio de RegisterServiceCtrlHandlerExW; `st` vive ate o
    // retorno.
    unsafe { SetServiceStatus(h as SERVICE_STATUS_HANDLE, &st) };
}

unsafe extern "system" fn handler(
    control: u32,
    _event: u32,
    _data: *mut core::ffi::c_void,
    _ctx: *mut core::ffi::c_void,
) -> u32 {
    match control {
        SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
            report(SERVICE_STOP_PENDING, NO_ERROR, 10_000);
            notify(|s| s.stop = true);
            NO_ERROR
        }
        SERVICE_CONTROL_SESSIONCHANGE => {
            notify(|s| s.session_changed = true);
            NO_ERROR
        }
        SERVICE_CONTROL_INTERROGATE => NO_ERROR,
        _ => ERROR_CALL_NOT_IMPLEMENTED,
    }
}

unsafe extern "system" fn service_main(_argc: u32, _argv: *mut windows_sys::core::PWSTR) {
    let name = wide(SERVICE_NAME);
    // SAFETY: nome terminado em zero; `handler` vive o processo todo.
    let h =
        unsafe { RegisterServiceCtrlHandlerExW(name.as_ptr(), Some(handler), std::ptr::null()) };
    if h.is_null() {
        tracing::error!("RegisterServiceCtrlHandlerExW falhou");
        return;
    }
    let _ = STATUS.set(h as usize);
    report(SERVICE_START_PENDING, NO_ERROR, 5_000);
    report(SERVICE_RUNNING, NO_ERROR, 0);
    tracing::info!("servico iniciado");
    let config = CONFIG.get().cloned().flatten();
    supervise(config.as_deref());
    tracing::info!("servico parado");
    report(SERVICE_STOPPED, NO_ERROR, 0);
}

/// Entra no dispatcher do SCM. So volta quando o servico para.
pub fn run_service(config: Option<PathBuf>) -> anyhow::Result<()> {
    let _ = CONFIG.set(config);
    let mut name = wide(SERVICE_NAME);
    let table = [
        SERVICE_TABLE_ENTRYW {
            lpServiceName: name.as_mut_ptr(),
            lpServiceProc: Some(service_main),
        },
        SERVICE_TABLE_ENTRYW {
            lpServiceName: std::ptr::null_mut(),
            lpServiceProc: None,
        },
    ];
    // SAFETY: tabela terminada por entrada nula; `name` e `table` vivem
    // ate o retorno (o dispatcher bloqueia ate o servico parar).
    if unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) } == 0 {
        // SAFETY: sem pre-condicoes.
        let e = unsafe { GetLastError() };
        if e == ERROR_FAILED_SERVICE_CONTROLLER_CONNECT {
            anyhow::bail!(
                "`service` so roda pelo Gerenciador de Servicos (sc.exe start {SERVICE_NAME}); \
                 para testar no console, rode sem o subcomando"
            );
        }
        anyhow::bail!("StartServiceCtrlDispatcherW falhou (erro {e})");
    }
    Ok(())
}

/// Processo auxiliar vivo.
struct Helper {
    process: HANDLE,
    session: u32,
    started: Instant,
}

impl Helper {
    fn exited(&self) -> bool {
        // SAFETY: handle de processo valido ate o drop.
        (unsafe { WaitForSingleObject(self.process, 0) }) != WAIT_TIMEOUT
    }
}

impl Drop for Helper {
    fn drop(&mut self) {
        // SAFETY: handle valido; encerrar um processo ja morto so falha.
        unsafe {
            if WaitForSingleObject(self.process, 0) == WAIT_TIMEOUT {
                TerminateProcess(self.process, 1);
                WaitForSingleObject(self.process, 5_000);
            }
            CloseHandle(self.process);
        }
    }
}

/// Espera crescente entre relancamentos: 1, 2, 4... ate 60 s.
pub(crate) fn backoff(failures: u32) -> Duration {
    Duration::from_secs(1u64 << failures.min(6)).min(Duration::from_secs(60))
}

/// Linha de comando do auxiliar.
pub(crate) fn helper_cmdline(exe: &Path, config: Option<&Path>) -> String {
    let mut s = format!("\"{}\"", exe.display());
    if let Some(c) = config {
        s.push_str(&format!(" --config \"{}\"", c.display()));
    }
    // nunca --tray: o auxiliar SYSTEM nao mostra interface
    s.push_str(" --session-helper");
    s
}

/// Um processo supervisionado (auxiliar ou bandeja) com espera crescente.
struct Slot {
    what: &'static str,
    proc: Option<Helper>,
    failures: u32,
    not_before: Instant,
}

impl Slot {
    fn new(what: &'static str) -> Self {
        Slot {
            what,
            proc: None,
            failures: 0,
            not_before: Instant::now(),
        }
    }

    /// Recolhe o processo morto ou de outra sessao e relanca quando pode.
    /// `spawn` devolve `Ok(None)` quando nao ha o que lancar agora (sem
    /// usuario logado): tenta de novo em 2 s sem contar falha.
    fn tick(&mut self, console: u32, spawn: impl FnOnce(u32) -> anyhow::Result<Option<Helper>>) {
        if let Some(h) = &self.proc {
            if h.exited() {
                let ran = h.started.elapsed();
                tracing::warn!(
                    session = h.session,
                    secs = ran.as_secs(),
                    "{} saiu",
                    self.what
                );
                self.proc = None;
                self.failures = if ran > Duration::from_secs(60) {
                    0
                } else {
                    self.failures + 1
                };
                self.not_before = Instant::now() + backoff(self.failures);
            } else if h.session != console {
                tracing::info!(
                    from = h.session,
                    to = console,
                    "sessao do console mudou; relancando: {}",
                    self.what
                );
                self.proc = None;
                self.failures = 0;
                self.not_before = Instant::now();
            }
        }
        if self.proc.is_none() && console != NO_SESSION && Instant::now() >= self.not_before {
            match spawn(console) {
                Ok(Some(h)) => {
                    tracing::info!(session = console, "{} iniciado", self.what);
                    self.proc = Some(h);
                }
                Ok(None) => self.not_before = Instant::now() + Duration::from_secs(2),
                Err(e) => {
                    self.failures += 1;
                    self.not_before = Instant::now() + backoff(self.failures);
                    tracing::error!(session = console, "{} nao iniciou: {e}", self.what);
                }
            }
        }
    }
}

/// Laco do supervisor: um auxiliar na sessao do console, sempre.
fn supervise(config: Option<&Path>) {
    let exe = match std::env::current_exe() {
        Ok(e) => e,
        Err(e) => {
            tracing::error!("caminho do executavel: {e}");
            return;
        }
    };
    let mut helper = Slot::new("auxiliar");
    let mut agent = Slot::new("bandeja");
    loop {
        {
            let g = CTL.sig.lock().unwrap_or_else(|e| e.into_inner());
            let (mut g, _) = CTL
                .cv
                .wait_timeout_while(g, Duration::from_millis(500), |s| {
                    !s.stop && !s.session_changed
                })
                .unwrap_or_else(|e| e.into_inner());
            if g.stop {
                break;
            }
            g.session_changed = false;
        }
        // SAFETY: sem pre-condicoes.
        let console = unsafe { WTSGetActiveConsoleSessionId() };
        helper.tick(console, |s| spawn_helper(&exe, config, s).map(Some));
        agent.tick(console, |s| spawn_agent(&exe, s));
    }
    // a bandeja cai antes do auxiliar
    drop(agent);
    drop(helper);
}

/// Fecha o handle no drop.
struct Owned(HANDLE);

impl Drop for Owned {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: handle aberto por nos e ainda nao fechado.
            unsafe { CloseHandle(self.0) };
        }
    }
}

fn last_error(what: &str) -> anyhow::Error {
    // SAFETY: sem pre-condicoes.
    let e = unsafe { GetLastError() };
    anyhow::anyhow!("{what} falhou (erro {e})")
}

/// Lanca o auxiliar na sessao `session` com uma copia do token SYSTEM.
fn spawn_helper(exe: &Path, config: Option<&Path>, session: u32) -> anyhow::Result<Helper> {
    let mut tok: HANDLE = std::ptr::null_mut();
    // SAFETY: pseudo-handle do proprio processo; ponteiro de saida valido.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE | TOKEN_QUERY, &mut tok) }
        == 0
    {
        return Err(last_error("OpenProcessToken"));
    }
    let tok = Owned(tok);
    let mut dup: HANDLE = std::ptr::null_mut();
    // SAFETY: token valido aberto com TOKEN_DUPLICATE; saida valida.
    if unsafe {
        DuplicateTokenEx(
            tok.0,
            TOKEN_ASSIGN_PRIMARY
                | TOKEN_DUPLICATE
                | TOKEN_QUERY
                | TOKEN_ADJUST_DEFAULT
                | TOKEN_ADJUST_SESSIONID,
            std::ptr::null(),
            SecurityIdentification,
            TokenPrimary,
            &mut dup,
        )
    } == 0
    {
        return Err(last_error("DuplicateTokenEx"));
    }
    let dup = Owned(dup);
    // SAFETY: token primario nosso; o valor e um u32 do tamanho informado.
    // Mudar a sessao exige SeTcbPrivilege (LocalSystem tem).
    if unsafe {
        SetTokenInformation(
            dup.0,
            TokenSessionId,
            (&session as *const u32).cast(),
            std::mem::size_of::<u32>() as u32,
        )
    } == 0
    {
        return Err(last_error("SetTokenInformation(TokenSessionId)"));
    }
    let mut cmd = wide(helper_cmdline(exe, config));
    let mut desktop = wide("winsta0\\default");
    let si = STARTUPINFOW {
        cb: std::mem::size_of::<STARTUPINFOW>() as u32,
        lpDesktop: desktop.as_mut_ptr(),
        // SAFETY: STARTUPINFOW e POD; zero e valido para os demais campos.
        ..unsafe { std::mem::zeroed() }
    };
    // SAFETY: estrutura POD preenchida pela API.
    let mut pi: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: token primario valido; `cmd` e `desktop` sao buffers
    // mutaveis terminados em zero que vivem ate o retorno; ambiente e
    // diretorio herdados do servico.
    if unsafe {
        CreateProcessAsUserW(
            dup.0,
            std::ptr::null(),
            cmd.as_mut_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            0,
            CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT,
            std::ptr::null(),
            std::ptr::null(),
            &si,
            &mut pi,
        )
    } == 0
    {
        return Err(last_error("CreateProcessAsUserW"));
    }
    drop(Owned(pi.hThread));
    Ok(Helper {
        process: pi.hProcess,
        session,
        started: Instant::now(),
    })
}

/// Bloco de ambiente do usuario, destruido no drop.
struct Env(*mut core::ffi::c_void);

impl Drop for Env {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: bloco criado por CreateEnvironmentBlock e nao liberado.
            unsafe { DestroyEnvironmentBlock(self.0) };
        }
    }
}

/// Lanca a bandeja na sessao `session` com o token do usuario logado.
/// `Ok(None)` = ninguem logado (tela de login).
fn spawn_agent(exe: &Path, session: u32) -> anyhow::Result<Option<Helper>> {
    let mut tok: HANDLE = std::ptr::null_mut();
    // SAFETY: ponteiro de saida valido; exige SeTcbPrivilege (LocalSystem).
    if unsafe { WTSQueryUserToken(session, &mut tok) } == 0 {
        // SAFETY: sem pre-condicoes.
        let e = unsafe { GetLastError() };
        if e == ERROR_NO_TOKEN {
            return Ok(None);
        }
        anyhow::bail!("WTSQueryUserToken falhou (erro {e})");
    }
    let tok = Owned(tok);
    let mut env = Env(std::ptr::null_mut());
    // SAFETY: token valido; saida valida; liberado pelo Env.
    if unsafe { CreateEnvironmentBlock(&mut env.0, tok.0, 0) } == 0 {
        return Err(last_error("CreateEnvironmentBlock"));
    }
    let mut cmd = wide(crate::trayipc::agent_cmdline(exe));
    let mut desktop = wide("winsta0\\default");
    let si = STARTUPINFOW {
        cb: std::mem::size_of::<STARTUPINFOW>() as u32,
        lpDesktop: desktop.as_mut_ptr(),
        // SAFETY: STARTUPINFOW e POD; zero e valido para os demais campos.
        ..unsafe { std::mem::zeroed() }
    };
    // SAFETY: estrutura POD preenchida pela API.
    let mut pi: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
    // diretorio de trabalho: o do executavel (nao o do servico)
    let dir = exe.parent().map(wide);
    // SAFETY: token primario do usuario; `cmd`, `desktop`, `env` e `dir`
    // vivem ate o retorno; sem heranca de handles (bInheritHandles = 0).
    if unsafe {
        CreateProcessAsUserW(
            tok.0,
            std::ptr::null(),
            cmd.as_mut_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            0,
            CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT,
            env.0,
            dir.as_ref().map_or(std::ptr::null(), |d| d.as_ptr()),
            &si,
            &mut pi,
        )
    } == 0
    {
        return Err(last_error("CreateProcessAsUserW (bandeja)"));
    }
    drop(Owned(pi.hThread));
    Ok(Some(Helper {
        process: pi.hProcess,
        session,
        started: Instant::now(),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn espera_cresce_e_satura() {
        assert_eq!(backoff(0), Duration::from_secs(1));
        assert_eq!(backoff(1), Duration::from_secs(2));
        assert_eq!(backoff(5), Duration::from_secs(32));
        assert_eq!(backoff(6), Duration::from_secs(60));
        assert_eq!(backoff(100), Duration::from_secs(60));
    }

    #[test]
    fn linha_do_auxiliar() {
        let exe = Path::new(r"C:\Program Files\OpenVNC\openvnc-server.exe");
        let cfg = Path::new(r"C:\ProgramData\OpenVNC\openvnc.toml");
        assert_eq!(
            helper_cmdline(exe, Some(cfg)),
            "\"C:\\Program Files\\OpenVNC\\openvnc-server.exe\" --config \
             \"C:\\ProgramData\\OpenVNC\\openvnc.toml\" --session-helper"
        );
        assert!(helper_cmdline(exe, None).ends_with("\" --session-helper"));
        assert!(!helper_cmdline(exe, Some(cfg)).contains("--tray"));
    }
}
