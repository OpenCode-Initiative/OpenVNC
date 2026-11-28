//! Windows: seguir a area de trabalho de entrada (Default, Winlogon,
//! UAC) e Ctrl+Alt+Del por `SendSAS`.
//!
//! Quando o servidor roda como auxiliar do servico (LocalSystem na sessao
//! do console), a tela de login e o prompt do UAC ficam na area de
//! trabalho `Winlogon`. Cada thread que captura ou injeta precisa estar
//! nela (`SetThreadDesktop`); por isso as threads chamam
//! [`sync_thread_desktop`] antes de trabalhar e recriam a captura quando a
//! area de trabalho muda. Sem [`set_follow_input_desktop`] nada muda.
#![allow(unsafe_code)]

use std::cell::Cell;
use std::sync::atomic::{AtomicBool, Ordering};

use openvnc_core::{KeyEvent, Result};
use openvnc_framebuffer::Framebuffer;
use windows_sys::Win32::Foundation::GENERIC_ALL;
use windows_sys::Win32::System::LibraryLoader::{
    GetProcAddress, LoadLibraryExW, LOAD_LIBRARY_SEARCH_SYSTEM32,
};
use windows_sys::Win32::System::Registry::{RegGetValueW, HKEY_LOCAL_MACHINE, RRF_RT_REG_DWORD};
use windows_sys::Win32::System::StationsAndDesktops::{
    CloseDesktop, GetThreadDesktop, GetUserObjectInformationW, OpenInputDesktop, SetThreadDesktop,
    DESKTOP_READOBJECTS, HDESK, UOI_NAME,
};
use windows_sys::Win32::System::Threading::GetCurrentThreadId;

use crate::ScreenCapture;

static FOLLOW: AtomicBool = AtomicBool::new(false);

/// Liga (ou desliga) o acompanhamento da area de trabalho de entrada.
pub fn set_follow_input_desktop(on: bool) {
    FOLLOW.store(on, Ordering::Relaxed);
}

/// O acompanhamento esta ligado?
pub fn follow_input_desktop() -> bool {
    FOLLOW.load(Ordering::Relaxed)
}

thread_local! {
    /// Area de trabalho que esta thread abriu e associou; fechada na troca.
    static OWNED: Cell<HDESK> = const { Cell::new(std::ptr::null_mut()) };
}

/// Nome de um objeto de janela (`Default`, `Winlogon`...).
fn desktop_name(h: HDESK) -> Option<String> {
    let mut buf = [0u16; 128];
    let mut need = 0u32;
    // SAFETY: `h` e um HDESK valido do chamador; o buffer tem o tamanho
    // informado em bytes e a API so escreve nele.
    let ok = unsafe {
        GetUserObjectInformationW(
            h,
            UOI_NAME,
            buf.as_mut_ptr().cast(),
            std::mem::size_of_val(&buf) as u32,
            &mut need,
        )
    };
    if ok == 0 {
        return None;
    }
    let n = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    Some(String::from_utf16_lossy(&buf[..n]))
}

/// Poe a thread atual na area de trabalho que recebe a entrada, se o
/// acompanhamento estiver ligado. `true` = trocou (o chamador recria o que
/// dependia da area de trabalho anterior, como a captura).
pub fn sync_thread_desktop() -> bool {
    if !follow_input_desktop() {
        return false;
    }
    // SAFETY: sem pre-condicoes; devolve nulo sem permissao (usuario comum
    // na tela de login), caso em que nada muda.
    let input = unsafe { OpenInputDesktop(0, 0, GENERIC_ALL) };
    if input.is_null() {
        return false;
    }
    // SAFETY: GetThreadDesktop da thread atual nao precisa ser fechado.
    let cur = unsafe { GetThreadDesktop(GetCurrentThreadId()) };
    let same = !cur.is_null() && desktop_name(cur) == desktop_name(input);
    if same {
        // SAFETY: `input` foi aberto acima e nao foi associado a thread.
        unsafe { CloseDesktop(input) };
        return false;
    }
    // SAFETY: `input` e valido; falha se a thread ja tem janelas/ganchos
    // (as threads de captura e entrada nao tem).
    if unsafe { SetThreadDesktop(input) } == 0 {
        // SAFETY: nao associado; fecha o handle aberto acima.
        unsafe { CloseDesktop(input) };
        return false;
    }
    let old = OWNED.with(|o| o.replace(input));
    if !old.is_null() {
        // SAFETY: `old` foi aberto por esta thread e nao esta mais associado.
        unsafe { CloseDesktop(old) };
    }
    tracing::info!(
        desktop = desktop_name(input).unwrap_or_default(),
        "area de trabalho de entrada trocada"
    );
    true
}

/// Valor da politica `SoftwareSASGeneration` (None = ausente). 1 = servicos,
/// 2 = aplicativos de acessibilidade, 3 = ambos.
fn software_sas_policy() -> Option<u32> {
    let key: Vec<u16> = "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System\0"
        .encode_utf16()
        .collect();
    let name: Vec<u16> = "SoftwareSASGeneration\0".encode_utf16().collect();
    let mut v = 0u32;
    let mut len = std::mem::size_of::<u32>() as u32;
    // SAFETY: nomes terminados em zero; `v` tem `len` bytes; RRF_RT_REG_DWORD
    // garante que so um DWORD e escrito.
    let r = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            key.as_ptr(),
            name.as_ptr(),
            RRF_RT_REG_DWORD,
            std::ptr::null_mut(),
            (&mut v as *mut u32).cast(),
            &mut len,
        )
    };
    (r == 0).then_some(v)
}

/// Nome da area de trabalho que recebe a entrada; None se nao pode ser
/// aberta (sem permissao: usuario comum com a tela segura ativa).
fn input_desktop_name() -> Option<String> {
    // SAFETY: sem pre-condicoes; handle fechado logo abaixo.
    let h = unsafe { OpenInputDesktop(0, 0, DESKTOP_READOBJECTS) };
    if h.is_null() {
        return None;
    }
    let n = desktop_name(h);
    // SAFETY: `h` aberto acima e nao associado a nenhuma thread.
    unsafe { CloseDesktop(h) };
    n
}

/// Tempo maximo esperando a tela segura aparecer depois do `SendSAS`.
const SAS_WAIT: std::time::Duration = std::time::Duration::from_millis(2500);

/// Pede ao Windows a sequencia de atencao segura (Ctrl+Alt+Del). Exige
/// LocalSystem ou a politica `SoftwareSASGeneration`. `SendSAS` nao devolve
/// erro: o resultado e conferido vendo a area de trabalho de entrada ir
/// para `Winlogon`. Erro = Ctrl+Alt+Del nao aconteceu (o chamador avisa o
/// operador); `Ok` tambem quando nao da para conferir (ja estava na tela
/// segura).
pub fn send_sas() -> std::result::Result<(), String> {
    let lib: Vec<u16> = "sas.dll\0".encode_utf16().collect();
    // SAFETY: nome terminado em zero; so procura em System32 (nunca no
    // diretorio atual nem no PATH, contra DLL plantada); a DLL fica
    // carregada (uso raro).
    let h = unsafe {
        LoadLibraryExW(
            lib.as_ptr(),
            std::ptr::null_mut(),
            LOAD_LIBRARY_SEARCH_SYSTEM32,
        )
    };
    if h.is_null() {
        return Err("sas.dll indisponivel neste Windows".into());
    }
    // SAFETY: nome ASCII terminado em zero; `h` valido.
    let Some(f) = (unsafe { GetProcAddress(h, c"SendSAS".as_ptr().cast()) }) else {
        return Err("SendSAS ausente em sas.dll".into());
    };
    // SAFETY: a assinatura documentada e `void SendSAS(BOOL AsUser)`.
    let send: unsafe extern "system" fn(i32) = unsafe { std::mem::transmute(f) };
    let before = input_desktop_name();
    let already_secure = before
        .as_deref()
        .is_none_or(|n| n.eq_ignore_ascii_case("Winlogon"));
    // SAFETY: FALSE = como servico (o auxiliar roda como LocalSystem).
    unsafe { send(0) };
    if already_secure {
        // tela de login ou bloqueio: nao ha troca para conferir
        tracing::info!("Ctrl+Alt+Del enviado (SendSAS) na tela segura");
        return Ok(());
    }
    let t0 = std::time::Instant::now();
    while t0.elapsed() < SAS_WAIT {
        std::thread::sleep(std::time::Duration::from_millis(100));
        match input_desktop_name() {
            // sem acesso tambem indica a tela segura (Winlogon e protegida)
            None => return Ok(()),
            Some(n) if n.eq_ignore_ascii_case("Winlogon") => {
                tracing::info!("Ctrl+Alt+Del enviado (SendSAS)");
                return Ok(());
            }
            Some(_) => {}
        }
    }
    let why = match (follow_input_desktop(), software_sas_policy()) {
        (true, _) | (false, Some(1 | 3)) => "o Windows ignorou o pedido".to_string(),
        (false, p) => format!(
            "o servidor nao roda como servico e a politica SoftwareSASGeneration \
             (HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System) \
             esta {}",
            p.map_or("ausente".to_string(), |v| format!("em {v}"))
        ),
    };
    Err(format!("a tela segura nao apareceu: {why}"))
}

/// Detecta Ctrl+Alt+Del nos keysyms que chegam.
#[derive(Debug, Default)]
pub struct SasDetector {
    ctrl: u8,
    alt: u8,
}

impl SasDetector {
    /// Registra a tecla; `true` quando e Delete pressionado com Ctrl e Alt.
    pub fn on_key(&mut self, ev: KeyEvent) -> bool {
        let bit = |ks: u32| -> u8 {
            if ks & 1 == 1 {
                1
            } else {
                2
            }
        };
        match ev.keysym {
            k @ (0xffe3 | 0xffe4) => set(&mut self.ctrl, bit(k), ev.down),
            k @ (0xffe9 | 0xffea) => set(&mut self.alt, bit(k), ev.down),
            0xffff | 0xff9f => return ev.down && self.ctrl != 0 && self.alt != 0,
            _ => {}
        }
        false
    }
}

fn set(v: &mut u8, bit: u8, down: bool) {
    if down {
        *v |= bit;
    } else {
        *v &= !bit;
    }
}

/// Captura que acompanha a area de trabalho de entrada: ao trocar
/// (Default para Winlogon e vice-versa) recria a captura interna, pois
/// DXGI e GDI ficam presos a area de trabalho em que nasceram.
pub struct FollowDesktop {
    inner: Box<dyn ScreenCapture>,
    make: fn() -> Result<Box<dyn ScreenCapture>>,
}

impl FollowDesktop {
    /// Envolve `inner`; `make` recria a captura na area de trabalho atual.
    pub fn new(
        inner: Box<dyn ScreenCapture>,
        make: fn() -> Result<Box<dyn ScreenCapture>>,
    ) -> Self {
        Self { inner, make }
    }
}

impl ScreenCapture for FollowDesktop {
    fn size(&self) -> (u16, u16) {
        self.inner.size()
    }

    fn capture(&mut self, fb: &mut Framebuffer) -> Result<bool> {
        if sync_thread_desktop() {
            match (self.make)() {
                Ok(c) => self.inner = c,
                Err(e) => tracing::warn!(%e, "recriando a captura apos troca de area de trabalho"),
            }
            if self.inner.size() != (fb.width(), fb.height()) {
                return Ok(false);
            }
        }
        match self.inner.capture(fb) {
            // falha comum logo apos a troca: tenta recriar na proxima volta
            Err(e) if follow_input_desktop() => {
                tracing::debug!(%e, "captura falhou; recriando");
                match (self.make)() {
                    Ok(c) => {
                        self.inner = c;
                        Ok(self.inner.size() == (fb.width(), fb.height()))
                    }
                    Err(_) => Err(e),
                }
            }
            r => r,
        }
    }

    fn name(&self) -> &'static str {
        self.inner.name()
    }

    fn screens(&self) -> (u8, u8) {
        self.inner.screens()
    }

    fn select_screen(&mut self, index: u8) -> Result<()> {
        self.inner.select_screen(index)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn k(keysym: u32, down: bool) -> KeyEvent {
        KeyEvent { keysym, down }
    }

    #[test]
    fn detecta_ctrl_alt_del() {
        let mut d = SasDetector::default();
        assert!(!d.on_key(k(0xffff, true)), "Delete sozinho");
        assert!(!d.on_key(k(0xffe3, true)));
        assert!(!d.on_key(k(0xffff, true)), "so Ctrl");
        assert!(!d.on_key(k(0xffe9, true)));
        assert!(d.on_key(k(0xffff, true)), "Ctrl+Alt+Del");
        assert!(!d.on_key(k(0xffff, false)), "soltar nao repete");
        assert!(!d.on_key(k(0xffe3, false)));
        assert!(!d.on_key(k(0xffff, true)), "Ctrl solto");
        // lados diferentes: Ctrl direito + Alt esquerdo
        assert!(!d.on_key(k(0xffe4, true)));
        assert!(d.on_key(k(0xff9f, true)), "KP_Delete tambem vale");
    }

    #[test]
    fn sem_acompanhamento_nao_troca() {
        set_follow_input_desktop(false);
        assert!(!sync_thread_desktop());
    }
}
