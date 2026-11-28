//! Com quem o explorador e o recebimento de arquivos acessam o disco.
//!
//! O auxiliar do servico roda como SYSTEM (precisa disso para a tela de
//! login, UAC e Ctrl+Alt+Del). Arquivos, porem, nunca sao tocados como
//! SYSTEM: cada operacao roda **personificando o usuario logado no
//! console** (token de `WTSQueryUserToken`, so na thread da operacao, com
//! `RevertToSelf` garantido). Assim valem as permissoes NTFS do usuario
//! (nada de `C:\Windows\System32\config`, perfis de outros usuarios ou
//! `ProgramData\OpenVNC`), arquivos criados ficam com o usuario como dono
//! e a raiz padrao e o perfil desse usuario (nao o do SYSTEM).
//!
//! Por que personificar e nao mandar os pedidos para a bandeja pelo pipe:
//! a bandeja pode nao estar rodando (ou ter caido), e o pipe passaria a
//! carregar dados arbitrarios do cliente remoto para um processo que o
//! proprio usuario controla. A personificacao fica no mesmo processo, sem
//! um canal novo, e o kernel faz a checagem de acesso.
//!
//! Sem usuario logado (tela de login) ou se o usuario mudar durante a
//! conexao, as operacoes de arquivo sao recusadas. Fora do auxiliar (o
//! servidor rodando como o proprio usuario, ou Linux e macOS) nada muda:
//! usa o token do processo.
//!
//! O confinamento em `files_root` e a checagem de juncoes e links
//! simbolicos continuam no [`crate::fsexplorer`]; a personificacao e uma
//! camada a mais.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

/// Processo e o auxiliar SYSTEM do servico.
static SESSION_HELPER: AtomicBool = AtomicBool::new(false);

/// Marca o processo como auxiliar do servico (chamado uma vez no inicio).
pub fn set_session_helper() {
    SESSION_HELPER.store(true, Ordering::Relaxed);
}

/// Contexto de acesso a arquivos de uma conexao.
pub enum FileUser {
    /// Usa o token do proprio processo (servidor rodando como o usuario).
    Process,
    /// Auxiliar SYSTEM: cada operacao personifica o usuario da sessao.
    #[cfg(windows)]
    Session(win::SessionUser),
    /// Auxiliar SYSTEM sem usuario utilizavel: arquivos desligados.
    Unavailable(String),
}

impl FileUser {
    /// Contexto para uma conexao nova.
    pub fn for_connection() -> FileUser {
        if !SESSION_HELPER.load(Ordering::Relaxed) {
            return FileUser::Process;
        }
        #[cfg(windows)]
        {
            match win::SessionUser::current() {
                Ok(u) => FileUser::Session(u),
                Err(e) => {
                    tracing::info!("arquivos desligados nesta conexao: {e}");
                    FileUser::Unavailable(e)
                }
            }
        }
        #[cfg(not(windows))]
        FileUser::Unavailable("auxiliar so existe no Windows".into())
    }

    /// Ha como acessar arquivos?
    pub fn available(&self) -> bool {
        !matches!(self, FileUser::Unavailable(_))
    }

    /// Perfil do usuario personificado (None = usar o do processo).
    pub fn profile(&self) -> Option<&Path> {
        match self {
            #[cfg(windows)]
            FileUser::Session(u) => Some(u.profile.as_path()),
            _ => None,
        }
    }

    /// Roda `f` como o usuario certo. `f` tem de ser sincrono (nada de
    /// `await` dentro): a personificacao vale so para esta thread.
    pub fn run<T>(&self, f: impl FnOnce() -> T) -> Result<T, String> {
        match self {
            FileUser::Process => Ok(f()),
            #[cfg(windows)]
            FileUser::Session(u) => u.run(f),
            FileUser::Unavailable(e) => Err(format!("arquivos indisponiveis: {e}")),
        }
    }
}

/// Raiz do explorador: `files_root` configurado, senao o perfil do usuario
/// personificado; None = o padrao do processo (perfil do proprio usuario).
pub fn explorer_root(files_root: Option<&Path>, profile: Option<&Path>) -> Option<PathBuf> {
    files_root.or(profile).map(Path::to_path_buf)
}

/// Pasta de recebimento: `files_dir` configurado, senao
/// `<perfil>\Downloads\OpenVNC` do usuario personificado, senao o padrao.
pub fn inbound_dir(files_dir: Option<&Path>, profile: Option<&Path>, default: PathBuf) -> PathBuf {
    match (files_dir, profile) {
        (Some(d), _) => d.to_path_buf(),
        (None, Some(p)) => p.join("Downloads").join("OpenVNC"),
        (None, None) => default,
    }
}

#[cfg(windows)]
#[allow(unsafe_code)]
mod win {
    use std::ffi::OsString;
    use std::os::windows::ffi::OsStringExt;
    use std::path::PathBuf;
    use std::ptr::null_mut;

    use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, HANDLE};
    use windows_sys::Win32::Security::{
        DuplicateTokenEx, RevertToSelf, SecurityImpersonation, TokenImpersonation, TOKEN_DUPLICATE,
        TOKEN_IMPERSONATE, TOKEN_QUERY,
    };
    use windows_sys::Win32::System::RemoteDesktop::WTSQueryUserToken;
    use windows_sys::Win32::System::Threading::SetThreadToken;
    use windows_sys::Win32::UI::Shell::GetUserProfileDirectoryW;

    use crate::trayipc::{current_session, session_user_sid, token_sid};

    struct Owned(HANDLE);

    impl Drop for Owned {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: handle aberto por nos e ainda nao fechado.
                unsafe { CloseHandle(self.0) };
            }
        }
    }

    // SAFETY: o handle de token pode ser usado de qualquer thread.
    unsafe impl Send for Owned {}
    // SAFETY: so lido (SetThreadToken nao altera o token).
    unsafe impl Sync for Owned {}

    /// Usuario do console capturado no inicio da conexao.
    pub struct SessionUser {
        /// Token de personificacao do usuario.
        token: Owned,
        session: u32,
        sid: String,
        /// Perfil canonico do usuario (`C:\Users\<nome>`).
        pub profile: PathBuf,
    }

    impl SessionUser {
        pub fn current() -> Result<SessionUser, String> {
            let session = current_session();
            let mut primary: HANDLE = null_mut();
            // SAFETY: saida valida; exige SeTcbPrivilege (o auxiliar e SYSTEM).
            if unsafe { WTSQueryUserToken(session, &mut primary) } == 0 {
                // SAFETY: sem pre-condicoes.
                let e = unsafe { GetLastError() };
                return Err(format!(
                    "nenhum usuario logado na sessao {session} (erro {e})"
                ));
            }
            let primary = Owned(primary);
            let sid = token_sid(primary.0).ok_or("SID do usuario da sessao")?;
            let mut imp: HANDLE = null_mut();
            // SAFETY: token valido; saida valida; fechado pelo Owned.
            if unsafe {
                DuplicateTokenEx(
                    primary.0,
                    TOKEN_IMPERSONATE | TOKEN_QUERY | TOKEN_DUPLICATE,
                    std::ptr::null(),
                    SecurityImpersonation,
                    TokenImpersonation,
                    &mut imp,
                )
            } == 0
            {
                // SAFETY: sem pre-condicoes.
                let e = unsafe { GetLastError() };
                return Err(format!("DuplicateTokenEx falhou (erro {e})"));
            }
            let token = Owned(imp);
            let profile = profile_dir(primary.0).ok_or("perfil do usuario da sessao")?;
            Ok(SessionUser {
                token,
                session,
                sid,
                profile,
            })
        }

        pub fn run<T>(&self, f: impl FnOnce() -> T) -> Result<T, String> {
            // o mesmo usuario ainda esta logado? (logoff e logon de outro
            // durante a conexao nao herdam o acesso)
            if session_user_sid(self.session).as_deref() != Some(self.sid.as_str()) {
                return Err("o usuario da sessao mudou; reconecte".into());
            }
            // SAFETY: thread atual (nulo); token de personificacao valido.
            if unsafe { SetThreadToken(std::ptr::null(), self.token.0) } == 0 {
                // SAFETY: sem pre-condicoes.
                let e = unsafe { GetLastError() };
                return Err(format!("personificacao do usuario falhou (erro {e})"));
            }
            let _revert = Revert;
            Ok(f())
        }
    }

    /// Volta ao token do processo no fim (inclusive em panic).
    struct Revert;

    impl Drop for Revert {
        fn drop(&mut self) {
            // SAFETY: sem pre-condicoes.
            if unsafe { RevertToSelf() } == 0 {
                // seguir como o usuario numa thread do runtime seria pior
                // que cair: o servico relanca o auxiliar
                tracing::error!("RevertToSelf falhou; encerrando o auxiliar");
                std::process::abort();
            }
        }
    }

    /// Perfil do usuario do token, canonico.
    fn profile_dir(tok: HANDLE) -> Option<PathBuf> {
        let mut n = 0u32;
        // SAFETY: consulta de tamanho com buffer nulo.
        unsafe { GetUserProfileDirectoryW(tok, null_mut(), &mut n) };
        if n == 0 || n > 32 * 1024 {
            return None;
        }
        let mut buf = vec![0u16; n as usize];
        // SAFETY: buffer com `n` posicoes.
        if unsafe { GetUserProfileDirectoryW(tok, buf.as_mut_ptr(), &mut n) } == 0 {
            return None;
        }
        let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        let p = PathBuf::from(OsString::from_wide(&buf[..len]));
        std::fs::canonicalize(&p).ok().filter(|c| c.is_dir())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn processo_comum_roda_direto() {
        // os testes nao sao o auxiliar: token do processo
        let fu = FileUser::for_connection();
        assert!(fu.available());
        assert!(fu.profile().is_none());
        assert_eq!(fu.run(|| 7).unwrap(), 7);
    }

    #[test]
    fn sem_usuario_recusa_tudo() {
        let fu = FileUser::Unavailable("nenhum usuario logado".into());
        assert!(!fu.available());
        let mut ran = false;
        let r = fu.run(|| ran = true);
        assert!(r.is_err());
        assert!(!ran, "a operacao nao pode rodar sem usuario");
    }

    #[test]
    fn raiz_e_pasta_de_recebimento_seguem_o_usuario() {
        let prof = Path::new(r"C:\Users\ana");
        let cfg_root = Path::new(r"D:\Compartilhado");
        // files_root do administrador sempre vence
        assert_eq!(
            explorer_root(Some(cfg_root), Some(prof)).as_deref(),
            Some(cfg_root)
        );
        // senao, o perfil do usuario logado (nunca o do SYSTEM)
        assert_eq!(explorer_root(None, Some(prof)).as_deref(), Some(prof));
        assert_eq!(explorer_root(None, None), None);

        let def = PathBuf::from(r"C:\Windows\System32\config\systemprofile\Downloads\OpenVNC");
        assert_eq!(
            inbound_dir(None, Some(prof), def.clone()),
            prof.join("Downloads").join("OpenVNC")
        );
        let custom = Path::new(r"E:\Recebidos");
        assert_eq!(inbound_dir(Some(custom), Some(prof), def.clone()), custom);
        assert_eq!(inbound_dir(None, None, def.clone()), def);
    }
}
