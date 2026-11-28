//! Bandeja do modo servico do Windows: protocolo do pipe nomeado entre o
//! auxiliar (SYSTEM, sem interface) e o agente da bandeja (usuario logado).
//!
//! O auxiliar cria `\\.\pipe\OpenVNC.Tray.<sessao>` (so local, uma
//! instancia, DACL com SYSTEM e o usuario da sessao) e confere o cliente:
//! mesma sessao, mesmo usuario, mesmo executavel do servico e processo pai
//! igual ao do auxiliar (o proprio servico). Outro processo do usuario nao
//! consegue se passar pela bandeja: ele nao tem como ter o servico como pai
//! (`PROC_THREAD_ATTRIBUTE_PARENT_PROCESS` exige acesso ao processo do
//! servico, que so SYSTEM e administradores tem) e o processo da bandeja e
//! criado com DACL que nega ao usuario abrir, ler ou escrever na memoria
//! dele. O pipe e recriado (com a DACL nova) sempre que o usuario da sessao
//! muda, mesmo que o numero da sessao se repita. O agente faz todos os
//! pedidos; o auxiliar so responde, um pedido por vez:
//!
//! - `Poll`: devolve o estado (nome, porta, clientes, envio, senha de
//!   admin) e as perguntas de aprovacao abertas;
//! - `Answer`: resposta do usuario a uma pergunta;
//! - `SendFile`: nome e conteudo de um arquivo que o agente leu com o token
//!   do usuario (o auxiliar nunca abre caminho escolhido pelo usuario).
//!
//! Quadro: `tag u8`, `tamanho u32 LE`, carga. O tamanho e conferido contra
//! o limite da tag antes de alocar; textos sao `u16 LE` + UTF-8 estrito.
//! Nada vindo do pipe e confiavel: tudo e validado e limitado.
//!
//! Aprovacao falha fechada: sem agente conectado (sem `Poll` recente), sem
//! resposta ou com o agente caindo no meio, a conexao e negada.
#![cfg_attr(not(windows), allow(dead_code))]

use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Limite de um quadro de controle (tudo menos `SendFile`).
pub const MAX_MSG: usize = 64 * 1024;
/// Maior arquivo aceito pelo pipe.
pub const MAX_FILE: usize = 64 * 1024 * 1024;
/// Maior nome de arquivo (bytes UTF-8).
const MAX_NAME: usize = 255;
/// Maior texto de pergunta ou nome do servidor (bytes UTF-8).
const MAX_LABEL: usize = 512;
/// Perguntas abertas listadas num `Poll`.
const MAX_ASKS: usize = 16;
/// Sem `Poll` ha mais que isto, a bandeja e considerada ausente.
const AGENT_STALE: Duration = Duration::from_secs(3);

const T_POLL: u8 = 1;
const T_ANSWER: u8 = 2;
const T_SEND: u8 = 3;
const T_STATUS: u8 = 0x81;
const T_OK: u8 = 0x82;
const T_SENT: u8 = 0x83;

/// Nome do pipe da sessao `session`.
pub fn pipe_name(session: u32) -> String {
    format!(r"\\.\pipe\OpenVNC.Tray.{session}")
}

/// Linha de comando do agente da bandeja.
pub fn agent_cmdline(exe: &Path) -> String {
    format!("\"{}\" --tray-agent", exe.display())
}

/// Estado mostrado na bandeja.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Status {
    /// Nome do servidor.
    pub name: String,
    /// Porta RFB.
    pub port: u16,
    /// Clientes conectados.
    pub clients: u32,
    /// Envio de arquivos habilitado.
    pub send: bool,
    /// Ha senha de administracao.
    pub admin: bool,
    /// Perguntas abertas: (id, texto).
    pub asks: Vec<(u64, String)>,
    /// Numero do ultimo aviso (0 = nenhum); cresce a cada aviso novo.
    pub notice_id: u64,
    /// Texto do ultimo aviso (ex.: Ctrl+Alt+Del recusado).
    pub notice: String,
}

/// Pedido do agente.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Req {
    /// Estado e perguntas abertas.
    Poll,
    /// Resposta a uma pergunta.
    Answer {
        /// Id da pergunta.
        id: u64,
        /// Permitir?
        yes: bool,
    },
    /// Arquivo para oferecer aos clientes.
    SendFile {
        /// Nome (sanitizado de novo no auxiliar).
        name: String,
        /// Conteudo.
        data: Vec<u8>,
    },
}

/// Resposta do auxiliar.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Resp {
    /// Resposta a `Poll`.
    Status(Status),
    /// Resposta a `Answer`.
    Ok,
    /// Resposta a `SendFile`: quantas sessoes receberam a oferta.
    Sent(u32),
}

fn bad(what: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!("pipe da bandeja: {what}"),
    )
}

/// Corta `s` em ate `max` bytes sem quebrar caractere.
fn clip(s: &str, max: usize) -> &str {
    if s.len() <= max {
        return s;
    }
    let mut n = max;
    while !s.is_char_boundary(n) {
        n -= 1;
    }
    &s[..n]
}

fn put_str(out: &mut Vec<u8>, s: &str, max: usize) {
    let s = clip(s, max.min(u16::MAX as usize));
    out.extend_from_slice(&(s.len() as u16).to_le_bytes());
    out.extend_from_slice(s.as_bytes());
}

/// Leitor de carga com limites.
struct Cur<'a>(&'a [u8]);

impl<'a> Cur<'a> {
    fn take(&mut self, n: usize) -> io::Result<&'a [u8]> {
        if self.0.len() < n {
            return Err(bad("carga curta"));
        }
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Ok(a)
    }
    fn u8(&mut self) -> io::Result<u8> {
        Ok(self.take(1)?[0])
    }
    fn bool(&mut self) -> io::Result<bool> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(bad("booleano invalido")),
        }
    }
    fn u16(&mut self) -> io::Result<u16> {
        Ok(u16::from_le_bytes(
            self.take(2)?.try_into().unwrap_or_default(),
        ))
    }
    fn u32(&mut self) -> io::Result<u32> {
        Ok(u32::from_le_bytes(
            self.take(4)?.try_into().unwrap_or_default(),
        ))
    }
    fn u64(&mut self) -> io::Result<u64> {
        Ok(u64::from_le_bytes(
            self.take(8)?.try_into().unwrap_or_default(),
        ))
    }
    fn str(&mut self, max: usize) -> io::Result<String> {
        let n = self.u16()? as usize;
        if n > max {
            return Err(bad("texto longo demais"));
        }
        let b = self.take(n)?;
        String::from_utf8(b.to_vec()).map_err(|_| bad("texto nao e UTF-8"))
    }
    fn end(&self) -> io::Result<()> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(bad("bytes sobrando"))
        }
    }
}

/// Escreve um quadro.
pub fn write_frame<W: Write>(w: &mut W, tag: u8, payload: &[u8]) -> io::Result<()> {
    let len = u32::try_from(payload.len()).map_err(|_| bad("quadro grande demais"))?;
    let mut head = [0u8; 5];
    head[0] = tag;
    head[1..].copy_from_slice(&len.to_le_bytes());
    w.write_all(&head)?;
    w.write_all(payload)?;
    w.flush()
}

/// Le um quadro; `limit` diz o tamanho maximo de cada tag aceita (None =
/// tag recusada). O tamanho e conferido antes de alocar.
pub fn read_frame<R: Read>(
    r: &mut R,
    limit: impl Fn(u8) -> Option<usize>,
) -> io::Result<(u8, Vec<u8>)> {
    let mut head = [0u8; 5];
    r.read_exact(&mut head)?;
    let tag = head[0];
    let len = u32::from_le_bytes([head[1], head[2], head[3], head[4]]) as usize;
    let max = limit(tag).ok_or_else(|| bad("tag desconhecida"))?;
    if len > max {
        return Err(bad("quadro acima do limite"));
    }
    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf)?;
    Ok((tag, buf))
}

impl Req {
    fn limit(tag: u8) -> Option<usize> {
        match tag {
            T_POLL | T_ANSWER => Some(MAX_MSG),
            T_SEND => Some(MAX_FILE + MAX_NAME + 16),
            _ => None,
        }
    }

    /// Codifica (tag, carga).
    pub fn encode(&self) -> (u8, Vec<u8>) {
        let mut p = Vec::new();
        let tag = match self {
            Req::Poll => T_POLL,
            Req::Answer { id, yes } => {
                p.extend_from_slice(&id.to_le_bytes());
                p.push(u8::from(*yes));
                T_ANSWER
            }
            Req::SendFile { name, data } => {
                put_str(&mut p, name, MAX_NAME);
                p.extend_from_slice(&(data.len() as u64).to_le_bytes());
                p.extend_from_slice(data);
                T_SEND
            }
        };
        (tag, p)
    }

    /// Decodifica uma carga ja limitada por `read_frame`.
    pub fn decode(tag: u8, b: &[u8]) -> io::Result<Req> {
        let mut c = Cur(b);
        let r = match tag {
            T_POLL => Req::Poll,
            T_ANSWER => Req::Answer {
                id: c.u64()?,
                yes: c.bool()?,
            },
            T_SEND => {
                let name = c.str(MAX_NAME)?;
                let n = c.u64()?;
                if n > MAX_FILE as u64 {
                    return Err(bad("arquivo acima do limite"));
                }
                Req::SendFile {
                    name,
                    data: c.take(n as usize)?.to_vec(),
                }
            }
            _ => return Err(bad("tag desconhecida")),
        };
        c.end()?;
        Ok(r)
    }

    /// Escreve o pedido.
    pub fn write_to<W: Write>(&self, w: &mut W) -> io::Result<()> {
        let (t, p) = self.encode();
        write_frame(w, t, &p)
    }

    /// Le um pedido.
    pub fn read_from<R: Read>(r: &mut R) -> io::Result<Req> {
        let (t, p) = read_frame(r, Req::limit)?;
        Req::decode(t, &p)
    }
}

impl Resp {
    fn limit(tag: u8) -> Option<usize> {
        matches!(tag, T_STATUS | T_OK | T_SENT).then_some(MAX_MSG)
    }

    /// Codifica (tag, carga).
    pub fn encode(&self) -> (u8, Vec<u8>) {
        let mut p = Vec::new();
        let tag = match self {
            Resp::Status(s) => {
                put_str(&mut p, &s.name, MAX_LABEL);
                p.extend_from_slice(&s.port.to_le_bytes());
                p.extend_from_slice(&s.clients.to_le_bytes());
                p.push(u8::from(s.send));
                p.push(u8::from(s.admin));
                let asks = &s.asks[..s.asks.len().min(MAX_ASKS)];
                p.push(asks.len() as u8);
                for (id, label) in asks {
                    p.extend_from_slice(&id.to_le_bytes());
                    put_str(&mut p, label, MAX_LABEL);
                }
                p.extend_from_slice(&s.notice_id.to_le_bytes());
                put_str(&mut p, &s.notice, MAX_LABEL);
                T_STATUS
            }
            Resp::Ok => T_OK,
            Resp::Sent(n) => {
                p.extend_from_slice(&n.to_le_bytes());
                T_SENT
            }
        };
        (tag, p)
    }

    /// Decodifica uma carga ja limitada por `read_frame`.
    pub fn decode(tag: u8, b: &[u8]) -> io::Result<Resp> {
        let mut c = Cur(b);
        let r = match tag {
            T_STATUS => {
                let name = c.str(MAX_LABEL)?;
                let port = c.u16()?;
                let clients = c.u32()?;
                let send = c.bool()?;
                let admin = c.bool()?;
                let n = c.u8()? as usize;
                if n > MAX_ASKS {
                    return Err(bad("perguntas demais"));
                }
                let mut asks = Vec::with_capacity(n);
                for _ in 0..n {
                    asks.push((c.u64()?, c.str(MAX_LABEL)?));
                }
                let notice_id = c.u64()?;
                let notice = c.str(MAX_LABEL)?;
                Resp::Status(Status {
                    name,
                    port,
                    clients,
                    send,
                    admin,
                    asks,
                    notice_id,
                    notice,
                })
            }
            T_OK => Resp::Ok,
            T_SENT => Resp::Sent(c.u32()?),
            _ => return Err(bad("tag desconhecida")),
        };
        c.end()?;
        Ok(r)
    }

    /// Escreve a resposta.
    pub fn write_to<W: Write>(&self, w: &mut W) -> io::Result<()> {
        let (t, p) = self.encode();
        write_frame(w, t, &p)
    }

    /// Le uma resposta.
    pub fn read_from<R: Read>(r: &mut R) -> io::Result<Resp> {
        let (t, p) = read_frame(r, Resp::limit)?;
        Resp::decode(t, &p)
    }
}

/// Nome de arquivo vindo do pipe: so o ultimo componente, sem controles,
/// limitado e aprovado por `sanitize_file_name` (sem `..`, `:`, nomes
/// reservados do Windows).
pub fn sanitize_send_name(raw: &str) -> Option<String> {
    let base = raw.rsplit(['/', '\\']).next().unwrap_or("");
    let base: String = base.chars().filter(|c| !c.is_control()).collect();
    let base = clip(base.trim(), 200);
    openvnc_protocol::sanitize_file_name(base).ok()
}

/// Texto que veio do pipe para mostrar ao usuario: sem controles exceto
/// quebra de linha, limitado.
pub fn sanitize_label(raw: &str) -> String {
    raw.chars()
        .filter(|c| !c.is_control() || *c == '\n')
        .take(256)
        .collect()
}

/// Uma pergunta aberta no auxiliar.
struct AskItem {
    id: u64,
    label: String,
    answer: Option<bool>,
}

/// Perguntas abertas e sinal de vida da bandeja (lado do auxiliar).
#[derive(Default)]
pub struct Asks {
    next: u64,
    items: Vec<AskItem>,
    seen: Option<Instant>,
}

impl Asks {
    /// A bandeja fez `Poll` ha pouco?
    pub fn alive(&self) -> bool {
        self.seen.is_some_and(|t| t.elapsed() < AGENT_STALE)
    }
    /// Registra um `Poll`.
    pub fn touch(&mut self) {
        self.seen = Some(Instant::now());
    }
    /// A bandeja desconectou.
    pub fn gone(&mut self) {
        self.seen = None;
    }
    fn open(&mut self, label: &str) -> Option<u64> {
        if self.items.len() >= MAX_ASKS {
            return None;
        }
        self.next += 1;
        self.items.push(AskItem {
            id: self.next,
            label: clip(label, MAX_LABEL).to_string(),
            answer: None,
        });
        Some(self.next)
    }
    /// Perguntas sem resposta (vao no `Status`).
    pub fn pending(&self) -> Vec<(u64, String)> {
        self.items
            .iter()
            .filter(|i| i.answer.is_none())
            .map(|i| (i.id, i.label.clone()))
            .collect()
    }
    /// Resposta da bandeja; ids desconhecidos ou ja respondidos sao
    /// ignorados.
    pub fn answer(&mut self, id: u64, yes: bool) {
        if let Some(i) = self
            .items
            .iter_mut()
            .find(|i| i.id == id && i.answer.is_none())
        {
            i.answer = Some(yes);
        }
    }
    fn take(&mut self, id: u64) -> Option<bool> {
        let i = self.items.iter().position(|i| i.id == id)?;
        let a = self.items[i].answer?;
        self.items.remove(i);
        Some(a)
    }
    fn drop_id(&mut self, id: u64) {
        self.items.retain(|i| i.id != id);
    }
}

/// Perguntas do auxiliar deste processo.
pub static ASKS: Mutex<Asks> = Mutex::new(Asks {
    next: 0,
    items: Vec::new(),
    seen: None,
});

fn lock(a: &Mutex<Asks>) -> std::sync::MutexGuard<'_, Asks> {
    a.lock().unwrap_or_else(|e| e.into_inner())
}

/// Pergunta a bandeja do usuario. Nega sem bandeja conectada, sem
/// resposta em `timeout` (mais folga) ou se a bandeja cair.
pub async fn ask_with(asks: &Mutex<Asks>, label: &str, timeout: Duration) -> bool {
    let id = {
        let mut g = lock(asks);
        if !g.alive() {
            drop(g);
            tracing::warn!("aprovacao local: nenhuma bandeja conectada; conexao negada");
            return false;
        }
        match g.open(label) {
            Some(id) => id,
            None => {
                tracing::warn!("aprovacao local: perguntas demais; conexao negada");
                return false;
            }
        }
    };
    let deadline = Instant::now() + timeout + Duration::from_secs(5);
    loop {
        {
            let mut g = lock(asks);
            if let Some(a) = g.take(id) {
                return a;
            }
            if !g.alive() || Instant::now() >= deadline {
                g.drop_id(id);
                drop(g);
                tracing::warn!("aprovacao local: sem resposta da bandeja; conexao negada");
                return false;
            }
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

/// Grava o arquivo recebido em `outbox/<n>/<nome>` (diretorio do estado,
/// so SYSTEM e administradores) e devolve o caminho. Mantem so as ultimas
/// entradas.
pub fn stage_file(outbox: &Path, seq: u64, name: &str, data: &[u8]) -> io::Result<PathBuf> {
    const KEEP: u64 = 4;
    let name = sanitize_send_name(name).ok_or_else(|| bad("nome de arquivo invalido"))?;
    if data.len() > MAX_FILE {
        return Err(bad("arquivo acima do limite"));
    }
    std::fs::create_dir_all(outbox)?;
    if seq >= KEEP {
        let _ = std::fs::remove_dir_all(outbox.join((seq - KEEP).to_string()));
    }
    let dir = outbox.join(seq.to_string());
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir(&dir)?;
    // defesa extra: a pasta ja e protegida pelo instalador, mas o auxiliar
    // roda como SYSTEM e nao deve seguir juncao ou link simbolico
    for p in [outbox, dir.as_path()] {
        if std::fs::symlink_metadata(p)?.file_type().is_symlink() {
            return Err(bad("pasta de saida e um link"));
        }
    }
    let path = dir.join(name);
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&path)?;
    f.write_all(data)?;
    Ok(path)
}

/// Dados fixos do auxiliar para o `Status`.
pub struct HelperInfo {
    /// Nome do servidor.
    pub name: String,
    /// Porta RFB.
    pub port: u16,
    /// Ha senha de administracao.
    pub admin: bool,
    /// Onde guardar arquivos recebidos da bandeja.
    pub outbox: PathBuf,
}

/// Atende um pedido no auxiliar.
pub fn handle(req: Req, info: &HelperInfo, seq: &mut u64) -> Resp {
    match req {
        Req::Poll => {
            let (notice_id, notice) = crate::notice::last();
            let mut g = lock(&ASKS);
            g.touch();
            Resp::Status(Status {
                name: info.name.clone(),
                port: info.port,
                clients: crate::tray::CLIENTS.load(std::sync::atomic::Ordering::Relaxed) as u32,
                send: crate::files::sending_enabled(),
                admin: info.admin,
                asks: g.pending(),
                notice_id,
                notice,
            })
        }
        Req::Answer { id, yes } => {
            lock(&ASKS).answer(id, yes);
            Resp::Ok
        }
        Req::SendFile { name, data } => {
            if !crate::files::sending_enabled() {
                return Resp::Sent(0);
            }
            let s = *seq;
            *seq += 1;
            match stage_file(&info.outbox, s, &name, &data) {
                Ok(p) => {
                    tracing::info!(file = %p.display(), "arquivo recebido da bandeja");
                    Resp::Sent(crate::files::offer_file(p) as u32)
                }
                Err(e) => {
                    tracing::warn!("arquivo da bandeja recusado: {e}");
                    Resp::Sent(0)
                }
            }
        }
    }
}

/// Mesmo arquivo? Compara caminhos ja canonicos sem caixa (NTFS nao
/// diferencia maiusculas) e sem o prefixo `\\?\`.
pub fn same_exe(a: &Path, b: &Path) -> bool {
    fn norm(p: &Path) -> String {
        let s = p.to_string_lossy();
        let s = s.strip_prefix(r"\\?\").unwrap_or(&s);
        s.replace('/', "\\").to_lowercase()
    }
    norm(a) == norm(b)
}

/// Confere a origem do cliente do pipe: mesmo executavel do auxiliar e
/// mesmo processo pai (o servico). `client_parent` None = processo nao
/// encontrado na lista.
pub fn check_origin(
    client_exe: &Path,
    client_parent: Option<u32>,
    our_exe: &Path,
    our_parent: u32,
) -> Result<(), String> {
    if !same_exe(client_exe, our_exe) {
        return Err(format!(
            "executavel do cliente ({}) nao e o do servico",
            client_exe.display()
        ));
    }
    match client_parent {
        Some(p) if p == our_parent => Ok(()),
        Some(p) => Err(format!(
            "processo pai do cliente ({p}) nao e o servico ({our_parent})"
        )),
        None => Err("processo pai do cliente desconhecido".into()),
    }
}

/// Decide se o aviso do `Status` e novo para a bandeja. O primeiro estado
/// (ou o primeiro depois de reconectar a um auxiliar reiniciado, cujo numero
/// voltou) so marca a base, sem mostrar.
pub fn new_notice(last: &mut Option<u64>, id: u64, text: &str) -> Option<String> {
    let prev = last.replace(id);
    match prev {
        Some(p) if id > p => Some(sanitize_label(text)).filter(|t| !t.is_empty()),
        _ => None,
    }
}

#[cfg(windows)]
pub use win::{run_agent, serve_helper};

/// Ponte Win32: pipe nomeado (auxiliar e agente).
#[cfg(windows)]
#[allow(unsafe_code)]
mod win {
    use super::{handle, sanitize_label, HelperInfo, Req, Resp, Status, ASKS};
    use std::ffi::OsString;
    use std::io;
    use std::os::windows::ffi::OsStringExt;
    use std::path::PathBuf;
    use std::ptr::{null, null_mut};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Mutex;
    use std::time::Duration;

    use windows_sys::Win32::Foundation::{
        CloseHandle, GetLastError, LocalFree, ERROR_BROKEN_PIPE, ERROR_PIPE_CONNECTED, HANDLE,
        INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::Security::Authorization::{
        ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
        GetSecurityInfo, SDDL_REVISION_1, SE_KERNEL_OBJECT,
    };
    use windows_sys::Win32::Security::{
        GetTokenInformation, IsWellKnownSid, TokenUser, WinLocalSystemSid,
        OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, SECURITY_ATTRIBUTES, TOKEN_QUERY,
        TOKEN_USER,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, ReadFile, WriteFile, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_GENERIC_READ,
        FILE_WRITE_DATA, OPEN_EXISTING, PIPE_ACCESS_DUPLEX, SECURITY_IDENTIFICATION,
        SECURITY_SQOS_PRESENT,
    };
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };
    use windows_sys::Win32::System::Pipes::{
        ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, GetNamedPipeClientProcessId,
        GetNamedPipeClientSessionId, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS,
        PIPE_TYPE_BYTE, PIPE_WAIT,
    };
    use windows_sys::Win32::System::RemoteDesktop::{ProcessIdToSessionId, WTSQueryUserToken};
    use windows_sys::Win32::System::Threading::{
        GetCurrentProcessId, OpenProcess, OpenProcessToken, QueryFullProcessImageNameW,
        PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE,
    };

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(Some(0)).collect()
    }

    /// Handle fechado no drop.
    struct Owned(HANDLE);

    impl Drop for Owned {
        fn drop(&mut self) {
            if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
                // SAFETY: handle aberto por nos e ainda nao fechado.
                unsafe { CloseHandle(self.0) };
            }
        }
    }

    // SAFETY: um HANDLE de pipe pode ser usado de qualquer thread; o acesso
    // e serializado pelo Mutex de quem o guarda.
    unsafe impl Send for Owned {}

    /// Leitura e escrita sincronas no handle do pipe.
    struct PipeIo<'a>(&'a Owned);

    impl io::Read for PipeIo<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let mut n = 0u32;
            let len = buf.len().min(u32::MAX as usize) as u32;
            // SAFETY: handle valido; buffer com o tamanho informado; sem
            // OVERLAPPED (handle sincrono).
            let ok = unsafe { ReadFile(self.0 .0, buf.as_mut_ptr(), len, &mut n, null_mut()) };
            if ok == 0 {
                // SAFETY: sem pre-condicoes.
                let e = unsafe { GetLastError() };
                if e == ERROR_BROKEN_PIPE {
                    return Ok(0);
                }
                return Err(io::Error::from_raw_os_error(e as i32));
            }
            Ok(n as usize)
        }
    }

    impl io::Write for PipeIo<'_> {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            let mut n = 0u32;
            let len = buf.len().min(1 << 20) as u32;
            // SAFETY: handle valido; buffer com o tamanho informado.
            let ok = unsafe { WriteFile(self.0 .0, buf.as_ptr(), len, &mut n, null_mut()) };
            if ok == 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(n as usize)
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    pub(crate) fn current_session() -> u32 {
        let mut s = u32::MAX;
        // SAFETY: ponteiro de saida valido.
        unsafe { ProcessIdToSessionId(GetCurrentProcessId(), &mut s) };
        s
    }

    /// SID (texto `S-1-5-...`) do usuario do token.
    pub(crate) fn token_sid(tok: HANDLE) -> Option<String> {
        let mut need = 0u32;
        // SAFETY: consulta de tamanho com buffer nulo.
        unsafe { GetTokenInformation(tok, TokenUser, null_mut(), 0, &mut need) };
        if need == 0 || need > 4096 {
            return None;
        }
        let mut buf = vec![0u64; (need as usize).div_ceil(8)];
        // SAFETY: buffer alinhado com pelo menos `need` bytes.
        if unsafe { GetTokenInformation(tok, TokenUser, buf.as_mut_ptr().cast(), need, &mut need) }
            == 0
        {
            return None;
        }
        // SAFETY: a API preencheu um TOKEN_USER no inicio do buffer.
        let sid: PSID = unsafe { (*(buf.as_ptr() as *const TOKEN_USER)).User.Sid };
        sid_string(sid)
    }

    fn sid_string(sid: PSID) -> Option<String> {
        let mut s: windows_sys::core::PWSTR = null_mut();
        // SAFETY: SID valido (do buffer vivo do chamador); saida valida.
        if unsafe { ConvertSidToStringSidW(sid, &mut s) } == 0 || s.is_null() {
            return None;
        }
        let mut n = 0usize;
        // SAFETY: texto terminado em zero alocado pela API.
        let out = unsafe {
            while *s.add(n) != 0 {
                n += 1;
            }
            String::from_utf16_lossy(std::slice::from_raw_parts(s, n))
        };
        // SAFETY: memoria alocada pela API com LocalAlloc.
        unsafe { LocalFree(s.cast()) };
        Some(out)
    }

    /// SID do usuario logado na sessao (None = tela de login).
    pub(crate) fn session_user_sid(session: u32) -> Option<String> {
        let mut tok: HANDLE = null_mut();
        // SAFETY: saida valida; exige SeTcbPrivilege (o auxiliar e SYSTEM).
        if unsafe { WTSQueryUserToken(session, &mut tok) } == 0 {
            return None;
        }
        let tok = Owned(tok);
        token_sid(tok.0)
    }

    /// So caracteres de um SID textual (vai dentro do SDDL).
    fn valid_sid_text(s: &str) -> bool {
        s.starts_with("S-1-")
            && s.chars()
                .all(|c| c.is_ascii_digit() || c == '-' || c == 'S')
    }

    /// Cria a instancia unica do pipe com DACL: SYSTEM tudo; o usuario so
    /// le e escreve dados (sem FILE_APPEND_DATA, que criaria instancias).
    fn create_pipe(name: &[u16], user: &str) -> io::Result<Owned> {
        if !valid_sid_text(user) {
            return Err(io::Error::other("SID invalido"));
        }
        let sddl = wide(&format!("D:P(A;;GA;;;SY)(A;;0x12008b;;;{user})"));
        let mut sd: PSECURITY_DESCRIPTOR = null_mut();
        // SAFETY: SDDL terminado em zero; saida valida; liberada abaixo.
        if unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                null_mut(),
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        let sa = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd,
            bInheritHandle: 0,
        };
        // SAFETY: nome terminado em zero; `sa` e `sd` vivos ate o retorno.
        let h = unsafe {
            CreateNamedPipeW(
                name.as_ptr(),
                PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                1,
                64 * 1024,
                64 * 1024,
                0,
                &sa,
            )
        };
        let err = io::Error::last_os_error();
        // SAFETY: descritor alocado pela API com LocalAlloc.
        unsafe { LocalFree(sd) };
        if h == INVALID_HANDLE_VALUE {
            return Err(err);
        }
        Ok(Owned(h))
    }

    /// Processo pai de `pid` (lista do Toolhelp).
    fn parent_pid(pid: u32) -> Option<u32> {
        // SAFETY: sem pre-condicoes; handle fechado pelo Owned.
        let snap = Owned(unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) });
        if snap.0.is_null() || snap.0 == INVALID_HANDLE_VALUE {
            return None;
        }
        // SAFETY: estrutura POD; dwSize preenchido abaixo.
        let mut e: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
        e.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
        // SAFETY: snapshot valido; `e` com dwSize correto.
        let mut ok = unsafe { Process32FirstW(snap.0, &mut e) } != 0;
        while ok {
            if e.th32ProcessID == pid {
                return Some(e.th32ParentProcessID);
            }
            // SAFETY: idem.
            ok = unsafe { Process32NextW(snap.0, &mut e) } != 0;
        }
        None
    }

    /// Caminho do executavel do processo (aberto com QUERY_LIMITED).
    fn image_path(proc: HANDLE) -> Option<PathBuf> {
        let mut buf = vec![0u16; 32 * 1024];
        let mut n = buf.len() as u32;
        // SAFETY: handle valido; buffer com `n` posicoes.
        if unsafe { QueryFullProcessImageNameW(proc, PROCESS_NAME_WIN32, buf.as_mut_ptr(), &mut n) }
            == 0
        {
            return None;
        }
        let p = PathBuf::from(OsString::from_wide(&buf[..n as usize]));
        Some(std::fs::canonicalize(&p).unwrap_or(p))
    }

    /// Quem pode ser a bandeja: o mesmo executavel deste auxiliar, filho do
    /// mesmo pai (o servico). Guarda um handle do pai: enquanto ele esta
    /// aberto o PID do servico nao pode ser reutilizado por outro processo.
    struct Origin {
        exe: PathBuf,
        parent: u32,
        _parent_handle: Owned,
    }

    impl Origin {
        fn load() -> Result<Origin, String> {
            let exe = std::env::current_exe().map_err(|e| format!("executavel: {e}"))?;
            let exe = std::fs::canonicalize(&exe).unwrap_or(exe);
            // SAFETY: sem pre-condicoes.
            let me = unsafe { GetCurrentProcessId() };
            let parent = parent_pid(me).ok_or("processo pai do auxiliar nao encontrado")?;
            // SAFETY: so consulta e espera; handle fechado pelo Owned.
            let h = Owned(unsafe {
                OpenProcess(
                    PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
                    0,
                    parent,
                )
            });
            if h.0.is_null() {
                return Err(format!("OpenProcess do pai ({parent}) falhou"));
            }
            // o pai tem de ser o servico (mesmo executavel), senao o PID
            // anotado pode ser de qualquer um
            let pexe = image_path(h.0).ok_or("caminho do processo pai")?;
            if !super::same_exe(&pexe, &exe) {
                return Err(format!(
                    "o auxiliar nao foi iniciado pelo servico (pai: {})",
                    pexe.display()
                ));
            }
            Ok(Origin {
                exe,
                parent,
                _parent_handle: h,
            })
        }
    }

    /// Confere o cliente: mesma sessao, mesmo usuario da sessao, mesmo
    /// executavel e mesmo pai (o servico).
    fn verify_client(
        pipe: &Owned,
        session: u32,
        user: &str,
        origin: &Origin,
    ) -> Result<(), String> {
        let mut s = u32::MAX;
        // SAFETY: handle de pipe conectado; saida valida.
        if unsafe { GetNamedPipeClientSessionId(pipe.0, &mut s) } == 0 || s != session {
            return Err(format!("cliente de outra sessao ({s})"));
        }
        let mut pid = 0u32;
        // SAFETY: idem.
        if unsafe { GetNamedPipeClientProcessId(pipe.0, &mut pid) } == 0 {
            return Err("sem pid do cliente".into());
        }
        // SAFETY: so consulta; handle fechado pelo Owned.
        let proc = Owned(unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) });
        if proc.0.is_null() {
            return Err(format!("OpenProcess({pid}) falhou"));
        }
        let mut tok: HANDLE = null_mut();
        // SAFETY: processo valido; saida valida.
        if unsafe { OpenProcessToken(proc.0, TOKEN_QUERY, &mut tok) } == 0 {
            return Err("OpenProcessToken do cliente falhou".into());
        }
        let tok = Owned(tok);
        match token_sid(tok.0) {
            Some(sid) if sid == user => {}
            _ => return Err(format!("cliente (pid {pid}) nao e o usuario da sessao")),
        }
        // `proc` continua aberto: o PID do cliente nao muda de dono durante
        // as conferencias abaixo
        let exe = image_path(proc.0).ok_or_else(|| format!("caminho do cliente (pid {pid})"))?;
        super::check_origin(&exe, parent_pid(pid), &origin.exe, origin.parent)
            .map_err(|e| format!("cliente (pid {pid}): {e}"))
    }

    /// SID para o qual o pipe atual foi criado (None = sem pipe).
    static PIPE_SID: Mutex<Option<String>> = Mutex::new(None);
    /// O usuario da sessao mudou desde a criacao do pipe.
    static STALE: AtomicBool = AtomicBool::new(false);

    /// Vigia: a cada 2 s confere se o usuario da sessao ainda e o do pipe.
    /// Se mudou (logoff e logon, mesmo com o numero da sessao repetido),
    /// marca o pipe como velho e o "cutuca" abrindo-o como cliente (SYSTEM
    /// tem acesso), para soltar o `ConnectNamedPipe` bloqueado.
    fn watch_user(session: u32, name: Vec<u16>) {
        loop {
            std::thread::sleep(Duration::from_secs(2));
            let pipe_sid = PIPE_SID.lock().unwrap_or_else(|e| e.into_inner()).clone();
            let Some(pipe_sid) = pipe_sid else { continue };
            if session_user_sid(session).as_deref() == Some(pipe_sid.as_str()) {
                continue;
            }
            if !STALE.swap(true, Ordering::SeqCst) {
                tracing::info!("usuario da sessao mudou; recriando o pipe da bandeja");
            }
            // SAFETY: nome terminado em zero; handle fechado logo em seguida.
            let h = unsafe {
                CreateFileW(
                    name.as_ptr(),
                    FILE_GENERIC_READ | FILE_WRITE_DATA,
                    0,
                    null(),
                    OPEN_EXISTING,
                    SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
                    null_mut(),
                )
            };
            drop(Owned(h));
        }
    }

    /// Sobe a thread do servidor do pipe no auxiliar.
    pub fn serve_helper(info: HelperInfo) {
        std::thread::Builder::new()
            .name("tray-pipe".into())
            .spawn(move || server_loop(info))
            .ok();
    }

    fn server_loop(info: HelperInfo) {
        let session = current_session();
        let name = wide(&super::pipe_name(session));
        let _ = std::fs::remove_dir_all(&info.outbox);
        // falha fechada: sem saber quem e o servico, nenhuma bandeja entra
        let origin = match Origin::load() {
            Ok(o) => o,
            Err(e) => {
                tracing::error!("pipe da bandeja desligado: {e}");
                return;
            }
        };
        {
            let name = name.clone();
            std::thread::Builder::new()
                .name("tray-pipe-vigia".into())
                .spawn(move || watch_user(session, name))
                .ok();
        }
        let mut seq = 0u64;
        let mut warned = false;
        loop {
            let Some(user) = session_user_sid(session) else {
                std::thread::sleep(Duration::from_secs(2));
                continue;
            };
            *PIPE_SID.lock().unwrap_or_else(|e| e.into_inner()) = Some(user.clone());
            STALE.store(false, Ordering::SeqCst);
            let pipe = match create_pipe(&name, &user) {
                Ok(p) => p,
                Err(e) => {
                    if !warned {
                        tracing::warn!("pipe da bandeja nao criado: {e}");
                        warned = true;
                    }
                    std::thread::sleep(Duration::from_secs(2));
                    continue;
                }
            };
            warned = false;
            // SAFETY: pipe valido e sincrono; bloqueia ate um cliente.
            let ok = unsafe { ConnectNamedPipe(pipe.0, null_mut()) } != 0
                // SAFETY: sem pre-condicoes.
                || unsafe { GetLastError() } == ERROR_PIPE_CONNECTED;
            // usuario trocou enquanto esperava: o pipe (e a DACL) e do
            // usuario antigo; recria sem atender ninguem
            let stale = STALE.load(Ordering::SeqCst)
                || session_user_sid(session).as_deref() != Some(user.as_str());
            if ok && stale {
                // SAFETY: pipe valido.
                unsafe { DisconnectNamedPipe(pipe.0) };
            } else if ok {
                match verify_client(&pipe, session, &user, &origin) {
                    Ok(()) => {
                        tracing::info!("bandeja conectada ao pipe");
                        let mut io = PipeIo(&pipe);
                        loop {
                            let req = match Req::read_from(&mut io) {
                                Ok(r) => r,
                                Err(e) => {
                                    tracing::info!("bandeja desconectou: {e}");
                                    break;
                                }
                            };
                            if STALE.load(Ordering::SeqCst) {
                                tracing::info!("usuario da sessao mudou; bandeja antiga desligada");
                                break;
                            }
                            let resp = handle(req, &info, &mut seq);
                            if resp.write_to(&mut io).is_err() {
                                break;
                            }
                        }
                    }
                    Err(e) => tracing::warn!("cliente do pipe recusado: {e}"),
                }
                // SAFETY: pipe valido.
                unsafe { DisconnectNamedPipe(pipe.0) };
            } else {
                std::thread::sleep(Duration::from_secs(1));
            }
            ASKS.lock().unwrap_or_else(|e| e.into_inner()).gone();
            *PIPE_SID.lock().unwrap_or_else(|e| e.into_inner()) = None;
            drop(pipe);
        }
    }

    /// Dono do pipe e LocalSystem? (evita falar com um pipe falso criado
    /// por outro processo do usuario antes do auxiliar).
    fn owned_by_system(h: &Owned) -> bool {
        let mut owner: PSID = null_mut();
        let mut sd: PSECURITY_DESCRIPTOR = null_mut();
        // SAFETY: handle valido aberto com READ_CONTROL (FILE_GENERIC_READ);
        // `owner` aponta para dentro de `sd`, liberado abaixo.
        let e = unsafe {
            GetSecurityInfo(
                h.0,
                SE_KERNEL_OBJECT,
                OWNER_SECURITY_INFORMATION,
                &mut owner,
                null_mut(),
                null_mut(),
                null_mut(),
                &mut sd,
            )
        };
        if e != 0 {
            return false;
        }
        // SAFETY: `owner` valido enquanto `sd` vive.
        let sys = !owner.is_null() && unsafe { IsWellKnownSid(owner, WinLocalSystemSid) } != 0;
        // SAFETY: alocado pela API com LocalAlloc.
        unsafe { LocalFree(sd) };
        sys
    }

    fn connect(name: &[u16]) -> io::Result<Owned> {
        // SAFETY: nome terminado em zero; SQOS de identificacao impede que
        // o servidor se passe pelo usuario.
        let h = unsafe {
            CreateFileW(
                name.as_ptr(),
                FILE_GENERIC_READ | FILE_WRITE_DATA,
                0,
                null(),
                OPEN_EXISTING,
                SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
                null_mut(),
            )
        };
        if h == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        let h = Owned(h);
        if !owned_by_system(&h) {
            return Err(io::Error::other("pipe nao pertence ao SYSTEM"));
        }
        Ok(h)
    }

    /// Conexao do agente com o auxiliar.
    static CONN: Mutex<Option<Owned>> = Mutex::new(None);
    /// Ultimo estado recebido (None = sem conexao).
    static REMOTE: Mutex<Option<Status>> = Mutex::new(None);

    /// Ultimo estado recebido pelo agente.
    pub fn remote_status() -> Option<Status> {
        REMOTE.lock().ok().and_then(|g| g.clone())
    }

    fn request(req: &Req) -> Option<Resp> {
        let mut g = CONN.lock().unwrap_or_else(|e| e.into_inner());
        let h = g.as_ref()?;
        let mut io = PipeIo(h);
        let r = req.write_to(&mut io).and_then(|_| Resp::read_from(&mut io));
        match r {
            Ok(r) => Some(r),
            Err(e) => {
                tracing::info!("pipe da bandeja caiu: {e}");
                *g = None;
                None
            }
        }
    }

    /// Le o arquivo com o token do usuario (este processo) e manda ao
    /// auxiliar. Devolve quantos clientes receberam a oferta.
    pub fn send_file(path: &std::path::Path) -> Result<usize, String> {
        use std::io::Read as _;
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .and_then(|n| super::sanitize_send_name(&n))
            .ok_or("nome de arquivo invalido")?;
        let f = std::fs::File::open(path).map_err(|e| format!("abrindo o arquivo: {e}"))?;
        let mut data = Vec::new();
        f.take(super::MAX_FILE as u64 + 1)
            .read_to_end(&mut data)
            .map_err(|e| format!("lendo o arquivo: {e}"))?;
        if data.len() > super::MAX_FILE {
            return Err(format!(
                "arquivo acima do limite de {} MiB",
                super::MAX_FILE >> 20
            ));
        }
        match request(&Req::SendFile { name, data }) {
            Some(Resp::Sent(n)) => Ok(n as usize),
            Some(_) => Err("resposta inesperada do servidor".into()),
            None => Err("servidor OpenVNC indisponivel".into()),
        }
    }

    /// Agente da bandeja (`--tray-agent`): roda como o usuario logado.
    pub fn run_agent() -> anyhow::Result<()> {
        if !agent_single_instance() {
            return Ok(());
        }
        std::thread::Builder::new()
            .name("tray-ipc".into())
            .spawn(ipc_loop)?;
        crate::tray::run_agent_ui().map_err(anyhow::Error::msg)
    }

    fn agent_single_instance() -> bool {
        use windows_sys::Win32::Foundation::ERROR_ALREADY_EXISTS;
        use windows_sys::Win32::System::Threading::CreateMutexW;
        let name = wide("Local\\OpenVNC.Server.TrayAgent");
        // SAFETY: nome terminado em zero; o handle fica aberto ate sair.
        let h = unsafe { CreateMutexW(null(), 0, name.as_ptr()) };
        // SAFETY: sem pre-condicoes.
        !h.is_null() && unsafe { GetLastError() } != ERROR_ALREADY_EXISTS
    }

    fn ipc_loop() {
        let name = wide(&super::pipe_name(current_session()));
        let mut shown: Vec<u64> = Vec::new();
        // ultimo aviso ja visto; o primeiro estado so marca a base (avisos
        // antigos, de antes desta bandeja, nao aparecem)
        let mut last_notice: Option<u64> = None;
        loop {
            let connected = CONN.lock().map(|g| g.is_some()).unwrap_or(false);
            if !connected {
                if let Ok(mut r) = REMOTE.lock() {
                    *r = None;
                }
                match connect(&name) {
                    Ok(h) => {
                        *CONN.lock().unwrap_or_else(|e| e.into_inner()) = Some(h);
                    }
                    Err(_) => {
                        std::thread::sleep(Duration::from_secs(2));
                        continue;
                    }
                }
            }
            if let Some(Resp::Status(s)) = request(&Req::Poll) {
                for (id, label) in &s.asks {
                    if shown.contains(id) {
                        continue;
                    }
                    shown.push(*id);
                    let (id, label) = (*id, sanitize_label(label));
                    std::thread::spawn(move || {
                        let yes = crate::tray::ask_dialog(&label);
                        let _ = request(&Req::Answer { id, yes });
                    });
                }
                if let Some(text) = super::new_notice(&mut last_notice, s.notice_id, &s.notice) {
                    std::thread::spawn(move || crate::tray::notice_dialog(&text));
                }
                // esquece ids que o auxiliar ja fechou (ids nunca se repetem)
                shown.retain(|id| s.asks.iter().any(|(a, _)| a == id));
                if let Ok(mut r) = REMOTE.lock() {
                    *r = Some(s);
                }
            }
            std::thread::sleep(Duration::from_millis(700));
        }
    }
}

#[cfg(windows)]
pub(crate) use win::{current_session, session_user_sid, token_sid};
#[cfg(windows)]
pub use win::{remote_status, send_file};

#[cfg(test)]
mod tests {
    use super::*;

    fn roundtrip_req(r: Req) -> Req {
        let mut buf = Vec::new();
        r.write_to(&mut buf).unwrap();
        Req::read_from(&mut buf.as_slice()).unwrap()
    }

    #[test]
    fn pedidos_vao_e_voltam() {
        for r in [
            Req::Poll,
            Req::Answer { id: 7, yes: true },
            Req::SendFile {
                name: "a.txt".into(),
                data: vec![1, 2, 3],
            },
        ] {
            assert_eq!(roundtrip_req(r.clone()), r);
        }
    }

    #[test]
    fn estado_vai_e_volta() {
        let s = Resp::Status(Status {
            name: "pc".into(),
            port: 5900,
            clients: 2,
            send: true,
            admin: false,
            asks: vec![(1, "ana de 1.2.3.4:5".into())],
            notice_id: 4,
            notice: "Ctrl+Alt+Del nao enviado: teste".into(),
        });
        let mut buf = Vec::new();
        s.write_to(&mut buf).unwrap();
        assert_eq!(Resp::read_from(&mut buf.as_slice()).unwrap(), s);
        for r in [Resp::Ok, Resp::Sent(3)] {
            let mut buf = Vec::new();
            r.write_to(&mut buf).unwrap();
            assert_eq!(Resp::read_from(&mut buf.as_slice()).unwrap(), r);
        }
    }

    #[test]
    fn limites_do_quadro() {
        // tamanho acima do limite e recusado antes de alocar
        let mut head = vec![T_POLL];
        head.extend_from_slice(&((MAX_MSG + 1) as u32).to_le_bytes());
        assert!(Req::read_from(&mut head.as_slice()).is_err());
        let mut head = vec![T_SEND];
        head.extend_from_slice(&u32::MAX.to_le_bytes());
        assert!(Req::read_from(&mut head.as_slice()).is_err());
        // tag desconhecida, tag de resposta no lado do pedido
        assert!(Req::read_from(&mut [9u8, 0, 0, 0, 0].as_slice()).is_err());
        assert!(Req::read_from(&mut [T_OK, 0, 0, 0, 0].as_slice()).is_err());
        assert!(Resp::read_from(&mut [T_POLL, 0, 0, 0, 0].as_slice()).is_err());
        // quadro truncado
        assert!(Req::read_from(&mut [T_ANSWER, 9, 0, 0, 0, 1].as_slice()).is_err());
    }

    #[test]
    fn carga_invalida_e_recusada() {
        // bytes sobrando
        assert!(Req::decode(T_POLL, &[0]).is_err());
        // booleano fora de 0/1
        let mut p = 1u64.to_le_bytes().to_vec();
        p.push(2);
        assert!(Req::decode(T_ANSWER, &p).is_err());
        // texto que nao e UTF-8
        let p = [2u8, 0, 0xff, 0xfe, 0, 0, 0, 0, 0, 0, 0, 0];
        assert!(Req::decode(T_SEND, &p).is_err());
        // tamanho declarado do arquivo maior que a carga
        let mut p = Vec::new();
        put_str(&mut p, "a", MAX_NAME);
        p.extend_from_slice(&10u64.to_le_bytes());
        p.extend_from_slice(&[0; 3]);
        assert!(Req::decode(T_SEND, &p).is_err());
        // tamanho declarado acima do limite
        let mut p = Vec::new();
        put_str(&mut p, "a", MAX_NAME);
        p.extend_from_slice(&(MAX_FILE as u64 + 1).to_le_bytes());
        assert!(Req::decode(T_SEND, &p).is_err());
        // perguntas demais no estado
        let mut p = Vec::new();
        put_str(&mut p, "x", MAX_LABEL);
        p.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0]);
        p.push(MAX_ASKS as u8 + 1);
        assert!(Resp::decode(T_STATUS, &p).is_err());
    }

    #[test]
    fn textos_longos_sao_cortados_na_codificacao() {
        let s = Status {
            name: "é".repeat(1000),
            ..Default::default()
        };
        let (t, p) = Resp::Status(s).encode();
        let Resp::Status(back) = Resp::decode(t, &p).unwrap() else {
            panic!()
        };
        assert!(back.name.len() <= MAX_LABEL);
        assert!(back.name.chars().all(|c| c == 'é'));
    }

    #[test]
    fn nome_do_arquivo_sanitizado() {
        assert_eq!(
            sanitize_send_name("relatorio.pdf").as_deref(),
            Some("relatorio.pdf")
        );
        assert_eq!(
            sanitize_send_name(r"C:\Windows\System32\config\SAM").as_deref(),
            Some("SAM")
        );
        assert_eq!(sanitize_send_name("../../x.txt").as_deref(), Some("x.txt"));
        assert_eq!(
            sanitize_send_name("a\u{0}b\nc.txt").as_deref(),
            Some("abc.txt")
        );
        assert!(sanitize_send_name("..").is_none());
        assert!(sanitize_send_name("").is_none());
        assert!(sanitize_send_name("dir/").is_none());
        assert!(sanitize_send_name("CON.txt").is_none());
        assert!(sanitize_send_name("a:b").is_none());
        assert!(sanitize_send_name(&"x".repeat(1000)).unwrap().len() <= 200);
    }

    #[test]
    fn rotulo_sem_controles() {
        assert_eq!(sanitize_label("a\u{1b}[2Jb\nc"), "a[2Jb\nc");
        assert_eq!(sanitize_label(&"x".repeat(999)).len(), 256);
    }

    #[test]
    fn linha_do_agente_e_pipe() {
        let exe = Path::new(r"C:\Program Files\OpenVNC\openvnc-server.exe");
        assert_eq!(
            agent_cmdline(exe),
            "\"C:\\Program Files\\OpenVNC\\openvnc-server.exe\" --tray-agent"
        );
        assert!(!agent_cmdline(exe).contains("--tray "));
        assert!(!agent_cmdline(exe).contains("--session-helper"));
        assert_eq!(pipe_name(3), r"\\.\pipe\OpenVNC.Tray.3");
    }

    #[tokio::test]
    async fn sem_bandeja_nega() {
        let a = Mutex::new(Asks::default());
        assert!(!ask_with(&a, "x", Duration::from_secs(30)).await);
        assert!(a.lock().unwrap().pending().is_empty());
    }

    #[tokio::test]
    async fn bandeja_que_cai_nega() {
        let a = std::sync::Arc::new(Mutex::new(Asks::default()));
        a.lock().unwrap().touch();
        let b = a.clone();
        let t = tokio::spawn(async move { ask_with(&b, "x", Duration::from_secs(30)).await });
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(a.lock().unwrap().pending().len(), 1);
        a.lock().unwrap().gone();
        assert!(!t.await.unwrap());
        assert!(a.lock().unwrap().pending().is_empty());
    }

    #[tokio::test]
    async fn resposta_da_bandeja_vale() {
        for yes in [true, false] {
            let a = std::sync::Arc::new(Mutex::new(Asks::default()));
            a.lock().unwrap().touch();
            let b = a.clone();
            let t = tokio::spawn(async move { ask_with(&b, "x", Duration::from_secs(30)).await });
            tokio::time::sleep(Duration::from_millis(300)).await;
            let id = a.lock().unwrap().pending()[0].0;
            // id desconhecido e ignorado
            a.lock().unwrap().answer(id + 100, !yes);
            a.lock().unwrap().answer(id, yes);
            // segunda resposta nao muda a primeira
            a.lock().unwrap().answer(id, !yes);
            assert_eq!(t.await.unwrap(), yes);
        }
    }

    #[tokio::test]
    async fn sem_resposta_no_prazo_nega() {
        let a = std::sync::Arc::new(Mutex::new(Asks::default()));
        a.lock().unwrap().touch();
        let b = a.clone();
        // mantem a bandeja "viva" sem responder
        let keep = tokio::spawn(async move {
            loop {
                b.lock().unwrap().touch();
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        });
        let t0 = Instant::now();
        // prazo 0 + folga de 5 s
        assert!(!ask_with(&a, "x", Duration::ZERO).await);
        assert!(t0.elapsed() >= Duration::from_secs(5));
        keep.abort();
    }

    #[test]
    fn origem_do_cliente_conferida() {
        let ours = Path::new(r"C:\Program Files\OpenVNC\openvnc-server.exe");
        // mesmo executavel (caixa e prefixo diferentes) e mesmo pai
        let same = Path::new(r"\\?\c:\program files\openvnc\OPENVNC-SERVER.EXE");
        assert!(check_origin(same, Some(100), ours, 100).is_ok());
        // outro executavel do usuario
        let other = Path::new(r"C:\Users\ana\AppData\Local\Temp\falso.exe");
        assert!(check_origin(other, Some(100), ours, 100).is_err());
        // copia do executavel em outra pasta
        let copy = Path::new(r"C:\Users\ana\openvnc-server.exe");
        assert!(check_origin(copy, Some(100), ours, 100).is_err());
        // o executavel certo lancado pelo proprio usuario (pai = explorer)
        assert!(check_origin(same, Some(4242), ours, 100).is_err());
        assert!(check_origin(same, None, ours, 100).is_err());
    }

    #[test]
    fn aviso_mostrado_uma_vez_e_nao_na_base() {
        let mut last = None;
        // primeiro estado: base, mesmo com aviso antigo
        assert_eq!(new_notice(&mut last, 3, "velho"), None);
        assert_eq!(new_notice(&mut last, 3, "velho"), None);
        assert_eq!(
            new_notice(&mut last, 4, "Ctrl+Alt+Del\u{1b} nao enviado").as_deref(),
            Some("Ctrl+Alt+Del nao enviado")
        );
        assert_eq!(new_notice(&mut last, 4, "x"), None);
        // auxiliar reiniciado: numero volta, vira a nova base
        assert_eq!(new_notice(&mut last, 1, "x"), None);
        assert_eq!(new_notice(&mut last, 2, "y").as_deref(), Some("y"));
    }

    #[test]
    fn limite_de_perguntas() {
        let mut a = Asks::default();
        for _ in 0..MAX_ASKS {
            assert!(a.open("x").is_some());
        }
        assert!(a.open("x").is_none());
    }

    #[test]
    fn arquivo_gravado_no_outbox() {
        let d = tempfile::tempdir().unwrap();
        let ob = d.path().join("outbox");
        let p = stage_file(&ob, 0, r"..\..\segredo.txt", b"oi").unwrap();
        assert_eq!(p, ob.join("0").join("segredo.txt"));
        assert_eq!(std::fs::read(&p).unwrap(), b"oi");
        assert!(stage_file(&ob, 1, "..", b"x").is_err());
        for s in 2..8 {
            stage_file(&ob, s, "a", b"x").unwrap();
        }
        // so as ultimas entradas ficam
        assert!(!ob.join("0").exists());
        assert!(ob.join("7").exists());
    }
}
