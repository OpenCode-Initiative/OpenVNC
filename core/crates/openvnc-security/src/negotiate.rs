//! Cliente HTTP Negotiate (SPNEGO/Kerberos) com a conta da sessao.
//!
//! Gera o token para o SPN `HTTP/<host>` do servidor central sem nunca ver
//! a senha do usuario:
//!
//! - Windows: SSPI (pacote `Negotiate`, recusando o contexto se cair em
//!   NTLM), com a credencial padrao da sessao.
//! - Linux e outros unix (fora macOS): GSSAPI (MIT ou Heimdal) carregada em
//!   tempo de execucao (`libgssapi_krb5.so.2`), usando o cache Kerberos da
//!   sessao (`kinit` ou login no dominio via SSSD/realmd).
//! - Android e demais: nao suportado (o celular usa senha ou OIDC).
//!
//! Este e o unico modulo do crate com `unsafe` (chamadas FFI), sempre com
//! `#[allow(unsafe_code)]` local e comentario de seguranca.

use base64::Engine;

use crate::oidc::Error;

/// Conta da sessao do sistema operacional.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Account {
    /// Nome para exibir (`EMPRESA\fulano` no Windows, `fulano@EMPRESA` no
    /// Linux).
    pub display: String,
    /// Maquina no dominio (Windows) ou ticket Kerberos valido (Linux).
    pub in_domain: bool,
}

/// Host do SPN (`HTTP/<host>`) a partir da URL do central: sem porta, em
/// minusculas e sem ponto final. IP nao serve para Kerberos.
pub fn spn_host(url: &str) -> Result<String, Error> {
    let rest = url.trim();
    let rest = rest.split_once("://").map(|(_, r)| r).unwrap_or(rest);
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let authority = authority
        .rsplit_once('@')
        .map(|(_, h)| h)
        .unwrap_or(authority);
    if authority.starts_with('[') {
        return Err(Error(format!(
            "login Kerberos: o endereco do servidor central e um IP ({authority}); \
             use o nome DNS (o SPN e HTTP/<nome>)"
        )));
    }
    let host = authority.split(':').next().unwrap_or("");
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() {
        return Err(Error(
            "login Kerberos: URL do servidor central sem host".into(),
        ));
    }
    // so nome DNS: impede injetar `@`, `/`, espaco ou controle no SPN
    if !host
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
        || host.starts_with(['.', '-'])
        || host.contains("..")
    {
        return Err(Error(format!(
            "login Kerberos: nome invalido para o SPN no endereco do servidor central ({host:?})"
        )));
    }
    if host.parse::<std::net::IpAddr>().is_ok() {
        return Err(Error(format!(
            "login Kerberos: o endereco do servidor central e um IP ({host}); \
             use o nome DNS (o SPN e HTTP/<nome>)"
        )));
    }
    Ok(host)
}

/// Token do desafio `WWW-Authenticate: Negotiate <base64>` (aceita varios
/// desafios separados por virgula). `None` se nao houver token.
pub fn parse_www_authenticate(header: &str) -> Option<Vec<u8>> {
    header.split(',').find_map(|part| {
        let part = part.trim();
        let (scheme, tok) = part.split_once(' ')?;
        if !scheme.eq_ignore_ascii_case("negotiate") {
            return None;
        }
        decode(tok.trim())
    })
}

/// Base64 padrao do token (cabecalho `Authorization: Negotiate ...`).
pub fn encode(token: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(token)
}

/// Decodifica base64 padrao; `None` se vazio ou invalido.
pub fn decode(s: &str) -> Option<Vec<u8>> {
    if s.is_empty() {
        return None;
    }
    base64::engine::general_purpose::STANDARD.decode(s).ok()
}

/// Contexto de seguranca do lado cliente para `HTTP/<host>`.
pub struct ClientContext {
    inner: imp::Context,
}

impl ClientContext {
    /// Prepara o contexto para o host (ja derivado por [`spn_host`]).
    pub fn new(host: &str) -> Result<Self, Error> {
        Ok(Self {
            inner: imp::Context::new(host)?,
        })
    }

    /// Um passo da negociacao: `None` no primeiro passo, depois o token do
    /// servidor. Devolve o token a enviar (se houver).
    pub fn step(&mut self, input: Option<&[u8]>) -> Result<Option<Vec<u8>>, Error> {
        self.inner.step(input)
    }

    /// Contexto estabelecido (inclusive a autenticacao mutua).
    pub fn is_complete(&self) -> bool {
        self.inner.complete
    }
}

impl std::fmt::Debug for ClientContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "ClientContext(completo: {})", self.inner.complete)
    }
}

/// Conta da sessao, se o sistema tiver uma utilizavel para Kerberos.
pub fn session_account() -> Option<Account> {
    imp::session_account()
}

#[cfg(windows)]
#[allow(unsafe_code)]
mod imp {
    use super::Error;
    use windows_sys::Win32::Foundation::{SEC_E_OK, SEC_I_CONTINUE_NEEDED};
    use windows_sys::Win32::NetworkManagement::NetManagement::{
        NetApiBufferFree, NetGetJoinInformation, NetSetupDomainName, NETSETUP_JOIN_STATUS,
    };
    use windows_sys::Win32::Security::Authentication::Identity::{
        AcquireCredentialsHandleW, DeleteSecurityContext, FreeContextBuffer, FreeCredentialsHandle,
        GetUserNameExW, InitializeSecurityContextW, NameSamCompatible, QueryContextAttributesW,
        SecBuffer, SecBufferDesc, SecPkgContext_NegotiationInfoW, ISC_REQ_ALLOCATE_MEMORY,
        ISC_REQ_MUTUAL_AUTH, ISC_RET_MUTUAL_AUTH, SECBUFFER_TOKEN, SECBUFFER_VERSION,
        SECPKG_ATTR_NEGOTIATION_INFO, SECPKG_CRED_OUTBOUND, SECURITY_NATIVE_DREP,
    };
    use windows_sys::Win32::Security::Credentials::SecHandle;

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    pub struct Context {
        cred: SecHandle,
        ctx: Option<SecHandle>,
        target: Vec<u16>,
        pub complete: bool,
    }

    impl Context {
        pub fn new(host: &str) -> Result<Self, Error> {
            let pkg = wide("Negotiate");
            let mut cred = SecHandle {
                dwLower: 0,
                dwUpper: 0,
            };
            let mut expiry = 0i64;
            // SAFETY: `pkg` e uma string UTF-16 terminada em zero que vive
            // ate o fim da chamada; principal, logon id e auth data nulos
            // pedem a credencial padrao da sessao; os ponteiros de saida
            // apontam para variaveis locais validas.
            let st = unsafe {
                AcquireCredentialsHandleW(
                    std::ptr::null(),
                    pkg.as_ptr(),
                    SECPKG_CRED_OUTBOUND,
                    std::ptr::null(),
                    std::ptr::null(),
                    None,
                    std::ptr::null(),
                    &mut cred,
                    &mut expiry,
                )
            };
            if st != SEC_E_OK {
                return Err(Error(format!(
                    "login Kerberos: sem credencial da sessao (SSPI 0x{:08X})",
                    st as u32
                )));
            }
            Ok(Self {
                cred,
                ctx: None,
                target: wide(&format!("HTTP/{host}")),
                complete: false,
            })
        }

        /// Pacote escolhido pelo Negotiate (ex. "Kerberos" ou "NTLM").
        fn package(&self) -> Option<String> {
            let ctx = self.ctx.as_ref()?;
            let mut info = SecPkgContext_NegotiationInfoW {
                PackageInfo: std::ptr::null_mut(),
                NegotiationState: 0,
            };
            // SAFETY: `ctx` e um contexto valido criado por
            // InitializeSecurityContextW; `info` tem o layout esperado para
            // SECPKG_ATTR_NEGOTIATION_INFO.
            let st = unsafe {
                QueryContextAttributesW(
                    ctx,
                    SECPKG_ATTR_NEGOTIATION_INFO,
                    (&mut info as *mut SecPkgContext_NegotiationInfoW).cast(),
                )
            };
            if st != SEC_E_OK || info.PackageInfo.is_null() {
                return None;
            }
            // SAFETY: o SSPI devolveu um SecPkgInfoW alocado por ele, com
            // `Name` terminado em zero (ou nulo); lemos ate o zero e
            // liberamos com FreeContextBuffer logo depois.
            unsafe {
                let p = (*info.PackageInfo).Name;
                let name = if p.is_null() {
                    String::new()
                } else {
                    let mut n = 0;
                    while *p.add(n) != 0 {
                        n += 1;
                    }
                    String::from_utf16_lossy(std::slice::from_raw_parts(p, n))
                };
                FreeContextBuffer(info.PackageInfo.cast());
                Some(name)
            }
        }

        pub fn step(&mut self, input: Option<&[u8]>) -> Result<Option<Vec<u8>>, Error> {
            if self.complete {
                return Ok(None);
            }
            let mut in_buf = SecBuffer {
                cbBuffer: input.map(|i| i.len() as u32).unwrap_or(0),
                BufferType: SECBUFFER_TOKEN,
                pvBuffer: input
                    .map(|i| i.as_ptr() as *mut core::ffi::c_void)
                    .unwrap_or(std::ptr::null_mut()),
            };
            let in_desc = SecBufferDesc {
                ulVersion: SECBUFFER_VERSION,
                cBuffers: 1,
                pBuffers: &mut in_buf,
            };
            let mut out_buf = SecBuffer {
                cbBuffer: 0,
                BufferType: SECBUFFER_TOKEN,
                pvBuffer: std::ptr::null_mut(),
            };
            let mut out_desc = SecBufferDesc {
                ulVersion: SECBUFFER_VERSION,
                cBuffers: 1,
                pBuffers: &mut out_buf,
            };
            let mut new_ctx = self.ctx.unwrap_or(SecHandle {
                dwLower: 0,
                dwUpper: 0,
            });
            let mut attrs = 0u32;
            let mut expiry = 0i64;
            let prev: *const SecHandle = match &self.ctx {
                Some(c) => c,
                None => std::ptr::null(),
            };
            // SAFETY: credencial valida (Drop so a libera depois); `prev` e
            // nulo no primeiro passo ou o contexto anterior; `target` e
            // UTF-16 terminado em zero; o buffer de entrada aponta para
            // `input`, que vive ate o fim da chamada (o SSPI so le); o de
            // saida e alocado pelo SSPI (ISC_REQ_ALLOCATE_MEMORY) e liberado
            // abaixo com FreeContextBuffer.
            let st = unsafe {
                InitializeSecurityContextW(
                    &self.cred,
                    prev,
                    self.target.as_ptr(),
                    ISC_REQ_MUTUAL_AUTH | ISC_REQ_ALLOCATE_MEMORY,
                    0,
                    SECURITY_NATIVE_DREP,
                    if input.is_some() {
                        &in_desc
                    } else {
                        std::ptr::null()
                    },
                    0,
                    &mut new_ctx,
                    &mut out_desc,
                    &mut attrs,
                    &mut expiry,
                )
            };
            let out = if out_buf.pvBuffer.is_null() {
                None
            } else {
                // SAFETY: o SSPI alocou `cbBuffer` bytes em `pvBuffer`;
                // copiamos e liberamos uma unica vez.
                unsafe {
                    let v = std::slice::from_raw_parts(
                        out_buf.pvBuffer as *const u8,
                        out_buf.cbBuffer as usize,
                    )
                    .to_vec();
                    FreeContextBuffer(out_buf.pvBuffer);
                    Some(v).filter(|v| !v.is_empty())
                }
            };
            if st != SEC_E_OK && st != SEC_I_CONTINUE_NEEDED {
                return Err(Error(format!(
                    "login Kerberos: falha ao obter o ticket para {} (SSPI 0x{:08X}; \
                     confira o SPN no AD e se a maquina esta no dominio)",
                    String::from_utf16_lossy(&self.target[..self.target.len() - 1]),
                    st as u32
                )));
            }
            self.ctx = Some(new_ctx);
            // so Kerberos: NTLM nao tem autenticacao mutua de verdade. Sem
            // saber o pacote, recusa tambem (o token nao sai daqui).
            match self.package() {
                Some(p) if p.eq_ignore_ascii_case("kerberos") => {}
                p => {
                    return Err(Error(format!(
                        "login Kerberos: o Windows escolheu {} em vez de Kerberos \
                         (confira o SPN HTTP/<host> e o acesso ao controlador de dominio)",
                        p.as_deref().unwrap_or("um pacote desconhecido")
                    )));
                }
            }
            if st == SEC_E_OK {
                if attrs & ISC_RET_MUTUAL_AUTH == 0 {
                    return Err(Error(
                        "login Kerberos: servidor nao confirmou a identidade (autenticacao mutua)"
                            .into(),
                    ));
                }
                self.complete = true;
            }
            Ok(out)
        }
    }

    impl Drop for Context {
        fn drop(&mut self) {
            // SAFETY: handles obtidos do SSPI, liberados uma unica vez aqui.
            unsafe {
                if let Some(c) = &self.ctx {
                    DeleteSecurityContext(c);
                }
                FreeCredentialsHandle(&self.cred);
            }
        }
    }

    fn in_domain() -> bool {
        let mut name: windows_sys::core::PWSTR = std::ptr::null_mut();
        let mut status: NETSETUP_JOIN_STATUS = 0;
        // SAFETY: servidor nulo = maquina local; o buffer devolvido e
        // liberado com NetApiBufferFree.
        unsafe {
            let r = NetGetJoinInformation(std::ptr::null(), &mut name, &mut status);
            if !name.is_null() {
                NetApiBufferFree(name as *const core::ffi::c_void);
            }
            r == 0 && status == NetSetupDomainName
        }
    }

    pub fn session_account() -> Option<Account> {
        let mut buf = vec![0u16; 512];
        let mut n = buf.len() as u32;
        // SAFETY: `buf` tem `n` posicoes; o sistema escreve no maximo isso
        // e devolve em `n` o tamanho sem o zero final.
        let ok = unsafe { GetUserNameExW(NameSamCompatible, buf.as_mut_ptr(), &mut n) };
        if ok == 0 {
            return None;
        }
        let display = String::from_utf16_lossy(&buf[..(n as usize).min(buf.len())]);
        Some(Account {
            display,
            in_domain: in_domain(),
        })
    }

    use super::Account;
}

#[cfg(all(unix, not(target_os = "macos"), not(target_os = "android")))]
#[allow(unsafe_code)]
mod imp {
    use super::{Account, Error};
    use std::ffi::c_void;

    type Om = u32;

    #[repr(C)]
    struct Buffer {
        length: usize,
        value: *mut c_void,
    }

    impl Buffer {
        fn empty() -> Self {
            Buffer {
                length: 0,
                value: std::ptr::null_mut(),
            }
        }
    }

    #[repr(C)]
    struct Oid {
        length: u32,
        elements: *mut c_void,
    }

    type Name = *mut c_void;
    type Ctx = *mut c_void;

    const GSS_C_MUTUAL_FLAG: u32 = 2;
    const GSS_S_CONTINUE_NEEDED: u32 = 1;
    const GSS_C_GSS_CODE: i32 = 1;
    const GSS_C_MECH_CODE: i32 = 2;

    fn is_error(major: Om) -> bool {
        major & 0xffff_0000 != 0
    }

    /// 1.2.840.113554.1.2.1.4 (GSS_C_NT_HOSTBASED_SERVICE)
    static NT_HOSTBASED: [u8; 10] = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x12, 0x01, 0x02, 0x01, 0x04];
    /// 1.2.840.113554.1.2.2 (Kerberos 5)
    static KRB5: [u8; 9] = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x12, 0x01, 0x02, 0x02];
    /// 1.2.840.48018.1.2.2 (Kerberos 5, OID antigo da Microsoft)
    static KRB5_MS: [u8; 9] = [0x2a, 0x86, 0x48, 0x82, 0xf7, 0x12, 0x01, 0x02, 0x02];
    /// 1.3.6.1.5.5.2 (SPNEGO, o que o HTTP Negotiate espera)
    static SPNEGO: [u8; 6] = [0x2b, 0x06, 0x01, 0x05, 0x05, 0x02];

    fn oid(b: &'static [u8]) -> Oid {
        Oid {
            length: b.len() as u32,
            elements: b.as_ptr() as *mut c_void,
        }
    }

    type ImportName = unsafe extern "C" fn(*mut Om, *const Buffer, *const Oid, *mut Name) -> Om;
    type InitSecContext = unsafe extern "C" fn(
        *mut Om,
        *mut c_void,
        *mut Ctx,
        Name,
        *const Oid,
        u32,
        u32,
        *const c_void,
        *const Buffer,
        *mut *mut Oid,
        *mut Buffer,
        *mut u32,
        *mut u32,
    ) -> Om;
    type ReleaseBuffer = unsafe extern "C" fn(*mut Om, *mut Buffer) -> Om;
    type DeleteSecContext = unsafe extern "C" fn(*mut Om, *mut Ctx, *mut Buffer) -> Om;
    type ReleaseName = unsafe extern "C" fn(*mut Om, *mut Name) -> Om;
    type InquireCred = unsafe extern "C" fn(
        *mut Om,
        *mut c_void,
        *mut Name,
        *mut u32,
        *mut i32,
        *mut *mut c_void,
    ) -> Om;
    type DisplayName = unsafe extern "C" fn(*mut Om, Name, *mut Buffer, *mut *mut Oid) -> Om;
    type DisplayStatus =
        unsafe extern "C" fn(*mut Om, Om, i32, *const Oid, *mut u32, *mut Buffer) -> Om;

    /// Funcoes da GSSAPI; os ponteiros valem enquanto `_lib` viver.
    struct Gss {
        import_name: ImportName,
        init_sec_context: InitSecContext,
        release_buffer: ReleaseBuffer,
        delete_sec_context: DeleteSecContext,
        release_name: ReleaseName,
        inquire_cred: InquireCred,
        display_name: DisplayName,
        display_status: DisplayStatus,
        _lib: libloading::Library,
    }

    const LIBS: [&str; 2] = ["libgssapi_krb5.so.2", "libgssapi.so.3"];

    impl Gss {
        fn load() -> Result<Self, Error> {
            // SAFETY: carregar a GSSAPI do sistema roda so os construtores
            // dela (MIT ou Heimdal), que nao tem efeitos colaterais
            // conhecidos alem de inicializacao interna.
            let lib = LIBS
                .iter()
                .find_map(|n| unsafe { libloading::Library::new(n) }.ok())
                .ok_or_else(|| {
                    Error(
                        "login Kerberos: biblioteca GSSAPI (libgssapi_krb5) nao encontrada".into(),
                    )
                })?;
            macro_rules! sym {
                ($name:literal, $t:ty) => {{
                    // SAFETY: o tipo declarado segue a assinatura C da
                    // RFC 2744; o ponteiro e copiado mas `lib` fica guardada
                    // junto, entao nunca e usado depois do descarregamento.
                    let s: libloading::Symbol<$t> = unsafe { lib.get($name) }
                        .map_err(|e| Error(format!("login Kerberos: GSSAPI incompleta: {e}")))?;
                    *s
                }};
            }
            Ok(Gss {
                import_name: sym!(b"gss_import_name\0", ImportName),
                init_sec_context: sym!(b"gss_init_sec_context\0", InitSecContext),
                release_buffer: sym!(b"gss_release_buffer\0", ReleaseBuffer),
                delete_sec_context: sym!(b"gss_delete_sec_context\0", DeleteSecContext),
                release_name: sym!(b"gss_release_name\0", ReleaseName),
                inquire_cred: sym!(b"gss_inquire_cred\0", InquireCred),
                display_name: sym!(b"gss_display_name\0", DisplayName),
                display_status: sym!(b"gss_display_status\0", DisplayStatus),
                _lib: lib,
            })
        }

        /// Copia e libera um buffer da GSSAPI.
        fn take(&self, b: &mut Buffer) -> Vec<u8> {
            if b.value.is_null() {
                return Vec::new();
            }
            // SAFETY: buffer preenchido pela GSSAPI com `length` bytes em
            // `value`; copiamos e liberamos com gss_release_buffer.
            unsafe {
                let v = std::slice::from_raw_parts(b.value as *const u8, b.length).to_vec();
                let mut m = 0;
                (self.release_buffer)(&mut m, b);
                v
            }
        }

        /// Texto do erro (codigo do mecanismo, mais util que o GSS).
        fn status(&self, major: Om, minor: Om) -> String {
            let mut parts = Vec::new();
            for (code, kind) in [(major, GSS_C_GSS_CODE), (minor, GSS_C_MECH_CODE)] {
                if code == 0 {
                    continue;
                }
                let mut ctx = 0u32;
                for _ in 0..4 {
                    let mut m = 0;
                    let mut b = Buffer::empty();
                    // SAFETY: argumentos validos; mech nulo = padrao; o
                    // buffer de saida e liberado por `take`.
                    let r = unsafe {
                        (self.display_status)(
                            &mut m,
                            code,
                            kind,
                            std::ptr::null(),
                            &mut ctx,
                            &mut b,
                        )
                    };
                    if is_error(r) {
                        break;
                    }
                    let s = String::from_utf8_lossy(&self.take(&mut b)).into_owned();
                    if !s.is_empty() {
                        parts.push(s);
                    }
                    if ctx == 0 {
                        break;
                    }
                }
            }
            parts.join(": ")
        }

        /// Principal do cache Kerberos padrao (`None` se nao houver ticket).
        fn principal(&self) -> Result<String, String> {
            let mut minor = 0;
            let mut name: Name = std::ptr::null_mut();
            let mut life = 0u32;
            // SAFETY: credencial nula = padrao (cache da sessao); saidas
            // apontam para locais validos; usage/mechs nulos nao sao pedidos.
            let major = unsafe {
                (self.inquire_cred)(
                    &mut minor,
                    std::ptr::null_mut(),
                    &mut name,
                    &mut life,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                )
            };
            if is_error(major) || name.is_null() || life == 0 {
                if !name.is_null() {
                    let mut m = 0;
                    // SAFETY: nome devolvido pela GSSAPI, liberado uma vez.
                    unsafe { (self.release_name)(&mut m, &mut name) };
                }
                return Err(self.status(major, minor));
            }
            let mut b = Buffer::empty();
            // SAFETY: `name` valido; o buffer e liberado por `take` e o nome
            // logo em seguida.
            let r = unsafe { (self.display_name)(&mut minor, name, &mut b, std::ptr::null_mut()) };
            let s = String::from_utf8_lossy(&self.take(&mut b)).into_owned();
            let mut m = 0;
            // SAFETY: idem acima.
            unsafe { (self.release_name)(&mut m, &mut name) };
            if is_error(r) {
                return Err(self.status(r, minor));
            }
            Ok(s)
        }
    }

    const NO_TICKET: &str = "nenhum ticket Kerberos: rode kinit ou faca login no dominio";

    pub struct Context {
        gss: Gss,
        name: Name,
        ctx: Ctx,
        pub complete: bool,
    }

    impl Context {
        pub fn new(host: &str) -> Result<Self, Error> {
            let gss = Gss::load()?;
            if let Err(d) = gss.principal() {
                return Err(Error(if d.is_empty() {
                    format!("login Kerberos: {NO_TICKET}")
                } else {
                    format!("login Kerberos: {NO_TICKET} ({d})")
                }));
            }
            let svc = format!("HTTP@{host}");
            let input = Buffer {
                length: svc.len(),
                value: svc.as_ptr() as *mut c_void,
            };
            let nt = oid(&NT_HOSTBASED);
            let mut name: Name = std::ptr::null_mut();
            let mut minor = 0;
            // SAFETY: `svc` e `nt` vivem ate o fim da chamada (a GSSAPI copia
            // o nome); o nome devolvido e liberado no Drop.
            let major = unsafe { (gss.import_name)(&mut minor, &input, &nt, &mut name) };
            if is_error(major) {
                return Err(Error(format!(
                    "login Kerberos: nome de servico invalido ({})",
                    gss.status(major, minor)
                )));
            }
            Ok(Self {
                gss,
                name,
                ctx: std::ptr::null_mut(),
                complete: false,
            })
        }

        pub fn step(&mut self, input: Option<&[u8]>) -> Result<Option<Vec<u8>>, Error> {
            if self.complete {
                return Ok(None);
            }
            let in_buf = input.map(|i| Buffer {
                length: i.len(),
                value: i.as_ptr() as *mut c_void,
            });
            let mech = oid(&SPNEGO);
            let mut out = Buffer::empty();
            let mut flags = 0u32;
            let mut actual: *mut Oid = std::ptr::null_mut();
            let mut minor = 0;
            // Flags pedidas: so GSS_C_MUTUAL_FLAG (sem GSS_C_DELEG_FLAG, a
            // credencial nunca e delegada ao central).
            // SAFETY: credencial nula = padrao; `self.ctx` comeca nulo e e
            // mantido pela GSSAPI entre os passos; `self.name` e valido;
            // `mech` e `in_buf` vivem ate o fim da chamada (so leitura); o
            // token de saida e liberado por `take`.
            let major = unsafe {
                (self.gss.init_sec_context)(
                    &mut minor,
                    std::ptr::null_mut(),
                    &mut self.ctx,
                    self.name,
                    &mech,
                    GSS_C_MUTUAL_FLAG,
                    0,
                    std::ptr::null(),
                    in_buf
                        .as_ref()
                        .map(|b| b as *const Buffer)
                        .unwrap_or(std::ptr::null()),
                    &mut actual,
                    &mut out,
                    &mut flags,
                    std::ptr::null_mut(),
                )
            };
            let tok = self.gss.take(&mut out);
            if is_error(major) {
                return Err(Error(format!(
                    "login Kerberos: falha ao obter o ticket para HTTP/<host> ({}); \
                     confira o SPN e o ticket (klist)",
                    self.gss.status(major, minor)
                )));
            }
            if major & GSS_S_CONTINUE_NEEDED == 0 {
                if flags & GSS_C_MUTUAL_FLAG == 0 {
                    return Err(Error(
                        "login Kerberos: servidor nao confirmou a identidade (autenticacao mutua)"
                            .into(),
                    ));
                }
                // SPNEGO pode negociar outro mecanismo (ex. NTLM via
                // gss-ntlmssp): so Kerberos e aceito
                // SAFETY: `actual` e nulo ou aponta para um OID estatico da
                // GSSAPI (nao e liberado), com `length` bytes em `elements`.
                let krb = !actual.is_null()
                    && unsafe {
                        let o = &*actual;
                        !o.elements.is_null() && {
                            let e = std::slice::from_raw_parts(
                                o.elements as *const u8,
                                o.length as usize,
                            );
                            e == KRB5 || e == KRB5_MS
                        }
                    };
                if !krb {
                    return Err(Error(
                        "login Kerberos: a GSSAPI negociou um mecanismo que nao e Kerberos".into(),
                    ));
                }
                self.complete = true;
            }
            Ok(Some(tok).filter(|t| !t.is_empty()))
        }
    }

    impl Drop for Context {
        fn drop(&mut self) {
            let mut m = 0;
            // SAFETY: contexto e nome criados pela GSSAPI desta `gss`,
            // liberados uma unica vez; token de saida nao pedido (nulo).
            unsafe {
                if !self.ctx.is_null() {
                    (self.gss.delete_sec_context)(&mut m, &mut self.ctx, std::ptr::null_mut());
                }
                if !self.name.is_null() {
                    (self.gss.release_name)(&mut m, &mut self.name);
                }
            }
        }
    }

    pub fn session_account() -> Option<Account> {
        let gss = Gss::load().ok()?;
        let display = gss.principal().ok()?;
        Some(Account {
            display,
            in_domain: true,
        })
    }
}

#[cfg(not(any(
    windows,
    all(unix, not(target_os = "macos"), not(target_os = "android"))
)))]
mod imp {
    use super::{Account, Error};

    pub struct Context {
        pub complete: bool,
    }

    impl Context {
        pub fn new(_host: &str) -> Result<Self, Error> {
            Err(Error(
                "login Kerberos: nao suportado neste sistema (use usuario e senha)".into(),
            ))
        }

        pub fn step(&mut self, _input: Option<&[u8]>) -> Result<Option<Vec<u8>>, Error> {
            Err(Error("login Kerberos: nao suportado neste sistema".into()))
        }
    }

    pub fn session_account() -> Option<Account> {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spn_da_url() {
        assert_eq!(
            spn_host("https://Central.Empresa.LOCAL:8443/api").unwrap(),
            "central.empresa.local"
        );
        assert_eq!(
            spn_host("https://central.empresa.local.").unwrap(),
            "central.empresa.local"
        );
        assert_eq!(spn_host("https://u@central:443").unwrap(), "central");
        assert!(spn_host("https://10.0.0.5:8443").is_err());
        assert!(spn_host("https://[fe80::1]:8443/").is_err());
        assert!(spn_host("https://").is_err());
        assert!(spn_host("https://cen tral.local").is_err());
        assert!(spn_host("https://a\\b.local").is_err());
        assert!(spn_host("https://a..b").is_err());
        assert!(spn_host("https://-a.local").is_err());
        assert!(spn_host("https://central%40x.local").is_err());
    }

    #[test]
    fn desafio_negotiate() {
        let t = encode(b"\x01\x02tok");
        assert_eq!(
            parse_www_authenticate(&format!("Negotiate {t}")).unwrap(),
            b"\x01\x02tok"
        );
        assert_eq!(
            parse_www_authenticate(&format!("Basic realm=x, negotiate {t}")).unwrap(),
            b"\x01\x02tok"
        );
        assert!(parse_www_authenticate("Negotiate").is_none());
        assert!(parse_www_authenticate("Negotiate !!!").is_none());
        assert!(parse_www_authenticate("Bearer abc").is_none());
        assert_eq!(decode(&encode(b"abc")).unwrap(), b"abc");
        assert!(decode("").is_none());
    }
}
