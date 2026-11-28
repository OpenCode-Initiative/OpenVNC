//! Kerberos por SPNEGO (`Authorization: Negotiate <token>`).
//!
//! Windows: SSPI (pacote `Negotiate`, credencial da conta do servico).
//! Unix: GSSAPI carregada em tempo de execucao (`libgssapi_krb5.so.2`,
//! depois `libgssapi.so.3`) com a keytab de `KRB5_KTNAME`.
//!
//! So Kerberos em uma ida: NTLM ou troca em varias etapas e recusada.
//! A protecao contra replay e o limite de relogio (5 min) sao da propria
//! biblioteca Kerberos (cache de replay do SSPI ou do MIT krb5).

use base64::Engine;

/// Tamanho maximo do token (antes do base64).
pub const MAX_TOKEN: usize = 64 * 1024;

/// OID do mecanismo Kerberos v5 (1.2.840.113554.1.2.2) em DER.
#[cfg_attr(not(unix), allow(dead_code))]
pub const KRB5_OID: [u8; 9] = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x12, 0x01, 0x02, 0x02];

/// OID legado do Kerberos da Microsoft (1.2.840.48018.1.2.2), o primeiro
/// que clientes Windows anunciam no SPNEGO.
#[cfg_attr(not(unix), allow(dead_code))]
pub const KRB5_OID_MS: [u8; 9] = [0x2a, 0x86, 0x48, 0x82, 0xf7, 0x12, 0x01, 0x02, 0x02];

/// Erro da negociacao.
#[derive(Debug, PartialEq, Eq)]
pub enum NegError {
    /// Cabecalho ausente, malformado ou grande demais.
    BadHeader,
    /// NTLM ou troca em varias etapas.
    NotKerberos,
    /// Ticket recusado (detalhe so para o log).
    Rejected(String),
    /// Kerberos indisponivel neste servidor (detalhe so para o log).
    Unavailable(String),
}

/// Contexto aceito.
#[derive(Debug)]
pub struct Accepted {
    /// Nome do cliente (`EMPRESA\maria` no SSPI, `maria@EMPRESA.LOCAL` no GSSAPI).
    pub name: String,
    /// Token de autenticacao mutua para devolver (se houver).
    pub mutual: Option<Vec<u8>>,
}

/// Extrai e decodifica o token de `Authorization: Negotiate <b64>`.
pub fn parse_header(h: Option<&str>) -> Result<Vec<u8>, NegError> {
    let h = h.ok_or(NegError::BadHeader)?.trim();
    let (scheme, rest) = h.split_once(' ').ok_or(NegError::BadHeader)?;
    if !scheme.eq_ignore_ascii_case("Negotiate") {
        return Err(NegError::BadHeader);
    }
    let b64 = rest.trim();
    if b64.is_empty() || b64.len() > MAX_TOKEN.div_ceil(3) * 4 {
        return Err(NegError::BadHeader);
    }
    let raw = base64::engine::general_purpose::STANDARD
        .decode(b64)
        .map_err(|_| NegError::BadHeader)?;
    if raw.is_empty() || raw.len() > MAX_TOKEN {
        return Err(NegError::BadHeader);
    }
    if raw.starts_with(b"NTLMSSP\0") {
        return Err(NegError::NotKerberos);
    }
    Ok(raw)
}

/// O SPN do ticket (`got`) e o configurado? Sem diferenca de caixa;
/// `@REALM` opcional dos dois lados, mas se vier precisa ser o `realm`.
#[cfg_attr(not(any(windows, test)), allow(dead_code))]
pub fn spn_matches(configured: &str, got: &str, realm: &str) -> bool {
    fn split(s: &str) -> (&str, Option<&str>) {
        match s.trim().rsplit_once('@') {
            Some((a, r)) => (a, Some(r)),
            None => (s.trim(), None),
        }
    }
    let (want, wr) = split(configured);
    let (have, hr) = split(got);
    if want.is_empty() || have.is_empty() {
        return false;
    }
    for r in [wr, hr].into_iter().flatten() {
        if !r.eq_ignore_ascii_case(realm) {
            return false;
        }
    }
    want.eq_ignore_ascii_case(have)
}

/// Valor de `WWW-Authenticate` com o token mutuo.
pub fn mutual_header(tok: &[u8]) -> String {
    format!(
        "Negotiate {}",
        base64::engine::general_purpose::STANDARD.encode(tok)
    )
}

#[cfg(windows)]
pub use sspi::Acceptor;

#[cfg(unix)]
pub use gss::Acceptor;

/// Plataforma sem Kerberos.
#[cfg(not(any(windows, unix)))]
pub struct Acceptor;

#[cfg(not(any(windows, unix)))]
impl Acceptor {
    /// Sem suporte.
    pub fn new(_: &crate::config::KerberosConfig) -> anyhow::Result<Self> {
        anyhow::bail!("Kerberos nao suportado nesta plataforma")
    }

    /// Sem suporte.
    pub fn accept(&self, _: &[u8]) -> Result<Accepted, NegError> {
        Err(NegError::Unavailable("sem suporte".into()))
    }
}

#[cfg(windows)]
#[allow(unsafe_code)]
mod sspi {
    use std::ptr::{null, null_mut};

    use windows_sys::Win32::Foundation::{SEC_E_OK, SEC_I_CONTINUE_NEEDED};
    use windows_sys::Win32::Security::Authentication::Identity::{
        AcceptSecurityContext, AcquireCredentialsHandleW, DeleteSecurityContext, FreeContextBuffer,
        FreeCredentialsHandle, QueryContextAttributesW, SecBuffer, SecBufferDesc,
        SecPkgContext_NamesW, SecPkgContext_NativeNamesW, SecPkgContext_NegotiationInfoW,
        ASC_REQ_ALLOCATE_MEMORY, ASC_REQ_MUTUAL_AUTH, SECBUFFER_TOKEN, SECBUFFER_VERSION,
        SECPKG_ATTR_NAMES, SECPKG_ATTR_NATIVE_NAMES, SECPKG_ATTR_NEGOTIATION_INFO,
        SECPKG_CRED_INBOUND, SECURITY_NATIVE_DREP,
    };
    use windows_sys::Win32::Security::Credentials::SecHandle;

    use super::{spn_matches, Accepted, NegError};
    use crate::config::KerberosConfig;

    /// Credencial de entrada do pacote Negotiate.
    pub struct Acceptor {
        cred: SecHandle,
        /// SPN exigido no ticket (`[kerberos] spn`) e realm.
        spn: Option<(String, String)>,
    }

    // SAFETY: o handle de credencial do SSPI pode ser usado por varias
    // threads ao mesmo tempo (cada chamada cria o proprio contexto).
    unsafe impl Send for Acceptor {}
    // SAFETY: idem; o handle nao e alterado depois de criado.
    unsafe impl Sync for Acceptor {}

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    /// Le uma string UTF-16 terminada em zero.
    ///
    /// # Safety
    /// `p` nulo ou apontando para UTF-16 terminado em zero.
    unsafe fn from_wide(p: *const u16) -> String {
        if p.is_null() {
            return String::new();
        }
        let mut n = 0usize;
        // SAFETY: a string termina em zero (contrato da funcao).
        while unsafe { *p.add(n) } != 0 {
            n += 1;
        }
        // SAFETY: os n elementos foram lidos acima.
        String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(p, n) })
    }

    /// Apaga o contexto ao sair do escopo.
    struct Ctx(SecHandle);

    impl Drop for Ctx {
        fn drop(&mut self) {
            // SAFETY: handle criado por AcceptSecurityContext e apagado uma vez.
            unsafe { DeleteSecurityContext(&self.0) };
        }
    }

    impl Acceptor {
        /// Pega a credencial de entrada (conta do servico, SPN registrado nela).
        pub fn new(cfg: &KerberosConfig) -> anyhow::Result<Self> {
            let pkg = wide("Negotiate");
            let mut cred = SecHandle {
                dwLower: 0,
                dwUpper: 0,
            };
            let mut exp = 0i64;
            // SAFETY: ponteiros validos durante a chamada; principal nulo
            // significa a conta do processo; sem funcao de chave.
            let st = unsafe {
                AcquireCredentialsHandleW(
                    null(),
                    pkg.as_ptr(),
                    SECPKG_CRED_INBOUND,
                    null(),
                    null(),
                    None,
                    null(),
                    &mut cred,
                    &mut exp,
                )
            };
            if st != SEC_E_OK {
                anyhow::bail!("AcquireCredentialsHandleW falhou (0x{:08x})", st as u32);
            }
            let spn = cfg.spn.clone().map(|s| (s, cfg.realm.clone()));
            Ok(Self { cred, spn })
        }

        /// SPN do servidor no ticket aceito (`SECPKG_ATTR_NATIVE_NAMES`).
        fn server_name(ctx: &SecHandle) -> Result<String, NegError> {
            let mut nn = SecPkgContext_NativeNamesW {
                sClientName: null_mut(),
                sServerName: null_mut(),
            };
            // SAFETY: contexto valido; nn recebe dois ponteiros do SSPI.
            let st = unsafe {
                QueryContextAttributesW(ctx, SECPKG_ATTR_NATIVE_NAMES, &mut nn as *mut _ as *mut _)
            };
            // SAFETY: strings UTF-16 terminadas em zero do SSPI (ou nulas).
            let server = unsafe { from_wide(nn.sServerName) };
            for p in [nn.sClientName, nn.sServerName] {
                if !p.is_null() {
                    // SAFETY: liberado uma vez, com a funcao do SSPI.
                    unsafe { FreeContextBuffer(p as *mut _) };
                }
            }
            if st != SEC_E_OK {
                return Err(NegError::Unavailable(format!(
                    "SECPKG_ATTR_NATIVE_NAMES sem suporte (0x{:08x})",
                    st as u32
                )));
            }
            Ok(server)
        }

        /// Aceita um token de uma ida.
        pub fn accept(&self, token: &[u8]) -> Result<Accepted, NegError> {
            let mut inb = SecBuffer {
                cbBuffer: token.len() as u32,
                BufferType: SECBUFFER_TOKEN,
                pvBuffer: token.as_ptr() as *mut _,
            };
            let ind = SecBufferDesc {
                ulVersion: SECBUFFER_VERSION,
                cBuffers: 1,
                pBuffers: &mut inb,
            };
            let mut outb = SecBuffer {
                cbBuffer: 0,
                BufferType: SECBUFFER_TOKEN,
                pvBuffer: null_mut(),
            };
            let mut outd = SecBufferDesc {
                ulVersion: SECBUFFER_VERSION,
                cBuffers: 1,
                pBuffers: &mut outb,
            };
            let mut ctx = SecHandle {
                dwLower: 0,
                dwUpper: 0,
            };
            let mut attrs = 0u32;
            let mut exp = 0i64;
            // SAFETY: buffers vivos durante a chamada; o SSPI aloca a saida
            // (ASC_REQ_ALLOCATE_MEMORY) e so le a entrada.
            let st = unsafe {
                AcceptSecurityContext(
                    &self.cred,
                    null(),
                    &ind,
                    ASC_REQ_MUTUAL_AUTH | ASC_REQ_ALLOCATE_MEMORY,
                    SECURITY_NATIVE_DREP,
                    &mut ctx,
                    &mut outd,
                    &mut attrs,
                    &mut exp,
                )
            };
            let created = st == SEC_E_OK || st == SEC_I_CONTINUE_NEEDED;
            let guard = created.then_some(Ctx(ctx));
            let mutual = if outb.pvBuffer.is_null() {
                None
            } else {
                // SAFETY: buffer de cbBuffer bytes alocado pelo SSPI.
                let v = unsafe {
                    std::slice::from_raw_parts(outb.pvBuffer as *const u8, outb.cbBuffer as usize)
                }
                .to_vec();
                // SAFETY: liberado uma vez, com a funcao do SSPI.
                unsafe { FreeContextBuffer(outb.pvBuffer) };
                (!v.is_empty()).then_some(v)
            };
            if st == SEC_I_CONTINUE_NEEDED {
                return Err(NegError::NotKerberos);
            }
            // SEC_E_NO_CREDENTIALS: conta do servico sem chave Kerberos
            if st as u32 == 0x8009_030e {
                return Err(NegError::Unavailable("SSPI sem credencial".into()));
            }
            if st != SEC_E_OK {
                return Err(NegError::Rejected(format!(
                    "AcceptSecurityContext 0x{:08x}",
                    st as u32
                )));
            }
            let Some(guard) = guard else {
                return Err(NegError::Rejected("sem contexto".into()));
            };
            let mut ni = SecPkgContext_NegotiationInfoW {
                PackageInfo: null_mut(),
                NegotiationState: 0,
            };
            // SAFETY: contexto valido; ni recebe um ponteiro alocado pelo SSPI.
            let st = unsafe {
                QueryContextAttributesW(
                    &guard.0,
                    SECPKG_ATTR_NEGOTIATION_INFO,
                    &mut ni as *mut _ as *mut _,
                )
            };
            if st != SEC_E_OK || ni.PackageInfo.is_null() {
                return Err(NegError::Rejected("sem pacote negociado".into()));
            }
            // SAFETY: PackageInfo valido ate o FreeContextBuffer abaixo.
            let pkg = unsafe { from_wide((*ni.PackageInfo).Name) };
            // SAFETY: liberado uma vez, com a funcao do SSPI.
            unsafe { FreeContextBuffer(ni.PackageInfo as *mut _) };
            if !pkg.eq_ignore_ascii_case("Kerberos") {
                return Err(NegError::NotKerberos);
            }
            // SPN configurado: o ticket precisa ser para ele (falha fechada;
            // sem suporte a consulta tambem recusa)
            if let Some((spn, realm)) = &self.spn {
                let got = Self::server_name(&guard.0)?;
                if !spn_matches(spn, &got, realm) {
                    return Err(NegError::Rejected(format!(
                        "SPN do ticket ({got}) diferente do configurado ({spn})"
                    )));
                }
            }
            let mut names = SecPkgContext_NamesW {
                sUserName: null_mut(),
            };
            // SAFETY: contexto valido; names recebe um ponteiro do SSPI.
            let st = unsafe {
                QueryContextAttributesW(&guard.0, SECPKG_ATTR_NAMES, &mut names as *mut _ as *mut _)
            };
            if st != SEC_E_OK || names.sUserName.is_null() {
                return Err(NegError::Rejected("sem nome do cliente".into()));
            }
            // SAFETY: string UTF-16 terminada em zero do SSPI.
            let name = unsafe { from_wide(names.sUserName) };
            // SAFETY: liberado uma vez, com a funcao do SSPI.
            unsafe { FreeContextBuffer(names.sUserName as *mut _) };
            drop(guard);
            Ok(Accepted { name, mutual })
        }
    }

    impl Drop for Acceptor {
        fn drop(&mut self) {
            // SAFETY: handle de AcquireCredentialsHandleW, liberado uma vez.
            unsafe { FreeCredentialsHandle(&self.cred) };
        }
    }
}

#[cfg(unix)]
#[allow(unsafe_code)]
mod gss {
    use std::ffi::c_void;
    use std::ptr::{null, null_mut};

    use libloading::Library;

    use super::{Accepted, NegError, KRB5_OID, KRB5_OID_MS};
    use crate::config::KerberosConfig;

    #[repr(C)]
    struct Buffer {
        length: usize,
        value: *mut c_void,
    }

    #[repr(C)]
    struct Oid {
        length: u32,
        elements: *mut c_void,
    }

    type Accept = unsafe extern "C" fn(
        *mut u32,
        *mut *mut c_void,
        *mut c_void,
        *const Buffer,
        *const c_void,
        *mut *mut c_void,
        *mut *const Oid,
        *mut Buffer,
        *mut u32,
        *mut u32,
        *mut *mut c_void,
    ) -> u32;
    type Display = unsafe extern "C" fn(*mut u32, *mut c_void, *mut Buffer, *mut *const Oid) -> u32;
    type RelBuf = unsafe extern "C" fn(*mut u32, *mut Buffer) -> u32;
    type RelName = unsafe extern "C" fn(*mut u32, *mut *mut c_void) -> u32;
    type DelCtx = unsafe extern "C" fn(*mut u32, *mut *mut c_void, *mut Buffer) -> u32;
    type ImportName =
        unsafe extern "C" fn(*mut u32, *const Buffer, *const Oid, *mut *mut c_void) -> u32;
    type AcquireCred = unsafe extern "C" fn(
        *mut u32,
        *mut c_void,
        u32,
        *const c_void,
        i32,
        *mut *mut c_void,
        *mut *mut c_void,
        *mut u32,
    ) -> u32;
    type RelCred = unsafe extern "C" fn(*mut u32, *mut *mut c_void) -> u32;

    const COMPLETE: u32 = 0;
    const CONTINUE_NEEDED: u32 = 1;
    /// `GSS_C_INDEFINITE`.
    const INDEFINITE: u32 = 0xffff_ffff;
    /// `GSS_C_ACCEPT`.
    const ACCEPT: i32 = 2;
    /// `GSS_KRB5_NT_PRINCIPAL_NAME` (1.2.840.113554.1.2.2.1) em DER.
    const NT_KRB5_PRINCIPAL: [u8; 10] =
        [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x12, 0x01, 0x02, 0x02, 0x01];

    /// Funcoes da GSSAPI (validas enquanto `_lib` viver).
    pub struct Acceptor {
        accept: Accept,
        display: Display,
        rel_buf: RelBuf,
        rel_name: RelName,
        del_ctx: DelCtx,
        import_name: ImportName,
        acquire_cred: AcquireCred,
        rel_cred: RelCred,
        /// `HTTP/host@REALM` quando `[kerberos] spn` esta definido.
        spn: Option<String>,
        _lib: Library,
    }

    /// Credencial de aceitacao liberada ao sair do escopo (nula: keytab
    /// inteira).
    struct Cred {
        h: *mut c_void,
        rel: RelCred,
    }

    impl Drop for Cred {
        fn drop(&mut self) {
            if !self.h.is_null() {
                let mut minor = 0u32;
                // SAFETY: credencial de gss_acquire_cred, liberada uma vez.
                unsafe { (self.rel)(&mut minor, &mut self.h) };
            }
        }
    }

    impl Acceptor {
        /// Carrega a biblioteca e aponta `KRB5_KTNAME` para a keytab.
        pub fn new(cfg: &KerberosConfig) -> anyhow::Result<Self> {
            if let Some(k) = &cfg.keytab {
                if !k.is_file() {
                    anyhow::bail!("[kerberos] keytab inexistente: {}", k.display());
                }
                std::env::set_var("KRB5_KTNAME", format!("FILE:{}", k.display()));
            }
            // SAFETY: bibliotecas do sistema; os inicializadores da GSSAPI
            // nao tem requisitos alem de rodar uma vez.
            let lib = unsafe { Library::new("libgssapi_krb5.so.2") }
                .or_else(|_| unsafe { Library::new("libgssapi.so.3") })
                .map_err(|e| anyhow::anyhow!("GSSAPI nao encontrada: {e}"))?;
            // SAFETY: assinaturas conforme RFC 2744; ponteiros copiados
            // ficam validos porque a biblioteca fica guardada em `_lib`.
            unsafe {
                let accept = *lib.get::<Accept>(b"gss_accept_sec_context\0")?;
                let display = *lib.get::<Display>(b"gss_display_name\0")?;
                let rel_buf = *lib.get::<RelBuf>(b"gss_release_buffer\0")?;
                let rel_name = *lib.get::<RelName>(b"gss_release_name\0")?;
                let del_ctx = *lib.get::<DelCtx>(b"gss_delete_sec_context\0")?;
                let import_name = *lib.get::<ImportName>(b"gss_import_name\0")?;
                let acquire_cred = *lib.get::<AcquireCred>(b"gss_acquire_cred\0")?;
                let rel_cred = *lib.get::<RelCred>(b"gss_release_cred\0")?;
                let me = Self {
                    accept,
                    display,
                    rel_buf,
                    rel_name,
                    del_ctx,
                    import_name,
                    acquire_cred,
                    rel_cred,
                    spn: cfg.spn_principal(),
                    _lib: lib,
                };
                // SPN definido: a keytab precisa ter a chave dele ja na partida
                if me.spn.is_some() {
                    me.cred()
                        .map_err(|e| anyhow::anyhow!("[kerberos] spn: {e:?}"))?;
                }
                Ok(me)
            }
        }

        /// Credencial de aceitacao so do SPN configurado (sem SPN: nula,
        /// aceita qualquer principal da keytab).
        fn cred(&self) -> Result<Cred, NegError> {
            let mut c = Cred {
                h: null_mut(),
                rel: self.rel_cred,
            };
            let Some(spn) = &self.spn else {
                return Ok(c);
            };
            let mut minor = 0u32;
            let buf = Buffer {
                length: spn.len(),
                value: spn.as_ptr() as *mut c_void,
            };
            let mut oid_bytes = NT_KRB5_PRINCIPAL;
            let oid = Oid {
                length: oid_bytes.len() as u32,
                elements: oid_bytes.as_mut_ptr() as *mut c_void,
            };
            let mut name: *mut c_void = null_mut();
            // SAFETY: buffer e OID vivos durante a chamada; a GSSAPI copia.
            let major = unsafe { (self.import_name)(&mut minor, &buf, &oid, &mut name) };
            if major != COMPLETE || name.is_null() {
                return Err(NegError::Unavailable(format!(
                    "gss_import_name 0x{major:08x}/{minor}"
                )));
            }
            // SAFETY: nome importado acima; sem conjunto de mecanismos (nulo
            // = padrao); so aceitacao; saidas opcionais nulas.
            let major = unsafe {
                (self.acquire_cred)(
                    &mut minor,
                    name,
                    INDEFINITE,
                    null(),
                    ACCEPT,
                    &mut c.h,
                    null_mut(),
                    null_mut(),
                )
            };
            let mut m2 = 0u32;
            // SAFETY: nome de gss_import_name, liberado uma vez.
            unsafe { (self.rel_name)(&mut m2, &mut name) };
            if major != COMPLETE || c.h.is_null() {
                return Err(NegError::Unavailable(format!(
                    "gss_acquire_cred para o SPN 0x{major:08x}/{minor}"
                )));
            }
            Ok(c)
        }

        /// Aceita um token de uma ida.
        pub fn accept(&self, token: &[u8]) -> Result<Accepted, NegError> {
            let mut minor = 0u32;
            let mut ctx: *mut c_void = null_mut();
            let input = Buffer {
                length: token.len(),
                value: token.as_ptr() as *mut c_void,
            };
            let mut name: *mut c_void = null_mut();
            let mut mech: *const Oid = null();
            let mut out = Buffer {
                length: 0,
                value: null_mut(),
            };
            let mut flags = 0u32;
            let mut time = 0u32;
            let cred = self.cred()?;
            // SAFETY: argumentos conforme RFC 2744; credencial do SPN ou nula
            // (keytab inteira); sem channel bindings; sem credencial delegada.
            let major = unsafe {
                (self.accept)(
                    &mut minor,
                    &mut ctx,
                    cred.h,
                    &input,
                    null(),
                    &mut name,
                    &mut mech,
                    &mut out,
                    &mut flags,
                    &mut time,
                    null_mut(),
                )
            };
            let mutual = if out.value.is_null() || out.length == 0 {
                None
            } else {
                // SAFETY: buffer de `length` bytes alocado pela GSSAPI.
                Some(
                    unsafe { std::slice::from_raw_parts(out.value as *const u8, out.length) }
                        .to_vec(),
                )
            };
            // SAFETY: libera o buffer de saida (aceita buffer vazio).
            unsafe { (self.rel_buf)(&mut minor, &mut out) };
            if !ctx.is_null() {
                // SAFETY: contexto criado acima, apagado uma vez.
                unsafe { (self.del_ctx)(&mut minor, &mut ctx, null_mut()) };
            }
            let res = self.client_name(major, minor, mech, name);
            if !name.is_null() {
                // SAFETY: nome devolvido pelo accept, liberado uma vez.
                unsafe { (self.rel_name)(&mut minor, &mut name) };
            }
            res.map(|name| Accepted { name, mutual })
        }

        /// Confere o resultado do accept e le o nome do cliente do contexto.
        fn client_name(
            &self,
            major: u32,
            minor: u32,
            mech: *const Oid,
            name: *mut c_void,
        ) -> Result<String, NegError> {
            if major == CONTINUE_NEEDED {
                return Err(NegError::NotKerberos);
            }
            // GSS_S_NO_CRED (erro de rotina, bits 16..23): keytab ausente
            if (major >> 16) & 0xff == 7 {
                return Err(NegError::Unavailable(format!("keytab sem chave ({minor})")));
            }
            if major != COMPLETE {
                return Err(NegError::Rejected(format!(
                    "gss_accept_sec_context 0x{major:08x}/{minor}"
                )));
            }
            // SAFETY: mech vem da GSSAPI (OID estatico) ou e nulo.
            let is_krb = !mech.is_null()
                && unsafe {
                    let m = &*mech;
                    !m.elements.is_null() && {
                        let e =
                            std::slice::from_raw_parts(m.elements as *const u8, m.length as usize);
                        e == KRB5_OID || e == KRB5_OID_MS
                    }
                };
            if !is_krb || name.is_null() {
                return Err(NegError::NotKerberos);
            }
            let mut b = Buffer {
                length: 0,
                value: null_mut(),
            };
            let mut m2 = 0u32;
            // SAFETY: nome valido devolvido pelo accept.
            let st = unsafe { (self.display)(&mut m2, name, &mut b, null_mut()) };
            if st != COMPLETE || b.value.is_null() {
                // SAFETY: libera o que houver (aceita buffer vazio).
                unsafe { (self.rel_buf)(&mut m2, &mut b) };
                return Err(NegError::Rejected("gss_display_name".into()));
            }
            // SAFETY: buffer de `length` bytes da GSSAPI.
            let s = String::from_utf8_lossy(unsafe {
                std::slice::from_raw_parts(b.value as *const u8, b.length)
            })
            .into_owned();
            // SAFETY: liberado uma vez.
            unsafe { (self.rel_buf)(&mut m2, &mut b) };
            Ok(s)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cabecalho_negotiate() {
        assert_eq!(parse_header(None), Err(NegError::BadHeader));
        assert_eq!(parse_header(Some("Basic abc")), Err(NegError::BadHeader));
        assert_eq!(parse_header(Some("Negotiate")), Err(NegError::BadHeader));
        assert_eq!(
            parse_header(Some("Negotiate !!!")),
            Err(NegError::BadHeader)
        );
        assert_eq!(parse_header(Some("negotiate YWJj")).unwrap(), b"abc");
        let ntlm = base64::engine::general_purpose::STANDARD.encode(b"NTLMSSP\0\x01\0\0\0");
        assert_eq!(
            parse_header(Some(&format!("Negotiate {ntlm}"))),
            Err(NegError::NotKerberos)
        );
        let big = base64::engine::general_purpose::STANDARD.encode(vec![1u8; MAX_TOKEN + 1]);
        assert_eq!(
            parse_header(Some(&format!("Negotiate {big}"))),
            Err(NegError::BadHeader)
        );
        let ok = base64::engine::general_purpose::STANDARD.encode(vec![1u8; MAX_TOKEN]);
        assert!(parse_header(Some(&format!("Negotiate {ok}"))).is_ok());
        assert_eq!(mutual_header(b"abc"), "Negotiate YWJj");
    }

    #[test]
    fn spn_comparado_sem_caixa_e_realm_opcional() {
        let r = "EMPRESA.LOCAL";
        let spn = "HTTP/central.empresa.local";
        assert!(spn_matches(spn, "HTTP/central.empresa.local", r));
        assert!(spn_matches(
            spn,
            "http/CENTRAL.empresa.local@empresa.local",
            r
        ));
        assert!(spn_matches(
            "HTTP/central.empresa.local@EMPRESA.LOCAL",
            "HTTP/central.empresa.local",
            r
        ));
        assert!(!spn_matches(spn, "HTTP/outro.empresa.local", r));
        assert!(!spn_matches(
            spn,
            "HTTP/central.empresa.local@OUTRO.LOCAL",
            r
        ));
        assert!(!spn_matches(spn, "HTTP/central", r));
        assert!(!spn_matches(spn, "host/central.empresa.local", r));
        assert!(!spn_matches(spn, "", r));
        assert!(!spn_matches(spn, "@EMPRESA.LOCAL", r));
    }
}
