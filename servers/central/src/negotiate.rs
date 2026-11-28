//! Kerberos over SPNEGO (`Authorization: Negotiate <token>`).
//!
//! Windows: SSPI (`Negotiate` package, credential of the service account).
//! Unix: GSSAPI loaded at runtime (`libgssapi_krb5.so.2`,
//! then `libgssapi.so.3`) with the keytab from `KRB5_KTNAME`.
//!
//! Only single round trip Kerberos: NTLM or a multi-step exchange is rejected.
//! Replay protection and the clock skew limit (5 min) come from the Kerberos
//! library itself (SSPI or MIT krb5 replay cache).

use base64::Engine;

/// Maximum token size (before base64).
pub const MAX_TOKEN: usize = 64 * 1024;

/// Kerberos v5 mechanism OID (1.2.840.113554.1.2.2) in DER.
#[cfg_attr(not(unix), allow(dead_code))]
pub const KRB5_OID: [u8; 9] = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x12, 0x01, 0x02, 0x02];

/// Microsoft legacy Kerberos OID (1.2.840.48018.1.2.2), the first one
/// Windows clients advertise in SPNEGO.
#[cfg_attr(not(unix), allow(dead_code))]
pub const KRB5_OID_MS: [u8; 9] = [0x2a, 0x86, 0x48, 0x82, 0xf7, 0x12, 0x01, 0x02, 0x02];

/// Negotiation error.
#[derive(Debug, PartialEq, Eq)]
pub enum NegError {
    /// Missing, malformed or oversized header.
    BadHeader,
    /// NTLM or a multi-step exchange.
    NotKerberos,
    /// Ticket rejected (detail only for the log).
    Rejected(String),
    /// Kerberos unavailable on this server (detail only for the log).
    Unavailable(String),
}

/// Accepted context.
#[derive(Debug)]
pub struct Accepted {
    /// Client name (`CORP\maria` in SSPI, `maria@CORP.LOCAL` in GSSAPI).
    pub name: String,
    /// Mutual authentication token to send back (if any).
    pub mutual: Option<Vec<u8>>,
}

/// Extracts and decodes the token from `Authorization: Negotiate <b64>`.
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

/// Is the ticket SPN (`got`) the configured one? Case-insensitive;
/// `@REALM` is optional on both sides, but if present it must be `realm`.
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

/// `WWW-Authenticate` value with the mutual token.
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

/// Platform without Kerberos.
#[cfg(not(any(windows, unix)))]
pub struct Acceptor;

#[cfg(not(any(windows, unix)))]
impl Acceptor {
    /// Not supported.
    pub fn new(_: &crate::config::KerberosConfig) -> anyhow::Result<Self> {
        anyhow::bail!("Kerberos is not supported on this platform")
    }

    /// Not supported.
    pub fn accept(&self, _: &[u8]) -> Result<Accepted, NegError> {
        Err(NegError::Unavailable("not supported".into()))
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

    /// Inbound credential of the Negotiate package.
    pub struct Acceptor {
        cred: SecHandle,
        /// SPN required in the ticket (`[kerberos] spn`) and realm.
        spn: Option<(String, String)>,
    }

    // SAFETY: the SSPI credential handle can be used by several
    // threads at once (each call creates its own context).
    unsafe impl Send for Acceptor {}
    // SAFETY: same; the handle is not modified after it is created.
    unsafe impl Sync for Acceptor {}

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    /// Reads a zero-terminated UTF-16 string.
    ///
    /// # Safety
    /// `p` is null or points to zero-terminated UTF-16.
    unsafe fn from_wide(p: *const u16) -> String {
        if p.is_null() {
            return String::new();
        }
        let mut n = 0usize;
        // SAFETY: the string is zero-terminated (function contract).
        while unsafe { *p.add(n) } != 0 {
            n += 1;
        }
        // SAFETY: the n elements were read above.
        String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(p, n) })
    }

    /// Deletes the context when it goes out of scope.
    struct Ctx(SecHandle);

    impl Drop for Ctx {
        fn drop(&mut self) {
            // SAFETY: handle created by AcceptSecurityContext and deleted once.
            unsafe { DeleteSecurityContext(&self.0) };
        }
    }

    impl Acceptor {
        /// Acquires the inbound credential (service account, SPN registered on it).
        pub fn new(cfg: &KerberosConfig) -> anyhow::Result<Self> {
            let pkg = wide("Negotiate");
            let mut cred = SecHandle {
                dwLower: 0,
                dwUpper: 0,
            };
            let mut exp = 0i64;
            // SAFETY: pointers valid during the call; a null principal
            // means the process account; no key function.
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
                anyhow::bail!("AcquireCredentialsHandleW failed (0x{:08x})", st as u32);
            }
            let spn = cfg.spn.clone().map(|s| (s, cfg.realm.clone()));
            Ok(Self { cred, spn })
        }

        /// Server SPN in the accepted ticket (`SECPKG_ATTR_NATIVE_NAMES`).
        fn server_name(ctx: &SecHandle) -> Result<String, NegError> {
            let mut nn = SecPkgContext_NativeNamesW {
                sClientName: null_mut(),
                sServerName: null_mut(),
            };
            // SAFETY: valid context; nn receives two pointers from SSPI.
            let st = unsafe {
                QueryContextAttributesW(ctx, SECPKG_ATTR_NATIVE_NAMES, &mut nn as *mut _ as *mut _)
            };
            // SAFETY: zero-terminated UTF-16 strings from SSPI (or null).
            let server = unsafe { from_wide(nn.sServerName) };
            for p in [nn.sClientName, nn.sServerName] {
                if !p.is_null() {
                    // SAFETY: freed once, with the SSPI function.
                    unsafe { FreeContextBuffer(p as *mut _) };
                }
            }
            if st != SEC_E_OK {
                return Err(NegError::Unavailable(format!(
                    "SECPKG_ATTR_NATIVE_NAMES not supported (0x{:08x})",
                    st as u32
                )));
            }
            Ok(server)
        }

        /// Accepts a single round trip token.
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
            // SAFETY: buffers alive during the call; SSPI allocates the output
            // (ASC_REQ_ALLOCATE_MEMORY) and only reads the input.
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
                // SAFETY: buffer of cbBuffer bytes allocated by SSPI.
                let v = unsafe {
                    std::slice::from_raw_parts(outb.pvBuffer as *const u8, outb.cbBuffer as usize)
                }
                .to_vec();
                // SAFETY: freed once, with the SSPI function.
                unsafe { FreeContextBuffer(outb.pvBuffer) };
                (!v.is_empty()).then_some(v)
            };
            if st == SEC_I_CONTINUE_NEEDED {
                return Err(NegError::NotKerberos);
            }
            // SEC_E_NO_CREDENTIALS: service account without a Kerberos key
            if st as u32 == 0x8009_030e {
                return Err(NegError::Unavailable("SSPI has no credential".into()));
            }
            if st != SEC_E_OK {
                return Err(NegError::Rejected(format!(
                    "AcceptSecurityContext 0x{:08x}",
                    st as u32
                )));
            }
            let Some(guard) = guard else {
                return Err(NegError::Rejected("no context".into()));
            };
            let mut ni = SecPkgContext_NegotiationInfoW {
                PackageInfo: null_mut(),
                NegotiationState: 0,
            };
            // SAFETY: valid context; ni receives a pointer allocated by SSPI.
            let st = unsafe {
                QueryContextAttributesW(
                    &guard.0,
                    SECPKG_ATTR_NEGOTIATION_INFO,
                    &mut ni as *mut _ as *mut _,
                )
            };
            if st != SEC_E_OK || ni.PackageInfo.is_null() {
                return Err(NegError::Rejected("no negotiated package".into()));
            }
            // SAFETY: PackageInfo valid until the FreeContextBuffer below.
            let pkg = unsafe { from_wide((*ni.PackageInfo).Name) };
            // SAFETY: freed once, with the SSPI function.
            unsafe { FreeContextBuffer(ni.PackageInfo as *mut _) };
            if !pkg.eq_ignore_ascii_case("Kerberos") {
                return Err(NegError::NotKerberos);
            }
            // SPN configured: the ticket must be for it (fails closed;
            // no support for the query also rejects)
            if let Some((spn, realm)) = &self.spn {
                let got = Self::server_name(&guard.0)?;
                if !spn_matches(spn, &got, realm) {
                    return Err(NegError::Rejected(format!(
                        "ticket SPN ({got}) differs from the configured one ({spn})"
                    )));
                }
            }
            let mut names = SecPkgContext_NamesW {
                sUserName: null_mut(),
            };
            // SAFETY: valid context; names receives a pointer from SSPI.
            let st = unsafe {
                QueryContextAttributesW(&guard.0, SECPKG_ATTR_NAMES, &mut names as *mut _ as *mut _)
            };
            if st != SEC_E_OK || names.sUserName.is_null() {
                return Err(NegError::Rejected("no client name".into()));
            }
            // SAFETY: zero-terminated UTF-16 string from SSPI.
            let name = unsafe { from_wide(names.sUserName) };
            // SAFETY: freed once, with the SSPI function.
            unsafe { FreeContextBuffer(names.sUserName as *mut _) };
            drop(guard);
            Ok(Accepted { name, mutual })
        }
    }

    impl Drop for Acceptor {
        fn drop(&mut self) {
            // SAFETY: handle from AcquireCredentialsHandleW, freed once.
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
    /// `GSS_KRB5_NT_PRINCIPAL_NAME` (1.2.840.113554.1.2.2.1) in DER.
    const NT_KRB5_PRINCIPAL: [u8; 10] =
        [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x12, 0x01, 0x02, 0x02, 0x01];

    /// GSSAPI functions (valid while `_lib` is alive).
    pub struct Acceptor {
        accept: Accept,
        display: Display,
        rel_buf: RelBuf,
        rel_name: RelName,
        del_ctx: DelCtx,
        import_name: ImportName,
        acquire_cred: AcquireCred,
        rel_cred: RelCred,
        /// `HTTP/host@REALM` when `[kerberos] spn` is set.
        spn: Option<String>,
        _lib: Library,
    }

    /// Acceptor credential released when it goes out of scope (null: whole
    /// keytab).
    struct Cred {
        h: *mut c_void,
        rel: RelCred,
    }

    impl Drop for Cred {
        fn drop(&mut self) {
            if !self.h.is_null() {
                let mut minor = 0u32;
                // SAFETY: credential from gss_acquire_cred, released once.
                unsafe { (self.rel)(&mut minor, &mut self.h) };
            }
        }
    }

    impl Acceptor {
        /// Loads the library and points `KRB5_KTNAME` at the keytab.
        pub fn new(cfg: &KerberosConfig) -> anyhow::Result<Self> {
            if let Some(k) = &cfg.keytab {
                if !k.is_file() {
                    anyhow::bail!("[kerberos] keytab does not exist: {}", k.display());
                }
                std::env::set_var("KRB5_KTNAME", format!("FILE:{}", k.display()));
            }
            // SAFETY: system libraries; the GSSAPI initializers
            // have no requirements beyond running once.
            let lib = unsafe { Library::new("libgssapi_krb5.so.2") }
                .or_else(|_| unsafe { Library::new("libgssapi.so.3") })
                .map_err(|e| anyhow::anyhow!("GSSAPI not found: {e}"))?;
            // SAFETY: signatures per RFC 2744; copied pointers
            // stay valid because the library is kept in `_lib`.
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
                // SPN set: the keytab must have its key right at startup
                if me.spn.is_some() {
                    me.cred()
                        .map_err(|e| anyhow::anyhow!("[kerberos] spn: {e:?}"))?;
                }
                Ok(me)
            }
        }

        /// Acceptor credential for the configured SPN only (no SPN: null,
        /// accepts any principal in the keytab).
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
            // SAFETY: buffer and OID alive during the call; GSSAPI copies them.
            let major = unsafe { (self.import_name)(&mut minor, &buf, &oid, &mut name) };
            if major != COMPLETE || name.is_null() {
                return Err(NegError::Unavailable(format!(
                    "gss_import_name 0x{major:08x}/{minor}"
                )));
            }
            // SAFETY: name imported above; no mechanism set (null
            // = default); accept only; optional outputs null.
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
            // SAFETY: name from gss_import_name, released once.
            unsafe { (self.rel_name)(&mut m2, &mut name) };
            if major != COMPLETE || c.h.is_null() {
                return Err(NegError::Unavailable(format!(
                    "gss_acquire_cred for the SPN 0x{major:08x}/{minor}"
                )));
            }
            Ok(c)
        }

        /// Accepts a single round trip token.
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
            // SAFETY: arguments per RFC 2744; SPN credential or null
            // (whole keytab); no channel bindings; no delegated credential.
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
                // SAFETY: buffer of `length` bytes allocated by GSSAPI.
                Some(
                    unsafe { std::slice::from_raw_parts(out.value as *const u8, out.length) }
                        .to_vec(),
                )
            };
            // SAFETY: releases the output buffer (accepts an empty buffer).
            unsafe { (self.rel_buf)(&mut minor, &mut out) };
            if !ctx.is_null() {
                // SAFETY: context created above, deleted once.
                unsafe { (self.del_ctx)(&mut minor, &mut ctx, null_mut()) };
            }
            let res = self.client_name(major, minor, mech, name);
            if !name.is_null() {
                // SAFETY: name returned by accept, released once.
                unsafe { (self.rel_name)(&mut minor, &mut name) };
            }
            res.map(|name| Accepted { name, mutual })
        }

        /// Checks the accept result and reads the client name from the context.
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
            // GSS_S_NO_CRED (routine error, bits 16..23): keytab missing
            if (major >> 16) & 0xff == 7 {
                return Err(NegError::Unavailable(format!(
                    "keytab has no key ({minor})"
                )));
            }
            if major != COMPLETE {
                return Err(NegError::Rejected(format!(
                    "gss_accept_sec_context 0x{major:08x}/{minor}"
                )));
            }
            // SAFETY: mech comes from GSSAPI (static OID) or is null.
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
            // SAFETY: valid name returned by accept.
            let st = unsafe { (self.display)(&mut m2, name, &mut b, null_mut()) };
            if st != COMPLETE || b.value.is_null() {
                // SAFETY: releases whatever is there (accepts an empty buffer).
                unsafe { (self.rel_buf)(&mut m2, &mut b) };
                return Err(NegError::Rejected("gss_display_name".into()));
            }
            // SAFETY: buffer of `length` bytes from GSSAPI.
            let s = String::from_utf8_lossy(unsafe {
                std::slice::from_raw_parts(b.value as *const u8, b.length)
            })
            .into_owned();
            // SAFETY: released once.
            unsafe { (self.rel_buf)(&mut m2, &mut b) };
            Ok(s)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn negotiate_header() {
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
    fn spn_compared_case_insensitively_with_optional_realm() {
        let r = "CORP.LOCAL";
        let spn = "HTTP/central.corp.local";
        assert!(spn_matches(spn, "HTTP/central.corp.local", r));
        assert!(spn_matches(spn, "http/CENTRAL.corp.local@corp.local", r));
        assert!(spn_matches(
            "HTTP/central.corp.local@CORP.LOCAL",
            "HTTP/central.corp.local",
            r
        ));
        assert!(!spn_matches(spn, "HTTP/other.corp.local", r));
        assert!(!spn_matches(spn, "HTTP/central.corp.local@OTHER.LOCAL", r));
        assert!(!spn_matches(spn, "HTTP/central", r));
        assert!(!spn_matches(spn, "host/central.corp.local", r));
        assert!(!spn_matches(spn, "", r));
        assert!(!spn_matches(spn, "@CORP.LOCAL", r));
    }
}
