//! HTTP Negotiate (SPNEGO/Kerberos) client with the session account.
//!
//! Produces the token for the central server's SPN `HTTP/<host>` without ever
//! seeing the user's password:
//!
//! - Windows: SSPI (`Negotiate` package, rejecting the context if it falls back to
//!   NTLM), with the session's default credential.
//! - Linux and other unixes (except macOS): GSSAPI (MIT or Heimdal) loaded at
//!   runtime (`libgssapi_krb5.so.2`), using the session's Kerberos cache
//!   (`kinit` or domain login via SSSD/realmd).
//! - Android and others: not supported (the phone uses a password or OIDC).
//!
//! This is the only module in the crate with `unsafe` (FFI calls), always with a
//! local `#[allow(unsafe_code)]` and a safety comment.

use base64::Engine;

use crate::oidc::Error;

/// Operating system session account.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Account {
    /// Display name (`COMPANY\jdoe` on Windows, `jdoe@COMPANY` on
    /// Linux).
    pub display: String,
    /// Machine joined to the domain (Windows) or valid Kerberos ticket (Linux).
    pub in_domain: bool,
}

/// SPN host (`HTTP/<host>`) from the central server URL: no port,
/// lowercase and no trailing dot. An IP does not work for Kerberos.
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
            "Kerberos login: the central server address is an IP ({authority}); \
             use the DNS name (the SPN is HTTP/<name>)"
        )));
    }
    let host = authority.split(':').next().unwrap_or("");
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() {
        return Err(Error(
            "Kerberos login: central server URL has no host".into(),
        ));
    }
    // DNS name only: prevents injecting `@`, `/`, space or control chars into the SPN
    if !host
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
        || host.starts_with(['.', '-'])
        || host.contains("..")
    {
        return Err(Error(format!(
            "Kerberos login: invalid SPN name in the central server address ({host:?})"
        )));
    }
    if host.parse::<std::net::IpAddr>().is_ok() {
        return Err(Error(format!(
            "Kerberos login: the central server address is an IP ({host}); \
             use the DNS name (the SPN is HTTP/<name>)"
        )));
    }
    Ok(host)
}

/// Token from the `WWW-Authenticate: Negotiate <base64>` challenge (accepts several
/// comma-separated challenges). `None` if there is no token.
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

/// Standard base64 of the token (`Authorization: Negotiate ...` header).
pub fn encode(token: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(token)
}

/// Decodes standard base64; `None` if empty or invalid.
pub fn decode(s: &str) -> Option<Vec<u8>> {
    if s.is_empty() {
        return None;
    }
    base64::engine::general_purpose::STANDARD.decode(s).ok()
}

/// Client-side security context for `HTTP/<host>`.
pub struct ClientContext {
    inner: imp::Context,
}

impl ClientContext {
    /// Prepares the context for the host (already derived by [`spn_host`]).
    pub fn new(host: &str) -> Result<Self, Error> {
        Ok(Self {
            inner: imp::Context::new(host)?,
        })
    }

    /// One negotiation step: `None` on the first step, then the server's
    /// token. Returns the token to send (if any).
    pub fn step(&mut self, input: Option<&[u8]>) -> Result<Option<Vec<u8>>, Error> {
        self.inner.step(input)
    }

    /// Context established (including mutual authentication).
    pub fn is_complete(&self) -> bool {
        self.inner.complete
    }
}

impl std::fmt::Debug for ClientContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "ClientContext(complete: {})", self.inner.complete)
    }
}

/// Session account, if the system has one usable for Kerberos.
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
            // SAFETY: `pkg` is a zero-terminated UTF-16 string that lives
            // until the end of the call; null principal, logon id and auth data
            // request the session's default credential; the output pointers
            // point to valid local variables.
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
                    "Kerberos login: no session credential (SSPI 0x{:08X})",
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

        /// Package chosen by Negotiate (e.g. "Kerberos" or "NTLM").
        fn package(&self) -> Option<String> {
            let ctx = self.ctx.as_ref()?;
            let mut info = SecPkgContext_NegotiationInfoW {
                PackageInfo: std::ptr::null_mut(),
                NegotiationState: 0,
            };
            // SAFETY: `ctx` is a valid context created by
            // InitializeSecurityContextW; `info` has the layout expected for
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
            // SAFETY: SSPI returned a SecPkgInfoW it allocated, with a
            // zero-terminated `Name` (or null); we read up to the zero and
            // free it with FreeContextBuffer right after.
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
            // SAFETY: valid credential (Drop only frees it later); `prev` is
            // null on the first step or the previous context; `target` is
            // zero-terminated UTF-16; the input buffer points to
            // `input`, which lives until the end of the call (SSPI only reads); the
            // output one is allocated by SSPI (ISC_REQ_ALLOCATE_MEMORY) and freed
            // below with FreeContextBuffer.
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
                // SAFETY: SSPI allocated `cbBuffer` bytes in `pvBuffer`;
                // we copy and free them exactly once.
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
                    "Kerberos login: failed to get the ticket for {} (SSPI 0x{:08X}; \
                     check the SPN in AD and whether the machine is joined to the domain)",
                    String::from_utf16_lossy(&self.target[..self.target.len() - 1]),
                    st as u32
                )));
            }
            self.ctx = Some(new_ctx);
            // Kerberos only: NTLM has no real mutual authentication. Without
            // knowing the package, refuse as well (the token does not leave here).
            match self.package() {
                Some(p) if p.eq_ignore_ascii_case("kerberos") => {}
                p => {
                    return Err(Error(format!(
                        "Kerberos login: Windows chose {} instead of Kerberos \
                         (check the SPN HTTP/<host> and access to the domain controller)",
                        p.as_deref().unwrap_or("an unknown package")
                    )));
                }
            }
            if st == SEC_E_OK {
                if attrs & ISC_RET_MUTUAL_AUTH == 0 {
                    return Err(Error(
                        "Kerberos login: server did not confirm its identity (mutual authentication)"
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
            // SAFETY: handles obtained from SSPI, freed exactly once here.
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
        // SAFETY: null server = local machine; the returned buffer is
        // freed with NetApiBufferFree.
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
        // SAFETY: `buf` has `n` slots; the system writes at most that many
        // and returns in `n` the length without the trailing zero.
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
    /// 1.2.840.48018.1.2.2 (Kerberos 5, old Microsoft OID)
    static KRB5_MS: [u8; 9] = [0x2a, 0x86, 0x48, 0x82, 0xf7, 0x12, 0x01, 0x02, 0x02];
    /// 1.3.6.1.5.5.2 (SPNEGO, what HTTP Negotiate expects)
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

    /// GSSAPI functions; the pointers are valid while `_lib` lives.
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
            // SAFETY: loading the system GSSAPI only runs its constructors
            // (MIT or Heimdal), which have no known side effects
            // beyond internal initialization.
            let lib = LIBS
                .iter()
                .find_map(|n| unsafe { libloading::Library::new(n) }.ok())
                .ok_or_else(|| {
                    Error("Kerberos login: GSSAPI library (libgssapi_krb5) not found".into())
                })?;
            macro_rules! sym {
                ($name:literal, $t:ty) => {{
                    // SAFETY: the declared type follows the C signature from
                    // RFC 2744; the pointer is copied but `lib` is kept
                    // alongside, so it is never used after unloading.
                    let s: libloading::Symbol<$t> = unsafe { lib.get($name) }
                        .map_err(|e| Error(format!("Kerberos login: incomplete GSSAPI: {e}")))?;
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

        /// Copies and frees a GSSAPI buffer.
        fn take(&self, b: &mut Buffer) -> Vec<u8> {
            if b.value.is_null() {
                return Vec::new();
            }
            // SAFETY: buffer filled by GSSAPI with `length` bytes in
            // `value`; we copy and free it with gss_release_buffer.
            unsafe {
                let v = std::slice::from_raw_parts(b.value as *const u8, b.length).to_vec();
                let mut m = 0;
                (self.release_buffer)(&mut m, b);
                v
            }
        }

        /// Error text (mechanism code, more useful than the GSS one).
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
                    // SAFETY: valid arguments; null mech = default; the
                    // output buffer is freed by `take`.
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

        /// Principal of the default Kerberos cache (`None` if there is no ticket).
        fn principal(&self) -> Result<String, String> {
            let mut minor = 0;
            let mut name: Name = std::ptr::null_mut();
            let mut life = 0u32;
            // SAFETY: null credential = default (session cache); outputs
            // point to valid locations; null usage/mechs are not requested.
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
                    // SAFETY: name returned by GSSAPI, freed once.
                    unsafe { (self.release_name)(&mut m, &mut name) };
                }
                return Err(self.status(major, minor));
            }
            let mut b = Buffer::empty();
            // SAFETY: valid `name`; the buffer is freed by `take` and the name
            // right after.
            let r = unsafe { (self.display_name)(&mut minor, name, &mut b, std::ptr::null_mut()) };
            let s = String::from_utf8_lossy(&self.take(&mut b)).into_owned();
            let mut m = 0;
            // SAFETY: same as above.
            unsafe { (self.release_name)(&mut m, &mut name) };
            if is_error(r) {
                return Err(self.status(r, minor));
            }
            Ok(s)
        }
    }

    const NO_TICKET: &str = "no Kerberos ticket: run kinit or log in to the domain";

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
                    format!("Kerberos login: {NO_TICKET}")
                } else {
                    format!("Kerberos login: {NO_TICKET} ({d})")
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
            // SAFETY: `svc` and `nt` live until the end of the call (GSSAPI copies
            // the name); the returned name is freed in Drop.
            let major = unsafe { (gss.import_name)(&mut minor, &input, &nt, &mut name) };
            if is_error(major) {
                return Err(Error(format!(
                    "Kerberos login: invalid service name ({})",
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
            // Requested flags: only GSS_C_MUTUAL_FLAG (no GSS_C_DELEG_FLAG, the
            // credential is never delegated to the central server).
            // SAFETY: null credential = default; `self.ctx` starts null and is
            // maintained by GSSAPI between steps; `self.name` is valid;
            // `mech` and `in_buf` live until the end of the call (read only); the
            // output token is freed by `take`.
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
                    "Kerberos login: failed to get the ticket for HTTP/<host> ({}); \
                     check the SPN and the ticket (klist)",
                    self.gss.status(major, minor)
                )));
            }
            if major & GSS_S_CONTINUE_NEEDED == 0 {
                if flags & GSS_C_MUTUAL_FLAG == 0 {
                    return Err(Error(
                        "Kerberos login: server did not confirm its identity (mutual authentication)"
                            .into(),
                    ));
                }
                // SPNEGO may negotiate another mechanism (e.g. NTLM via
                // gss-ntlmssp): only Kerberos is accepted
                // SAFETY: `actual` is null or points to a static GSSAPI OID
                // (not freed), with `length` bytes in `elements`.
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
                        "Kerberos login: GSSAPI negotiated a mechanism that is not Kerberos".into(),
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
            // SAFETY: context and name created by this `gss` GSSAPI,
            // freed exactly once; output token not requested (null).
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
                "Kerberos login: not supported on this system (use user and password)".into(),
            ))
        }

        pub fn step(&mut self, _input: Option<&[u8]>) -> Result<Option<Vec<u8>>, Error> {
            Err(Error("Kerberos login: not supported on this system".into()))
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
    fn spn_from_url() {
        assert_eq!(
            spn_host("https://Central.Company.LOCAL:8443/api").unwrap(),
            "central.company.local"
        );
        assert_eq!(
            spn_host("https://central.company.local.").unwrap(),
            "central.company.local"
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
    fn negotiate_challenge() {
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
