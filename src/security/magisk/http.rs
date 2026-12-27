//! Minimal HTTPS GET for Magisk release lookup (Windows WinHTTP, zero dependencies).
//!
//! Uses the system TLS trust store and system proxy configuration. Redirects
//! are disabled so a request can never be silently forwarded to an unexpected
//! host; proxy mirror candidates are tried explicitly by `release.rs`.

#[cfg(target_os = "windows")]
mod win {

    use std::ffi::c_void;
    use std::os::raw::c_char;

    type Hinternet = *mut c_void;
    type Hinterconn = *mut c_void;
    type Hinterreq = *mut c_void;
    type Dword = u32;

    const WINHTTP_ACCESS_TYPE_DEFAULT_PROXY: Dword = 0;
    const WINHTTP_FLAG_SECURE: Dword = 0x0080_0000;
    const WINHTTP_QUERY_STATUS_CODE: Dword = 19;
    const WINHTTP_HEADER_NAME_BY_INDEX: *const u16 = std::ptr::null();
    const WINHTTP_NO_HEADER_INDEX: *mut Dword = std::ptr::null_mut();
    const WINHTTP_OPTION_REDIRECT_POLICY: Dword = 88;
    const WINHTTP_OPTION_REDIRECT_POLICY_NEVER: Dword = 0;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn LoadLibraryA(name: *const c_char) -> *mut c_void;
        fn GetProcAddress(module: *mut c_void, name: *const c_char) -> *mut c_void;
        fn FreeLibrary(module: *mut c_void) -> i32;
    }

    type FnWinHttpOpen =
        unsafe extern "system" fn(*const u16, Dword, *const u16, *const u16, Dword) -> Hinternet;
    type FnWinHttpConnect =
        unsafe extern "system" fn(Hinternet, *const u16, u16, Dword) -> Hinterconn;
    type FnWinHttpOpenRequest = unsafe extern "system" fn(
        Hinterconn,
        *const u16,
        *const u16,
        *const u16,
        *const u16,
        *const *const u16,
        Dword,
    ) -> Hinterreq;
    type FnWinHttpSetTimeouts = unsafe extern "system" fn(Hinternet, i32, i32, i32, i32) -> i32;
    type FnWinHttpSetOption =
        unsafe extern "system" fn(Hinternet, Dword, *const c_void, Dword) -> i32;
    type FnWinHttpSendRequest = unsafe extern "system" fn(
        Hinterreq,
        *const u16,
        Dword,
        *mut c_void,
        Dword,
        Dword,
        usize,
    ) -> i32;
    type FnWinHttpReceiveResponse = unsafe extern "system" fn(Hinterreq, *mut c_void) -> i32;
    type FnWinHttpQueryHeaders = unsafe extern "system" fn(
        Hinterreq,
        Dword,
        *const u16,
        *mut c_void,
        *mut Dword,
        *const Dword,
    ) -> i32;
    type FnWinHttpReadData =
        unsafe extern "system" fn(Hinterreq, *mut c_void, Dword, *mut Dword) -> i32;
    type FnWinHttpCloseHandle = unsafe extern "system" fn(Hinternet) -> i32;

    struct WinHttp {
        module: *mut c_void,
        open: FnWinHttpOpen,
        connect: FnWinHttpConnect,
        open_request: FnWinHttpOpenRequest,
        set_timeouts: FnWinHttpSetTimeouts,
        set_option: FnWinHttpSetOption,
        send_request: FnWinHttpSendRequest,
        receive_response: FnWinHttpReceiveResponse,
        query_headers: FnWinHttpQueryHeaders,
        read_data: FnWinHttpReadData,
        close: FnWinHttpCloseHandle,
    }

    impl WinHttp {
        fn load() -> Result<Self, String> {
            let module = unsafe { LoadLibraryA(c"winhttp.dll".as_ptr()) };
            if module.is_null() {
                return Err("winhttp.dll is unavailable".into());
            }
            macro_rules! proc {
                ($name:literal) => {{
                    let p = unsafe {
                        GetProcAddress(module, concat!($name, "\0").as_ptr() as *const c_char)
                    };
                    if p.is_null() {
                        unsafe { FreeLibrary(module) };
                        return Err(concat!("missing WinHTTP function: ", $name).into());
                    }
                    unsafe { std::mem::transmute_copy::<*mut c_void, _>(&p) }
                }};
            }
            Ok(Self {
                module,
                open: proc!("WinHttpOpen"),
                connect: proc!("WinHttpConnect"),
                open_request: proc!("WinHttpOpenRequest"),
                set_timeouts: proc!("WinHttpSetTimeouts"),
                set_option: proc!("WinHttpSetOption"),
                send_request: proc!("WinHttpSendRequest"),
                receive_response: proc!("WinHttpReceiveResponse"),
                query_headers: proc!("WinHttpQueryHeaders"),
                read_data: proc!("WinHttpReadData"),
                close: proc!("WinHttpCloseHandle"),
            })
        }
    }

    impl Drop for WinHttp {
        fn drop(&mut self) {
            unsafe { FreeLibrary(self.module) };
        }
    }

    struct HandleGuard<'a> {
        api: &'a WinHttp,
        handle: Hinternet,
    }
    impl Drop for HandleGuard<'_> {
        fn drop(&mut self) {
            if !self.handle.is_null() {
                unsafe { (self.api.close)(self.handle) };
            }
        }
    }

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    /// Parse strict `https://host[:port]/path` (query/fragment/userinfo rejected).
    fn parse_target(url: &str) -> Result<(String, u16, String), String> {
        let rest = url
            .strip_prefix("https://")
            .ok_or("URL must start with https://")?;
        if rest.is_empty() || url.contains('@') || url.contains('?') || url.contains('#') {
            return Err("unsupported URL characters".into());
        }
        if rest
            .bytes()
            .any(|b| b <= 0x20 || b == 0x7f || !b.is_ascii())
        {
            return Err("non-ASCII or whitespace in URL".into());
        }
        let (authority, path) = match rest.find('/') {
            Some(i) => (&rest[..i], &rest[i..]),
            None => (rest, "/"),
        };
        let (host, port) = match authority.rsplit_once(':') {
            Some((h, p)) => {
                let port: u16 = p.parse().map_err(|_| "invalid URL port")?;
                if port == 0 || h.is_empty() {
                    return Err("invalid URL authority".into());
                }
                (h, port)
            }
            None => (authority, 443),
        };
        if host.is_empty()
            || host.len() > 253
            || !host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
        {
            return Err("invalid URL host".into());
        }
        Ok((host.to_ascii_lowercase(), port, path.to_string()))
    }

    pub(super) fn get_https(
        url: &str,
        max_bytes: usize,
        timeout_ms: u64,
    ) -> Result<Vec<u8>, String> {
        let (host, port, path) = parse_target(url)?;
        let api = WinHttp::load()?;
        let agent_w = wide("mtkclient-rs");
        let session = unsafe {
            (api.open)(
                agent_w.as_ptr(),
                WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
                std::ptr::null(),
                std::ptr::null(),
                0,
            )
        };
        if session.is_null() {
            return Err("WinHttpOpen failed".into());
        }
        let session_guard = HandleGuard {
            api: &api,
            handle: session,
        };
        let t = timeout_ms.min(i32::MAX as u64) as i32;
        unsafe { (api.set_timeouts)(session, t, t, t, t) };

        // Keep WinHTTP default TLS validation (system trust store, no flags relaxed).
        let policy: Dword = WINHTTP_OPTION_REDIRECT_POLICY_NEVER;
        unsafe {
            (api.set_option)(
                session,
                WINHTTP_OPTION_REDIRECT_POLICY,
                &policy as *const _ as *const c_void,
                std::mem::size_of::<Dword>() as Dword,
            )
        };

        let host_w = wide(&host);
        let conn = unsafe { (api.connect)(session, host_w.as_ptr(), port, 0) };
        if conn.is_null() {
            return Err(format!("WinHttpConnect failed for {host}:{port}"));
        }
        let conn_guard = HandleGuard {
            api: &api,
            handle: conn,
        };
        let path_w = wide(&path);
        let get_w = wide("GET");
        let req = unsafe {
            (api.open_request)(
                conn,
                get_w.as_ptr(),
                path_w.as_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null(),
                WINHTTP_FLAG_SECURE,
            )
        };
        if req.is_null() {
            return Err("WinHttpOpenRequest failed".into());
        }
        let req_guard = HandleGuard {
            api: &api,
            handle: req,
        };
        if unsafe { (api.send_request)(req, std::ptr::null(), 0, std::ptr::null_mut(), 0, 0, 0) }
            == 0
        {
            return Err(format!(
                "WinHttpSendRequest failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        if unsafe { (api.receive_response)(req, std::ptr::null_mut()) } == 0 {
            return Err(format!(
                "WinHttpReceiveResponse failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        let mut status: Dword = 0;
        let mut status_len = std::mem::size_of::<Dword>() as Dword;
        if unsafe {
            (api.query_headers)(
                req,
                WINHTTP_QUERY_STATUS_CODE,
                WINHTTP_HEADER_NAME_BY_INDEX,
                &mut status as *mut _ as *mut c_void,
                &mut status_len,
                WINHTTP_NO_HEADER_INDEX,
            )
        } == 0
            || status != 200
        {
            return Err(format!("HTTP status {status}"));
        }
        let mut out = Vec::new();
        loop {
            let mut avail: Dword = 0;
            if unsafe {
                (api.read_data)(
                    req,
                    &mut avail as *mut _ as *mut c_void,
                    4,
                    std::ptr::null_mut(),
                )
            } == 0
            {
                return Err(format!(
                    "WinHttpReadData failed: {}",
                    std::io::Error::last_os_error()
                ));
            }
            if avail == 0 {
                break;
            }
            if out.len() + avail as usize > max_bytes {
                return Err(format!("response exceeds {max_bytes} bytes"));
            }
            let old = out.len();
            out.resize(old + avail as usize, 0);
            let mut got: Dword = 0;
            if unsafe {
                (api.read_data)(req, out[old..].as_mut_ptr() as *mut c_void, avail, &mut got)
            } == 0
            {
                return Err(format!(
                    "WinHttpReadData failed: {}",
                    std::io::Error::last_os_error()
                ));
            }
            out.truncate(old + got as usize);
            if got == 0 {
                break;
            }
        }
        // Keep guards alive until after all reads.
        let _ = (&session_guard, &conn_guard, &req_guard, policy);
        Ok(out)
    }
}

/// HTTPS GET returning the response body, bounded by `max_bytes`.
///
/// On non-Windows builds this fails closed with an actionable message;
/// `--magisk-apk <path>` remains available for offline payload injection.
pub fn https_get(url: &str, max_bytes: usize, timeout_ms: u64) -> Result<Vec<u8>, String> {
    #[cfg(target_os = "windows")]
    {
        win::get_https(url, max_bytes, timeout_ms)
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = (url, max_bytes, timeout_ms);
        Err("Live Magisk release lookup requires Windows WinHTTP; use --magisk-apk <path> on this platform".into())
    }
}
