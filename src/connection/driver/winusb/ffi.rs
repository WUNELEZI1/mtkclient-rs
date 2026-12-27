//! Minimal Win32 FFI types, constants and dynamic DLL loader for the in-house
//! WinUSB driver installer.
//!
//! All functions are resolved at runtime via `LoadLibraryA` / `GetProcAddress`
//! so the installer links against kernel32 only and works on both MSVC and
//! MinGW toolchains (no import libraries, no static C runtime coupling).

#![cfg(target_os = "windows")]

use std::ffi::c_void;
use std::os::raw::c_char;

pub(crate) type Handle = *mut c_void;
pub(crate) type Module = *mut c_void;
pub(crate) type HcryptProv = usize;
pub(crate) type HcryptKey = usize;
pub(crate) type HcertStore = *mut c_void;
pub(crate) type PccertContext = *const c_void;
pub(crate) type Farproc = *mut c_void;

pub(crate) const INVALID_HANDLE_VALUE: Handle = usize::MAX as Handle;

// advapi32
pub(crate) const PROV_RSA_FULL: u32 = 1;
pub(crate) const CRYPT_VERIFYCONTEXT: u32 = 0xF000_0000;
pub(crate) const CRYPT_NEWKEYSET: u32 = 0x0000_0008;
pub(crate) const CRYPT_DELETEKEYSET: u32 = 0x0000_0010;
pub(crate) const CRYPT_MACHINE_KEYSET: u32 = 0x0000_0020;
pub(crate) const CRYPT_SILENT: u32 = 0x0000_0040;
pub(crate) const AT_SIGNATURE: u32 = 2;
pub(crate) const CRYPT_EXPORTABLE: u32 = 0x0000_0001;
pub(crate) const CALG_SHA_256: u32 = 0x0000_800C;

// crypt32
pub(crate) const X509_ASN_ENCODING: u32 = 0x0000_0001;
pub(crate) const CERT_X500_NAME_STR: u32 = 3;
pub(crate) const CERT_STORE_PROV_SYSTEM_W: *const c_char = 10 as *const c_char;
pub(crate) const CERT_SYSTEM_STORE_LOCAL_MACHINE: u32 = 0x0002_0000;
pub(crate) const CERT_STORE_ADD_REPLACE_EXISTING: u32 = 3;
pub(crate) const CERT_NAME_SIMPLE_DISPLAY_TYPE: u32 = 4;

pub(crate) const OID_RSA_SHA256RSA: &[u8] = b"1.2.840.113549.1.1.11\0";
pub(crate) const OID_BASIC_CONSTRAINTS2: &[u8] = b"2.5.29.19\0";
pub(crate) const OID_ENHANCED_KEY_USAGE: &[u8] = b"2.5.29.37\0";
pub(crate) const OID_CODE_SIGNING: &[u8] = b"1.3.6.1.5.5.7.3.3\0";
pub(crate) const OID_OIWSEC_SHA1: &[u8] = b"1.3.14.3.2.26\0";
pub(crate) const OID_SPC_CAB_DATA: &[u8] = b"1.3.6.1.4.1.311.2.1.25\0";

// wintrust
pub(crate) const CRYPTCAT_OPEN_CREATENEW: u32 = 0x0000_0001;
pub(crate) const CRYPTCAT_ATTR_AUTHENTICATED: u32 = 0x1000_0000;
pub(crate) const CRYPTCAT_ATTR_NAMEASCII: u32 = 0x0000_0001;
pub(crate) const CRYPTCAT_ATTR_DATAASCII: u32 = 0x0001_0000;
pub(crate) const SPC_FILE_LINK_CHOICE: u32 = 3;
pub(crate) const SHA1_HASH_LEN: usize = 20;
/// `DRIVER_ACTION_VERIFY` subject type GUID for INF catalog members
/// (`{DE351A42-8E59-11D0-8C47-00C04FC295EE}`).
pub(crate) const INF_SUBJECT_TYPE: [u8; 16] = [
    0x42, 0x1A, 0x35, 0xDE, 0x59, 0x8E, 0xD0, 0x11, 0x8C, 0x47, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE,
];

// mssign32
pub(crate) const SIGNER_SUBJECT_FILE: u32 = 1;
pub(crate) const SIGNER_CERT_STORE: u32 = 2;
pub(crate) const SIGNER_CERT_POLICY_CHAIN: u32 = 2;
pub(crate) const SIGNER_NO_ATTR: u32 = 0;
pub(crate) const S_OK: i32 = 0;

#[repr(C)]
#[derive(Clone, Copy)]
pub(crate) struct CryptDataBlob {
    pub(crate) cb_data: u32,
    pub(crate) pb_data: *mut u8,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub(crate) struct CryptAlgorithmIdentifier {
    pub(crate) psz_obj_id: *const u8,
    pub(crate) parameters: CryptDataBlob,
}

#[repr(C)]
pub(crate) struct CryptKeyProvInfo {
    pub(crate) pwsz_container_name: *const u16,
    pub(crate) pwsz_prov_name: *const u16,
    pub(crate) dw_prov_type: u32,
    pub(crate) dw_flags: u32,
    pub(crate) c_prov_param: u32,
    pub(crate) rg_prov_param: *mut c_void,
    pub(crate) dw_key_spec: u32,
}

#[repr(C)]
pub(crate) struct CertExtension {
    pub(crate) psz_obj_id: *const u8,
    pub(crate) f_critical: i32,
    pub(crate) value: CryptDataBlob,
}

#[repr(C)]
pub(crate) struct CertExtensions {
    pub(crate) c_extension: u32,
    pub(crate) rg_extension: *mut CertExtension,
}

#[repr(C)]
pub(crate) struct CertBasicConstraints2Info {
    pub(crate) f_ca: i32,
    pub(crate) f_path_len_constraint: i32,
    pub(crate) dw_path_len_constraint: u32,
}

#[repr(C)]
pub(crate) struct CertEnhKeyUsage {
    pub(crate) c_usage_identifier: u32,
    pub(crate) rgpsz_usage_identifier: *const *const u8,
}

#[repr(C)]
pub(crate) struct SpcLink {
    pub(crate) dw_link_choice: u32,
    pub(crate) _pad: u32,
    pub(crate) pwsz_url: *const u16,
    #[cfg(target_pointer_width = "64")]
    pub(crate) _union_tail: [u8; 24],
    #[cfg(target_pointer_width = "32")]
    pub(crate) _union_tail: [u8; 20],
}

#[repr(C)]
pub(crate) struct SipIndirectData {
    pub(crate) data: CryptAlgorithmIdentifier,
    pub(crate) digest_algorithm: CryptAlgorithmIdentifier,
    pub(crate) digest: CryptDataBlob,
}

#[repr(C)]
pub(crate) struct SignerFileInfo {
    pub(crate) cb_size: u32,
    pub(crate) pwsz_file_name: *const u16,
    pub(crate) h_file: Handle,
}

#[repr(C)]
pub(crate) struct SignerSubjectInfo {
    pub(crate) cb_size: u32,
    pub(crate) pdw_index: *mut u32,
    pub(crate) dw_subject_choice: u32,
    pub(crate) p_signer_file_info: *const SignerFileInfo,
}

#[repr(C)]
pub(crate) struct SignerCertStoreInfo {
    pub(crate) cb_size: u32,
    pub(crate) p_signing_cert: PccertContext,
    pub(crate) dw_cert_policy: u32,
    pub(crate) h_cert_store: HcertStore,
}

#[repr(C)]
pub(crate) struct SignerCert {
    pub(crate) cb_size: u32,
    pub(crate) dw_cert_choice: u32,
    pub(crate) p_cert_store_info: *const SignerCertStoreInfo,
    pub(crate) hwnd: Handle,
}

#[repr(C)]
pub(crate) struct SignerSignatureInfo {
    pub(crate) cb_size: u32,
    pub(crate) algid_hash: u32,
    pub(crate) dw_attr_choice: u32,
    pub(crate) p_attr_authcode: *mut c_void,
    pub(crate) ps_authenticated: *mut c_void,
    pub(crate) ps_unauthenticated: *mut c_void,
}

#[link(name = "kernel32")]
unsafe extern "system" {
    pub(crate) fn LoadLibraryA(lp_lib_file_name: *const c_char) -> Module;
    pub(crate) fn GetProcAddress(h_module: Module, lp_proc_name: *const c_char) -> Farproc;
    pub(crate) fn FreeLibrary(h_lib_module: Module) -> i32;
    pub(crate) fn CreateFileW(
        lp_file_name: *const u16,
        dw_desired_access: u32,
        dw_share_mode: u32,
        lp_security_attributes: *mut c_void,
        dw_creation_disposition: u32,
        dw_flags_and_attributes: u32,
        h_template_file: Handle,
    ) -> Handle;
    pub(crate) fn CloseHandle(h_object: Handle) -> i32;
}

pub(crate) struct Dll {
    name: &'static str,
    module: Module,
}

impl Dll {
    pub(crate) fn load(name: &'static str, bytes: &[u8]) -> Result<Self, String> {
        let module = unsafe { LoadLibraryA(bytes.as_ptr() as *const c_char) };
        if module.is_null() {
            return Err(format!("LoadLibrary failed for {name}"));
        }
        Ok(Self { name, module })
    }

    pub(crate) fn proc<T>(&self, symbol: &[u8]) -> Result<T, String> {
        let addr = unsafe { GetProcAddress(self.module, symbol.as_ptr() as *const c_char) };
        if addr.is_null() {
            return Err(format!(
                "GetProcAddress failed for {} in {}",
                String::from_utf8_lossy(symbol),
                self.name
            ));
        }
        Ok(unsafe { std::mem::transmute_copy::<Farproc, T>(&addr) })
    }
}

impl Drop for Dll {
    fn drop(&mut self) {
        unsafe { FreeLibrary(self.module) };
    }
}

pub(crate) type FnCryptAcquireContextW =
    unsafe extern "system" fn(*mut HcryptProv, *const u16, *const u16, u32, u32) -> i32;
pub(crate) type FnCryptReleaseContext = unsafe extern "system" fn(HcryptProv, u32) -> i32;
pub(crate) type FnCryptGenKey =
    unsafe extern "system" fn(HcryptProv, u32, u32, *mut HcryptKey) -> i32;
pub(crate) type FnCryptDestroyKey = unsafe extern "system" fn(HcryptKey) -> i32;

pub(crate) type FnCertStrToNameW = unsafe extern "system" fn(
    u32,
    *const u16,
    u32,
    *mut c_void,
    *mut u8,
    *mut u32,
    *mut *const u16,
) -> i32;
pub(crate) type FnCertCreateSelfSignCertificate = unsafe extern "system" fn(
    usize,
    *const CryptDataBlob,
    u32,
    *const CryptKeyProvInfo,
    *const CryptAlgorithmIdentifier,
    *const c_void,
    *const c_void,
    *const CertExtensions,
) -> PccertContext;
pub(crate) type FnCertOpenStore =
    unsafe extern "system" fn(*const c_char, u32, usize, u32, *const c_void) -> HcertStore;
pub(crate) type FnCertCloseStore = unsafe extern "system" fn(HcertStore, u32) -> i32;
pub(crate) type FnCertAddCertificateContextToStore =
    unsafe extern "system" fn(HcertStore, PccertContext, u32, *mut PccertContext) -> i32;
pub(crate) type FnCertEnumCertificatesInStore =
    unsafe extern "system" fn(HcertStore, PccertContext) -> PccertContext;
pub(crate) type FnCertDeleteCertificateFromStore = unsafe extern "system" fn(PccertContext) -> i32;
pub(crate) type FnCertFreeCertificateContext = unsafe extern "system" fn(PccertContext) -> i32;
pub(crate) type FnCertGetNameStringW =
    unsafe extern "system" fn(PccertContext, u32, u32, *mut c_void, *mut u16, u32) -> u32;
pub(crate) type FnCryptEncodeObject =
    unsafe extern "system" fn(u32, *const u8, *const c_void, *mut u8, *mut u32) -> i32;

pub(crate) type FnCertAddEncodedCertificateToStore =
    unsafe extern "system" fn(HcertStore, u32, *const u8, u32, u32, *mut PccertContext) -> i32;

pub(crate) type FnCryptCATOpen =
    unsafe extern "system" fn(*mut u16, u32, usize, u32, u32) -> Handle;
pub(crate) type FnCryptCATClose = unsafe extern "system" fn(Handle) -> i32;
pub(crate) type FnCryptCATPersistStore = unsafe extern "system" fn(Handle) -> i32;
pub(crate) type FnCryptCATPutCatAttrInfo =
    unsafe extern "system" fn(Handle, *mut u16, u32, u32, *mut u8) -> *mut c_void;
pub(crate) type FnCryptCATPutMemberInfo = unsafe extern "system" fn(
    Handle,
    *mut u16,
    *mut u16,
    *const u8,
    u32,
    u32,
    *mut u8,
) -> *mut c_void;
pub(crate) type FnCryptCATPutAttrInfo =
    unsafe extern "system" fn(Handle, *mut c_void, *mut u16, u32, u32, *mut u8) -> *mut c_void;
pub(crate) type FnCryptCATAdminCalcHashFromFileHandle =
    unsafe extern "system" fn(Handle, *mut u32, *mut u8, u32) -> i32;

pub(crate) type FnSignerSignEx = unsafe extern "system" fn(
    u32,
    *const SignerSubjectInfo,
    *const SignerCert,
    *const SignerSignatureInfo,
    *mut c_void,
    *const u16,
    *mut c_void,
    *mut c_void,
    *mut *mut c_void,
) -> i32;
pub(crate) type FnSignerFreeSignerContext = unsafe extern "system" fn(*mut c_void);

const DLL_ADVAPI32: &[u8] = b"advapi32.dll\0";
const DLL_CRYPT32: &[u8] = b"crypt32.dll\0";
const DLL_WINTRUST: &[u8] = b"wintrust.dll\0";
const DLL_MSSIGN32: &[u8] = b"mssign32.dll\0";

pub(crate) struct Apis {
    // Kept alive for the lifetime of `Apis` so resolved function pointers stay valid.
    #[allow(dead_code)]
    advapi32: Dll,
    #[allow(dead_code)]
    crypt32: Dll,
    #[allow(dead_code)]
    wintrust: Dll,
    #[allow(dead_code)]
    mssign32: Dll,
    pub(crate) acquire_context: FnCryptAcquireContextW,
    pub(crate) release_context: FnCryptReleaseContext,
    pub(crate) gen_key: FnCryptGenKey,
    pub(crate) destroy_key: FnCryptDestroyKey,
    pub(crate) cert_str_to_name: FnCertStrToNameW,
    pub(crate) create_self_signed: FnCertCreateSelfSignCertificate,
    pub(crate) open_store: FnCertOpenStore,
    pub(crate) close_store: FnCertCloseStore,
    pub(crate) add_cert_to_store: FnCertAddCertificateContextToStore,
    pub(crate) add_encoded_cert: FnCertAddEncodedCertificateToStore,
    pub(crate) enum_certs: FnCertEnumCertificatesInStore,
    pub(crate) delete_cert: FnCertDeleteCertificateFromStore,
    pub(crate) free_cert: FnCertFreeCertificateContext,
    pub(crate) get_name_string: FnCertGetNameStringW,
    pub(crate) crypt_encode_object: FnCryptEncodeObject,
    pub(crate) cat_open: FnCryptCATOpen,
    pub(crate) cat_close: FnCryptCATClose,
    pub(crate) cat_persist: FnCryptCATPersistStore,
    pub(crate) cat_put_cat_attr: FnCryptCATPutCatAttrInfo,
    pub(crate) cat_put_member: FnCryptCATPutMemberInfo,
    pub(crate) cat_put_attr: FnCryptCATPutAttrInfo,
    pub(crate) cat_calc_hash: FnCryptCATAdminCalcHashFromFileHandle,
    pub(crate) signer_sign_ex: FnSignerSignEx,
    pub(crate) signer_free_context: FnSignerFreeSignerContext,
}

impl Apis {
    pub(crate) fn load() -> Result<Self, String> {
        let advapi32 = Dll::load("advapi32.dll", DLL_ADVAPI32)?;
        let crypt32 = Dll::load("crypt32.dll", DLL_CRYPT32)?;
        let wintrust = Dll::load("wintrust.dll", DLL_WINTRUST)?;
        let mssign32 = Dll::load("mssign32.dll", DLL_MSSIGN32)?;
        Ok(Self {
            acquire_context: advapi32.proc(b"CryptAcquireContextW\0")?,
            release_context: advapi32.proc(b"CryptReleaseContext\0")?,
            gen_key: advapi32.proc(b"CryptGenKey\0")?,
            destroy_key: advapi32.proc(b"CryptDestroyKey\0")?,
            cert_str_to_name: crypt32.proc(b"CertStrToNameW\0")?,
            create_self_signed: crypt32.proc(b"CertCreateSelfSignCertificate\0")?,
            open_store: crypt32.proc(b"CertOpenStore\0")?,
            close_store: crypt32.proc(b"CertCloseStore\0")?,
            add_cert_to_store: crypt32.proc(b"CertAddCertificateContextToStore\0")?,
            add_encoded_cert: crypt32.proc(b"CertAddEncodedCertificateToStore\0")?,
            enum_certs: crypt32.proc(b"CertEnumCertificatesInStore\0")?,
            delete_cert: crypt32.proc(b"CertDeleteCertificateFromStore\0")?,
            free_cert: crypt32.proc(b"CertFreeCertificateContext\0")?,
            get_name_string: crypt32.proc(b"CertGetNameStringW\0")?,
            crypt_encode_object: crypt32.proc(b"CryptEncodeObject\0")?,
            cat_open: wintrust.proc(b"CryptCATOpen\0")?,
            cat_close: wintrust.proc(b"CryptCATClose\0")?,
            cat_persist: wintrust.proc(b"CryptCATPersistStore\0")?,
            cat_put_cat_attr: wintrust.proc(b"CryptCATPutCatAttrInfo\0")?,
            cat_put_member: wintrust.proc(b"CryptCATPutMemberInfo\0")?,
            cat_put_attr: wintrust.proc(b"CryptCATPutAttrInfo\0")?,
            cat_calc_hash: wintrust.proc(b"CryptCATAdminCalcHashFromFileHandle\0")?,
            signer_sign_ex: mssign32.proc(b"SignerSignEx\0")?,
            signer_free_context: mssign32.proc(b"SignerFreeSignerContext\0")?,
            advapi32,
            crypt32,
            wintrust,
            mssign32,
        })
    }
}

pub(crate) struct HandleGuard(pub(crate) Handle);

impl Drop for HandleGuard {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            unsafe { CloseHandle(self.0) };
        }
    }
}

pub(crate) fn wide(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(std::iter::once(0)).collect()
}

pub(crate) fn last_err(context: &str) -> String {
    format!("{context}: {}", std::io::Error::last_os_error())
}

pub(crate) fn encode_object(
    api: &Apis,
    oid: &[u8],
    input: *const c_void,
) -> Result<Vec<u8>, String> {
    let mut len = 0u32;
    let ok = unsafe {
        (api.crypt_encode_object)(
            X509_ASN_ENCODING,
            oid.as_ptr(),
            input,
            std::ptr::null_mut(),
            &mut len,
        )
    };
    if ok == 0 {
        return Err(last_err("CryptEncodeObject (size query)"));
    }
    let mut buf = vec![0u8; len as usize];
    let ok = unsafe {
        (api.crypt_encode_object)(
            X509_ASN_ENCODING,
            oid.as_ptr(),
            input,
            buf.as_mut_ptr(),
            &mut len,
        )
    };
    if ok == 0 {
        return Err(last_err("CryptEncodeObject"));
    }
    buf.truncate(len as usize);
    Ok(buf)
}

pub(crate) fn open_system_store(api: &Apis, name: &[u8]) -> Result<HcertStore, String> {
    let store = unsafe {
        (api.open_store)(
            CERT_STORE_PROV_SYSTEM_W,
            X509_ASN_ENCODING,
            0,
            CERT_SYSTEM_STORE_LOCAL_MACHINE,
            name.as_ptr() as *const c_void,
        )
    };
    if store.is_null() {
        Err(last_err("CertOpenStore (LocalMachine)"))
    } else {
        Ok(store)
    }
}
