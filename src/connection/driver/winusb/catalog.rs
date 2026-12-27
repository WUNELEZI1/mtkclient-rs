//! Authenticode `.cat` creation and signing for the generated WinUSB INF
//! (replaces libwdi's `wdi_prepare_driver` signing path).
//!
//! Uses WinTrust catalog APIs and `mssign32::SignerSignEx` via dynamically
//! resolved Windows functions; no external signing tool or static C library.

#![cfg(target_os = "windows")]

use std::ffi::c_void;
use std::path::Path;

use super::cert::{destroy_private_key, ensure_certificate};
use super::ffi::*;
use super::inf::CAT_NAME;

const GENERIC_READ: u32 = 0x8000_0000;
const FILE_SHARE_READ: u32 = 0x0000_0001;
const OPEN_EXISTING: u32 = 3;
const FILE_ATTRIBUTE_NORMAL: u32 = 0x0000_0080;

#[cfg(target_pointer_width = "64")]
const SPC_LINK_TAIL: usize = 24;
#[cfg(target_pointer_width = "32")]
const SPC_LINK_TAIL: usize = 20;

fn create_catalog(
    api: &Apis,
    inf_path: &Path,
    cat_path: &Path,
    hardware_id: &str,
) -> Result<(), String> {
    let mut prov: HcryptProv = 0;
    let ok = unsafe {
        (api.acquire_context)(
            &mut prov,
            std::ptr::null(),
            std::ptr::null(),
            PROV_RSA_FULL,
            CRYPT_VERIFYCONTEXT,
        )
    };
    if ok == 0 {
        return Err(last_err("CryptAcquireContext (catalog)"));
    }
    let mut cat_path_w = wide(&cat_path.to_string_lossy());
    let cat =
        unsafe { (api.cat_open)(cat_path_w.as_mut_ptr(), CRYPTCAT_OPEN_CREATENEW, prov, 0, 0) };
    unsafe { (api.release_context)(prov, 0) };
    if cat == INVALID_HANDLE_VALUE || cat.is_null() {
        return Err(last_err("CryptCATOpen"));
    }

    let result = (|| -> Result<(), String> {
        let attr_flags =
            CRYPTCAT_ATTR_AUTHENTICATED | CRYPTCAT_ATTR_NAMEASCII | CRYPTCAT_ATTR_DATAASCII;
        let mut hwid_attr = wide(&hardware_id.to_ascii_lowercase());
        let hwid_bytes = unsafe {
            std::slice::from_raw_parts_mut(hwid_attr.as_mut_ptr() as *mut u8, hwid_attr.len() * 2)
        };
        let mut hwid_tag = wide("HWID1");
        if unsafe {
            (api.cat_put_cat_attr)(
                cat,
                hwid_tag.as_mut_ptr(),
                attr_flags,
                hwid_bytes.len() as u32,
                hwid_bytes.as_mut_ptr(),
            )
        }
        .is_null()
        {
            return Err(last_err("CryptCATPutCatAttrInfo (HWID1)"));
        }

        let inf_w = wide(&inf_path.to_string_lossy());
        let file = unsafe {
            CreateFileW(
                inf_w.as_ptr(),
                GENERIC_READ,
                FILE_SHARE_READ,
                std::ptr::null_mut(),
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL,
                std::ptr::null_mut(),
            )
        };
        if file == INVALID_HANDLE_VALUE {
            return Err(last_err("CreateFileW (INF)"));
        }
        let _file_guard = HandleGuard(file);
        let mut hash = [0u8; SHA1_HASH_LEN];
        let mut hash_len = SHA1_HASH_LEN as u32;
        if unsafe { (api.cat_calc_hash)(file, &mut hash_len, hash.as_mut_ptr(), 0) } == 0 {
            return Err(last_err("CryptCATAdminCalcHashFromFileHandle"));
        }
        let mut hash_hex = String::with_capacity(SHA1_HASH_LEN * 2);
        for byte in hash {
            hash_hex.push_str(&format!("{byte:02X}"));
        }
        let mut tag = wide(&hash_hex);

        let obsolete = wide("<<<Obsolete>>>");
        let link = SpcLink {
            dw_link_choice: SPC_FILE_LINK_CHOICE,
            _pad: 0,
            pwsz_url: obsolete.as_ptr(),
            _union_tail: [0; SPC_LINK_TAIL],
        };
        let mut encoded_link =
            encode_object(api, OID_SPC_CAB_DATA, &link as *const _ as *const c_void)?;
        let mut sip = SipIndirectData {
            data: CryptAlgorithmIdentifier {
                psz_obj_id: OID_SPC_CAB_DATA.as_ptr(),
                parameters: CryptDataBlob {
                    cb_data: encoded_link.len() as u32,
                    pb_data: encoded_link.as_mut_ptr(),
                },
            },
            digest_algorithm: CryptAlgorithmIdentifier {
                psz_obj_id: OID_OIWSEC_SHA1.as_ptr(),
                parameters: CryptDataBlob {
                    cb_data: 0,
                    pb_data: std::ptr::null_mut(),
                },
            },
            digest: CryptDataBlob {
                cb_data: hash_len,
                pb_data: hash.as_mut_ptr(),
            },
        };
        let member = unsafe {
            (api.cat_put_member)(
                cat,
                std::ptr::null_mut(),
                tag.as_mut_ptr(),
                INF_SUBJECT_TYPE.as_ptr(),
                0x200,
                std::mem::size_of::<SipIndirectData>() as u32,
                &mut sip as *mut _ as *mut u8,
            )
        };
        if member.is_null() {
            return Err(last_err("CryptCATPutMemberInfo"));
        }

        let file_name = inf_path
            .file_name()
            .map(|n| n.to_string_lossy().to_ascii_lowercase())
            .unwrap_or_else(|| CAT_NAME.to_ascii_lowercase());
        let mut file_attr = wide(&file_name);
        let file_bytes = unsafe {
            std::slice::from_raw_parts_mut(file_attr.as_mut_ptr() as *mut u8, file_attr.len() * 2)
        };
        let mut file_tag = wide("File");
        if unsafe {
            (api.cat_put_attr)(
                cat,
                member,
                file_tag.as_mut_ptr(),
                attr_flags,
                file_bytes.len() as u32,
                file_bytes.as_mut_ptr(),
            )
        }
        .is_null()
        {
            return Err(last_err("CryptCATPutAttrInfo (File)"));
        }
        let mut os_attr = wide("2:6.1,2:6.2,2:6.3,2:10.0");
        let os_bytes = unsafe {
            std::slice::from_raw_parts_mut(os_attr.as_mut_ptr() as *mut u8, os_attr.len() * 2)
        };
        let mut os_tag = wide("OSAttr");
        if unsafe {
            (api.cat_put_attr)(
                cat,
                member,
                os_tag.as_mut_ptr(),
                attr_flags,
                os_bytes.len() as u32,
                os_bytes.as_mut_ptr(),
            )
        }
        .is_null()
        {
            return Err(last_err("CryptCATPutAttrInfo (OSAttr)"));
        }

        if unsafe { (api.cat_persist)(cat) } == 0 {
            return Err(last_err("CryptCATPersistStore"));
        }
        Ok(())
    })();

    unsafe { (api.cat_close)(cat) };
    result
}

fn sign_catalog(api: &Apis, cat_path: &Path, cert: PccertContext) -> Result<(), String> {
    let cat_w = wide(&cat_path.to_string_lossy());
    let file_info = SignerFileInfo {
        cb_size: std::mem::size_of::<SignerFileInfo>() as u32,
        pwsz_file_name: cat_w.as_ptr(),
        h_file: std::ptr::null_mut(),
    };
    let mut index = 0u32;
    let subject_info = SignerSubjectInfo {
        cb_size: std::mem::size_of::<SignerSubjectInfo>() as u32,
        pdw_index: &mut index,
        dw_subject_choice: SIGNER_SUBJECT_FILE,
        p_signer_file_info: &file_info,
    };
    let cert_store_info = SignerCertStoreInfo {
        cb_size: std::mem::size_of::<SignerCertStoreInfo>() as u32,
        p_signing_cert: cert,
        dw_cert_policy: SIGNER_CERT_POLICY_CHAIN,
        h_cert_store: std::ptr::null_mut(),
    };
    let signer_cert = SignerCert {
        cb_size: std::mem::size_of::<SignerCert>() as u32,
        dw_cert_choice: SIGNER_CERT_STORE,
        p_cert_store_info: &cert_store_info,
        hwnd: std::ptr::null_mut(),
    };
    let sig_info = SignerSignatureInfo {
        cb_size: std::mem::size_of::<SignerSignatureInfo>() as u32,
        algid_hash: CALG_SHA_256,
        dw_attr_choice: SIGNER_NO_ATTR,
        p_attr_authcode: std::ptr::null_mut(),
        ps_authenticated: std::ptr::null_mut(),
        ps_unauthenticated: std::ptr::null_mut(),
    };
    let mut context: *mut c_void = std::ptr::null_mut();
    let hr = unsafe {
        (api.signer_sign_ex)(
            0,
            &subject_info,
            &signer_cert,
            &sig_info,
            std::ptr::null_mut(),
            std::ptr::null(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut context,
        )
    };
    if !context.is_null() {
        unsafe { (api.signer_free_context)(context) };
    }
    if hr != S_OK {
        return Err(format!("SignerSignEx failed: HRESULT=0x{hr:08X}"));
    }
    Ok(())
}

/// Destroy the signing private key and re-import the public certificate without
/// Generate a signed `.cat` catalog for the generated WinUSB INF.
pub(crate) fn create_signed_catalog(
    inf_path: &Path,
    cat_path: &Path,
    hardware_id: &str,
) -> Result<(), String> {
    let api = Apis::load()?;
    let cert = ensure_certificate(&api)?;
    create_catalog(&api, inf_path, cat_path, hardware_id)?;
    sign_catalog(&api, cat_path, cert.ptr)?;
    destroy_private_key(&api, cert.ptr)?;
    Ok(())
}
