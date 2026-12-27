//! Self-signed code-signing certificate lifecycle for the generated INF catalog.
//!
//! The certificate is installed into the machine `Root` and `TrustedPublisher`
//! stores so Windows accepts the local INF; its private key is destroyed once
//! the catalog has been signed so it cannot be abused to sign other drivers.

#![cfg(target_os = "windows")]

use std::ffi::c_void;

use super::ffi::*;
use super::inf::CERT_SUBJECT;

const fn ascii_to_utf16<const N: usize>(bytes: &[u8; N]) -> [u16; N] {
    let mut out = [0u16; N];
    let mut i = 0;
    while i < N {
        out[i] = bytes[i] as u16;
        i += 1;
    }
    out
}
const KEY_CONTAINER: &[u16] = &ascii_to_utf16(b"mtkclient-rs-winusb-signing\0");
const STORE_ROOT: &[u8] = b"Root\0";
const STORE_TRUSTED_PUBLISHER: &[u8] = b"TrustedPublisher\0";
const CERT_DISPLAY_NAME: &str = "mtkclient-rs WinUSB Signing";

struct CertContextHeader {
    _dw_cert_encoding: u32,
    pb_cert_encoded: *mut u8,
    cb_cert_encoded: u32,
}

pub(crate) struct CertGuard<'a> {
    api: &'a Apis,
    pub(crate) ptr: PccertContext,
}

impl Drop for CertGuard<'_> {
    fn drop(&mut self) {
        if !self.ptr.is_null() {
            unsafe { (self.api.free_cert)(self.ptr) };
        }
    }
}

fn remove_stale_certificates(api: &Apis, store_name: &[u8]) -> Result<(), String> {
    let store = open_system_store(api, store_name)?;
    for _ in 0..16 {
        let mut found = false;
        let mut cert = unsafe { (api.enum_certs)(store, std::ptr::null()) };
        while !cert.is_null() {
            let mut name = [0u16; 256];
            let len = unsafe {
                (api.get_name_string)(
                    cert,
                    CERT_NAME_SIMPLE_DISPLAY_TYPE,
                    0,
                    std::ptr::null_mut(),
                    name.as_mut_ptr(),
                    name.len() as u32,
                )
            };
            let display = String::from_utf16_lossy(&name[..len.min(name.len() as u32) as usize])
                .trim_end_matches('\0')
                .to_string();
            if display == CERT_DISPLAY_NAME {
                if unsafe { (api.delete_cert)(cert) } == 0 {
                    unsafe { (api.close_store)(store, 0) };
                    return Err(last_err("CertDeleteCertificateFromStore"));
                }
                found = true;
                break;
            }
            cert = unsafe { (api.enum_certs)(store, cert) };
        }
        if !found {
            break;
        }
    }
    unsafe { (api.close_store)(store, 0) };
    Ok(())
}

pub(crate) fn ensure_certificate(api: &Apis) -> Result<CertGuard<'_>, String> {
    remove_stale_certificates(api, STORE_ROOT)?;
    remove_stale_certificates(api, STORE_TRUSTED_PUBLISHER)?;

    // Remove any previous signing key container before creating a fresh one.
    let mut prov: HcryptProv = 0;
    unsafe {
        (api.acquire_context)(
            &mut prov,
            KEY_CONTAINER.as_ptr(),
            std::ptr::null(),
            PROV_RSA_FULL,
            CRYPT_MACHINE_KEYSET | CRYPT_SILENT | CRYPT_DELETEKEYSET,
        )
    };

    let mut prov: HcryptProv = 0;
    let ok = unsafe {
        (api.acquire_context)(
            &mut prov,
            KEY_CONTAINER.as_ptr(),
            std::ptr::null(),
            PROV_RSA_FULL,
            CRYPT_MACHINE_KEYSET | CRYPT_SILENT | CRYPT_NEWKEYSET,
        )
    };
    if ok == 0 {
        return Err(last_err("CryptAcquireContext (new key container)"));
    }
    let mut key: HcryptKey = 0;
    let ok = unsafe {
        (api.gen_key)(
            prov,
            AT_SIGNATURE,
            (2048 << 16) | CRYPT_EXPORTABLE,
            &mut key,
        )
    };
    if ok == 0 {
        let err = last_err("CryptGenKey (RSA-2048)");
        unsafe { (api.release_context)(prov, 0) };
        return Err(err);
    }
    unsafe { (api.destroy_key)(key) };
    unsafe { (api.release_context)(prov, 0) };

    let subject_wide = wide(CERT_SUBJECT);
    let mut subject_len = 0u32;
    let ok = unsafe {
        (api.cert_str_to_name)(
            X509_ASN_ENCODING,
            subject_wide.as_ptr(),
            CERT_X500_NAME_STR,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut subject_len,
            std::ptr::null_mut(),
        )
    };
    if ok == 0 {
        return Err(last_err("CertStrToNameW (size query)"));
    }
    let mut subject_der = vec![0u8; subject_len as usize];
    let ok = unsafe {
        (api.cert_str_to_name)(
            X509_ASN_ENCODING,
            subject_wide.as_ptr(),
            CERT_X500_NAME_STR,
            std::ptr::null_mut(),
            subject_der.as_mut_ptr(),
            &mut subject_len,
            std::ptr::null_mut(),
        )
    };
    if ok == 0 {
        return Err(last_err("CertStrToNameW"));
    }

    let bc = CertBasicConstraints2Info {
        f_ca: 1,
        f_path_len_constraint: 0,
        dw_path_len_constraint: 0,
    };
    let mut bc_der = encode_object(
        api,
        OID_BASIC_CONSTRAINTS2,
        &bc as *const _ as *const c_void,
    )?;
    let eku_usage = [OID_CODE_SIGNING.as_ptr()];
    let eku = CertEnhKeyUsage {
        c_usage_identifier: 1,
        rgpsz_usage_identifier: eku_usage.as_ptr(),
    };
    let mut eku_der = encode_object(
        api,
        OID_ENHANCED_KEY_USAGE,
        &eku as *const _ as *const c_void,
    )?;

    let mut extensions = [
        CertExtension {
            psz_obj_id: OID_BASIC_CONSTRAINTS2.as_ptr(),
            f_critical: 1,
            value: CryptDataBlob {
                cb_data: bc_der.len() as u32,
                pb_data: bc_der.as_mut_ptr(),
            },
        },
        CertExtension {
            psz_obj_id: OID_ENHANCED_KEY_USAGE.as_ptr(),
            f_critical: 0,
            value: CryptDataBlob {
                cb_data: eku_der.len() as u32,
                pb_data: eku_der.as_mut_ptr(),
            },
        },
    ];
    let ext_list = CertExtensions {
        c_extension: 2,
        rg_extension: extensions.as_mut_ptr(),
    };
    let key_prov = CryptKeyProvInfo {
        pwsz_container_name: KEY_CONTAINER.as_ptr(),
        pwsz_prov_name: std::ptr::null(),
        dw_prov_type: PROV_RSA_FULL,
        dw_flags: CRYPT_MACHINE_KEYSET,
        c_prov_param: 0,
        rg_prov_param: std::ptr::null_mut(),
        dw_key_spec: AT_SIGNATURE,
    };
    let sig_alg = CryptAlgorithmIdentifier {
        psz_obj_id: OID_RSA_SHA256RSA.as_ptr(),
        parameters: CryptDataBlob {
            cb_data: 0,
            pb_data: std::ptr::null_mut(),
        },
    };
    let subject_blob = CryptDataBlob {
        cb_data: subject_len,
        pb_data: subject_der.as_mut_ptr(),
    };
    let cert = unsafe {
        (api.create_self_signed)(
            0,
            &subject_blob,
            0,
            &key_prov,
            &sig_alg,
            std::ptr::null(),
            std::ptr::null(),
            &ext_list,
        )
    };
    if cert.is_null() {
        return Err(last_err("CertCreateSelfSignCertificate"));
    }
    let guard = CertGuard { api, ptr: cert };

    for store_name in [STORE_ROOT, STORE_TRUSTED_PUBLISHER] {
        let store = open_system_store(api, store_name)?;
        let ok = unsafe {
            (api.add_cert_to_store)(
                store,
                cert,
                CERT_STORE_ADD_REPLACE_EXISTING,
                std::ptr::null_mut(),
            )
        };
        unsafe { (api.close_store)(store, 0) };
        if ok == 0 {
            return Err(last_err("CertAddCertificateContextToStore"));
        }
    }
    Ok(guard)
}

pub(crate) fn destroy_private_key(api: &Apis, cert: PccertContext) -> Result<(), String> {
    let header = unsafe { &*(cert as *const CertContextHeader) };
    let der = if header.cb_cert_encoded > 0 && !header.pb_cert_encoded.is_null() {
        Some(unsafe {
            std::slice::from_raw_parts(header.pb_cert_encoded, header.cb_cert_encoded as usize)
        })
    } else {
        None
    };

    let mut prov: HcryptProv = 0;
    unsafe {
        (api.acquire_context)(
            &mut prov,
            KEY_CONTAINER.as_ptr(),
            std::ptr::null(),
            PROV_RSA_FULL,
            CRYPT_MACHINE_KEYSET | CRYPT_SILENT | CRYPT_DELETEKEYSET,
        )
    };

    if let Some(der) = der {
        for store_name in [STORE_ROOT, STORE_TRUSTED_PUBLISHER] {
            let store = open_system_store(api, store_name)?;
            let ok = unsafe {
                (api.add_encoded_cert)(
                    store,
                    X509_ASN_ENCODING,
                    der.as_ptr(),
                    der.len() as u32,
                    CERT_STORE_ADD_REPLACE_EXISTING,
                    std::ptr::null_mut(),
                )
            };
            unsafe { (api.close_store)(store, 0) };
            if ok == 0 {
                return Err(last_err("CertAddEncodedCertificateToStore"));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_container_is_nul_terminated_utf16() {
        assert_eq!(KEY_CONTAINER.last(), Some(&0));
        assert_eq!(
            String::from_utf16_lossy(&KEY_CONTAINER[..KEY_CONTAINER.len() - 1]),
            "mtkclient-rs-winusb-signing"
        );
    }

    #[test]
    fn certificate_display_name_matches_subject_cn() {
        assert_eq!(CERT_DISPLAY_NAME, "mtkclient-rs WinUSB Signing");
        assert!(CERT_SUBJECT.contains(CERT_DISPLAY_NAME));
    }
}
