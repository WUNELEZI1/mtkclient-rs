//! fscrypt v2 HKDF-SHA512 key schedule — delegated to `fs_toolkit::crypto::fscrypt`.

use crate::error::FsError;

pub use fs_toolkit::crypto::fscrypt::context;

use super::consts::{CONTENTS_KEY_LEN, MASTER_KEY_LEN, PER_FILE_KEY_LEN};

fn check_master(master: &[u8]) -> Result<(), FsError> {
    if master.len() != MASTER_KEY_LEN {
        return Err(FsError::LengthMismatch {
            what: "fscrypt master key",
            expected: MASTER_KEY_LEN as u64,
            got: master.len() as u64,
        });
    }
    Ok(())
}

pub fn key_identifier(master: &[u8]) -> Result<[u8; 16], FsError> {
    check_master(master)?;
    fs_toolkit::crypto::fscrypt::key_identifier(master)
        .map_err(|e| FsError::InvalidInput(e.to_string()))
}

pub fn derive_contents_key(
    master: &[u8],
    nonce: &[u8; 16],
) -> Result<[u8; CONTENTS_KEY_LEN], FsError> {
    check_master(master)?;
    fs_toolkit::crypto::fscrypt::derive_contents_key(master, nonce)
        .map_err(|e| FsError::InvalidInput(e.to_string()))
}

pub fn derive_filename_key(
    master: &[u8],
    nonce: &[u8; 16],
) -> Result<[u8; PER_FILE_KEY_LEN], FsError> {
    check_master(master)?;
    fs_toolkit::crypto::fscrypt::derive_filename_key(master, nonce)
        .map_err(|e| FsError::InvalidInput(e.to_string()))
}

pub fn derive_per_file_key_v2(
    master: &[u8],
    nonce: &[u8; 16],
) -> Result<[u8; PER_FILE_KEY_LEN], FsError> {
    derive_filename_key(master, nonce)
}

pub fn derive_mode_key(
    master: &[u8],
    context: u8,
    mode_num: u8,
    fs_uuid: &[u8; 16],
    include_fs_uuid: bool,
    out_len: usize,
) -> Result<Vec<u8>, FsError> {
    check_master(master)?;
    fs_toolkit::crypto::fscrypt::derive_mode_key(
        master,
        context,
        mode_num,
        fs_uuid,
        include_fs_uuid,
        out_len,
    )
    .map_err(|e| FsError::InvalidInput(e.to_string()))
}

pub fn derive_inode_hash_key(master: &[u8]) -> Result<[u8; 16], FsError> {
    check_master(master)?;
    fs_toolkit::crypto::fscrypt::derive_inode_hash_key(master)
        .map_err(|e| FsError::InvalidInput(e.to_string()))
}

pub fn hash_inode_number(key: &[u8; 16], ino: u64) -> u32 {
    // Use the streaming API so the 8-byte word goes through SipHash finalization
    // (fs_toolkit::hash_inode's one-word shortcut currently omits the length byte).
    let mut h = fs_toolkit::crypto::siphash::SipHasher24::new_with_key(key);
    h.write(&ino.to_le_bytes());
    h.finish() as u32
}
