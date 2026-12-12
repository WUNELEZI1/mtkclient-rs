//! 统一随机读 IO 抽象。所有 FS / 镜像解析器共用 `(offset, len)` 语义，
//! 支持普通文件、内存镜像，以及逻辑分区（super 内）Translator。

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

use crate::error::{Error, Result};

/// 随机读 trait：按绝对偏移读取数据。零拷贝友好、可被所有解析器复用。
pub trait RandomRead {
    /// 从 `offset` 读取 `len` 字节。短读视为错误。
    fn read_at(&mut self, offset: u64, len: u64) -> Result<Vec<u8>>;
    /// 数据源总长度。
    fn size(&self) -> u64;

    fn read_u16(&mut self, off: u64) -> Result<u16> {
        let b = self.read_at(off, 2)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }

    fn read_u32(&mut self, off: u64) -> Result<u32> {
        let b = self.read_at(off, 4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn read_u64(&mut self, off: u64) -> Result<u64> {
        let b = self.read_at(off, 8)?;
        Ok(u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]))
    }
}

/// 基于普通文件的随机读。
pub struct FileImage {
    file: File,
    len: u64,
}

impl FileImage {
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let file = File::open(path.as_ref())
            .map_err(|e| Error::msg(format!("open {:?}: {e}", path.as_ref())))?;
        let len = file.metadata()?.len();
        Ok(Self { file, len })
    }

    pub fn from_file(file: File) -> Result<Self> {
        let len = file.metadata()?.len();
        Ok(Self { file, len })
    }
}

impl RandomRead for FileImage {
    fn read_at(&mut self, offset: u64, len: u64) -> Result<Vec<u8>> {
        self.file.seek(SeekFrom::Start(offset))?;
        let mut buf = vec![0u8; usize::try_from(len).map_err(|_| Error::msg("读取长度超过 usize"))?];
        self.file.read_exact(&mut buf)?;
        Ok(buf)
    }

    fn size(&self) -> u64 {
        self.len
    }
}

/// 基于内存切片（或 owning Vec）的随机读。
pub struct MemImage<T: AsRef<[u8]>> {
    data: T,
}

impl<T: AsRef<[u8]>> MemImage<T> {
    pub fn new(data: T) -> Self {
        Self { data }
    }
}

impl<T: AsRef<[u8]>> RandomRead for MemImage<T> {
    fn read_at(&mut self, offset: u64, len: u64) -> Result<Vec<u8>> {
        let data = self.data.as_ref();
        let start = usize::try_from(offset).map_err(|_| Error::msg("偏移超过 usize"))?;
        let n = usize::try_from(len).map_err(|_| Error::msg("长度超过 usize"))?;
        let end = start.checked_add(n).ok_or_else(|| Error::msg("读取范围溢出"))?;
        if end > data.len() {
            return Err(Error::msg(format!(
                "读取越界: offset={offset} len={len} size={}",
                data.len()
            )));
        }
        Ok(data[start..end].to_vec())
    }

    fn size(&self) -> u64 {
        self.data.as_ref().len() as u64
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mem_image_read() {
        let mut r = MemImage::new(vec![0u8, 1, 2, 3, 4]);
        assert_eq!(r.read_at(1, 3).unwrap(), vec![1, 2, 3]);
        assert_eq!(r.read_u32(0).unwrap(), 0x03020100);
        assert!(r.read_at(4, 2).is_err());
    }
}
