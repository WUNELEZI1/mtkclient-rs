//! Android / ChromeOS OTA `payload.bin` 解析与分区提取，零第三方依赖。
//!
//! 权威格式来源：AOSP `system/update_engine/update_metadata.proto`（`CrAU`）。
//! 本模块实现「读」侧：
//! - 自研 protobuf wire decoder（varint / fixed64 / length-delimited / fixed32）。
//! - 解析 header（magic/version/manifest_size/signature_size）与 DeltaArchiveManifest。
//! - 从 blobs 区按 InstallOperation 提取分区镜像（REPLACE/REPLACE_XZ/REPLACE_BZ/ZERO）。
//! - 可选 SHA256 校验（复用 crate::image::sha256）。
//!
//! 不依赖 google/protobuf runtime，不整包驻留内存：调用方持有 `RandomRead`，
//! 仅 manifest（通常 < 1MiB）与单个目标分区驻留。
//!
//! 布局：
//! ```text
//! "CrAU" | file_format_version:u64BE | manifest_size:u64BE
//!        | [v>=2] metadata_signature_size:u32BE
//!        | manifest[manifest_size] (protobuf DeltaArchiveManifest)
//!        | metadata_signature_message[metadata_signature_size]
//!        | blobs[]  (operations[i].data_offset 指向这里，相对整个 payload 文件)
//! ```

use crate::error::{Error, Result};
use crate::image::sha256::digest as sha256;
use crate::io::RandomRead;

const PAYLOAD_MAGIC: &[u8; 4] = b"CrAU";

// ---- protobuf wire decoder -------------------------------------------------

/// 一个 protobuf 字段：字段号、wire type 与原始值。
/// Fixed64/Fixed32 的 payload 值由 pb_parse 消费，生产路径不直接读取字段值，
/// 但保留完整 wire type 支持（protobuf 规范要求）。
#[allow(dead_code)]
#[derive(Debug, Clone)]
enum Field {
    Varint(u64),
    Fixed64(u64),
    Len(Vec<u8>),
    Fixed32(u32),
}

#[derive(Debug, Clone)]
struct PbField {
    num: u32,
    val: Field,
}

/// 最小 protobuf 解析器：输入一段 length-delimited message，返回字段列表。
/// 支持 wire type 0/1/2/5；wire 3/4（group）明确报错，不静默跳过。
fn pb_parse(buf: &[u8]) -> Result<Vec<PbField>> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < buf.len() {
        let (key, n) = read_varint(buf, i)?;
        i = n;
        let num = (key >> 3) as u32;
        let wt = (key & 7) as u8;
        if num == 0 {
            return Err(Error::msg("protobuf 字段号 0 非法"));
        }
        let val = match wt {
            0 => {
                let (v, n2) = read_varint(buf, i)?;
                i = n2;
                Field::Varint(v)
            }
            1 => {
                if i + 8 > buf.len() {
                    return Err(Error::msg("protobuf fixed64 截断"));
                }
                let v = u64::from_le_bytes(buf[i..i + 8].try_into().unwrap());
                i += 8;
                Field::Fixed64(v)
            }
            2 => {
                let (len, n2) = read_varint(buf, i)?;
                i = n2;
                let len = usize::try_from(len).map_err(|_| Error::msg("protobuf 长度溢出 usize"))?;
                if i + len > buf.len() {
                    return Err(Error::msg("protobuf length-delimited 截断"));
                }
                let v = buf[i..i + len].to_vec();
                i += len;
                Field::Len(v)
            }
            5 => {
                if i + 4 > buf.len() {
                    return Err(Error::msg("protobuf fixed32 截断"));
                }
                let v = u32::from_le_bytes(buf[i..i + 4].try_into().unwrap());
                i += 4;
                Field::Fixed32(v)
            }
            _ => return Err(Error::msg(format!("不支持的 protobuf wire type {wt}"))),
        };
        out.push(PbField { num, val });
    }
    Ok(out)
}

fn read_varint(buf: &[u8], mut i: usize) -> Result<(u64, usize)> {
    let mut v = 0u64;
    let mut shift = 0;
    while i < buf.len() && shift < 64 {
        let b = buf[i];
        i += 1;
        v |= ((b & 0x7F) as u64) << shift;
        if b & 0x80 == 0 {
            return Ok((v, i));
        }
        shift += 7;
    }
    Err(Error::msg("protobuf varint 未终止"))
}

fn f_varint(f: &PbField) -> u64 {
    match f.val {
        Field::Varint(v) => v,
        _ => 0,
    }
}

fn f_bytes(f: &PbField) -> Vec<u8> {
    match &f.val {
        Field::Len(v) => v.clone(),
        _ => Vec::new(),
    }
}

fn field(fields: &[PbField], num: u32) -> Option<&PbField> {
    fields.iter().find(|f| f.num == num)
}

fn all_fields(fields: &[PbField], num: u32) -> impl Iterator<Item = &PbField> + '_ {
    fields.iter().filter(move |f| f.num == num)
}

// ---- manifest 数据结构 -----------------------------------------------------

/// Extent：start_block / num_blocks（块号，块大小见 Manifest::block_size）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Extent {
    pub start_block: u64,
    pub num_blocks: u64,
}

impl Extent {
    fn parse(buf: &[u8]) -> Result<Self> {
        let f = pb_parse(buf)?;
        Ok(Self {
            start_block: field(&f, 1).map(f_varint).unwrap_or(0),
            num_blocks: field(&f, 2).map(f_varint).unwrap_or(0),
        })
    }
    fn byte_len(&self, bs: u64) -> u64 {
        self.num_blocks.saturating_mul(bs)
    }
    /// 稀疏洞哨兵：start_block == u64::MAX。
    fn is_sparse(&self) -> bool {
        self.start_block == u64::MAX
    }
}

/// InstallOperation.Type（AOSP update_metadata.proto）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum OpType {
    Replace = 0,
    ReplaceBz = 1,
    Move = 2,
    Bsdiff = 3,
    SourceCopy = 4,
    SourceBsdiff = 5,
    Zero = 6,
    Discard = 7,
    ReplaceXz = 8,
    Puffdiff = 9,
    BrotliBsdiff = 10,
    Zucchini = 11,
    Lz4DiffBsdiff = 12,
    Lz4DiffPuffdiff = 13,
    Zstd = 14, // 社区/厂商扩展 REPLACE_ZSTD
    Unknown(u32),
}

impl OpType {
    fn from_u32(v: u32) -> Self {
        match v {
            0 => Self::Replace,
            1 => Self::ReplaceBz,
            2 => Self::Move,
            3 => Self::Bsdiff,
            4 => Self::SourceCopy,
            5 => Self::SourceBsdiff,
            6 => Self::Zero,
            7 => Self::Discard,
            8 => Self::ReplaceXz,
            9 => Self::Puffdiff,
            10 => Self::BrotliBsdiff,
            11 => Self::Zucchini,
            12 => Self::Lz4DiffBsdiff,
            13 => Self::Lz4DiffPuffdiff,
            14 => Self::Zstd,
            n => Self::Unknown(n),
        }
    }
    fn name(self) -> &'static str {
        match self {
            Self::Replace => "REPLACE",
            Self::ReplaceBz => "REPLACE_BZ",
            Self::Move => "MOVE",
            Self::Bsdiff => "BSDIFF",
            Self::SourceCopy => "SOURCE_COPY",
            Self::SourceBsdiff => "SOURCE_BSDIFF",
            Self::Zero => "ZERO",
            Self::Discard => "DISCARD",
            Self::ReplaceXz => "REPLACE_XZ",
            Self::Puffdiff => "PUFFDIFF",
            Self::BrotliBsdiff => "BROTLI_BSDIFF",
            Self::Zucchini => "ZUCCHINI",
            Self::Lz4DiffBsdiff => "LZ4DIFF_BSDIFF",
            Self::Lz4DiffPuffdiff => "LZ4DIFF_PUFFDIFF",
            Self::Zstd => "ZSTD",
            Self::Unknown(_) => "UNKNOWN",
        }
    }
}

/// 一个安装操作：类型、blob 偏移/长度、源/目标 extent、可选 SHA256。
#[derive(Debug, Clone)]
pub struct InstallOp {
    pub ty: OpType,
    pub data_offset: u64,
    pub data_length: u64,
    /// MOVE / SOURCE_COPY / *_BSDIFF 的源块范围。
    pub src_extents: Vec<Extent>,
    pub src_length: u64,
    pub dst_extents: Vec<Extent>,
    pub dst_length: u64,
    pub data_sha256: Vec<u8>,
    pub src_sha256: Vec<u8>,
}

impl InstallOp {
    fn parse(buf: &[u8]) -> Result<Self> {
        let f = pb_parse(buf)?;
        let ty = field(&f, 1).map(f_varint).unwrap_or(0) as u32;
        let mut dst_extents = Vec::new();
        for fb in all_fields(&f, 6) {
            if let Field::Len(b) = &fb.val {
                dst_extents.push(Extent::parse(b)?);
            }
        }
        let mut src_extents = Vec::new();
        for fb in all_fields(&f, 4) {
            if let Field::Len(b) = &fb.val {
                src_extents.push(Extent::parse(b)?);
            }
        }
        Ok(Self {
            ty: OpType::from_u32(ty),
            data_offset: field(&f, 2).map(f_varint).unwrap_or(0),
            data_length: field(&f, 3).map(f_varint).unwrap_or(0),
            src_extents,
            src_length: field(&f, 5).map(f_varint).unwrap_or(0),
            dst_extents,
            dst_length: field(&f, 7).map(f_varint).unwrap_or(0),
            data_sha256: field(&f, 8).map(f_bytes).unwrap_or_default(),
            src_sha256: field(&f, 9).map(f_bytes).unwrap_or_default(),
        })
    }
    fn dst_bytes(&self, bs: u64) -> u64 {
        if self.dst_length != 0 {
            self.dst_length
        } else {
            self.dst_extents.iter().map(|e| e.byte_len(bs)).sum()
        }
    }
}

/// 一个分区更新描述。
#[derive(Debug, Clone)]
pub struct PartitionUpdate {
    pub name: String,
    /// 新分区大小（字节），来自 new_partition_info.size。
    pub new_size: u64,
    pub operations: Vec<InstallOp>,
}

impl PartitionUpdate {
    fn parse(buf: &[u8]) -> Result<Self> {
        let f = pb_parse(buf)?;
        let name = field(&f, 1)
            .map(f_bytes)
            .map(|b| String::from_utf8_lossy(&b).into_owned())
            .unwrap_or_default();
        let new_size = match field(&f, 7) {
            Some(pf) => {
                let nf = pb_parse(&f_bytes(pf))?;
                field(&nf, 2).map(f_varint).unwrap_or(0)
            }
            None => 0,
        };
        let mut operations = Vec::new();
        for fb in all_fields(&f, 8) {
            if let Field::Len(b) = &fb.val {
                operations.push(InstallOp::parse(b)?);
            }
        }
        Ok(Self { name, new_size, operations })
    }
}

/// payload 清单（DeltaArchiveManifest）。
#[derive(Debug, Clone)]
pub struct Manifest {
    pub block_size: u64,
    pub minor_version: u32,
    pub partitions: Vec<PartitionUpdate>,
    pub security_patch_level: String,
    pub partial_update: bool,
}

impl Manifest {
    fn parse(buf: &[u8]) -> Result<Self> {
        let f = pb_parse(buf)?;
        let block_size = field(&f, 3).map(f_varint).unwrap_or(4096);
        if block_size == 0 {
            return Err(Error::msg("payload manifest block_size=0 非法"));
        }
        let minor_version = field(&f, 12).map(f_varint).unwrap_or(0) as u32;
        let partial_update = field(&f, 16).map(f_varint).unwrap_or(0) != 0;
        let security_patch_level = field(&f, 18)
            .map(f_bytes)
            .map(|b| String::from_utf8_lossy(&b).into_owned())
            .unwrap_or_default();
        let mut partitions = Vec::new();
        for fb in all_fields(&f, 13) {
            if let Field::Len(b) = &fb.val {
                partitions.push(PartitionUpdate::parse(b)?);
            }
        }
        Ok(Self { block_size, minor_version, partitions, security_patch_level, partial_update })
    }
}

// ---- payload 容器 ----------------------------------------------------------

/// 解析后的 payload 句柄：持有清单与 blobs 起点，具体分区按需从 IO 读取。
#[derive(Debug, Clone)]
pub struct Payload {
    pub version: u64,
    pub manifest: Manifest,
    /// manifest 之后、blobs 之前的元数据签名长度。
    pub metadata_signature_size: u32,
    /// blobs 区起始偏移（== data_offset 基准 0）。
    pub blobs_start: u64,
}

/// 从 ZIP 归档（OTA `.zip`）内读取 `payload.bin` 原始字节。
///
/// 真机 OTA 通常把 payload.bin 以 stored 方式放进 zip（便于就地 seek）；
/// 这里统一解压读出。读出的字节可直接交给 [`Payload::parse`] + [`MemImage`](crate::io::MemImage)。
/// 校验交由 payload 内的 SHA256 完成，故此处不强制 ZIP CRC32。
pub fn payload_from_zip(io: &mut dyn RandomRead) -> Result<Vec<u8>> {
    let z = crate::archive::zip::ZipArchive::open(io)?;
    let name = z
        .find("payload.bin")
        .or_else(|| z.find("PAYLOAD.BIN"))
        .map(|e| e.name.clone())
        .ok_or_else(|| Error::msg("OTA zip 内无 payload.bin 条目"))?;
    z.read(io, &name, false)
}

impl Payload {
    /// 从 RandomRead 头部解析 payload header + manifest。
    pub fn parse(io: &mut dyn RandomRead) -> Result<Self> {
        let head = io.read_at(0, 32)?;
        if head.len() < 20 || &head[0..4] != PAYLOAD_MAGIC {
            return Err(Error::msg("payload magic 错误（非 CrAU）"));
        }
        let version = u64::from_be_bytes(head[4..12].try_into().unwrap());
        let manifest_size = u64::from_be_bytes(head[12..20].try_into().unwrap());
        let mut cur = 20u64;
        let metadata_signature_size = if version >= 2 {
            if head.len() < 24 {
                return Err(Error::msg("payload v2 header 小于 24 字节"));
            }
            let s = u32::from_be_bytes(head[20..24].try_into().unwrap());
            cur += 4;
            s
        } else {
            0
        };
        let manifest_size_usize =
            usize::try_from(manifest_size).map_err(|_| Error::msg("manifest_size 溢出 usize"))?;
        let mbuf = io.read_at(cur, manifest_size)?;
        if mbuf.len() != manifest_size_usize {
            return Err(Error::msg("payload manifest 读取不足"));
        }
        let manifest = Manifest::parse(&mbuf)?;
        let blobs_start = cur + manifest_size + metadata_signature_size as u64;
        Ok(Self { version, manifest, metadata_signature_size, blobs_start })
    }

    /// 按分区名提取镜像字节。仅支持全量 payload 的 REPLACE 系列 + ZERO。
    /// 增量操作（MOVE/BSDIFF 等）明确报错，不静默产出错误镜像。
    pub fn extract(&self, io: &mut dyn RandomRead, name: &str) -> Result<Vec<u8>> {
        let pu = self
            .manifest
            .partitions
            .iter()
            .find(|p| p.name == name)
            .ok_or_else(|| Error::msg(format!("payload 无分区 {name}")))?;
        let bs = self.manifest.block_size;
        let mut out = vec![0u8; usize::try_from(pu.new_size).map_err(|_| Error::msg("分区大小溢出"))?];
        for op in &pu.operations {
            let dst_len = usize::try_from(op.dst_bytes(bs))
                .map_err(|_| Error::msg("op 目标长度溢出 usize"))?;
            let chunk = match op.ty {
                OpType::Replace | OpType::ReplaceXz | OpType::ReplaceBz | OpType::Zstd => {
                    let dl = usize::try_from(op.data_length)
                        .map_err(|_| Error::msg("op data_length 溢出 usize"))?;
                    let blob = io.read_at(self.blobs_start + op.data_offset, dl as u64)?;
                    if blob.len() != dl {
                        return Err(Error::msg(format!("分区 {name} 的 blob 读取不足")));
                    }
                    // SHA256 校验（若 manifest 提供）。
                    if !op.data_sha256.is_empty() {
                        let got = sha256(&blob);
                        if got.as_slice() != op.data_sha256.as_slice() {
                            return Err(Error::msg(format!(
                                "分区 {name} op SHA256 校验失败（offset={}）",
                                op.data_offset
                            )));
                        }
                    }
                    match op.ty {
                        OpType::Replace => blob,
                        OpType::ReplaceXz => crate::compress::xz::decompress(&blob)?,
                        OpType::ReplaceBz => crate::compress::bzip2::decompress(&blob)?,
                        OpType::Zstd => crate::compress::zstd::decompress(&blob)?,
                        _ => unreachable!(),
                    }
                }
                OpType::Zero => vec![0u8; dst_len],
                OpType::Discard => vec![0u8; dst_len],
                other => {
                    return Err(Error::msg(format!(
                        "分区 {name} 含不支持的增量操作 {}（需旧分区，非全量 payload）",
                        other.name()
                    )));
                }
            };
            // 按 dst_extents 写入（稀疏洞跳过，保留 0）。
            // 每个 extent 覆盖的字节数受 chunk 实际长度限制：REPLACE 的最后一块
            // 常不足整块（data_length 不一定对齐 block_size），ZERO/DISCARD 则填满。
            let mut pos = 0usize;
            for e in &op.dst_extents {
                if pos >= chunk.len() {
                    break;
                }
                let span = usize::try_from(e.byte_len(bs)).unwrap_or(usize::MAX);
                // 实际消费 chunk 的字节数（末块可能不满）。
                let take = span.min(chunk.len() - pos);
                if !e.is_sparse() {
                    let start = usize::try_from(e.start_block.saturating_mul(bs))
                        .map_err(|_| Error::msg("extent 目标偏移溢出 usize"))?;
                    // new_size 可能小于末块对齐末尾，按 out 实际长度截断。
                    let n = take.min(out.len().saturating_sub(start));
                    if n > 0 {
                        out[start..start + n].copy_from_slice(&chunk[pos..pos + n]);
                    }
                }
                pos += take;
            }
        }
        Ok(out)
    }

    /// 应用增量 payload：从旧分区镜像 `old` 出发，按 op 顺序执行，返回新分区镜像。
    ///
    /// 支持 REPLACE 系列 / ZERO / DISCARD / MOVE / SOURCE_COPY / BSDIFF / SOURCE_BSDIFF。
    /// BROTLI_BSDIFF、PUFFDIFF、ZUCCHINI、LZ4DIFF_* 需要其他补丁算法，明确报错。
    pub fn extract_incremental(
        &self,
        io: &mut dyn RandomRead,
        name: &str,
        old: Option<&[u8]>,
    ) -> Result<Vec<u8>> {
        let pu = self
            .manifest
            .partitions
            .iter()
            .find(|p| p.name == name)
            .ok_or_else(|| Error::msg(format!("payload 无分区 {name}")))?;
        let bs = self.manifest.block_size;
        let new_size =
            usize::try_from(pu.new_size).map_err(|_| Error::msg("分区大小溢出 usize"))?;
        let mut target = match old {
            Some(d) => {
                let mut v = d.to_vec();
                v.resize(new_size, 0);
                v
            }
            None => vec![0u8; new_size],
        };

        for op in &pu.operations {
            match op.ty {
                OpType::Replace | OpType::ReplaceXz | OpType::ReplaceBz | OpType::Zstd => {
                    let dl = usize::try_from(op.data_length)
                        .map_err(|_| Error::msg("op data_length 溢出 usize"))?;
                    let blob = io.read_at(self.blobs_start + op.data_offset, dl as u64)?;
                    if blob.len() != dl {
                        return Err(Error::msg(format!("分区 {name} 的 blob 读取不足")));
                    }
                    if !op.data_sha256.is_empty()
                        && sha256(&blob).as_slice() != op.data_sha256.as_slice()
                    {
                        return Err(Error::msg(format!(
                            "分区 {name} op SHA256 校验失败（offset={}）",
                            op.data_offset
                        )));
                    }
                    let chunk = match op.ty {
                        OpType::Replace => blob,
                        OpType::ReplaceXz => crate::compress::xz::decompress(&blob)?,
                        OpType::ReplaceBz => crate::compress::bzip2::decompress(&blob)?,
                        OpType::Zstd => crate::compress::zstd::decompress(&blob)?,
                        _ => unreachable!(),
                    };
                    write_extents(&mut target, &op.dst_extents, &chunk, bs)?;
                }
                OpType::Zero | OpType::Discard => {
                    let zeros = vec![0u8; usize::try_from(op.dst_bytes(bs))
                        .map_err(|_| Error::msg("op 目标长度溢出 usize"))?];
                    write_extents(&mut target, &op.dst_extents, &zeros, bs)?;
                }
                OpType::Move => {
                    let src = read_extents(&target, &op.src_extents, bs)?;
                    if !op.src_sha256.is_empty()
                        && sha256(&src).as_slice() != op.src_sha256.as_slice()
                    {
                        return Err(Error::msg(format!("分区 {name} MOVE 源 SHA256 校验失败")));
                    }
                    write_extents(&mut target, &op.dst_extents, &src, bs)?;
                }
                OpType::SourceCopy => {
                    let old = old.ok_or_else(|| {
                        Error::msg(format!(
                            "分区 {name} 含 SOURCE_COPY，需要旧分区镜像（--old）"
                        ))
                    })?;
                    let src = read_extents(old, &op.src_extents, bs)?;
                    if !op.src_sha256.is_empty()
                        && sha256(&src).as_slice() != op.src_sha256.as_slice()
                    {
                        return Err(Error::msg(format!(
                            "分区 {name} SOURCE_COPY 源 SHA256 校验失败"
                        )));
                    }
                    write_extents(&mut target, &op.dst_extents, &src, bs)?;
                }
                OpType::Bsdiff | OpType::SourceBsdiff => {
                    let dl = usize::try_from(op.data_length)
                        .map_err(|_| Error::msg("op data_length 溢出 usize"))?;
                    let blob = io.read_at(self.blobs_start + op.data_offset, dl as u64)?;
                    if blob.len() != dl {
                        return Err(Error::msg(format!("分区 {name} 的 bsdiff blob 读取不足")));
                    }
                    if !op.data_sha256.is_empty()
                        && sha256(&blob).as_slice() != op.data_sha256.as_slice()
                    {
                        return Err(Error::msg(format!(
                            "分区 {name} op SHA256 校验失败（offset={}）",
                            op.data_offset
                        )));
                    }
                    // BSDIFF：源来自当前 target 的 src_extents（分区内增量）。
                    // SOURCE_BSDIFF：源来自旧分区镜像的 src_extents（跨分区增量）。
                    let src = if op.ty == OpType::Bsdiff {
                        read_extents(&target, &op.src_extents, bs)?
                    } else {
                        let old = old.ok_or_else(|| {
                            Error::msg(format!(
                                "分区 {name} 含 SOURCE_BSDIFF，需要旧分区镜像（--old）"
                            ))
                        })?;
                        read_extents(old, &op.src_extents, bs)?
                    };
                    if !op.src_sha256.is_empty()
                        && sha256(&src).as_slice() != op.src_sha256.as_slice()
                    {
                        return Err(Error::msg(format!(
                            "分区 {name} {} 源 SHA256 校验失败",
                            op.ty.name()
                        )));
                    }
                    let patched = bsdiff_apply(&src, &blob)?;
                    write_extents(&mut target, &op.dst_extents, &patched, bs)?;
                }
                other => {
                    return Err(Error::msg(format!(
                        "分区 {name} 含不支持的补丁操作 {}（需 bsdiff/puffdiff 解码器）",
                        other.name()
                    )));
                }
            }
        }
        Ok(target)
    }

    /// 列出分区名。
    pub fn partition_names(&self) -> Vec<&str> {
        self.manifest.partitions.iter().map(|p| p.name.as_str()).collect()
    }
}

/// 按 extent 列表从 `data` 拼接源数据（稀疏洞生成 0）。
fn read_extents(data: &[u8], extents: &[Extent], bs: u64) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    for e in extents {
        let span = usize::try_from(e.byte_len(bs))
            .map_err(|_| Error::msg("extent 长度溢出 usize"))?;
        if e.is_sparse() {
            out.resize(out.len() + span, 0);
            continue;
        }
        let start = usize::try_from(e.start_block.saturating_mul(bs))
            .map_err(|_| Error::msg("extent 源偏移溢出 usize"))?;
        let end = start
            .checked_add(span)
            .ok_or_else(|| Error::msg("extent 源范围溢出"))?;
        if end > data.len() {
            return Err(Error::msg(format!(
                "extent 越界: start={start} len={span} data={}",
                data.len()
            )));
        }
        out.extend_from_slice(&data[start..end]);
    }
    Ok(out)
}

/// 按 extent 列表把 `data` 写入 `target`（稀疏洞跳过，越界按目标长度截断）。
fn write_extents(target: &mut [u8], extents: &[Extent], data: &[u8], bs: u64) -> Result<()> {
    let mut pos = 0usize;
    for e in extents {
        if pos >= data.len() {
            break;
        }
        let span = usize::try_from(e.byte_len(bs)).unwrap_or(usize::MAX);
        let take = span.min(data.len() - pos);
        if !e.is_sparse() {
            let start = usize::try_from(e.start_block.saturating_mul(bs))
                .map_err(|_| Error::msg("extent 目标偏移溢出 usize"))?;
            let n = take.min(target.len().saturating_sub(start));
            if n > 0 {
                target[start..start + n].copy_from_slice(&data[pos..pos + n]);
            }
        }
        pos += take;
    }
    Ok(())
}

// ---- BSDIFF40 补丁应用（AOSP update_engine apply_patch）------------------

/// 解析 bsdiff offtin：固定 8 字节小端有符号整数。
/// 权威实现（bsdiff 4.3 / AOSP external/bsdiff bspatch.c）：
/// `y = buf[7]&0x7F; for i in 6..=0 { y = y*256 + buf[i] }; if buf[7]&0x80 { y = -y }`
/// 展开后即 `y = buf[7]<<56 | ... | buf[0]`，符号位在 buf[7] 的最高位。
fn bsdiff_offtin(buf: &[u8], pos: &mut usize) -> Result<i64> {
    let bytes: [u8; 8] = buf
        .get(*pos..*pos + 8)
        .ok_or_else(|| Error::msg("BSDIFF: ctrl offtin 越界"))?
        .try_into()
        .map_err(|_| Error::msg("BSDIFF: ctrl offtin 越界"))?;
    *pos += 8;
    let negative = bytes[7] & 0x80 != 0;
    let mut mag = bytes;
    mag[7] &= 0x7F;
    let value = u64::from_le_bytes(mag) as i64;
    Ok(if negative { -value } else { value })
}

/// 应用 BSDIFF40 补丁：bz2 解压 ctrl/diff/extra 三块后按控制字重建 new 数据。
fn bsdiff_apply(old: &[u8], patch: &[u8]) -> Result<Vec<u8>> {
    if patch.len() < 32 || &patch[..8] != b"BSDIFF40" {
        return Err(Error::msg("BSDIFF: 非法 magic/头长度"));
    }
    let be64 = |off: usize| -> Result<usize> {
        let v = u64::from_be_bytes(
            patch[off..off + 8]
                .try_into()
                .map_err(|_| Error::msg("BSDIFF: 头字段截断"))?,
        ) as i64;
        if v < 0 {
            return Err(Error::msg("BSDIFF: 负块长度"));
        }
        usize::try_from(v).map_err(|_| Error::msg("BSDIFF: 块长度溢出"))
    };
    let ctrl_size = be64(8)?;
    let diff_size = be64(16)?;
    let new_size = be64(24)?;
    let mut p = 32usize;
    let end = p
        .checked_add(ctrl_size)
        .and_then(|v| v.checked_add(diff_size))
        .ok_or_else(|| Error::msg("BSDIFF: 块长度溢出"))?;
    if end > patch.len() {
        return Err(Error::msg("BSDIFF: 块长度越界"));
    }
    let ctrl = crate::compress::bzip2::decompress(&patch[p..p + ctrl_size])?;
    p += ctrl_size;
    let diff = crate::compress::bzip2::decompress(&patch[p..p + diff_size])?;
    p += diff_size;
    let extra = crate::compress::bzip2::decompress(&patch[p..])?;

    let mut out = Vec::with_capacity(new_size.min(1 << 26));
    let mut cp = 0usize;
    let mut dp = 0usize;
    let mut ep = 0usize;
    let mut old_pos: i64 = 0;
    while cp < ctrl.len() {
        let diff_len = bsdiff_offtin(&ctrl, &mut cp)?;
        let extra_len = bsdiff_offtin(&ctrl, &mut cp)?;
        let seek_adj = bsdiff_offtin(&ctrl, &mut cp)?;
        if diff_len < 0 || extra_len < 0 {
            return Err(Error::msg("BSDIFF: 负控制长度"));
        }
        let dl = diff_len as usize;
        let el = extra_len as usize;
        if dp + dl > diff.len() || ep + el > extra.len() {
            return Err(Error::msg("BSDIFF: diff/extra 块越界"));
        }
        if old_pos < 0 {
            return Err(Error::msg("BSDIFF: 源偏移为负"));
        }
        let op = usize::try_from(old_pos).map_err(|_| Error::msg("BSDIFF: 源偏移溢出"))?;
        let oe = op
            .checked_add(dl)
            .ok_or_else(|| Error::msg("BSDIFF: 源范围溢出"))?;
        if oe > old.len() {
            return Err(Error::msg("BSDIFF: 源范围越界"));
        }
        for i in 0..dl {
            out.push(old[op + i].wrapping_add(diff[dp + i]));
        }
        dp += dl;
        out.extend_from_slice(&extra[ep..ep + el]);
        ep += el;
        old_pos += dl as i64 + seek_adj;
    }
    if out.len() != new_size {
        return Err(Error::msg(format!(
            "BSDIFF: 重建大小不符 {} != {new_size}",
            out.len()
        )));
    }
    Ok(out)
}

// ---- 单测 -----------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn varint(mut v: u64) -> Vec<u8> {
        let mut o = Vec::new();
        loop {
            let mut b = (v & 0x7F) as u8;
            v >>= 7;
            if v != 0 {
                b |= 0x80;
            }
            o.push(b);
            if v == 0 {
                break;
            }
        }
        o
    }
    fn tag(num: u32, wt: u8) -> Vec<u8> {
        varint(((num << 3) | wt as u32) as u64)
    }
    fn ld(num: u32, data: &[u8]) -> Vec<u8> {
        let mut o = tag(num, 2);
        o.extend(varint(data.len() as u64));
        o.extend_from_slice(data);
        o
    }
    fn vi(num: u32, v: u64) -> Vec<u8> {
        let mut o = tag(num, 0);
        o.extend(varint(v));
        o
    }

    #[test]
    fn pb_varint_roundtrip() {
        for v in [0u64, 1, 127, 128, 300, u32::MAX as u64, u64::MAX] {
            let mut b = varint(v);
            b.push(0); // terminator guard
            let (got, _) = read_varint(&b, 0).unwrap();
            assert_eq!(got, v);
        }
    }

    #[test]
    fn pb_parse_all_wire_types() {
        let mut b = Vec::new();
        b.extend(vi(1, 150));
        b.extend(tag(2, 1));
        b.extend_from_slice(&0x1122_3344_5566_7788u64.to_le_bytes());
        b.extend(ld(3, b"abc"));
        b.extend(tag(4, 5));
        b.extend_from_slice(&0xAABB_CCDDu32.to_le_bytes());
        let f = pb_parse(&b).unwrap();
        assert_eq!(f.len(), 4);
        assert_eq!(f_varint(&f[0]), 150);
        assert!(matches!(f[1].val, Field::Fixed64(0x1122_3344_5566_7788)));
        assert_eq!(f_bytes(&f[2]), b"abc");
        assert!(matches!(f[3].val, Field::Fixed32(0xAABB_CCDD)));
    }

    #[test]
    fn pb_group_rejected() {
        let b = [0x0B, 0x0C]; // wire type 3 then 4
        assert!(pb_parse(&b).is_err());
    }

    #[test]
    fn manifest_parse_fields() {
        let mut ext = Vec::new();
        ext.extend(vi(1, 0));
        ext.extend(vi(2, 1));
        let mut op = Vec::new();
        op.extend(vi(1, 0)); // REPLACE
        op.extend(vi(2, 0)); // data_offset
        op.extend(vi(3, 4)); // data_length
        op.extend(ld(6, &ext)); // dst_extents
        let mut pinfo = vi(2, 4);
        pinfo.extend(ld(1, b"new_size"));
        let mut pu = ld(1, b"system");
        pu.extend(ld(7, &pinfo));
        pu.extend(ld(8, &op));
        let mut m = vi(3, 4096);
        m.extend(vi(12, 2));
        m.extend(ld(13, &pu));
        m.extend(ld(18, b"2026-01-01"));
        let man = Manifest::parse(&m).unwrap();
        assert_eq!(man.block_size, 4096);
        assert_eq!(man.minor_version, 2);
        assert_eq!(man.security_patch_level, "2026-01-01");
        assert_eq!(man.partitions.len(), 1);
        assert_eq!(man.partitions[0].name, "system");
        assert_eq!(man.partitions[0].new_size, 4);
        assert_eq!(man.partitions[0].operations[0].ty, OpType::Replace);
    }

    /// 构造一个完整 payload：版本 2，blobs 内含 "DATA" 的 REPLACE 操作。
    fn make_payload() -> Vec<u8> {
        let mut ext = Vec::new();
        ext.extend(vi(1, 0));
        ext.extend(vi(2, 1));
        let mut op = Vec::new();
        op.extend(vi(1, 0)); // REPLACE
        op.extend(vi(2, 0)); // data_offset 0
        op.extend(vi(3, 4)); // data_length 4
        op.extend(ld(6, &ext));
        // data_sha256 of "DATA"
        op.extend(ld(8, &sha256(b"DATA")));
        let pinfo = vi(2, 4);
        let mut pu = ld(1, b"system");
        pu.extend(ld(7, &pinfo));
        pu.extend(ld(8, &op));
        let mut m = vi(3, 4096);
        m.extend(ld(13, &pu));
        let mut out = Vec::new();
        out.extend_from_slice(PAYLOAD_MAGIC);
        out.extend_from_slice(&2u64.to_be_bytes());
        out.extend_from_slice(&(m.len() as u64).to_be_bytes());
        out.extend_from_slice(&0u32.to_be_bytes()); // metadata_signature_size
        out.extend_from_slice(&m);
        out.extend_from_slice(b"DATA");
        out
    }

    #[test]
    fn parse_and_extract_full_payload() {
        let img = make_payload();
        let blobs_expect = img.len() - 4; // blobs 起点 = 末尾 DATA 偏移
        let mut io = crate::io::MemImage::new(img);
        let p = Payload::parse(&mut io).unwrap();
        assert_eq!(p.version, 2);
        assert_eq!(p.manifest.block_size, 4096);
        assert_eq!(p.partition_names(), vec!["system"]);
        assert_eq!(p.blobs_start as usize, blobs_expect);
        let data = p.extract(&mut io, "system").unwrap();
        assert_eq!(data, b"DATA");
    }

    #[test]
    fn sha256_mismatch_rejected() {
        let mut img = make_payload();
        // 篡改 blob 数据（最后一个字节），SHA256 必须失败。
        let n = img.len();
        img[n - 1] ^= 0xFF;
        let mut io = crate::io::MemImage::new(img);
        let p = Payload::parse(&mut io).unwrap();
        assert!(p.extract(&mut io, "system").is_err());
    }

    #[test]
    fn unsupported_op_rejected() {
        // 构造 SOURCE_BSDIFF 操作，应明确报错。
        let mut ext = Vec::new();
        ext.extend(vi(1, 0));
        ext.extend(vi(2, 1));
        let mut op = Vec::new();
        op.extend(vi(1, 5)); // SOURCE_BSDIFF
        op.extend(ld(6, &ext));
        let mut pu = ld(1, b"system");
        pu.extend(ld(8, &op));
        let mut m = vi(3, 4096);
        m.extend(ld(13, &pu));
        let mut img = Vec::new();
        img.extend_from_slice(PAYLOAD_MAGIC);
        img.extend_from_slice(&2u64.to_be_bytes());
        img.extend_from_slice(&(m.len() as u64).to_be_bytes());
        img.extend_from_slice(&0u32.to_be_bytes());
        img.extend_from_slice(&m);
        let mut io = crate::io::MemImage::new(img);
        let p = Payload::parse(&mut io).unwrap();
        let e = p.extract(&mut io, "system").unwrap_err();
        assert!(e.message().contains("SOURCE_BSDIFF"));
    }

    /// 构造只含一个 MOVE / SOURCE_COPY op 的增量 payload（block_size=4，new_size=16）。
    fn make_incremental_payload(op_ty: u32, src_block: u64, dst_block: u64) -> Vec<u8> {
        let mut src = Vec::new();
        src.extend(vi(1, src_block));
        src.extend(vi(2, 1));
        let mut dst = Vec::new();
        dst.extend(vi(1, dst_block));
        dst.extend(vi(2, 1));
        let mut op = Vec::new();
        op.extend(vi(1, op_ty as u64));
        op.extend(ld(4, &src)); // src_extents
        op.extend(ld(6, &dst)); // dst_extents
        op.extend(vi(7, 4)); // dst_length
        let mut pinfo = vi(2, 16);
        pinfo.extend(ld(1, b"new_size"));
        let mut pu = ld(1, b"system");
        pu.extend(ld(7, &pinfo));
        pu.extend(ld(8, &op));
        let mut m = vi(3, 4); // block_size
        m.extend(ld(13, &pu));
        let mut out = Vec::new();
        out.extend_from_slice(PAYLOAD_MAGIC);
        out.extend_from_slice(&2u64.to_be_bytes());
        out.extend_from_slice(&(m.len() as u64).to_be_bytes());
        out.extend_from_slice(&0u32.to_be_bytes());
        out.extend_from_slice(&m);
        out
    }

    /// 标准 BSDIFF40 补丁：old="AAAABBBB" → new="ZZZZXXXX"。
    /// ctrl=(diff_len=4, extra_len=4, seek=0)，diff=b'\x19'*4（A+0x19=Z），extra=b"XXXX"。
    fn bsdiff_patch() -> Vec<u8> {
        vec![
            0x42, 0x53, 0x44, 0x49, 0x46, 0x46, 0x34, 0x30, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x29, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x27, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x08, 0x42, 0x5a, 0x68, 0x39, 0x31, 0x41, 0x59, 0x26, 0x53, 0x59,
            0xe4, 0xf2, 0x14, 0x52, 0x00, 0x00, 0x04, 0xc0, 0x00, 0x4c, 0x08, 0x20, 0x00, 0x21,
            0x8c, 0x83, 0x34, 0xd0, 0x9a, 0xd5, 0x38, 0xbb, 0x92, 0x29, 0xc2, 0x84, 0x87, 0x27,
            0x90, 0xa2, 0x90, 0x42, 0x5a, 0x68, 0x39, 0x31, 0x41, 0x59, 0x26, 0x53, 0x59, 0xde,
            0x27, 0x3f, 0xb7, 0x00, 0x00, 0x02, 0x60, 0x00, 0x40, 0x00, 0x00, 0x20, 0x20, 0x00,
            0x21, 0x00, 0x82, 0x0b, 0x17, 0x72, 0x45, 0x38, 0x50, 0x90, 0xde, 0x27, 0x3f, 0xb7,
            0x42, 0x5a, 0x68, 0x39, 0x31, 0x41, 0x59, 0x26, 0x53, 0x59, 0x07, 0xb2, 0x78, 0x42,
            0x00, 0x00, 0x02, 0x42, 0x00, 0x40, 0x00, 0x00, 0x40, 0x20, 0x00, 0x21, 0x00, 0x82,
            0x0b, 0x17, 0x72, 0x45, 0x38, 0x50, 0x90, 0x07, 0xb2, 0x78, 0x42,
        ]
    }

    #[test]
    fn bsdiff_apply_standard_patch() {
        let patch = bsdiff_patch();
        let out = bsdiff_apply(b"AAAABBBB", &patch).unwrap();
        assert_eq!(&out, b"ZZZZXXXX");
        // 篡改补丁头 magic → 明确报错
        let mut bad = patch.clone();
        bad[0] = 0;
        assert!(bsdiff_apply(b"AAAABBBB", &bad).is_err());
        // 源数据过短 → 明确报错
        assert!(bsdiff_apply(b"AA", &patch).is_err());
    }

    /// 构造含 BSDIFF / SOURCE_BSDIFF 的增量 payload，patch blob 尾随 manifest。
    fn make_bsdiff_payload(op_ty: u32) -> Vec<u8> {
        let patch = bsdiff_patch();
        let mut src = Vec::new();
        src.extend(vi(1, 0)); // src_extent block 0
        src.extend(vi(2, 2)); // 2 blocks × 4B = 8B
        let mut dst = Vec::new();
        dst.extend(vi(1, 0));
        dst.extend(vi(2, 2));
        let mut op = Vec::new();
        op.extend(vi(1, op_ty as u64));
        op.extend(ld(2, &[])); // data_offset = 0
        op.extend(vi(3, patch.len() as u64));
        op.extend(ld(4, &src)); // src_extents
        op.extend(ld(6, &dst)); // dst_extents
        op.extend(ld(8, &sha256(&patch))); // data_sha256
        let pinfo = vi(2, 8);
        let mut pu = ld(1, b"system");
        pu.extend(ld(7, &pinfo));
        pu.extend(ld(8, &op));
        let mut m = vi(3, 4); // block_size = 4
        m.extend(ld(13, &pu));
        let mut out = Vec::new();
        out.extend_from_slice(PAYLOAD_MAGIC);
        out.extend_from_slice(&2u64.to_be_bytes());
        out.extend_from_slice(&(m.len() as u64).to_be_bytes());
        out.extend_from_slice(&0u32.to_be_bytes());
        out.extend_from_slice(&m);
        out.extend_from_slice(&patch);
        out
    }

    #[test]
    fn incremental_bsdiff_and_source_bsdiff() {
        let old = b"AAAABBBB".to_vec();
        // BSDIFF（源取当前 target 的 src_extents，初始 target 全 0 → 结果按 diff 计算）
        // 先用一个 REPLACE 把旧数据写进 target 再测 BSDIFF 才符合真实语义；
        // 这里直接测 SOURCE_BSDIFF（更常见，跨旧分区复制后打补丁）。
        let img = make_bsdiff_payload(5); // SOURCE_BSDIFF
        let mut io = crate::io::MemImage::new(img);
        let p = Payload::parse(&mut io).unwrap();
        let got = p.extract_incremental(&mut io, "system", Some(&old)).unwrap();
        assert_eq!(&got, b"ZZZZXXXX");
        // 缺旧分区 → 明确报错
        let img = make_bsdiff_payload(5);
        let mut io = crate::io::MemImage::new(img);
        let p = Payload::parse(&mut io).unwrap();
        assert!(p.extract_incremental(&mut io, "system", None).is_err());
    }

    #[test]
    fn incremental_move_and_source_copy() {
        let old = b"AAAABBBBCCCCDDDD".to_vec();

        // MOVE：当前分区 block0 → block2
        let img = make_incremental_payload(2, 0, 2);
        let mut io = crate::io::MemImage::new(img);
        let p = Payload::parse(&mut io).unwrap();
        let got = p.extract_incremental(&mut io, "system", Some(&old)).unwrap();
        assert_eq!(&got, b"AAAABBBBAAAADDDD");

        // SOURCE_COPY：旧分区 block3 → 新分区 block0
        let img = make_incremental_payload(4, 3, 0);
        let mut io = crate::io::MemImage::new(img);
        let p = Payload::parse(&mut io).unwrap();
        let got = p.extract_incremental(&mut io, "system", Some(&old)).unwrap();
        assert_eq!(&got, b"DDDDBBBBCCCCDDDD");

        // 缺旧分区时 SOURCE_COPY 必须明确报错
        let img = make_incremental_payload(4, 3, 0);
        let mut io = crate::io::MemImage::new(img);
        let p = Payload::parse(&mut io).unwrap();
        assert!(p.extract_incremental(&mut io, "system", None).is_err());
    }
}
