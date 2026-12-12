//! Android super 动态分区（LP metadata）解析，对齐 AOSP liblp，零外部依赖。
//!
//! super.img 布局：
//! - LBA 0x8（偏移 0x1000）：geometry（含 geometry magic + 逻辑块大小）
//! - 偏移 0x3000：header（"0PLA"），含分区表 / 扩展区表的 TableDescriptor
//! - 分区表项：name[36] + attributes + first_extent_index + num_extents
//! - 扩展区表项：num_sectors + target_type + target_data(=sector offset) + target_source
//!
//! 支持两种 geometry magic（AOSP 标准 `gDla` 与部分 MTK 设备的变体），
//! 与 mtkclient-rs fs_shell 的 LpTranslator 行为一致。

use crate::error::{Error, Result};
use crate::io::RandomRead;
use super::sha256;

pub const LP_GEOMETRY_MAGIC: u32 = 0x674C_4164; // "dLAg" LE = "gDla"
pub const LP_GEOMETRY_MAGIC_ALT: u32 = 0x616C_4467;
pub const LP_HEADER_MAGIC: u32 = 0x414C_5030; // "0PLA"
pub const LP_ATTR_READONLY: u32 = 0x0000_0001;
pub const LP_ATTR_SLOT_SUFFIXED: u32 = 0x0000_0002;

// AOSP metadata_format.h 权威常量
pub const LP_METADATA_GEOMETRY_MAGIC: u32 = 0x616c_4467; // "gDla"
pub const LP_METADATA_HEADER_MAGIC: u32 = 0x414c_5030; // "0PLA"
pub const LP_METADATA_GEOMETRY_SIZE: usize = 4096;
pub const LP_METADATA_HEADER_SIZE: usize = 256; // v1.2 扩展头
pub const LP_METADATA_MAJOR_VERSION: u16 = 10;
pub const LP_METADATA_MINOR_VERSION: u16 = 2;
pub const LP_PARTITION_RESERVED_BYTES: usize = 4096;
pub const LP_TARGET_TYPE_LINEAR: u32 = 0;
pub const LP_TARGET_TYPE_ZERO: u32 = 1;

/// 逻辑分区的物理段映射。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LpExtent {
    pub phys_offset: u64,
    pub size: u64,
}

/// LP 逻辑分区。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LpPartition {
    pub name: String,
    pub attributes: u32,
    pub first_extent_index: u32,
    pub num_extents: u32,
}

/// 逻辑→物理偏移转换器（super 内分区视图）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LpTranslator {
    pub extents: Vec<LpExtent>,
    pub total_size: u64,
}

impl LpTranslator {
    /// 独立分区的恒等映射（逻辑=物理）。
    pub fn identity(size: u64) -> Self {
        Self { extents: vec![LpExtent { phys_offset: 0, size }], total_size: size }
    }

    /// 单个逻辑偏移 → super 物理偏移（不跨 extent，用于小块元数据读）。
    pub fn logical_to_abs(&self, logical: u64) -> Result<u64> {
        let mut acc = 0u64;
        for ext in &self.extents {
            if logical < acc + ext.size {
                return Ok(ext.phys_offset + (logical - acc));
            }
            acc += ext.size;
        }
        Err(Error::msg(format!(
            "LP 偏移 0x{logical:X} 越界（total 0x{:X}）",
            self.total_size
        )))
    }

    /// 连续逻辑区间 → 一段或多段 (物理偏移, 长度)（可跨 extent）。
    pub fn translate_range(&self, mut pos: u64, mut remaining: u64) -> Result<Vec<(u64, u64)>> {
        let mut out = Vec::new();
        let mut acc = 0u64;
        for ext in &self.extents {
            if remaining == 0 {
                break;
            }
            let ext_end = acc + ext.size;
            if pos < ext_end {
                let start = pos - acc;
                let n = remaining.min(ext.size - start);
                out.push((ext.phys_offset + start, n));
                pos += n;
                remaining -= n;
            }
            acc = ext_end;
        }
        if remaining != 0 {
            return Err(Error::msg("LP 区间超出 extent 覆盖范围"));
        }
        Ok(out)
    }
}

/// 解析 super 的 LP metadata。返回 (分区列表, 全部 extent, 每个分区的 LpTranslator)。
pub fn parse<R: RandomRead + ?Sized>(io: &mut R) -> Result<(Vec<LpPartition>, Vec<LpExtent>, Vec<LpTranslator>)> {
    // 1) geometry @ 0x1000
    let geo = io.read_at(0x1000, 4096)?;
    if geo.len() < 52 {
        return Err(Error::msg("LP geometry 短读"));
    }
    let geo_magic = u32::from_le_bytes(geo[0..4].try_into().expect("len>=4"));
    if geo_magic != LP_GEOMETRY_MAGIC && geo_magic != LP_GEOMETRY_MAGIC_ALT {
        return Err(Error::msg(format!(
            "LP geometry magic 不匹配: 0x{geo_magic:08X}"
        )));
    }

    // 2) header @ 0x3000（或向前扫描前 32KB）
    let mut hdr = io.read_at(0x3000, 4096)?;
    let mut hdr_base = 0x3000u64;
    let hdr_magic = u32::from_le_bytes(hdr[0..4].try_into().expect("len>=4"));
    if hdr_magic != LP_HEADER_MAGIC {
        let scan = io.read_at(0, 0x8000)?;
        let mut found = None;
        for off in (0..scan.len().saturating_sub(4)).step_by(512) {
            let m = u32::from_le_bytes(scan[off..off + 4].try_into().expect("len>=4"));
            if m == LP_HEADER_MAGIC {
                found = Some(off);
                break;
            }
        }
        let off = found.ok_or_else(|| Error::msg("LP header magic 未找到"))?;
        hdr_base = off as u64;
        hdr = scan[off..].to_vec();
    }
    if hdr.len() < 104 {
        return Err(Error::msg("LP header 短读"));
    }

    let header_size = u32::from_le_bytes(hdr[8..12].try_into().expect("len>=4")) as u64;
    let tables_base = hdr_base + header_size;

    let read_td = |buf: &[u8], off: usize| -> (u32, u32, u32) {
        let d = &buf[off..off + 12];
        (
            u32::from_le_bytes(d[0..4].try_into().expect("len>=4")),
            u32::from_le_bytes(d[4..8].try_into().expect("len>=4")),
            u32::from_le_bytes(d[8..12].try_into().expect("len>=4")),
        )
    };
    let (part_off, part_count, part_size) = read_td(&hdr, 80);
    let (ext_off, ext_count, ext_size) = read_td(&hdr, 92);

    // 分区表
    let part_bytes = u64::from(part_count) * u64::from(part_size);
    let part_data = io.read_at(tables_base + u64::from(part_off), part_bytes)?;
    let mut partitions = Vec::with_capacity(part_count as usize);
    for i in 0..part_count as usize {
        let o = i * part_size as usize;
        if o + 48 > part_data.len() {
            break;
        }
        let name = String::from_utf8_lossy(&part_data[o..o + 36])
            .trim_end_matches('\0')
            .to_string();
        let attributes = u32::from_le_bytes(part_data[o + 36..o + 40].try_into().expect("len>=4"));
        let first = u32::from_le_bytes(part_data[o + 40..o + 44].try_into().expect("len>=4"));
        let count = u32::from_le_bytes(part_data[o + 44..o + 48].try_into().expect("len>=4"));
        if !name.is_empty() {
            partitions.push(LpPartition { name, attributes, first_extent_index: first, num_extents: count });
        }
    }

    // extent 表
    let ext_bytes = u64::from(ext_count) * u64::from(ext_size);
    let ext_data = io.read_at(tables_base + u64::from(ext_off), ext_bytes)?;
    let mut extents = Vec::with_capacity(ext_count as usize);
    for i in 0..ext_count as usize {
        let o = i * ext_size as usize;
        if o + 20 > ext_data.len() {
            break;
        }
        let num_sectors = u64::from_le_bytes(ext_data[o..o + 8].try_into().expect("len>=8"));
        let target_data = u64::from_le_bytes(ext_data[o + 12..o + 20].try_into().expect("len>=8"));
        extents.push(LpExtent {
            phys_offset: target_data * 512,
            size: num_sectors * 512,
        });
    }

    // 为每个分区构建 translator
    let mut translators = Vec::with_capacity(partitions.len());
    for p in &partitions {
        let start = p.first_extent_index as usize;
        let end = start + p.num_extents as usize;
        if end > extents.len() {
            return Err(Error::msg(format!("LP 分区 {} extent 索引越界", p.name)));
        }
        let pext = extents[start..end].to_vec();
        let total = pext.iter().map(|e| e.size).sum();
        translators.push(LpTranslator { extents: pext, total_size: total });
    }

    Ok((partitions, extents, translators))
}

// ---------------------------------------------------------------------------
// 完整 LP metadata 写侧（对齐 AOSP liblp metadata_format.h）
// ---------------------------------------------------------------------------

/// 待写入的分区描述（写侧输入）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LpPartitionSpec {
    pub name: String,
    pub attributes: u32,
    pub group_index: u32,
    /// 该分区的物理 extent（offset/size 单位字节）。
    pub extents: Vec<LpExtent>,
}

/// 待写入的 group 描述。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LpGroupSpec {
    pub name: String,
    pub maximum_size: u64,
}

/// 构建后各分区在镜像中的 (名称, 起始偏移, 结束偏移)。
pub type LpPlaced = (String, u64, u64);

/// 待写入的块设备描述。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LpBlockDeviceSpec {
    pub first_logical_sector: u64,
    pub alignment: u32,
    pub alignment_offset: u32,
    pub size: u64,
    pub partition_name: String,
}

/// 生成完整 LP metadata 所需的全部输入。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LpMetadataSpec {
    pub partitions: Vec<LpPartitionSpec>,
    pub groups: Vec<LpGroupSpec>,
    pub block_devices: Vec<LpBlockDeviceSpec>,
    /// 逻辑块大小（通常 4096）。
    pub logical_block_size: u32,
    /// 单个 metadata 副本最大空间（必须 512 倍数，通常 1MiB）。
    pub metadata_max_size: u32,
    /// metadata slot 数（A/B=2，非 A/B=1）。
    pub metadata_slot_count: u32,
}

fn put_u32(b: &mut [u8], o: usize, v: u32) {
    b[o..o + 4].copy_from_slice(&v.to_le_bytes());
}
fn put_u16(b: &mut [u8], o: usize, v: u16) {
    b[o..o + 2].copy_from_slice(&v.to_le_bytes());
}
fn put_u64(b: &mut [u8], o: usize, v: u64) {
    b[o..o + 8].copy_from_slice(&v.to_le_bytes());
}

/// 构造 LpMetadataGeometry（52 字节有效，SHA256 覆盖整个结构、checksum 字段清零）。
fn build_geometry(spec: &LpMetadataSpec) -> Result<Vec<u8>> {
    let mut g = vec![0u8; LP_METADATA_GEOMETRY_SIZE];
    put_u32(&mut g, 0, LP_METADATA_GEOMETRY_MAGIC);
    put_u32(&mut g, 4, 52); // struct_size
    // checksum @8..40，保持 0
    put_u32(&mut g, 40, spec.metadata_max_size);
    put_u32(&mut g, 44, spec.metadata_slot_count);
    put_u32(&mut g, 48, spec.logical_block_size);
    let sum = sha256::digest(&g[..52]);
    g[8..40].copy_from_slice(&sum);
    Ok(g)
}

/// 构造单个 metadata 副本：header(256) + tables，含 header/tables SHA256。
fn build_metadata_copy(spec: &LpMetadataSpec) -> Result<Vec<u8>> {
    // 表项大小：partition 52 / extent 24 / group 48 / blockdev 64。
    const PART_ESIZE: u32 = 52;
    const EXT_ESIZE: u32 = 24;
    const GROUP_ESIZE: u32 = 48;
    const BD_ESIZE: u32 = 64;

    let npart = spec.partitions.len() as u32;
    let next_count: u32 = spec.partitions.iter().map(|p| p.extents.len() as u32).sum();
    let ngroup = spec.groups.len() as u32;
    let nbd = spec.block_devices.len() as u32;

    let part_off = 0u32;
    let ext_off = part_off + npart * PART_ESIZE;
    let group_off = ext_off + next_count * EXT_ESIZE;
    let bd_off = group_off + ngroup * GROUP_ESIZE;
    let tables_size = bd_off + nbd * BD_ESIZE;

    let mut out = vec![0u8; LP_METADATA_HEADER_SIZE + tables_size as usize];
    // ---- tables ----
    let mut next_idx = 0u32;
    for (pi, p) in spec.partitions.iter().enumerate() {
        let o = LP_METADATA_HEADER_SIZE + (part_off + pi as u32 * PART_ESIZE) as usize;
        let name = p.name.as_bytes();
        if name.len() > 36 {
            return Err(Error::msg(format!("LP 分区名过长: {}", p.name)));
        }
        out[o..o + name.len()].copy_from_slice(name);
        put_u32(&mut out, o + 36, p.attributes);
        put_u32(&mut out, o + 40, next_idx);
        put_u32(&mut out, o + 44, p.extents.len() as u32);
        put_u32(&mut out, o + 48, p.group_index);
        for ext in &p.extents {
            let eo = LP_METADATA_HEADER_SIZE + (ext_off + next_idx * EXT_ESIZE) as usize;
            put_u64(&mut out, eo, ext.size / 512);
            put_u32(&mut out, eo + 8, LP_TARGET_TYPE_LINEAR);
            put_u64(&mut out, eo + 12, ext.phys_offset / 512);
            put_u32(&mut out, eo + 20, 0); // target_source
            next_idx += 1;
        }
    }
    for (gi, g) in spec.groups.iter().enumerate() {
        let o = LP_METADATA_HEADER_SIZE + (group_off + gi as u32 * GROUP_ESIZE) as usize;
        let name = g.name.as_bytes();
        if name.len() > 36 {
            return Err(Error::msg(format!("LP group 名过长: {}", g.name)));
        }
        out[o..o + name.len()].copy_from_slice(name);
        put_u64(&mut out, o + 40, g.maximum_size);
    }
    for (bi, bd) in spec.block_devices.iter().enumerate() {
        let o = LP_METADATA_HEADER_SIZE + (bd_off + bi as u32 * BD_ESIZE) as usize;
        put_u64(&mut out, o, bd.first_logical_sector);
        put_u32(&mut out, o + 8, bd.alignment);
        put_u32(&mut out, o + 12, bd.alignment_offset);
        put_u64(&mut out, o + 16, bd.size);
        let name = bd.partition_name.as_bytes();
        if name.len() > 36 {
            return Err(Error::msg(format!("LP blockdev 名过长: {}", bd.partition_name)));
        }
        out[o + 24..o + 24 + name.len()].copy_from_slice(name);
    }
    let tables_sum = sha256::digest(&out[LP_METADATA_HEADER_SIZE..]);

    // ---- header ----
    put_u32(&mut out, 0, LP_METADATA_HEADER_MAGIC);
    put_u16(&mut out, 4, LP_METADATA_MAJOR_VERSION);
    put_u16(&mut out, 6, LP_METADATA_MINOR_VERSION);
    put_u32(&mut out, 8, LP_METADATA_HEADER_SIZE as u32);
    // header_checksum @12..44，先保持 0
    put_u32(&mut out, 44, tables_size);
    out[48..80].copy_from_slice(&tables_sum);
    // descriptor offset 相对 header 末尾（即 tables 起点）
    put_u32(&mut out, 80, part_off);
    put_u32(&mut out, 84, npart);
    put_u32(&mut out, 88, PART_ESIZE);
    put_u32(&mut out, 92, ext_off);
    put_u32(&mut out, 96, next_count);
    put_u32(&mut out, 100, EXT_ESIZE);
    put_u32(&mut out, 104, group_off);
    put_u32(&mut out, 108, ngroup);
    put_u32(&mut out, 112, GROUP_ESIZE);
    put_u32(&mut out, 116, bd_off);
    put_u32(&mut out, 120, nbd);
    put_u32(&mut out, 124, BD_ESIZE);
    let header_sum = sha256::digest(&out[..LP_METADATA_HEADER_SIZE]);
    out[12..44].copy_from_slice(&header_sum);
    Ok(out)
}

/// 生成完整 super.img：geometry(主备) + metadata(每 slot 主备) + 逻辑分区数据。
///
/// 返回 (镜像字节, 每个分区名→分区数据在镜像中的物理偏移范围)。
/// 分区数据按 spec 中 extents 的 phys_offset/size 直接落到对应镜像偏移。
pub fn build_super(spec: &LpMetadataSpec, total_size: u64) -> Result<(Vec<u8>, Vec<LpPlaced>)> {
    if spec.logical_block_size == 0 || !spec.logical_block_size.is_multiple_of(512) {
        return Err(Error::msg("LP logical_block_size 必须是 512 的倍数且非 0"));
    }
    if !spec.metadata_max_size.is_multiple_of(512) || spec.metadata_max_size == 0 {
        return Err(Error::msg("LP metadata_max_size 必须是 512 的倍数且非 0"));
    }
    if spec.metadata_slot_count == 0 {
        return Err(Error::msg("LP metadata_slot_count 不能为 0"));
    }
    let geo = build_geometry(spec)?;
    let meta = build_metadata_copy(spec)?;
    if meta.len() > spec.metadata_max_size as usize {
        return Err(Error::msg(format!(
            "LP metadata {} 字节超过上限 {}",
            meta.len(), spec.metadata_max_size
        )));
    }
    let mut img = vec![0u8; total_size as usize];
    // geometry 主 @0x1000，备 @0x2000
    img[0x1000..0x1000 + LP_METADATA_GEOMETRY_SIZE].copy_from_slice(&geo);
    img[0x2000..0x2000 + LP_METADATA_GEOMETRY_SIZE].copy_from_slice(&geo);
    // metadata 布局（AOSP utility.cpp 权威公式）：
    //   primary(slot) = 0x1000 + 2*0x1000 + max*slot
    //   backup(slot)  = 0x1000 + 2*0x1000 + max*slot_count + max*slot
    // 即所有 primary 先连续排列，再所有 backup 连续排列（非交错）。
    let meta_base = LP_PARTITION_RESERVED_BYTES + 2 * LP_METADATA_GEOMETRY_SIZE;
    let slots = spec.metadata_slot_count as usize;
    let max = spec.metadata_max_size as usize;
    let backup_base = meta_base + max * slots;
    for slot in 0..slots {
        let primary = meta_base + slot * max;
        let backup = backup_base + slot * max;
        if primary + meta.len() > img.len() || backup + meta.len() > img.len() {
            return Err(Error::msg("LP metadata 超出镜像容量"));
        }
        img[primary..primary + meta.len()].copy_from_slice(&meta);
        img[backup..backup + meta.len()].copy_from_slice(&meta);
    }
    // 分区数据：extents 的 phys_offset/size 直接写入。
    let mut placed = Vec::new();
    for p in &spec.partitions {
        let mut start = u64::MAX;
        let mut end = 0u64;
        for ext in &p.extents {
            let off = ext.phys_offset as usize;
            let len = ext.size as usize;
            if off.checked_add(len).is_none_or(|e| e > img.len()) {
                return Err(Error::msg(format!("LP 分区 {} extent 超出镜像", p.name)));
            }
            // extent 内容由调用方在 spec 中给出的数据填充（此处留零，build_super_with_data 填充）。
            start = start.min(ext.phys_offset);
            end = end.max(ext.phys_offset + ext.size);
        }
        if start != u64::MAX {
            placed.push((p.name.clone(), start, end));
        }
    }
    Ok((img, placed))
}

/// 与 [`build_super`] 相同，但把每个分区的数据按 extent 顺序写入其物理映射位置。
/// `data` 中每个分区的字节数必须等于其 extents 总大小。
pub fn build_super_with_data(
    spec: &LpMetadataSpec,
    total_size: u64,
    data: &[(&str, &[u8])],
) -> Result<(Vec<u8>, Vec<LpPlaced>)> {
    let (mut img, placed) = build_super(spec, total_size)?;
    for (name, bytes) in data {
        let p = spec
            .partitions
            .iter()
            .find(|p| p.name == *name)
            .ok_or_else(|| Error::msg(format!("LP 数据引用了未知分区: {name}")))?;
        let total: u64 = p.extents.iter().map(|e| e.size).sum();
        if total != bytes.len() as u64 {
            return Err(Error::msg(format!(
                "LP 分区 {name} 数据 {} 字节 != extent 总大小 {} 字节",
                bytes.len(),
                total
            )));
        }
        let mut pos = 0usize;
        for ext in &p.extents {
            let off = ext.phys_offset as usize;
            let len = ext.size as usize;
            img[off..off + len].copy_from_slice(&bytes[pos..pos + len]);
            pos += len;
        }
    }
    Ok((img, placed))
}

/// 兼容旧 API：保留占位函数，但返回明确提示改用 build_super。
pub fn build_super_stub() -> Result<Vec<u8>> {
    Err(Error::msg(
        "请使用 build_super(&LpMetadataSpec, total_size) 生成完整 super 镜像",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::io::MemImage;

    fn put_u32(b: &mut [u8], o: usize, v: u32) {
        b[o..o + 4].copy_from_slice(&v.to_le_bytes());
    }
    fn put_u64(b: &mut [u8], o: usize, v: u64) {
        b[o..o + 8].copy_from_slice(&v.to_le_bytes());
    }

    fn sample_super() -> Vec<u8> {
        let mut img = vec![0u8; 0x8000];
        // geometry
        put_u32(&mut img, 0x1000, LP_GEOMETRY_MAGIC);
        put_u32(&mut img, 0x1000 + 48, 4096);
        // header @ 0x3000
        put_u32(&mut img, 0x3000, LP_HEADER_MAGIC);
        put_u32(&mut img, 0x3000 + 8, 256); // header_size
        // partition table descriptor @ 80
        put_u32(&mut img, 0x3000 + 80, 0); // offset
        put_u32(&mut img, 0x3000 + 84, 1); // count
        put_u32(&mut img, 0x3000 + 88, 64); // entry size
        // extent table descriptor @ 92（offset 紧跟 64 字节的分区表项）
        put_u32(&mut img, 0x3000 + 92, 64);
        put_u32(&mut img, 0x3000 + 96, 1);
        put_u32(&mut img, 0x3000 + 100, 24);
        // tables_base = 0x3000 + 256
        let tbase = 0x3000 + 256;
        img[tbase..tbase + 7].copy_from_slice(b"system\0");
        put_u32(&mut img, tbase + 40, 0); // first extent index
        put_u32(&mut img, tbase + 44, 1); // num extents
        // extent: 100 sectors @ physical sector 2048
        put_u64(&mut img, tbase + 64, 100);
        put_u64(&mut img, tbase + 64 + 12, 2048);
        img
    }

    #[test]
    fn parse_super_and_translate() {
        let mut io = MemImage::new(sample_super());
        let (parts, extents, translators) = parse(&mut io).unwrap();
        assert_eq!(parts.len(), 1);
        assert_eq!(parts[0].name, "system");
        assert_eq!(extents.len(), 1);
        assert_eq!(extents[0].phys_offset, 2048 * 512);
        let tr = &translators[0];
        assert_eq!(tr.logical_to_abs(0).unwrap(), 2048 * 512);
        assert_eq!(tr.total_size, 100 * 512);
    }

    #[test]
    fn identity_translator() {
        let tr = LpTranslator::identity(4096);
        assert_eq!(tr.logical_to_abs(100).unwrap(), 100);
        assert_eq!(tr.translate_range(10, 20).unwrap(), vec![(10, 20)]);
    }

    fn sample_spec() -> LpMetadataSpec {
        LpMetadataSpec {
            partitions: vec![
                LpPartitionSpec {
                    name: "system".into(),
                    attributes: 0,
                    group_index: 0,
                    extents: vec![
                        LpExtent { phys_offset: 2 * 1024 * 1024, size: 4096 },
                        LpExtent { phys_offset: 4 * 1024 * 1024, size: 4096 },
                    ],
                },
                LpPartitionSpec {
                    name: "vendor".into(),
                    attributes: LP_ATTR_READONLY,
                    group_index: 0,
                    extents: vec![LpExtent { phys_offset: 6 * 1024 * 1024, size: 8192 }],
                },
            ],
            groups: vec![LpGroupSpec { name: "qti_dynamic_partitions".into(), maximum_size: 0 }],
            block_devices: vec![LpBlockDeviceSpec {
                first_logical_sector: 12288,
                alignment: 1 << 20,
                alignment_offset: 0,
                size: 64 * 1024 * 1024,
                partition_name: "super".into(),
            }],
            logical_block_size: 4096,
            metadata_max_size: 1024 * 1024,
            metadata_slot_count: 2,
        }
    }

    #[test]
    fn build_super_then_parse_roundtrip() {
        let spec = sample_spec();
        let sys_data = [0x11u8; 8192];
        let ven_data = [0x22u8; 8192];
        let (img, placed) = build_super_with_data(
            &spec,
            64 * 1024 * 1024,
            &[("system", &sys_data), ("vendor", &ven_data)],
        )
        .unwrap();
        assert_eq!(placed.len(), 2);
        // 官方 geometry magic 与 SHA256 校验
        assert_eq!(u32::from_le_bytes(img[0x1000..0x1004].try_into().unwrap()), LP_METADATA_GEOMETRY_MAGIC);
        let mut g = img[0x1000..0x1000 + 52].to_vec();
        g[8..40].fill(0);
        let expect_sum = sha256::digest(&g);
        assert_eq!(&img[0x1000 + 8..0x1000 + 40], &expect_sum);
        // 用现有 parse 读回（含主备 metadata 中 slot0 主副本 @0x3000）
        let mut io = MemImage::new(&img);
        let (parts, extents, translators) = parse(&mut io).unwrap();
        assert_eq!(parts.len(), 2);
        assert_eq!(parts[0].name, "system");
        assert_eq!(parts[1].name, "vendor");
        assert_eq!(parts[1].attributes, LP_ATTR_READONLY);
        assert_eq!(extents.len(), 3);
        assert_eq!(extents[0].phys_offset, 2 * 1024 * 1024);
        assert_eq!(translators[0].total_size, 8192); // system 两段各 4096
        assert_eq!(translators[1].total_size, 8192);
        // 数据落到正确物理位置
        assert_eq!(&img[2 * 1024 * 1024..2 * 1024 * 1024 + 4096], &sys_data[..4096]);
        assert_eq!(&img[6 * 1024 * 1024..6 * 1024 * 1024 + 8192], &ven_data);
    }

    #[test]
    fn build_super_metadata_slots_layout() {
        // AOSP utility.cpp：primary(slot)=0x3000+max*slot，
        // backup(slot)=0x3000+max*slot_count+max*slot（连续排列，非交错）。
        let spec = sample_spec(); // slot_count=2, max=1MiB
        let (img, _) = build_super(&spec, 64 * 1024 * 1024).unwrap();
        let base = 0x3000usize;
        let max = spec.metadata_max_size as usize;
        let backup_base = base + max * 2;
        for slot in 0..2 {
            for off in [base + slot * max, backup_base + slot * max] {
                assert_eq!(
                    u32::from_le_bytes(img[off..off + 4].try_into().unwrap()),
                    LP_METADATA_HEADER_MAGIC,
                    "slot {slot} @0x{off:X} 应有 header magic"
                );
            }
        }
    }

    #[test]
    fn build_super_rejects_oversized_metadata() {
        let mut spec = sample_spec();
        spec.metadata_max_size = 512; // 太小，放不下 header+tables
        assert!(build_super(&spec, 64 * 1024 * 1024).is_err());
    }
}
