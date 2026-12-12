//! 统一高层 API：其他项目依赖本 crate 的主要入口。
//!
//! 目标：几行代码完成「探测 → 读取 → 提取 → 改写 → 写回」，
//! 不暴露内部 superblock / extent 等实现细节。
//!
//! ```no_run
//! use fs_toolkit::api::{FsImage, Overlay};
//! use fs_toolkit::io::{FileImage, RandomRead};
//!
//! let mut io = FileImage::open("system.img")?;
//! let total_size = io.size();
//! let img = FsImage::detect(&mut io)?;
//! let entries = img.walk(&mut io)?;
//! let mut ov = Overlay::new();
//! ov.put("system/build.prop", b"ro.build=modified".to_vec());
//! let mut out = std::fs::File::create("system_new.img")?;
//! img.commit(&mut io, &ov, total_size, &mut out)?;
//! # Ok::<(), fs_toolkit::Error>(())
//! ```
//!
//! 改写语义：采用 read-modify-rebuild。读出原镜像全部节点，应用 Overlay
//! （新增/替换/删除/改属性），再用写侧重建成新镜像，未改动节点原样保留。
//! ext4/f2fs/erofs 均具备从 Node 树重建的写侧；sparse 是容器，需先展开。

use std::collections::{BTreeMap, BTreeSet};

use crate::error::{Error, Result};
use crate::io::RandomRead;
use crate::traits::{Content, Entry, EntryKind, FsReader, FsWriter, Node};

/// 支持的镜像/文件系统类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FsKind {
    Ext4,
    F2fs,
    Erofs,
    /// Android sparse 容器（需先展开为线性镜像再解析其内 FS）。
    Sparse,
}

impl FsKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            FsKind::Ext4 => "ext4",
            FsKind::F2fs => "f2fs",
            FsKind::Erofs => "erofs",
            FsKind::Sparse => "sparse",
        }
    }

    /// 是否具备完整写侧（可 commit 改写）。
    pub fn writable(&self) -> bool {
        matches!(self, FsKind::Ext4 | FsKind::F2fs | FsKind::Erofs)
    }
}

/// 探测镜像类型（读取头部 magic，不加载整包）。
pub fn detect(io: &mut dyn RandomRead) -> Result<FsKind> {
    use crate::image::sparse::SPARSE_MAGIC;

    let head = io.read_at(0, 4)?;
    if head.len() >= 4 && u32::from_le_bytes(head[0..4].try_into().unwrap()) == SPARSE_MAGIC {
        return Ok(FsKind::Sparse);
    }
    let sb = io.read_at(1024, 1024)?;
    if sb.len() >= 58 && u16::from_le_bytes([sb[56], sb[57]]) == 0xEF53 {
        return Ok(FsKind::Ext4);
    }
    if sb.len() >= 4 {
        let m = u32::from_le_bytes(sb[0..4].try_into().unwrap());
        if m == 0xF2F5_2010 {
            return Ok(FsKind::F2fs);
        }
        if m == 0xE0F5_E1E2 {
            return Ok(FsKind::Erofs);
        }
    }
    Err(Error::msg("无法识别镜像类型（ext4/f2fs/erofs/sparse）"))
}

/// 统一镜像 handle。仅保存类型；所有操作按方法借用 IO，避免长期持有可变借用。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FsImage {
    pub kind: FsKind,
}

impl FsImage {
    /// 由已知类型构造。
    pub fn new(kind: FsKind) -> Self {
        Self { kind }
    }

    /// 自动探测构造。
    pub fn detect(io: &mut dyn RandomRead) -> Result<Self> {
        Ok(Self { kind: detect(io)? })
    }

    /// 列出目录直接子项。
    pub fn list(&self, io: &mut dyn RandomRead, path: &str) -> Result<Vec<Entry>> {
        with_reader(self.kind, io, |r| r.list(path))
    }

    /// 递归列出全部条目。
    pub fn walk(&self, io: &mut dyn RandomRead) -> Result<Vec<Entry>> {
        with_reader(self.kind, io, |r| r.walk())
    }

    /// 读单个文件内容。
    pub fn read(&self, io: &mut dyn RandomRead, path: &str) -> Result<Vec<u8>> {
        with_reader(self.kind, io, |r| r.read(path))
    }

    /// 查询条目元数据。
    pub fn stat(&self, io: &mut dyn RandomRead, path: &str) -> Result<Entry> {
        with_reader(self.kind, io, |r| r.stat(path))
    }

    /// 读取指定扩展属性。
    pub fn xattr(&self, io: &mut dyn RandomRead, path: &str, name: &str) -> Result<Option<Vec<u8>>> {
        with_reader(self.kind, io, |r| r.xattr(path, name))
    }

    /// 把整棵文件系统读成 Node 树（供改写/迁移消费）。
    pub fn read_nodes(&self, io: &mut dyn RandomRead) -> Result<Vec<Node>> {
        let entries = self.walk(io)?;
        let mut nodes = Vec::with_capacity(entries.len());
        for e in entries {
            let content = match e.kind {
                EntryKind::File => Content::Inline(self.read(io, &e.path)?),
                _ => Content::None,
            };
            nodes.push(Node { entry: e, content });
        }
        Ok(nodes)
    }

    /// 应用 Overlay 并重建镜像写入 `out`。
    ///
    /// `total_size` 为目标分区大小（字节）。读取在借用 `io` 的短生命周期内完成，
    /// 写完即释放，因此 `out` 可以是与 `io` 不同的目标（含新建文件）。
    pub fn commit(
        &self,
        io: &mut dyn RandomRead,
        overlay: &Overlay,
        total_size: u64,
        out: &mut dyn std::io::Write,
    ) -> Result<()> {
        if self.kind == FsKind::Sparse {
            return Err(Error::msg("sparse 是容器，先展开为线性镜像再 commit"));
        }
        if !self.kind.writable() {
            return Err(Error::msg(format!(
                "{} 不支持 commit 改写",
                self.kind.as_str()
            )));
        }

        let mut nodes = self.read_nodes(io)?;
        overlay.apply(&mut nodes, total_size)?;

        match self.kind {
            FsKind::Ext4 => {
                let mut writer = crate::fs::ext4::Ext4Writer;
                writer.build(&nodes, total_size, out)
            }
            FsKind::F2fs => {
                let mut writer = crate::fs::f2fs::F2fsWriter::new();
                writer.build(&nodes, total_size, out)
            }
            FsKind::Erofs => {
                let mut writer = crate::fs::erofs::ErofsWriter::new();
                writer.build(&nodes, total_size, out)
            }
            FsKind::Sparse => Err(Error::msg("sparse 是容器，先展开为线性镜像再 commit")),
        }
    }
}

/// 对镜像的增量修改集合。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Overlay {
    /// 新增或替换的文件内容：路径 → 字节。
    puts: BTreeMap<String, Vec<u8>>,
    /// 删除的路径。
    deletes: BTreeSet<String>,
    /// 覆盖已有条目的元数据（mode/uid/gid/selinux）。
    attrs: BTreeMap<String, AttrPatch>,
    /// 需要创建的目录（避免 put 深层路径时父目录缺失）。
    mkdirs: BTreeSet<String>,
}

/// 元数据补丁。None 表示不改动该字段。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AttrPatch {
    pub mode: Option<u16>,
    pub uid: Option<u32>,
    pub gid: Option<u32>,
    pub selinux: Option<Vec<u8>>,
}

impl Overlay {
    pub fn new() -> Self {
        Self::default()
    }

    /// 新增/替换一个文件。
    pub fn put(&mut self, path: impl Into<String>, data: Vec<u8>) -> &mut Self {
        self.puts.insert(normalize(path.into()), data);
        self
    }

    /// 删除一个路径（含其下子树由 writer 重建时自然消失）。
    pub fn delete(&mut self, path: impl Into<String>) -> &mut Self {
        self.deletes.insert(normalize(path.into()));
        self
    }

    /// 创建一个目录。
    pub fn mkdir(&mut self, path: impl Into<String>) -> &mut Self {
        self.mkdirs.insert(normalize(path.into()));
        self
    }

    /// 给路径打元数据补丁（文件/目录/符号链接均可）。
    pub fn attr(&mut self, path: impl Into<String>, patch: AttrPatch) -> &mut Self {
        self.attrs.insert(normalize(path.into()), patch);
        self
    }

    /// 读取当前修改集合（调试/审计用）。
    pub fn summary(&self) -> (usize, usize, usize, usize) {
        (self.puts.len(), self.deletes.len(), self.mkdirs.len(), self.attrs.len())
    }

    /// 应用到节点树。
    fn apply(&self, nodes: &mut Vec<Node>, total_size: u64) -> Result<()> {
        let _ = total_size; // 预留：后续可做容量检查

        // 1) 删除：精确路径 + 子树
        nodes.retain(|n| {
            let p = n.entry.path.as_str();
            !self.deletes.iter().any(|d| p == d || p.starts_with(&format!("{d}/")))
        });

        // 2) 确保 put/mkdir 涉及的父目录存在（自动生成，mode 默认 0755）
        let mut need_dirs: BTreeSet<String> = self.mkdirs.clone();
        for p in self.puts.keys() {
            need_dirs.extend(ancestors(p));
        }
        for dir in need_dirs {
            if dir.is_empty() {
                continue;
            }
            if !nodes.iter().any(|n| n.entry.path == dir) {
                nodes.push(Node::dir(dir));
            }
        }

        // 3) 替换已有文件 / 追加新文件
        for (path, data) in &self.puts {
            if let Some(n) = nodes.iter_mut().find(|n| n.entry.path == *path) {
                if n.entry.kind != EntryKind::File {
                    return Err(Error::msg(format!("overlay.put 目标不是普通文件: {path}")));
                }
                n.entry.size = data.len() as u64;
                n.content = Content::Inline(data.clone());
            } else {
                let mut n = Node::file(path.clone(), data.clone());
                n.entry.uid = 0;
                n.entry.gid = 0;
                nodes.push(n);
            }
        }

        // 4) 元数据补丁
        for (path, patch) in &self.attrs {
            let n = nodes
                .iter_mut()
                .find(|n| n.entry.path == *path)
                .ok_or_else(|| Error::msg(format!("overlay.attr 目标不存在: {path}")))?;
            if let Some(m) = patch.mode {
                n.entry.mode = m;
            }
            if let Some(u) = patch.uid {
                n.entry.uid = u;
            }
            if let Some(g) = patch.gid {
                n.entry.gid = g;
            }
            if let Some(sel) = &patch.selinux {
                n.entry.xattrs.insert("security.selinux".into(), sel.clone());
            }
        }

        Ok(())
    }
}

/// 去掉前导 `/`、规整重复 `/` 与结尾 `/`。根目录返回空串。
fn normalize(p: String) -> String {
    let p = p.trim_matches('/');
    let mut out = String::with_capacity(p.len());
    let mut last_slash = false;
    for c in p.chars() {
        if c == '/' {
            if !last_slash {
                out.push('/');
            }
            last_slash = true;
        } else {
            out.push(c);
            last_slash = false;
        }
    }
    out
}

/// 返回路径的所有祖先目录（不含自身、不含空串）。
fn ancestors(path: &str) -> impl Iterator<Item = String> + '_ {
    let mut parts: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    let mut idx = parts.len();
    std::iter::from_fn(move || {
        if idx <= 1 {
            return None;
        }
        idx -= 1;
        parts.truncate(idx);
        Some(parts.join("/"))
    })
}

/// 按类型构造只读 reader 执行闭包（方法级借用，闭包返回后即释放）。
fn with_reader<T>(
    kind: FsKind,
    io: &mut dyn RandomRead,
    f: impl FnOnce(&mut dyn FsReader) -> Result<T>,
) -> Result<T> {
    match kind {
        FsKind::Ext4 => f(&mut crate::fs::ext4::Ext4Reader::open(io)?),
        FsKind::Erofs => f(&mut crate::fs::erofs::ErofsReader::open(io)?),
        FsKind::F2fs => f(&mut crate::fs::f2fs::F2fsReader::open(io)?),
        FsKind::Sparse => Err(Error::msg("sparse 是容器，先展开为线性镜像再操作 FS")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_paths() {
        assert_eq!(normalize("/system//build.prop/".into()), "system/build.prop");
        assert_eq!(normalize("/".into()), "");
    }

    #[test]
    fn overlay_put_delete_attr() {
        let mut nodes = vec![
            Node::file("system/build.prop", b"old".to_vec()),
            Node::file("system/keep", b"keep".to_vec()),
        ];
        let mut ov = Overlay::new();
        ov.put("system/build.prop", b"new".to_vec());
        ov.delete("system/keep");
        ov.mkdir("system/newdir");
        ov.attr("system/build.prop", AttrPatch { uid: Some(1000), selinux: Some(b"u:object_r:system_file:s0\0".to_vec()), ..Default::default() });

        ov.apply(&mut nodes, 0).unwrap();

        let prop = nodes.iter().find(|n| n.entry.path == "system/build.prop").unwrap();
        assert_eq!(prop.content, Content::Inline(b"new".to_vec()));
        assert_eq!(prop.entry.uid, 1000);
        assert!(prop.entry.xattrs.contains_key("security.selinux"));
        assert!(!nodes.iter().any(|n| n.entry.path == "system/keep"));
        assert!(nodes.iter().any(|n| n.entry.path == "system/newdir"));
    }

    #[test]
    fn overlay_auto_parent_dirs() {
        let mut nodes = Vec::new();
        let mut ov = Overlay::new();
        ov.put("a/b/c/file", b"x".to_vec());
        ov.apply(&mut nodes, 0).unwrap();
        assert!(nodes.iter().any(|n| n.entry.path == "a"));
        assert!(nodes.iter().any(|n| n.entry.path == "a/b"));
        assert!(nodes.iter().any(|n| n.entry.path == "a/b/c"));
    }

    #[test]
    fn overlay_delete_subtree() {
        let mut nodes = vec![
            Node::file("system/a", b"1".to_vec()),
            Node::file("system/sub/b", b"2".to_vec()),
            Node::file("other/c", b"3".to_vec()),
        ];
        let mut ov = Overlay::new();
        ov.delete("system");
        ov.apply(&mut nodes, 0).unwrap();
        assert_eq!(nodes.len(), 1);
        assert_eq!(nodes[0].entry.path, "other/c");
    }
}
