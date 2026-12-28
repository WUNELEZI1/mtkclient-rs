//! Android Dynamic Partition (liblp) parser facade over `fs_toolkit::image::superimg`.

pub(crate) mod parse;
pub(crate) mod types;

pub(crate) use parse::SuperMetadata;
