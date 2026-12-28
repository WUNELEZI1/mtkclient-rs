//! GPT partition table facade over `fs_toolkit::image::gpt`.

#[derive(Debug, Clone)]
pub struct PartitionEntry {
    pub name: String,
    pub start_addr: u64,
    pub size: u64,
}

pub struct GptInfo<'a> {
    pub num_part_entries: u32,
    pub part_entry_size: u32,
    pub part_entry_start_lba: u64,
    pub header_size: u32,
    #[allow(dead_code)]
    pub header_crc32: u32,
    #[allow(dead_code)]
    pub partition_entries_crc32: u32,
    data: &'a [u8],
    pub base_offset: usize,
    entries: Vec<PartitionEntry>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GptCrcReport {
    pub stored_header_crc32: u32,
    pub calculated_header_crc32: u32,
    pub stored_partition_entries_crc32: u32,
    pub calculated_partition_entries_crc32: u32,
}

impl GptCrcReport {
    pub fn header_ok(&self) -> bool {
        self.stored_header_crc32 == self.calculated_header_crc32
    }

    pub fn partition_entries_ok(&self) -> bool {
        self.stored_partition_entries_crc32 == self.calculated_partition_entries_crc32
    }
}

impl<'a> GptInfo<'a> {
    /// Parse a GPT image through fs_toolkit (header CRC, entry table bounds, entries).
    pub fn parse(data: &'a [u8]) -> Result<Self, String> {
        let base_offset = data
            .windows(8)
            .position(|w| w == b"EFI PART")
            .ok_or_else(|| "GPT data invalid".to_string())?;
        if base_offset + 92 > data.len() {
            return Err("GPT data invalid".to_string());
        }
        let header_size =
            u32::from_le_bytes(data[base_offset + 12..base_offset + 16].try_into().unwrap());
        let header_crc32 =
            u32::from_le_bytes(data[base_offset + 16..base_offset + 20].try_into().unwrap());
        let num_part_entries =
            u32::from_le_bytes(data[base_offset + 80..base_offset + 84].try_into().unwrap());
        let part_entry_size =
            u32::from_le_bytes(data[base_offset + 84..base_offset + 88].try_into().unwrap());
        let partition_entries_crc32 =
            u32::from_le_bytes(data[base_offset + 88..base_offset + 92].try_into().unwrap());
        let part_entry_start_lba =
            u64::from_le_bytes(data[base_offset + 72..base_offset + 80].try_into().unwrap());

        let table = fs_toolkit::image::gpt::parse(data).map_err(|e| e.to_string())?;
        let sector = table.sector_size;
        let entries = table
            .entries
            .iter()
            .filter(|e| e.type_guid.iter().any(|&b| b != 0))
            .map(|e| {
                let start_addr = e.first_lba * sector;
                let size = e.sectors() * sector;
                PartitionEntry {
                    name: e.name.clone(),
                    start_addr,
                    size,
                }
            })
            .collect();

        Ok(GptInfo {
            num_part_entries,
            part_entry_size,
            part_entry_start_lba,
            header_size,
            header_crc32,
            partition_entries_crc32,
            data,
            base_offset,
            entries,
        })
    }

    pub fn crc_report(&self) -> Result<GptCrcReport, String> {
        let validation = fs_toolkit::image::gpt::verify(self.data).map_err(|e| e.to_string())?;
        Ok(GptCrcReport {
            stored_header_crc32: validation.primary_header_crc_stored,
            calculated_header_crc32: validation.primary_header_crc_calculated,
            stored_partition_entries_crc32: validation.primary_entries_crc_stored,
            calculated_partition_entries_crc32: validation.primary_entries_crc_calculated,
        })
    }

    /// Iterate over all non-empty partitions.
    pub fn iter_partitions(&self) -> impl Iterator<Item = PartitionEntry> + '_ {
        self.entries.iter().cloned()
    }

    /// Find a partition by name (case-insensitive).
    pub fn find_partition(&self, name: &str) -> Option<PartitionEntry> {
        self.entries
            .iter()
            .find(|entry| entry.name.eq_ignore_ascii_case(name))
            .cloned()
    }

    /// Get the full partition list.
    pub fn partitions(&self) -> Vec<PartitionEntry> {
        self.entries.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_minimal_gpt_with_entry(type_guid_nonzero: bool, unique_guid_nonzero: bool) -> Vec<u8> {
        let mut data = vec![0u8; 1536];
        let header = 512;
        data[header..header + 8].copy_from_slice(b"EFI PART");
        data[header + 8..header + 12].copy_from_slice(&0x0001_0000u32.to_le_bytes());
        data[header + 12..header + 16].copy_from_slice(&92u32.to_le_bytes());
        data[header + 24..header + 32].copy_from_slice(&1u64.to_le_bytes());
        data[header + 32..header + 40].copy_from_slice(&34u64.to_le_bytes());
        data[header + 72..header + 80].copy_from_slice(&2u64.to_le_bytes());
        data[header + 80..header + 84].copy_from_slice(&1u32.to_le_bytes());
        data[header + 84..header + 88].copy_from_slice(&128u32.to_le_bytes());

        let entry = 1024;
        if type_guid_nonzero {
            data[entry] = 1;
        }
        if unique_guid_nonzero {
            data[entry + 16] = 1;
        }
        data[entry + 32..entry + 40].copy_from_slice(&64u64.to_le_bytes());
        data[entry + 40..entry + 48].copy_from_slice(&127u64.to_le_bytes());
        data[entry + 56..entry + 58].copy_from_slice(&('x' as u16).to_le_bytes());

        let entries_crc = crate::util::crc32(&data[1024..1152]);
        data[header + 88..header + 92].copy_from_slice(&entries_crc.to_le_bytes());

        let mut header_bytes = data[header..header + 92].to_vec();
        header_bytes[16..20].fill(0);
        let header_crc = crate::util::crc32(&header_bytes);
        data[header + 16..header + 20].copy_from_slice(&header_crc.to_le_bytes());
        data
    }

    #[test]
    fn crc32_matches_standard_vector() {
        assert_eq!(crate::util::crc32(b"123456789"), 0xCBF4_3926);
    }

    #[test]
    fn gpt_crc_report_validates_header_and_entries() {
        let data = build_minimal_gpt_with_entry(true, true);
        let gpt = GptInfo::parse(&data).unwrap();
        let report = gpt.crc_report().unwrap();

        assert!(report.header_ok());
        assert!(report.partition_entries_ok());
    }

    #[test]
    fn partition_iteration_skips_empty_type_guid_not_empty_unique_guid() {
        let with_zero_unique = build_minimal_gpt_with_entry(true, false);
        let gpt = GptInfo::parse(&with_zero_unique).unwrap();
        assert_eq!(gpt.partitions().len(), 1);

        let with_zero_type = build_minimal_gpt_with_entry(false, true);
        let gpt = GptInfo::parse(&with_zero_type).unwrap();
        assert_eq!(gpt.partitions().len(), 0);
    }
}
