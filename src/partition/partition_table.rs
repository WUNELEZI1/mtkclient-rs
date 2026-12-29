//! Scatter file generation (MTK SP Flash Tool YAML format) — delegated to
//! `fs_toolkit::image::gpt::scatter`.
//!
//! Only the chip-code → `platform:` mapping and the session lookup stay in this
//! project; the GPT walk, partition block rendering and YAML layout are produced
//! by fs_toolkit.

use log::info;

/// Map a chip hw_code to the SP Flash Tool scatter `platform:` string.
///
/// Matches both `ChipConfig.hw_code` and `ChipConfig.da_code` forms
/// (e.g. MT6768 hw_code=0x0707 and da_code=0x6768 both yield "MT6768"),
/// so either chip code resolves correctly. Unknown chips fall back to an
/// `MTxxxx` form so SPFT does not refuse to load due to a missing/invalid platform field.
fn hw_code_to_platform(hw_code: u32) -> String {
    match hw_code {
        // MT6768 / MT6769 (Helio P65/G85)
        0x6768 | 0x0707 => "MT6768".to_string(),
        // MT6771 / MT8385 / MT8183 / MT8666 (Helio P60/P70/G80)
        0x6771 | 0x0788 => "MT6771".to_string(),
        other => format!("MT{:04X}", other),
    }
}

/// Generate an SP Flash Tool scatter file (YAML) from GPT data.
///
/// Returns the `(name, start_addr, size, partition_index)` list in scatter order.
pub fn generate_scatter_from_gpt(
    gpt_data: &[u8],
    output_file: &str,
) -> Result<Vec<(String, u64, u64, u32)>, String> {
    let platform = hw_code_to_platform(
        crate::connection::session::SessionState::load()
            .map(|s| s.hw_code as u32)
            .unwrap_or(0),
    );
    let layout = fs_toolkit::image::gpt::ScatterLayout {
        platform,
        project: "mtkclient-rs".to_string(),
        ..fs_toolkit::image::gpt::ScatterLayout::default()
    };
    let file = fs_toolkit::image::gpt::scatter(gpt_data, &layout).map_err(|e| e.to_string())?;
    file.write_to(output_file)
        .map_err(|e| format!("Failed to write the scatter file: {}", e))?;
    info!("scatter file generated: {}", output_file);

    Ok(file
        .partition_info()
        .into_iter()
        .map(|(name, start, size, index)| (name, start, size, index as u32))
        .collect())
}
