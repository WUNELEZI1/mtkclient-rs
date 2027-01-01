//! Compute kernels backing the emulated firmware.
//!
//! The virtual device is a protocol state machine; the kernels here model the
//! "compute" real MTK firmware performs on flash contents (block checksums,
//! pattern verification). They run on the host CPU by default (multi-threaded,
//! std only) and can be offloaded to the local GPU through the optional `gpu`
//! feature (wgpu compute pipeline). Every GPU entry point falls back to CPU.

/// Backend actually used for a kernel invocation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Backend {
    Cpu,
    Gpu,
}

/// Which backend the caller prefers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Accel {
    #[default]
    Cpu,
    /// Use the GPU when an adapter is available, otherwise CPU.
    Auto,
}

/// CRC-32 of one block, bitwise (no table) — identical to the table version.
pub fn crc32_block(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

/// Per-block CRC-32 over `data` split into `block_size` chunks. Blocks are
/// independent, so CPU work spreads over the host cores; order is preserved.
pub fn crc32_blocks(data: &[u8], block_size: usize, accel: Accel) -> (Vec<u32>, Backend) {
    let bs = block_size.max(1);
    let blocks: Vec<&[u8]> = data.chunks(bs).collect();
    if blocks.is_empty() {
        return (Vec::new(), Backend::Cpu);
    }
    if accel == Accel::Auto
        && let Some(v) = gpu::crc32_blocks_gpu(data, bs)
    {
        return (v, Backend::Gpu);
    }
    (crc32_blocks_cpu(&blocks), Backend::Cpu)
}

fn crc32_blocks_cpu(blocks: &[&[u8]]) -> Vec<u32> {
    let threads = std::thread::available_parallelism()
        .map(|n| n.get().min(8))
        .unwrap_or(1)
        .min(blocks.len());
    if threads <= 1 {
        return blocks.iter().map(|b| crc32_block(b)).collect();
    }
    let chunk = blocks.len().div_ceil(threads);
    let mut out = vec![0u32; blocks.len()];
    std::thread::scope(|s| {
        let mut handles = Vec::new();
        for (i, part) in blocks.chunks(chunk).enumerate() {
            let base = i * chunk;
            handles.push(s.spawn(move || {
                (
                    base,
                    part.iter().map(|b| crc32_block(b)).collect::<Vec<u32>>(),
                )
            }));
        }
        for h in handles {
            let (base, vals) = h.join().expect("crc worker panicked");
            out[base..base + vals.len()].copy_from_slice(&vals);
        }
    });
    out
}

/// Whether the GPU path is compiled in and an adapter is usable.
pub fn gpu_available() -> bool {
    gpu::available()
}

/// Human-readable description of the active backend (diagnostics/tests).
pub fn describe(accel: Accel) -> &'static str {
    match accel {
        Accel::Cpu => "cpu",
        Accel::Auto if gpu::available() => "gpu(auto)",
        Accel::Auto => "cpu(auto-fallback)",
    }
}

#[cfg(not(feature = "gpu"))]
mod gpu {
    pub fn crc32_blocks_gpu(_data: &[u8], _bs: usize) -> Option<Vec<u32>> {
        None
    }
    pub fn available() -> bool {
        false
    }
}

#[cfg(feature = "gpu")]
mod gpu {
    //! wgpu compute path: one invocation computes the CRC-32 of every block.

    use std::sync::OnceLock;
    use std::sync::mpsc;

    const WGSL: &str = r#"
struct Params { block_size: u32, block_count: u32 }
@group(0) @binding(0) var<uniform> params: Params;
@group(0) @binding(1) var<storage, read> data: array<u32>;
@group(0) @binding(2) var<storage, read_write> out: array<u32>;

@compute @workgroup_size(64)
fn main(@builtin(global_invocation_id) gid: vec3<u32>) {
    let block = gid.x;
    if (block >= params.block_count) { return; }
    var crc: u32 = 0xFFFFFFFFu;
    var i: u32 = 0u;
    let total: u32 = arrayLength(&data) * 4u;
    loop {
        if (i >= params.block_size) { break; }
        let pos = block * params.block_size + i;
        if (pos >= total) { break; }
        let w = data[pos / 4u];
        let byte = (w >> ((pos % 4u) * 8u)) & 0xFFu;
        crc = crc ^ byte;
        for (var k: u32 = 0u; k < 8u; k = k + 1u) {
            let mask = 0u - (crc & 1u);
            crc = (crc >> 1u) ^ (0xEDB88320u & mask);
        }
        i = i + 1u;
    }
    out[block] = ~crc;
}
"#;

    struct Gpu {
        device: wgpu::Device,
        queue: wgpu::Queue,
        pipeline: wgpu::ComputePipeline,
        layout: wgpu::BindGroupLayout,
    }

    static GPU: OnceLock<Option<Gpu>> = OnceLock::new();

    fn init() -> Option<&'static Gpu> {
        GPU.get_or_init(|| {
            let instance =
                wgpu::Instance::new(wgpu::InstanceDescriptor::new_without_display_handle());
            let adapter = pollster::block_on(instance.request_adapter(&Default::default())).ok()?;
            let (device, queue) =
                pollster::block_on(adapter.request_device(&Default::default())).ok()?;
            let module = device.create_shader_module(wgpu::ShaderModuleDescriptor {
                label: Some("crc32"),
                source: wgpu::ShaderSource::Wgsl(WGSL.into()),
            });
            let layout = device.create_bind_group_layout(&wgpu::BindGroupLayoutDescriptor {
                label: Some("crc32-layout"),
                entries: &[
                    wgpu::BindGroupLayoutEntry {
                        binding: 0,
                        visibility: wgpu::ShaderStages::COMPUTE,
                        ty: wgpu::BindingType::Buffer {
                            ty: wgpu::BufferBindingType::Uniform,
                            has_dynamic_offset: false,
                            min_binding_size: None,
                        },
                        count: None,
                    },
                    wgpu::BindGroupLayoutEntry {
                        binding: 1,
                        visibility: wgpu::ShaderStages::COMPUTE,
                        ty: wgpu::BindingType::Buffer {
                            ty: wgpu::BufferBindingType::Storage { read_only: true },
                            has_dynamic_offset: false,
                            min_binding_size: None,
                        },
                        count: None,
                    },
                    wgpu::BindGroupLayoutEntry {
                        binding: 2,
                        visibility: wgpu::ShaderStages::COMPUTE,
                        ty: wgpu::BindingType::Buffer {
                            ty: wgpu::BufferBindingType::Storage { read_only: false },
                            has_dynamic_offset: false,
                            min_binding_size: None,
                        },
                        count: None,
                    },
                ],
            });
            let pipeline_layout = device.create_pipeline_layout(&wgpu::PipelineLayoutDescriptor {
                label: Some("crc32-pipeline-layout"),
                bind_group_layouts: &[Some(&layout)],
                immediate_size: 0,
            });
            let pipeline = device.create_compute_pipeline(&wgpu::ComputePipelineDescriptor {
                label: Some("crc32-pipeline"),
                layout: Some(&pipeline_layout),
                module: &module,
                entry_point: Some("main"),
                compilation_options: Default::default(),
                cache: None,
            });
            Some(Gpu {
                device,
                queue,
                pipeline,
                layout,
            })
        })
        .as_ref()
    }

    pub fn available() -> bool {
        init().is_some()
    }

    pub fn crc32_blocks_gpu(data: &[u8], bs: usize) -> Option<Vec<u32>> {
        let g = init()?;
        let blocks = data.len().div_ceil(bs);
        if blocks == 0 {
            return Some(Vec::new());
        }
        let mut padded = data.to_vec();
        while !padded.len().is_multiple_of(4) {
            padded.push(0);
        }
        let data_buf = g.device.create_buffer(&wgpu::BufferDescriptor {
            label: Some("crc32-in"),
            size: padded.len() as u64,
            usage: wgpu::BufferUsages::STORAGE | wgpu::BufferUsages::COPY_DST,
            mapped_at_creation: false,
        });
        g.queue.write_buffer(&data_buf, 0, &padded);
        let params: [u32; 2] = [bs as u32, blocks as u32];
        let mut raw = Vec::with_capacity(16);
        for v in params {
            raw.extend_from_slice(&v.to_le_bytes());
        }
        raw.extend_from_slice(&[0u8; 8]);
        let params_buf = g.device.create_buffer(&wgpu::BufferDescriptor {
            label: Some("crc32-params"),
            size: 16,
            usage: wgpu::BufferUsages::UNIFORM | wgpu::BufferUsages::COPY_DST,
            mapped_at_creation: false,
        });
        g.queue.write_buffer(&params_buf, 0, &raw);
        let out_buf = g.device.create_buffer(&wgpu::BufferDescriptor {
            label: Some("crc32-out"),
            size: (blocks * 4) as u64,
            usage: wgpu::BufferUsages::STORAGE
                | wgpu::BufferUsages::COPY_SRC
                | wgpu::BufferUsages::MAP_READ,
            mapped_at_creation: false,
        });
        let bind = g.device.create_bind_group(&wgpu::BindGroupDescriptor {
            label: Some("crc32-bind"),
            layout: &g.layout,
            entries: &[
                wgpu::BindGroupEntry {
                    binding: 0,
                    resource: params_buf.as_entire_binding(),
                },
                wgpu::BindGroupEntry {
                    binding: 1,
                    resource: data_buf.as_entire_binding(),
                },
                wgpu::BindGroupEntry {
                    binding: 2,
                    resource: out_buf.as_entire_binding(),
                },
            ],
        });
        let mut enc = g
            .device
            .create_command_encoder(&wgpu::CommandEncoderDescriptor {
                label: Some("crc32-enc"),
            });
        {
            let mut pass = enc.begin_compute_pass(&wgpu::ComputePassDescriptor {
                label: Some("crc32-pass"),
                timestamp_writes: None,
            });
            pass.set_pipeline(&g.pipeline);
            pass.set_bind_group(0, &bind, &[]);
            pass.dispatch_workgroups((blocks as u32).div_ceil(64), 1, 1);
        }
        g.queue.submit(Some(enc.finish()));
        let slice = out_buf.slice(..);
        let (tx, rx) = mpsc::channel();
        slice.map_async(wgpu::MapMode::Read, move |r| {
            let _ = tx.send(r);
        });
        let _ = g.device.poll(wgpu::PollType::wait_indefinitely());
        rx.recv().ok()?.ok()?;
        let view = slice.get_mapped_range();
        let mut out = Vec::with_capacity(blocks);
        for i in 0..blocks {
            let b = &view[i * 4..i * 4 + 4];
            out.push(u32::from_le_bytes([b[0], b[1], b[2], b[3]]));
        }
        drop(view);
        out_buf.unmap();
        Some(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn block_crc_matches_table_crc_and_runs_in_parallel() {
        let data: Vec<u8> = (0..100_000u32).map(|i| (i * 7 % 251) as u8).collect();
        let (vals, backend) = crc32_blocks(&data, 4096, Accel::Cpu);
        assert_eq!(backend, Backend::Cpu);
        assert_eq!(vals.len(), data.len().div_ceil(4096));
        for (i, chunk) in data.chunks(4096).enumerate() {
            assert_eq!(vals[i], crate::util::crc32(chunk), "block {i}");
        }
    }

    #[test]
    fn single_byte_and_empty_inputs_are_handled() {
        assert_eq!(crc32_block(&[]), crate::util::crc32(&[]));
        assert_eq!(crc32_block(&[0xAB]), crate::util::crc32(&[0xAB]));
        let (vals, _) = crc32_blocks(&[], 512, Accel::Auto);
        assert!(vals.is_empty());
    }

    #[test]
    fn describe_reports_backend() {
        assert_eq!(describe(Accel::Cpu), "cpu");
        let s = describe(Accel::Auto);
        assert!(s.starts_with("cpu") || s.starts_with("gpu"), "{s}");
    }
    #[test]
    fn auto_backend_matches_cpu_or_falls_back() {
        let data: Vec<u8> = (0..64_000u32).map(|i| (i * 13 % 251) as u8).collect();
        let (cpu, _) = crc32_blocks(&data, 2048, Accel::Cpu);
        let (auto, backend) = crc32_blocks(&data, 2048, Accel::Auto);
        assert_eq!(cpu, auto, "backend {backend:?} diverged from CPU result");
    }
}
