//! Black-box integration tests: they only use the public CLI surface.
//!
//! Test structure (see develop/STRUCTURE_TREE.md):
//! - `cli_contract`: help, version, M2 output envelope and stdout/stderr split.
//! - `simulation`: offline simulated device flows and command aliases.
//! - `telemetry`: opt-in, redaction, sealing and stub transport lifecycle.
//!
//! Unit tests live beside the code they protect; these black-box tests protect
//! the CLI contract that unit tests cannot observe (banner routing, exit codes,
//! persistent consent state, real binary composition).

#[path = "../mock_device.rs"]
mod mock_device;

mod cases;
mod cli_contract;
mod king;
mod patch;
mod remote;
mod simulation;
mod telemetry;
mod toolbox;
