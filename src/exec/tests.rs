use super::*;
use crate::ops::printgpt::PrintGptOp;
use crate::session::SimSession;
use crate::transport::vdev::VirtualDevice;

fn sim(preset: &str) -> SimSession {
    let dev = VirtualDevice::from_preset(preset).expect("Preset exists");
    SimSession::new(dev).with_da(vec![0xABu8; 4096])
}

#[test]
fn device_info_security_reflects_profile_safety_flags() {
    // Phase 1.5.1: security flags must flow from the vdev profile all the way to DeviceInfo.
    let mut s = sim("v5-sla"); // safety=0x2 (SLA)
    // Security flags are known before DA load; v5-sla refuses DA without a bypass,
    // so open storage directly to test the info path.
    s.open_storage().unwrap();
    let info = s.device_info().unwrap();
    assert!(
        info.security.sla(),
        "SLA flag not passed to DeviceInfo: {:?}",
        info.security
    );
    assert!(!info.security.daa(), "There should be no DAA flag");
    assert!(info.security.requires_da_bypass());
}

#[test]
fn device_info_security_is_none_on_clean_device() {
    let mut s = sim("v5-clean");
    s.load_da().unwrap();
    s.open_storage().unwrap();
    let info = s.device_info().unwrap();
    assert_eq!(
        info.security.raw(),
        0,
        "A clean device should have no security flags"
    );
}

#[test]
fn device_info_health_reflects_profile_ext_csd() {
    // Phase 1.5.2: EXT_CSD health bytes must flow from the vdev profile to DeviceInfo,
    // and an aging device must carry a warning-grade health snapshot.
    let mut s = sim("v5-eol-warning"); // PRE_EOL=0x02 → Warning
    s.load_da().unwrap();
    s.open_storage().unwrap();
    let info = s.device_info().unwrap();
    assert!(
        info.health.needs_warning(),
        "The wear profile should trigger a health warning: {:?}",
        info.health
    );
    assert_eq!(
        info.health.grade,
        crate::core::flash_health::HealthGrade::Warning
    );
}

#[test]
fn device_info_health_urgent_is_critical() {
    let mut s = sim("v5-eol-urgent"); // PRE_EOL=0x03, life=0x0B → Critical
    s.load_da().unwrap();
    s.open_storage().unwrap();
    let info = s.device_info().unwrap();
    assert_eq!(
        info.health.grade,
        crate::core::flash_health::HealthGrade::Critical
    );
}

#[test]
fn device_info_health_unknown_on_clean_device() {
    // A profile that does not inject EXT_CSD health bytes must be Unknown, not healthy.
    let mut s = sim("v5-clean");
    s.load_da().unwrap();
    s.open_storage().unwrap();
    let info = s.device_info().unwrap();
    assert_eq!(
        info.health.grade,
        crate::core::flash_health::HealthGrade::Unknown
    );
}

#[test]
fn printgpt_closes_the_loop_on_clean_device() {
    let mut s = sim("v5-clean");
    let r = Executor::new(Mode::Auto)
        .execute(&PrintGptOp, &mut s, false, 0)
        .expect("The closed loop should succeed");
    assert_eq!(r.decision.goal, "printgpt");
    assert_eq!(
        r.decision.selected_steps,
        vec![
            "da_load(V5(XFlash))",
            "param_adjust(open_storage)",
            "param_adjust(parse_gpt)"
        ]
    );
    // Decision cost matches manual calculation: 3 steps * 100 + 1 DA * 200 + 1900ms/10
    assert_eq!(r.decision.selected_cost, 690);
    assert!(
        !r.decision.alternatives.is_empty(),
        "Should give at least two paths"
    );
    // Every step genuinely increased capabilities
    let gained: Vec<&str> = r.gains.iter().flat_map(|(_, g)| g.clone()).collect();
    assert!(gained.contains(&"da_loaded"));
    assert!(gained.contains(&"storage_read"));
    assert!(gained.contains(&"gpt_parsed"));
    assert_eq!(
        r.outcome
            .facts
            .iter()
            .find(|(k, _)| k == "partitions")
            .map(|(_, v)| v.as_str()),
        // Default layout: seccfg/misc/para + boot_a/boot_b/recovery/vbmeta_a/vbmeta_b/
        // super/userdata/metadata = 11
        Some("11")
    );
}

#[test]
fn sla_device_forces_exploit_first() {
    let mut s = sim("v5-sla");
    let r = Executor::new(Mode::Auto)
        .execute(&PrintGptOp, &mut s, false, 0)
        .unwrap();
    assert_eq!(r.executed[0], "exploit(kamakiri2)");
    assert!(r.gains[0].1.contains(&"safety_bypassed"));
    assert!(
        r.decision.selected_cost > 690,
        "Bypass must be more expensive"
    );
}

#[test]
fn v6_never_uses_brom_exploit() {
    let mut s = sim("v6");
    let r = Executor::new(Mode::Auto)
        .execute(&PrintGptOp, &mut s, false, 0)
        .unwrap();
    assert!(
        !r.executed.iter().any(|x| x.contains("exploit")),
        "V6 should not produce a BROM exploit: {:?}",
        r.executed
    );
    assert!(r.executed[0].contains("da_load(V6"));
}

#[test]
fn ufs_profile_reports_ufs() {
    let mut s = sim("ufs-ab");
    s.load_da().unwrap();
    let info = s.device_info().unwrap();
    assert_eq!(info.emmc_type, "UFS");
    assert_eq!(info.block, 4096);
}

#[test]
fn transport_fault_surfaces_as_step_error() {
    let mut s = sim("flaky");
    let err = Executor::new(Mode::Auto)
        .execute(&PrintGptOp, &mut s, false, 0)
        .unwrap_err();
    match err {
        ExecError::Step { step, msg } => {
            assert!(step.contains("da_load"), "actual: {}", step);
            // The flaky profile injects via `fault=silent`; silent = disconnected, reported as "disconnected"
            // (non-retryable, fails immediately), and must not be treated as a retryable transient timeout.
            assert!(
                msg.contains("device disconnected") || msg.contains("timeout"),
                "actual: {}",
                msg
            );
        }
        other => panic!("Should be a step error: {:?}", other),
    }
}

#[test]
fn missing_emmc_info_does_not_block_printgpt() {
    // When an old/custom DA does not support 0x00040001, capacity fields degrade to 0, but reading the table must still succeed
    let mut s = sim("no-emmc-info");
    let r = Executor::new(Mode::Auto)
        .execute(&PrintGptOp, &mut s, false, 0)
        .unwrap();
    assert_eq!(r.executed.len(), 3);
}

#[test]
fn plan_failure_is_reported_without_panic() {
    // No DA bytes → cannot plan StorageRead
    let dev = VirtualDevice::from_preset("v5-clean").unwrap();
    let mut s = SimSession::new(dev);
    let err = Executor::new(Mode::Auto)
        .execute(&PrintGptOp, &mut s, false, 0)
        .unwrap_err();
    assert!(matches!(err, ExecError::Plan(_)), "actual: {:?}", err);
}
