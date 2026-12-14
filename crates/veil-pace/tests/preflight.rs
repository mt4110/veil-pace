//! Unit tests for preflight P1..P6, install-v1.json, and procfs parsers (U target: `veil-pace --test preflight`).

use std::collections::BTreeSet;
use std::error::Error;
use std::process::Command;

use pace_core::fixtures::FIXTURE_SHA256_V1;
use pace_core::wire::WIRE_VERSION_V1;
use veil_pace::guard::{
    MIN_FREE_SPACE_BYTES, PreflightSnapshot, build_bwrap_args, evaluate_preflight_snapshot,
    is_stdio_only_fds, parse_install_v1, parse_proc_mountinfo_minimal, parse_proc_net_dev,
    parse_proc_net_ipv6_route_local_only, parse_proc_net_route_local_only, parse_proc_status,
};

fn healthy_snapshot() -> PreflightSnapshot {
    PreflightSnapshot {
        uid_gid_fixed_nonzero: Some(true),
        no_extra_groups_or_setuid: Some(true),
        install_permissions_ok: Some(true),
        binary_hashes_match: Some(true),
        extra_fds_absent: Some(true),
        inputs_valid: Some(true),
        output_ready_no_stop: Some(true),
        free_space_bytes: Some(MIN_FREE_SPACE_BYTES),
        pidfds_and_lineage_ok: Some(true),
        worker_internal_pid: Some(1),
        distinct_namespaces: Some(true),
        minimal_ro_mounts: Some(true),
        worker_fds_only_stdio: Some(true),
        net_interfaces: Some(vec!["lo".to_string()]),
        ipv4_routes_local_only: Some(true),
        ipv6_routes_local_only: Some(true),
        rtnetlink_local_only: Some(true),
        caps_empty: Some(true),
        no_new_privs: Some(true),
        seccomp_filter_active: Some(true),
        worker_probes: Some([
            "EPERM".to_string(),
            "EPERM".to_string(),
            "EPERM".to_string(),
            "EPERM".to_string(),
        ]),
        supervisor_seccomp_active: Some(true),
        fixture_sha256: Some(FIXTURE_SHA256_V1.to_string()),
        wire_version: Some(WIRE_VERSION_V1),
        prepared_matches: Some(true),
    }
}

#[test]
fn preflight_rejects_every_single_fault_and_missing_field_with_exit_3() -> Result<(), Box<dyn Error>>
{
    let base = healthy_snapshot();
    assert_eq!(
        evaluate_preflight_snapshot(&base)?,
        vec!["P1", "P2", "P3", "P4", "P5", "P6"]
    );

    let mut cases: Vec<PreflightSnapshot> = Vec::new();
    let mut s = base.clone();
    s.uid_gid_fixed_nonzero = Some(false);
    cases.push(s);
    let mut s = base.clone();
    s.uid_gid_fixed_nonzero = None;
    cases.push(s);
    let mut s = base.clone();
    s.binary_hashes_match = Some(false);
    cases.push(s);
    let mut s = base.clone();
    s.extra_fds_absent = Some(false);
    cases.push(s);
    let mut s = base.clone();
    s.free_space_bytes = Some(MIN_FREE_SPACE_BYTES - 1);
    cases.push(s);
    let mut s = base.clone();
    s.free_space_bytes = None;
    cases.push(s);
    let mut s = base.clone();
    s.worker_internal_pid = Some(2);
    cases.push(s);
    let mut s = base.clone();
    s.distinct_namespaces = Some(false);
    cases.push(s);
    let mut s = base.clone();
    s.minimal_ro_mounts = Some(false);
    cases.push(s);
    let mut s = base.clone();
    s.worker_fds_only_stdio = Some(false);
    cases.push(s);
    let mut s = base.clone();
    s.net_interfaces = Some(vec!["lo".into(), "eth0".into()]);
    cases.push(s);
    let mut s = base.clone();
    s.net_interfaces = None;
    cases.push(s);
    let mut s = base.clone();
    s.ipv4_routes_local_only = Some(false);
    cases.push(s);
    let mut s = base.clone();
    s.ipv6_routes_local_only = Some(false);
    cases.push(s);
    let mut s = base.clone();
    s.rtnetlink_local_only = Some(false);
    cases.push(s);
    let mut s = base.clone();
    s.caps_empty = Some(false);
    cases.push(s);
    let mut s = base.clone();
    s.no_new_privs = Some(false);
    cases.push(s);
    let mut s = base.clone();
    s.seccomp_filter_active = Some(false);
    cases.push(s);
    let mut s = base.clone();
    s.worker_probes = Some(["EPERM".into(), "OK".into(), "EPERM".into(), "EPERM".into()]);
    cases.push(s);
    let mut s = base.clone();
    s.worker_probes = Some([
        "EPERM".into(),
        "EPERM".into(),
        "ERRNO_13".into(),
        "EPERM".into(),
    ]);
    cases.push(s);
    let mut s = base.clone();
    s.supervisor_seccomp_active = Some(false);
    cases.push(s);
    let mut s = base.clone();
    s.fixture_sha256 = Some("0".repeat(64));
    cases.push(s);
    let mut s = base.clone();
    s.wire_version = Some(255);
    cases.push(s);
    let mut s = base.clone();
    s.prepared_matches = Some(false);
    cases.push(s);

    for bad in cases {
        let Err(err) = evaluate_preflight_snapshot(&bad) else {
            return Err("expected preflight failure".into());
        };
        assert_eq!(err.exit_code, 3);
        assert!(err.check.is_some());
    }
    Ok(())
}

#[test]
fn procfs_parsers_and_bwrap_args_enforce_isolation_contract() -> Result<(), Box<dyn Error>> {
    let status = "Name:\tworker\nPPid:\t100\nNSpid:\t101\t1\nNoNewPrivs:\t1\nSeccomp:\t2\nCapInh:\t0000000000000000\nCapPrm:\t0000000000000000\nCapEff:\t0000000000000000\nCapAmb:\t0000000000000000\n";
    let parsed = parse_proc_status(status)?;
    assert_eq!(parsed.ppid, 100);
    assert_eq!(parsed.ns_pid_inner, 1);
    assert!(parsed.no_new_privs);
    assert!(parsed.seccomp_filter);
    assert!(parsed.caps_empty);

    assert_eq!(
        parse_proc_net_dev("Inter-|\n face |\n    lo: 0 0 0 0 0 0 0 0\n")?,
        vec!["lo"]
    );
    assert_eq!(
        parse_proc_net_dev("Inter-|\n face |\n    lo: 0\n  eth0: 0\n")?,
        vec!["lo", "eth0"]
    );

    // Default IPv4 route via eth0 gateway rejected
    let bad_v4 = "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\neth0\t00000000\t0102000A\t0003\t0\t0\t0\t00000000\t0\t0\t0\n";
    assert!(!parse_proc_net_route_local_only(bad_v4)?);

    // IPv4 reject route allowed
    let reject_v4 = "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\nlo\t00000000\t00000000\t0201\t0\t0\t0\t00000000\t0\t0\t0\n";
    assert!(parse_proc_net_route_local_only(reject_v4)?);

    // IPv6 ::1 on lo allowed, ::/0 gateway rejected
    let ok_v6 = "00000000000000000000000000000001 80 00000000000000000000000000000000 00 00000000000000000000000000000000 00000100 00000001 00000000 00000001 lo\n";
    assert!(parse_proc_net_ipv6_route_local_only(ok_v6)?);
    let bad_v6 = "00000000000000000000000000000000 00 00000000000000000000000000000000 00 fe800000000000000000000000000001 00000064 00000000 00000000 00000003 eth0\n";
    assert!(!parse_proc_net_ipv6_route_local_only(bad_v6)?);

    // Mountinfo: minimal ro tmpfs `/` ok; `/proc` or `rw` rejected
    let ok_mnt = "10 1 0:50 / / ro,nosuid,nodev - tmpfs tmpfs ro\n";
    assert!(parse_proc_mountinfo_minimal(ok_mnt)?);
    let bad_mnt = "10 1 0:50 / / ro - tmpfs tmpfs ro\n11 10 0:4 / /proc ro - proc proc ro\n";
    assert!(!parse_proc_mountinfo_minimal(bad_mnt)?);

    let fds: BTreeSet<i32> = [0, 1, 2].into_iter().collect();
    assert!(is_stdio_only_fds(&fds));
    let extra_fds: BTreeSet<i32> = [0, 1, 2, 4].into_iter().collect();
    assert!(!is_stdio_only_fds(&extra_fds));

    let args = build_bwrap_args(5, 6);
    assert!(args.contains(&"--unshare-net".to_string()));
    assert!(args.contains(&"--disable-userns".to_string()));
    assert!(args.contains(&"--cap-drop".to_string()));
    assert!(args.contains(&"--clearenv".to_string()));
    assert!(args.contains(&"--remount-ro".to_string()));
    assert!(args.contains(&"--as-pid-1".to_string()));

    // install-v1.json validation: uid=0 and overlapping roots rejected
    let bad_uid = format!(
        "{{\"v\":1,\"uid\":0,\"gid\":1000,\"input_root\":\"/opt/in\",\"output_root\":\"/opt/out\",\"cli_sha256\":\"{}\",\"lock_sha256\":\"{}\",\"launcher\":\"/usr/bin/bwrap\",\"launcher_sha256\":\"{}\",\"worker\":\"/opt/worker\",\"worker_sha256\":\"{}\"}}",
        "a".repeat(64),
        "b".repeat(64),
        "c".repeat(64),
        "d".repeat(64)
    );
    assert!(parse_install_v1(bad_uid.as_bytes()).is_err());

    let overlap = format!(
        "{{\"v\":1,\"uid\":1000,\"gid\":1000,\"input_root\":\"/opt/lab\",\"output_root\":\"/opt/lab/out\",\"cli_sha256\":\"{}\",\"lock_sha256\":\"{}\",\"launcher\":\"/usr/bin/bwrap\",\"launcher_sha256\":\"{}\",\"worker\":\"/opt/worker\",\"worker_sha256\":\"{}\"}}",
        "a".repeat(64),
        "b".repeat(64),
        "c".repeat(64),
        "d".repeat(64)
    );
    assert!(parse_install_v1(overlap.as_bytes()).is_err());

    // CLI plan rejects overnight.toml with default lab.toml (H=60000) with exit code 2
    let bin = env!("CARGO_BIN_EXE_veil-pace");
    let manifest_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let repo_root = manifest_dir
        .parent()
        .and_then(|p| p.parent())
        .ok_or("missing repo root")?;
    let plan_out = Command::new(bin)
        .current_dir(repo_root)
        .args([
            "plan",
            "examples/overnight.toml",
            "--profile",
            "human",
            "--seed",
            "7",
        ])
        .output()?;
    assert_eq!(plan_out.status.code(), Some(2));
    Ok(())
}
