//! Unit & contract tests for `veil-pace` (U target: `veil-pace --test contracts`).

use std::error::Error;
use std::process::Command;

use pace_core::clock::{TruthAction, build_run_plan};
use pace_core::compare::compare_single_pair;
use pace_core::evidence::{
    AuditV1, BuildInfoV1, CollectionState, OrderEntry, OrderKind, TimingInfoV1,
    compute_order_sha256,
};
use pace_core::fixtures::FIXTURE_SHA256_V1;
use pace_core::matching::canonical_jsonl_and_hash;
use pace_core::rules::{Observation, SensorEngine};
use pace_core::schema::{
    Profile, canonical_json_line, parse_lab_toml, parse_scenario_toml, parse_sensors_toml,
    sha256_hex,
};
use veil_pace::report::verify_and_compare_from_backend;
use veil_pace::storage::{
    MockStorage, commit_artifacts, prepare_artifacts_for_commit, verify_run_from_backend,
};

fn build_mock_run(
    profile: Profile,
    seed: u32,
) -> Result<veil_pace::storage::PreparedArtifacts, Box<dyn Error>> {
    let scenario = parse_scenario_toml(include_bytes!("../../../examples/boundary.toml"))?;
    let lab = parse_lab_toml(include_bytes!("../../../examples/lab.toml"))?;
    let sensors = parse_sensors_toml(include_bytes!("../../../examples/sensors.toml"))?;
    let plan = build_run_plan(&scenario, &lab, profile, seed)?;

    let mut engine = SensorEngine::new(&sensors)?;
    let mut alerts = Vec::new();
    let mut order = Vec::new();
    let mut i = 0usize;
    while i < plan.truth.len() {
        let t = plan.truth[i].t_ms;
        for al in engine.pop_due_alerts(t.saturating_sub(1))? {
            order.push(OrderEntry {
                id: al.aid,
                kind: OrderKind::Alert,
            });
            alerts.push(al);
        }
        while i < plan.truth.len() && plan.truth[i].t_ms == t {
            let row = &plan.truth[i];
            engine.on_observation(&Observation {
                eid: row.eid,
                t_ms: row.t_ms,
                kind: row.kind,
                target: row.target,
                slot: row.slot,
                result: row.result,
            })?;
            order.push(OrderEntry {
                id: row.eid,
                kind: OrderKind::Event,
            });
            i += 1;
        }
        for al in engine.pop_due_alerts(t)? {
            order.push(OrderEntry {
                id: al.aid,
                kind: OrderKind::Alert,
            });
            alerts.push(al);
        }
    }
    while let Some(next_t) = engine.next_alert_ms() {
        for al in engine.pop_due_alerts(next_t)? {
            order.push(OrderEntry {
                id: al.aid,
                kind: OrderKind::Alert,
            });
            alerts.push(al);
        }
    }
    let deliveries = engine.finish()?;
    let order_sha256 = compute_order_sha256(&order)?;
    let mut count = None;
    let mut sample_ids = Vec::new();
    let mut receipt = None;
    for row in &plan.truth {
        match row.action {
            TruthAction::CountRows => count = Some(4),
            TruthAction::SampleRows => sample_ids = vec![1, 2],
            TruthAction::Deliver => receipt = Some(2),
            _ => {}
        }
    }
    let input = pace_core::schema::NormalizedInput {
        lab,
        scenario,
        sensors,
    };
    let artifacts = prepare_artifacts_for_commit(
        &input,
        profile,
        seed,
        &plan.truth,
        &alerts,
        &order,
        AuditV1 {
            order_sha256,
            deliveries,
            collection: CollectionState {
                count,
                sample_ids,
                receipt,
            },
        },
        BuildInfoV1 {
            version: "0.1.0".to_string(),
            arch: "aarch64".to_string(),
            cli_sha256: "a".repeat(64),
            worker_sha256: "b".repeat(64),
            launcher_sha256: "c".repeat(64),
            lock_sha256: "d".repeat(64),
        },
        vec!["P1", "P2", "P3", "P4", "P5", "P6"],
        TimingInfoV1 {
            started_utc: "2026-12-14T00:00:00Z".to_string(),
            ended_utc: "2026-12-14T00:00:01Z".to_string(),
            elapsed_ms: 42,
        },
    )?;
    Ok(artifacts)
}

#[test]
fn commit_verify_compare_and_sync_fault_injections() -> Result<(), Box<dyn Error>> {
    let slow_art = build_mock_run(Profile::Human, 7)?;
    let fast_art = build_mock_run(Profile::AiBurst, 7)?;

    let mut storage = MockStorage::default();
    commit_artifacts(&mut storage, "slow-7", &slow_art)?;
    commit_artifacts(&mut storage, "fast-7", &fast_art)?;

    let slow_v = verify_run_from_backend(&storage, "slow-7")?;
    let fast_v = verify_run_from_backend(&storage, "fast-7")?;
    let pair = compare_single_pair(&slow_v, &fast_v)?;
    assert_eq!(pair.coverage, [[1, 2], [2, 2]]);

    let (comp, md) =
        verify_and_compare_from_backend(&storage, &["slow-7".into()], &["fast-7".into()])?;
    assert_eq!(comp.pairs.len(), 1);
    assert!(md.contains("5,817 ms → 216 ms"));

    // Parent sync failure => exit 5 and NO COMPLETE marker!
    let mut fail_parent = MockStorage {
        fail_parent_fsync: true,
        ..Default::default()
    };
    let Err(err) = commit_artifacts(&mut fail_parent, "parent-fail", &slow_art) else {
        return Err("expected parent fsync failure".into());
    };
    assert_eq!(err.exit_code, 5);
    assert!(!fail_parent.files["parent-fail"].contains_key("COMPLETE"));

    // Post-commit sync failure => exit 5 durability_unknown AND COMPLETE preserved!
    let mut fail_post = MockStorage {
        fail_post_commit_fsync: true,
        ..Default::default()
    };
    let Err(err2) = commit_artifacts(&mut fail_post, "post-fail", &slow_art) else {
        return Err("expected post-commit sync failure".into());
    };
    assert_eq!(err2.exit_code, 5);
    assert_eq!(err2.reason, "durability_unknown");
    assert!(fail_post.files["post-fail"].contains_key("COMPLETE"));
    assert!(verify_run_from_backend(&fail_post, "post-fail").is_ok());

    // Tampered copy: drop last alert in fast-7 AND recompute alerts_sha256, counts, order_sha256, manifest, COMPLETE!
    let mut tampered = MockStorage::default();
    commit_artifacts(&mut tampered, "tampered-7", &fast_art)?;
    let orig = verify_run_from_backend(&tampered, "tampered-7")?;
    let mut shorter_alerts = orig.alerts.clone();
    shorter_alerts.pop();
    let (al_str, al_sha) = canonical_jsonl_and_hash(&shorter_alerts)?;
    let mut m = orig.manifest.clone();
    m.counts.alerts -= 1;
    m.logs.alerts_sha256 = al_sha;
    let mut order_entries = Vec::new();
    let mut ti = 0usize;
    let mut ai = 0usize;
    while ti < orig.truth.len() || ai < shorter_alerts.len() {
        let take_ev = match (orig.truth.get(ti), shorter_alerts.get(ai)) {
            (Some(t), Some(a)) => t.t_ms <= a.t_ms,
            (Some(_), None) => true,
            (None, Some(_)) => false,
            (None, None) => break,
        };
        if take_ev {
            order_entries.push(OrderEntry {
                id: orig.truth[ti].eid,
                kind: OrderKind::Event,
            });
            ti += 1;
        } else {
            order_entries.push(OrderEntry {
                id: shorter_alerts[ai].aid,
                kind: OrderKind::Alert,
            });
            ai += 1;
        }
    }
    m.audit.order_sha256 = compute_order_sha256(&order_entries)?;
    let m_str = canonical_json_line(&m)?;
    let complete_str = format!("{}\n", sha256_hex(m_str.as_bytes()));
    let dir_map = tampered.files.get_mut("tampered-7").ok_or("missing dir")?;
    dir_map.insert("alerts.jsonl".into(), al_str.into_bytes());
    dir_map.insert("manifest.json".into(), m_str.into_bytes());
    dir_map.insert("COMPLETE".into(), complete_str.into_bytes());
    let Err(ver_err) = verify_run_from_backend(&tampered, "tampered-7") else {
        return Err("expected tampered copy rejection".into());
    };
    assert_eq!(ver_err.exit_code, 6);

    // Unknown manifest version rejected (v: 255)
    let mut bad_v = MockStorage::default();
    commit_artifacts(&mut bad_v, "bad-v", &slow_art)?;
    let mut bad_m = orig.manifest;
    bad_m.versions.wire = 255;
    let bad_m_str = canonical_json_line(&bad_m)?;
    let bad_complete = format!("{}\n", sha256_hex(bad_m_str.as_bytes()));
    let bdir = bad_v.files.get_mut("bad-v").ok_or("missing dir")?;
    bdir.insert("manifest.json".into(), bad_m_str.into_bytes());
    bdir.insert("COMPLETE".into(), bad_complete.into_bytes());
    assert!(verify_run_from_backend(&bad_v, "bad-v").is_err());

    let _ = FIXTURE_SHA256_V1;
    Ok(())
}

#[test]
fn verifier_rejects_incorrect_manifest_count_breakdowns() -> Result<(), Box<dyn Error>> {
    let artifacts = build_mock_run(Profile::AiBurst, 7)?;
    for (name, oversized) in [("wrong-breakdown", false), ("oversized-count", true)] {
        let mut storage = MockStorage::default();
        commit_artifacts(&mut storage, name, &artifacts)?;
        let mut manifest = verify_run_from_backend(&storage, name)?.manifest;
        if oversized {
            manifest.counts.fg = u32::MAX;
            manifest.counts.bg = 1;
        } else {
            manifest.counts.fg += 1;
            manifest.counts.bg -= 1;
        }
        let payload = canonical_json_line(&manifest)?;
        let marker = format!("{}\n", sha256_hex(payload.as_bytes()));
        let files = storage.files.get_mut(name).ok_or("missing run")?;
        files.insert("manifest.json".into(), payload.into_bytes());
        files.insert("COMPLETE".into(), marker.into_bytes());
        let Err(error) = verify_run_from_backend(&storage, name) else {
            return Err("incorrect count breakdown was accepted".into());
        };
        assert_eq!(
            (error.exit_code, error.reason),
            (6, "manifest_counts_mismatch")
        );
    }
    Ok(())
}

#[test]
fn cli_input_errors_emit_only_to_stderr_without_echoing_raw_strings() -> Result<(), Box<dyn Error>>
{
    let bin = env!("CARGO_BIN_EXE_veil-pace");
    let tmp = tempfile::tempdir()?;
    let secret_marker = "SECRET_MARKER_SHOULD_NOT_ECHO_XYZ";
    let bad_toml = tmp.path().join("bad.toml");
    std::fs::write(
        &bad_toml,
        format!("schema_version = 1\nactions = [\"{secret_marker}\"]\n"),
    )?;

    let out = Command::new(bin)
        .current_dir(tmp.path())
        .args(["lint", "bad.toml"])
        .args(["--format", "json"])
        .output()?;
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!stderr.contains(secret_marker));
    let diag: serde_json::Value = serde_json::from_str(stderr.trim())?;
    assert_eq!(diag["v"], 1);
    assert_eq!(diag["code"], 2);

    // Verify `plan` accepts snake_case profile names `human`, `ai_burst`, `ai_sustained`
    let manifest_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let repo_root = manifest_dir
        .parent()
        .and_then(|p| p.parent())
        .ok_or("missing repo root")?;
    for (scen, lab, prof, exp_last) in [
        (
            "examples/boundary.toml",
            "examples/lab.toml",
            "human",
            11817_u64,
        ),
        (
            "examples/boundary.toml",
            "examples/lab.toml",
            "ai_burst",
            416_u64,
        ),
        (
            "examples/overnight.toml",
            "examples/day.toml",
            "ai_sustained",
            25_214_507_u64,
        ),
    ] {
        let p_out = Command::new(bin)
            .current_dir(repo_root)
            .args([
                "plan",
                scen,
                "--lab",
                lab,
                "--profile",
                prof,
                "--seed",
                "7",
                "--format",
                "json",
            ])
            .output()?;
        assert_eq!(p_out.status.code(), Some(0));
        let v: serde_json::Value = serde_json::from_slice(&p_out.stdout)?;
        assert_eq!(v["data"]["last_fg_ms"], exp_last);
    }
    Ok(())
}

#[cfg(unix)]
#[test]
fn offline_input_is_rooted_and_requires_unique_regular_files() -> Result<(), Box<dyn Error>> {
    use std::os::unix::fs::symlink;

    let bin = env!("CARGO_BIN_EXE_veil-pace");
    let tmp = tempfile::tempdir()?;
    let root = tmp.path().join("inputs");
    let nested = root.join("nested");
    std::fs::create_dir_all(&nested)?;
    let scenario = nested.join("scenario.toml");
    let outside = tmp.path().join("outside.toml");
    let fixture = include_bytes!("../../../examples/boundary.toml");
    std::fs::write(&scenario, fixture)?;
    std::fs::write(&outside, fixture)?;
    std::fs::hard_link(&outside, root.join("hardlink.toml"))?;
    symlink(&scenario, root.join("symlink.toml"))?;
    symlink(&nested, root.join("alias"))?;

    for (input, code, reason) in [
        ("nested/scenario.toml", 0, None),
        (
            "nested/../nested/scenario.toml",
            2,
            Some("invalid_input_component"),
        ),
        ("hardlink.toml", 2, Some("invalid_input_file_type")),
        ("symlink.toml", 2, Some("input_unreadable")),
        ("alias/scenario.toml", 2, Some("input_unreadable")),
        (
            scenario.to_str().ok_or("fixture path is not UTF-8")?,
            2,
            Some("absolute_input_forbidden"),
        ),
    ] {
        for command in ["lint", "plan"] {
            let mut cmd = Command::new(bin);
            cmd.current_dir(&root)
                .args([command, input, "--format", "json"]);
            if command == "plan" {
                cmd.args(["--profile", "human"]);
            }
            let result = cmd.output()?;
            assert_eq!(result.status.code(), Some(code), "{command} {input}");
            if let Some(reason) = reason {
                let diag: serde_json::Value = serde_json::from_slice(&result.stderr)?;
                assert_eq!(diag["reason"], reason, "{command} {input}");
                assert!(result.stdout.is_empty(), "{command} {input}");
            }
        }
    }
    Ok(())
}
