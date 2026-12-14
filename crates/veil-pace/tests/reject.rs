//! Negative rejection tests for unsafe/forged inputs and wire payloads (U target: `veil-pace --test reject`).

use std::error::Error;

use pace_core::fixtures::FixtureRecordV1;
use pace_core::schema::{parse_lab_toml, parse_scenario_toml, parse_sensors_toml};
use pace_core::wire::decode_product_frame;

#[test]
fn rejects_unknown_actions_commands_urls_paths_env_plugins_and_dup_keys() {
    let payloads = [
        (
            "unknown_action",
            "schema_version = 1\nactions = [\"exec_shell\"]\n",
        ),
        (
            "cmd_inj",
            "schema_version = 1\nactions = [\"$(uname -a)\"]\n",
        ),
        (
            "url_input",
            "schema_version = 1\nactions = [\"https://example.invalid/a\"]\n",
        ),
        (
            "path_input",
            "schema_version = 1\nactions = [\"/etc/passwd\"]\n",
        ),
        (
            "env_ref",
            "schema_version = 1\nactions = [\"$HOME/.ssh/id_ed25519\"]\n",
        ),
        (
            "plugin_field",
            "schema_version = 1\nplugin = \"evil.so\"\nactions = [\"decoy_read\"]\n",
        ),
        (
            "dup_key",
            "schema_version = 1\nactions = [\"decoy_read\"]\nactions = [\"auth_sample\"]\n",
        ),
    ];

    for (_label, raw) in payloads {
        let res = parse_scenario_toml(raw.as_bytes());
        assert!(res.is_err());
        if let Err(err) = res {
            let msg = err.to_string();
            assert!(!msg.contains("exec_shell"));
            assert!(!msg.contains("uname"));
            assert!(!msg.contains("example.invalid"));
            assert!(!msg.contains("/etc/passwd"));
            assert!(!msg.contains("HOME"));
            assert!(!msg.contains("evil.so"));
        }
    }

    assert!(
        parse_lab_toml(
            b"schema_version = 1\nhorizon_ms = 60000\nnoise = \"office\"\nnoise = \"off\"\n"
        )
        .is_err()
    );
    assert!(parse_sensors_toml(b"schema_version = 1\ndelivery_ms = 500\ndelivery_ms = 0\n[touch]\nenabled = true\n[failures]\nenabled = true\ncount = 3\nwindow_ms = 1000\n[creation]\nenabled = true\ncount = 2\nwindow_ms = 1000\n[connections]\nenabled = true\ncount = 3\nwindow_ms = 1000\n[jobs]\nenabled = true\ncount = 2\nwindow_ms = 1000\n").is_err());
}

#[test]
fn rejects_product_wire_test_versions_test_rules_dup_keys_and_forged_fixture()
-> Result<(), Box<dyn Error>> {
    // Wire v=255 (T version) MUST be rejected by product decoder
    let v255 = b"{\"v\":255,\"seq\":1,\"kind\":\"close\",\"body\":{}}\n";
    assert!(decode_product_frame(v255, 1).is_err());

    // Test rule "always" in prepared frame MUST be rejected by product decoder
    let test_rule_frame = b"{\"v\":1,\"seq\":1,\"kind\":\"prepared\",\"body\":{\"fg\":4,\"bg\":4,\"plan_sha256\":\"0000000000000000000000000000000000000000000000000000000000000000\",\"fixture_sha256\":\"b70e85c30f5d4163369b0b07a8cdf5ff28ac4e41cbd41ef9042ba987c129e6b8\",\"input_sha256\":\"0000000000000000000000000000000000000000000000000000000000000000\",\"profile\":\"human\",\"seed\":7,\"enabled\":[\"always\"]}}\n";
    assert!(decode_product_frame(test_rule_frame, 1).is_err());

    // Duplicate JSON keys rejected
    let dup_json = b"{\"v\":1,\"v\":1,\"seq\":1,\"kind\":\"close\",\"body\":{}}\n";
    assert!(decode_product_frame(dup_json, 1).is_err());

    // Forged fixture record with valid tag `vp-synthetic-v1` but unknown target rejected
    let forged = "{\"tag\":\"vp-synthetic-v1\",\"target\":\"real_db\",\"kind\":\"read\",\"slot\":1,\"value\":1}";
    assert!(serde_json::from_str::<FixtureRecordV1>(forged).is_err());
    Ok(())
}
