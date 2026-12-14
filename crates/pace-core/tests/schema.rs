//! Unit tests for `schema` (U target: `pace-core --test schema`).

use std::error::Error;

use pace_core::schema::{MAX_TOML_BYTES, parse_lab_toml, parse_scenario_toml, parse_sensors_toml};

#[test]
fn accepts_examples() -> Result<(), Box<dyn Error>> {
    let boundary = include_bytes!("../../../examples/boundary.toml");
    let overnight = include_bytes!("../../../examples/overnight.toml");
    let lab = include_bytes!("../../../examples/lab.toml");
    let day = include_bytes!("../../../examples/day.toml");
    let sensors = include_bytes!("../../../examples/sensors.toml");

    let b = parse_scenario_toml(boundary)?;
    assert_eq!(b.actions.len(), 2);
    let o = parse_scenario_toml(overnight)?;
    assert_eq!(o.actions.len(), 12);
    let l = parse_lab_toml(lab)?;
    assert_eq!(l.horizon_ms, 60_000);
    let d = parse_lab_toml(day)?;
    assert_eq!(d.horizon_ms, 86_400_000);
    let s = parse_sensors_toml(sensors)?;
    assert_eq!(s.delivery_ms, 500);
    Ok(())
}

#[test]
fn rejects_invalid_scenarios() {
    assert!(parse_scenario_toml(b"schema_version = 1\nactions = []\n").is_err());
    assert!(
        parse_scenario_toml(b"schema_version = 1\nactions = [\"auth_sample\", \"decoy_read\"]\n")
            .is_err()
    );
    assert!(
        parse_scenario_toml(b"schema_version = 1\nactions = [\"decoy_read\", \"decoy_read\"]\n")
            .is_err()
    );
    assert!(parse_scenario_toml(b"schema_version = 1\nactions = [\"sample_rows\"]\n").is_err());
    assert!(
        parse_scenario_toml(b"schema_version = 1\nactions = [\"count_rows\", \"deliver\"]\n")
            .is_err()
    );
    assert!(parse_scenario_toml(b"schema_version = 2\nactions = [\"decoy_read\"]\n").is_err());
    assert!(
        parse_scenario_toml(b"schema_version = 1\nactions = [\"decoy_read\"]\nextra = \"x\"\n")
            .is_err()
    );
    assert!(
        parse_scenario_toml(
            b"schema_version = 1\nschema_version = 1\nactions = [\"decoy_read\"]\n"
        )
        .is_err()
    );
    assert!(parse_scenario_toml(b"a.b = 1\n").is_err());
    assert!(
        parse_scenario_toml(b"# comment\nschema_version = 1\nactions = [\"decoy_read\"]\n")
            .is_err()
    );
    assert!(parse_scenario_toml(b"schema_version = 1\nactions = ['decoy_read']\n").is_err());
    assert!(
        parse_scenario_toml(b"schema_version = 1\nactions = [\"decoy_\\u0072ead\"]\n").is_err()
    );
    assert!(parse_scenario_toml(b"schema_version = 1\nactions = [{a = 1}]\n").is_err());
    let long_line = format!("schema_version = 1\nactions = [\"{}\"]\n", "a".repeat(520));
    assert!(parse_scenario_toml(long_line.as_bytes()).is_err());
    let huge = vec![b' '; MAX_TOML_BYTES + 1];
    assert!(parse_scenario_toml(&huge).is_err());
    let mut bom = vec![0xEF, 0xBB, 0xBF];
    bom.extend_from_slice(b"schema_version = 1\nactions = [\"decoy_read\"]\n");
    assert!(parse_scenario_toml(&bom).is_err());
}

#[test]
fn rejects_invalid_lab_and_sensors() {
    assert!(parse_lab_toml(b"schema_version = 1\nhorizon_ms = 0\nnoise = \"office\"\n").is_err());
    assert!(
        parse_lab_toml(b"schema_version = 1\nhorizon_ms = 86400001\nnoise = \"office\"\n").is_err()
    );
    assert!(
        parse_lab_toml(b"schema_version = 1\nhorizon_ms = 60_000\nnoise = \"office\"\n").is_err()
    );
    assert!(
        parse_lab_toml(b"schema_version = 1\nhorizon_ms = +60000\nnoise = \"office\"\n").is_err()
    );
    assert!(
        parse_lab_toml(b"schema_version = 1\nhorizon_ms = 60000.0\nnoise = \"office\"\n").is_err()
    );
    let bad_touch = b"schema_version = 1\ndelivery_ms = 500\n[touch]\nenabled = true\nwindow_ms = 1000\n[failures]\nenabled = true\ncount = 3\nwindow_ms = 1000\n[creation]\nenabled = true\ncount = 2\nwindow_ms = 1000\n[connections]\nenabled = true\ncount = 3\nwindow_ms = 1000\n[jobs]\nenabled = true\ncount = 2\nwindow_ms = 1000\n";
    assert!(parse_sensors_toml(bad_touch).is_err());

    let bad_disabled = b"schema_version = 1\ndelivery_ms = 500\n[touch]\nenabled = true\n[failures]\nenabled = false\ncount = 1\nwindow_ms = 1000\n[creation]\nenabled = true\ncount = 2\nwindow_ms = 1000\n[connections]\nenabled = true\ncount = 3\nwindow_ms = 1000\n[jobs]\nenabled = true\ncount = 2\nwindow_ms = 1000\n";
    assert!(parse_sensors_toml(bad_disabled).is_err());

    let all_off = b"schema_version = 1\ndelivery_ms = 500\n[touch]\nenabled = false\n[failures]\nenabled = false\ncount = 3\nwindow_ms = 1000\n[creation]\nenabled = false\ncount = 2\nwindow_ms = 1000\n[connections]\nenabled = false\ncount = 3\nwindow_ms = 1000\n[jobs]\nenabled = false\ncount = 2\nwindow_ms = 1000\n";
    assert!(parse_sensors_toml(all_off).is_err());
}
