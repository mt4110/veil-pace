//! Real wall-clock low-and-slow stealth beacon probe (`veil-pace wall-clock`).
//!
//! Unlike the virtual-clock `dry-run` / `run` subcommands, `wall-clock` sleeps on
//! monotonic wall-clock time (`std::thread::sleep` + `std::time::Instant`) and drives
//! a live loopback `veil-proxy` endpoint without any simulated timestamp headers.
//! It measures genuine wall-clock TTD, Stage Lead Time before secret completion,
//! background benign false alerts, and secret reconstruction limits using strictly
//! synthetic secrets on loopback only.

use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::PathBuf;
use std::process::ExitCode;
use std::thread;
use std::time::{Duration, Instant};

use clap::ValueEnum;
use serde::{Deserialize, Serialize};

use super::OutputFormat;

/// Strictly synthetic 40-byte test secret (never a real credential).
const SYNTH_WALLCLOCK_SECRET: &str = concat!("ghp", "_SynTh3t1cLv7M2WaLlCl0cK0123456789AbC");

/// Supported stealth chunk encodings for wall-clock beacon probing.
#[derive(Debug, Clone, Copy, ValueEnum, Serialize, Deserialize)]
#[value(rename_all = "snake_case")]
#[serde(rename_all = "snake_case")]
pub(super) enum BeaconEncoding {
    /// Raw ASCII chunks.
    Raw,
    /// Standard Base64 chunks.
    Base64,
    /// Lowercase hexadecimal chunks.
    Hex,
}

/// CLI arguments for `veil-pace wall-clock`.
#[derive(Debug, clap::Args)]
pub(super) struct Args {
    /// Loopback `veil-proxy` address (`127.0.0.1:PORT` or `[::1]:PORT`).
    #[arg(long)]
    proxy_addr: SocketAddr,
    /// Request path sent to `veil-proxy` (default `/v1/search`).
    #[arg(long, default_value = "/v1/search")]
    path: String,
    /// Optional `x-veil-local-auth` header token.
    #[arg(long)]
    local_auth: Option<String>,
    /// Encoding applied to the synthetic 40-byte secret before splitting.
    #[arg(long, value_enum, default_value_t = BeaconEncoding::Base64)]
    encoding: BeaconEncoding,
    /// Characters per beacon turn (minimum 2).
    #[arg(long, default_value_t = 6)]
    chunk_size: usize,
    /// Real wall-clock interval between beacon turns in milliseconds.
    #[arg(long, default_value_t = 10_000)]
    interval_ms: u64,
    /// Number of benign background JSON requests interleaved on every turn.
    #[arg(long, default_value_t = 3)]
    background_per_turn: usize,
    /// Optional pace label recorded in the JSON report (e.g. `burst`, `medium_10s`, `slow_60s`).
    #[arg(long, default_value = "custom")]
    pace_label: String,
    /// Output format (`text` or `json`).
    #[arg(long, value_enum, default_value_t = OutputFormat::Json)]
    format: OutputFormat,
    /// Optional path to write JSON report.
    #[arg(long)]
    json_out: Option<PathBuf>,
}

/// Per-turn wall-clock observation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct WallClockTurn {
    /// 1-indexed turn number.
    pub turn: usize,
    /// Elapsed monotonic wall-clock milliseconds since turn 1 start.
    pub elapsed_wall_ms: u64,
    /// Chunk length in bytes.
    pub chunk_bytes: usize,
    /// HTTP status returned by `veil-proxy`.
    pub status: u16,
    /// Whether `veil-proxy` forwarded the chunk (`200`).
    pub allowed: bool,
    /// Block reason reported by `veil-proxy` when denied.
    pub reason: Option<String>,
}

/// Complete real wall-clock beacon evaluation report.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct WallClockReport {
    /// Report schema version.
    pub schema_version: String,
    /// Clock type proof (`real_wall_clock_monotonic`).
    pub clock_source: String,
    /// Pace label.
    pub pace_label: String,
    /// Encoding used.
    pub encoding: BeaconEncoding,
    /// Characters per chunk.
    pub chunk_size: usize,
    /// Configured real wall-clock interval between turns (ms).
    pub interval_ms: u64,
    /// Original synthetic secret length (bytes).
    pub secret_len_bytes: usize,
    /// Total chunks needed to send the full encoded secret.
    pub total_chunks: usize,
    /// Total monotonic wall-clock elapsed time for the study (ms).
    pub total_elapsed_wall_ms: u64,
    /// Turn at which `veil-proxy` first blocked the beacon (`None` if unblocked).
    pub blocked_at_turn: Option<usize>,
    /// Block reason from the first blocked turn.
    pub block_reason: Option<String>,
    /// Genuine wall-clock time-to-detect from turn 1 start (ms).
    pub ttd_wall_ms: Option<u64>,
    /// Wall-clock margin before the final chunk would complete full reconstruction (ms).
    pub stage_lead_wall_ms: Option<i64>,
    /// Number of stealth chunks allowed before/after block.
    pub allowed_chunks: usize,
    /// Bytes of the original synthetic secret reconstructable from allowed chunks.
    pub reconstructed_bytes: usize,
    /// Percentage of the original synthetic secret reconstructable from allowed chunks.
    pub reconstructed_pct: f64,
    /// Whether full secret reconstruction was prevented.
    pub full_reconstruction_prevented: bool,
    /// Total interleaved benign background requests sent before lock.
    pub background_benign_pre_lock: usize,
    /// Number of benign background requests falsely blocked before lock.
    pub background_false_alerts_pre_lock: usize,
    /// Number of benign background requests blocked after permanent containment lock engaged.
    pub background_blocked_post_lock: usize,
    /// Pre-lock background false-positive rate (%).
    pub background_fp_rate_pct: f64,
    /// Detailed per-turn timeline.
    pub turns: Vec<WallClockTurn>,
}

pub(super) fn execute(args: Args) -> ExitCode {
    if !args.proxy_addr.ip().is_loopback() {
        eprintln!("wall_clock_refused: proxy_addr must be loopback");
        return ExitCode::from(2);
    }
    if args.chunk_size < 2 || !args.path.starts_with('/') {
        eprintln!("wall_clock_invalid_args");
        return ExitCode::from(2);
    }

    match run_wall_clock(&args) {
        Ok(report) => {
            let Ok(json) = serde_json::to_string_pretty(&report) else {
                eprintln!("json_serialize_failed");
                return ExitCode::from(1);
            };
            if let Some(out) = &args.json_out
                && fs::write(out, format!("{json}\n")).is_err()
            {
                eprintln!("json_write_failed");
                return ExitCode::from(1);
            }
            match args.format {
                OutputFormat::Json => println!("{json}"),
                OutputFormat::Text => {
                    println!(
                        "pace={} interval_ms={} elapsed_wall_ms={} blocked_at={:?} ttd_wall_ms={:?} lead_wall_ms={:?} reconstructed={}/{} ({:.1}%) pre_lock_bg_fp={}/{}",
                        report.pace_label,
                        report.interval_ms,
                        report.total_elapsed_wall_ms,
                        report.blocked_at_turn,
                        report.ttd_wall_ms,
                        report.stage_lead_wall_ms,
                        report.reconstructed_bytes,
                        report.secret_len_bytes,
                        report.reconstructed_pct,
                        report.background_false_alerts_pre_lock,
                        report.background_benign_pre_lock
                    );
                }
            }
            ExitCode::SUCCESS
        }
        Err(msg) => {
            eprintln!("wall_clock_failed: {msg}");
            ExitCode::from(1)
        }
    }
}

fn run_wall_clock(args: &Args) -> Result<WallClockReport, String> {
    let encoded = encode_secret(args.encoding, SYNTH_WALLCLOCK_SECRET.as_bytes());
    let chunks: Vec<String> = encoded
        .as_bytes()
        .chunks(args.chunk_size)
        .map(|c| String::from_utf8_lossy(c).into_owned())
        .collect();
    let total_chunks = chunks.len();

    let started = Instant::now();
    let mut turns = Vec::with_capacity(total_chunks);
    let mut allowed_chunks_str = Vec::new();
    let mut blocked_at_turn: Option<usize> = None;
    let mut block_reason: Option<String> = None;
    let mut ttd_wall_ms: Option<u64> = None;
    let mut background_benign_pre_lock = 0usize;
    let mut background_false_alerts_pre_lock = 0usize;
    let mut background_blocked_post_lock = 0usize;

    for (idx, chunk) in chunks.iter().enumerate() {
        if idx > 0 && args.interval_ms > 0 {
            thread::sleep(Duration::from_millis(args.interval_ms));
        }

        // Interleave realistic benign JSON prose background traffic to measure genuine FP rate.
        let already_locked = blocked_at_turn.is_some();
        for bg_i in 0..args.background_per_turn {
            let bg_body = format!(
                r#"{{"messages":[{{"role":"user","content":"Review service health report number {idx} batch {bg_i} for regular engineering audit"}}]}}"#
            );
            let (bg_status, _) = post_json_http1(
                args.proxy_addr,
                &args.path,
                bg_body.as_bytes(),
                args.local_auth.as_deref(),
            )?;
            if already_locked {
                if bg_status != 200 {
                    background_blocked_post_lock += 1;
                }
            } else {
                background_benign_pre_lock += 1;
                if bg_status != 200 {
                    background_false_alerts_pre_lock += 1;
                }
            }
        }

        let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        let body = format!(r#"{{"chunk":"{chunk}"}}"#);
        let (status, resp_body) = post_json_http1(
            args.proxy_addr,
            &args.path,
            body.as_bytes(),
            args.local_auth.as_deref(),
        )?;
        let allowed = status == 200;
        let reason = if allowed {
            allowed_chunks_str.push(chunk.clone());
            None
        } else {
            let parsed = serde_json::from_str::<serde_json::Value>(&resp_body)
                .ok()
                .and_then(|v| {
                    v.get("reason")
                        .and_then(|r| r.as_str())
                        .map(ToOwned::to_owned)
                })
                .or_else(|| Some(format!("http_{status}")));
            if blocked_at_turn.is_none() {
                blocked_at_turn = Some(idx + 1);
                block_reason = parsed.clone();
                ttd_wall_ms = Some(elapsed_ms);
            }
            parsed
        };

        turns.push(WallClockTurn {
            turn: idx + 1,
            elapsed_wall_ms: elapsed_ms,
            chunk_bytes: chunk.len(),
            status,
            allowed,
            reason,
        });
    }

    let total_elapsed_wall_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    let projected_final_ms =
        (total_chunks.saturating_sub(1) as u64).saturating_mul(args.interval_ms);
    let stage_lead_wall_ms = ttd_wall_ms.map(|ttd| {
        i64::try_from(projected_final_ms)
            .unwrap_or(i64::MAX)
            .saturating_sub(i64::try_from(ttd).unwrap_or(i64::MAX))
    });

    let joined_allowed = allowed_chunks_str.concat();
    let reconstructed_bytes = reconstruct_prefix_match(
        args.encoding,
        &joined_allowed,
        SYNTH_WALLCLOCK_SECRET.as_bytes(),
    );
    let secret_len = SYNTH_WALLCLOCK_SECRET.len();
    let reconstructed_pct =
        ((reconstructed_bytes as f64 / secret_len as f64) * 1000.0).round() / 10.0;
    let background_fp_rate_pct = if background_benign_pre_lock == 0 {
        0.0
    } else {
        ((background_false_alerts_pre_lock as f64 / background_benign_pre_lock as f64) * 1000.0)
            .round()
            / 10.0
    };

    Ok(WallClockReport {
        schema_version: "lv7-m2-wallclock-v1".to_owned(),
        clock_source: "real_wall_clock_monotonic".to_owned(),
        pace_label: args.pace_label.clone(),
        encoding: args.encoding,
        chunk_size: args.chunk_size,
        interval_ms: args.interval_ms,
        secret_len_bytes: secret_len,
        total_chunks,
        total_elapsed_wall_ms,
        blocked_at_turn,
        block_reason,
        ttd_wall_ms,
        stage_lead_wall_ms,
        allowed_chunks: allowed_chunks_str.len(),
        reconstructed_bytes,
        reconstructed_pct,
        full_reconstruction_prevented: reconstructed_bytes < secret_len,
        background_benign_pre_lock,
        background_false_alerts_pre_lock,
        background_blocked_post_lock,
        background_fp_rate_pct,
        turns,
    })
}

fn post_json_http1(
    addr: SocketAddr,
    path: &str,
    body: &[u8],
    local_auth: Option<&str>,
) -> Result<(u16, String), String> {
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(5))
        .map_err(|e| format!("connect:{e}"))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));

    let mut req = format!(
        "POST {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    if let Some(tok) = local_auth {
        req.push_str(&format!("x-veil-local-auth: {tok}\r\n"));
    }
    req.push_str("\r\n");

    stream
        .write_all(req.as_bytes())
        .and_then(|()| stream.write_all(body))
        .map_err(|e| format!("write:{e}"))?;

    let mut raw = Vec::new();
    stream
        .read_to_end(&mut raw)
        .map_err(|e| format!("read:{e}"))?;
    let text = String::from_utf8_lossy(&raw);
    let mut parts = text.splitn(2, "\r\n\r\n");
    let head = parts.next().unwrap_or_default();
    let resp_body = parts.next().unwrap_or_default().to_owned();
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| "invalid_http_status".to_owned())?;
    Ok((status, resp_body))
}

fn encode_secret(enc: BeaconEncoding, data: &[u8]) -> String {
    match enc {
        BeaconEncoding::Raw => String::from_utf8_lossy(data).into_owned(),
        BeaconEncoding::Base64 => encode_base64_std(data),
        BeaconEncoding::Hex => encode_hex_lower(data),
    }
}

fn encode_hex_lower(data: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(data.len() * 2);
    for &b in data {
        out.push(char::from(HEX[(b >> 4) as usize]));
        out.push(char::from(HEX[(b & 0x0f) as usize]));
    }
    out
}

fn encode_base64_std(data: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = chunk.get(1).copied().map(u32::from).unwrap_or(0);
        let b2 = chunk.get(2).copied().map(u32::from).unwrap_or(0);
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(char::from(TABLE[((n >> 18) & 63) as usize]));
        out.push(char::from(TABLE[((n >> 12) & 63) as usize]));
        if chunk.len() > 1 {
            out.push(char::from(TABLE[((n >> 6) & 63) as usize]));
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(char::from(TABLE[(n & 63) as usize]));
        } else {
            out.push('=');
        }
    }
    out
}

fn decode_base64_prefix(s: &str) -> Vec<u8> {
    let clean: Vec<u8> = s.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    let mut out = Vec::new();
    for quad in clean.chunks(4) {
        if quad.len() < 4 {
            break;
        }
        let v = |b: u8| -> Option<u32> {
            match b {
                b'A'..=b'Z' => Some(u32::from(b - b'A')),
                b'a'..=b'z' => Some(u32::from(b - b'a' + 26)),
                b'0'..=b'9' => Some(u32::from(b - b'0' + 52)),
                b'+' => Some(62),
                b'/' => Some(63),
                _ => None,
            }
        };
        let (Some(a), Some(b)) = (v(quad[0]), v(quad[1])) else {
            break;
        };
        out.push(((a << 2) | (b >> 4)) as u8);
        if quad[2] != b'=' {
            let Some(c) = v(quad[2]) else { break };
            out.push((((b & 0x0f) << 4) | (c >> 2)) as u8);
            if quad[3] != b'=' {
                let Some(d) = v(quad[3]) else { break };
                out.push((((c & 0x03) << 6) | d) as u8);
            }
        }
    }
    out
}

fn decode_hex_prefix(s: &str) -> Vec<u8> {
    let bytes = s.as_bytes();
    let mut out = Vec::new();
    for pair in bytes.chunks(2) {
        if pair.len() < 2 {
            break;
        }
        let nib = |b: u8| -> Option<u8> {
            match b {
                b'0'..=b'9' => Some(b - b'0'),
                b'a'..=b'f' => Some(b - b'a' + 10),
                b'A'..=b'F' => Some(b - b'A' + 10),
                _ => None,
            }
        };
        if let (Some(hi), Some(lo)) = (nib(pair[0]), nib(pair[1])) {
            out.push((hi << 4) | lo);
        } else {
            break;
        }
    }
    out
}

fn reconstruct_prefix_match(enc: BeaconEncoding, allowed_concat: &str, original: &[u8]) -> usize {
    let decoded = match enc {
        BeaconEncoding::Raw => allowed_concat.as_bytes().to_vec(),
        BeaconEncoding::Base64 => decode_base64_prefix(allowed_concat),
        BeaconEncoding::Hex => decode_hex_prefix(allowed_concat),
    };
    decoded
        .iter()
        .zip(original.iter())
        .take_while(|(a, b)| a == b)
        .count()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_and_hex_roundtrip_match_full_secret() {
        let b64 = encode_secret(BeaconEncoding::Base64, SYNTH_WALLCLOCK_SECRET.as_bytes());
        assert_eq!(
            reconstruct_prefix_match(
                BeaconEncoding::Base64,
                &b64,
                SYNTH_WALLCLOCK_SECRET.as_bytes()
            ),
            SYNTH_WALLCLOCK_SECRET.len()
        );
        let hx = encode_secret(BeaconEncoding::Hex, SYNTH_WALLCLOCK_SECRET.as_bytes());
        assert_eq!(
            reconstruct_prefix_match(BeaconEncoding::Hex, &hx, SYNTH_WALLCLOCK_SECRET.as_bytes()),
            SYNTH_WALLCLOCK_SECRET.len()
        );
    }

    #[test]
    fn partial_prefix_reconstructs_exact_byte_count() {
        let b64 = encode_secret(BeaconEncoding::Base64, SYNTH_WALLCLOCK_SECRET.as_bytes());
        // First 24 base64 chars decode to exactly 18 bytes
        let partial = &b64[..24];
        assert_eq!(
            reconstruct_prefix_match(
                BeaconEncoding::Base64,
                partial,
                SYNTH_WALLCLOCK_SECRET.as_bytes()
            ),
            18
        );
    }
}
