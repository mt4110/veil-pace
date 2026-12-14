//! CLI reporting helpers for `compare`.

use pace_core::compare::{Comparison, VerifiedRun, compare_runs, render_comparison_md};

use crate::storage::{StorageBackend, StorageError, verify_run_from_backend};

/// Loads and verifies all `--base` and `--candidate` directories via `storage`
/// and computes `(Comparison, markdown_output)`.
pub fn verify_and_compare_from_backend<S: StorageBackend>(
    storage: &S,
    base_names: &[String],
    candidate_names: &[String],
) -> Result<(Comparison, String), StorageError> {
    if base_names.is_empty() || base_names.len() > 64 || base_names.len() != candidate_names.len() {
        return Err(StorageError::new("invalid_compare_pair_count", 2));
    }

    let mut bases: Vec<VerifiedRun> = Vec::with_capacity(base_names.len());
    for name in base_names {
        bases.push(verify_run_from_backend(storage, name)?);
    }
    let mut cands: Vec<VerifiedRun> = Vec::with_capacity(candidate_names.len());
    for name in candidate_names {
        cands.push(verify_run_from_backend(storage, name)?);
    }

    let comparison = compare_runs(&bases, &cands).map_err(|e| StorageError {
        reason: e.reason,
        exit_code: 6,
        stream: e.mismatch.as_ref().map(|m| m.stream),
        index: e.mismatch.as_ref().map(|m| m.index),
        field: e.mismatch.as_ref().map(|m| m.field),
    })?;

    // Order `(base, candidate)` pairs by seed ascending to match `comparison.pairs`.
    let mut pair_refs: Vec<(&VerifiedRun, &VerifiedRun)> =
        Vec::with_capacity(comparison.pairs.len());
    for p in &comparison.pairs {
        let b = bases
            .iter()
            .find(|r| r.manifest.seed == p.seed)
            .ok_or_else(|| StorageError::new("seed_set_mismatch", 6))?;
        let c = cands
            .iter()
            .find(|r| r.manifest.seed == p.seed)
            .ok_or_else(|| StorageError::new("seed_set_mismatch", 6))?;
        pair_refs.push((b, c));
    }

    let md = render_comparison_md(&pair_refs, &comparison)
        .map_err(|_| StorageError::new("compare_render_failed", 5))?;

    Ok((comparison, md))
}
