'use strict';

const DEFAULT_MAX_DROP_RATIO = 0.02;

/**
 * Fail-closed registry dataset row-count delta circuit breaker.
 * Protects against truncated or poisoned upstream federal files replacing a healthy snapshot.
 * First-time loads (previousCount === 0) are allowed; when previousCount > 0 and the new
 * snapshot drops by more than maxDropRatio (default 2%), throws an error with
 * code 'dataset_row_drop_exceeds_threshold' unless allowLargeDrop is explicitly true.
 */
function checkDatasetRowCountDelta({
  dataset,
  previousCount,
  nextCount,
  maxDropRatio = DEFAULT_MAX_DROP_RATIO,
  allowLargeDrop = false,
} = {}) {
  const prev = Number(previousCount);
  const next = Number(nextCount);
  if (!Number.isFinite(prev) || prev < 0 || !Number.isInteger(prev)) {
    const err = new Error('previousCount must be a non-negative integer');
    err.code = 'invalid_previous_count';
    throw err;
  }
  if (!Number.isFinite(next) || next < 0 || !Number.isInteger(next)) {
    const err = new Error('nextCount must be a non-negative integer');
    err.code = 'invalid_next_count';
    throw err;
  }
  if (typeof maxDropRatio !== 'number' || !Number.isFinite(maxDropRatio) || maxDropRatio < 0 || maxDropRatio >= 1) {
    const err = new Error('maxDropRatio must be a finite number in [0, 1)');
    err.code = 'invalid_max_drop_ratio';
    throw err;
  }
  if (prev === 0) {
    return { ok: true, dataset: dataset || 'unknown', previousCount: prev, nextCount: next, dropRatio: 0, overridden: false };
  }
  const dropRatio = next < prev ? (prev - next) / prev : 0;
  if (dropRatio > maxDropRatio && !allowLargeDrop) {
    const pct = (dropRatio * 100).toFixed(2);
    const maxPct = (maxDropRatio * 100).toFixed(2);
    const err = new Error(
      `Dataset ${dataset || 'unknown'} row count dropped by ${pct}% (${prev} -> ${next}), exceeding ${maxPct}% threshold`
    );
    err.code = 'dataset_row_drop_exceeds_threshold';
    err.dataset = dataset || 'unknown';
    err.previousCount = prev;
    err.nextCount = next;
    err.dropRatio = dropRatio;
    err.maxDropRatio = maxDropRatio;
    throw err;
  }
  return {
    ok: true,
    dataset: dataset || 'unknown',
    previousCount: prev,
    nextCount: next,
    dropRatio,
    overridden: dropRatio > maxDropRatio && Boolean(allowLargeDrop),
  };
}

module.exports = {
  DEFAULT_MAX_DROP_RATIO,
  checkDatasetRowCountDelta,
};
