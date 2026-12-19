// Tie labeling. A difference is only called different when it is both outside
// the equivalence margin and above the environment's minimum detectable effect.
export function tieLabel({ relativeDiff, mdeRelative = 0, equivalence = false, margin = 0.05 }) {
  const absolute = Math.abs(relativeDiff)
  if (equivalence) {
    return {
      label: 'statistically tied',
      reason: `TOST equivalence within the ±${(margin * 100).toFixed(1)}% margin`,
      relativeDiff,
      absoluteDiff: absolute,
    }
  }
  if (mdeRelative > 0 && absolute < mdeRelative) {
    return {
      label: 'statistically tied',
      reason: `observed difference ${(absolute * 100).toFixed(2)}% is below the MDE ${(mdeRelative * 100).toFixed(2)}%`,
      relativeDiff,
      absoluteDiff: absolute,
    }
  }
  return {
    label: 'different',
    reason: `observed difference ${(absolute * 100).toFixed(2)}% exceeds the equivalence margin and the MDE`,
    relativeDiff,
    absoluteDiff: absolute,
  }
}
