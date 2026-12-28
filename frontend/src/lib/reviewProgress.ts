// Display-only: missing zero counters are omitted by the 3.x JSON contract.
export function reviewProgress(c: {
  status: string
  total_items?: number
  approved_items?: number
  revoked_items?: number
  pending_items?: number
}) {
  const total = c.total_items ?? 0
  const approved = c.approved_items ?? 0
  const revoked = c.revoked_items ?? 0
  const pending = c.pending_items ?? 0
  if (c.status === 'cancelled') return 'Cancelled. Review the historical report.'
  if (c.status === 'pending') return 'Not started. Item generation has not been confirmed.'
  if (![total, approved, revoked, pending].every(n => Number.isSafeInteger(n) && n >= 0)
    || approved + revoked + pending !== total) return 'Incomplete counts. Compare the report and audit trail.'
  if (!total) return 'No items reported. Verify the assignment scope and generation result.'
  if (pending) return 'Incomplete. Review pending decisions before closure.'
  return c.status === 'completed'
    ? 'All reported items have decisions. Verify the original scope in the report.'
    : 'All reported items have decisions. Closure is not confirmed.'
}
