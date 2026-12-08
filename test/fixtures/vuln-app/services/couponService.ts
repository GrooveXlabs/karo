import type { DatabaseSync } from 'node:sqlite';

export interface RedeemResult {
  ok: boolean;
  code: string;
  discountCents: number;
  usesRemaining: number;
  reason?: string;
}

/**
 * Seeded §14 TOCTOU race-condition fixture (strictly scoped test target per R2 / docs/deviations.md).
 * When atomicMode is false, reads remaining uses, awaits a micro-delay, and updates non-atomically.
 */
export async function redeemCoupon(db: DatabaseSync, code: string, atomicMode = false): Promise<RedeemResult> {
  if (atomicMode) {
    const updated = db
      .prepare('UPDATE coupons SET uses_remaining = uses_remaining - 1 WHERE code = ? AND uses_remaining > 0 RETURNING discount_cents, uses_remaining')
      .get(code) as { discount_cents: number; uses_remaining: number } | undefined;
    if (!updated) {
      return { ok: false, code, discountCents: 0, usesRemaining: 0, reason: 'Coupon exhausted or invalid' };
    }
    return { ok: true, code, discountCents: updated.discount_cents, usesRemaining: updated.uses_remaining };
  }

  const row = db.prepare('SELECT code, uses_remaining, discount_cents FROM coupons WHERE code = ?').get(code) as
    | { code: string; uses_remaining: number; discount_cents: number }
    | undefined;
  if (!row || row.uses_remaining <= 0) {
    return { ok: false, code, discountCents: 0, usesRemaining: 0, reason: 'Coupon exhausted or invalid' };
  }
  await new Promise((resolve) => setTimeout(resolve, 15));
  db.prepare('UPDATE coupons SET uses_remaining = ? WHERE code = ?').run(row.uses_remaining - 1, code);
  return {
    ok: true,
    code: row.code,
    discountCents: row.discount_cents,
    usesRemaining: row.uses_remaining - 1,
  };
}
