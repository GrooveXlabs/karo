import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { AuditEntrySchema, type AuditEntry } from '@shared/schemas';
import { redactSecrets, redactUrl } from '@core/security/sanitizer';

const GENESIS_HASH = '0'.repeat(64);

function computeEntryHash(entryWithoutHash: Omit<AuditEntry, 'entryHash'>): string {
  const canonical = JSON.stringify({
    seq: entryWithoutHash.seq,
    timestamp: entryWithoutHash.timestamp,
    actor: entryWithoutHash.actor,
    action: entryWithoutHash.action,
    target: entryWithoutHash.target,
    decision: entryWithoutHash.decision,
    reason: entryWithoutHash.reason,
    prevHash: entryWithoutHash.prevHash,
  });
  return crypto.createHash('sha256').update(canonical).digest('hex');
}

export class AuditLedger {
  constructor(private readonly ledgerPath: string) {}

  getPath(): string {
    return this.ledgerPath;
  }

  getLastHash(): string {
    return this.readLastState().prevHash;
  }

  private readLastState(): { seq: number; prevHash: string } {
    if (!fs.existsSync(this.ledgerPath)) {
      return { seq: 0, prevHash: GENESIS_HASH };
    }
    const raw = fs.readFileSync(this.ledgerPath, 'utf8').trim();
    if (!raw) return { seq: 0, prevHash: GENESIS_HASH };
    const lines = raw.split(/\r?\n/);
    const last = AuditEntrySchema.parse(JSON.parse(lines[lines.length - 1]!));
    return { seq: last.seq + 1, prevHash: last.entryHash };
  }

  /** Appends a redacted, SHA-256 hash-chained audit record. Throws if write fails (fail-closed). */
  append(input: {
    actor: string;
    action: string;
    target: string;
    decision: 'allow' | 'block' | 'info';
    reason: string;
  }): AuditEntry {
    fs.mkdirSync(path.dirname(this.ledgerPath), { recursive: true });
    const { seq, prevHash } = this.readLastState();
    const base: Omit<AuditEntry, 'entryHash'> = {
      seq,
      timestamp: new Date().toISOString(),
      actor: redactSecrets(redactUrl(input.actor)),
      action: redactSecrets(redactUrl(input.action)),
      target: redactSecrets(redactUrl(input.target)),
      decision: input.decision,
      reason: redactSecrets(redactUrl(input.reason)),
      prevHash,
    };
    const entryHash = computeEntryHash(base);
    const fullEntry: AuditEntry = { ...base, entryHash };
    fs.appendFileSync(this.ledgerPath, `${JSON.stringify(fullEntry)}\n`, 'utf8');
    return fullEntry;
  }

  verify(): { valid: boolean; count: number; error?: string } {
    if (!fs.existsSync(this.ledgerPath)) {
      return { valid: true, count: 0 };
    }
    const raw = fs.readFileSync(this.ledgerPath, 'utf8').trim();
    if (!raw) return { valid: true, count: 0 };
    const lines = raw.split(/\r?\n/);
    let expectedPrev = GENESIS_HASH;
    for (let i = 0; i < lines.length; i++) {
      let parsed: AuditEntry;
      try {
        parsed = AuditEntrySchema.parse(JSON.parse(lines[i]!));
      } catch (err) {
        return { valid: false, count: i, error: `Malformed record at line ${i + 1}: ${String(err)}` };
      }
      if (parsed.seq !== i) {
        return { valid: false, count: i, error: `Sequence mismatch at line ${i + 1}: expected ${i}, got ${parsed.seq}` };
      }
      if (parsed.prevHash !== expectedPrev) {
        return { valid: false, count: i, error: `Chain broken at line ${i + 1}: prevHash mismatch.` };
      }
      const { entryHash, ...rest } = parsed;
      const recalculated = computeEntryHash(rest);
      if (recalculated !== entryHash) {
        return { valid: false, count: i, error: `Tampered entry at line ${i + 1}: hash mismatch.` };
      }
      expectedPrev = entryHash;
    }
    return { valid: true, count: lines.length };
  }
}
