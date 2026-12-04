import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { AuditLedger } from '@core/audit/auditLedger';

describe('AuditLedger', () => {
  it('writes SHA-256 hash-chained entries, redacts secrets, and detects tampering', () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'karo-ledger-'));
    try {
      const ledgerPath = path.join(tmp, 'audit.jsonl');
      const ledger = new AuditLedger(ledgerPath);
      ledger.append({
        actor: 'cli',
        action: 'browser.navigate',
        target: 'https://staging.acme.com?key=sk-secretkey123456',
        decision: 'allow',
        reason: 'Bearer mysecrettokenvalue123',
      });
      ledger.append({
        actor: 'cli',
        action: 'scope.check',
        target: 'https://db.staging.acme.com',
        decision: 'block',
        reason: 'Explicit deny target',
      });

      const raw = fs.readFileSync(ledgerPath, 'utf8');
      expect(raw).not.toContain('sk-secretkey123456');
      expect(raw).not.toContain('mysecrettokenvalue123');
      expect(ledger.verify()).toEqual({ valid: true, count: 2 });

      // Tamper with line 1
      const tampered = raw.replace('Explicit deny target', 'Edited reason');
      fs.writeFileSync(ledgerPath, tampered, 'utf8');
      const res = ledger.verify();
      expect(res.valid).toBe(false);
      expect(res.error).toContain('Tampered entry');
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });
});
