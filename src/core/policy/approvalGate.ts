import crypto from 'node:crypto';
import type { ApprovalDecision, ApprovalPrompt, BrowserActionClass, RiskClass } from '@shared/schemas';
import type { AuditLedger } from '@core/audit/auditLedger';

export const MAX_GRANT_TTL_MS = 15 * 60 * 1000;
export const DEFAULT_APPROVAL_TIMEOUT_MS = 60_000;
const GRANT_ELIGIBLE_RISKS = new Set<RiskClass>(['read']);

export interface ApprovalGrant {
  id: string;
  origin: string;
  actionClass: BrowserActionClass;
  riskClass: RiskClass;
  remainingUses: number;
  expiresAtMs: number;
}

export type ApprovalPromptResponder = (prompt: ApprovalPrompt) => Promise<ApprovalDecision>;

export interface ApprovalRequestInput {
  origin: string;
  actionClass: BrowserActionClass;
  riskClass: RiskClass;
  summary: string;
  selector?: string;
  frameOrigin?: string;
  fieldMeta?: ApprovalPrompt['fieldMeta'];
}

export type ApprovalOutcome =
  | { approved: true; via: 'grant' | 'prompt'; grantId?: string }
  | { approved: false; reason: string };

/**
 * In-memory interactive approval manager (#5).
 * Restarts clear all grants; wildcards and auto-approve fallbacks are forbidden;
 * form submissions ('submit') always require interactive confirmation even inside a granted origin.
 */
export class ApprovalGate {
  private readonly grants = new Map<string, ApprovalGrant>();
  private readonly pendingWaiters = new Map<string, (decision: ApprovalDecision) => void>();
  private responder?: ApprovalPromptResponder;

  constructor(
    private readonly ledger: AuditLedger,
    private readonly opts: { nowFn?: () => number; timeoutMs?: number } = {}
  ) {}

  private now(): number {
    return this.opts.nowFn ? this.opts.nowFn() : Date.now();
  }

  setResponder(responder: ApprovalPromptResponder | undefined): void {
    this.responder = responder;
  }

  private grantKey(origin: string, actionClass: BrowserActionClass): string {
    return `${origin}::${actionClass}`;
  }

  private pruneExpired(): void {
    const t = this.now();
    for (const [key, g] of this.grants.entries()) {
      if (t >= g.expiresAtMs || g.remainingUses <= 0) {
        this.grants.delete(key);
      }
    }
  }

  listActiveGrants(): Array<{ id: string; origin: string; actionClass: string; riskClass: string; remainingUses: number; expiresAt: string }> {
    this.pruneExpired();
    return Array.from(this.grants.values()).map((g) => ({
      id: g.id,
      origin: g.origin,
      actionClass: g.actionClass,
      riskClass: g.riskClass,
      remainingUses: g.remainingUses,
      expiresAt: new Date(g.expiresAtMs).toISOString(),
    }));
  }

  revokeAll(): number {
    const count = this.grants.size;
    this.grants.clear();
    if (count > 0) {
      this.ledger.append({
        actor: 'operator',
        action: 'approval.revoke_all',
        target: `${count} grant(s)`,
        decision: 'info',
        reason: 'Operator revoked all active in-memory browser approval grants.',
      });
    }
    return count;
  }

  resolvePendingPrompt(decision: ApprovalDecision): boolean {
    const waiter = this.pendingWaiters.get(decision.requestId);
    if (!waiter) return false;
    this.pendingWaiters.delete(decision.requestId);
    waiter(decision);
    return true;
  }

  /** Immediately denies every pending interactive approval prompt (e.g. when dialog or window closes). */
  dismissAllPending(): number {
    const entries = Array.from(this.pendingWaiters.entries());
    this.pendingWaiters.clear();
    for (const [requestId, resolve] of entries) {
      resolve({ requestId, approved: false });
    }
    return entries.length;
  }

  /** Helper for Desktop UI IPC bridge: sends prompt to renderer and waits cleanly until respond/timeout. */
  createIpcResponder(emitPrompt: (prompt: ApprovalPrompt) => void): ApprovalPromptResponder {
    return (prompt) =>
      new Promise<ApprovalDecision>((resolve) => {
        this.pendingWaiters.set(prompt.id, resolve);
        emitPrompt(prompt);
      });
  }

  async requestApproval(input: ApprovalRequestInput): Promise<ApprovalOutcome> {
    if (!input.origin || input.origin.includes('*')) {
      const reason = 'Wildcard or empty origin prohibited in ApprovalGate.';
      this.ledger.append({ actor: 'policy', action: `approval.${input.actionClass}`, target: input.origin || '(empty)', decision: 'block', reason });
      return { approved: false, reason };
    }

    this.pruneExpired();

    // Submit, credential, destructive, and egress actions never reuse or create origin grants.
    const canReuseGrant = GRANT_ELIGIBLE_RISKS.has(input.riskClass) && !input.frameOrigin;
    const key = this.grantKey(input.origin, input.actionClass);
    const existing = canReuseGrant ? this.grants.get(key) : undefined;
    if (existing && existing.remainingUses > 0 && this.now() < existing.expiresAtMs) {
      existing.remainingUses -= 1;
      if (existing.remainingUses <= 0) {
        this.grants.delete(key);
      }
      this.ledger.append({
        actor: 'policy',
        action: `approval.${input.actionClass}`,
        target: input.origin,
        decision: 'allow',
        reason: `Consumed bounded grant ${existing.id} (remaining=${existing.remainingUses}, risk=${input.riskClass}).`,
      });
      return { approved: true, via: 'grant', grantId: existing.id };
    }

    if (!this.responder) {
      const reason = `Approval required (${input.riskClass}/${input.actionClass}) for ${input.origin}, but no interactive prompt responder is active; denied fail-closed.`;
      this.ledger.append({ actor: 'policy', action: `approval.${input.actionClass}`, target: input.origin, decision: 'block', reason });
      return { approved: false, reason };
    }

    const promptId = `apr-${crypto.randomUUID()}`;
    const prompt: ApprovalPrompt = {
      id: promptId,
      origin: input.origin,
      actionClass: input.actionClass,
      riskClass: input.riskClass,
      summary: input.summary,
      selector: input.selector,
      frameOrigin: input.frameOrigin,
      fieldMeta: input.fieldMeta,
      allowGrantOption: canReuseGrant,
      createdAt: new Date(this.now()).toISOString(),
    };

    const timeoutMs = this.opts.timeoutMs ?? DEFAULT_APPROVAL_TIMEOUT_MS;
    let timer: ReturnType<typeof setTimeout> | undefined;
    let decision: ApprovalDecision;
    try {
      decision = await Promise.race([
        this.responder(prompt),
        new Promise<ApprovalDecision>((resolve) => {
          timer = setTimeout(() => {
            this.pendingWaiters.delete(promptId);
            resolve({ requestId: promptId, approved: false });
          }, timeoutMs);
        }),
      ]);
    } catch {
      decision = { requestId: promptId, approved: false };
    } finally {
      if (timer) clearTimeout(timer);
      this.pendingWaiters.delete(promptId);
    }

    if (!decision.approved) {
      const reason = `Approval denied or timed out for ${input.actionClass} (${input.riskClass}) on ${input.origin}.`;
      this.ledger.append({ actor: 'operator', action: `approval.${input.actionClass}`, target: input.origin, decision: 'block', reason });
      return { approved: false, reason };
    }

    let grantId: string | undefined;
    if (
      prompt.allowGrantOption &&
      typeof decision.grantTtlMinutes === 'number' &&
      decision.grantTtlMinutes >= 1 &&
      typeof decision.grantMaxUses === 'number' &&
      decision.grantMaxUses >= 1
    ) {
      const clampedTtlMs = Math.min(decision.grantTtlMinutes * 60 * 1000, MAX_GRANT_TTL_MS);
      const maxUses = Math.min(decision.grantMaxUses, 20);
      grantId = `gr-${crypto.randomUUID()}`;
      // Current call counts as use 1; remainingUses tracks subsequent reuses
      if (maxUses > 1) {
        this.grants.set(key, {
          id: grantId,
          origin: input.origin,
          actionClass: input.actionClass,
          riskClass: input.riskClass,
          remainingUses: maxUses - 1,
          expiresAtMs: this.now() + clampedTtlMs,
        });
      }
    }

    this.ledger.append({
      actor: 'operator',
      action: `approval.${input.actionClass}`,
      target: input.origin,
      decision: 'allow',
      reason: grantId
        ? `Approved with bounded grant ${grantId} (ttlMin=${decision.grantTtlMinutes}, maxUses=${decision.grantMaxUses}).`
        : `Approved single ${input.riskClass} action on ${input.origin}.`,
    });
    return { approved: true, via: 'prompt', grantId };
  }
}
