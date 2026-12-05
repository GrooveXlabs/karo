import crypto from 'node:crypto';
import type { ScreenshotEgress } from '@shared/schemas';

export const SCREENSHOT_HANDLE_TTL_MS = 5 * 60 * 1000;
export const MAX_SCREENSHOT_BYTES = 512 * 1024;
export const MAX_SCREENSHOT_WIDTH = 1024;

export interface ScreenshotHandleEntry {
  id: string;
  mimeType: 'image/jpeg' | 'image/png';
  base64: string;
  bytes: number;
  origin: string;
  maskedSecretCount: number;
  expiresAtMs: number;
}

export type EgressDecision =
  | { allowedForModel: false; reason: string }
  | { allowedForModel: true; targetClass: 'local' | 'cloud'; reason: string };

/**
 * Evaluates whether captured screenshot bytes may be transmitted to the active LLM.
 * Default 'deny' never sends pixels off-host (UI handle only).
 */
export function evaluateScreenshotEgress(
  egress: ScreenshotEgress,
  modelId: string,
  cloudOptInConfirmed: boolean
): EgressDecision {
  if (egress === 'deny') {
    return {
      allowedForModel: false,
      reason: "Screenshot egress policy is 'deny' (default): pixels stay local as UI handle only; model image egress blocked.",
    };
  }
  const isLocalModel = modelId.startsWith('ollama/');
  if (egress === 'local-vision') {
    if (!isLocalModel) {
      return {
        allowedForModel: false,
        reason: `Screenshot egress 'local-vision' permits ollama/* models only; blocked cloud model '${modelId}'.`,
      };
    }
    return {
      allowedForModel: true,
      targetClass: 'local',
      reason: 'Permitted local Ollama vision egress.',
    };
  }
  // cloud-opt-in
  if (!cloudOptInConfirmed) {
    return {
      allowedForModel: false,
      reason: "Screenshot egress 'cloud-opt-in' requires explicit per-session operator confirmation ('page pixels leave this machine'); blocked fail-closed.",
    };
  }
  return {
    allowedForModel: true,
    targetClass: isLocalModel ? 'local' : 'cloud',
    reason: isLocalModel
      ? 'Permitted local Ollama vision under cloud-opt-in.'
      : 'Permitted cloud vision egress after explicit operator session opt-in.',
  };
}

/** In-memory TTL-bounded screenshot store; avoids unencrypted disk caching of sensitive viewport pixels. */
export class EphemeralScreenshotStore {
  private readonly items = new Map<string, ScreenshotHandleEntry>();

  constructor(private readonly nowFn: () => number = () => Date.now()) {}

  private prune(): void {
    const t = this.nowFn();
    for (const [id, item] of this.items.entries()) {
      if (t >= item.expiresAtMs) {
        this.items.delete(id);
      }
    }
  }

  put(entry: Omit<ScreenshotHandleEntry, 'id' | 'expiresAtMs'>): ScreenshotHandleEntry {
    this.prune();
    if (entry.bytes > MAX_SCREENSHOT_BYTES) {
      throw new Error(`Screenshot payload (${entry.bytes} bytes) exceeds cap (${MAX_SCREENSHOT_BYTES} bytes).`);
    }
    const id = `scr-${crypto.randomUUID()}`;
    const stored: ScreenshotHandleEntry = {
      ...entry,
      id,
      expiresAtMs: this.nowFn() + SCREENSHOT_HANDLE_TTL_MS,
    };
    this.items.set(id, stored);
    return stored;
  }

  get(id: string): ScreenshotHandleEntry | undefined {
    this.prune();
    return this.items.get(id);
  }

  clear(): void {
    this.items.clear();
  }
}
