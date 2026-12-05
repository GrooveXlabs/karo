/**
 * Secret-field masking for screenshots, driven entirely from the main process over the
 * Chrome DevTools Protocol.
 *
 * Why not page JavaScript: any mask the page context creates can be removed by page code
 * (a MutationObserver fires in the microtask right after insertion, before control returns
 * to main). `verified` self-reported by page JS is therefore not trustworthy. This module
 * freezes script execution first, then mutates inline styles through the DOM domain, which
 * does not execute page JavaScript. Inline `!important` declarations outrank page CSS, and
 * the original style attribute is restored byte-for-byte after capture.
 */

export interface CdpDomNode {
  nodeId?: number;
  nodeName?: string;
  attributes?: string[];
  children?: CdpDomNode[];
  shadowRoots?: CdpDomNode[];
  contentDocument?: CdpDomNode;
  shadowRootType?: string;
}

export interface MaskTarget {
  nodeId: number;
  originalStyle: string | null;
}

/** Hard ceiling on masked fields. Exceeding it denies the capture rather than masking partially. */
export const MAX_MASK_FIELDS = 250;

/** Input types that never render secret text and should not be hidden. */
const NON_SECRET_INPUT_TYPES = new Set([
  'hidden',
  'checkbox',
  'radio',
  'submit',
  'button',
  'reset',
  'image',
  'file',
  'color',
  'range',
]);

export function cdpAttributesToMap(attributes?: string[]): Record<string, string> {
  const map: Record<string, string> = {};
  if (!Array.isArray(attributes)) return map;
  for (let i = 0; i + 1 < attributes.length; i += 2) {
    const name = attributes[i];
    if (name) map[name] = attributes[i + 1] ?? '';
  }
  return map;
}

/** True when an element can display user-entered text that must never reach a screenshot. */
export function isSecretBearingField(nodeName: string, attrs: Record<string, string>): boolean {
  const tag = nodeName.toUpperCase();
  if (tag === 'INPUT') {
    const type = (attrs.type ?? 'text').toLowerCase();
    return !NON_SECRET_INPUT_TYPES.has(type);
  }
  if (tag === 'TEXTAREA' || tag === 'SELECT') return true;
  if (Object.prototype.hasOwnProperty.call(attrs, 'data-karo-secret')) return true;
  if ((attrs.autocomplete ?? '').toLowerCase().startsWith('cc-')) return true;
  const editable = attrs.contenteditable;
  if (editable !== undefined && editable.toLowerCase() !== 'false') return true;
  return false;
}

/**
 * Walks a CDP DOM.getDocument(pierce: true) tree, including open shadow roots and
 * same-origin iframe documents, and returns every field that must be hidden.
 */
export function collectMaskTargets(root: CdpDomNode, limit = 250): MaskTarget[] {
  const targets: MaskTarget[] = [];
  const seen = new Set<number>();

  const walk = (node: CdpDomNode | undefined): void => {
    if (!node || targets.length >= limit) return;
    if (typeof node.nodeId === 'number' && typeof node.nodeName === 'string') {
      if (!seen.has(node.nodeId)) {
        seen.add(node.nodeId);
        const attrs = cdpAttributesToMap(node.attributes);
        if (isSecretBearingField(node.nodeName, attrs)) {
          const hasStyle = Object.prototype.hasOwnProperty.call(attrs, 'style');
          targets.push({
            nodeId: node.nodeId,
            originalStyle: hasStyle ? (attrs.style ?? '') : null,
          });
        }
      }
    }
    for (const child of node.children ?? []) walk(child);
    for (const shadow of node.shadowRoots ?? []) walk(shadow);
    if (node.contentDocument) walk(node.contentDocument);
  };

  walk(root);
  return targets;
}

/** Appends an inline `!important` hide so later stylesheet rules cannot override it. */
export function buildHiddenStyle(originalStyle: string | null): string {
  const trimmed = (originalStyle ?? '').replace(/;\s*$/, '');
  return `${trimmed}${trimmed ? ';' : ''}visibility:hidden!important`;
}

type SendCommand = (method: string, params?: Record<string, unknown>) => Promise<unknown>;

async function restoreFields(send: SendCommand, targets: readonly MaskTarget[]): Promise<void> {
  for (const target of [...targets].reverse()) {
    try {
      if (target.originalStyle === null) {
        await send('DOM.removeAttribute', { nodeId: target.nodeId, name: 'style' });
      } else {
        await send('DOM.setAttributeValue', {
          nodeId: target.nodeId,
          name: 'style',
          value: target.originalStyle,
        });
      }
    } catch {
      // Node may have vanished; capture already failed closed or completed.
    }
  }
}

/**
 * Hides every secret-bearing field and returns a restore function. Callers must freeze page
 * scripts BEFORE invoking this. On partial failure everything already hidden is restored
 * before the error propagates, so a denied capture cannot leave the page altered.
 */
export async function hideFieldsForCapture(
  send: SendCommand,
  root: CdpDomNode
): Promise<{ maskedCount: number; targets: MaskTarget[]; restore: () => Promise<void> }> {
  const targets = collectMaskTargets(root, MAX_MASK_FIELDS + 1);
  if (targets.length > MAX_MASK_FIELDS) {
    throw new Error(
      `Screenshot denied: more than ${MAX_MASK_FIELDS} secret-bearing fields; refusing to mask partially.`
    );
  }
  const applied: MaskTarget[] = [];
  try {
    for (const target of targets) {
      await send('DOM.setAttributeValue', {
        nodeId: target.nodeId,
        name: 'style',
        value: buildHiddenStyle(target.originalStyle),
      });
      applied.push(target);
    }
  } catch (err) {
    await restoreFields(send, applied);
    throw err;
  }
  return {
    maskedCount: targets.length,
    targets,
    restore: () => restoreFields(send, targets),
  };
}
