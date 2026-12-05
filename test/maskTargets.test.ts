import { describe, expect, it } from 'vitest';
import {
  buildHiddenStyle,
  cdpAttributesToMap,
  collectMaskTargets,
  hideFieldsForCapture,
  isSecretBearingField,
  MAX_MASK_FIELDS,
  type CdpDomNode,
} from '@core/browser/maskTargets';

const node = (
  nodeId: number,
  nodeName: string,
  attributes: string[] = [],
  extra: Partial<CdpDomNode> = {}
): CdpDomNode => ({ nodeId, nodeName, attributes, ...extra });

describe('isSecretBearingField', () => {
  it('masks text-like inputs that can display secrets', () => {
    expect(isSecretBearingField('INPUT', {})).toBe(true);
    expect(isSecretBearingField('INPUT', { type: 'text' })).toBe(true);
    expect(isSecretBearingField('INPUT', { type: 'PASSWORD' })).toBe(true);
    expect(isSecretBearingField('INPUT', { type: 'email' })).toBe(true);
  });

  it('skips inputs that never render secret text', () => {
    for (const type of ['hidden', 'checkbox', 'radio', 'submit', 'button', 'reset', 'image', 'file', 'color', 'range']) {
      expect(isSecretBearingField('INPUT', { type })).toBe(false);
    }
  });

  it('masks textareas, selects, contenteditable, cc- autocomplete, and data-karo-secret nodes', () => {
    expect(isSecretBearingField('TEXTAREA', {})).toBe(true);
    expect(isSecretBearingField('SELECT', {})).toBe(true);
    expect(isSecretBearingField('DIV', { contenteditable: 'true' })).toBe(true);
    expect(isSecretBearingField('DIV', { contenteditable: 'false' })).toBe(false);
    expect(isSecretBearingField('INPUT', { autocomplete: 'cc-number' })).toBe(true);
    expect(isSecretBearingField('SPAN', { 'data-karo-secret': '1' })).toBe(true);
  });
});

describe('collectMaskTargets', () => {
  it('walks children, open shadow roots, and same-origin iframe documents', () => {
    const root = node(1, 'HTML', [], {
      children: [
        node(2, 'INPUT', ['type', 'text', 'style', 'color:red']),
        node(3, 'DIV', [], {
          shadowRoots: [node(4, 'TEXTAREA', ['id', 'shadow-field'])],
        }),
        node(5, 'IFRAME', [], {
          contentDocument: node(6, 'HTML', [], {
            children: [node(7, 'INPUT', ['type', 'password'])],
          }),
        }),
      ],
    });

    const targets = collectMaskTargets(root);
    expect(targets).toEqual([
      { nodeId: 2, originalStyle: 'color:red' },
      { nodeId: 4, originalStyle: null },
      { nodeId: 7, originalStyle: null },
    ]);
  });

  it('does not return the same node twice and respects the limit', () => {
    const root = node(1, 'HTML', [], {
      children: [node(2, 'INPUT', ['type', 'text']), node(2, 'INPUT', ['type', 'text'])],
    });
    expect(collectMaskTargets(root)).toHaveLength(1);

    const many = node(1, 'HTML', [], {
      children: Array.from({ length: 5 }, (_, i) => node(i + 2, 'INPUT', ['type', 'text'])),
    });
    expect(collectMaskTargets(many, 3)).toHaveLength(3);
  });

  it('ignores non-field nodes and malformed attributes', () => {
    const root = node(1, 'HTML', ['malformed'], {
      children: [node(2, 'P', []), node(3, 'INPUT', ['type'])],
    });
    expect(collectMaskTargets(root)).toEqual([{ nodeId: 3, originalStyle: null }]);
  });
});

describe('buildHiddenStyle', () => {
  it('appends an important hide while preserving the original declarations', () => {
    expect(buildHiddenStyle('color:red;width:10px')).toBe('color:red;width:10px;visibility:hidden!important');
    expect(buildHiddenStyle('color:red;')).toBe('color:red;visibility:hidden!important');
    expect(buildHiddenStyle(null)).toBe('visibility:hidden!important');
    expect(buildHiddenStyle('   ')).toBe('   ;visibility:hidden!important');
  });

  it('maps flat CDP attribute arrays', () => {
    expect(cdpAttributesToMap(['type', 'text', 'style', 'a:b'])).toEqual({ type: 'text', style: 'a:b' });
    expect(cdpAttributesToMap(undefined)).toEqual({});
  });
});

describe('hideFieldsForCapture', () => {
  it('hides every field and restores the exact original attributes', async () => {
    const calls: Array<{ method: string; params?: Record<string, unknown> }> = [];
    const send = async (method: string, params?: Record<string, unknown>) => {
      calls.push({ method, params });
      return {};
    };

    const root = node(1, 'HTML', [], {
      children: [node(2, 'INPUT', ['type', 'text', 'style', 'color:red']), node(3, 'TEXTAREA', [])],
    });

    const mask = await hideFieldsForCapture(send, root);
    expect(mask.maskedCount).toBe(2);
    expect(calls).toEqual([
      { method: 'DOM.setAttributeValue', params: { nodeId: 2, name: 'style', value: 'color:red;visibility:hidden!important' } },
      { method: 'DOM.setAttributeValue', params: { nodeId: 3, name: 'style', value: 'visibility:hidden!important' } },
    ]);

    calls.length = 0;
    await mask.restore();
    expect(calls).toEqual([
      { method: 'DOM.removeAttribute', params: { nodeId: 3, name: 'style' } },
      { method: 'DOM.setAttributeValue', params: { nodeId: 2, name: 'style', value: 'color:red' } },
    ]);
  });

  it('restores already-hidden fields and rethrows when a later hide fails', async () => {    const calls: Array<{ method: string; params?: Record<string, unknown> }> = [];
    const send = async (method: string, params?: Record<string, unknown>) => {
      calls.push({ method, params });
      if (method === 'DOM.setAttributeValue' && (params as { nodeId?: number }).nodeId === 3) {
        throw new Error('node vanished');
      }
      return {};
    };

    const root = node(1, 'HTML', [], {
      children: [node(2, 'INPUT', ['type', 'text']), node(3, 'TEXTAREA', [])],
    });

    await expect(hideFieldsForCapture(send, root)).rejects.toThrow('node vanished');
    expect(calls).toContainEqual({
      method: 'DOM.removeAttribute',
      params: { nodeId: 2, name: 'style' },
    });
    expect(calls).not.toContainEqual({
      method: 'DOM.removeAttribute',
      params: { nodeId: 3, name: 'style' },
    });
  });

  it('denies instead of masking partially when the field cap is exceeded', async () => {
    const send = async () => ({});
    const root = node(1, 'HTML', [], {
      children: Array.from({ length: MAX_MASK_FIELDS + 1 }, (_, i) => node(i + 2, 'INPUT', ['type', 'text'])),
    });

    await expect(hideFieldsForCapture(send, root)).rejects.toThrow('refusing to mask partially');
  });
});
