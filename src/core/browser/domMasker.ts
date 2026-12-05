/**
 * Shared DOM inspection scripts executed inside Electron WebContentsView frames.
 *
 * Screenshot masking deliberately does NOT live here: masks created by page JavaScript can be
 * removed by page code before the main process regains control. See `maskTargets.ts` for the
 * main-process, DOM-domain masking used before capture.
 */

export const DOM_MASK_COLLECT_SCRIPT = `(() => {
  const roots = [document];
  const seen = new Set(roots);
  const openShadowRoots = [];
  for (let i = 0; i < roots.length; i++) {
    const root = roots[i];
    const all = root.querySelectorAll('*');
    for (const el of all) {
      if (el.shadowRoot && !seen.has(el.shadowRoot)) {
        seen.add(el.shadowRoot);
        roots.push(el.shadowRoot);
        openShadowRoots.push(el.tagName.toLowerCase());
      }
    }
  }
  const maskedInputs = [];
  for (const root of roots) {
    const fields = root.querySelectorAll('input, textarea, select, [data-karo-secret]');
    for (const el of fields) {
      if (maskedInputs.length >= 40) break;
      const val = typeof el.value === 'string' ? el.value : (el.textContent || '');
      const hasValue = val.length > 0;
      maskedInputs.push({
        name: el.getAttribute('name') || el.getAttribute('id') || undefined,
        type: (el.getAttribute('type') || el.tagName.toLowerCase()).toLowerCase(),
        autocomplete: el.getAttribute('autocomplete') || undefined,
        hasValue,
        maskedValue: hasValue ? '[MASKED]' : ''
      });
    }
  }
  return {
    url: location.href,
    title: document.title || '',
    text: (document.body?.innerText || '').slice(0, 4000),
    formsCount: document.forms ? document.forms.length : 0,
    links: Array.from(document.querySelectorAll('a[href]')).slice(0, 15).map((a) => a.href || '').filter(Boolean),
    maskedInputs,
    openShadowCount: openShadowRoots.length
  };
})()`;

/** Checks a CDP DOM.getDocument(pierce: true) tree for any closed shadow roots that page JS cannot mask. */
export function hasClosedShadowRoot(node: unknown): boolean {
  if (!node || typeof node !== 'object') return false;
  const n = node as {
    shadowRootType?: string;
    shadowRoots?: unknown[];
    children?: unknown[];
    contentDocument?: unknown;
  };
  if (n.shadowRootType === 'closed') return true;
  if (Array.isArray(n.shadowRoots) && n.shadowRoots.some((s) => hasClosedShadowRoot(s))) return true;
  if (Array.isArray(n.children) && n.children.some((c) => hasClosedShadowRoot(c))) return true;
  if (n.contentDocument && hasClosedShadowRoot(n.contentDocument)) return true;
  return false;
}
