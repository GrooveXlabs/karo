import fs from 'node:fs';
import path from 'node:path';
import { describe, expect, it } from 'vitest';

describe('Desktop UI accessibility (§5.11) & Electron IPC parity', () => {
  it('sends matching karo:findings-changed IPC channel between main and preload', () => {
    const mainSrc = fs.readFileSync(path.resolve(process.cwd(), 'src/main/index.ts'), 'utf8');
    const preloadSrc = fs.readFileSync(path.resolve(process.cwd(), 'src/preload/index.ts'), 'utf8');

    expect(preloadSrc).toContain("'karo:findings-changed'");
    expect(mainSrc).toContain("send('karo:findings-changed'");
    expect(mainSrc).not.toContain("send('karo:findings'");
  });

  it('provides keyboard tablist navigation, ARIA labels, live regions, high contrast, reduced motion, and non-color badges', () => {
    const appSrc = fs.readFileSync(path.resolve(process.cwd(), 'src/renderer/src/App.tsx'), 'utf8');
    const cssSrc = fs.readFileSync(path.resolve(process.cwd(), 'src/renderer/src/styles/index.css'), 'utf8');

    expect(appSrc).toContain('role="tablist"');
    expect(appSrc).toContain('role="tab"');
    expect(appSrc).toContain('aria-selected={isSelected}');
    expect(appSrc).toContain('role="tabpanel"');
    expect(appSrc).toContain('ArrowRight');
    expect(appSrc).toContain('ArrowLeft');
    expect(appSrc).toContain('aria-live="polite"');
    expect(appSrc).toContain('karo-high-contrast');
    expect(appSrc).toContain('OS SafeStorage');
    expect(appSrc).toContain('[{(f.verificationStatus ?? \'open\').toUpperCase()}]');
    expect(appSrc).toContain('[{f.severity}]');

    expect(cssSrc).toContain(':focus-visible');
    expect(cssSrc).toContain('prefers-reduced-motion: reduce');
    expect(cssSrc).toContain('.karo-high-contrast');
  });
});
