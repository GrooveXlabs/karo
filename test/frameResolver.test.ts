import { describe, expect, it } from 'vitest';
import { selectExecutionFrame } from '@core/browser/frameResolver';

interface FakeFrame {
  id: string;
  url: string;
}

const main: FakeFrame = { id: 'main', url: 'https://staging.acme.com/app' };

describe('selectExecutionFrame', () => {
  it('returns the main frame when no frameUrl is supplied', () => {
    expect(selectExecutionFrame(main, [main], undefined)).toBe(main);
  });

  it('returns the exact matching subframe inside the same origin', () => {
    const child: FakeFrame = { id: 'child', url: 'https://staging.acme.com/embed/pay' };
    expect(selectExecutionFrame(main, [main, child], child.url)).toBe(child);
  });

  it('never falls back to a same-origin main frame or a different same-origin child', () => {
    const otherChild: FakeFrame = { id: 'other', url: 'https://staging.acme.com/embed/other' };
    expect(selectExecutionFrame(main, [main, otherChild], 'https://staging.acme.com/embed/pay')).toBeNull();
    expect(selectExecutionFrame(main, [main, otherChild], main.url)).toBeNull();
  });

  it('fails closed when multiple subframes share the requested URL', () => {
    const a: FakeFrame = { id: 'a', url: 'https://staging.acme.com/embed/dup' };
    const b: FakeFrame = { id: 'b', url: 'https://staging.acme.com/embed/dup' };
    expect(selectExecutionFrame(main, [main, a, b], a.url)).toBeNull();
  });

  it('fails closed for malformed or unloaded frame URLs', () => {
    const child: FakeFrame = { id: 'child', url: 'about:blank' };
    expect(selectExecutionFrame(main, [main, child], 'not a url')).toBeNull();
    expect(selectExecutionFrame(main, [main, child], 'https://staging.acme.com/embed/pay')).toBeNull();
  });
});
