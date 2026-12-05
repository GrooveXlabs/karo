export interface FrameLike {
  url: string;
}

/**
 * Selects the execution frame for click/type actions.
 *
 * A caller-provided frameUrl is treated as a security boundary: it must resolve to exactly
 * one loaded subframe whose canonical URL matches. Same-origin fallback is deliberately
 * forbidden because it can silently redirect an action into the main frame or a sibling frame.
 */
export function selectExecutionFrame<T extends FrameLike>(
  mainFrame: T,
  subframes: readonly T[],
  frameUrl?: string
): T | null {
  if (!frameUrl) return mainFrame;

  let wanted: string;
  try {
    wanted = new URL(frameUrl).href;
  } catch {
    return null;
  }

  const matches: T[] = [];
  for (const frame of subframes) {
    if (frame === mainFrame || !frame.url || frame.url === 'about:blank') continue;
    try {
      if (new URL(frame.url).href === wanted) matches.push(frame);
    } catch {
      // Ignore malformed frame URLs and fail closed if nothing matches.
    }
  }

  return matches.length === 1 ? matches[0]! : null;
}
