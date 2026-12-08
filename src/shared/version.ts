/**
 * Single source of truth for the version reported by the CLI banner and evidence bundles.
 * `test/version.test.ts` asserts this stays in sync with package.json.
 */
declare const __KARO_BUILD_HASH__: string | undefined;

export const KARO_VERSION = '0.2.0';

export const KARO_BUILD_HASH: string =
  typeof __KARO_BUILD_HASH__ !== 'undefined' && __KARO_BUILD_HASH__.length > 0
    ? __KARO_BUILD_HASH__
    : 'dev';

export interface KaroVersionInfo {
  version: string;
  buildHash: string;
  node: string;
  platform: string;
}

export function getVersionInfo(): KaroVersionInfo {
  const proc = (globalThis as { process?: { versions?: { node?: string }; platform?: string } }).process;
  return {
    version: KARO_VERSION,
    buildHash: KARO_BUILD_HASH,
    node: proc?.versions?.node ?? 'unknown',
    platform: proc?.platform ?? 'browser',
  };
}

export function formatVersionString(): string {
  return `karo ${KARO_VERSION} (build ${KARO_BUILD_HASH})`;
}
