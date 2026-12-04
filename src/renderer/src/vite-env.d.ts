/// <reference types="vite/client" />
import type { KaroDesktopApi } from '@shared/ipc';

declare global {
  interface Window {
    karoApi: KaroDesktopApi;
  }
}
