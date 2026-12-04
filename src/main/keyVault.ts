import { safeStorage } from 'electron';
import fs from 'node:fs';
import path from 'node:path';

/** Write-only DPAPI-backed credential store for API keys; plaintext never returns to the renderer. */
export class KeyVault {
  private readonly vaultFile: string;

  constructor(karoDir: string) {
    this.vaultFile = path.join(karoDir, 'vault.enc.json');
  }

  hasKey(): boolean {
    if (process.env.AIROUTER_API_KEY) return true;
    return fs.existsSync(this.vaultFile);
  }

  setKey(apiKey: string): boolean {
    const trimmed = apiKey.trim();
    if (!trimmed) return false;
    if (!safeStorage.isEncryptionAvailable()) {
      throw new Error('OS safeStorage encryption is unavailable on this host.');
    }
    const encrypted = safeStorage.encryptString(trimmed).toString('base64');
    fs.mkdirSync(path.dirname(this.vaultFile), { recursive: true });
    fs.writeFileSync(this.vaultFile, JSON.stringify({ v: 1, cipher: encrypted }), {
      encoding: 'utf8',
      mode: 0o600,
    });
    return true;
  }

  getKey(): string | undefined {
    if (process.env.AIROUTER_API_KEY) return process.env.AIROUTER_API_KEY;
    if (!fs.existsSync(this.vaultFile)) return undefined;
    if (!safeStorage.isEncryptionAvailable()) return undefined;
    try {
      const parsed = JSON.parse(fs.readFileSync(this.vaultFile, 'utf8')) as { cipher?: string };
      if (!parsed.cipher) return undefined;
      return safeStorage.decryptString(Buffer.from(parsed.cipher, 'base64'));
    } catch {
      return undefined;
    }
  }

  clearKey(): boolean {
    if (fs.existsSync(this.vaultFile)) {
      fs.unlinkSync(this.vaultFile);
    }
    return true;
  }
}
