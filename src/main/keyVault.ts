import { safeStorage } from 'electron';
import fs from 'node:fs';
import path from 'node:path';

const SECRET_REF_RE = /^[a-zA-Z0-9][a-zA-Z0-9._-]{1,63}$/;

/** Write-only OS safeStorage (Windows DPAPI / macOS Keychain / Linux libsecret) credential store; plaintext never returns to renderer or model. */
export class KeyVault {
  private readonly vaultFile: string;
  private readonly secretsFile: string;

  constructor(karoDir: string) {
    this.vaultFile = path.join(karoDir, 'vault.enc.json');
    this.secretsFile = path.join(karoDir, 'vault.secrets.enc.json');
  }

  hasKey(): boolean {
    if (process.env.AIROUTER_API_KEY) return true;
    return fs.existsSync(this.vaultFile);
  }

  getCredentialStorageStatus(): { platform: NodeJS.Platform; available: boolean } {
    return {
      platform: process.platform,
      available: safeStorage.isEncryptionAvailable(),
    };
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

  private readSecretMap(): Record<string, string> {
    if (!fs.existsSync(this.secretsFile)) return {};
    try {
      const parsed = JSON.parse(fs.readFileSync(this.secretsFile, 'utf8')) as { entries?: Record<string, string> };
      return parsed.entries && typeof parsed.entries === 'object' ? { ...parsed.entries } : {};
    } catch {
      return {};
    }
  }

  private writeSecretMap(entries: Record<string, string>): void {
    fs.mkdirSync(path.dirname(this.secretsFile), { recursive: true });
    fs.writeFileSync(this.secretsFile, JSON.stringify({ v: 1, entries }, null, 2), {
      encoding: 'utf8',
      mode: 0o600,
    });
  }

  listSecretRefs(): string[] {
    return Object.keys(this.readSecretMap()).sort();
  }

  setSecretRef(ref: string, value: string): boolean {
    const cleanRef = ref.trim();
    if (!SECRET_REF_RE.test(cleanRef)) {
      throw new Error('Invalid secretRef identifier. Use 2-64 alphanumeric, dot, underscore, or dash chars.');
    }
    if (!value) return false;
    if (!safeStorage.isEncryptionAvailable()) {
      throw new Error('OS safeStorage encryption is unavailable on this host.');
    }
    const entries = this.readSecretMap();
    entries[cleanRef] = safeStorage.encryptString(value).toString('base64');
    this.writeSecretMap(entries);
    return true;
  }

  /** Resolves plaintext secret strictly inside main process; never expose return value across IPC or errors. */
  resolveSecretRef(ref: string): string | undefined {
    const cleanRef = ref.trim();
    if (!SECRET_REF_RE.test(cleanRef)) return undefined;
    const entries = this.readSecretMap();
    const cipher = entries[cleanRef];
    if (!cipher || !safeStorage.isEncryptionAvailable()) return undefined;
    try {
      return safeStorage.decryptString(Buffer.from(cipher, 'base64'));
    } catch {
      return undefined;
    }
  }

  clearSecretRef(ref: string): boolean {
    const cleanRef = ref.trim();
    const entries = this.readSecretMap();
    if (cleanRef in entries) {
      delete entries[cleanRef];
      this.writeSecretMap(entries);
      return true;
    }
    return false;
  }
}
