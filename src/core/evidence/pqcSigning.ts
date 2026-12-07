import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

const PQC_DOMAIN_PREFIX = Buffer.from('KARO-EVIDENCE-V2\n', 'utf8');

export interface PqcSigningKeyBundle {
  privateKeyPem: string;
  publicKeyPem: string;
  publicKeySpkiBase64: string;
  fingerprintSha256: string;
}

/** Verifies native Node/OpenSSL FIPS 204 ML-DSA-65 support at runtime. */
export function isMlDsa65Supported(): boolean {
  try {
    const kp = crypto.generateKeyPairSync('ml-dsa-65');
    return Boolean(kp.privateKey && kp.publicKey);
  } catch {
    return false;
  }
}

export function deriveSpkiFields(publicKeyPem: string): { publicKeySpkiBase64: string; fingerprintSha256: string } {
  const pubKeyObj = crypto.createPublicKey(publicKeyPem);
  const spkiDer = pubKeyObj.export({ format: 'der', type: 'spki' });
  return {
    publicKeySpkiBase64: Buffer.from(spkiDer).toString('base64'),
    fingerprintSha256: crypto.createHash('sha256').update(spkiDer).digest('hex'),
  };
}

/** Loads or creates the workspace NIST FIPS 204 ML-DSA-65 keypair at .karo/keys/evidence.pqc.*. */
export function loadOrCreatePqcSigningKey(repoRoot: string): PqcSigningKeyBundle {
  const keyDir = path.join(repoRoot, '.karo', 'keys');
  const privPath = path.join(keyDir, 'evidence.pqc.key');
  const pubPath = path.join(keyDir, 'evidence.pqc.pub');

  let privateKeyPem: string;
  let publicKeyPem: string;

  if (fs.existsSync(privPath)) {
    privateKeyPem = fs.readFileSync(privPath, 'utf8');
    const privKeyObj = crypto.createPrivateKey(privateKeyPem);
    const derivedPub = crypto.createPublicKey(privKeyObj);
    publicKeyPem = derivedPub.export({ format: 'pem', type: 'spki' }).toString();
  } else {
    fs.mkdirSync(keyDir, { recursive: true });
    const kp = crypto.generateKeyPairSync('ml-dsa-65');
    privateKeyPem = kp.privateKey.export({ format: 'pem', type: 'pkcs8' }).toString();
    publicKeyPem = kp.publicKey.export({ format: 'pem', type: 'spki' }).toString();
    fs.writeFileSync(privPath, privateKeyPem, { encoding: 'utf8', mode: 0o600 });
  }

  const spki = deriveSpkiFields(publicKeyPem);
  if (!fs.existsSync(pubPath)) {
    fs.writeFileSync(pubPath, `${publicKeyPem.trim()}\n# sha256:${spki.fingerprintSha256}\n`, 'utf8');
  }

  return {
    privateKeyPem,
    publicKeyPem,
    publicKeySpkiBase64: spki.publicKeySpkiBase64,
    fingerprintSha256: spki.fingerprintSha256,
  };
}

/** Signs canonical manifest bytes with domain separation using NIST ML-DSA-65. */
export function signManifestPqc(manifestBytes: Buffer, privateKeyPem: string): string {
  const privKeyObj = crypto.createPrivateKey(privateKeyPem);
  const payload = Buffer.concat([PQC_DOMAIN_PREFIX, manifestBytes]);
  const sig = crypto.sign(null, payload, privKeyObj);
  return Buffer.from(sig).toString('base64');
}

/** Verifies an ML-DSA-65 manifest signature fail-closed (returns false on any error). */
export function verifyManifestPqc(manifestBytes: Buffer, sigBase64: string, publicKeySpkiBase64: string): boolean {
  try {
    const spkiDer = Buffer.from(publicKeySpkiBase64.trim(), 'base64');
    if (spkiDer.length === 0) return false;
    const pubKeyObj = crypto.createPublicKey({ key: spkiDer, format: 'der', type: 'spki' });
    if (pubKeyObj.asymmetricKeyType !== 'ml-dsa-65') return false;
    const sigBuf = Buffer.from(sigBase64.trim(), 'base64');
    if (sigBuf.length === 0) return false;
    const payload = Buffer.concat([PQC_DOMAIN_PREFIX, manifestBytes]);
    return crypto.verify(null, payload, pubKeyObj, sigBuf);
  } catch {
    return false;
  }
}
