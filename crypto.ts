import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

const DATA_DIR = path.resolve(process.env.SLAYSPHERE_DATA_DIR?.trim() || path.join(process.cwd(), '.data'));

export function ensureDataDir(): string {
  if (!fs.existsSync(DATA_DIR)) {
    fs.mkdirSync(DATA_DIR, { recursive: true, mode: 0o700 });
  }
  return DATA_DIR;
}

let cachedSecret = '';

/**
 * Master secret resolution:
 *  1. SLAYSPHERE_SECRET env var (if you set one, it always wins)
 *  2. otherwise a random secret is generated once and stored in <data dir>/.secret
 *     (permission 600), so the app works with zero configuration and stays readable across restarts.
 * Keep the data folder together with the database; losing .secret makes saved mailbox passwords unreadable.
 */
function resolveSecret(): string {
  if (cachedSecret) return cachedSecret;
  const envSecret = process.env.SLAYSPHERE_SECRET?.trim();
  if (envSecret) {
    cachedSecret = envSecret;
    return cachedSecret;
  }
  const secretPath = path.join(ensureDataDir(), '.secret');
  try {
    const existing = fs.readFileSync(secretPath, 'utf8').trim();
    if (existing) {
      cachedSecret = existing;
      return cachedSecret;
    }
  } catch {
    // not created yet
  }
  const generated = crypto.randomBytes(48).toString('hex');
  fs.writeFileSync(secretPath, generated, { mode: 0o600 });
  cachedSecret = generated;
  return cachedSecret;
}

export function hasSlaySphereSecret(): boolean {
  try {
    return Boolean(resolveSecret());
  } catch {
    return false;
  }
}

export function getMasterKey(): Buffer {
  return crypto.createHash('sha256').update(resolveSecret(), 'utf8').digest();
}

export function encryptSecret(plaintext: string): string {
  if (!plaintext) return '';
  const key = getMasterKey();
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const encrypted = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return `${iv.toString('hex')}:${tag.toString('hex')}:${encrypted.toString('hex')}`;
}

export function decryptSecret(payload: string): string {
  if (!payload) return '';
  const parts = payload.split(':');
  if (parts.length !== 3) return '';
  const [ivHex, tagHex, dataHex] = parts;
  const key = getMasterKey();
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, Buffer.from(ivHex, 'hex'));
  decipher.setAuthTag(Buffer.from(tagHex, 'hex'));
  const decrypted = Buffer.concat([decipher.update(Buffer.from(dataHex, 'hex')), decipher.final()]);
  return decrypted.toString('utf8');
}

export function hashPasscode(passcode: string): string {
  const salt = crypto.randomBytes(16).toString('hex');
  const hash = crypto.scryptSync(passcode, salt, 64).toString('hex');
  return `${salt}:${hash}`;
}

export function verifyPasscode(passcode: string, stored: string): boolean {
  const parts = stored.split(':');
  if (parts.length !== 2) return false;
  const [salt, originalHex] = parts;
  const derived = crypto.scryptSync(passcode, salt, 64);
  const original = Buffer.from(originalHex, 'hex');
  if (derived.length !== original.length) return false;
  return crypto.timingSafeEqual(derived, original);
}

export function hashToken(token: string): string {
  return crypto.createHash('sha256').update(token).digest('hex');
}

export function encryptBackupPayload(data: unknown, passphrase?: string): string {
  const secretInput = passphrase?.trim() ? passphrase.trim() : getMasterKey().toString('hex');
  const salt = crypto.randomBytes(16);
  const key = crypto.pbkdf2Sync(secretInput, salt, 120000, 32, 'sha256');
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const json = JSON.stringify(data);
  const encrypted = Buffer.concat([cipher.update(json, 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return JSON.stringify({
    format: 'slaysphere-backup-v1',
    encryptedAt: new Date().toISOString(),
    usesCustomPassphrase: Boolean(passphrase?.trim()),
    salt: salt.toString('hex'),
    iv: iv.toString('hex'),
    tag: tag.toString('hex'),
    ciphertext: encrypted.toString('base64'),
  });
}

export function decryptBackupPayload(bundleText: string, passphrase?: string): unknown {
  const parsed = JSON.parse(bundleText) as {
    format?: string;
    salt?: string;
    iv?: string;
    tag?: string;
    ciphertext?: string;
  };
  if (!parsed || parsed.format !== 'slaysphere-backup-v1' || !parsed.salt || !parsed.iv || !parsed.tag || !parsed.ciphertext) {
    throw new Error('Unsupported or corrupted backup format');
  }
  const secretInput = passphrase?.trim() ? passphrase.trim() : getMasterKey().toString('hex');
  const salt = Buffer.from(parsed.salt, 'hex');
  const iv = Buffer.from(parsed.iv, 'hex');
  const tag = Buffer.from(parsed.tag, 'hex');
  const ciphertext = Buffer.from(parsed.ciphertext, 'base64');
  const key = crypto.pbkdf2Sync(secretInput, salt, 120000, 32, 'sha256');
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
  decipher.setAuthTag(tag);
  const decrypted = Buffer.concat([decipher.update(ciphertext), decipher.final()]).toString('utf8');
  return JSON.parse(decrypted);
}
