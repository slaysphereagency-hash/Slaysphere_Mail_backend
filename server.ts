import 'dotenv/config';
import express, { type NextFunction, type Request, type Response } from 'express';
import crypto from 'node:crypto';
import {
  decryptSecret,
  encryptSecret,
  hasSlaySphereSecret,
  hashPasscode,
  hashToken,
  verifyPasscode,
} from './crypto.ts';
import {
  buildSignatureText,
  checkDbHealth,
  getAllSettings,
  getDb,
  getSetting,
  initDatabase,
  setSetting,
} from './db.ts';
import {
  deleteEmailOnServer,
  fetchAttachmentFromServer,
  sendMailForAccount,
  setEmailReadFlagOnServer,
  syncAccountInbox,
  testAccountConnection,
  type AccountRow,
} from './mail.ts';
import { restoreBackupData, runBackupNow, scheduleAutoBackup } from './backup.ts';
import {
  buildSlaySphereSystemPrompt,
  generateAiWithFallback,
  getAiStatus,
  getGeminiModel,
  testAiProvider,
  validateCursorGrokBaseUrl,
  type AiProviderId,
} from './ai.ts';
import { startBackgroundWorkers } from './worker.ts';
import { seedAccountsFromEnv } from './seed.ts';

const PORT = Number(process.env.PORT) || 3000;
const SESSION_COOKIE = 'slaysphere_session';
const SESSION_MAX_AGE_SEC = 90 * 24 * 60 * 60; // 90 days persistent session

function parseCookies(req: Request): Record<string, string> {
  const header = req.headers.cookie || '';
  const result: Record<string, string> = {};
  for (const part of header.split(';')) {
    const idx = part.indexOf('=');
    if (idx === -1) continue;
    const key = part.slice(0, idx).trim();
    const val = decodeURIComponent(part.slice(idx + 1).trim());
    result[key] = val;
  }
  return result;
}

function isHttpsRequest(res: Response): boolean {
  return Boolean(res.req?.secure) || Boolean(process.env.APP_URL?.startsWith('https://'));
}

function setSessionCookie(res: Response, rawToken: string): void {
  const isProdHttps = isHttpsRequest(res);
  const parts = [
    `${SESSION_COOKIE}=${encodeURIComponent(rawToken)}`,
    'Path=/',
    'HttpOnly',
    `Max-Age=${SESSION_MAX_AGE_SEC}`,
  ];
  if (isProdHttps) {
    parts.push('Secure', 'SameSite=None', 'Partitioned');
  } else {
    parts.push('SameSite=Lax');
  }
  res.setHeader('Set-Cookie', parts.join('; '));
}

function clearSessionCookie(res: Response): void {
  const isProdHttps = isHttpsRequest(res);
  const parts = [`${SESSION_COOKIE}=`, 'Path=/', 'HttpOnly', 'Max-Age=0'];
  if (isProdHttps) {
    parts.push('Secure', 'SameSite=None', 'Partitioned');
  } else {
    parts.push('SameSite=Lax');
  }
  res.setHeader('Set-Cookie', parts.join('; '));
}

function createPersistentSession(res: Response): string {
  const db = getDb();
  const rawToken = crypto.randomBytes(32).toString('hex');
  const tokenHash = hashToken(rawToken);
  const now = new Date();
  const expires = new Date(now.getTime() + SESSION_MAX_AGE_SEC * 1000);
  db.prepare('INSERT INTO sessions (token_hash, created_at, expires_at, last_seen_at) VALUES (?, ?, ?, ?)').run(
    tokenHash,
    now.toISOString(),
    expires.toISOString(),
    now.toISOString()
  );
  setSessionCookie(res, rawToken);
  return rawToken;
}

function extractAuthToken(req: Request): string {
  const authHeader = req.headers.authorization || '';
  if (authHeader.startsWith('Bearer ')) {
    const bearer = authHeader.slice(7).trim();
    if (bearer) return bearer;
  }
  const cookies = parseCookies(req);
  return cookies[SESSION_COOKIE] || '';
}

function isAuthenticated(req: Request): boolean {
  const db = getDb();
  const rawToken = extractAuthToken(req);
  if (!rawToken) return false;
  const tokenHash = hashToken(rawToken);
  const row = db
    .prepare('SELECT id, expires_at FROM sessions WHERE token_hash = ?')
    .get(tokenHash) as { id: number; expires_at: string } | undefined;
  if (!row) return false;
  if (Date.now() > Date.parse(row.expires_at)) {
    db.prepare('DELETE FROM sessions WHERE id = ?').run(row.id);
    return false;
  }
  db.prepare('UPDATE sessions SET last_seen_at = ? WHERE id = ?').run(new Date().toISOString(), row.id);
  return true;
}

function requireAuth(req: Request, res: Response, next: NextFunction): void {
  if (!isAuthenticated(req)) {
    res.status(401).json({ error: 'Authentication required' });
    return;
  }
  if (['POST', 'PUT', 'PATCH', 'DELETE'].includes(req.method)) {
    const xrw = req.headers['x-requested-with'];
    if (xrw !== 'SlaySphere') {
      res.status(403).json({ error: 'Missing required request verification header' });
      return;
    }
  }
  next();
}

function sanitizeAccountRow(row: AccountRow) {
  return {
    id: row.id,
    email: row.email,
    display_name: row.display_name,
    provider: row.provider,
    imap_host: row.imap_host,
    imap_port: row.imap_port,
    imap_security: row.imap_security,
    smtp_host: row.smtp_host,
    smtp_port: row.smtp_port,
    smtp_security: row.smtp_security,
    username: row.username,
    hasPassword: Boolean(row.password_enc),
    skip_cert_check: Boolean(row.skip_cert_check),
    status: row.status,
    last_error: row.last_error,
    last_sync_at: row.last_sync_at,
    unread_count: row.unread_count,
  };
}

function isValidEmail(email: string): boolean {
  return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email.trim());
}

function getAllowedOrigins(): Set<string> {
  const allowed = new Set<string>();
  const rawCors = (process.env.CORS_ALLOWED_ORIGINS || '').trim();
  for (const item of rawCors.split(',')) {
    const trimmed = item.trim().replace(/\/+$/, '');
    if (trimmed && trimmed !== '*') {
      try {
        allowed.add(new URL(trimmed).origin);
      } catch {
        // skip invalid origin entry
      }
    }
  }
  const appUrl = (process.env.APP_URL || '').trim();
  if (appUrl && appUrl !== 'MY_APP_URL') {
    try {
      allowed.add(new URL(appUrl).origin);
    } catch {
      // ignore invalid APP_URL
    }
  }
  return allowed;
}

function isSameOriginRequest(req: Request, origin: string): boolean {
  const host = (req.get('x-forwarded-host') || req.get('host') || '').trim();
  if (!host) return false;
  const proto = (req.get('x-forwarded-proto') || req.protocol || 'http').split(',')[0].trim();
  return origin === `${proto}://${host}` || origin === `https://${host}` || origin === `http://${host}`;
}

async function startServer() {
  const app = express();
  app.set('trust proxy', 1);
  app.use(express.json({ limit: '10mb' }));

  const allowedOrigins = getAllowedOrigins();
  app.use('/api', (req, res, next) => {
    const origin = req.headers.origin;
    if (origin) {
      const sameOrigin = isSameOriginRequest(req, origin);
      const explicitAllowed = allowedOrigins.has(origin);
      if (!sameOrigin && !explicitAllowed) {
        if (req.method === 'OPTIONS') {
          res.status(403).end();
          return;
        }
        res.status(403).json({
          error: `Origin "${origin}" is not in CORS_ALLOWED_ORIGINS on this backend.`,
        });
        return;
      }
      res.setHeader('Access-Control-Allow-Origin', origin);
      res.setHeader('Vary', 'Origin');
      res.setHeader('Access-Control-Allow-Credentials', 'true');
      res.setHeader('Access-Control-Allow-Methods', 'GET, POST, PUT, PATCH, DELETE, OPTIONS');
      res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization, X-Requested-With');
      if (req.method === 'OPTIONS') {
        res.status(204).end();
        return;
      }
    }
    next();
  });

  // PWABuilder Digital Asset Links route (must come before Vite/SPA catch-all)
  app.get('/.well-known/assetlinks.json', (_req, res) => {
    const raw = (process.env.ASSETLINKS_JSON || '').trim();
    if (!raw) {
      res.status(404).json({
        error: 'ASSETLINKS_JSON environment variable is not configured.',
      });
      return;
    }
    try {
      const parsed = JSON.parse(raw);
      res.setHeader('Content-Type', 'application/json; charset=utf-8');
      res.setHeader('Cache-Control', 'public, max-age=300');
      res.status(200).send(JSON.stringify(parsed, null, 2));
    } catch {
      res.status(500).json({
        error: 'ASSETLINKS_JSON environment variable does not contain valid JSON.',
      });
    }
  });

  const secretPresent = hasSlaySphereSecret();
  let dbStarted = false;
  let startupError = '';

  if (!secretPresent) {
    startupError =
      'Server could not create or read its encryption secret. Check that the data folder is writable.';
    console.error(`FATAL: ${startupError}`);
  } else {
    try {
      initDatabase();
      seedAccountsFromEnv();
      dbStarted = true;
    } catch (err) {
      startupError = err instanceof Error ? err.message : 'Failed to initialize database';
      console.error(`FATAL: ${startupError}`);
      // If a second instance tried to boot while another instance owns the lock, exit non-zero
      if (startupError.includes('Another SlaySphere Mail server instance')) {
        process.exit(1);
      }
    }
  }

  // Gate all /api/* routes if SLAYSPHERE_SECRET is missing or DB refused to start
  app.use('/api', (req, res, next) => {
    if (!secretPresent || !dbStarted) {
      res.status(503).json({
        ok: false,
        missingSecret: !secretPresent,
        error: startupError || 'SlaySphere Mail server refused to start.',
      });
      return;
    }
    next();
  });

  // Health endpoint
  app.get('/api/health', (_req, res) => {
    res.json({
      ok: checkDbHealth(),
      pid: process.pid,
      time: new Date().toISOString(),
    });
  });

  // --- Auth & First-Run Setup ---
  app.get('/api/auth/status', (req, res) => {
    const db = getDb();
    const envPass = (process.env.SLAYSPHERE_PASSCODE || '').trim();
    const authRow = db.prepare('SELECT * FROM auth_config WHERE id = 1').get() as
      | { passcode_hash: string; app_lock_enabled: number; app_lock_pin_hash: string }
      | undefined;
    const configured = Boolean(envPass || authRow?.passcode_hash);
    const authenticated = isAuthenticated(req);
    res.json({
      configured,
      authenticated,
      envPasscodeActive: Boolean(envPass),
      appLockEnabled: Boolean(authRow?.app_lock_enabled),
    });
  });

  app.post('/api/auth/setup', (req, res) => {
    if (req.headers['x-requested-with'] !== 'SlaySphere') {
      res.status(403).json({ error: 'Invalid request header' });
      return;
    }
    const db = getDb();
    const envPass = (process.env.SLAYSPHERE_PASSCODE || '').trim();
    const existing = db.prepare('SELECT id FROM auth_config WHERE id = 1').get();
    if (envPass || existing) {
      res.status(409).json({ error: 'Passcode is already configured. Please sign in.' });
      return;
    }
    const passcode = String(req.body?.passcode || '').trim();
    if (passcode.length < 4) {
      res.status(400).json({ error: 'Passcode must be at least 4 characters.' });
      return;
    }
    const now = new Date().toISOString();
    db.prepare(
      'INSERT INTO auth_config (id, passcode_hash, app_lock_enabled, app_lock_pin_hash, created_at, updated_at) VALUES (1, ?, 0, ?, ?, ?)'
    ).run(hashPasscode(passcode), '', now, now);

    const sessionToken = createPersistentSession(res);
    res.json({ ok: true, sessionToken });
  });

  app.post('/api/auth/login', (req, res) => {
    if (req.headers['x-requested-with'] !== 'SlaySphere') {
      res.status(403).json({ error: 'Invalid request header' });
      return;
    }
    const db = getDb();
    const passcode = String(req.body?.passcode || '').trim();
    const envPass = (process.env.SLAYSPHERE_PASSCODE || '').trim();
    const authRow = db.prepare('SELECT passcode_hash FROM auth_config WHERE id = 1').get() as
      | { passcode_hash: string }
      | undefined;

    if (envPass) {
      const a = Buffer.from(passcode);
      const b = Buffer.from(envPass);
      if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
        res.status(401).json({ error: 'Incorrect passcode.' });
        return;
      }
    } else if (authRow?.passcode_hash) {
      if (!verifyPasscode(passcode, authRow.passcode_hash)) {
        res.status(401).json({ error: 'Incorrect passcode.' });
        return;
      }
    } else {
      res.status(400).json({ error: 'App is not set up yet.' });
      return;
    }

    const sessionToken = createPersistentSession(res);
    res.json({ ok: true, sessionToken });
  });

  app.post('/api/auth/verify-pin', requireAuth, (req, res) => {
    const db = getDb();
    const pin = String(req.body?.pin || '').trim();
    const authRow = db.prepare('SELECT app_lock_pin_hash FROM auth_config WHERE id = 1').get() as
      | { app_lock_pin_hash: string }
      | undefined;
    if (!authRow?.app_lock_pin_hash) {
      res.json({ ok: true });
      return;
    }
    if (!verifyPasscode(pin, authRow.app_lock_pin_hash)) {
      res.status(401).json({ error: 'Incorrect App Lock PIN.' });
      return;
    }
    res.json({ ok: true });
  });

  app.post('/api/auth/logout', requireAuth, (req, res) => {
    const db = getDb();
    const rawToken = extractAuthToken(req);
    if (rawToken) {
      db.prepare('DELETE FROM sessions WHERE token_hash = ?').run(hashToken(rawToken));
    }
    clearSessionCookie(res);
    res.json({ ok: true });
  });

  // --- Accounts ---
  app.get('/api/accounts', requireAuth, (_req, res) => {
    const db = getDb();
    const rows = db.prepare('SELECT * FROM accounts ORDER BY id ASC').all() as AccountRow[];
    res.json({ accounts: rows.map(sanitizeAccountRow) });
  });

  app.post('/api/accounts', requireAuth, (req, res) => {
    const db = getDb();
    const b = req.body || {};
    const email = String(b.email || '').trim().toLowerCase();
    if (!isValidEmail(email)) {
      res.status(400).json({ error: 'Valid email address is required.' });
      return;
    }
    const imapHost = String(b.imap_host || '').trim();
    const smtpHost = String(b.smtp_host || '').trim();
    const password = String(b.password || '');
    if (!imapHost || !smtpHost || !password) {
      res.status(400).json({ error: 'IMAP host, SMTP host, and password are required.' });
      return;
    }
    const now = new Date().toISOString();
    const passwordEnc = encryptSecret(password);
    try {
      const info = db
        .prepare(
          `INSERT INTO accounts (
            email, display_name, provider, imap_host, imap_port, imap_security,
            smtp_host, smtp_port, smtp_security, username, password_enc, skip_cert_check,
            status, last_error, created_at, updated_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'not_tested', '', ?, ?)`
        )
        .run(
          email,
          String(b.display_name || 'Pratik').trim(),
          String(b.provider || 'custom'),
          imapHost,
          Number(b.imap_port) || 993,
          String(b.imap_security || 'ssl'),
          smtpHost,
          Number(b.smtp_port) || 465,
          String(b.smtp_security || 'ssl'),
          String(b.username || email).trim(),
          passwordEnc,
          b.skip_cert_check ? 1 : 0,
          now,
          now
        );
      const row = db.prepare('SELECT * FROM accounts WHERE id = ?').get(info.lastInsertRowid) as AccountRow;
      scheduleAutoBackup();
      res.json({ account: sanitizeAccountRow(row) });
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Failed to save account';
      res.status(400).json({ error: msg.includes('UNIQUE') ? 'This email account is already added.' : msg });
    }
  });

  app.put('/api/accounts/:id', requireAuth, (req, res) => {
    const db = getDb();
    const id = Number(req.params.id);
    const existing = db.prepare('SELECT * FROM accounts WHERE id = ?').get(id) as AccountRow | undefined;
    if (!existing) {
      res.status(404).json({ error: 'Account not found' });
      return;
    }
    const b = req.body || {};
    const email = String(b.email || existing.email).trim().toLowerCase();
    const passwordEnc = b.password ? encryptSecret(String(b.password)) : existing.password_enc;
    const now = new Date().toISOString();

    db.prepare(
      `UPDATE accounts SET
        email = ?, display_name = ?, provider = ?, imap_host = ?, imap_port = ?, imap_security = ?,
        smtp_host = ?, smtp_port = ?, smtp_security = ?, username = ?, password_enc = ?,
        skip_cert_check = ?, updated_at = ?
       WHERE id = ?`
    ).run(
      email,
      String(b.display_name ?? existing.display_name).trim(),
      String(b.provider ?? existing.provider),
      String(b.imap_host ?? existing.imap_host).trim(),
      Number(b.imap_port ?? existing.imap_port) || 993,
      String(b.imap_security ?? existing.imap_security),
      String(b.smtp_host ?? existing.smtp_host).trim(),
      Number(b.smtp_port ?? existing.smtp_port) || 465,
      String(b.smtp_security ?? existing.smtp_security),
      String(b.username ?? existing.username).trim(),
      passwordEnc,
      b.skip_cert_check !== undefined ? (b.skip_cert_check ? 1 : 0) : existing.skip_cert_check,
      now,
      id
    );

    const updated = db.prepare('SELECT * FROM accounts WHERE id = ?').get(id) as AccountRow;
    scheduleAutoBackup();
    res.json({ account: sanitizeAccountRow(updated) });
  });

  app.delete('/api/accounts/:id', requireAuth, (req, res) => {
    const db = getDb();
    db.prepare('DELETE FROM accounts WHERE id = ?').run(Number(req.params.id));
    scheduleAutoBackup();
    res.json({ ok: true });
  });

  app.post('/api/accounts/test', requireAuth, async (req, res) => {
    const db = getDb();
    const b = req.body || {};
    let payload: Parameters<typeof testAccountConnection>[0];

    if (b.id && !b.password) {
      const existing = db.prepare('SELECT * FROM accounts WHERE id = ?').get(Number(b.id)) as AccountRow | undefined;
      if (!existing) {
        res.status(404).json({ error: 'Account not found' });
        return;
      }
      payload = {
        email: String(b.email || existing.email).trim(),
        display_name: String(b.display_name ?? existing.display_name),
        imap_host: String(b.imap_host || existing.imap_host),
        imap_port: Number(b.imap_port || existing.imap_port),
        imap_security: String(b.imap_security || existing.imap_security),
        smtp_host: String(b.smtp_host || existing.smtp_host),
        smtp_port: Number(b.smtp_port || existing.smtp_port),
        smtp_security: String(b.smtp_security || existing.smtp_security),
        username: String(b.username || existing.username || existing.email),
        password: decryptSecret(existing.password_enc),
        skip_cert_check:
          b.skip_cert_check !== undefined ? Boolean(b.skip_cert_check) : Boolean(existing.skip_cert_check),
      };
    } else {
      payload = {
        email: String(b.email || '').trim(),
        display_name: String(b.display_name || ''),
        imap_host: String(b.imap_host || '').trim(),
        imap_port: Number(b.imap_port) || 993,
        imap_security: String(b.imap_security || 'ssl'),
        smtp_host: String(b.smtp_host || '').trim(),
        smtp_port: Number(b.smtp_port) || 465,
        smtp_security: String(b.smtp_security || 'ssl'),
        username: String(b.username || b.email || '').trim(),
        password: String(b.password || ''),
        skip_cert_check: Boolean(b.skip_cert_check),
      };
    }

    if (!payload.email || !payload.imap_host || !payload.smtp_host || !payload.password) {
      res.status(400).json({ ok: false, imapOk: false, smtpOk: false, message: 'Fill in email, hosts, and password first.' });
      return;
    }

    const result = await testAccountConnection(payload);
    if (b.id) {
      const now = new Date().toISOString();
      db.prepare('UPDATE accounts SET status = ?, last_error = ?, updated_at = ? WHERE id = ?').run(
        result.ok ? 'connected' : 'failed',
        result.ok ? '' : result.message,
        now,
        Number(b.id)
      );
      if (result.ok) scheduleAutoBackup();
    }
    res.json(result);
  });

  app.post('/api/accounts/:id/sync', requireAuth, async (req, res) => {
    const result = await syncAccountInbox(Number(req.params.id), 40);
    res.json(result);
  });

  app.post('/api/sync-all', requireAuth, async (_req, res) => {
    const db = getDb();
    const accounts = db.prepare('SELECT id, email FROM accounts ORDER BY id ASC').all() as Array<{
      id: number;
      email: string;
    }>;
    const results = await Promise.all(
      accounts.map(async (acct) => {
        const r = await syncAccountInbox(acct.id, 35);
        return { accountId: acct.id, email: acct.email, ...r };
      })
    );
    res.json({ results });
  });

  // --- Unified Inbox & Emails ---
  app.get('/api/emails', requireAuth, (req, res) => {
    const db = getDb();
    const accountId = req.query.accountId ? Number(req.query.accountId) : null;
    const search = String(req.query.search || '').trim();
    const unreadOnly = req.query.unreadOnly === 'true';
    const limit = Math.min(100, Math.max(10, Number(req.query.limit) || 50));
    const offset = Math.max(0, Number(req.query.offset) || 0);

    const conditions: string[] = ["e.folder = 'INBOX'"];
    const params: unknown[] = [];

    if (accountId) {
      conditions.push('e.account_id = ?');
      params.push(accountId);
    }
    if (unreadOnly) {
      conditions.push('e.is_read = 0');
    }
    if (search) {
      conditions.push(
        '(e.subject LIKE ? OR e.from_name LIKE ? OR e.from_email LIKE ? OR e.text_body LIKE ? OR e.brand_label LIKE ?)'
      );
      const q = `%${search}%`;
      params.push(q, q, q, q, q);
    }

    const where = conditions.join(' AND ');
    const rows = db
      .prepare(
        `SELECT e.id, e.account_id, a.email as account_email, a.display_name as account_display_name,
                e.uid, e.message_id, e.from_name, e.from_email, e.to_addresses, e.cc_addresses,
                e.subject, e.snippet, e.date_iso, e.is_read, e.is_starred, e.has_attachments,
                e.attachments_json, e.brand_label
         FROM emails e
         JOIN accounts a ON a.id = e.account_id
         WHERE ${where}
         ORDER BY e.date_iso DESC
         LIMIT ? OFFSET ?`
      )
      .all(...params, limit, offset);

    res.json({ emails: rows });
  });

  app.get('/api/emails/:id', requireAuth, (req, res) => {
    const db = getDb();
    const row = db
      .prepare(
        `SELECT e.*, a.email as account_email, a.display_name as account_display_name
         FROM emails e
         JOIN accounts a ON a.id = e.account_id
         WHERE e.id = ?`
      )
      .get(Number(req.params.id));
    if (!row) {
      res.status(404).json({ error: 'Email not found' });
      return;
    }
    res.json({ email: row });
  });

  app.patch('/api/emails/:id/read', requireAuth, async (req, res) => {
    try {
      await setEmailReadFlagOnServer(Number(req.params.id), Boolean(req.body?.isRead));
      res.json({ ok: true });
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Failed to update read status' });
    }
  });

  app.patch('/api/emails/:id/label', requireAuth, (req, res) => {
    const db = getDb();
    const label = String(req.body?.brandLabel || '').trim();
    db.prepare('UPDATE emails SET brand_label = ? WHERE id = ?').run(label, Number(req.params.id));
    res.json({ ok: true, brandLabel: label });
  });

  app.delete('/api/emails/:id', requireAuth, async (req, res) => {
    try {
      await deleteEmailOnServer(Number(req.params.id));
      res.json({ ok: true });
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Failed to delete email' });
    }
  });

  app.get('/api/emails/:id/attachments/:index', requireAuth, async (req, res) => {
    try {
      const att = await fetchAttachmentFromServer(Number(req.params.id), Number(req.params.index));
      const safeName = att.filename.replace(/["\r\n]/g, '_');
      res.setHeader('Content-Type', att.contentType);
      res.setHeader('Content-Disposition', `attachment; filename="${safeName}"`);
      res.send(att.content);
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Failed to download attachment' });
    }
  });

  app.post('/api/emails/send', requireAuth, async (req, res) => {
    const db = getDb();
    const b = req.body || {};
    const accountId = Number(b.accountId);
    const to = String(b.to || '').trim();
    const cc = String(b.cc || '').trim();
    const subject = String(b.subject || '').trim();
    const text = String(b.text || '');

    if (!accountId || !to || !subject) {
      res.status(400).json({ error: 'From account, To recipient, and Subject are required.' });
      return;
    }

    try {
      const result = await sendMailForAccount(accountId, {
        to,
        cc: cc || undefined,
        subject,
        text,
        inReplyTo: b.inReplyTo ? String(b.inReplyTo) : undefined,
        references: b.references ? String(b.references) : undefined,
      });
      if (b.draftId) {
        db.prepare('DELETE FROM drafts WHERE id = ?').run(Number(b.draftId));
      }
      res.json({ ok: true, messageId: result.messageId });
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Failed to send email' });
    }
  });

  // --- Drafts ---
  app.get('/api/drafts', requireAuth, (_req, res) => {
    const drafts = getDb().prepare('SELECT * FROM drafts ORDER BY updated_at DESC').all();
    res.json({ drafts });
  });

  app.post('/api/drafts', requireAuth, (req, res) => {
    const db = getDb();
    const b = req.body || {};
    const now = new Date().toISOString();
    if (b.id) {
      db.prepare(
        'UPDATE drafts SET account_id = ?, to_addresses = ?, cc_addresses = ?, subject = ?, body = ?, reply_to_email_id = ?, updated_at = ? WHERE id = ?'
      ).run(
        b.accountId ? Number(b.accountId) : null,
        String(b.to || ''),
        String(b.cc || ''),
        String(b.subject || ''),
        String(b.body || ''),
        b.replyToEmailId ? Number(b.replyToEmailId) : null,
        now,
        Number(b.id)
      );
      res.json({ id: Number(b.id) });
      return;
    }
    const info = db
      .prepare(
        'INSERT INTO drafts (account_id, to_addresses, cc_addresses, subject, body, reply_to_email_id, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)'
      )
      .run(
        b.accountId ? Number(b.accountId) : null,
        String(b.to || ''),
        String(b.cc || ''),
        String(b.subject || ''),
        String(b.body || ''),
        b.replyToEmailId ? Number(b.replyToEmailId) : null,
        now
      );
    res.json({ id: Number(info.lastInsertRowid) });
  });

  app.delete('/api/drafts/:id', requireAuth, (req, res) => {
    getDb().prepare('DELETE FROM drafts WHERE id = ?').run(Number(req.params.id));
    res.json({ ok: true });
  });

  // --- Templates ---
  app.get('/api/templates', requireAuth, (_req, res) => {
    const templates = getDb().prepare('SELECT * FROM templates ORDER BY is_default DESC, id DESC').all();
    res.json({ templates });
  });

  app.post('/api/templates', requireAuth, (req, res) => {
    const db = getDb();
    const b = req.body || {};
    const name = String(b.name || '').trim();
    const subject = String(b.subject || '').trim();
    const body = String(b.body || '').trim();
    if (!name || !subject || !body) {
      res.status(400).json({ error: 'Template name, subject, and body are required.' });
      return;
    }
    const now = new Date().toISOString();
    const info = db
      .prepare('INSERT INTO templates (name, subject, body, is_default, created_at, updated_at) VALUES (?, ?, ?, 0, ?, ?)')
      .run(name, subject, body, now, now);
    scheduleAutoBackup();
    res.json({ id: Number(info.lastInsertRowid) });
  });

  app.delete('/api/templates/:id', requireAuth, (req, res) => {
    getDb().prepare('DELETE FROM templates WHERE id = ?').run(Number(req.params.id));
    scheduleAutoBackup();
    res.json({ ok: true });
  });

  // --- Campaigns ---
  app.get('/api/campaigns', requireAuth, (_req, res) => {
    const campaigns = getDb().prepare('SELECT * FROM campaigns ORDER BY id DESC').all();
    res.json({ campaigns });
  });

  app.get('/api/campaigns/:id', requireAuth, (req, res) => {
    const db = getDb();
    const id = Number(req.params.id);
    const campaign = db.prepare('SELECT * FROM campaigns WHERE id = ?').get(id);
    if (!campaign) {
      res.status(404).json({ error: 'Campaign not found' });
      return;
    }
    const recipients = db
      .prepare(
        `SELECT cr.*, a.email as sender_email
         FROM campaign_recipients cr
         LEFT JOIN accounts a ON a.id = cr.sender_account_id
         WHERE cr.campaign_id = ?
         ORDER BY cr.id ASC`
      )
      .all(id);
    res.json({ campaign, recipients });
  });

  app.post('/api/campaigns', requireAuth, (req, res) => {
    const db = getDb();
    const b = req.body || {};
    const name = String(b.name || '').trim() || `Outreach ${new Date().toLocaleDateString('en-IN')}`;
    const subject = String(b.subject || '').trim();
    const body = String(b.body || '').trim();
    const rawRecipients: Array<{ email: string; name?: string; brand?: string }> = Array.isArray(b.recipients)
      ? b.recipients
      : [];
    const senderIds: number[] = Array.isArray(b.senderAccountIds)
      ? b.senderAccountIds.map(Number).filter(Boolean)
      : [];

    if (!subject || !body) {
      res.status(400).json({ error: 'Campaign subject and body are required.' });
      return;
    }
    if (senderIds.length === 0) {
      res.status(400).json({ error: 'Select at least one sender mailbox.' });
      return;
    }

    const seen = new Set<string>();
    const validList: Array<{ email: string; name: string; brand: string }> = [];
    let skippedCount = 0;

    for (const item of rawRecipients) {
      const email = String(item.email || '').trim().toLowerCase();
      if (!isValidEmail(email) || seen.has(email)) {
        skippedCount++;
        continue;
      }
      seen.add(email);
      validList.push({
        email,
        name: String(item.name || '').trim(),
        brand: String(item.brand || '').trim(),
      });
      if (validList.length >= 300) break;
    }

    if (rawRecipients.length > 300) {
      skippedCount += rawRecipients.length - 300;
    }

    if (validList.length === 0) {
      res.status(400).json({ error: 'No valid unique email recipients found.' });
      return;
    }

    const now = new Date().toISOString();
    const scheduledFor = String(b.scheduledFor || '').trim();
    const initialStatus = scheduledFor && Date.parse(scheduledFor) > Date.now() ? 'scheduled' : 'running';

    const info = db
      .prepare(
        `INSERT INTO campaigns (
          name, subject, body, common_cc, include_opt_out, sender_account_ids_json,
          delay_seconds, status, scheduled_for, follow_up_days, follow_up_subject, follow_up_body,
          total_recipients, skipped_count, created_at, started_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .run(
        name,
        subject,
        body,
        String(b.commonCc || '').trim(),
        b.includeOptOut === false ? 0 : 1,
        JSON.stringify(senderIds),
        Math.max(1, Math.min(120, Number(b.delaySeconds) || 3)),
        initialStatus,
        scheduledFor,
        Math.max(0, Number(b.followUpDays ?? 3)),
        String(b.followUpSubject || '').trim(),
        String(b.followUpBody || '').trim(),
        validList.length,
        skippedCount,
        now,
        initialStatus === 'running' ? now : ''
      );

    const campaignId = Number(info.lastInsertRowid);
    const insertRec = db.prepare(
      'INSERT INTO campaign_recipients (campaign_id, email, name, brand) VALUES (?, ?, ?, ?)'
    );
    const tx = db.transaction((items: typeof validList) => {
      for (const r of items) {
        insertRec.run(campaignId, r.email, r.name, r.brand);
      }
    });
    tx(validList);
    scheduleAutoBackup();

    res.json({ id: campaignId, status: initialStatus, totalRecipients: validList.length, skippedCount });
  });

  app.post('/api/campaigns/:id/retry', requireAuth, (req, res) => {
    const db = getDb();
    const id = Number(req.params.id);
    const reset = db
      .prepare("UPDATE campaign_recipients SET status = 'pending', error = '' WHERE campaign_id = ? AND status = 'failed'")
      .run(id);
    if (reset.changes > 0) {
      db.prepare("UPDATE campaigns SET status = 'running', failed_count = 0 WHERE id = ?").run(id);
      scheduleAutoBackup();
    }
    res.json({ ok: true, retried: reset.changes });
  });

  app.post('/api/campaigns/:id/pause', requireAuth, (req, res) => {
    getDb().prepare("UPDATE campaigns SET status = 'paused' WHERE id = ? AND status = 'running'").run(Number(req.params.id));
    scheduleAutoBackup();
    res.json({ ok: true });
  });

  app.post('/api/campaigns/:id/resume', requireAuth, (req, res) => {
    getDb().prepare("UPDATE campaigns SET status = 'running' WHERE id = ? AND status = 'paused'").run(Number(req.params.id));
    scheduleAutoBackup();
    res.json({ ok: true });
  });

  app.delete('/api/campaigns/:id', requireAuth, (req, res) => {
    getDb().prepare('DELETE FROM campaigns WHERE id = ?').run(Number(req.params.id));
    scheduleAutoBackup();
    res.json({ ok: true });
  });

  // --- Tasks ---
  app.get('/api/tasks', requireAuth, (_req, res) => {
    const tasks = getDb()
      .prepare(
        `SELECT t.*, e.subject as linked_email_subject, c.name as linked_campaign_name
         FROM tasks t
         LEFT JOIN emails e ON e.id = t.linked_email_id
         LEFT JOIN campaigns c ON c.id = t.linked_campaign_id
         ORDER BY t.completed ASC, CASE WHEN t.due_date = '' THEN 1 ELSE 0 END, t.due_date ASC, t.id DESC`
      )
      .all();
    res.json({ tasks });
  });

  app.post('/api/tasks', requireAuth, (req, res) => {
    const db = getDb();
    const b = req.body || {};
    const title = String(b.title || '').trim();
    if (!title) {
      res.status(400).json({ error: 'Task title is required.' });
      return;
    }
    const now = new Date().toISOString();
    const info = db
      .prepare(
        'INSERT INTO tasks (title, notes, due_date, assignee, completed, linked_email_id, linked_campaign_id, created_at) VALUES (?, ?, ?, ?, 0, ?, ?, ?)'
      )
      .run(
        title,
        String(b.notes || ''),
        String(b.dueDate || ''),
        String(b.assignee || 'Pratik'),
        b.linkedEmailId ? Number(b.linkedEmailId) : null,
        b.linkedCampaignId ? Number(b.linkedCampaignId) : null,
        now
      );
    scheduleAutoBackup();
    res.json({ id: Number(info.lastInsertRowid) });
  });

  app.patch('/api/tasks/:id', requireAuth, (req, res) => {
    const db = getDb();
    const id = Number(req.params.id);
    const b = req.body || {};
    if (b.completed !== undefined) {
      db.prepare('UPDATE tasks SET completed = ?, completed_at = ? WHERE id = ?').run(
        b.completed ? 1 : 0,
        b.completed ? new Date().toISOString() : '',
        id
      );
    }
    if (b.reminded !== undefined) {
      db.prepare('UPDATE tasks SET reminded = ? WHERE id = ?').run(b.reminded ? 1 : 0, id);
    }
    if (b.title !== undefined) {
      db.prepare('UPDATE tasks SET title = ?, notes = ?, due_date = ?, assignee = ? WHERE id = ?').run(
        String(b.title),
        String(b.notes || ''),
        String(b.dueDate || ''),
        String(b.assignee || 'Pratik'),
        id
      );
    }
    scheduleAutoBackup();
    res.json({ ok: true });
  });

  app.delete('/api/tasks/:id', requireAuth, (req, res) => {
    getDb().prepare('DELETE FROM tasks WHERE id = ?').run(Number(req.params.id));
    scheduleAutoBackup();
    res.json({ ok: true });
  });

  // --- Auto-Replies ---
  app.get('/api/auto-replies', requireAuth, (_req, res) => {
    const db = getDb();
    const rules = db
      .prepare(
        `SELECT r.*, a.email as account_email
         FROM auto_reply_rules r
         LEFT JOIN accounts a ON a.id = r.account_id
         ORDER BY r.id DESC`
      )
      .all();
    const logs = db
      .prepare(
        `SELECT l.*, r.name as rule_name
         FROM auto_reply_log l
         JOIN auto_reply_rules r ON r.id = l.rule_id
         ORDER BY l.id DESC LIMIT 40`
      )
      .all();
    res.json({ rules, logs });
  });

  app.post('/api/auto-replies', requireAuth, (req, res) => {
    const db = getDb();
    const b = req.body || {};
    const name = String(b.name || '').trim();
    const replySubject = String(b.replySubject || '').trim();
    const replyBody = String(b.replyBody || '').trim();
    if (!name || !replySubject || !replyBody) {
      res.status(400).json({ error: 'Rule name, reply subject, and reply body are required.' });
      return;
    }
    const info = db
      .prepare(
        `INSERT INTO auto_reply_rules (
          name, account_id, enabled, keyword_match, sender_match,
          time_window_start, time_window_end, reply_subject, reply_body, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .run(
        name,
        b.accountId ? Number(b.accountId) : null,
        b.enabled === false ? 0 : 1,
        String(b.keywordMatch || '').trim(),
        String(b.senderMatch || '').trim(),
        String(b.timeWindowStart || '').trim(),
        String(b.timeWindowEnd || '').trim(),
        replySubject,
        replyBody,
        new Date().toISOString()
      );
    scheduleAutoBackup();
    res.json({ id: Number(info.lastInsertRowid) });
  });

  app.patch('/api/auto-replies/:id', requireAuth, (req, res) => {
    getDb().prepare('UPDATE auto_reply_rules SET enabled = ? WHERE id = ?').run(
      req.body?.enabled ? 1 : 0,
      Number(req.params.id)
    );
    scheduleAutoBackup();
    res.json({ ok: true });
  });

  app.delete('/api/auto-replies/:id', requireAuth, (req, res) => {
    getDb().prepare('DELETE FROM auto_reply_rules WHERE id = ?').run(Number(req.params.id));
    scheduleAutoBackup();
    res.json({ ok: true });
  });

  // --- Contacts ---
  app.get('/api/contacts', requireAuth, (_req, res) => {
    const contacts = getDb().prepare('SELECT * FROM contacts ORDER BY brand ASC, name ASC, id DESC').all();
    res.json({ contacts });
  });

  app.post('/api/contacts', requireAuth, (req, res) => {
    const db = getDb();
    const b = req.body || {};
    const items: Array<{ email: string; name?: string; brand?: string; phone?: string; notes?: string }> = Array.isArray(
      b.contacts
    )
      ? b.contacts
      : [b];

    const now = new Date().toISOString();
    const stmt = db.prepare(
      `INSERT INTO contacts (email, name, brand, phone, notes, created_at, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, ?)
       ON CONFLICT(email) DO UPDATE SET
         name = COALESCE(NULLIF(excluded.name, ''), contacts.name),
         brand = COALESCE(NULLIF(excluded.brand, ''), contacts.brand),
         phone = COALESCE(NULLIF(excluded.phone, ''), contacts.phone),
         notes = COALESCE(NULLIF(excluded.notes, ''), contacts.notes),
         updated_at = excluded.updated_at`
    );

    let saved = 0;
    const tx = db.transaction(() => {
      for (const c of items) {
        const email = String(c.email || '').trim().toLowerCase();
        if (!isValidEmail(email)) continue;
        stmt.run(
          email,
          String(c.name || '').trim(),
          String(c.brand || '').trim(),
          String(c.phone || '').trim(),
          String(c.notes || '').trim(),
          now,
          now
        );
        saved++;
      }
    });
    tx();
    if (saved === 0) {
      res.status(400).json({ error: 'Provide at least one valid email address.' });
      return;
    }
    scheduleAutoBackup();
    res.json({ ok: true, saved });
  });

  app.put('/api/contacts/:id', requireAuth, (req, res) => {
    const b = req.body || {};
    getDb().prepare('UPDATE contacts SET name = ?, brand = ?, phone = ?, notes = ?, updated_at = ? WHERE id = ?').run(
      String(b.name || '').trim(),
      String(b.brand || '').trim(),
      String(b.phone || '').trim(),
      String(b.notes || '').trim(),
      new Date().toISOString(),
      Number(req.params.id)
    );
    scheduleAutoBackup();
    res.json({ ok: true });
  });

  app.delete('/api/contacts/:id', requireAuth, (req, res) => {
    getDb().prepare('DELETE FROM contacts WHERE id = ?').run(Number(req.params.id));
    scheduleAutoBackup();
    res.json({ ok: true });
  });

  // --- Dashboard & Diagnostics ---
  app.get('/api/dashboard', requireAuth, (_req, res) => {
    const db = getDb();
    const sentEmails = (
      db.prepare("SELECT COUNT(*) as c FROM campaign_recipients WHERE status = 'sent'").get() as { c: number }
    ).c;
    const totalCampaigns = (db.prepare('SELECT COUNT(*) as c FROM campaigns').get() as { c: number }).c;
    const repliesCount = (
      db.prepare("SELECT COUNT(*) as c FROM campaign_recipients WHERE replied_at != ''").get() as { c: number }
    ).c;
    const openTasks = (db.prepare('SELECT COUNT(*) as c FROM tasks WHERE completed = 0').get() as { c: number }).c;
    const activeRules = (db.prepare('SELECT COUNT(*) as c FROM auto_reply_rules WHERE enabled = 1').get() as { c: number })
      .c;
    const unreadTotal = (db.prepare("SELECT COUNT(*) as c FROM emails WHERE folder = 'INBOX' AND is_read = 0").get() as { c: number }).c;
    const accounts = (db.prepare('SELECT * FROM accounts ORDER BY id ASC').all() as AccountRow[]).map(sanitizeAccountRow);
    const recentCampaigns = db.prepare('SELECT * FROM campaigns ORDER BY id DESC LIMIT 5').all();

    res.json({
      stats: {
        sentEmails,
        totalCampaigns,
        repliesCount,
        openTasks,
        activeRules,
        unreadTotal,
      },
      accounts,
      recentCampaigns,
    });
  });

  app.get('/api/diagnostics', requireAuth, (_req, res) => {
    const db = getDb();
    const accounts = (db.prepare('SELECT * FROM accounts ORDER BY id ASC').all() as AccountRow[]).map(sanitizeAccountRow);
    const totalCachedEmails = (db.prepare('SELECT COUNT(*) as c FROM emails').get() as { c: number }).c;
    const aiStatus = getAiStatus();
    res.json({
      dbOk: checkDbHealth(),
      dbCreatedAt: getSetting('db_created_at', ''),
      totalCachedEmails,
      lastBackupAt: getSetting('last_backup_at', ''),
      lastBackupStatus: getSetting('last_backup_status', 'never'),
      lastBackupError: getSetting('last_backup_error', ''),
      singleInstance: {
        active: true,
        pid: process.pid,
      },
      aiStatus,
      accounts,
      serverTimeIst: new Date().toLocaleString('en-IN', { timeZone: 'Asia/Kolkata' }),
    });
  });

  // --- Settings & Encrypted Mailbox Backup/Restore ---
  app.get('/api/settings', requireAuth, (_req, res) => {
    const db = getDb();
    const all = getAllSettings();
    const authRow = db.prepare('SELECT app_lock_enabled FROM auth_config WHERE id = 1').get() as
      | { app_lock_enabled: number }
      | undefined;
    const aiStatus = getAiStatus();
    res.json({
      settings: {
        signature_name: all.signature_name || 'Pratik',
        signature_title: all.signature_title || 'Brand Manager, SlaySphere',
        signature_phone: all.signature_phone || '',
        theme: all.theme || 'light',
        ai_primary_provider: aiStatus.primaryProvider,
        gemini_model_override: getGeminiModel(),
        cursor_grok_base_url: aiStatus.providers.cursor_grok.baseUrl,
        cursor_grok_model: aiStatus.providers.cursor_grok.model,
        grok_model_override: all.grok_model_override || 'grok-3-mini',
        claude_model_override: all.claude_model_override || 'claude-3-5-sonnet-latest',
        notifications_enabled: all.notifications_enabled !== 'false',
        last_backup_at: all.last_backup_at || '',
        last_backup_status: all.last_backup_status || 'never',
        last_backup_error: all.last_backup_error || '',
        backup_account_id: all.backup_account_id ? Number(all.backup_account_id) : null,
        app_lock_enabled: Boolean(authRow?.app_lock_enabled),
      },
      aiStatus,
    });
  });

  app.put('/api/settings', requireAuth, async (req, res) => {
    const db = getDb();
    const b = req.body || {};

    let validatedCursorGrokUrl: string | undefined;
    if (b.cursor_grok_base_url !== undefined) {
      try {
        validatedCursorGrokUrl = await validateCursorGrokBaseUrl(String(b.cursor_grok_base_url));
      } catch (err) {
        res.status(400).json({ error: err instanceof Error ? err.message : 'Invalid Cursor / Grok base URL' });
        return;
      }
    }

    const pairs: Array<[string, string | undefined]> = [
      ['signature_name', b.signature_name !== undefined ? String(b.signature_name) : undefined],
      ['signature_title', b.signature_title !== undefined ? String(b.signature_title) : undefined],
      ['signature_phone', b.signature_phone !== undefined ? String(b.signature_phone) : undefined],
      ['theme', b.theme !== undefined ? String(b.theme) : undefined],
      ['ai_primary_provider', b.ai_primary_provider !== undefined ? String(b.ai_primary_provider) : undefined],
      ['gemini_model_override', b.gemini_model_override !== undefined ? String(b.gemini_model_override) : undefined],
      ['cursor_grok_base_url', validatedCursorGrokUrl],
      ['cursor_grok_model', b.cursor_grok_model !== undefined ? String(b.cursor_grok_model).trim() : undefined],
      ['grok_model_override', b.grok_model_override !== undefined ? String(b.grok_model_override) : undefined],
      ['claude_model_override', b.claude_model_override !== undefined ? String(b.claude_model_override) : undefined],
      ['backup_account_id', b.backup_account_id !== undefined ? String(b.backup_account_id || '') : undefined],
      [
        'notifications_enabled',
        b.notifications_enabled !== undefined ? (b.notifications_enabled ? 'true' : 'false') : undefined,
      ],
    ];
    for (const [k, v] of pairs) {
      if (v !== undefined) setSetting(k, v);
    }

    if (b.cursorGrokApiKey !== undefined) {
      setSetting('cursor_grok_key_enc', b.cursorGrokApiKey ? encryptSecret(String(b.cursorGrokApiKey).trim()) : '');
    }
    if (b.grokApiKey !== undefined) {
      setSetting('grok_key_enc', b.grokApiKey ? encryptSecret(String(b.grokApiKey).trim()) : '');
    }
    if (b.claudeApiKey !== undefined) {
      setSetting('claude_key_enc', b.claudeApiKey ? encryptSecret(String(b.claudeApiKey).trim()) : '');
    }

    if (b.app_lock_enabled !== undefined) {
      const enabled = b.app_lock_enabled ? 1 : 0;
      if (b.appLockPin && String(b.appLockPin).trim().length >= 4) {
        db.prepare('UPDATE auth_config SET app_lock_enabled = ?, app_lock_pin_hash = ?, updated_at = ? WHERE id = 1').run(
          enabled,
          hashPasscode(String(b.appLockPin).trim()),
          new Date().toISOString()
        );
      } else {
        db.prepare('UPDATE auth_config SET app_lock_enabled = ?, updated_at = ? WHERE id = 1').run(
          enabled,
          new Date().toISOString()
        );
      }
    }

    scheduleAutoBackup();
    res.json({ ok: true });
  });

  app.post('/api/backup/export', requireAuth, async (req, res) => {
    const passphrase = String(req.body?.passphrase || '').trim();
    const accountId = req.body?.accountId ? Number(req.body.accountId) : null;
    const downloadOnly = Boolean(req.body?.downloadOnly);

    if (passphrase && passphrase.length < 4) {
      res.status(400).json({ error: 'Optional passphrase must be at least 4 characters.' });
      return;
    }

    try {
      const result = await runBackupNow({
        accountId,
        passphrase: passphrase || undefined,
        trigger: downloadOnly ? 'download' : 'manual',
      });
      res.json(result);
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Backup failed' });
    }
  });

  app.post('/api/backup/restore', requireAuth, async (req, res) => {
    const passphrase = String(req.body?.passphrase || '').trim();
    const accountId = req.body?.accountId ? Number(req.body.accountId) : null;
    const encryptedBundle = String(req.body?.encryptedBundle || '').trim();

    try {
      const result = await restoreBackupData({
        accountId,
        encryptedBundle: encryptedBundle || undefined,
        passphrase: passphrase || undefined,
      });
      res.json({ ok: true, restoredAt: result.restoredAt });
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Failed to decrypt or restore backup' });
    }
  });

  // --- AI Assistant ---
  app.get('/api/ai/history', requireAuth, (_req, res) => {
    const messages = getDb().prepare('SELECT * FROM ai_messages ORDER BY id ASC LIMIT 80').all();
    res.json({ messages });
  });

  app.delete('/api/ai/history', requireAuth, (_req, res) => {
    getDb().prepare('DELETE FROM ai_messages').run();
    res.json({ ok: true });
  });

  app.post('/api/ai/test', requireAuth, async (req, res) => {
    const rawProvider = String(req.body?.provider || '').trim() as AiProviderId;
    const provider: AiProviderId = ['gemini', 'cursor_grok', 'grok', 'claude'].includes(rawProvider)
      ? rawProvider
      : getAiStatus().primaryProvider;
    const model = typeof req.body?.model === 'string' ? req.body.model : undefined;
    const result = await testAiProvider(provider, model);
    if (!result.ok) {
      res.status(400).json(result);
      return;
    }
    res.json(result);
  });

  app.post('/api/ai/chat', requireAuth, async (req, res) => {
    const db = getDb();
    const prompt = String(req.body?.prompt || '').trim();
    const quickAction = String(req.body?.quickAction || '');
    if (!prompt && !quickAction) {
      res.status(400).json({ error: 'Prompt is required.' });
      return;
    }

    const unreadEmails = db
      .prepare(
        "SELECT id, from_name, from_email, subject, snippet, date_iso FROM emails WHERE folder = 'INBOX' AND is_read = 0 ORDER BY date_iso DESC LIMIT 12"
      )
      .all() as Array<{
      id: number;
      from_name: string;
      from_email: string;
      subject: string;
      snippet: string;
      date_iso: string;
    }>;

    const openTasks = db
      .prepare('SELECT title, due_date, assignee FROM tasks WHERE completed = 0 ORDER BY due_date ASC LIMIT 12')
      .all() as Array<{ title: string; due_date: string; assignee: string }>;

    const contextSummary = [
      `Unread emails (${unreadEmails.length}):`,
      unreadEmails.map((e) => `- [${e.from_name || e.from_email}] ${e.subject}: ${e.snippet}`).join('\n') || 'None',
      `\nOpen tasks (${openTasks.length}):`,
      openTasks.map((t) => `- ${t.title}${t.due_date ? ` (Due: ${t.due_date})` : ''}`).join('\n') || 'None',
    ].join('\n');

    let finalPrompt = prompt;
    if (quickAction === 'plan_day') {
      finalPrompt = `Create a crisp prioritized daily action plan for me today (IST) based on my unread emails and open tasks:\n\n${contextSummary}`;
    } else if (quickAction === 'summarize_inbox') {
      finalPrompt = `Summarize my unread inbox right now, grouping urgent brand/creator threads first:\n\n${contextSummary}`;
    } else if (quickAction === 'write_outreach') {
      finalPrompt = `${prompt || 'Write a short, polite brand outreach email introducing SlaySphere for influencer campaigns, creator matching, and reporting, asking for a quick call.'}\n\nInclude my signature.`;
    } else if (quickAction === 'write_followup') {
      finalPrompt = `${prompt || 'Write a short, friendly follow-up email nudging a brand marketing contact who has not replied yet.'}\n\nInclude my signature.`;
    } else {
      finalPrompt = `Context:\n${contextSummary}\n\nUser request:\n${prompt}`;
    }

    const history = (
      db.prepare('SELECT role, content FROM ai_messages ORDER BY id DESC LIMIT 10').all() as Array<{
        role: 'user' | 'assistant';
        content: string;
      }>
    ).reverse();

    const userDisplayText = prompt || finalPrompt.split('\n')[0];
    const now = new Date().toISOString();
    db.prepare('INSERT INTO ai_messages (role, content, created_at) VALUES (?, ?, ?)').run('user', userDisplayText, now);

    try {
      const result = await generateAiWithFallback({
        systemInstruction: buildSlaySphereSystemPrompt(),
        prompt: finalPrompt,
        history,
      });

      db.prepare('INSERT INTO ai_messages (role, content, provider, model, created_at) VALUES (?, ?, ?, ?, ?)').run(
        'assistant',
        result.text,
        result.provider,
        result.model,
        new Date().toISOString()
      );

      res.json(result);
    } catch (err) {
      res.status(500).json({ error: err instanceof Error ? err.message : 'AI request failed' });
    }
  });

  app.post('/api/ai/email-action', requireAuth, async (req, res) => {
    const db = getDb();
    const emailId = Number(req.body?.emailId);
    const action = String(req.body?.action || '');
    const email = db.prepare('SELECT * FROM emails WHERE id = ?').get(emailId) as
      | {
          id: number;
          from_name: string;
          from_email: string;
          subject: string;
          text_body: string;
          html_body: string;
        }
      | undefined;

    if (!email) {
      res.status(404).json({ error: 'Email not found' });
      return;
    }

    const plainBody = (email.text_body || email.html_body.replace(/<[^>]+>/g, ' ')).slice(0, 6000);
    const emailContext = `From: ${email.from_name} <${email.from_email}>\nSubject: ${email.subject}\n\n${plainBody}`;

    try {
      if (action === 'summarize') {
        const result = await generateAiWithFallback({
          systemInstruction: buildSlaySphereSystemPrompt(),
          prompt: `Summarize this email in 3 short bullet points and highlight any requested action or deadline:\n\n${emailContext}`,
        });
        res.json(result);
        return;
      }

      if (action === 'draft_reply') {
        const result = await generateAiWithFallback({
          systemInstruction: buildSlaySphereSystemPrompt(),
          prompt: `Draft a concise, polite, ready-to-send email reply to this message. Do not include a Subject line, just the email body ending with my exact signature (${buildSignatureText()}). Never invent pricing or commitments.\n\n${emailContext}`,
        });
        res.json(result);
        return;
      }

      if (action === 'extract_tasks') {
        const result = await generateAiWithFallback({
          systemInstruction: buildSlaySphereSystemPrompt(),
          prompt: `Extract actionable follow-up tasks from this email. Return ONLY a JSON object with shape {"tasks": [{"title": string, "dueDate": "YYYY-MM-DD or empty string", "notes": string}]}. Keep titles under 90 chars.\n\n${emailContext}`,
          jsonMode: true,
        });

        let parsedTasks: Array<{ title: string; dueDate?: string; notes?: string }> = [];
        try {
          const clean = result.text.replace(/^```json\s*/i, '').replace(/```$/, '').trim();
          const obj = JSON.parse(clean) as { tasks?: Array<{ title: string; dueDate?: string; notes?: string }> };
          parsedTasks = Array.isArray(obj.tasks) ? obj.tasks : [];
        } catch {
          parsedTasks = [{ title: `Follow up on: ${email.subject.slice(0, 60)}`, dueDate: '', notes: result.text }];
        }

        const createdIds: number[] = [];
        const now = new Date().toISOString();
        for (const t of parsedTasks.slice(0, 5)) {
          if (!t.title) continue;
          const ins = db
            .prepare(
              'INSERT INTO tasks (title, notes, due_date, assignee, completed, linked_email_id, created_at) VALUES (?, ?, ?, ?, 0, ?, ?)'
            )
            .run(t.title.slice(0, 120), t.notes || '', t.dueDate || '', 'Pratik', email.id, now);
          createdIds.push(Number(ins.lastInsertRowid));
        }

        if (createdIds.length > 0) scheduleAutoBackup();
        res.json({ ...result, createdTasksCount: createdIds.length, tasks: parsedTasks });
        return;
      }

      if (action === 'label_brand') {
        const result = await generateAiWithFallback({
          systemInstruction: buildSlaySphereSystemPrompt(),
          prompt: `Identify the brand or company name in this email in 1–3 words (for example: "Nykaa", "Boat", "Mamaearth", or "Creator"). Return ONLY the short brand label with no punctuation.\n\n${emailContext}`,
        });
        const label = result.text.split('\n')[0].replace(/["'.]/g, '').trim().slice(0, 32);
        db.prepare('UPDATE emails SET brand_label = ? WHERE id = ?').run(label, email.id);
        res.json({ ...result, brandLabel: label });
        return;
      }

      res.status(400).json({ error: 'Unknown email AI action' });
    } catch (err) {
      res.status(500).json({ error: err instanceof Error ? err.message : 'AI action failed' });
    }
  });

  // Backend only: the frontend is hosted separately (Wasmer).
  app.get('/', (_req, res) => {
    res.json({ name: 'SlaySphere Mail backend', ok: true, health: '/api/health' });
  });

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`SlaySphere Mail server listening on http://0.0.0.0:${PORT} (PID ${process.pid})`);
    if (secretPresent && dbStarted) {
      startBackgroundWorkers();
    }
  });
}

void startServer();
