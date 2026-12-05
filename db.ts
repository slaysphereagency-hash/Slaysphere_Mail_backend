import { Database } from './sqlite.ts';
import fs from 'node:fs';
import path from 'node:path';
import { ensureDataDir } from './crypto.ts';

let dbInstance: Database | null = null;
let lockAcquired = false;

function getLockPath(): string {
  return path.join(ensureDataDir(), 'server.lock');
}

function isPidAlive(pid: number): boolean {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    const code = (err as NodeJS.ErrnoException)?.code;
    return code === 'EPERM';
  }
}

export function acquireSingleInstanceLock(): void {
  if (lockAcquired) return;
  const lockPath = getLockPath();

  try {
    const fd = fs.openSync(lockPath, 'wx', 0o600);
    fs.writeFileSync(fd, JSON.stringify({ pid: process.pid, startedAt: new Date().toISOString() }));
    fs.closeSync(fd);
    lockAcquired = true;
  } catch (err) {
    const code = (err as NodeJS.ErrnoException)?.code;
    if (code !== 'EEXIST') throw err;

    let existingPid = 0;
    try {
      const content = fs.readFileSync(lockPath, 'utf8');
      const parsed = JSON.parse(content) as { pid?: number };
      existingPid = Number(parsed.pid) || 0;
    } catch {
      existingPid = 0;
    }

    if (existingPid && existingPid !== process.pid && isPidAlive(existingPid)) {
      throw new Error(
        `Another SlaySphere Mail server instance is already running (PID ${existingPid}). Only one server instance is allowed.`
      );
    }

    // Stale lock from a terminated process — reclaim atomically
    try {
      fs.unlinkSync(lockPath);
    } catch {
      // ignore
    }
    const fd = fs.openSync(lockPath, 'wx', 0o600);
    fs.writeFileSync(fd, JSON.stringify({ pid: process.pid, startedAt: new Date().toISOString() }));
    fs.closeSync(fd);
    lockAcquired = true;
  }

  const release = () => {
    if (!lockAcquired) return;
    lockAcquired = false;
    try {
      if (fs.existsSync(lockPath)) {
        const parsed = JSON.parse(fs.readFileSync(lockPath, 'utf8')) as { pid?: number };
        if (parsed.pid === process.pid) {
          fs.unlinkSync(lockPath);
        }
      }
    } catch {
      // ignore
    }
  };

  process.once('exit', release);
  process.once('SIGINT', () => {
    release();
    process.exit(0);
  });
  process.once('SIGTERM', () => {
    release();
    process.exit(0);
  });
}

export function initDatabase(): Database {
  if (dbInstance) return dbInstance;

  acquireSingleInstanceLock();
  const dataDir = ensureDataDir();
  const dbPath = path.join(dataDir, 'slaysphere.db');
  const existedBefore = fs.existsSync(dbPath);

  const conn = new Database(dbPath);
  conn.pragma('journal_mode = WAL');
  conn.pragma('locking_mode = EXCLUSIVE');
  conn.pragma('foreign_keys = ON');

  conn.exec(`
    CREATE TABLE IF NOT EXISTS auth_config (
      id INTEGER PRIMARY KEY CHECK (id = 1),
      passcode_hash TEXT NOT NULL,
      app_lock_enabled INTEGER NOT NULL DEFAULT 0,
      app_lock_pin_hash TEXT NOT NULL DEFAULT '',
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS sessions (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      token_hash TEXT NOT NULL UNIQUE,
      created_at TEXT NOT NULL,
      expires_at TEXT NOT NULL,
      last_seen_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS settings (
      key TEXT PRIMARY KEY,
      value TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS accounts (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      email TEXT NOT NULL UNIQUE,
      display_name TEXT NOT NULL DEFAULT '',
      provider TEXT NOT NULL DEFAULT 'custom',
      imap_host TEXT NOT NULL,
      imap_port INTEGER NOT NULL DEFAULT 993,
      imap_security TEXT NOT NULL DEFAULT 'ssl',
      smtp_host TEXT NOT NULL,
      smtp_port INTEGER NOT NULL DEFAULT 465,
      smtp_security TEXT NOT NULL DEFAULT 'ssl',
      username TEXT NOT NULL,
      password_enc TEXT NOT NULL,
      skip_cert_check INTEGER NOT NULL DEFAULT 0,
      status TEXT NOT NULL DEFAULT 'not_tested',
      last_error TEXT NOT NULL DEFAULT '',
      last_sync_at TEXT NOT NULL DEFAULT '',
      unread_count INTEGER NOT NULL DEFAULT 0,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS emails (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      account_id INTEGER NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
      uid INTEGER NOT NULL,
      message_id TEXT NOT NULL DEFAULT '',
      in_reply_to TEXT NOT NULL DEFAULT '',
      references_header TEXT NOT NULL DEFAULT '',
      folder TEXT NOT NULL DEFAULT 'INBOX',
      from_name TEXT NOT NULL DEFAULT '',
      from_email TEXT NOT NULL DEFAULT '',
      to_addresses TEXT NOT NULL DEFAULT '',
      cc_addresses TEXT NOT NULL DEFAULT '',
      subject TEXT NOT NULL DEFAULT '(No Subject)',
      snippet TEXT NOT NULL DEFAULT '',
      text_body TEXT NOT NULL DEFAULT '',
      html_body TEXT NOT NULL DEFAULT '',
      date_iso TEXT NOT NULL,
      is_read INTEGER NOT NULL DEFAULT 0,
      is_starred INTEGER NOT NULL DEFAULT 0,
      has_attachments INTEGER NOT NULL DEFAULT 0,
      attachments_json TEXT NOT NULL DEFAULT '[]',
      brand_label TEXT NOT NULL DEFAULT '',
      headers_json TEXT NOT NULL DEFAULT '{}',
      synced_at TEXT NOT NULL,
      UNIQUE(account_id, folder, uid)
    );

    CREATE INDEX IF NOT EXISTS idx_emails_date ON emails(date_iso DESC);
    CREATE INDEX IF NOT EXISTS idx_emails_account ON emails(account_id, date_iso DESC);

    CREATE TABLE IF NOT EXISTS drafts (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      account_id INTEGER REFERENCES accounts(id) ON DELETE SET NULL,
      to_addresses TEXT NOT NULL DEFAULT '',
      cc_addresses TEXT NOT NULL DEFAULT '',
      subject TEXT NOT NULL DEFAULT '',
      body TEXT NOT NULL DEFAULT '',
      reply_to_email_id INTEGER,
      updated_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS templates (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      name TEXT NOT NULL,
      subject TEXT NOT NULL,
      body TEXT NOT NULL,
      is_default INTEGER NOT NULL DEFAULT 0,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS campaigns (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      name TEXT NOT NULL,
      subject TEXT NOT NULL,
      body TEXT NOT NULL,
      common_cc TEXT NOT NULL DEFAULT '',
      include_opt_out INTEGER NOT NULL DEFAULT 1,
      sender_account_ids_json TEXT NOT NULL DEFAULT '[]',
      delay_seconds INTEGER NOT NULL DEFAULT 3,
      status TEXT NOT NULL DEFAULT 'draft',
      scheduled_for TEXT NOT NULL DEFAULT '',
      follow_up_days INTEGER NOT NULL DEFAULT 3,
      follow_up_subject TEXT NOT NULL DEFAULT '',
      follow_up_body TEXT NOT NULL DEFAULT '',
      total_recipients INTEGER NOT NULL DEFAULT 0,
      sent_count INTEGER NOT NULL DEFAULT 0,
      failed_count INTEGER NOT NULL DEFAULT 0,
      skipped_count INTEGER NOT NULL DEFAULT 0,
      created_at TEXT NOT NULL,
      started_at TEXT NOT NULL DEFAULT '',
      completed_at TEXT NOT NULL DEFAULT ''
    );

    CREATE TABLE IF NOT EXISTS campaign_recipients (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      campaign_id INTEGER NOT NULL REFERENCES campaigns(id) ON DELETE CASCADE,
      email TEXT NOT NULL,
      name TEXT NOT NULL DEFAULT '',
      brand TEXT NOT NULL DEFAULT '',
      sender_account_id INTEGER REFERENCES accounts(id) ON DELETE SET NULL,
      status TEXT NOT NULL DEFAULT 'pending',
      error TEXT NOT NULL DEFAULT '',
      message_id TEXT NOT NULL DEFAULT '',
      sent_at TEXT NOT NULL DEFAULT '',
      follow_up_status TEXT NOT NULL DEFAULT 'pending',
      follow_up_sent_at TEXT NOT NULL DEFAULT '',
      replied_at TEXT NOT NULL DEFAULT ''
    );

    CREATE INDEX IF NOT EXISTS idx_campaign_recipients_campaign ON campaign_recipients(campaign_id, status);

    CREATE TABLE IF NOT EXISTS tasks (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      title TEXT NOT NULL,
      notes TEXT NOT NULL DEFAULT '',
      due_date TEXT NOT NULL DEFAULT '',
      assignee TEXT NOT NULL DEFAULT 'Pratik',
      completed INTEGER NOT NULL DEFAULT 0,
      linked_email_id INTEGER REFERENCES emails(id) ON DELETE SET NULL,
      linked_campaign_id INTEGER REFERENCES campaigns(id) ON DELETE SET NULL,
      reminded INTEGER NOT NULL DEFAULT 0,
      created_at TEXT NOT NULL,
      completed_at TEXT NOT NULL DEFAULT ''
    );

    CREATE TABLE IF NOT EXISTS auto_reply_rules (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      name TEXT NOT NULL,
      account_id INTEGER REFERENCES accounts(id) ON DELETE CASCADE,
      enabled INTEGER NOT NULL DEFAULT 1,
      keyword_match TEXT NOT NULL DEFAULT '',
      sender_match TEXT NOT NULL DEFAULT '',
      time_window_start TEXT NOT NULL DEFAULT '',
      time_window_end TEXT NOT NULL DEFAULT '',
      reply_subject TEXT NOT NULL,
      reply_body TEXT NOT NULL,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS auto_reply_log (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      rule_id INTEGER NOT NULL REFERENCES auto_reply_rules(id) ON DELETE CASCADE,
      account_id INTEGER NOT NULL,
      original_message_id TEXT NOT NULL,
      sender_email TEXT NOT NULL,
      replied_at TEXT NOT NULL,
      UNIQUE(rule_id, original_message_id)
    );

    CREATE TABLE IF NOT EXISTS contacts (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      email TEXT NOT NULL UNIQUE,
      name TEXT NOT NULL DEFAULT '',
      brand TEXT NOT NULL DEFAULT '',
      phone TEXT NOT NULL DEFAULT '',
      notes TEXT NOT NULL DEFAULT '',
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS ai_messages (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      role TEXT NOT NULL,
      content TEXT NOT NULL,
      provider TEXT NOT NULL DEFAULT '',
      model TEXT NOT NULL DEFAULT '',
      created_at TEXT NOT NULL
    );
  `);

  dbInstance = conn;
  seedDefaults(conn, existedBefore ? fs.statSync(dbPath).birthtime.toISOString() : new Date().toISOString());
  return conn;
}

export function getDb(): Database {
  if (!dbInstance) {
    return initDatabase();
  }
  return dbInstance;
}

export function getSetting(key: string, fallback = ''): string {
  const row = getDb().prepare('SELECT value FROM settings WHERE key = ?').get(key) as { value: string } | undefined;
  return row ? row.value : fallback;
}

export function setSetting(key: string, value: string): void {
  getDb()
    .prepare('INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value')
    .run(key, value);
}

export function getAllSettings(): Record<string, string> {
  const rows = getDb().prepare('SELECT key, value FROM settings').all() as { key: string; value: string }[];
  const out: Record<string, string> = {};
  for (const r of rows) {
    out[r.key] = r.value;
  }
  return out;
}

export function buildSignatureText(): string {
  const name = getSetting('signature_name', 'Pratik');
  const title = getSetting('signature_title', 'Brand Manager, SlaySphere');
  const phone = getSetting('signature_phone', '').trim();
  const lines = [name, title];
  if (phone) lines.push(phone);
  return lines.filter(Boolean).join('\n');
}

function seedDefaults(conn: Database, createdAtIso: string): void {
  const now = new Date().toISOString();
  const defaults: Array<[string, string]> = [
    ['db_created_at', createdAtIso],
    ['signature_name', 'Pratik'],
    ['signature_title', 'Brand Manager, SlaySphere'],
    ['signature_phone', ''],
    ['theme', 'light'],
    ['ai_primary_provider', 'gemini'],
    ['gemini_model_override', ''],
    ['grok_model_override', 'grok-3-mini'],
    ['claude_model_override', 'claude-3-5-sonnet-latest'],
    ['notifications_enabled', 'true'],
  ];

  const insertSetting = conn.prepare('INSERT OR IGNORE INTO settings (key, value) VALUES (?, ?)');
  for (const [k, v] of defaults) {
    insertSetting.run(k, v);
  }

  const tplCount = (conn.prepare('SELECT COUNT(*) as c FROM templates').get() as { c: number }).c;
  if (tplCount === 0) {
    const insertTpl = conn.prepare(
      'INSERT INTO templates (name, subject, body, is_default, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)'
    );
    insertTpl.run(
      'SlaySphere Brand Outreach',
      'Influencer partnership idea for {brand}',
      `Hi {name},\n\nI hope you're doing well! I'm Pratik from SlaySphere, an influencer-marketing agency in India.\n\nWe help brands like {brand} drive measurable awareness and conversions through end-to-end influencer campaigns — from vetted creator matching and creative briefs to campaign execution and transparent performance reporting.\n\nWould you be open to a quick 15-minute call this week to explore potential creator ideas for {brand}?\n\nBest regards,\nPratik\nBrand Manager, SlaySphere`,
      1,
      now,
      now
    );
    insertTpl.run(
      'Friendly Follow-Up Nudge',
      'Quick follow-up: Creator ideas for {brand}',
      `Hi {name},\n\nJust bumping this up in case it got buried in your inbox. Would love to share a couple of quick creator concepts tailored for {brand} whenever you have 10–15 minutes this week.\n\nBest regards,\nPratik\nBrand Manager, SlaySphere`,
      0,
      now,
      now
    );
  }
}

export function checkDbHealth(): boolean {
  try {
    const res = getDb().prepare('SELECT 1 as ok').get() as { ok: number };
    return res?.ok === 1;
  } catch {
    return false;
  }
}
