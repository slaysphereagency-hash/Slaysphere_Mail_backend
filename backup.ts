import fs from 'node:fs';
import path from 'node:path';
import {
  decryptBackupPayload,
  decryptSecret,
  encryptBackupPayload,
  encryptSecret,
  ensureDataDir,
} from './crypto.ts';
import { getAllSettings, getDb, getSetting, setSetting } from './db.ts';
import { backupToImapFolder, restoreFromImapFolder, type AccountRow } from './mail.ts';

let autoBackupTimer: NodeJS.Timeout | null = null;
let backupInFlight = false;

export function buildEncryptedBackupBundle(passphrase?: string): string {
  const db = getDb();
  const accountsRaw = db.prepare('SELECT * FROM accounts').all() as AccountRow[];
  const accountsExport = accountsRaw.map((a) => ({
    ...a,
    password_plain: decryptSecret(a.password_enc),
    password_enc: undefined,
  }));

  const settingsRaw = getAllSettings();
  const payload = {
    version: 1,
    exportedAt: new Date().toISOString(),
    settings: {
      ...settingsRaw,
      grok_key_plain: settingsRaw.grok_key_enc ? decryptSecret(settingsRaw.grok_key_enc) : '',
      claude_key_plain: settingsRaw.claude_key_enc ? decryptSecret(settingsRaw.claude_key_enc) : '',
      grok_key_enc: undefined,
      claude_key_enc: undefined,
    },
    accounts: accountsExport,
    templates: db.prepare('SELECT * FROM templates').all(),
    tasks: db.prepare('SELECT * FROM tasks').all(),
    auto_reply_rules: db.prepare('SELECT * FROM auto_reply_rules').all(),
    contacts: db.prepare('SELECT * FROM contacts').all(),
    campaigns: db.prepare('SELECT * FROM campaigns').all(),
    campaign_recipients: db.prepare('SELECT * FROM campaign_recipients').all(),
  };

  return encryptBackupPayload(payload, passphrase);
}

function resolveBackupMailboxId(preferredId?: number | null): number | null {
  const db = getDb();
  if (preferredId) {
    const row = db.prepare('SELECT id FROM accounts WHERE id = ?').get(preferredId) as { id: number } | undefined;
    if (row) return row.id;
  }
  const savedPref = Number(getSetting('backup_account_id', '0'));
  if (savedPref) {
    const row = db.prepare('SELECT id FROM accounts WHERE id = ?').get(savedPref) as { id: number } | undefined;
    if (row) return row.id;
  }
  const connected = db
    .prepare("SELECT id FROM accounts WHERE status = 'connected' ORDER BY id ASC LIMIT 1")
    .get() as { id: number } | undefined;
  if (connected) return connected.id;

  const first = db.prepare('SELECT id FROM accounts ORDER BY id ASC LIMIT 1').get() as { id: number } | undefined;
  return first ? first.id : null;
}

export async function runBackupNow(options: {
  accountId?: number | null;
  passphrase?: string;
  trigger: 'manual' | 'auto' | 'download';
}): Promise<{
  ok: boolean;
  backedUpToImap: boolean;
  accountId: number | null;
  encryptedBundle: string;
  timestamp: string;
  message: string;
}> {
  if (backupInFlight && options.trigger === 'auto') {
    return {
      ok: true,
      backedUpToImap: false,
      accountId: null,
      encryptedBundle: '',
      timestamp: new Date().toISOString(),
      message: 'Backup already in progress',
    };
  }

  backupInFlight = true;
  try {
    const encryptedBundle = buildEncryptedBackupBundle(options.passphrase);
    const now = new Date().toISOString();

    // Always write encrypted local snapshot
    const snapshotPath = path.join(ensureDataDir(), 'latest-backup.json');
    fs.writeFileSync(snapshotPath, encryptedBundle, { mode: 0o600 });

    if (options.trigger === 'download') {
      setSetting('last_backup_at', now);
      setSetting('last_backup_status', 'downloaded');
      setSetting('last_backup_error', '');
      return {
        ok: true,
        backedUpToImap: false,
        accountId: null,
        encryptedBundle,
        timestamp: now,
        message: 'Encrypted backup generated for download.',
      };
    }

    const targetAccountId = resolveBackupMailboxId(options.accountId);
    if (!targetAccountId) {
      setSetting('last_backup_status', 'no_mailbox');
      setSetting('last_backup_error', 'Connect a mailbox to store automatic backups in SlaySphere-Backup.');
      if (options.trigger === 'manual') {
        throw new Error('No mailbox connected. Connect a mailbox first or use Download File.');
      }
      return {
        ok: false,
        backedUpToImap: false,
        accountId: null,
        encryptedBundle,
        timestamp: now,
        message: 'Saved local snapshot; no mailbox connected yet.',
      };
    }

    try {
      await backupToImapFolder(targetAccountId, encryptedBundle);
      setSetting('last_backup_at', now);
      setSetting('last_backup_status', options.trigger === 'auto' ? 'auto_ok' : 'manual_ok');
      setSetting('last_backup_error', '');
      return {
        ok: true,
        backedUpToImap: true,
        accountId: targetAccountId,
        encryptedBundle,
        timestamp: now,
        message: 'Encrypted backup saved to SlaySphere-Backup folder.',
      };
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Mailbox backup upload failed';
      setSetting('last_backup_status', 'error');
      setSetting('last_backup_error', msg);
      if (options.trigger === 'manual') {
        throw err;
      }
      return {
        ok: false,
        backedUpToImap: false,
        accountId: targetAccountId,
        encryptedBundle,
        timestamp: now,
        message: msg,
      };
    }
  } finally {
    backupInFlight = false;
  }
}

export function scheduleAutoBackup(): void {
  if (autoBackupTimer) {
    clearTimeout(autoBackupTimer);
  }
  autoBackupTimer = setTimeout(() => {
    autoBackupTimer = null;
    void runBackupNow({ trigger: 'auto' }).catch(() => {
      // Recorded in settings.last_backup_error
    });
  }, 2000);
}

export async function restoreBackupData(options: {
  accountId?: number | null;
  encryptedBundle?: string;
  passphrase?: string;
}): Promise<{ restoredAt: string }> {
  const db = getDb();
  let encryptedBundle = (options.encryptedBundle || '').trim();

  if (!encryptedBundle) {
    const targetAccountId = resolveBackupMailboxId(options.accountId);
    if (!targetAccountId) {
      throw new Error('Select a mailbox to restore from or choose a backup file.');
    }
    encryptedBundle = await restoreFromImapFolder(targetAccountId);
  }

  const data = decryptBackupPayload(encryptedBundle, options.passphrase) as {
    settings?: Record<string, string>;
    accounts?: Array<Record<string, unknown>>;
    templates?: Array<Record<string, unknown>>;
    tasks?: Array<Record<string, unknown>>;
    auto_reply_rules?: Array<Record<string, unknown>>;
    contacts?: Array<Record<string, unknown>>;
    campaigns?: Array<Record<string, unknown>>;
    campaign_recipients?: Array<Record<string, unknown>>;
  };

  const tx = db.transaction(() => {
    if (data.settings) {
      for (const [k, v] of Object.entries(data.settings)) {
        if (k === 'db_created_at') continue;
        if (k === 'grok_key_plain' && v) {
          setSetting('grok_key_enc', encryptSecret(String(v)));
        } else if (k === 'claude_key_plain' && v) {
          setSetting('claude_key_enc', encryptSecret(String(v)));
        } else if (v !== undefined && k !== 'grok_key_enc' && k !== 'claude_key_enc') {
          setSetting(k, String(v));
        }
      }
    }

    const acctIdMap = new Map<number, number>();
    if (Array.isArray(data.accounts)) {
      for (const a of data.accounts) {
        const email = String(a.email || '').toLowerCase();
        if (!email) continue;
        const passEnc = encryptSecret(String(a.password_plain || ''));
        const existing = db.prepare('SELECT id FROM accounts WHERE email = ?').get(email) as
          | { id: number }
          | undefined;
        if (existing) {
          db.prepare(
            `UPDATE accounts SET
              display_name = ?, provider = ?, imap_host = ?, imap_port = ?, imap_security = ?,
              smtp_host = ?, smtp_port = ?, smtp_security = ?, username = ?, password_enc = ?,
              skip_cert_check = ?, updated_at = ?
             WHERE id = ?`
          ).run(
            String(a.display_name || ''),
            String(a.provider || 'custom'),
            String(a.imap_host || ''),
            Number(a.imap_port) || 993,
            String(a.imap_security || 'ssl'),
            String(a.smtp_host || ''),
            Number(a.smtp_port) || 465,
            String(a.smtp_security || 'ssl'),
            String(a.username || email),
            passEnc,
            Number(a.skip_cert_check) || 0,
            new Date().toISOString(),
            existing.id
          );
          acctIdMap.set(Number(a.id), existing.id);
        } else {
          const ins = db
            .prepare(
              `INSERT INTO accounts (
                email, display_name, provider, imap_host, imap_port, imap_security,
                smtp_host, smtp_port, smtp_security, username, password_enc, skip_cert_check,
                status, last_error, created_at, updated_at
              ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'not_tested', '', ?, ?)`
            )
            .run(
              email,
              String(a.display_name || ''),
              String(a.provider || 'custom'),
              String(a.imap_host || ''),
              Number(a.imap_port) || 993,
              String(a.imap_security || 'ssl'),
              String(a.smtp_host || ''),
              Number(a.smtp_port) || 465,
              String(a.smtp_security || 'ssl'),
              String(a.username || email),
              passEnc,
              Number(a.skip_cert_check) || 0,
              String(a.created_at || new Date().toISOString()),
              new Date().toISOString()
            );
          acctIdMap.set(Number(a.id), Number(ins.lastInsertRowid));
        }
      }
    }

    if (Array.isArray(data.templates)) {
      db.prepare('DELETE FROM templates').run();
      for (const t of data.templates) {
        db.prepare(
          'INSERT INTO templates (name, subject, body, is_default, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)'
        ).run(
          String(t.name || ''),
          String(t.subject || ''),
          String(t.body || ''),
          Number(t.is_default) || 0,
          String(t.created_at || new Date().toISOString()),
          String(t.updated_at || new Date().toISOString())
        );
      }
    }

    if (Array.isArray(data.contacts)) {
      for (const c of data.contacts) {
        const email = String(c.email || '').toLowerCase();
        if (!email) continue;
        db.prepare(
          `INSERT OR REPLACE INTO contacts (email, name, brand, phone, notes, created_at, updated_at)
           VALUES (?, ?, ?, ?, ?, ?, ?)`
        ).run(
          email,
          String(c.name || ''),
          String(c.brand || ''),
          String(c.phone || ''),
          String(c.notes || ''),
          String(c.created_at || new Date().toISOString()),
          String(c.updated_at || new Date().toISOString())
        );
      }
    }

    if (Array.isArray(data.auto_reply_rules)) {
      db.prepare('DELETE FROM auto_reply_rules').run();
      for (const r of data.auto_reply_rules) {
        const mappedAcct = r.account_id ? acctIdMap.get(Number(r.account_id)) || null : null;
        db.prepare(
          `INSERT INTO auto_reply_rules (
            name, account_id, enabled, keyword_match, sender_match,
            time_window_start, time_window_end, reply_subject, reply_body, created_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
        ).run(
          String(r.name || ''),
          mappedAcct,
          Number(r.enabled) ?? 1,
          String(r.keyword_match || ''),
          String(r.sender_match || ''),
          String(r.time_window_start || ''),
          String(r.time_window_end || ''),
          String(r.reply_subject || ''),
          String(r.reply_body || ''),
          String(r.created_at || new Date().toISOString())
        );
      }
    }

    if (Array.isArray(data.tasks)) {
      db.prepare('DELETE FROM tasks').run();
      for (const t of data.tasks) {
        db.prepare(
          'INSERT INTO tasks (title, notes, due_date, assignee, completed, created_at, completed_at) VALUES (?, ?, ?, ?, ?, ?, ?)'
        ).run(
          String(t.title || ''),
          String(t.notes || ''),
          String(t.due_date || ''),
          String(t.assignee || 'Pratik'),
          Number(t.completed) || 0,
          String(t.created_at || new Date().toISOString()),
          String(t.completed_at || '')
        );
      }
    }

    const campIdMap = new Map<number, number>();
    if (Array.isArray(data.campaigns)) {
      db.prepare('DELETE FROM campaigns').run();
      for (const c of data.campaigns) {
        let senderIds: number[] = [];
        try {
          senderIds = (JSON.parse(String(c.sender_account_ids_json || '[]')) as number[])
            .map((id) => acctIdMap.get(id))
            .filter((x): x is number => Boolean(x));
        } catch {
          senderIds = [];
        }
        const ins = db
          .prepare(
            `INSERT INTO campaigns (
              name, subject, body, common_cc, include_opt_out, sender_account_ids_json,
              delay_seconds, status, scheduled_for, follow_up_days, follow_up_subject, follow_up_body,
              total_recipients, sent_count, failed_count, skipped_count, created_at, started_at, completed_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
          )
          .run(
            String(c.name || ''),
            String(c.subject || ''),
            String(c.body || ''),
            String(c.common_cc || ''),
            Number(c.include_opt_out) ?? 1,
            JSON.stringify(senderIds),
            Number(c.delay_seconds) || 3,
            String(c.status || 'completed'),
            String(c.scheduled_for || ''),
            Number(c.follow_up_days) || 3,
            String(c.follow_up_subject || ''),
            String(c.follow_up_body || ''),
            Number(c.total_recipients) || 0,
            Number(c.sent_count) || 0,
            Number(c.failed_count) || 0,
            Number(c.skipped_count) || 0,
            String(c.created_at || new Date().toISOString()),
            String(c.started_at || ''),
            String(c.completed_at || '')
          );
        campIdMap.set(Number(c.id), Number(ins.lastInsertRowid));
      }
    }

    if (Array.isArray(data.campaign_recipients)) {
      for (const cr of data.campaign_recipients) {
        const newCampId = campIdMap.get(Number(cr.campaign_id));
        if (!newCampId) continue;
        const mappedSender = cr.sender_account_id ? acctIdMap.get(Number(cr.sender_account_id)) || null : null;
        db.prepare(
          `INSERT INTO campaign_recipients (
            campaign_id, email, name, brand, sender_account_id, status, error,
            message_id, sent_at, follow_up_status, follow_up_sent_at, replied_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
        ).run(
          newCampId,
          String(cr.email || ''),
          String(cr.name || ''),
          String(cr.brand || ''),
          mappedSender,
          String(cr.status || 'sent'),
          String(cr.error || ''),
          String(cr.message_id || ''),
          String(cr.sent_at || ''),
          String(cr.follow_up_status || 'pending'),
          String(cr.follow_up_sent_at || ''),
          String(cr.replied_at || '')
        );
      }
    }
  });

  tx();
  return { restoredAt: new Date().toISOString() };
}
