import { ImapFlow } from 'imapflow';
import { simpleParser } from 'mailparser';
import nodemailer from 'nodemailer';
import { decryptSecret } from './crypto.ts';
import { getDb } from './db.ts';

export interface AccountRow {
  id: number;
  email: string;
  display_name: string;
  provider: string;
  imap_host: string;
  imap_port: number;
  imap_security: string;
  smtp_host: string;
  smtp_port: number;
  smtp_security: string;
  username: string;
  password_enc: string;
  skip_cert_check: number;
  status: string;
  last_error: string;
  last_sync_at: string;
  unread_count: number;
}

export interface MailAccountInput {
  email: string;
  display_name: string;
  imap_host: string;
  imap_port: number;
  imap_security: string;
  smtp_host: string;
  smtp_port: number;
  smtp_security: string;
  username: string;
  password: string;
  skip_cert_check: boolean;
}

export function formatMailError(err: unknown, stage: 'IMAP' | 'SMTP'): string {
  const e = err as { code?: string; responseCode?: number; response?: string; message?: string; authenticationFailed?: boolean };
  const raw = `${e?.code || ''} ${e?.response || ''} ${e?.message || ''}`.trim();
  const upper = raw.toUpperCase();

  if (
    upper.includes('CERT') ||
    upper.includes('SELF_SIGNED') ||
    upper.includes('UNABLE_TO_VERIFY') ||
    upper.includes('ALTNAME')
  ) {
    return `${stage} certificate check failed (${e?.code || 'TLS'}). Enable "Skip certificate check" on this account if your server uses a mismatched or self-signed certificate.`;
  }
  if (
    e?.authenticationFailed ||
    e?.responseCode === 535 ||
    upper.includes('AUTHENTICATIONFAILED') ||
    upper.includes('INVALID CREDENTIALS') ||
    upper.includes('EAUTH') ||
    upper.includes('AUTH') && upper.includes('FAIL')
  ) {
    return `${stage} login failed: incorrect username or password / Google App Password.`;
  }
  if (upper.includes('ENOTFOUND') || upper.includes('EAI_AGAIN')) {
    return `${stage} host not found: check the server hostname.`;
  }
  if (upper.includes('ECONNREFUSED') || upper.includes('ETIMEDOUT') || upper.includes('TIMEOUT')) {
    return `${stage} connection timed out or was refused. Verify host, port, and SSL/STARTTLS setting.`;
  }
  return `${stage} error: ${e?.message || 'Unknown connection error'}`;
}

function createImapClient(acct: MailAccountInput) {
  const sec = (acct.imap_security || 'ssl').toLowerCase();
  return new ImapFlow({
    host: acct.imap_host.trim(),
    port: Number(acct.imap_port) || 993,
    secure: sec === 'ssl',
    auth: {
      user: (acct.username || acct.email).trim(),
      pass: acct.password,
    },
    tls: {
      rejectUnauthorized: sec === 'none' ? false : !acct.skip_cert_check,
    },
    logger: false,
    connectionTimeout: 15000,
    greetingTimeout: 12000,
    socketTimeout: 25000,
  });
}

function createSmtpTransport(acct: MailAccountInput) {
  const sec = (acct.smtp_security || 'ssl').toLowerCase();
  return nodemailer.createTransport({
    host: acct.smtp_host.trim(),
    port: Number(acct.smtp_port) || 465,
    secure: sec === 'ssl',
    requireTLS: sec === 'starttls',
    ignoreTLS: sec === 'none',
    auth: {
      user: (acct.username || acct.email).trim(),
      pass: acct.password,
    },
    tls: {
      rejectUnauthorized: sec === 'none' ? false : !acct.skip_cert_check,
    },
    connectionTimeout: 15000,
    greetingTimeout: 12000,
    socketTimeout: 25000,
  });
}

function accountRowToInput(row: AccountRow): MailAccountInput {
  return {
    email: row.email,
    display_name: row.display_name,
    imap_host: row.imap_host,
    imap_port: row.imap_port,
    imap_security: row.imap_security,
    smtp_host: row.smtp_host,
    smtp_port: row.smtp_port,
    smtp_security: row.smtp_security,
    username: row.username || row.email,
    password: decryptSecret(row.password_enc),
    skip_cert_check: Boolean(row.skip_cert_check),
  };
}

export async function testAccountConnection(acct: MailAccountInput): Promise<{
  ok: boolean;
  imapOk: boolean;
  smtpOk: boolean;
  message: string;
}> {
  let imapOk = false;
  let smtpOk = false;
  let imapError = '';
  let smtpError = '';

  const imap = createImapClient(acct);
  try {
    await imap.connect();
    const lock = await imap.getMailboxLock('INBOX');
    lock.release();
    imapOk = true;
  } catch (err) {
    imapError = formatMailError(err, 'IMAP');
  } finally {
    try {
      await imap.logout();
    } catch {
      // ignore
    }
  }

  const transport = createSmtpTransport(acct);
  try {
    await transport.verify();
    smtpOk = true;
  } catch (err) {
    smtpError = formatMailError(err, 'SMTP');
  } finally {
    transport.close();
  }

  if (imapOk && smtpOk) {
    return { ok: true, imapOk: true, smtpOk: true, message: 'Connected (IMAP and SMTP verified).' };
  }
  const parts = [imapError, smtpError].filter(Boolean);
  return {
    ok: false,
    imapOk,
    smtpOk,
    message: parts.join(' | '),
  };
}

function getCurrentIstMinutes(): number {
  const now = new Date();
  const istStr = now.toLocaleTimeString('en-GB', {
    timeZone: 'Asia/Kolkata',
    hour12: false,
    hour: '2-digit',
    minute: '2-digit',
  });
  const [h, m] = istStr.split(':').map(Number);
  return (h || 0) * 60 + (m || 0);
}

function isWithinTimeWindow(startStr: string, endStr: string): boolean {
  if (!startStr || !endStr) return true;
  const [sh, sm] = startStr.split(':').map(Number);
  const [eh, em] = endStr.split(':').map(Number);
  if (Number.isNaN(sh) || Number.isNaN(eh)) return true;
  const startMin = sh * 60 + (sm || 0);
  const endMin = eh * 60 + (em || 0);
  const nowMin = getCurrentIstMinutes();
  if (startMin <= endMin) {
    return nowMin >= startMin && nowMin <= endMin;
  }
  // Overnight window (e.g. 19:00 to 10:00 IST)
  return nowMin >= startMin || nowMin <= endMin;
}

function isBulkOrNoReplyEmail(fromEmail: string, headers: Record<string, string>): boolean {
  const lower = fromEmail.toLowerCase();
  const blockedPatterns = [
    'no-reply',
    'noreply',
    'do-not-reply',
    'donotreply',
    'mailer-daemon',
    'postmaster',
    'bounce',
    'notifications@',
    'newsletter',
    'automated@',
  ];
  if (blockedPatterns.some((p) => lower.includes(p))) return true;

  const autoSubmitted = (headers['auto-submitted'] || '').toLowerCase();
  if (autoSubmitted && autoSubmitted !== 'no') return true;

  const precedence = (headers['precedence'] || '').toLowerCase();
  if (['bulk', 'list', 'junk', 'auto_reply'].includes(precedence)) return true;

  if (headers['list-unsubscribe'] || headers['x-auto-response-suppress']) return true;
  return false;
}

interface SyncedEmailRecord {
  id: number;
  account_id: number;
  message_id: string;
  from_name: string;
  from_email: string;
  subject: string;
  text_body: string;
  is_read: number;
  headers: Record<string, string>;
}

async function evaluateAutoReplies(account: AccountRow, syncedEmails: SyncedEmailRecord[]): Promise<void> {
  const db = getDb();
  const rules = db
    .prepare('SELECT * FROM auto_reply_rules WHERE enabled = 1 AND (account_id IS NULL OR account_id = ?)')
    .all(account.id) as Array<{
    id: number;
    name: string;
    account_id: number | null;
    keyword_match: string;
    sender_match: string;
    time_window_start: string;
    time_window_end: string;
    reply_subject: string;
    reply_body: string;
  }>;

  if (rules.length === 0 || syncedEmails.length === 0) return;

  const ownEmails = new Set(
    (db.prepare('SELECT LOWER(email) as e FROM accounts').all() as { e: string }[]).map((r) => r.e)
  );

  for (const mail of syncedEmails) {
    if (mail.is_read) continue;
    const senderLower = mail.from_email.toLowerCase();
    if (!senderLower || ownEmails.has(senderLower)) continue;
    if (isBulkOrNoReplyEmail(senderLower, mail.headers)) continue;

    const msgKey = mail.message_id || `uid-${mail.id}`;
    const haystack = `${mail.subject}\n${mail.text_body}`.toLowerCase();

    for (const rule of rules) {
      if (!isWithinTimeWindow(rule.time_window_start, rule.time_window_end)) continue;

      if (rule.keyword_match.trim()) {
        const keywords = rule.keyword_match
          .split(',')
          .map((k) => k.trim().toLowerCase())
          .filter(Boolean);
        if (keywords.length > 0 && !keywords.some((kw) => haystack.includes(kw))) continue;
      }

      if (rule.sender_match.trim()) {
        const senderFilter = rule.sender_match.trim().toLowerCase();
        if (!senderLower.includes(senderFilter)) continue;
      }

      const alreadySent = db
        .prepare('SELECT id FROM auto_reply_log WHERE rule_id = ? AND original_message_id = ?')
        .get(rule.id, msgKey);
      if (alreadySent) continue;

      const recipientName = mail.from_name || senderLower.split('@')[0] || 'there';
      const subject = (rule.reply_subject || `Re: ${mail.subject}`).replaceAll('{name}', recipientName);
      const body = rule.reply_body.replaceAll('{name}', recipientName);

      try {
        await sendMailForAccount(account.id, {
          to: mail.from_email,
          subject,
          text: body,
          inReplyTo: mail.message_id || undefined,
          references: mail.message_id || undefined,
          headers: {
            'Auto-Submitted': 'auto-replied',
            'X-Auto-Response-Suppress': 'All',
          },
        });
        db.prepare(
          'INSERT OR IGNORE INTO auto_reply_log (rule_id, account_id, original_message_id, sender_email, replied_at) VALUES (?, ?, ?, ?, ?)'
        ).run(rule.id, account.id, msgKey, senderLower, new Date().toISOString());
      } catch {
        // Don't interrupt inbox sync if an auto-reply fails
      }
    }
  }
}

export async function syncAccountInbox(accountId: number, limit = 35): Promise<{
  ok: boolean;
  syncedCount: number;
  unreadCount: number;
  error?: string;
}> {
  const db = getDb();
  const row = db.prepare('SELECT * FROM accounts WHERE id = ?').get(accountId) as AccountRow | undefined;
  if (!row) return { ok: false, syncedCount: 0, unreadCount: 0, error: 'Account not found' };

  const acctInput = accountRowToInput(row);
  const imap = createImapClient(acctInput);
  const now = new Date().toISOString();
  const newlyInserted: SyncedEmailRecord[] = [];

  try {
    await imap.connect();
    const lock = await imap.getMailboxLock('INBOX');
    let syncedCount = 0;

    try {
      const mailbox = imap.mailbox;
      const total = mailbox && typeof mailbox !== 'boolean' ? mailbox.exists : 0;
      if (total > 0) {
        const startSeq = Math.max(1, total - limit + 1);
        const range = `${startSeq}:*`;

        const upsertStmt = db.prepare(`
          INSERT INTO emails (
            account_id, uid, message_id, in_reply_to, references_header, folder,
            from_name, from_email, to_addresses, cc_addresses, subject, snippet,
            text_body, html_body, date_iso, is_read, has_attachments, attachments_json,
            headers_json, synced_at
          ) VALUES (?, ?, ?, ?, ?, 'INBOX', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
          ON CONFLICT(account_id, folder, uid) DO UPDATE SET
            is_read = excluded.is_read,
            synced_at = excluded.synced_at
        `);

        const checkExistingStmt = db.prepare(
          'SELECT id FROM emails WHERE account_id = ? AND folder = ? AND uid = ?'
        );

        const markCampaignReplyStmt = db.prepare(
          "UPDATE campaign_recipients SET replied_at = ? WHERE LOWER(email) = ? AND status = 'sent' AND replied_at = ''"
        );

        for await (const msg of imap.fetch(range, { uid: true, flags: true, source: true })) {
          const existed = checkExistingStmt.get(accountId, 'INBOX', msg.uid) as { id: number } | undefined;
          const isRead = msg.flags?.has('\\Seen') ? 1 : 0;

          if (!msg.source) continue;
          const parsed = await simpleParser(msg.source);

          const fromObj = parsed.from?.value?.[0];
          const fromName = fromObj?.name || '';
          const fromEmail = (fromObj?.address || '').toLowerCase();

          const toList = Array.isArray(parsed.to)
            ? parsed.to.flatMap((t) => t.value.map((v) => v.address || '')).filter(Boolean).join(', ')
            : parsed.to?.value?.map((v) => v.address || '').filter(Boolean).join(', ') || '';

          const ccList = Array.isArray(parsed.cc)
            ? parsed.cc.flatMap((t) => t.value.map((v) => v.address || '')).filter(Boolean).join(', ')
            : parsed.cc?.value?.map((v) => v.address || '').filter(Boolean).join(', ') || '';

          const textBody = parsed.text || '';
          const htmlBody = typeof parsed.html === 'string' ? parsed.html : '';
          const snippetSource = textBody || htmlBody.replace(/<[^>]+>/g, ' ');
          const snippet = snippetSource.replace(/\s+/g, ' ').trim().slice(0, 180);
          const dateIso = (parsed.date || new Date()).toISOString();

          const attachmentsMeta = (parsed.attachments || []).map((a, index) => ({
            index,
            filename: a.filename || `attachment-${index + 1}`,
            contentType: a.contentType || 'application/octet-stream',
            size: a.size || a.content?.length || 0,
          }));

          const headerMap: Record<string, string> = {};
          parsed.headers.forEach((val, key) => {
            headerMap[key.toLowerCase()] = typeof val === 'string' ? val : JSON.stringify(val);
          });

          const refsHeader = Array.isArray(parsed.references)
            ? parsed.references.join(' ')
            : parsed.references || '';

          const res = upsertStmt.run(
            accountId,
            msg.uid,
            parsed.messageId || '',
            parsed.inReplyTo || '',
            refsHeader,
            fromName,
            fromEmail,
            toList,
            ccList,
            parsed.subject || '(No Subject)',
            snippet,
            textBody,
            htmlBody,
            dateIso,
            isRead,
            attachmentsMeta.length > 0 ? 1 : 0,
            JSON.stringify(attachmentsMeta),
            JSON.stringify(headerMap),
            now
          );

          syncedCount++;

          if (!existed) {
            const insertedId = Number(res.lastInsertRowid);
            newlyInserted.push({
              id: insertedId,
              account_id: accountId,
              message_id: parsed.messageId || '',
              from_name: fromName,
              from_email: fromEmail,
              subject: parsed.subject || '(No Subject)',
              text_body: textBody,
              is_read: isRead,
              headers: headerMap,
            });
            if (fromEmail) {
              markCampaignReplyStmt.run(dateIso, fromEmail);
            }
          }
        }
      }
    } finally {
      lock.release();
    }

    const unreadCount = (
      db.prepare("SELECT COUNT(*) as c FROM emails WHERE account_id = ? AND folder = 'INBOX' AND is_read = 0").get(accountId) as {
        c: number;
      }
    ).c;

    db.prepare(
      "UPDATE accounts SET status = 'connected', last_error = '', last_sync_at = ?, unread_count = ?, updated_at = ? WHERE id = ?"
    ).run(now, unreadCount, now, accountId);

    // Evaluate auto-replies for newly discovered unread messages
    await evaluateAutoReplies(row, newlyInserted);

    return { ok: true, syncedCount, unreadCount };
  } catch (err) {
    const msg = formatMailError(err, 'IMAP');
    db.prepare("UPDATE accounts SET status = 'failed', last_error = ?, updated_at = ? WHERE id = ?").run(
      msg,
      now,
      accountId
    );
    return { ok: false, syncedCount: 0, unreadCount: row.unread_count, error: msg };
  } finally {
    try {
      await imap.logout();
    } catch {
      // ignore
    }
  }
}

export async function sendMailForAccount(
  accountId: number,
  options: {
    to: string;
    cc?: string;
    subject: string;
    text: string;
    html?: string;
    inReplyTo?: string;
    references?: string;
    headers?: Record<string, string>;
  }
): Promise<{ messageId: string }> {
  const db = getDb();
  const row = db.prepare('SELECT * FROM accounts WHERE id = ?').get(accountId) as AccountRow | undefined;
  if (!row) throw new Error('Sender account not found');

  const acctInput = accountRowToInput(row);
  const transport = createSmtpTransport(acctInput);
  try {
    const fromHeader = row.display_name ? `"${row.display_name.replace(/"/g, '')}" <${row.email}>` : row.email;
    const info = await transport.sendMail({
      from: fromHeader,
      to: options.to,
      cc: options.cc || undefined,
      subject: options.subject,
      text: options.text,
      html: options.html || undefined,
      inReplyTo: options.inReplyTo,
      references: options.references,
      headers: options.headers,
    });
    return { messageId: info.messageId || '' };
  } catch (err) {
    throw new Error(formatMailError(err, 'SMTP'));
  } finally {
    transport.close();
  }
}

export async function setEmailReadFlagOnServer(emailId: number, isRead: boolean): Promise<void> {
  const db = getDb();
  const email = db.prepare('SELECT id, account_id, uid, folder FROM emails WHERE id = ?').get(emailId) as
    | { id: number; account_id: number; uid: number; folder: string }
    | undefined;
  if (!email) throw new Error('Email not found');

  db.prepare('UPDATE emails SET is_read = ? WHERE id = ?').run(isRead ? 1 : 0, emailId);

  const unreadCount = (
    db.prepare("SELECT COUNT(*) as c FROM emails WHERE account_id = ? AND folder = 'INBOX' AND is_read = 0").get(
      email.account_id
    ) as { c: number }
  ).c;
  db.prepare('UPDATE accounts SET unread_count = ? WHERE id = ?').run(unreadCount, email.account_id);

  const row = db.prepare('SELECT * FROM accounts WHERE id = ?').get(email.account_id) as AccountRow | undefined;
  if (!row) return;

  const imap = createImapClient(accountRowToInput(row));
  try {
    await imap.connect();
    const lock = await imap.getMailboxLock(email.folder || 'INBOX');
    try {
      if (isRead) {
        await imap.messageFlagsAdd({ uid: email.uid }, ['\\Seen'], { uid: true });
      } else {
        await imap.messageFlagsRemove({ uid: email.uid }, ['\\Seen'], { uid: true });
      }
    } finally {
      lock.release();
    }
  } finally {
    try {
      await imap.logout();
    } catch {
      // ignore
    }
  }
}

export async function deleteEmailOnServer(emailId: number): Promise<void> {
  const db = getDb();
  const email = db.prepare('SELECT id, account_id, uid, folder FROM emails WHERE id = ?').get(emailId) as
    | { id: number; account_id: number; uid: number; folder: string }
    | undefined;
  if (!email) throw new Error('Email not found');

  const row = db.prepare('SELECT * FROM accounts WHERE id = ?').get(email.account_id) as AccountRow | undefined;
  if (row) {
    const imap = createImapClient(accountRowToInput(row));
    try {
      await imap.connect();
      const lock = await imap.getMailboxLock(email.folder || 'INBOX');
      try {
        await imap.messageDelete({ uid: email.uid }, { uid: true });
      } finally {
        lock.release();
      }
    } finally {
      try {
        await imap.logout();
      } catch {
        // ignore
      }
    }
  }

  db.prepare('DELETE FROM emails WHERE id = ?').run(emailId);
  const unreadCount = (
    db.prepare("SELECT COUNT(*) as c FROM emails WHERE account_id = ? AND folder = 'INBOX' AND is_read = 0").get(
      email.account_id
    ) as { c: number }
  ).c;
  db.prepare('UPDATE accounts SET unread_count = ? WHERE id = ?').run(unreadCount, email.account_id);
}

export async function fetchAttachmentFromServer(
  emailId: number,
  attachmentIndex: number
): Promise<{ filename: string; contentType: string; content: Buffer }> {
  const db = getDb();
  const email = db.prepare('SELECT id, account_id, uid, folder FROM emails WHERE id = ?').get(emailId) as
    | { id: number; account_id: number; uid: number; folder: string }
    | undefined;
  if (!email) throw new Error('Email not found');

  const row = db.prepare('SELECT * FROM accounts WHERE id = ?').get(email.account_id) as AccountRow | undefined;
  if (!row) throw new Error('Account not found');

  const imap = createImapClient(accountRowToInput(row));
  try {
    await imap.connect();
    const lock = await imap.getMailboxLock(email.folder || 'INBOX');
    try {
      const msg = await imap.fetchOne(String(email.uid), { source: true }, { uid: true });
      if (!msg || !msg.source) throw new Error('Message source not available');
      const parsed = await simpleParser(msg.source);
      const att = parsed.attachments?.[attachmentIndex];
      if (!att) throw new Error('Attachment not found');
      return {
        filename: att.filename || `attachment-${attachmentIndex + 1}`,
        contentType: att.contentType || 'application/octet-stream',
        content: att.content,
      };
    } finally {
      lock.release();
    }
  } finally {
    try {
      await imap.logout();
    } catch {
      // ignore
    }
  }
}

const BACKUP_FOLDER = 'SlaySphere-Backup';

export async function backupToImapFolder(accountId: number, encryptedPayload: string): Promise<void> {
  const db = getDb();
  const row = db.prepare('SELECT * FROM accounts WHERE id = ?').get(accountId) as AccountRow | undefined;
  if (!row) throw new Error('Backup mailbox account not found');

  const imap = createImapClient(accountRowToInput(row));
  try {
    await imap.connect();
    try {
      await imap.mailboxCreate(BACKUP_FOLDER);
    } catch {
      // Folder may already exist
    }
    const iso = new Date().toISOString();
    const rawEmail = [
      `From: ${row.email}`,
      `To: ${row.email}`,
      `Subject: SlaySphere Encrypted Backup (${iso})`,
      `Date: ${new Date().toUTCString()}`,
      'MIME-Version: 1.0',
      'Content-Type: text/plain; charset=utf-8',
      '',
      encryptedPayload,
    ].join('\r\n');

    await imap.append(BACKUP_FOLDER, rawEmail, ['\\Seen']);
  } catch (err) {
    throw new Error(formatMailError(err, 'IMAP'));
  } finally {
    try {
      await imap.logout();
    } catch {
      // ignore
    }
  }
}

export async function restoreFromImapFolder(accountId: number): Promise<string> {
  const db = getDb();
  const row = db.prepare('SELECT * FROM accounts WHERE id = ?').get(accountId) as AccountRow | undefined;
  if (!row) throw new Error('Restore mailbox account not found');

  const imap = createImapClient(accountRowToInput(row));
  try {
    await imap.connect();
    const lock = await imap.getMailboxLock(BACKUP_FOLDER);
    try {
      const mailbox = imap.mailbox;
      const total = mailbox && typeof mailbox !== 'boolean' ? mailbox.exists : 0;
      if (total === 0) {
        throw new Error(`No backup messages found inside "${BACKUP_FOLDER}".`);
      }
      const msg = await imap.fetchOne(String(total), { source: true });
      if (!msg || !msg.source) {
        throw new Error('Could not read latest backup message.');
      }
      const parsed = await simpleParser(msg.source);
      const attachmentText = parsed.attachments?.[0]?.content?.toString('utf8')?.trim() || '';
      const rawStr = msg.source.toString('utf8');
      const headerSplitIdx = rawStr.indexOf('\r\n\r\n');
      const fallbackRawBody = headerSplitIdx !== -1 ? rawStr.slice(headerSplitIdx + 4).trim() : '';
      const body = (parsed.text || attachmentText || fallbackRawBody).trim();
      if (!body) {
        throw new Error('Backup message body was empty.');
      }
      return body;
    } finally {
      lock.release();
    }
  } catch (err) {
    if (err instanceof Error && err.message.includes(BACKUP_FOLDER)) {
      throw err;
    }
    throw new Error(formatMailError(err, 'IMAP'));
  } finally {
    try {
      await imap.logout();
    } catch {
      // ignore
    }
  }
}
