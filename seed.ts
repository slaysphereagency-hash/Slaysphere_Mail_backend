import { encryptSecret } from './crypto.ts';
import { getDb } from './db.ts';

// Reads SEED_ACCOUNTS from the environment (format: email:password,email:password,...)
// and creates any mailbox that does not exist yet. Existing accounts are never changed.
// Gmail addresses use Gmail IMAP/SMTP, everything else uses Foundermail.
export function seedAccountsFromEnv(): void {
  const raw = (process.env.SEED_ACCOUNTS || '').trim();
  if (!raw) return;

  const db = getDb();
  const now = new Date().toISOString();
  let created = 0;

  for (const entry of raw.split(',')) {
    const trimmed = entry.trim();
    const idx = trimmed.indexOf(':');
    if (idx < 1) continue;
    const email = trimmed.slice(0, idx).trim().toLowerCase();
    const password = trimmed.slice(idx + 1).replace(/\s+/g, '');
    if (!email.includes('@') || !password) continue;

    const exists = db.prepare('SELECT id FROM accounts WHERE email = ?').get(email);
    if (exists) continue;

    const isGmail = email.endsWith('@gmail.com');
    const provider = isGmail ? 'gmail' : 'foundermail';
    const imapHost = isGmail ? 'imap.gmail.com' : 'imap.foundermail.mx';
    const smtpHost = isGmail ? 'smtp.gmail.com' : 'smtp.foundermail.mx';

    try {
      db.prepare(
        `INSERT INTO accounts (
          email, display_name, provider, imap_host, imap_port, imap_security,
          smtp_host, smtp_port, smtp_security, username, password_enc, skip_cert_check,
          status, last_error, created_at, updated_at
        ) VALUES (?, ?, ?, ?, 993, 'ssl', ?, 465, 'ssl', ?, ?, 0, 'not_tested', '', ?, ?)`
      ).run(email, 'Pratik', provider, imapHost, smtpHost, email, encryptSecret(password), now, now);
      created += 1;
    } catch (err) {
      console.error(`Seed account failed for ${email}:`, err instanceof Error ? err.message : err);
    }
  }

  if (created > 0) console.log(`Seeded ${created} mailbox account(s) from SEED_ACCOUNTS.`);
}
