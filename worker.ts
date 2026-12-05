import { scheduleAutoBackup } from './backup.ts';
import { buildSignatureText, getDb } from './db.ts';
import { sendMailForAccount, syncAccountInbox } from './mail.ts';

let campaignWorkerBusy = false;
let syncWorkerBusy = false;
let lastSenderTickAt = 0;

function personalize(text: string, recipient: { name: string; brand: string; email: string }): string {
  const nameFallback = recipient.name?.trim() || recipient.email.split('@')[0] || 'there';
  const brandFallback = recipient.brand?.trim() || 'your brand';
  return text
    .replace(/\{name\}/gi, nameFallback)
    .replace(/\{brand\}/gi, brandFallback);
}

async function processCampaignQueue(): Promise<void> {
  if (campaignWorkerBusy) return;
  campaignWorkerBusy = true;

  try {
    const db = getDb();
    const nowIso = new Date().toISOString();

    // 1. Activate scheduled campaigns whose scheduled_for time has arrived
    db.prepare(
      "UPDATE campaigns SET status = 'running', started_at = ? WHERE status = 'scheduled' AND scheduled_for != '' AND scheduled_for <= ?"
    ).run(nowIso, nowIso);

    // 2. Process one recipient from the oldest running campaign if delay elapsed
    const running = db
      .prepare("SELECT * FROM campaigns WHERE status = 'running' ORDER BY id ASC LIMIT 1")
      .get() as
      | {
          id: number;
          subject: string;
          body: string;
          common_cc: string;
          include_opt_out: number;
          sender_account_ids_json: string;
          delay_seconds: number;
        }
      | undefined;

    if (running) {
      const delayMs = Math.max(1, Number(running.delay_seconds) || 3) * 1000;
      if (Date.now() - lastSenderTickAt >= delayMs) {
        const nextRecipient = db
          .prepare("SELECT * FROM campaign_recipients WHERE campaign_id = ? AND status = 'pending' ORDER BY id ASC LIMIT 1")
          .get(running.id) as
          | {
              id: number;
              email: string;
              name: string;
              brand: string;
            }
          | undefined;

        if (!nextRecipient) {
          db.prepare("UPDATE campaigns SET status = 'completed', completed_at = ? WHERE id = ?").run(
            nowIso,
            running.id
          );
        } else {
          let senderIds: number[] = [];
          try {
            senderIds = JSON.parse(running.sender_account_ids_json);
          } catch {
            senderIds = [];
          }
          if (senderIds.length === 0) {
            senderIds = (db.prepare('SELECT id FROM accounts ORDER BY id ASC').all() as { id: number }[]).map(
              (a) => a.id
            );
          }

          if (senderIds.length === 0) {
            db.prepare(
              "UPDATE campaign_recipients SET status = 'failed', error = 'No sender mailbox configured' WHERE id = ?"
            ).run(nextRecipient.id);
            db.prepare('UPDATE campaigns SET failed_count = failed_count + 1 WHERE id = ?').run(running.id);
          } else {
            const sentSoFar = (
              db
                .prepare("SELECT COUNT(*) as c FROM campaign_recipients WHERE campaign_id = ? AND status != 'pending'")
                .get(running.id) as { c: number }
            ).c;
            const senderId = senderIds[sentSoFar % senderIds.length];

            const subject = personalize(running.subject, nextRecipient);
            let body = personalize(running.body, nextRecipient);
            if (!body.includes('SlaySphere')) {
              body = `${body.trim()}\n\n${buildSignatureText()}`;
            }
            if (running.include_opt_out) {
              body += "\n\n---\nIf this isn't relevant right now, just reply 'unsubscribe' and I won't follow up.";
            }

            lastSenderTickAt = Date.now();
            try {
              const res = await sendMailForAccount(senderId, {
                to: nextRecipient.email,
                cc: running.common_cc || undefined,
                subject,
                text: body,
              });
              db.prepare(
                "UPDATE campaign_recipients SET status = 'sent', sender_account_id = ?, message_id = ?, sent_at = ?, error = '' WHERE id = ?"
              ).run(senderId, res.messageId, new Date().toISOString(), nextRecipient.id);
              db.prepare('UPDATE campaigns SET sent_count = sent_count + 1 WHERE id = ?').run(running.id);
            } catch (err) {
              const msg = err instanceof Error ? err.message : String(err);
              db.prepare(
                "UPDATE campaign_recipients SET status = 'failed', sender_account_id = ?, error = ? WHERE id = ?"
              ).run(senderId, msg, nextRecipient.id);
              db.prepare('UPDATE campaigns SET failed_count = failed_count + 1 WHERE id = ?').run(running.id);
            }
          }

          const remaining = (
            db
              .prepare("SELECT COUNT(*) as c FROM campaign_recipients WHERE campaign_id = ? AND status = 'pending'")
              .get(running.id) as { c: number }
          ).c;
          if (remaining === 0) {
            db.prepare("UPDATE campaigns SET status = 'completed', completed_at = ? WHERE id = ?").run(
              new Date().toISOString(),
              running.id
            );
            scheduleAutoBackup();
          }
        }
      }
    }

    // 3. Auto follow-up nudges for completed campaigns where follow_up_days > 0
    const followUpCandidates = db
      .prepare(
        `SELECT cr.id, cr.email, cr.name, cr.brand, cr.sender_account_id, cr.sent_at, cr.message_id,
                c.follow_up_days, c.follow_up_subject, c.follow_up_body, c.subject as orig_subject
         FROM campaign_recipients cr
         JOIN campaigns c ON c.id = cr.campaign_id
         WHERE c.follow_up_days > 0
           AND cr.status = 'sent'
           AND cr.replied_at = ''
           AND cr.follow_up_status = 'pending'
           AND cr.sent_at != ''
         LIMIT 5`
      )
      .all() as Array<{
      id: number;
      email: string;
      name: string;
      brand: string;
      sender_account_id: number | null;
      sent_at: string;
      message_id: string;
      follow_up_days: number;
      follow_up_subject: string;
      follow_up_body: string;
      orig_subject: string;
    }>;

    for (const item of followUpCandidates) {
      const sentMs = Date.parse(item.sent_at);
      if (Number.isNaN(sentMs)) continue;
      const dueMs = sentMs + item.follow_up_days * 24 * 60 * 60 * 1000;
      if (Date.now() < dueMs || !item.sender_account_id) continue;

      const fSubject = personalize(item.follow_up_subject || `Re: ${item.orig_subject}`, item);
      const fBody = personalize(
        item.follow_up_body ||
          `Hi {name},\n\nJust following up briefly on my note regarding creator campaigns for {brand}. Let me know if you'd like me to share a few relevant creator profiles!\n\n${buildSignatureText()}`,
        item
      );

      try {
        await sendMailForAccount(item.sender_account_id, {
          to: item.email,
          subject: fSubject,
          text: fBody,
          inReplyTo: item.message_id || undefined,
          references: item.message_id || undefined,
        });
        db.prepare(
          "UPDATE campaign_recipients SET follow_up_status = 'sent', follow_up_sent_at = ? WHERE id = ?"
        ).run(new Date().toISOString(), item.id);
      } catch {
        db.prepare("UPDATE campaign_recipients SET follow_up_status = 'failed' WHERE id = ?").run(item.id);
      }
    }
  } finally {
    campaignWorkerBusy = false;
  }
}

async function runBackgroundInboxSync(): Promise<void> {
  if (syncWorkerBusy) return;
  syncWorkerBusy = true;
  try {
    const db = getDb();
    const accounts = db.prepare('SELECT id FROM accounts WHERE status != ?').all('not_tested') as { id: number }[];
    for (const acct of accounts) {
      try {
        await syncAccountInbox(acct.id, 25);
      } catch {
        // Keep syncing remaining accounts
      }
    }
  } finally {
    syncWorkerBusy = false;
  }
}

export function startBackgroundWorkers(): void {
  setInterval(() => {
    void processCampaignQueue();
  }, 3000);

  setInterval(() => {
    void runBackgroundInboxSync();
  }, 180000);
}
