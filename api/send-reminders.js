import crypto from 'crypto';
import { createClient } from '@supabase/supabase-js';
function cleanEnv(val) {
  return String(val || '').trim().replace(/^['"]|['"]$/g, '');
}

function resolveServerSupabaseKeyInfo() {
  const candidates = [
    { name: 'SUPABASE_SECRET_KEY', value: cleanEnv(process.env.SUPABASE_SECRET_KEY) },
    { name: 'SUPABASE_SERVICE_ROLE_KEY', value: cleanEnv(process.env.SUPABASE_SERVICE_ROLE_KEY) },
  ].filter((c) => Boolean(c.value));
  const describeKind = (k) => {
    if (/^[A-Z0-9_]+\s*=/.test(k)) return 'contains NAME= prefix (paste only the key value)';
    if (k.startsWith('sb_publishable_')) return 'publishable key (sb_publishable_...)';
    if (k.startsWith('sb_secret_')) return 'secret key (sb_secret_...)';
    if (k.startsWith('eyJ')) {
      try {
        const p = JSON.parse(Buffer.from(k.split('.')[1], 'base64url').toString('utf8'));
        return `legacy JWT (role: ${p?.role || 'unknown'})`;
      } catch {}
      return 'JWT-like value';
    }
    return 'unrecognized format';
  };
  const valid = candidates.find((c) => !isPublishableOrAnonKey(c.value) && !/^[A-Z0-9_]+\s*=/.test(c.value));
  if (valid) {
    return {
      ok: true,
      key: valid.value,
      name: valid.name,
      skipped: candidates.filter((c) => c !== valid && isPublishableOrAnonKey(c.value)).map((c) => c.name),
    };
  }
  const envName = cleanEnv(process.env.VERCEL_ENV) || 'unknown';
  if (!candidates.length) {
    return {
      ok: false,
      key: '',
      name: '',
      diag: `Missing Supabase secret key in Vercel (${envName}): set SUPABASE_SECRET_KEY (sb_secret_...) and redeploy.`,
    };
  }
  const detail = candidates.map((c) => `${c.name} = ${describeKind(c.value)}`).join('; ');
  return {
    ok: false,
    key: '',
    name: '',
    diag: `Server key misconfigured in Vercel (${envName}): ${detail}. Put your sb_secret_... key from Supabase Settings -> API Keys into SUPABASE_SECRET_KEY, remove the wrong value, and redeploy.`,
  };
}

function getServerSupabaseKey() {
  return resolveServerSupabaseKeyInfo().key;
}

function isPublishableOrAnonKey(key) {
  if (!key) return false;
  if (key.startsWith('sb_publishable_')) return true;
  if (key.startsWith('eyJ')) {
    try {
      const payload = JSON.parse(Buffer.from(key.split('.')[1], 'base64url').toString('utf8'));
      return payload?.role === 'anon';
    } catch {}
  }
  return false;
}

function createServerSupabase(supabaseUrl, serverKey, userBearerToken = null) {
  const opts = {
    auth: { persistSession: false, autoRefreshToken: false, detectSessionInUrl: false },
    global: {
      fetch: (url, init = {}) => {
        const headers = new Headers(init.headers || {});
        const auth = headers.get('Authorization') || headers.get('authorization') || '';
        if (serverKey.startsWith('sb_') && auth === `Bearer ${serverKey}`) {
          headers.delete('Authorization');
          headers.delete('authorization');
        }
        if (userBearerToken && (!auth || auth === `Bearer ${serverKey}`)) {
          headers.set('Authorization', `Bearer ${userBearerToken}`);
        }
        headers.set('apikey', serverKey);
        return fetch(url, { ...init, headers });
      },
    },
  };
  return createClient(supabaseUrl, serverKey, opts);
}


function escapeHtml(str) {
  return String(str || '').replace(/[&<>"']/g, (c) => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
  }[c]));
}

export default async function handler(req, res) {
  res.setHeader('Content-Type', 'application/json');
  res.setHeader('Cache-Control', 'no-store');
  if (req.method === 'OPTIONS') return res.status(200).end();

  if (req.method !== 'GET' && req.method !== 'POST') {
    return res.status(405).json({ error: 'Method not allowed' });
  }
  const cronSecret = cleanEnv(process.env.CRON_SECRET);
  const providedAuth = String(req.headers.authorization || '');
  const expectedAuth = `Bearer ${cronSecret}`;
  const isCronValid =
    cronSecret.length > 0 &&
    providedAuth.length === expectedAuth.length &&
    crypto.timingSafeEqual(Buffer.from(providedAuth), Buffer.from(expectedAuth));
  if (!isCronValid) {
    return res.status(401).json({ error: 'Unauthorized: valid CRON_SECRET required' });
  }

  const supabaseUrl = cleanEnv(process.env.SUPABASE_URL);
  const keyInfo = resolveServerSupabaseKeyInfo();
  const serviceKey = keyInfo.key;
  if (!keyInfo.ok) return res.status(500).json({ error: keyInfo.diag });
  const resendKey = cleanEnv(process.env.RESEND_API_KEY);
  const fromEmail = cleanEnv(process.env.REMINDER_FROM_EMAIL) || 'reminders@company.com';
  const vercelUrl = cleanEnv(process.env.VERCEL_PROJECT_PRODUCTION_URL || process.env.VERCEL_URL);
  const rawHost = String(req.headers.host || '').replace(/[^a-zA-Z0-9.:\-]/g, '');
  const appUrl = cleanEnv(process.env.APP_URL) || (vercelUrl ? `https://${vercelUrl}` : `https://${rawHost}`);

  if (!supabaseUrl || !serviceKey || !resendKey) {
    return res.status(500).json({ error: 'Missing SUPABASE_* or RESEND_API_KEY env vars' });
  }

  try {
    const supabase = createServerSupabase(supabaseUrl, serviceKey);
    const now = Date.now();
    // Set REMINDER_WINDOW_MINUTES (e.g. 1440 on daily Vercel Hobby cron, or 35 with frequent external cron)
    const windowMins = Math.max(5, Math.min(2880, Number(cleanEnv(process.env.REMINDER_WINDOW_MINUTES) || 35)));
    const windowEnd = now + windowMins * 60 * 1000;

    const { data: meetings, error } = await supabase
      .from('meetings')
      .select('*')
      .neq('description', '[INSTANT]')
      .limit(500);

    if (error) return res.status(500).json({ error: error.message });

    const getNextOccurrence = (m) => {
      const base = new Date(m.start_time);
      if (isNaN(base.getTime())) return null;
      const rec = String(m.recurrence || 'none').toLowerCase();
      if (rec === 'none') {
        if (m.reminder_sent) return null;
        return base.getTime() >= now && base.getTime() <= windowEnd ? base : null;
      }
      let probe = new Date(base);
      if (probe.getTime() < now) {
        if (rec === 'daily') {
          const steps = Math.ceil((now - probe.getTime()) / 86400000);
          probe = new Date(probe.getTime() + steps * 86400000);
        } else if (rec === 'weekly') {
          const steps = Math.ceil((now - probe.getTime()) / (7 * 86400000));
          probe = new Date(probe.getTime() + steps * 7 * 86400000);
        } else if (rec === 'monthly') {
          const anchorDay = base.getUTCDate();
          const baseYr = base.getUTCFullYear();
          const baseMo = base.getUTCMonth();
          let mOffset = Math.max(0, (new Date(now).getUTCFullYear() - baseYr) * 12 + (new Date(now).getUTCMonth() - baseMo));
          let guard = 0;
          while (guard < 24) {
            const totalMo = baseMo + mOffset;
            const y = baseYr + Math.floor(totalMo / 12);
            const mo = ((totalMo % 12) + 12) % 12;
            const maxDay = new Date(Date.UTC(y, mo + 1, 0)).getUTCDate();
            probe = new Date(Date.UTC(y, mo, Math.min(anchorDay, maxDay), base.getUTCHours(), base.getUTCMinutes(), base.getUTCSeconds(), base.getUTCMilliseconds()));
            if (probe.getTime() >= now) break;
            mOffset++;
            guard++;
          }
        } else {
          return null;
        }
      }
      if (probe.getTime() < now || probe.getTime() > windowEnd) return null;
      const occKey = probe.toISOString().slice(0, 10);
      if (m.last_reminder_occ && String(m.last_reminder_occ) === occKey) return null;
      return probe;
    };

    let sentCount = 0;
    for (const m of meetings || []) {
      const occDt = getNextOccurrence(m);
      if (!occDt) continue;
      const rsvps = m.rsvps && typeof m.rsvps === 'object' ? m.rsvps : {};
      const isDeclined = (em) => String(rsvps[String(em).toLowerCase()] || '').toLowerCase() === 'declined';
      const hostEmail = (m.host_email || '').trim().toLowerCase();
      const invitees = [...new Set((m.invitees || []).map((e) => String(e).trim().toLowerCase()).filter((e) => e && !isDeclined(e)))];
      const hostOk = hostEmail && !isDeclined(hostEmail);
      const toField = hostOk ? [hostEmail] : (invitees.length ? [invitees[0]] : []);
      if (!toField.length) continue;
      const bccField = invitees.filter((e) => e !== toField[0]);

      const joinLink = `${appUrl}/?room=${encodeURIComponent(m.room_code)}`;
      const emailPayload = {
        from: `OMN1 Teams <${fromEmail}>`,
        to: toField,
        subject: windowMins <= 60 ? `Reminder: "${m.title}" starts in ${windowMins} minutes` : `Reminder: Upcoming meeting "${m.title}"`,
        html: `
          <div style="font-family:sans-serif;background:#f5f5f5;color:#242424;padding:24px;border-radius:12px;border:1px solid #e1e1e1;">
            <h2 style="color:#047857;margin:0 0 10px;">OMN1 Teams Meeting Reminder</h2>
            <p>Your meeting <strong>${escapeHtml(m.title)}</strong> is starting soon.</p>
            <p style="color:#616161;">Time: ${occDt.toUTCString()}</p>
            <a href="${escapeHtml(joinLink)}" style="display:inline-block;margin-top:12px;padding:12px 20px;background:#10c98f;color:#041a12;text-decoration:none;font-weight:700;border-radius:8px;">
              Join Video Conference
            </a>
          </div>
        `,
      };
      if (bccField.length > 0) emailPayload.bcc = bccField;

      const emailRes = await fetch('https://api.resend.com/emails', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${resendKey}`,
        },
        body: JSON.stringify(emailPayload),
      });

      if (emailRes.ok) {
        const rec = String(m.recurrence || 'none').toLowerCase();
        if (rec === 'none') {
          await supabase.from('meetings').update({ reminder_sent: true }).eq('id', m.id);
        } else {
          const occKey = occDt.toISOString().slice(0, 10);
          const { error: uErr } = await supabase.from('meetings').update({ last_reminder_occ: occKey }).eq('id', m.id);
          if (uErr && /last_reminder_occ|column|schema/i.test(uErr.message || '')) {
            await supabase.from('meetings').update({ reminder_sent: true }).eq('id', m.id);
          }
        }
        sentCount++;
      }
    }

    // Also dispatch due scheduled_messages & purge expired disappearing messages
    let scheduledDispatched = 0;
    let purgedCount = 0;
    try {
      await supabase
        .from('scheduled_messages')
        .update({ status: 'pending' })
        .eq('status', 'sending')
        .lte('send_at', new Date(now - 5 * 60 * 1000).toISOString());

      const { data: dueMsgs } = await supabase
        .from('scheduled_messages')
        .select('*')
        .eq('status', 'pending')
        .lte('send_at', new Date(now).toISOString())
        .limit(100);

      for (const sm of dueMsgs || []) {
        const { data: claimed } = await supabase
          .from('scheduled_messages')
          .update({ status: 'sending' })
          .eq('id', sm.id)
          .eq('status', 'pending')
          .select()
          .maybeSingle();
        if (!claimed) continue;
        let schedExpiresAt = null;
        const { data: thr } = await supabase
          .from('chat_threads')
          .select('members, disappear_after_sec')
          .eq('id', claimed.thread_id)
          .maybeSingle();
        const senderEmailLow = String(claimed.sender_email || '').trim().toLowerCase();
        const membersLow = Array.isArray(thr?.members) ? thr.members.map((e) => String(e).toLowerCase()) : [];
        if (!thr || !senderEmailLow || !membersLow.includes(senderEmailLow)) {
          await supabase.from('scheduled_messages').delete().eq('id', claimed.id);
          continue;
        }
        const sec = Number(thr?.disappear_after_sec || 0);
        if (sec > 0) schedExpiresAt = new Date(Date.now() + sec * 1000).toISOString();
        const { error: insErr } = await supabase.from('chat_messages').insert({
          thread_id: claimed.thread_id,
          sender_id: claimed.sender_id,
          sender_email: claimed.sender_email,
          sender_name: claimed.sender_name,
          text: claimed.text,
          is_silent: Boolean(claimed.is_silent),
          reply_to: claimed.reply_to || null,
          expires_at: schedExpiresAt,
        });
        if (!insErr) {
          await supabase
            .from('scheduled_messages')
            .update({ status: 'sent', sent_at: new Date().toISOString() })
            .eq('id', claimed.id);
          scheduledDispatched++;
        } else {
          await supabase
            .from('scheduled_messages')
            .update({ status: 'pending' })
            .eq('id', claimed.id);
        }
      }
    } catch {}
    try {
      const { data: purged } = await supabase.rpc('purge_expired_chat_messages');
      if (typeof purged === 'number') purgedCount = purged;
    } catch {}

    return res.status(200).json({ ok: true, remindersSent: sentCount, scheduledDispatched, purgedCount, windowMinutes: windowMins });
  } catch (err) {
    console.error('send-reminders error:', err);
    return res.status(500).json({ error: err?.message || 'Reminder job failed' });
  }
}
