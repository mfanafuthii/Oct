import crypto from 'crypto';
import { createClient } from '@supabase/supabase-js';
function cleanEnv(val) {
  return String(val || '').trim().replace(/^['"]|['"]$/g, '');
}


const _memRlBuckets = new Map();
async function checkRateLimit(supabaseClient, key, maxHits, windowSec) {
  const cleanKey = String(key || '').slice(0, 220);
  if (!cleanKey) return { allowed: true, retryAfterSec: 0 };
  if (supabaseClient) {
    try {
      const { data, error } = await supabaseClient.rpc('check_rate_limit', {
        p_key: cleanKey,
        p_max: maxHits,
        p_window_sec: windowSec,
      });
      if (!error && data && typeof data.allowed === 'boolean') {
        return { allowed: data.allowed, retryAfterSec: Number(data.retry_after_sec || 0) };
      }
    } catch {}
  }
  const now = Date.now();
  if (_memRlBuckets.size > 4000) _memRlBuckets.clear();
  const rec = _memRlBuckets.get(cleanKey);
  if (!rec || rec.resetAt <= now) {
    _memRlBuckets.set(cleanKey, { count: 1, resetAt: now + windowSec * 1000 });
    return { allowed: true, retryAfterSec: 0 };
  }
  rec.count += 1;
  if (rec.count > maxHits) {
    return { allowed: false, retryAfterSec: Math.max(1, Math.ceil((rec.resetAt - now) / 1000)) };
  }
  return { allowed: true, retryAfterSec: 0 };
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


async function findUserByEmailPaginated(supabase, targetEmail) {
  try {
    const { data: prof, error: profErr } = await supabase
      .from('profiles')
      .select('id, email, display_name, avatar_url')
      .eq('email', targetEmail)
      .maybeSingle();
    if (!profErr && prof?.id) {
      return {
        id: prof.id,
        email: prof.email.toLowerCase(),
        user_metadata: {
          full_name: prof.display_name || prof.email.split('@')[0],
          avatar_url: prof.avatar_url || '',
        },
      };
    }
  } catch {}

  let page = 1;
  const perPage = 1000;
  while (page <= 50) {
    const { data, error } = await supabase.auth.admin.listUsers({ page, perPage });
    if (error) throw error;
    const users = data?.users || [];
    const found = users.find((u) => (u.email || '').toLowerCase() === targetEmail);
    if (found) return found;
    if (users.length < perPage) break;
    page++;
  }
  return null;
}

export default async function handler(req, res) {
  res.setHeader('Content-Type', 'application/json');
  res.setHeader('Cache-Control', 'no-store');
  if (req.method === 'OPTIONS') return res.status(200).end();

  const supabaseUrl = cleanEnv(process.env.SUPABASE_URL);
  const keyInfo = resolveServerSupabaseKeyInfo();
  const serviceKey = keyInfo.key;
  if (!supabaseUrl) {
    return res.status(500).json({ error: 'Missing SUPABASE_URL in Vercel.' });
  }
  if (!keyInfo.ok) {
    return res.status(500).json({ error: keyInfo.diag });
  }
  const formatDbErr = (err) => {
    if (!err) return 'Database error';
    const msg = String(err.message || err);
    if (err.code === '42501' || /permission denied/i.test(msg)) {
      return `Permission denied for table (${msg}). Run omn1-supabase-setup-v6.6.1-v20.sql in Supabase SQL Editor and confirm Vercel uses your SUPABASE_SECRET_KEY (sb_secret_...) or service_role key.`;
    }
    return msg;
  };

  const authHeader = req.headers.authorization || req.headers.Authorization || '';
  const token = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : null;
  if (!token) return res.status(401).json({ error: 'Missing Authorization token' });

  const supabase = createServerSupabase(supabaseUrl, serviceKey);
  const { data: { user }, error: authErr } = await supabase.auth.getUser(token);
  if (authErr || !user) return res.status(401).json({ error: 'Invalid session' });

  try {
    const body = typeof req.body === 'string' ? JSON.parse(req.body) : (req.body || {});
    const action = req.query.action || body.action;
    const mtRl = await checkRateLimit(supabase, `mtg:${user.id}`, 40, 60);
    if (!mtRl.allowed) return res.status(429).json({ error: `Too many requests. Try again in ${mtRl.retryAfterSec}s.` });
    const myEmail = (user.email || '').toLowerCase();

    if (action === 'lookup_user') {
      const email = String(req.query.email || body.email || '').trim().toLowerCase();
      if (!email) return res.status(400).json({ error: 'Missing email' });

      const match = await findUserByEmailPaginated(supabase, email);
      if (!match) return res.status(404).json({ error: 'No registered user found with that email' });

      return res.status(200).json({
        user: {
          id: match.id,
          email: match.email,
          name: match.user_metadata?.full_name || match.email.split('@')[0],
          avatar_url: match.user_metadata?.avatar_url || '',
        },
      });
    }

    if (action === 'list') {
      const colsFull = 'id, title, description, room_code, start_time, duration_min, host_id, host_email, invitees, recurrence, rsvps, timezone, waiting_room, reminder_sent, created_at';
      const colsBase = 'id, title, description, room_code, start_time, host_id, host_email, invitees, recurrence, rsvps, timezone, waiting_room, reminder_sent, created_at';
      const runList = (cols) => Promise.all([
        supabase
          .from('meetings')
          .select(cols)
          .neq('description', '[INSTANT]')
          .eq('host_id', user.id)
          .order('start_time', { ascending: true })
          .limit(200),
        myEmail
          ? supabase
              .from('meetings')
              .select(cols)
              .neq('description', '[INSTANT]')
              .contains('invitees', [myEmail])
              .order('start_time', { ascending: true })
              .limit(200)
          : Promise.resolve({ data: [], error: null }),
      ]);
      let [ownedRes, invRes] = await runList(colsFull);
      if ((ownedRes.error && /duration_min|column|schema/i.test(ownedRes.error.message || '')) || (invRes.error && /duration_min|column|schema/i.test(invRes.error.message || ''))) {
        [ownedRes, invRes] = await runList(colsBase);
      }
      if (ownedRes.error) return res.status(500).json({ error: formatDbErr(ownedRes.error) });
      if (invRes.error) return res.status(500).json({ error: formatDbErr(invRes.error) });
      const byId = new Map();
      for (const m of [...(ownedRes.data || []), ...(invRes.data || [])]) {
        if (m?.id) byId.set(m.id, m);
      }
      const visible = [...byId.values()].sort((a, b) => String(a.start_time || '').localeCompare(String(b.start_time || '')));
      return res.status(200).json({ meetings: visible });
    }

    if (action === 'create' && req.method === 'POST') {
      const { title, description, room_code, start_time, duration_min, invitees, recurrence, timezone, waiting_room } = body;
      const parsedDur = Math.max(15, Math.min(240, Number(duration_min) || 60));
      const cleanRoom = String(room_code || '').trim();
      if (!title || !cleanRoom || !start_time || !/^[A-Za-z0-9][A-Za-z0-9._-]{0,119}$/.test(cleanRoom)) {
        return res.status(400).json({ error: 'Missing or invalid title, room_code, or start_time' });
      }
      const { data: dupRoom, error: dupErr } = await supabase.from('meetings').select('id').eq('room_code', cleanRoom).maybeSingle();
      if (dupErr) return res.status(500).json({ error: formatDbErr(dupErr) });
      if (dupRoom) {
        return res.status(409).json({ error: 'A meeting with that room code already exists' });
      }
      const parsedStart = new Date(start_time);
      if (isNaN(parsedStart.getTime())) {
        return res.status(400).json({ error: 'Invalid start_time timestamp' });
      }

      const allowedRec = ['none', 'daily', 'weekly', 'monthly'];
      const cleanRec = allowedRec.includes(String(recurrence || 'none').toLowerCase())
        ? String(recurrence || 'none').toLowerCase()
        : 'none';
      const cleanTz = String(timezone || 'UTC').slice(0, 64);

      const cleanInvitees = Array.isArray(invitees)
        ? [...new Set(invitees.map((e) => String(e).trim().toLowerCase()).filter((e) => /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(e)))].slice(0, 100)
        : [];
      const safeDesc = description === '[INSTANT]' ? '' : (description || '');

      const initialRsvps = { [myEmail]: 'accepted' };
      const insertRow = {
        title: String(title).slice(0, 200),
        description: String(safeDesc).slice(0, 2000),
        room_code: cleanRoom,
        start_time: parsedStart.toISOString(),
        duration_min: parsedDur,
        host_id: user.id,
        host_email: myEmail,
        invitees: cleanInvitees,
        recurrence: cleanRec,
        rsvps: initialRsvps,
        timezone: cleanTz,
        waiting_room: Boolean(waiting_room),
        reminder_sent: false,
      };
      let { data, error } = await supabase
        .from('meetings')
        .insert(insertRow)
        .select('id, title, description, room_code, start_time, duration_min, host_id, host_email, invitees, recurrence, rsvps, timezone, waiting_room, reminder_sent, created_at')
        .single();
      if (error && /duration_min|column|schema/i.test(error.message || '')) {
        delete insertRow.duration_min;
        ({ data, error } = await supabase
          .from('meetings')
          .insert(insertRow)
          .select('id, title, description, room_code, start_time, host_id, host_email, invitees, recurrence, rsvps, timezone, waiting_room, reminder_sent, created_at')
          .single());
        if (data) data.duration_min = parsedDur;
      }

      if (error) return res.status(500).json({ error: formatDbErr(error) });
      return res.status(201).json({ meeting: data });
    }


    if (action === 'update' && req.method === 'POST') {
      const { meeting_id, title, description, start_time, duration_min, invitees, recurrence, timezone, waiting_room } = body;
      if (!meeting_id || !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(String(meeting_id))) {
        return res.status(400).json({ error: 'Invalid meeting_id' });
      }
      const { data: existing, error: selErr } = await supabase
        .from('meetings')
        .select('id, host_id, host_email, start_time, room_code')
        .eq('id', meeting_id)
        .maybeSingle();
      if (selErr || !existing) return res.status(404).json({ error: 'Meeting not found' });
      const isOwner = (existing.host_id && existing.host_id === user.id) || (!existing.host_id && (existing.host_email || '').toLowerCase() === myEmail);
      if (!isOwner) return res.status(403).json({ error: 'Only the meeting host can edit this meeting' });

      const patch = {};
      if (title !== undefined) {
        const cleanTitle = String(title || '').trim().slice(0, 200);
        if (!cleanTitle) return res.status(400).json({ error: 'Meeting title cannot be empty' });
        patch.title = cleanTitle;
      }
      if (description !== undefined) {
        const dStr = String(description || '').slice(0, 2000);
        patch.description = dStr.trim() === '[INSTANT]' ? '' : dStr;
      }
      if (start_time !== undefined) {
        const parsedStart = new Date(start_time);
        if (isNaN(parsedStart.getTime())) return res.status(400).json({ error: 'Invalid start_time timestamp' });
        patch.start_time = parsedStart.toISOString();
        if (patch.start_time !== existing.start_time) patch.reminder_sent = false;
      }
      if (Array.isArray(invitees)) {
        patch.invitees = [...new Set(invitees.map((e) => String(e).trim().toLowerCase()).filter((e) => /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(e)))].slice(0, 100);
      }
      if (recurrence !== undefined) {
        const allowedRec = ['none', 'daily', 'weekly', 'monthly'];
        patch.recurrence = allowedRec.includes(String(recurrence).toLowerCase()) ? String(recurrence).toLowerCase() : 'none';
      }
      if (timezone !== undefined) patch.timezone = String(timezone || 'UTC').slice(0, 64);
      if (waiting_room !== undefined) patch.waiting_room = Boolean(waiting_room);
      if (duration_min !== undefined) patch.duration_min = Math.max(15, Math.min(240, Number(duration_min) || 60));

      let { data: updated, error: updErr } = await supabase
        .from('meetings')
        .update(patch)
        .eq('id', meeting_id)
        .select('id, title, description, room_code, start_time, duration_min, host_id, host_email, invitees, recurrence, rsvps, timezone, waiting_room, reminder_sent, created_at')
        .single();
      if (updErr && /duration_min|column|schema/i.test(updErr.message || '')) {
        const savedDur = patch.duration_min;
        delete patch.duration_min;
        ({ data: updated, error: updErr } = await supabase
          .from('meetings')
          .update(patch)
          .eq('id', meeting_id)
          .select('id, title, description, room_code, start_time, host_id, host_email, invitees, recurrence, rsvps, timezone, waiting_room, reminder_sent, created_at')
          .single());
        if (updated && savedDur) updated.duration_min = savedDur;
      }
      if (updErr) return res.status(500).json({ error: formatDbErr(updErr) });
      return res.status(200).json({ ok: true, meeting: updated });
    }

    if (action === 'delete' && req.method === 'POST') {
      const { meeting_id } = body;
      if (!meeting_id || !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(String(meeting_id))) {
        return res.status(400).json({ error: 'Invalid meeting_id' });
      }
      const { data: existing, error: selErr } = await supabase
        .from('meetings')
        .select('id, title, host_id, host_email, invitees')
        .eq('id', meeting_id)
        .maybeSingle();
      if (selErr || !existing) return res.status(404).json({ error: 'Meeting not found' });
      const isOwner = (existing.host_id && existing.host_id === user.id) || (!existing.host_id && (existing.host_email || '').toLowerCase() === myEmail);
      if (!isOwner) return res.status(403).json({ error: 'Only the meeting host can cancel this meeting' });

      const { error: delErr } = await supabase.from('meetings').delete().eq('id', meeting_id);
      if (delErr) return res.status(500).json({ error: formatDbErr(delErr) });
      return res.status(200).json({ ok: true, deleted_id: meeting_id, title: existing.title, invitees: existing.invitees || [] });
    }

    if (action === 'rsvp' && req.method === 'POST') {
      const { meeting_id, status } = body;
      const cleanStatus = String(status || '').toLowerCase();
      if (!meeting_id || !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(String(meeting_id)) || !['accepted', 'tentative', 'declined'].includes(cleanStatus)) {
        return res.status(400).json({ error: 'Invalid meeting_id or RSVP status' });
      }
      const { data: mRow, error: selErr } = await supabase
        .from('meetings')
        .select('id, host_id, host_email, invitees, rsvps')
        .eq('id', meeting_id)
        .maybeSingle();
      if (selErr || !mRow) return res.status(404).json({ error: 'Meeting not found' });

      const isAllowed =
        mRow.host_id === user.id ||
        (mRow.host_email || '').toLowerCase() === myEmail ||
        (Array.isArray(mRow.invitees) && mRow.invitees.some((e) => String(e).toLowerCase() === myEmail));
      if (!isAllowed) return res.status(403).json({ error: 'Forbidden' });

      const safeRsvps = mRow.rsvps && typeof mRow.rsvps === 'object' && !Array.isArray(mRow.rsvps) ? { ...mRow.rsvps } : {};
      const nextRsvps = ['__proto__', 'constructor', 'prototype'].includes(myEmail) ? safeRsvps : { ...safeRsvps, [myEmail]: cleanStatus };
      const { data: updated, error: updErr } = await supabase
        .from('meetings')
        .update({ rsvps: nextRsvps })
        .eq('id', meeting_id)
        .select('id, title, description, room_code, start_time, host_id, host_email, invitees, recurrence, rsvps, timezone, waiting_room, reminder_sent, created_at')
        .single();
      if (updErr) return res.status(500).json({ error: formatDbErr(updErr) });
      return res.status(200).json({ ok: true, meeting: updated });
    }

    if (action === 'set_pin' && req.method === 'POST') {
      const { room_code, pin } = body;
      if (!room_code) return res.status(400).json({ error: 'Missing room_code' });
      const rawPin = String(pin || '').trim();
      const cleanPin = rawPin.replace(/\D/g, '');
      if (rawPin && cleanPin.length !== 4) {
        return res.status(400).json({ error: 'PIN must be exactly 4 digits' });
      }
      const cleanPinRoom = String(room_code || '').trim();
      if (!/^[A-Za-z0-9][A-Za-z0-9._-]{0,119}$/.test(cleanPinRoom)) {
        return res.status(400).json({ error: 'Invalid room_code format' });
      }
      const pinPepper = cleanEnv(process.env.PIN_PEPPER || getServerSupabaseKey() || '');
      const pinSalt = crypto.randomBytes(16).toString('hex');
      const pinHash = cleanPin.length === 4
        ? `v2:${pinSalt}:${crypto.createHmac('sha256', pinPepper).update(`${pinSalt}:${cleanPinRoom}:${cleanPin}`).digest('hex')}`
        : null;

      const { data: existing } = await supabase
        .from('meetings')
        .select('id, host_id, host_email')
        .eq('room_code', cleanPinRoom)
        .maybeSingle();

      if (existing) {
        const isOwner =
          (existing.host_id && existing.host_id === user.id) ||
          (!existing.host_id && (existing.host_email || '').toLowerCase() === myEmail);
        if (!isOwner) {
          return res.status(403).json({ error: 'Forbidden: only the meeting host can change or remove the PIN' });
        }

        const { error: updErr } = await supabase
          .from('meetings')
          .update({ pin_hash: pinHash })
          .eq('id', existing.id);
        if (updErr) return res.status(500).json({ error: formatDbErr(updErr) });
      } else if (pinHash) {
        const { error: insErr } = await supabase
          .from('meetings')
          .insert({
            title: cleanPinRoom,
            description: '[INSTANT]',
            room_code: cleanPinRoom,
            start_time: new Date().toISOString(),
            host_id: user.id,
            host_email: myEmail,
            invitees: [],
            pin_hash: pinHash,
            reminder_sent: true,
          });
        if (insErr) return res.status(500).json({ error: formatDbErr(insErr) });
      }
      return res.status(200).json({ ok: true, pinEnabled: Boolean(pinHash) });
    }

    if (action === 'save_archive') {
      const { room_code, title, transcript_lines, summary_text, attendance_csv } = body;
      const safeRoom = String(room_code || 'omn1-meeting').trim().slice(0, 120);
      const { data: saved, error: arcErr } = await supabase
        .from('meeting_archives')
        .insert({
          user_id: user.id,
          user_email: myEmail,
          room_code: safeRoom,
          title: String(title || safeRoom).slice(0, 200),
          transcript_lines: Array.isArray(transcript_lines) ? transcript_lines.slice(0, 500) : [],
          summary_text: String(summary_text || '').slice(0, 12000),
          attendance_csv: String(attendance_csv || '').slice(0, 32000),
        })
        .select('id, room_code, title, transcript_lines, summary_text, attendance_csv, created_at')
        .single();
      if (arcErr) {
        if (arcErr.code === '42P01' || arcErr.code === 'PGRST205') {
          return res.status(200).json({ ok: true, available: false });
        }
        return res.status(500).json({ error: formatDbErr(arcErr) });
      }
      return res.status(200).json({ ok: true, available: true, archive: saved });
    }

    if (action === 'list_archives') {
      const { data: rows, error: listErr } = await supabase
        .from('meeting_archives')
        .select('id, room_code, title, transcript_lines, summary_text, attendance_csv, created_at')
        .eq('user_id', user.id)
        .order('created_at', { ascending: false })
        .limit(50);
      if (listErr) {
        if (listErr.code === '42P01' || listErr.code === 'PGRST205') {
          return res.status(200).json({ ok: true, available: false, archives: [] });
        }
        return res.status(500).json({ error: formatDbErr(listErr) });
      }
      return res.status(200).json({ ok: true, available: true, archives: rows || [] });
    }

    return res.status(400).json({ error: `Unknown action: ${action}` });
  } catch (err) {
    console.error('api/meetings error:', err);
    return res.status(500).json({ error: err?.message || 'Internal error' });
  }
}
