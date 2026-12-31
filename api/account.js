import { createClient } from '@supabase/supabase-js';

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

function createServerSupabase(supabaseUrl, serverKey) {
  return createClient(supabaseUrl, serverKey, {
    auth: { persistSession: false, autoRefreshToken: false, detectSessionInUrl: false },
    global: {
      fetch: (url, init = {}) => {
        const headers = new Headers(init.headers || {});
        const auth = headers.get('Authorization') || headers.get('authorization') || '';
        if (serverKey.startsWith('sb_') && auth === `Bearer ${serverKey}`) {
          headers.delete('Authorization');
          headers.delete('authorization');
        }
        headers.set('apikey', serverKey);
        return fetch(url, { ...init, headers });
      },
    },
  });
}

export default async function handler(req, res) {
  res.setHeader('Content-Type', 'application/json');
  res.setHeader('Cache-Control', 'no-store');
  if (req.method === 'OPTIONS') return res.status(200).end();
  if (req.method !== 'POST') return res.status(405).json({ error: 'Method not allowed' });

  const supabaseUrl = cleanEnv(process.env.SUPABASE_URL);
  const keyInfo = resolveServerSupabaseKeyInfo();
  const serviceKey = keyInfo.key;
  if (!supabaseUrl) return res.status(500).json({ error: 'Missing SUPABASE_URL in Vercel.' });
  if (!keyInfo.ok) return res.status(500).json({ error: keyInfo.diag });

  const authHeader = String(req.headers.authorization || req.headers.Authorization || '').trim();
  const token = authHeader.toLowerCase().startsWith('bearer ') ? authHeader.slice(7).trim() : null;
  if (!token) return res.status(401).json({ error: 'Missing Authorization token' });

  const supabase = createServerSupabase(supabaseUrl, serviceKey);
  const { data: { user }, error: authErr } = await supabase.auth.getUser(token);
  if (authErr || !user) return res.status(401).json({ error: 'Invalid or expired session' });

  const rl = await checkRateLimit(supabase, `acct:${user.id}`, 5, 3600);
  if (!rl.allowed) return res.status(429).json({ error: `Please wait ${rl.retryAfterSec}s before trying again.` });

  try {
    const body = typeof req.body === 'string' ? JSON.parse(req.body) : (req.body || {});
    if (body.action !== 'delete_account') {
      return res.status(400).json({ error: 'Unknown action' });
    }
    if (String(body.confirm || '').trim() !== 'DELETE') {
      return res.status(400).json({ error: 'Type DELETE to confirm permanent account deletion.' });
    }

    const myEmail = (user.email || '').toLowerCase();
    const myName = user.user_metadata?.full_name || myEmail.split('@')[0] || 'Former member';

    // 1. Delete user avatars from Storage
    try {
      const { data: listed } = await supabase.storage.from('avatars').list(user.id, { limit: 100 });
      if (Array.isArray(listed) && listed.length) {
        await supabase.storage.from('avatars').remove(listed.map((f) => `${user.id}/${f.name}`));
      }
    } catch {}

    // 2. Remove from group chats (posting notice & promoting next admin) or delete empty threads
    if (myEmail) {
      const { data: threads } = await supabase
        .from('chat_threads')
        .select('*')
        .contains('members', [myEmail])
        .limit(200);
      for (const thr of threads || []) {
        const remaining = (thr.members || []).map((m) => String(m).toLowerCase()).filter((m) => m && m !== myEmail);
        if (remaining.length > 0 && (thr.type || 'dm') === 'group') {
          let remAdmins = (thr.admin_emails || []).map((a) => String(a).toLowerCase()).filter((a) => a && a !== myEmail && remaining.includes(a));
          if (!remAdmins.length) remAdmins = [remaining[0]];
          try {
            await supabase.from('chat_messages').insert({
              thread_id: thr.id,
              sender_id: user.id,
              sender_email: myEmail,
              sender_name: myName,
              text: `${myName} deleted their account and left the group`,
              file_data: { isSystemEvent: true, eventType: 'member_left', actorEmail: myEmail, actorName: myName },
              reactions: {},
            });
          } catch {}
          try {
            await supabase.from('chat_threads').update({ members: remaining, admin_emails: remAdmins }).eq('id', thr.id);
          } catch {}
        } else if (remaining.length === 0) {
          if ((thr.type || 'dm') === 'group') {
            try {
              const gFolder = `groups/${thr.id}`;
              const { data: gListed } = await supabase.storage.from('avatars').list(gFolder, { limit: 50 });
              if (Array.isArray(gListed) && gListed.length) {
                await supabase.storage.from('avatars').remove(gListed.map((f) => `${gFolder}/${f.name}`));
              }
            } catch {}
          }
          try {
            await supabase.from('chat_messages').delete().eq('thread_id', thr.id);
          } catch {}
          try {
            await supabase.from('chat_threads').delete().eq('id', thr.id);
          } catch {}
        }
      }
    }

    // 3. Remove user rows & scheduled items
    await Promise.allSettled([
      supabase.from('push_subscriptions').delete().eq('user_id', user.id),
      supabase.from('scheduled_messages').delete().eq('sender_id', user.id),
      supabase.from('meetings').delete().eq('host_id', user.id),
      ...(myEmail ? [supabase.from('meetings').delete().is('host_id', null).eq('host_email', myEmail)] : []),
      supabase.from('profiles').delete().eq('id', user.id),
    ]);

    // 4. Delete Auth account
    const { error: delErr } = await supabase.auth.admin.deleteUser(user.id);
    if (delErr) return res.status(500).json({ error: delErr.message || 'Could not delete auth account' });

    return res.status(200).json({ ok: true, deleted: true });
  } catch (err) {
    console.error('api/account error:', err);
    return res.status(500).json({ error: err?.message || 'Account deletion failed' });
  }
}
