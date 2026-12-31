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

export default async function handler(req, res) {
  res.setHeader('Content-Type', 'application/json');
  res.setHeader('Cache-Control', 'no-store');
  if (req.method === 'OPTIONS') return res.status(200).end();

  const supabaseUrl = cleanEnv(process.env.SUPABASE_URL);
  const keyInfo = resolveServerSupabaseKeyInfo();
  const serviceKey = keyInfo.key;
  const vapidPublicKey = cleanEnv(process.env.VAPID_PUBLIC_KEY);
  const vapidPrivateKey = cleanEnv(process.env.VAPID_PRIVATE_KEY);
  const vapidSubject = cleanEnv(process.env.VAPID_SUBJECT) || 'mailto:admin@company.com';

  let body = {};
  try {
    body = typeof req.body === 'string' ? JSON.parse(req.body || '{}') : (req.body || {});
  } catch {
    return res.status(400).json({ error: 'Invalid JSON request body' });
  }
  const action = req.query.action || body.action || 'config';

  if (action === 'config') {
    return res.status(200).json({
      ok: true,
      vapidConfigured: Boolean(vapidPublicKey && vapidPrivateKey),
      publicKey: vapidPublicKey || '',
    });
  }

  if (!supabaseUrl) {
    return res.status(500).json({ error: 'Missing SUPABASE_URL in Vercel.' });
  }
  if (!keyInfo.ok) {
    return res.status(500).json({ error: keyInfo.diag });
  }

  const authHeader = String(req.headers.authorization || req.headers.Authorization || '').trim();
  const token = authHeader.toLowerCase().startsWith('bearer ') ? authHeader.slice(7).trim() : null;
  if (!token) return res.status(401).json({ error: 'Missing Authorization token' });

  const supabase = createServerSupabase(supabaseUrl, serviceKey);
  const { data: { user }, error: authErr } = await supabase.auth.getUser(token);
  if (authErr || !user) return res.status(401).json({ error: 'Invalid session' });
  const myEmail = (user.email || '').toLowerCase();

  try {
    if (action === 'subscribe' && req.method === 'POST') {
      const sub = body.subscription || {};
      const endpoint = String(sub.endpoint || '').trim();
      if (!endpoint) return res.status(400).json({ error: 'Missing push subscription endpoint' });
      let epUrl;
      try { epUrl = new URL(endpoint); } catch { return res.status(400).json({ error: 'Invalid push endpoint URL' }); }
      const epHost = epUrl.hostname.toLowerCase();
      const allowedPushHost =
        epHost === 'fcm.googleapis.com' ||
        epHost === 'android.googleapis.com' ||
        epHost.endsWith('.push.services.mozilla.com') ||
        epHost.endsWith('.push.apple.com') ||
        epHost.endsWith('.notify.windows.com') ||
        epHost.endsWith('.push.microsoft.com');
      if (epUrl.protocol !== 'https:' || !allowedPushHost) {
        return res.status(400).json({ error: 'Unsupported push notification endpoint domain' });
      }
      const { data: existingSub } = await supabase
        .from('push_subscriptions')
        .select('id, user_id')
        .eq('endpoint', endpoint)
        .maybeSingle();
      if (existingSub && existingSub.user_id && existingSub.user_id !== user.id) {
        return res.status(403).json({ error: 'Push endpoint is already registered to another account' });
      }
      const p256dhKey = String(sub.keys?.p256dh || '').trim().slice(0, 256);
      const authKey = String(sub.keys?.auth || '').trim().slice(0, 128);
      if (!p256dhKey || !authKey) {
        return res.status(400).json({ error: 'Missing Web Push encryption keys (p256dh/auth).' });
      }
      const { error } = await supabase.from('push_subscriptions').upsert({
        user_id: user.id,
        user_email: myEmail,
        endpoint,
        p256dh: p256dhKey,
        auth: authKey,
        platform: String(body.platform || 'web').slice(0, 24),
        updated_at: new Date().toISOString(),
      }, { onConflict: 'endpoint' });
      if (error) return res.status(500).json({ error: error.message });
      return res.status(200).json({ ok: true });
    }

    if (action === 'unsubscribe' && req.method === 'POST') {
      const endpoint = String(body.endpoint || '').trim();
      if (endpoint) {
        await supabase.from('push_subscriptions').delete().eq('user_id', user.id).eq('endpoint', endpoint);
      }
      return res.status(200).json({ ok: true });
    }

    if (action === 'send' && req.method === 'POST') {
      const pRl = await checkRateLimit(supabase, `push:${user.id}`, 30, 60);
      if (!pRl.allowed) return res.status(429).json({ error: `Push rate limit reached. Try again in ${pRl.retryAfterSec}s.` });
      if (!vapidPublicKey || !vapidPrivateKey) {
        return res.status(200).json({
          ok: true,
          delivered: 0,
          note: 'Set VAPID_PUBLIC_KEY & VAPID_PRIVATE_KEY (and install optional web-push package) for closed-tab pushes.',
        });
      }
      const rawTargets = Array.isArray(body.target_emails)
        ? [...new Set(body.target_emails.map((e) => String(e).trim().toLowerCase()).filter((e) => e && e.includes('@') && e !== myEmail))]
        : [];
      if (!rawTargets.length) return res.status(200).json({ ok: true, delivered: 0 });

      // Restrict push delivery to users who share a chat thread or meeting with the caller
      const allowedSet = new Set();
      const [thrRes, mtgHostRes, mtgInvRes] = await Promise.all([
        supabase.from('chat_threads').select('members').contains('members', [myEmail]).limit(200),
        supabase.from('meetings').select('host_email, invitees').eq('host_id', user.id).limit(200),
        supabase.from('meetings').select('host_email, invitees').contains('invitees', [myEmail]).limit(200),
      ]);
      const mtgRes = { data: [...(mtgHostRes.data || []), ...(mtgInvRes.data || [])] };
      for (const thr of thrRes.data || []) {
        for (const m of thr.members || []) {
          const em = String(m || '').trim().toLowerCase();
          if (em && em !== myEmail) allowedSet.add(em);
        }
      }
      for (const mtg of mtgRes.data || []) {
        const hEm = String(mtg.host_email || '').trim().toLowerCase();
        const inv = Array.isArray(mtg.invitees) ? mtg.invitees.map((x) => String(x || '').trim().toLowerCase()) : [];
        if (hEm === myEmail || inv.includes(myEmail)) {
          if (hEm && hEm !== myEmail) allowedSet.add(hEm);
          inv.forEach((em) => { if (em && em !== myEmail) allowedSet.add(em); });
        }
      }
      let targetEmails = rawTargets.filter((e) => allowedSet.has(e)).slice(0, 50);
      if (!targetEmails.length) return res.status(200).json({ ok: true, delivered: 0 });
      try {
        const suppressed = new Set();
        const { data: blkRows } = await supabase
          .from('user_blocks')
          .select('user_email')
          .in('user_email', targetEmails)
          .eq('blocked_email', myEmail);
        for (const br of blkRows || []) {
          if (br?.user_email) suppressed.add(String(br.user_email).toLowerCase());
        }
        const tagId = String(body.tag || '').trim();
        const isThreadUuid = /^[0-9a-f-]{36}$/i.test(tagId);
        if (isThreadUuid && !body.isCall) {
          const { data: prefRows } = await supabase
            .from('user_thread_prefs')
            .select('user_email, muted_until')
            .in('user_email', targetEmails)
            .eq('thread_id', tagId);
          const nowMs = Date.now();
          for (const pr of prefRows || []) {
            if (pr?.user_email && pr?.muted_until && new Date(pr.muted_until).getTime() > nowMs) {
              suppressed.add(String(pr.user_email).toLowerCase());
            }
          }
        }
        targetEmails = targetEmails.filter((e) => !suppressed.has(e));
      } catch {}
      if (!targetEmails.length) return res.status(200).json({ ok: true, delivered: 0 });

      const { data: subs } = await supabase
        .from('push_subscriptions')
        .select('*')
        .in('user_email', targetEmails);
      if (!subs?.length) return res.status(200).json({ ok: true, delivered: 0 });

      let webPush;
      try {
        const mod = await import('web-push');
        webPush = mod.default || mod;
        webPush.setVapidDetails(vapidSubject, vapidPublicKey, vapidPrivateKey);
      } catch {
        return res.status(200).json({ ok: true, delivered: 0, note: 'Optional dependency web-push is not installed.' });
      }

      const payloadStr = JSON.stringify({
        title: String(body.title || 'OMN1 Teams').slice(0, 80),
        body: String(body.body || '').slice(0, 200),
        url: (typeof body.url === 'string' && body.url.startsWith('/') && !body.url.startsWith('//')) ? body.url.slice(0, 300) : '/',
        isCall: Boolean(body.isCall),
        silent: Boolean(body.silent),
        tag: String(body.tag || 'omn1-msg'),
      });

      let delivered = 0;
      for (const s of subs) {
        try {
          await webPush.sendNotification({
            endpoint: s.endpoint,
            keys: { p256dh: s.p256dh, auth: s.auth },
          }, payloadStr);
          delivered++;
        } catch (err) {
          if (err?.statusCode === 404 || err?.statusCode === 410) {
            await supabase.from('push_subscriptions').delete().eq('id', s.id);
          }
        }
      }
      return res.status(200).json({ ok: true, delivered });
    }

    return res.status(400).json({ error: `Unknown action: ${action}` });
  } catch (err) {
    console.error('api/push-notify error:', err);
    return res.status(500).json({ error: err?.message || 'Push notification error' });
  }
}
