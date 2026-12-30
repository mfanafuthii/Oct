import dns from 'node:dns/promises';
import net from 'node:net';
import { createClient } from '@supabase/supabase-js';

function cleanEnv(val) {
  return String(val || '').trim().replace(/^['"]|['"]$/g, '');
}

function getServerSupabaseKey() {
  return cleanEnv(process.env.SUPABASE_SECRET_KEY || process.env.SUPABASE_SERVICE_ROLE_KEY);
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
        // Strip non-JWT `Bearer sb_...` headers added by older supabase-js versions
        // so Supabase's API Gateway translates `apikey: sb_secret_...` cleanly.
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

async function findUserByEmailFast(adminClient, userClient, targetEmail) {
  // 1. Fast indexed lookup in public.profiles (tries adminClient, then userClient as authenticated)
  for (const client of [adminClient, userClient].filter(Boolean)) {
    try {
      const { data: prof, error: profErr } = await client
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
  }

  // 2. Fallback: Paginated Supabase Auth Admin scan (requires secret / service_role key)
  if (isPublishableOrAnonKey(getServerSupabaseKey())) {
    throw new Error(
      'SUPABASE_SERVICE_ROLE_KEY in Vercel is set to a publishable/anon key instead of your secret/service_role key. Run supabase-setup.sql in Supabase SQL Editor (or paste your Secret key in Vercel).'
    );
  }

  let page = 1;
  const perPage = 1000;
  while (page <= 50) {
    const { data, error } = await adminClient.auth.admin.listUsers({ page, perPage });
    if (error) {
      if (/valid bearer token|not allowed|unauthorized/i.test(error.message || '')) {
        throw new Error(
          'Vercel SUPABASE_SERVICE_ROLE_KEY is not a valid secret/service_role key. Run supabase-setup.sql in Supabase SQL Editor or update SUPABASE_SERVICE_ROLE_KEY in Vercel.'
        );
      }
      throw error;
    }
    const users = data?.users || [];
    const found = users.find((u) => (u.email || '').toLowerCase() === targetEmail);
    if (found) return found;
    if (users.length < perPage) break;
    page++;
  }
  return null;
}


function isPrivateOrReservedIp(ipRaw) {
  let ip = String(ipRaw || '').trim().toLowerCase();
  if (ip.startsWith('[') && ip.endsWith(']')) ip = ip.slice(1, -1);
  if (ip.startsWith('::ffff:')) ip = ip.slice(7);
  const ver = net.isIP(ip);
  if (ver === 4) {
    const parts = ip.split('.').map(Number);
    const [a, b] = parts;
    if (a === 0 || a === 10 || a === 127) return true;
    if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT
    if (a === 169 && b === 254) return true;           // link-local
    if (a === 172 && b >= 16 && b <= 31) return true;  // RFC1918
    if (a === 192 && b === 168) return true;           // RFC1918
    if (a === 198 && (b === 18 || b === 19)) return true;
    if (a >= 224) return true;                         // multicast / reserved
    return false;
  }
  if (ver === 6) {
    if (ip === '::' || ip === '::1') return true;
    if (ip.startsWith('fc') || ip.startsWith('fd')) return true; // ULA fc00::/7
    if (ip.startsWith('fe8') || ip.startsWith('fe9') || ip.startsWith('fea') || ip.startsWith('feb')) return true; // link-local fe80::/10
    if (ip.startsWith('ff')) return true; // multicast
    return false;
  }
  return true;
}

function decodeHtmlEntities(str) {
  return String(str || '')
    .replace(/&#x([0-9a-f]+);/gi, (_, h) => {
      const cp = parseInt(h, 16);
      return Number.isFinite(cp) && cp >= 0 && cp <= 0x10ffff ? String.fromCodePoint(cp) : _;
    })
    .replace(/&#(\d+);/g, (_, d) => {
      const cp = parseInt(d, 10);
      return Number.isFinite(cp) && cp >= 0 && cp <= 0x10ffff ? String.fromCodePoint(cp) : _;
    })
    .replace(/&quot;/gi, '"')
    .replace(/&#39;|&apos;/gi, "'")
    .replace(/&lt;/gi, '<')
    .replace(/&gt;/gi, '>')
    .replace(/&nbsp;/gi, ' ')
    .replace(/&amp;/gi, '&');
}

export default async function handler(req, res) {
  res.setHeader('Content-Type', 'application/json');
  res.setHeader('Cache-Control', 'no-store');
  if (req.method === 'OPTIONS') return res.status(200).end();

  const supabaseUrl = cleanEnv(process.env.SUPABASE_URL);
  const serviceKey = getServerSupabaseKey();
  if (!supabaseUrl || !serviceKey) {
    return res.status(500).json({
      error: 'Server is missing SUPABASE_URL or SUPABASE_SERVICE_ROLE_KEY in Vercel Environment Variables.',
    });
  }

  const authHeader = String(req.headers.authorization || req.headers.Authorization || '').trim();
  const token = authHeader.toLowerCase().startsWith('bearer ') ? authHeader.slice(7).trim() : null;
  if (!token) {
    return res.status(401).json({ error: 'Missing or malformed Authorization Bearer token' });
  }

  const supabase = createServerSupabase(supabaseUrl, serviceKey);
  const userSupabase = createServerSupabase(supabaseUrl, serviceKey, token);
  const db = isPublishableOrAnonKey(serviceKey) ? userSupabase : supabase;

  const { data: { user }, error: authErr } = await supabase.auth.getUser(token);
  if (authErr || !user) {
    return res.status(401).json({ error: 'Invalid or expired session token. Please sign in again.' });
  }

  try {
    const body = typeof req.body === 'string' ? JSON.parse(req.body) : (req.body || {});
    const action = String(req.query.action || body.action || '').trim();
    const myEmail = (user.email || '').toLowerCase();
    const myName = user.user_metadata?.full_name || myEmail.split('@')[0];

    async function ensureMember(threadId) {
      const { data: thread, error } = await db
        .from('chat_threads')
        .select('*')
        .eq('id', threadId)
        .maybeSingle();
      if (error || !thread) return { ok: false, status: 404, error: 'Chat thread not found' };
      const members = (thread.members || []).map((m) => String(m).toLowerCase());
      if (!members.includes(myEmail)) {
        return { ok: false, status: 403, error: 'Forbidden: you are not a member of this chat' };
      }
      return { ok: true, thread };
    }

    if (action === 'create_dm' && req.method === 'POST') {
      const targetEmail = String(body.target_email || '').trim().toLowerCase();
      if (!targetEmail || !targetEmail.includes('@')) {
        return res.status(400).json({ error: 'Please provide a valid target_email' });
      }
      if (targetEmail === myEmail) {
        return res.status(400).json({ error: 'You cannot start a DM with yourself' });
      }

      // Fast path 0: Call Postgres SECURITY DEFINER RPC using the caller's verified JWT
      try {
        const { data: rpcRes, error: rpcErr } = await userSupabase.rpc('create_or_get_dm', {
          p_target_email: targetEmail,
        });
        if (!rpcErr && rpcRes && typeof rpcRes === 'object') {
          if (rpcRes.user_not_found) {
            return res.status(404).json({
              error: 'User does not exist',
              userNotFound: true,
              target_email: targetEmail,
            });
          }
          if (rpcRes.ok && rpcRes.thread) {
            return res.status(200).json({
              thread: rpcRes.thread,
              targetUser: rpcRes.target_user,
            });
          }
        }
      } catch {}

      const targetUser = await findUserByEmailFast(supabase, userSupabase, targetEmail);
      if (!targetUser) {
        return res.status(404).json({
          error: 'User does not exist',
          userNotFound: true,
          target_email: targetEmail,
        });
      }

      const targetDisplayName = targetUser.user_metadata?.full_name || targetEmail.split('@')[0];
      const fullMembers = [myEmail, targetEmail].sort();
      const dmKey = `dm:${fullMembers.join('|')}`;

      const { data: existing } = await db
        .from('chat_threads')
        .select('*')
        .eq('dm_key', dmKey)
        .maybeSingle();

      if (existing) {
        const currentMembers = (existing.members || []).map((e) => String(e).toLowerCase());
        let updatedThread = existing;
        if (!currentMembers.includes(myEmail) || !currentMembers.includes(targetEmail)) {
          const restored = [...new Set([...currentMembers, ...fullMembers])].sort();
          const { data: saved } = await db
            .from('chat_threads')
            .update({ members: restored })
            .eq('id', existing.id)
            .select()
            .single();
          if (saved) updatedThread = saved;
        }
        return res.status(200).json({
          thread: updatedThread,
          targetUser: {
            id: targetUser.id,
            email: targetEmail,
            name: targetDisplayName,
            avatar_url: targetUser.user_metadata?.avatar_url || '',
          },
        });
      }

      const { data: created, error: createErr } = await db
        .from('chat_threads')
        .insert({
          dm_key: dmKey,
          name: targetDisplayName,
          type: 'dm',
          members: fullMembers,
        })
        .select()
        .single();

      if (createErr) {
        const { data: retryExisting } = await db
          .from('chat_threads')
          .select('*')
          .eq('dm_key', dmKey)
          .maybeSingle();
        if (retryExisting) {
          return res.status(200).json({
            thread: retryExisting,
            targetUser: { id: targetUser.id, email: targetEmail, name: targetDisplayName },
          });
        }
        return res.status(500).json({ error: createErr.message });
      }

      return res.status(201).json({
        thread: created,
        targetUser: {
          id: targetUser.id,
          email: targetEmail,
          name: targetDisplayName,
          avatar_url: targetUser.user_metadata?.avatar_url || '',
        },
      });
    }

    if (action === 'create_group' && req.method === 'POST') {
      const name = String(body.name || '').trim().slice(0, 100);
      if (!name) return res.status(400).json({ error: 'Please enter a chat name' });
      const rawExtra = Array.isArray(body.members)
        ? [...new Set(body.members.map((e) => String(e).trim().toLowerCase()).filter((e) => e && e !== myEmail && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(e)))].slice(0, 50)
        : [];
      const verifiedMembers = [myEmail];
      const notFound = [];
      for (const em of rawExtra) {
        if (verifiedMembers.length >= 100) break;
        const found = await findUserByEmailFast(supabase, userSupabase, em).catch(() => null);
        if (found) verifiedMembers.push(em);
        else notFound.push(em);
      }

      const { data: created, error: createErr } = await db
        .from('chat_threads')
        .insert({
          name,
          type: 'group',
          members: [...new Set(verifiedMembers)].sort(),
        })
        .select()
        .single();

      if (createErr) return res.status(500).json({ error: createErr.message });
      return res.status(201).json({ thread: created, added: verifiedMembers.filter((e) => e !== myEmail), notFound });
    }

    if (action === 'add_group_members' && req.method === 'POST') {
      const threadId = String(body.thread_id || '').trim();
      const rawEmails = Array.isArray(body.emails)
        ? [...new Set(body.emails.map((e) => String(e).trim().toLowerCase()).filter((e) => e && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(e)))].slice(0, 50)
        : [];
      if (!threadId || !rawEmails.length) {
        return res.status(400).json({ error: 'Missing thread_id or valid member emails' });
      }
      // Try atomic SECURITY DEFINER RPC first
      try {
        const { data: rpcRes, error: rpcErr } = await userSupabase.rpc('add_group_members', {
          p_thread_id: threadId,
          p_emails: rawEmails,
        });
        if (!rpcErr && rpcRes && typeof rpcRes === 'object') {
          if (!rpcRes.ok) return res.status(403).json({ error: rpcRes.error || 'Could not add members' });
          return res.status(200).json({
            ok: true,
            thread: rpcRes.thread,
            added: rpcRes.added || [],
            notFound: rpcRes.not_found || [],
          });
        }
      } catch {}

      const check = await ensureMember(threadId);
      if (!check.ok) return res.status(check.status).json({ error: check.error });
      if ((check.thread.type || 'dm') !== 'group') {
        return res.status(400).json({ error: 'Members can only be added to group chats' });
      }
      const nextSet = new Set((check.thread.members || []).map((e) => String(e).toLowerCase()).filter(Boolean));
      const added = [];
      const notFound = [];
      for (const em of rawEmails) {
        if (nextSet.has(em)) continue;
        if (nextSet.size >= 100) break;
        const found = await findUserByEmailFast(supabase, userSupabase, em).catch(() => null);
        if (found) {
          nextSet.add(em);
          added.push(em);
        } else {
          notFound.push(em);
        }
      }
      let updatedThread = check.thread;
      if (added.length) {
        const { data: saved, error: updErr } = await db
          .from('chat_threads')
          .update({ members: [...nextSet].sort() })
          .eq('id', threadId)
          .select()
          .single();
        if (updErr) return res.status(500).json({ error: updErr.message });
        if (saved) updatedThread = saved;
      }
      return res.status(200).json({ ok: true, thread: updatedThread, added, notFound });
    }

    if (action === 'list_profiles') {
      const { data, error } = await db
        .from('profiles')
        .select('email, display_name, avatar_url')
        .order('display_name', { ascending: true })
        .limit(100);
      if (error) return res.status(500).json({ error: error.message });
      return res.status(200).json({ profiles: (data || []).filter((p) => p.email && p.email.toLowerCase() !== myEmail) });
    }

    if (action === 'list_threads') {
      const { data, error } = await db
        .from('chat_threads')
        .select('*')
        .contains('members', [myEmail])
        .order('created_at', { ascending: false })
        .limit(100);

      if (error) return res.status(500).json({ error: error.message });
      return res.status(200).json({ threads: data || [] });
    }

    if (action === 'list_messages') {
      const threadId = String(req.query.thread_id || body.thread_id || '').trim();
      if (!threadId) return res.status(400).json({ error: 'Missing thread_id' });

      const check = await ensureMember(threadId);
      if (!check.ok) return res.status(check.status).json({ error: check.error });

      const { data, error } = await db
        .from('chat_messages')
        .select('*')
        .eq('thread_id', threadId)
        .order('created_at', { ascending: false })
        .limit(80);

      if (error) return res.status(500).json({ error: error.message });
      return res.status(200).json({ messages: (data || []).slice().reverse() });
    }

    if (action === 'send_message' && req.method === 'POST') {
      const { id, thread_id, text, file_data, reply_to, is_silent } = body;
      if (!thread_id || (!text && !file_data)) {
        return res.status(400).json({ error: 'Missing thread_id or message content' });
      }

      const check = await ensureMember(String(thread_id).trim());
      if (!check.ok) return res.status(check.status).json({ error: check.error });

      let safeFileData = null;
      if (file_data && typeof file_data === 'object' && !Array.isArray(file_data)) {
        if (JSON.stringify(file_data).length > 2_250_000) {
          return res.status(413).json({ error: 'Attachment payload exceeds the limit' });
        }
        if (file_data.dataUrl) {
          const urlStr = String(file_data.dataUrl).trim();
          if (urlStr.length > 2_200_000) {
            return res.status(413).json({ error: 'Attachment exceeds the 1.5 MB limit' });
          }
          const mm = /^data:([a-z0-9.+-]+\/[a-z0-9.+-]+)(?:\s*;\s*[a-z0-9\-]+(?:=(?:"[^";,]+"|[a-z0-9.\-+_,]+))?)*\s*;\s*base64,[A-Za-z0-9+/=\s]+$/i.exec(urlStr);
          const blockedMimes = ['text/html', 'application/xhtml+xml', 'image/svg+xml', 'image/svg', 'text/javascript', 'application/javascript', 'text/ecmascript', 'application/ecmascript', 'text/xml', 'application/xml', 'text/xsl', 'application/xslt+xml', 'text/mathml', 'application/mathml+xml', 'application/rss+xml', 'application/x-shockwave-flash', 'application/x-httpd-php'];
          const mime = mm ? mm[1].toLowerCase() : '';
          if (!mm || blockedMimes.includes(mime)) {
            return res.status(400).json({ error: 'Unsupported or unsafe attachment MIME type' });
          }
          if (file_data.isAudio && !/^audio\/(webm|ogg|mp4|mpeg|wav|x-wav|aac|x-aac|m4a|x-m4a|flac|3gpp|3gpp2|x-matroska)$/.test(mime)) {
            return res.status(400).json({ error: 'Unsupported voice note audio format' });
          }
        }
        safeFileData = { ...file_data };
        if (safeFileData.isPoll && Array.isArray(safeFileData.options)) {
          safeFileData.question = String(safeFileData.question || 'Poll').slice(0, 200);
          safeFileData.options = safeFileData.options.slice(0, 12).map((o) => ({ text: String(o?.text || 'Option').slice(0, 120), voters: [], votes: 0 }));
        }
        if (safeFileData.isTaskList && Array.isArray(safeFileData.items)) {
          safeFileData.title = String(safeFileData.title || 'Action Items').slice(0, 120);
          safeFileData.items = safeFileData.items.slice(0, 30).map((it) => ({ text: String(it?.text || 'Task').slice(0, 240), done: Boolean(it?.done) }));
        }
        if (safeFileData.duration !== undefined) {
          const d = Number(safeFileData.duration);
          safeFileData.duration = Number.isFinite(d) && d >= 0 ? Math.min(3600, Math.round(d * 10) / 10) : 0;
        }
      }

      const disappearSec = Number(check.thread?.disappear_after_sec || 0);
      const expiresAt = disappearSec > 0 ? new Date(Date.now() + disappearSec * 1000).toISOString() : null;

      const insertPayload = {
        thread_id: String(thread_id).trim(),
        sender_id: user.id,
        sender_email: myEmail,
        sender_name: myName,
        text: String(text || '').slice(0, 4000),
        file_data: safeFileData,
        reply_to: reply_to && typeof reply_to === 'object' ? { id: String(reply_to.id || '').slice(0, 64), sender: String(reply_to.sender || 'Member').slice(0, 80), text: String(reply_to.text || '').slice(0, 240) } : null,
        is_silent: Boolean(is_silent),
        expires_at: expiresAt,
        reactions: {},
      };
      if (id && /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(String(id))) {
        insertPayload.id = String(id);
      }

      let { data, error } = await db
        .from('chat_messages')
        .insert(insertPayload)
        .select()
        .single();

      // Auto-retry with core columns if DB hasn't run latest optional-column SQL yet
      if (error && (error.code === '42703' || error.code === 'PGRST204' || /column|schema cache|reply_to|is_silent|expires_at/i.test(error.message || ''))) {
        const corePayload = {
          thread_id: insertPayload.thread_id,
          sender_id: insertPayload.sender_id,
          sender_email: insertPayload.sender_email,
          sender_name: insertPayload.sender_name,
          text: insertPayload.text,
          file_data: insertPayload.file_data,
          reactions: {},
        };
        if (insertPayload.id) corePayload.id = insertPayload.id;
        ({ data, error } = await db
          .from('chat_messages')
          .insert(corePayload)
          .select()
          .single());
      }

      if (error) return res.status(500).json({ error: error.message });
      return res.status(201).json({ message: data });
    }

    if (action === 'edit_message' && req.method === 'POST') {
      const { thread_id, message_id, text } = body;
      const cleanText = String(text || '').trim().slice(0, 4000);
      if (!thread_id || !message_id || !cleanText) {
        return res.status(400).json({ error: 'Missing thread_id, message_id, or text' });
      }
      const check = await ensureMember(String(thread_id).trim());
      if (!check.ok) return res.status(check.status).json({ error: check.error });

      const { data: msgRow } = await db
        .from('chat_messages')
        .select('id, sender_id, sender_email, reactions')
        .eq('id', message_id)
        .eq('thread_id', thread_id)
        .maybeSingle();

      if (!msgRow) return res.status(404).json({ error: 'Message not found' });
      const isAuthor =
        (msgRow.sender_id && msgRow.sender_id === user.id) ||
        (msgRow.sender_email || '').toLowerCase() === myEmail;
      if (!isAuthor) {
        return res.status(403).json({ error: 'Forbidden: you can only edit your own messages' });
      }

      const nextReactions = { ...(msgRow.reactions || {}), _edited: true };
      const { data: updated, error: updErr } = await db
        .from('chat_messages')
        .update({ text: cleanText, reactions: nextReactions })
        .eq('id', message_id)
        .select()
        .single();

      if (updErr) return res.status(500).json({ error: updErr.message });
      return res.status(200).json({ ok: true, message: updated });
    }

    if (action === 'toggle_task' && req.method === 'POST') {
      const { thread_id, message_id, task_index } = body;
      const tIdx = Number(task_index);
      if (!thread_id || !message_id || !Number.isInteger(tIdx) || tIdx < 0) {
        return res.status(400).json({ error: 'Invalid task parameters' });
      }
      try {
        const { data: rpcTask, error: rpcTaskErr } = await userSupabase.rpc('toggle_chat_task', {
          p_message_id: message_id,
          p_task_index: tIdx,
        });
        if (!rpcTaskErr && rpcTask?.ok) return res.status(200).json(rpcTask);
      } catch {}

      const check = await ensureMember(String(thread_id).trim());
      if (!check.ok) return res.status(check.status).json({ error: check.error });

      const { data: msgRow } = await db
        .from('chat_messages')
        .select('id, file_data')
        .eq('id', message_id)
        .eq('thread_id', thread_id)
        .maybeSingle();
      if (!msgRow || !msgRow.file_data?.isTaskList) return res.status(404).json({ error: 'Task list not found' });

      const items = Array.isArray(msgRow.file_data.items) ? [...msgRow.file_data.items] : [];
      if (items[tIdx]) {
        items[tIdx] = { ...items[tIdx], done: !items[tIdx].done, updatedBy: myEmail };
      }
      const { data: updated, error: uErr } = await db
        .from('chat_messages')
        .update({ file_data: { ...msgRow.file_data, items } })
        .eq('id', message_id)
        .select()
        .single();
      if (uErr) return res.status(500).json({ error: uErr.message });
      return res.status(200).json({ ok: true, message: updated });
    }

    if (action === 'set_disappear' && req.method === 'POST') {
      const threadId = String(body.thread_id || '').trim();
      const allowedSecs = [0, 86400, 604800]; // Off, 24h, 7d
      const secs = Number(body.seconds || 0);
      if (!threadId || !allowedSecs.includes(secs)) {
        return res.status(400).json({ error: 'Invalid disappearing timer value' });
      }
      const check = await ensureMember(threadId);
      if (!check.ok) return res.status(check.status).json({ error: check.error });

      const { data: updated, error: uErr } = await db
        .from('chat_threads')
        .update({ disappear_after_sec: secs })
        .eq('id', threadId)
        .select()
        .single();
      if (uErr) return res.status(500).json({ error: uErr.message });
      return res.status(200).json({ ok: true, thread: updated });
    }

    if (action === 'schedule_message' && req.method === 'POST') {
      const { thread_id, text, send_at, is_silent, reply_to } = body;
      const cleanText = String(text || '').trim().slice(0, 4000);
      const sendDate = new Date(send_at);
      const nowMs = Date.now();
      if (!thread_id || !cleanText || isNaN(sendDate.getTime()) || sendDate.getTime() > nowMs + 366 * 86400000) {
        return res.status(400).json({ error: 'Missing thread_id, text, or valid send_at timestamp (max 1 year ahead)' });
      }
      const { count: schedCnt } = await db.from('scheduled_messages').select('id', { count: 'exact', head: true }).eq('sender_id', user.id).eq('status', 'pending');
      if (Number(schedCnt || 0) >= 50) {
        return res.status(429).json({ error: 'Maximum of 50 pending scheduled messages reached' });
      }
      const check = await ensureMember(String(thread_id).trim());
      if (!check.ok) return res.status(check.status).json({ error: check.error });

      const { data: scheduled, error: sErr } = await db
        .from('scheduled_messages')
        .insert({
          thread_id: String(thread_id).trim(),
          sender_id: user.id,
          sender_email: myEmail,
          sender_name: user.user_metadata?.full_name || myEmail.split('@')[0],
          text: cleanText,
          is_silent: Boolean(is_silent),
          reply_to: reply_to && typeof reply_to === 'object' ? { id: String(reply_to.id || '').slice(0, 64), sender: String(reply_to.sender || 'Member').slice(0, 80), text: String(reply_to.text || '').slice(0, 240) } : null,
          send_at: sendDate.toISOString(),
          status: 'pending',
        })
        .select()
        .single();
      if (sErr) return res.status(500).json({ error: sErr.message });
      return res.status(201).json({ ok: true, scheduled });
    }

    if (action === 'list_scheduled' && req.method === 'POST') {
      const threadId = String(body.thread_id || '').trim();
      let q = db
        .from('scheduled_messages')
        .select('*')
        .eq('sender_id', user.id)
        .eq('status', 'pending')
        .order('send_at', { ascending: true });
      if (threadId) q = q.eq('thread_id', threadId);
      const { data, error } = await q;
      if (error) return res.status(500).json({ error: error.message });
      return res.status(200).json({ ok: true, items: data || [] });
    }

    if (action === 'cancel_scheduled' && req.method === 'POST') {
      const schedId = String(body.id || '').trim();
      if (!schedId) return res.status(400).json({ error: 'Missing scheduled message id' });
      const { error } = await db
        .from('scheduled_messages')
        .delete()
        .eq('id', schedId)
        .eq('sender_id', user.id);
      if (error) return res.status(500).json({ error: error.message });
      return res.status(200).json({ ok: true, cancelled_id: schedId });
    }

    if (action === 'claim_scheduled' && req.method === 'POST') {
      const schedId = String(body.id || '').trim();
      if (!schedId) return res.status(400).json({ error: 'Missing scheduled message id' });
      const { data: claimed, error } = await db
        .from('scheduled_messages')
        .update({ status: 'sending' })
        .eq('id', schedId)
        .eq('sender_id', user.id)
        .eq('status', 'pending')
        .select()
        .maybeSingle();
      if (error) return res.status(500).json({ error: error.message });
      if (!claimed) return res.status(200).json({ ok: true, claimed: null });
      return res.status(200).json({ ok: true, claimed });
    }

    if (action === 'complete_scheduled' && req.method === 'POST') {
      const schedId = String(body.id || '').trim();
      const failed = Boolean(body.failed);
      if (!schedId) return res.status(400).json({ error: 'Missing scheduled message id' });
      const patch = failed ? { status: 'pending' } : { status: 'sent', sent_at: new Date().toISOString() };
      const { error } = await db
        .from('scheduled_messages')
        .update(patch)
        .eq('id', schedId)
        .eq('sender_id', user.id);
      if (error) return res.status(500).json({ error: error.message });
      return res.status(200).json({ ok: true });
    }

    if (action === 'link_preview' && req.method === 'POST') {
      const rawUrl = String(body.url || '').trim();
      let parsed;
      try {
        parsed = new URL(rawUrl);
      } catch {
        return res.status(400).json({ error: 'Invalid URL' });
      }
      if (!['https:', 'http:'].includes(parsed.protocol)) {
        return res.status(400).json({ error: 'Unsupported URL scheme' });
      }
      // SSRF protection: block localhost, internal hostnames, literal private/IPv6 IPs & DNS rebinding
      const hostRaw = parsed.hostname.toLowerCase();
      const host = hostRaw.startsWith('[') && hostRaw.endsWith(']') ? hostRaw.slice(1, -1) : hostRaw;
      if (
        host === 'localhost' ||
        host.endsWith('.localhost') ||
        host.endsWith('.local') ||
        host.endsWith('.internal') ||
        /^0x[0-9a-f]+$/i.test(host) ||
        /^\d+$/.test(host)
      ) {
        return res.status(403).json({ error: 'Private URLs are blocked' });
      }
      if (net.isIP(host) && isPrivateOrReservedIp(host)) {
        return res.status(403).json({ error: 'Private URLs are blocked' });
      }
      try {
        if (!net.isIP(host)) {
          const resolved = await dns.lookup(host, { all: true });
          if (!resolved.length || resolved.some((rec) => isPrivateOrReservedIp(rec.address))) {
            return res.status(403).json({ error: 'Private URLs are blocked' });
          }
        }
      } catch {
        return res.status(200).json({ ok: true, preview: { url: parsed.toString(), host, siteName: host, title: host, description: '' } });
      }
      try {
        const ctrl = new AbortController();
        const tid = setTimeout(() => ctrl.abort(), 3500);
        const r = await fetch(parsed.toString(), {
          method: 'GET',
          headers: { 'User-Agent': 'OMN1TeamsLinkPreview/1.0' },
          signal: ctrl.signal,
          redirect: 'manual',
        });
        clearTimeout(tid);
        if (r.status >= 300 && r.status < 400) {
          return res.status(200).json({ ok: true, preview: { url: parsed.toString(), host, siteName: host, title: host, description: '' } });
        }
        const ct = (r.headers.get('content-type') || '').toLowerCase();
        if (!ct.includes('text/html')) {
          return res.status(200).json({ ok: true, preview: { url: parsed.toString(), host, title: host, description: '' } });
        }
        let htmlText = '';
        if (r.body && typeof r.body.getReader === 'function') {
          const reader = r.body.getReader();
          const decoder = new TextDecoder('utf-8');
          let bytesRead = 0;
          while (bytesRead < 80000) {
            const { value, done } = await reader.read();
            if (done) break;
            if (value) { bytesRead += value.byteLength; htmlText += decoder.decode(value, { stream: true }); }
          }
          try { await reader.cancel(); } catch {}
          htmlText = htmlText.slice(0, 80000);
        } else {
          htmlText = (await r.text()).slice(0, 80000);
        }
        const getMeta = (prop) => {
          const rx = new RegExp(`<meta[^>]+(?:property|name)=["']${prop}["'][^>]+content=["']([^"']{1,300})["']`, 'i');
          const m = rx.exec(htmlText);
          if (m) return m[1];
          const rx2 = new RegExp(`<meta[^>]+content=["']([^"']{1,300})["'][^>]+(?:property|name)=["']${prop}["']`, 'i');
          const m2 = rx2.exec(htmlText);
          return m2 ? m2[1] : '';
        };
        const titleMatch = /<title[^>]*>([^<]{1,180})<\/title>/i.exec(htmlText);
        const title = decodeHtmlEntities(getMeta('og:title') || getMeta('twitter:title') || (titleMatch ? titleMatch[1] : '') || host).trim();
        const description = decodeHtmlEntities(getMeta('og:description') || getMeta('description') || '').trim();
        const siteName = decodeHtmlEntities(getMeta('og:site_name') || host).trim();
        return res.status(200).json({ ok: true, preview: { url: parsed.toString(), host, siteName, title, description } });
      } catch {
        return res.status(200).json({ ok: true, preview: { url: parsed.toString(), host, siteName: host, title: host, description: '' } });
      }
    }

    if (action === 'mark_read' && req.method === 'POST') {
      const threadId = String(body.thread_id || '').trim();
      if (!threadId) return res.status(400).json({ error: 'Missing thread_id' });

      try {
        const { data: rpcRead, error: rpcReadErr } = await userSupabase.rpc('mark_thread_messages_read', {
          p_thread_id: threadId,
        });
        if (!rpcReadErr && rpcRead?.ok) {
          return res.status(200).json(rpcRead);
        }
      } catch {}

      const check = await ensureMember(threadId);
      if (!check.ok) return res.status(check.status).json({ error: check.error });

      const { data: rows, error: selErr } = await db
        .from('chat_messages')
        .select('id, sender_email, delivered_at, read_by')
        .eq('thread_id', threadId);
      if (selErr) return res.status(500).json({ error: selErr.message });

      const nowIso = new Date().toISOString();
      const updatedIds = [];
      for (const r of rows || []) {
        if ((r.sender_email || '').toLowerCase() === myEmail) continue;
        const rb = r.read_by && typeof r.read_by === 'object' ? { ...r.read_by } : {};
        if (rb[myEmail] && r.delivered_at) continue;
        rb[myEmail] = rb[myEmail] || nowIso;
        const { error: uErr } = await db
          .from('chat_messages')
          .update({ delivered_at: r.delivered_at || nowIso, read_by: rb })
          .eq('id', r.id);
        if (!uErr) updatedIds.push(r.id);
      }

      return res.status(200).json({
        ok: true,
        thread_id: threadId,
        reader_email: myEmail,
        read_at: nowIso,
        updated_ids: updatedIds,
      });
    }

    if (action === 'mark_delivered' && req.method === 'POST') {
      const threadIds = Array.isArray(body.thread_ids)
        ? body.thread_ids.map((id) => String(id).trim()).filter(Boolean)
        : [];
      if (!threadIds.length) return res.status(200).json({ ok: true, updated_ids: [] });

      try {
        const { data: rpcDel, error: rpcDelErr } = await userSupabase.rpc('mark_messages_delivered', {
          p_thread_ids: threadIds,
        });
        if (!rpcDelErr && rpcDel?.ok) {
          return res.status(200).json(rpcDel);
        }
      } catch {}

      const nowIso = new Date().toISOString();
      const updatedIds = [];
      for (const tid of threadIds.slice(0, 50)) {
        const check = await ensureMember(tid);
        if (!check.ok) continue;
        const { data: rows } = await db
          .from('chat_messages')
          .select('id, sender_email, delivered_at')
          .eq('thread_id', tid)
          .is('delivered_at', null);
        for (const r of rows || []) {
          if ((r.sender_email || '').toLowerCase() === myEmail) continue;
          const { error: uErr } = await db
            .from('chat_messages')
            .update({ delivered_at: nowIso })
            .eq('id', r.id);
          if (!uErr) updatedIds.push(r.id);
        }
      }
      return res.status(200).json({ ok: true, delivered_at: nowIso, updated_ids: updatedIds });
    }

    if (action === 'vote_poll' && req.method === 'POST') {
      const { thread_id, message_id, option_index } = body;
      const optIdx = Number(option_index);
      if (!thread_id || !message_id || !Number.isInteger(optIdx) || optIdx < 0) {
        return res.status(400).json({ error: 'Invalid poll vote parameters' });
      }
      try {
        const { data: rpcPoll, error: rpcPollErr } = await userSupabase.rpc('vote_chat_poll', {
          p_message_id: message_id,
          p_option_index: optIdx,
        });
        if (!rpcPollErr && rpcPoll?.ok) {
          return res.status(200).json(rpcPoll);
        }
      } catch {}

      const check = await ensureMember(String(thread_id).trim());
      if (!check.ok) return res.status(check.status).json({ error: check.error });

      const { data: msgRow } = await db
        .from('chat_messages')
        .select('id, file_data')
        .eq('id', message_id)
        .eq('thread_id', thread_id)
        .maybeSingle();

      if (!msgRow || !msgRow.file_data?.isPoll) {
        return res.status(404).json({ error: 'Poll message not found' });
      }

      const rawOpts = Array.isArray(msgRow.file_data.options) ? msgRow.file_data.options : [];
      const nextOpts = rawOpts.map((o, idx) => {
        const prevVoters = Array.isArray(o.voters)
          ? o.voters.map((v) => String(v).toLowerCase()).filter((v) => v !== myEmail)
          : [];
        const voters = idx === optIdx ? [...prevVoters, myEmail] : prevVoters;
        return { text: String(o.text || 'Option'), voters, votes: voters.length };
      });

      const { data: updated, error: updErr } = await db
        .from('chat_messages')
        .update({ file_data: { ...msgRow.file_data, options: nextOpts } })
        .eq('id', message_id)
        .select()
        .single();

      if (updErr) return res.status(500).json({ error: updErr.message });
      return res.status(200).json({ ok: true, message: updated });
    }

    if (action === 'toggle_reaction' && req.method === 'POST') {
      const { thread_id, message_id, emoji } = body;
      const cleanEmoji = String(emoji || '').trim().slice(0, 12);
      const reservedReactKeys = ['_edited', '_users', '__proto__', 'constructor', 'prototype', 'toString', 'valueOf', 'hasOwnProperty'];
      if (!thread_id || !message_id || !cleanEmoji || reservedReactKeys.includes(cleanEmoji)) {
        return res.status(400).json({ error: 'Invalid reaction parameters' });
      }
      const check = await ensureMember(String(thread_id).trim());
      if (!check.ok) return res.status(check.status).json({ error: check.error });

      const { data: msgRow } = await db
        .from('chat_messages')
        .select('id, reactions')
        .eq('id', message_id)
        .eq('thread_id', thread_id)
        .maybeSingle();

      if (!msgRow) return res.status(404).json({ error: 'Message not found' });
      const reactions = { ...(msgRow.reactions || {}) };
      const usersMap = reactions._users && typeof reactions._users === 'object' ? { ...reactions._users } : {};
      const list = Array.isArray(usersMap[cleanEmoji])
        ? usersMap[cleanEmoji].map((e) => String(e).toLowerCase())
        : [];
      const curCount = Number(reactions[cleanEmoji]) || 0;
      if (list.includes(myEmail)) {
        usersMap[cleanEmoji] = list.filter((e) => e !== myEmail);
        const nextCount = Math.max(usersMap[cleanEmoji].length, curCount - 1);
        if (nextCount <= 0) delete reactions[cleanEmoji];
        else reactions[cleanEmoji] = nextCount;
      } else {
        usersMap[cleanEmoji] = [...list, myEmail];
        reactions[cleanEmoji] = Math.max(usersMap[cleanEmoji].length, curCount + 1);
      }
      reactions._users = usersMap;

      const { data: updated, error: updErr } = await db
        .from('chat_messages')
        .update({ reactions })
        .eq('id', message_id)
        .select()
        .single();

      if (updErr) return res.status(500).json({ error: updErr.message });
      return res.status(200).json({ ok: true, message: updated });
    }

    if (action === 'pin_message' && req.method === 'POST') {
      const { thread_id, message_id } = body;
      if (!thread_id) return res.status(400).json({ error: 'Missing thread_id' });
      const check = await ensureMember(String(thread_id).trim());
      if (!check.ok) return res.status(check.status).json({ error: check.error });

      const pinVal = message_id && /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(String(message_id)) ? String(message_id) : null;
      if (pinVal) {
        const { data: pinMsg } = await db.from('chat_messages').select('id').eq('id', pinVal).eq('thread_id', thread_id).maybeSingle();
        if (!pinMsg) return res.status(404).json({ error: 'Message does not belong to this thread' });
      }
      const { data: updated, error: updErr } = await db
        .from('chat_threads')
        .update({ pinned_message_id: pinVal })
        .eq('id', thread_id)
        .select()
        .single();

      if (updErr) return res.status(500).json({ error: updErr.message });
      return res.status(200).json({ ok: true, thread: updated });
    }

    if (action === 'delete_message' && req.method === 'POST') {
      const { thread_id, message_id } = body;
      if (!thread_id || !message_id) {
        return res.status(400).json({ error: 'Missing thread_id or message_id' });
      }
      const check = await ensureMember(String(thread_id).trim());
      if (!check.ok) return res.status(check.status).json({ error: check.error });

      const { data: msgRow } = await db
        .from('chat_messages')
        .select('id, sender_id, sender_email')
        .eq('id', message_id)
        .eq('thread_id', thread_id)
        .maybeSingle();

      if (!msgRow) return res.status(404).json({ error: 'Message not found' });
      const isAuthor =
        (msgRow.sender_id && msgRow.sender_id === user.id) ||
        (msgRow.sender_email || '').toLowerCase() === myEmail;
      if (!isAuthor) {
        return res.status(403).json({ error: 'Forbidden: you can only delete your own messages' });
      }

      const { error } = await db
        .from('chat_messages')
        .delete()
        .eq('id', message_id)
        .eq('thread_id', thread_id);

      if (error) return res.status(500).json({ error: error.message });
      return res.status(200).json({ ok: true, deleted_message_id: message_id });
    }

    if (action === 'delete_thread' && req.method === 'POST') {
      const threadId = String(body.thread_id || req.query.thread_id || '').trim();
      if (!threadId) return res.status(400).json({ error: 'Missing thread_id' });

      try {
        const { data: rpcLeave, error: rpcLeaveErr } = await userSupabase.rpc('leave_chat_thread', {
          p_thread_id: threadId,
        });
        if (!rpcLeaveErr && rpcLeave?.ok) {
          return res.status(200).json(rpcLeave);
        }
      } catch {}

      const check = await ensureMember(threadId);
      if (!check.ok) return res.status(check.status).json({ error: check.error });

      const remaining = (check.thread.members || [])
        .map((m) => String(m).toLowerCase())
        .filter((m) => m !== myEmail);

      if (remaining.length > 0) {
        const { error: updErr } = await db
          .from('chat_threads')
          .update({ members: remaining })
          .eq('id', threadId);
        if (updErr) return res.status(500).json({ error: updErr.message });
        return res.status(200).json({ ok: true, left_thread_id: threadId });
      }

      await db.from('chat_messages').delete().eq('thread_id', threadId);
      const { error: thrErr } = await db
        .from('chat_threads')
        .delete()
        .eq('id', threadId);

      if (thrErr) return res.status(500).json({ error: thrErr.message });
      return res.status(200).json({ ok: true, deleted_thread_id: threadId });
    }

    return res.status(400).json({ error: `Unknown action: ${action}` });
  } catch (err) {
    console.error('api/chats error:', err);
    return res.status(500).json({ error: err?.message || 'Internal chat error' });
  }
}
