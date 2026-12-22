import { createClient } from '@supabase/supabase-js';

export default async function handler(req, res) {
  res.setHeader('Content-Type', 'application/json');
  if (req.method === 'OPTIONS') return res.status(200).end();

  const supabaseUrl = process.env.SUPABASE_URL;
  const serviceKey = process.env.SUPABASE_SERVICE_ROLE_KEY;
  if (!supabaseUrl || !serviceKey) {
    return res.status(500).json({ error: 'Missing Supabase env vars' });
  }

  const authHeader = req.headers.authorization || '';
  const token = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : null;
  if (!token) return res.status(401).json({ error: 'Missing Authorization token' });

  const supabase = createClient(supabaseUrl, serviceKey);
  const { data: { user }, error: authErr } = await supabase.auth.getUser(token);
  if (authErr || !user) return res.status(401).json({ error: 'Invalid session' });

  try {
    const body = typeof req.body === 'string' ? JSON.parse(req.body) : (req.body || {});
    const action = req.query.action || body.action;
    const myEmail = (user.email || '').toLowerCase();
    const myName = user.user_metadata?.full_name || myEmail.split('@')[0];

    // 1. Create or return an existing 1:1 DM thread between two registered users
    if (action === 'create_dm' && req.method === 'POST') {
      const targetEmail = String(body.target_email || '').trim().toLowerCase();
      if (!targetEmail) return res.status(400).json({ error: 'Missing target_email' });

      const { data: usersData, error: listErr } = await supabase.auth.admin.listUsers();
      if (listErr) return res.status(500).json({ error: listErr.message });

      const targetUser = (usersData?.users || []).find(
        (u) => (u.email || '').toLowerCase() === targetEmail
      );
      if (!targetUser) {
        return res.status(404).json({ error: 'No registered user found with that email' });
      }

      const members = [myEmail, targetEmail].sort();
      const dmKey = `dm:${members.join('|')}`;

      // Check if DM thread already exists
      const { data: existing } = await supabase
        .from('chat_threads')
        .select('*')
        .eq('dm_key', dmKey)
        .maybeSingle();

      if (existing) {
        return res.status(200).json({
          thread: existing,
          targetUser: {
            id: targetUser.id,
            email: targetEmail,
            name: targetUser.user_metadata?.full_name || targetEmail.split('@')[0],
          },
        });
      }

      const { data: created, error: createErr } = await supabase
        .from('chat_threads')
        .insert({
          dm_key: dmKey,
          name: targetUser.user_metadata?.full_name || targetEmail.split('@')[0],
          type: 'dm',
          members,
        })
        .select()
        .single();

      if (createErr) return res.status(500).json({ error: createErr.message });

      return res.status(201).json({
        thread: created,
        targetUser: {
          id: targetUser.id,
          email: targetEmail,
          name: targetUser.user_metadata?.full_name || targetEmail.split('@')[0],
        },
      });
    }

    // 2. List all cloud threads the signed-in user belongs to
    if (action === 'list_threads') {
      const { data, error } = await supabase
        .from('chat_threads')
        .select('*')
        .contains('members', [myEmail])
        .order('created_at', { ascending: false });

      if (error) return res.status(500).json({ error: error.message });
      return res.status(200).json({ threads: data || [] });
    }

    // 3. List messages in a thread
    if (action === 'list_messages') {
      const threadId = String(req.query.thread_id || body.thread_id || '').trim();
      if (!threadId) return res.status(400).json({ error: 'Missing thread_id' });

      const { data, error } = await supabase
        .from('chat_messages')
        .select('*')
        .eq('thread_id', threadId)
        .order('created_at', { ascending: true });

      if (error) return res.status(500).json({ error: error.message });
      return res.status(200).json({ messages: data || [] });
    }

    // 4. Send a real message saved in Supabase (triggers Realtime for the other user)
    if (action === 'send_message' && req.method === 'POST') {
      const { thread_id, text, file_data } = body;
      if (!thread_id || (!text && !file_data)) {
        return res.status(400).json({ error: 'Missing thread_id or message content' });
      }

      const { data, error } = await supabase
        .from('chat_messages')
        .insert({
          thread_id,
          sender_id: user.id,
          sender_email: myEmail,
          sender_name: myName,
          text: text || '',
          file_data: file_data || null,
          reactions: {},
        })
        .select()
        .single();

      if (error) return res.status(500).json({ error: error.message });
      return res.status(201).json({ message: data });
    }

    return res.status(400).json({ error: `Unknown action: ${action}` });
  } catch (err) {
    console.error('api/chats error:', err);
    return res.status(500).json({ error: err?.message || 'Internal chat error' });
  }
}
