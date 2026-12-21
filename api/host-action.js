import { createClient } from '@supabase/supabase-js';
import { RoomServiceClient } from 'livekit-server-sdk';

export default async function handler(req, res) {
  res.setHeader('Content-Type', 'application/json');

  if (req.method === 'OPTIONS') {
    return res.status(200).end();
  }

  if (req.method !== 'POST') {
    return res.status(405).json({ error: 'Method not allowed' });
  }

  try {
    const supabaseUrl = process.env.SUPABASE_URL;
    const supabaseServiceKey = process.env.SUPABASE_SERVICE_ROLE_KEY;
    const livekitUrl = process.env.LIVEKIT_URL;
    const livekitApiKey = process.env.LIVEKIT_API_KEY;
    const livekitApiSecret = process.env.LIVEKIT_API_SECRET;

    if (!supabaseUrl || !supabaseServiceKey) {
      return res.status(500).json({
        error: 'Missing SUPABASE_URL or SUPABASE_SERVICE_ROLE_KEY in Vercel environment variables.',
      });
    }

    if (!livekitUrl || !livekitApiKey || !livekitApiSecret) {
      return res.status(500).json({
        error: 'Missing LIVEKIT_URL, LIVEKIT_API_KEY, or LIVEKIT_API_SECRET in Vercel environment variables.',
      });
    }

    const authHeader = req.headers.authorization || '';
    const token = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : null;
    if (!token) {
      return res.status(401).json({ error: 'Missing Authorization token' });
    }

    const supabase = createClient(supabaseUrl, supabaseServiceKey);
    const {
      data: { user },
      error: authError,
    } = await supabase.auth.getUser(token);

    if (authError || !user) {
      return res.status(401).json({ error: 'Invalid session' });
    }

    const { action, room, locked } = req.body || {};
    if (!action || !room) {
      return res.status(400).json({ error: 'Missing action or room' });
    }

    // RoomServiceClient requires https:// (not wss://)
    const httpUrl = livekitUrl
      .replace(/^wss:\/\//i, 'https://')
      .replace(/^ws:\/\//i, 'http://');

    const roomService = new RoomServiceClient(
      httpUrl,
      livekitApiKey,
      livekitApiSecret
    );

    if (action === 'mute_all') {
      const participants = await roomService.listParticipants(room);
      for (const p of participants) {
        if (p.identity === user.id) continue; // Don't mute the host
        for (const track of p.tracks || []) {
          if (track.type === 0 /* AUDIO */ && !track.muted) {
            await roomService.mutePublishedTrack(room, p.identity, track.sid, true);
          }
        }
      }
      return res.status(200).json({ ok: true, action: 'mute_all' });
    }

    if (action === 'lock_room') {
      const metadata = JSON.stringify({ locked: Boolean(locked) });
      await roomService.updateRoomMetadata(room, metadata);
      return res.status(200).json({ ok: true, action: 'lock_room', locked: Boolean(locked) });
    }

    return res.status(400).json({ error: `Unknown action: ${action}` });
  } catch (err) {
    console.error('host-action error:', err);
    return res.status(500).json({ error: err?.message || 'Host action failed' });
  }
}
