import { createClient } from '@supabase/supabase-js';
import { RoomServiceClient, TrackSource } from 'livekit-server-sdk';

function cleanEnv(val) {
  return String(val || '').trim().replace(/^['"]|['"]$/g, '');
}

function getServerSupabaseKey() {
  return cleanEnv(process.env.SUPABASE_SECRET_KEY || process.env.SUPABASE_SERVICE_ROLE_KEY);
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

export default async function handler(req, res) {
  res.setHeader('Content-Type', 'application/json');
  res.setHeader('Cache-Control', 'no-store');
  if (req.method === 'OPTIONS') return res.status(200).end();
  if (req.method !== 'POST') return res.status(405).json({ error: 'Method not allowed' });

  try {
    const supabaseUrl = cleanEnv(process.env.SUPABASE_URL);
    const supabaseServiceKey = getServerSupabaseKey();
    const livekitUrl = cleanEnv(process.env.LIVEKIT_URL);
    const livekitApiKey = cleanEnv(process.env.LIVEKIT_API_KEY);
    const livekitApiSecret = cleanEnv(process.env.LIVEKIT_API_SECRET);

    if (!supabaseUrl || !supabaseServiceKey) return res.status(500).json({ error: 'Missing Supabase env vars' });
    if (!livekitUrl || !livekitApiKey || !livekitApiSecret) return res.status(500).json({ error: 'Missing LiveKit env vars' });

    const authHeader = req.headers.authorization || req.headers.Authorization || '';
    const token = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : null;
    if (!token) return res.status(401).json({ error: 'Missing Authorization token' });

    const supabase = createServerSupabase(supabaseUrl, supabaseServiceKey);
    const { data: { user }, error: authError } = await supabase.auth.getUser(token);
    if (authError || !user) return res.status(401).json({ error: 'Invalid session' });

    const body = typeof req.body === 'string' ? JSON.parse(req.body) : (req.body || {});
    const { action, room, locked, enabled, identity, trackKind, allowed } = body;
    if (!action || !room || !/^[A-Za-z0-9][A-Za-z0-9._-]{0,119}$/.test(String(room))) {
      return res.status(400).json({ error: 'Missing or invalid action/room' });
    }

    const roomStr = String(room);
    const brMatch = /-br-(?:[1-9]|10)$/.exec(roomStr);
    const baseRoomCode = brMatch ? roomStr.slice(0, brMatch.index) : roomStr;
    let { data: meetingRow } = await supabase
      .from('meetings')
      .select('host_id, host_email')
      .eq('room_code', room)
      .maybeSingle();

    if (!meetingRow && baseRoomCode !== room) {
      const { data: parentRow } = await supabase
        .from('meetings')
        .select('host_id, host_email')
        .eq('room_code', baseRoomCode)
        .maybeSingle();
      if (parentRow) meetingRow = parentRow;
    }

    if (!meetingRow) {
      return res.status(403).json({ error: 'Forbidden: room host record not found' });
    }

    const httpUrl = livekitUrl.replace(/^wss:\/\//i, 'https://').replace(/^ws:\/\//i, 'http://');
    const roomService = new RoomServiceClient(httpUrl, livekitApiKey, livekitApiSecret);

    let roomMeta = {};
    try {
      const rooms = await roomService.listRooms([room]);
      if (rooms?.[0]?.metadata) roomMeta = JSON.parse(rooms[0].metadata);
    } catch {}

    const myEmail = (user.email || '').toLowerCase();
    const isPrimaryHost =
      (meetingRow.host_id && meetingRow.host_id === user.id) ||
      (!meetingRow.host_id && (meetingRow.host_email || '').toLowerCase() === myEmail);

    const coHosts = Array.isArray(roomMeta.coHosts) ? roomMeta.coHosts : [];
    const isCoHost = coHosts.includes(user.id);

    // Only primary host can promote/demote co-hosts; co-hosts can run moderation actions
    if (action === 'set_cohost' && !isPrimaryHost) {
      return res.status(403).json({ error: 'Only the primary host can promote or demote Co-Hosts' });
    }
    if (!isPrimaryHost && !isCoHost) {
      return res.status(403).json({ error: 'Forbidden: only the host or a co-host can perform this action' });
    }

    async function updateMetaField(patch) {
      const next = { ...roomMeta, ...patch, hostId: meetingRow.host_id || user.id };
      await roomService.updateRoomMetadata(room, JSON.stringify(next));
      roomMeta = next;
      return next;
    }

    if (action === 'mute_all') {
      const participants = await roomService.listParticipants(room);
      for (const p of participants) {
        if (p.identity === user.id || p.identity === meetingRow.host_id) continue;
        for (const track of p.tracks || []) {
          const isAudio = track.type === 0 || track.type === 'AUDIO';
          if (isAudio && !track.muted) {
            await roomService.mutePublishedTrack(room, p.identity, track.sid, true);
          }
        }
      }
      return res.status(200).json({ ok: true, action: 'mute_all' });
    }

    if (action === 'mute_participant') {
      if (!identity) return res.status(400).json({ error: 'Missing participant identity' });
      if (identity === meetingRow.host_id && !isPrimaryHost) {
        return res.status(403).json({ error: 'Co-Hosts cannot mute the primary host' });
      }
      const targetKind = String(trackKind || 'audio').toLowerCase();
      const participants = await roomService.listParticipants(room);
      const target = participants.find((p) => p.identity === String(identity));
      if (!target) return res.status(404).json({ error: 'Participant not found' });
      let mutedCount = 0;
      for (const track of target.tracks || []) {
        const isAudio = track.type === 0 || track.type === 'AUDIO';
        const isVideo = track.type === 1 || track.type === 'VIDEO';
        const isCam = isVideo && (track.source === 1 || track.source === 'CAMERA');
        const isScreen = isVideo && (track.source === 3 || track.source === 'SCREEN_SHARE');
        if (
          (targetKind === 'audio' && isAudio && !track.muted) ||
          (targetKind === 'video' && isCam && !track.muted) ||
          (targetKind === 'screen' && isScreen && !track.muted)
        ) {
          await roomService.mutePublishedTrack(room, target.identity, track.sid, true);
          mutedCount++;
        }
      }
      return res.status(200).json({ ok: true, action: 'mute_participant', identity, trackKind: targetKind, mutedCount });
    }

    if (action === 'set_screen_share_permission') {
      if (!identity) return res.status(400).json({ error: 'Missing participant identity' });
      const canShare = Boolean(allowed);
      const deniedList = new Set(Array.isArray(roomMeta.screenShareDenied) ? roomMeta.screenShareDenied : []);
      if (canShare) deniedList.delete(String(identity));
      else deniedList.add(String(identity));

      // Mute active screen share & enforce LiveKit publish-source permissions server-side
      const participants = await roomService.listParticipants(room);
      const target = participants.find((p) => p.identity === String(identity));
      if (!canShare && target) {
        for (const track of target.tracks || []) {
          if (track.source === 3 || track.source === TrackSource.SCREEN_SHARE || track.source === 'SCREEN_SHARE') {
            await roomService.mutePublishedTrack(room, target.identity, track.sid, true).catch(() => {});
          }
        }
      }
      if (target) {
        try {
          const allowedSources = canShare
            ? [TrackSource.CAMERA, TrackSource.MICROPHONE, TrackSource.SCREEN_SHARE, TrackSource.SCREEN_SHARE_AUDIO]
            : [TrackSource.CAMERA, TrackSource.MICROPHONE];
          await roomService.updateParticipant(room, String(identity), {
            permission: {
              canPublish: true,
              canSubscribe: true,
              canPublishData: true,
              canPublishSources: allowedSources,
            },
          });
        } catch {}
      }
      const next = await updateMetaField({ screenShareDenied: [...deniedList] });
      return res.status(200).json({ ok: true, identity, allowed: canShare, screenShareDenied: next.screenShareDenied });
    }

    if (action === 'set_cohost') {
      if (!identity) return res.status(400).json({ error: 'Missing participant identity' });
      if (enabled && String(identity).startsWith('guest-')) {
        return res.status(400).json({ error: 'Unverified guests cannot be promoted to Co-Host' });
      }
      const nextSet = new Set(coHosts);
      if (enabled) nextSet.add(String(identity));
      else nextSet.delete(String(identity));
      const next = await updateMetaField({ coHosts: [...nextSet] });
      return res.status(200).json({ ok: true, identity, coHost: Boolean(enabled), coHosts: next.coHosts });
    }

    if (action === 'set_chat_locked') {
      const next = await updateMetaField({ chatLocked: Boolean(locked) });
      return res.status(200).json({ ok: true, chatLocked: Boolean(next.chatLocked) });
    }

    if (action === 'lock_room') {
      const meta = await updateMetaField({ locked: Boolean(locked) });
      return res.status(200).json({ ok: true, action: 'lock_room', locked: Boolean(meta.locked) });
    }

    if (action === 'waiting_room') {
      const meta = await updateMetaField({ waitingRoom: Boolean(enabled) });
      return res.status(200).json({ ok: true, action: 'waiting_room', enabled: Boolean(meta.waitingRoom) });
    }

    if (action === 'admit_user') {
      if (!identity) return res.status(400).json({ error: 'Missing participant identity' });
      let existingMeta = {};
      try {
        const plist = await roomService.listParticipants(room);
        const target = plist.find((p) => p.identity === String(identity));
        if (target?.metadata) existingMeta = JSON.parse(target.metadata);
      } catch {}
      const deniedList = Array.isArray(roomMeta.screenShareDenied) ? roomMeta.screenShareDenied : [];
      const canShare = !deniedList.includes(String(identity));
      const allowedSources = canShare
        ? [TrackSource.CAMERA, TrackSource.MICROPHONE, TrackSource.SCREEN_SHARE, TrackSource.SCREEN_SHARE_AUDIO]
        : [TrackSource.CAMERA, TrackSource.MICROPHONE];
      await roomService.updateParticipant(room, String(identity), {
        metadata: JSON.stringify({ ...existingMeta, waiting: false, admitted: true }),
        permission: { canPublish: true, canSubscribe: true, canPublishData: true, canPublishSources: allowedSources },
      });
      return res.status(200).json({ ok: true, action: 'admit_user', identity });
    }

    if (action === 'kick_user') {
      if (!identity) return res.status(400).json({ error: 'Missing participant identity' });
      if (identity === meetingRow.host_id && !isPrimaryHost) {
        return res.status(403).json({ error: 'Co-Hosts cannot remove the primary host' });
      }
      await roomService.removeParticipant(room, String(identity));
      return res.status(200).json({ ok: true, action: 'kick_user', identity });
    }

    return res.status(400).json({ error: `Unknown action: ${action}` });
  } catch (err) {
    console.error('host-action error:', err);
    return res.status(500).json({ error: err?.message || 'Host action failed' });
  }
}
