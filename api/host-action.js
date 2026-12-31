import { createClient } from '@supabase/supabase-js';
import * as lkSdk from 'livekit-server-sdk';
const { RoomServiceClient, TrackSource, TrackType, DataPacket_Kind } = lkSdk;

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
  if (req.method !== 'POST') return res.status(405).json({ error: 'Method not allowed' });

  try {
    const supabaseUrl = cleanEnv(process.env.SUPABASE_URL);
    const keyInfo = resolveServerSupabaseKeyInfo();
    const supabaseServiceKey = keyInfo.key;
    const livekitUrl = cleanEnv(process.env.LIVEKIT_URL);
    const livekitApiKey = cleanEnv(process.env.LIVEKIT_API_KEY);
    const livekitApiSecret = cleanEnv(process.env.LIVEKIT_API_SECRET);

    if (!supabaseUrl) return res.status(500).json({ error: 'Missing SUPABASE_URL in Vercel.' });
    if (!keyInfo.ok) return res.status(500).json({ error: keyInfo.diag });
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

    const haRl = await checkRateLimit(supabase, `ha:${user.id}`, 60, 60);
    if (!haRl.allowed) return res.status(429).json({ error: `Host actions throttled. Try again in ${haRl.retryAfterSec}s.` });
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
      const encoded = JSON.stringify(next);
      try {
        await roomService.updateRoomMetadata(room, encoded);
      } catch (metaErr) {
        if (typeof roomService.createRoom === 'function') {
          await roomService.createRoom({ name: room, metadata: encoded });
        } else {
          throw metaErr;
        }
      }
      roomMeta = next;
      return next;
    }

    const isAudioTrack = (track) => {
      if (!track) return false;
      const tType = track.type;
      const tSrc = track.source;
      const mime = String(track.mimeType || '').toLowerCase();
      return (
        (TrackType?.AUDIO !== undefined && tType === TrackType.AUDIO) ||
        tType === 0 ||
        String(tType || '').toUpperCase() === 'AUDIO' ||
        (TrackSource?.MICROPHONE !== undefined && tSrc === TrackSource.MICROPHONE) ||
        tSrc === 2 ||
        String(tSrc || '').toUpperCase() === 'MICROPHONE' ||
        (TrackSource?.SCREEN_SHARE_AUDIO !== undefined && tSrc === TrackSource.SCREEN_SHARE_AUDIO) ||
        tSrc === 4 ||
        String(tSrc || '').toUpperCase() === 'SCREEN_SHARE_AUDIO' ||
        mime.startsWith('audio/')
      );
    };
    const isVideoTrack = (track) => {
      if (!track) return false;
      const tType = track.type;
      const mime = String(track.mimeType || '').toLowerCase();
      return (
        (TrackType?.VIDEO !== undefined && tType === TrackType.VIDEO) ||
        tType === 1 ||
        String(tType || '').toUpperCase() === 'VIDEO' ||
        mime.startsWith('video/')
      );
    };
    const isCameraTrack = (track) => {
      if (!isVideoTrack(track)) return false;
      const tSrc = track.source;
      return (
        (TrackSource?.CAMERA !== undefined && tSrc === TrackSource.CAMERA) ||
        tSrc === 1 ||
        String(tSrc || '').toUpperCase() === 'CAMERA'
      );
    };
    const isScreenTrack = (track) => {
      if (!isVideoTrack(track)) return false;
      const tSrc = track.source;
      return (
        (TrackSource?.SCREEN_SHARE !== undefined && tSrc === TrackSource.SCREEN_SHARE) ||
        tSrc === 3 ||
        String(tSrc || '').toUpperCase() === 'SCREEN_SHARE'
      );
    };

    if (action === 'mute_all') {
      const participants = await roomService.listParticipants(room);
      let mutedCount = 0;
      let alreadyMuted = 0;
      let failedCount = 0;
      const targetIdentities = [];
      for (const p of participants) {
        if (!p?.identity) continue;
        if (p.identity === user.id || p.identity === meetingRow.host_id) continue;
        targetIdentities.push(p.identity);
        for (const track of p.tracks || []) {
          if (!isAudioTrack(track) || !track.sid) continue;
          if (track.muted === true) {
            alreadyMuted++;
            continue;
          }
          try {
            await roomService.mutePublishedTrack(room, p.identity, track.sid, true);
            mutedCount++;
          } catch (muteErr) {
            failedCount++;
            console.warn('mute_all track error:', p.identity, track.sid, muteErr?.message || muteErr);
          }
        }
      }
      if (targetIdentities.length && typeof roomService.sendData === 'function') {
        try {
          const payload = new TextEncoder().encode(JSON.stringify({ type: 'host_mute', scope: 'all', trackKind: 'audio', server: true, ts: Date.now() }));
          await roomService.sendData(room, payload, DataPacket_Kind?.RELIABLE ?? 0, { destinationIdentities: targetIdentities });
        } catch {}
      }
      return res.status(200).json({
        ok: true,
        action: 'mute_all',
        mutedCount,
        alreadyMuted,
        failedCount,
        participantCount: targetIdentities.length,
        targetIdentities,
      });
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
      let failedCount = 0;
      for (const track of target.tracks || []) {
        if (!track?.sid) continue;
        const match =
          (targetKind === 'audio' && isAudioTrack(track)) ||
          (targetKind === 'video' && isCameraTrack(track)) ||
          (targetKind === 'screen' && isScreenTrack(track));
        if (!match || track.muted === true) continue;
        try {
          await roomService.mutePublishedTrack(room, target.identity, track.sid, true);
          mutedCount++;
        } catch (muteErr) {
          failedCount++;
          console.warn('mute_participant track error:', target.identity, track.sid, muteErr?.message || muteErr);
        }
      }
      if (typeof roomService.sendData === 'function') {
        try {
          const payload = new TextEncoder().encode(JSON.stringify({ type: 'host_mute', target: target.identity, trackKind: targetKind, server: true, ts: Date.now() }));
          await roomService.sendData(room, payload, DataPacket_Kind?.RELIABLE ?? 0, { destinationIdentities: [target.identity] });
        } catch {}
      }
      return res.status(200).json({ ok: true, action: 'mute_participant', identity, trackKind: targetKind, mutedCount, failedCount });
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
      const nextEnabled = Boolean(enabled);
      const meta = await updateMetaField({ waitingRoom: nextEnabled });
      await supabase.from('meetings').update({ waiting_room: nextEnabled }).eq('room_code', baseRoomCode).then(() => {}).catch(() => {});
      if (room !== baseRoomCode) {
        await supabase.from('meetings').update({ waiting_room: nextEnabled }).eq('room_code', room).then(() => {}).catch(() => {});
      }
      return res.status(200).json({ ok: true, action: 'waiting_room', enabled: Boolean(meta.waitingRoom) });
    }


    if (action === 'admit_all') {
      const plist = await roomService.listParticipants(room);
      const deniedList = Array.isArray(roomMeta.screenShareDenied) ? roomMeta.screenShareDenied : [];
      const admittedIds = [];
      for (const target of plist || []) {
        let meta = {};
        try { if (target.metadata) meta = JSON.parse(target.metadata); } catch {}
        if (!meta.waiting || meta.admitted) continue;
        const canShare = !deniedList.includes(String(target.identity));
        const allowedSources = canShare
          ? [TrackSource.CAMERA, TrackSource.MICROPHONE, TrackSource.SCREEN_SHARE, TrackSource.SCREEN_SHARE_AUDIO]
          : [TrackSource.CAMERA, TrackSource.MICROPHONE];
        await roomService.updateParticipant(room, String(target.identity), {
          metadata: JSON.stringify({ ...meta, waiting: false, admitted: true }),
          permission: { canPublish: true, canSubscribe: true, canPublishData: true, canPublishSources: allowedSources },
        });
        admittedIds.push(String(target.identity));
      }
      return res.status(200).json({ ok: true, action: 'admit_all', admitted: admittedIds });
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
