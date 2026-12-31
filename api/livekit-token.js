import crypto from 'crypto';
import { createClient } from '@supabase/supabase-js';
import { AccessToken, RoomServiceClient } from 'livekit-server-sdk';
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

const _pinFailBuckets = new Map(); // fallback key -> { count, resetAt }
function checkPinThrottle(key) {
  const now = Date.now();
  const rec = _pinFailBuckets.get(key);
  if (!rec || rec.resetAt <= now) return { blocked: false };
  if (rec.count >= 5) return { blocked: true, retryAfterSec: Math.ceil((rec.resetAt - now) / 1000) };
  return { blocked: false };
}
function recordPinFailure(key) {
  const now = Date.now();
  if (_pinFailBuckets.size > 5000) _pinFailBuckets.clear();
  const rec = _pinFailBuckets.get(key);
  if (!rec || rec.resetAt <= now) {
    _pinFailBuckets.set(key, { count: 1, resetAt: now + 10 * 60 * 1000 });
  } else {
    rec.count += 1;
  }
}
function clearPinFailure(key) {
  _pinFailBuckets.delete(key);
}

function isSafeRoomSlug(room) {
  return /^[A-Za-z0-9][A-Za-z0-9._-]{0,119}$/.test(String(room || ''));
}

function getPinPepper() {
  return cleanEnv(process.env.PIN_PEPPER || getServerSupabaseKey() || '');
}

function safePinMatch(providedPin, storedHash, roomCode) {
  if (!providedPin || !storedHash) return false;
  try {
    if (storedHash.startsWith('v2:')) {
      const parts = storedHash.split(':');
      if (parts.length !== 3) return false;
      const [, salt, expectedHex] = parts;
      const pepper = getPinPepper();
      const computedHex = crypto.createHmac('sha256', pepper).update(`${salt}:${roomCode}:${providedPin}`).digest('hex');
      const a = Buffer.from(computedHex, 'hex');
      const b = Buffer.from(expectedHex, 'hex');
      return a.length === b.length && crypto.timingSafeEqual(a, b);
    }
    const providedHash = crypto.createHash('sha256').update(providedPin).digest('hex');
    const a = Buffer.from(providedHash, 'hex');
    const b = Buffer.from(storedHash, 'hex');
    return a.length === b.length && crypto.timingSafeEqual(a, b);
  } catch {
    return false;
  }
}

export default async function handler(req, res) {
  res.setHeader('Content-Type', 'application/json');
  res.setHeader('Cache-Control', 'no-store');
  if (req.method === 'OPTIONS') return res.status(200).end();
  if (req.method !== 'GET' && req.method !== 'POST') {
    return res.status(405).json({ error: 'Method not allowed' });
  }

  try {
    const supabaseUrl = cleanEnv(process.env.SUPABASE_URL);
    const keyInfo = resolveServerSupabaseKeyInfo();
    const supabaseServiceKey = keyInfo.key;
    const livekitUrl = cleanEnv(process.env.LIVEKIT_URL);
    const livekitApiKey = cleanEnv(process.env.LIVEKIT_API_KEY);
    const livekitApiSecret = cleanEnv(process.env.LIVEKIT_API_SECRET);

    if (!livekitUrl || !livekitApiKey || !livekitApiSecret) {
      return res.status(500).json({ error: 'Missing LiveKit env vars' });
    }
    if (!supabaseUrl) {
      return res.status(500).json({ error: 'Missing SUPABASE_URL in Vercel.' });
    }
    if (!keyInfo.ok) {
      return res.status(500).json({ error: keyInfo.diag });
    }

    const body = typeof req.body === 'string' ? JSON.parse(req.body) : (req.body || {});
    const query = req.query || {};
    const room = (body.room || query.room || '').toString().trim();
    const isGuest = (body.guest || query.guest || '').toString() === '1';

    if (!isSafeRoomSlug(room)) {
      return res.status(400).json({ error: 'Invalid room code format' });
    }

    const supabase = createServerSupabase(supabaseUrl, supabaseServiceKey);

    let verifiedUser = null;
    let participantName = 'Guest';
    let participantIdentity = '';

    if (isGuest) {
      const guestIp = String(req.headers['x-forwarded-for'] || req.socket?.remoteAddress || '').split(',')[0].trim() || 'unknown';
      const gRl = await checkRateLimit(supabase, `lk-guest:${guestIp}:${room}`, 20, 300);
      if (!gRl.allowed) {
        return res.status(429).json({ error: `Too many guest join attempts. Try again in ${gRl.retryAfterSec}s.` });
      }
      const rawGuestName = (body.participant || body.name || query.participant || query.name || 'Guest').toString().replace(/\((host|co-host|verified)\)/gi, '').replace(/[\r\n\t<>]/g, ' ').trim();
      participantIdentity = `guest-${crypto.randomUUID()}`;
      participantName = `${(rawGuestName || 'Guest').slice(0, 50)} (Guest)`;
    } else {
      const authHeader = req.headers.authorization || req.headers.Authorization || '';
      const bearerToken = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : null;
      if (!bearerToken) return res.status(401).json({ error: 'Missing Authorization token' });

      const { data: { user }, error: authError } = await supabase.auth.getUser(bearerToken);
      if (authError || !user) return res.status(401).json({ error: 'Invalid or expired session token' });

      verifiedUser = user;
      // Always derive identity & display name from verified Supabase user to prevent impersonation
      participantIdentity = user.id;
      const metaName = (user.user_metadata?.full_name || '').toString().trim();
      const emailPrefix = (user.email || 'Member').split('@')[0];
      participantName = (metaName || emailPrefix || 'Member').slice(0, 60);
    }

    const brMatch = /-br-(?:[1-9]|10)$/.exec(room);
    const baseRoomCode = brMatch ? room.slice(0, brMatch.index) : room;
    let { data: meetingRow } = await supabase
      .from('meetings')
      .select('id, room_code, pin_hash, host_id, host_email, waiting_room')
      .eq('room_code', room)
      .maybeSingle();

    if (!meetingRow && baseRoomCode !== room) {
      const { data: parentRow } = await supabase
        .from('meetings')
        .select('id, room_code, pin_hash, host_id, host_email, waiting_room')
        .eq('room_code', baseRoomCode)
        .maybeSingle();
      if (parentRow) meetingRow = parentRow;
    }

    // Claim host ownership when a signed-in user creates a new instant meeting
    if (!meetingRow && verifiedUser) {
      const { data: claimed } = await supabase
        .from('meetings')
        .insert({
          title: room,
          description: '[INSTANT]',
          room_code: room,
          start_time: new Date().toISOString(),
          host_id: verifiedUser.id,
          host_email: (verifiedUser.email || '').toLowerCase(),
          invitees: [],
          waiting_room: Boolean(body.waitingRoom),
          reminder_sent: true,
        })
        .select('id, room_code, pin_hash, host_id, host_email, waiting_room')
        .maybeSingle();
      if (claimed) {
        meetingRow = claimed;
      } else {
        const { data: winner } = await supabase
          .from('meetings')
          .select('id, room_code, pin_hash, host_id, host_email, waiting_room')
          .eq('room_code', room)
          .maybeSingle();
        if (winner) meetingRow = winner;
      }
    }

    const isHost = Boolean(
      verifiedUser &&
      meetingRow &&
      (
        (meetingRow.host_id && meetingRow.host_id === verifiedUser.id) ||
        (!meetingRow.host_id &&
          meetingRow.host_email &&
          meetingRow.host_email.toLowerCase() === (verifiedUser.email || '').toLowerCase())
      )
    );

    // 1. Server-side Meeting PIN check (verified host is exempt; no query-param bypass)
    if (meetingRow?.pin_hash && !isHost) {
      const clientIp = String(req.headers['x-forwarded-for'] || req.socket?.remoteAddress || '').split(',')[0].trim();
      const throttleKey = `${meetingRow.room_code || baseRoomCode}:${verifiedUser?.id || clientIp || 'anon'}`;
      const providedPin = (body.pin || query.pin || '').toString().trim();
      const thr = checkPinThrottle(throttleKey);
      if (thr.blocked) {
        return res.status(429).json({
          error: `Too many incorrect PIN attempts. Try again in ${thr.retryAfterSec}s.`,
          pinRequired: true,
        });
      }
      if (!safePinMatch(providedPin, meetingRow.pin_hash, meetingRow.room_code || baseRoomCode)) {
        if (providedPin) {
          recordPinFailure(throttleKey);
          const dbPinRl = await checkRateLimit(supabase, `pin-fail:${throttleKey}`, 5, 600);
          if (!dbPinRl.allowed) {
            return res.status(429).json({
              error: `Too many incorrect PIN attempts. Try again in ${dbPinRl.retryAfterSec}s.`,
              pinRequired: true,
            });
          }
          await new Promise((r) => setTimeout(r, 350));
        }
        return res.status(403).json({
          error: providedPin ? 'Incorrect meeting PIN' : 'This meeting requires a 4-digit PIN',
          pinRequired: true,
        });
      }
      clearPinFailure(throttleKey);
    }

    // 2. Check LiveKit Room Metadata for Room Lock, Waiting Room, Co-Hosts & Chat Lock
    let inWaitingRoom = false;
    let waitingRoomEnabled = Boolean(meetingRow?.waiting_room);
    let coHosts = [];
    let chatLocked = false;
    let screenShareDenied = [];
    try {
      const httpUrl = livekitUrl.replace(/^wss:\/\//i, 'https://').replace(/^ws:\/\//i, 'http://');
      const roomService = new RoomServiceClient(httpUrl, livekitApiKey, livekitApiSecret);
      const activeRooms = await roomService.listRooms([room]);
      const lkRoom = activeRooms?.[0];
      let meta = {};
      if (lkRoom?.metadata) {
        meta = JSON.parse(lkRoom.metadata);
        coHosts = Array.isArray(meta.coHosts) ? meta.coHosts : [];
        chatLocked = Boolean(meta.chatLocked);
        screenShareDenied = Array.isArray(meta.screenShareDenied) ? meta.screenShareDenied : [];
        if (meta.locked && !isHost && !coHosts.includes(participantIdentity)) {
          return res.status(403).json({ error: 'This meeting room is locked by the host.' });
        }
      }
      waitingRoomEnabled = typeof meta.waitingRoom === 'boolean'
        ? meta.waitingRoom
        : Boolean(meetingRow?.waiting_room);
      if (isHost && waitingRoomEnabled && typeof meta.waitingRoom !== 'boolean') {
        const nextMeta = JSON.stringify({ ...meta, waitingRoom: true, hostId: meetingRow?.host_id || verifiedUser?.id || '' });
        if (lkRoom) {
          await roomService.updateRoomMetadata(room, nextMeta).catch(() => {});
        } else if (typeof roomService.createRoom === 'function') {
          await roomService.createRoom({ name: room, metadata: nextMeta }).catch(() => {});
        }
      }
      if (waitingRoomEnabled && !isHost && !coHosts.includes(participantIdentity)) {
        inWaitingRoom = true;
      }
    } catch (roomCheckErr) {
      console.error('livekit-token listRooms error:', roomCheckErr?.message);
      return res.status(503).json({ error: 'Unable to verify room lock status right now. Please try again.' });
    }
    const isCoHost = !isGuest && coHosts.includes(participantIdentity);

    const at = new AccessToken(livekitApiKey, livekitApiSecret, {
      identity: participantIdentity,
      name: participantName,
      metadata: JSON.stringify({ isHost, isCoHost, isGuest, verified: !isGuest, waiting: inWaitingRoom }),
    });
    at.addGrant({
      roomJoin: true,
      room,
      canPublish: !inWaitingRoom,
      canSubscribe: !inWaitingRoom,
      canPublishData: !inWaitingRoom,
    });
    const token = await at.toJwt();

    return res.status(200).json({
      token,
      url: livekitUrl,
      wsUrl: livekitUrl,
      livekitUrl,
      room,
      participant: participantName,
      participantID: participantIdentity,
      identity: participantIdentity,
      name: participantName,
      isGuest,
      isHost,
      isCoHost,
      verified: !isGuest,
      coHosts,
      chatLocked,
      screenShareDenied,
      waiting: inWaitingRoom,
      waitingRoomEnabled,
    });
  } catch (err) {
    console.error('livekit-token error:', err);
    return res.status(500).json({ error: err?.message || 'Internal server error' });
  }
}
