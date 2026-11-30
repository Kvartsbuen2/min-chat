const http = require('http');
const https = require('https');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const zlib = require('zlib');
const readline = require('readline');
const { WebSocketServer, WebSocket } = require('ws');

const PORT = process.env.PORT || 3000;
const SERVER_VERSION = '3.6.3';
const STATE_EPOCH = 3; // Clean v3 account + password + GIFs epoch
const SERVER_BOOT_ID = crypto.randomBytes(6).toString('hex');
const PUBLIC_WEB_URL = process.env.PUBLIC_WEB_URL || 'https://min-chat-qtl0.onrender.com';
const ADMIN_HANDLE = 'kvartsbuen';

function compareVersions(a, b) {
  const pa = String(a || '0').replace(/^v/i, '').split('.').map((n) => parseInt(n, 10) || 0);
  const pb = String(b || '0').replace(/^v/i, '').split('.').map((n) => parseInt(n, 10) || 0);
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
    const da = pa[i] || 0;
    const db = pb[i] || 0;
    if (da !== db) return da > db ? 1 : -1;
  }
  return 0;
}
const MAX_CHANNEL_HISTORY = 80;
const MAX_DM_HISTORY = 80;
const HISTORY_PAGE_SIZE = 20;  // Discord-style on-demand pagination (20 msgs/page!)
const VAULT_PAGE_SIZE = 40;    // Admin live log pagination (40 lines/page!)
const MAX_VAULT_MEMORY = 6000;
const MAX_CUSTOM_CHANNELS_PER_USER = 5;
const MAX_FILE_BYTES = 6 * 1024 * 1024; // Default 6 MB live relay only (admin configurable 1–50 MB!)
const MAX_GIF_FAVORITES = 100;
const DEFAULT_CHANNELS = ['#general-1', '#general-2'];
const ALLOWED_REACTIONS = new Set([
  '👍', '👎', '❤️', '🧡', '💛', '💚', '💙', '💜',
  '🖤', '🤍', '💔', '💖', '😂', '🤣', '😭', '😅',
  '😊', '😍', '🥰', '😎', '🥳', '🤯', '😱', '😮',
  '😢', '😴', '🤔', '🤨', '😏', '🙄', '😬', '🤓',
  '🫠', '🫣', '😈', '😇', '🤡', '👻', '💀', '☠️',
  '👽', '🤖', '💩', '🔥', '✨', '⚡', '💥', '💯',
  '🎉', '🎊', '🏆', '👑', '💎', '👀', '🫡', '🤝',
  '🙏', '👏', '🙌', '💪', '🫶', '✌️', '🤞', '👌',
  '🤙', '🤌', '🧠', '🍿', '🍕', '☕', '🎮', '🎵',
  '🐶', '🐱', '🐸', '🗿', '✅', '❌', '❓', '❗'
]);
const RESERVED_HANDLES = new Set(['system', 'server', 'melding', 'varsel', 'admin', 'moderator']);

// RSA-2048 Public Key (kept strictly as emergency Admin password recovery for @kvartsbuen!)
const DEFAULT_ADMIN_PUBKEY_XML = '<RSAKeyValue><Modulus>uCZ/7WUZF48t94dqjt4OwPJBuJRoauq2QnoO5PnayAP3nk6duqdw2jTZqNW644NucJZtTIyreh/9PXvTKOx3KoPOLFcSnyXOKEN8rtaoWZRlOCyTwxCFj6tGAZXukBj/4NkMQLUcX7xTnI9cJBNdJYIXtfmTF1m0+q9oao1/LIa4GeC7OJ3M/n+nWuviC2J3HdpETYuK/IJrmBMg0g74syTBkVhl8sHY5ePNrFzBAvcJRlQo5Izej5aynHdJPgX9t0HgLBWkw5n7GEQt/ceA93ftaWm5RcXefHpQZWJ3tOKH7sHGD3HKPoWJuuL+9VNOr0n4LEtqKIGvsmLpz/V9XQ==</Modulus><Exponent>AQAB</Exponent></RSAKeyValue>';
const ADMIN_PUBKEY_XML = (process.env.ADMIN_PUBKEY_XML || DEFAULT_ADMIN_PUBKEY_XML).trim();

const DATA_DIR = process.env.DATA_DIR || __dirname;
const STATE_FILE = path.join(DATA_DIR, 'chat_relay_state.json');
const VAULT_FILE = path.join(DATA_DIR, 'chat_relay_vault.jsonl');

function canonicalizeRsaXml(xml) {
  if (typeof xml !== 'string') return null;
  const mod = xml.match(/<Modulus>\s*([^<\s]+)\s*<\/Modulus>/)?.[1];
  const exp = xml.match(/<Exponent>\s*([^<\s]+)\s*<\/Exponent>/)?.[1];
  if (!mod || !exp) return null;
  return `<RSAKeyValue><Modulus>${mod}</Modulus><Exponent>${exp}</Exponent></RSAKeyValue>`;
}

function rsaPublicKeyFromXml(xml) {
  const canon = canonicalizeRsaXml(xml);
  if (!canon) return null;
  const mod = canon.match(/<Modulus>([^<]+)<\/Modulus>/)[1];
  const exp = canon.match(/<Exponent>([^<]+)<\/Exponent>/)[1];
  return {
    canon,
    keyObj: crypto.createPublicKey({
      key: {
        kty: 'RSA',
        n: Buffer.from(mod, 'base64').toString('base64url'),
        e: Buffer.from(exp, 'base64').toString('base64url')
      },
      format: 'jwk'
    })
  };
}

function verifyRsaSha256(xml, textData, sigBase64) {
  try {
    const parsed = rsaPublicKeyFromXml(xml);
    if (!parsed || typeof sigBase64 !== 'string') return null;
    const sigBuf = Buffer.from(sigBase64, 'base64');
    const ok = crypto.verify('sha256', Buffer.from(textData, 'utf8'), parsed.keyObj, sigBuf);
    if (!ok) return null;
    const hashHex = crypto.createHash('sha256').update(parsed.canon, 'utf8').digest('hex').toUpperCase();
    return {
      deviceId: hashHex.slice(0, 16),
      fingerprint: `${hashHex.slice(0, 4)}-${hashHex.slice(4, 8)}`
    };
  } catch {
    return null;
  }
}

function hashPassword(password, salt) {
  const s = salt || crypto.randomBytes(16).toString('hex');
  const hash = crypto.scryptSync(String(password), s, 64).toString('hex');
  return { salt: s, hash };
}

function verifyPassword(password, salt, expectedHash) {
  try {
    if (!password || !salt || !expectedHash) return false;
    const actual = crypto.scryptSync(String(password), String(salt), 64);
    const expected = Buffer.from(String(expectedHash), 'hex');
    if (actual.length !== expected.length) return false;
    return crypto.timingSafeEqual(actual, expected);
  } catch {
    return false;
  }
}

function formatIsoNow() {
  const d = new Date();
  const pad = (n) => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
}

function formatShortTime() {
  return formatIsoNow().slice(11, 16);
}

// v3.4.3: Canonical server master timestamp (Unix ms) so clients always render local time.
function msgUnixMs(m) {
  if (!m) return 0;
  const n = Number(m.unixMs);
  if (Number.isFinite(n) && n > 0) return Math.floor(n);
  if (m.isoTime) {
    const raw = String(m.isoTime).trim();
    const iso = raw.includes('T') ? raw : (raw.replace(' ', 'T') + 'Z');
    const parsed = Date.parse(iso);
    if (Number.isFinite(parsed) && parsed > 0) return parsed;
  }
  return 0;
}

function deviceTagFor(deviceId) {
  const clean = String(deviceId || '').toUpperCase().replace(/[^A-F0-9]/g, '');
  return clean ? '#' + clean.slice(0, 4) : '';
}

// v3.4.1: Per-IP registration throttle (in-memory; resets on restart).
const REGISTER_WINDOW_MS = 60 * 60 * 1000;
const REGISTER_MAX_PER_WINDOW = 20;
const registerHitsByIp = new Map();
function getRequestIp(req) {
  const forwarded = req.headers['x-forwarded-for'];
  const rawIp = (typeof forwarded === 'string' ? forwarded.split(',')[0].trim() : (req.socket && req.socket.remoteAddress)) || 'ukjent';
  return rawIp.replace(/^::ffff:/, '');
}
setInterval(() => {
  const now = Date.now();
  for (const [ip, hits] of registerHitsByIp) {
    if (!hits.some(t => now - t < REGISTER_WINDOW_MS)) registerHitsByIp.delete(ip);
  }
}, 10 * 60 * 1000).unref();

function sanitizeHandle(raw, allowAdminHandle = false) {
  if (typeof raw !== 'string') return '';
  const cleaned = raw.trim().replace(/^@+/, '').toLowerCase().replace(/[^a-z0-9æøå._-]/g, '').slice(0, 20);
  if (cleaned.length < 3) return '';
  if (/^[._-]|[._-]$|\.\./.test(cleaned)) return '';
  if (!/[a-z0-9æøå]/.test(cleaned)) return '';
  if (RESERVED_HANDLES.has(cleaned)) return '';
  if (!allowAdminHandle && cleaned === ADMIN_HANDLE) return '';
  return cleaned;
}

function validateDisplayName(deviceId, raw, isAdmin = false) {
  const stripped = String(raw || '').replace(/@/g, '').replace(/\s+/g, ' ').trim().slice(0, 24);
  if (!stripped) return { ok: false, error: 'Visningsnavnet kan ikke være tomt.' };
  const norm = stripped.toLowerCase().replace(/[^a-z0-9æøå._-]/g, '');
  if (RESERVED_HANDLES.has(norm)) {
    return { ok: false, error: 'Dette visningsnavnet er reservert.' };
  }
  if (!isAdmin && norm === ADMIN_HANDLE) {
    return { ok: false, error: `Du kan ikke bruke «${stripped}» fordi @${ADMIN_HANDLE} tilhører en annen person.` };
  }
  const handleOwner = state.handleOwners[norm];
  if (handleOwner && handleOwner !== deviceId) {
    return {
      ok: false,
      error: `Visningsnavnet «${stripped}» er allerede @brukernavnet til en annen konto (@${norm}). Velg et annet visningsnavn — eller logg inn hvis @${norm} er din konto.`
    };
  }
  return { ok: true, name: stripped };
}

function sanitizeChannelSlug(raw) {
  let s = String(raw || '').trim().toLowerCase();
  s = s.replace(/^#+/, '').replace(/\s+/g, '-').replace(/[^a-z0-9æøå_-]/g, '').slice(0, 22);
  if (!s) return '';
  return '#' + s;
}

function sanitizeGifObj(gifObj) {
  if (!gifObj || typeof gifObj !== 'object') return null;
  const rawUrl = String(gifObj.url || '').trim().slice(0, 500);
  if (!/^https:\/\/[^\s"'<>]+$/i.test(rawUrl)) return null;
  let parsedUrl;
  try { parsedUrl = new URL(rawUrl); } catch { return null; }
  const host = parsedUrl.hostname.toLowerCase();
  const isKnownGifHost = /(^|\.)(tenor\.com|giphy\.com|klipy\.com|imgur\.com|discordapp\.net|discordapp\.com|wikimedia\.org|redd\.it|ifunny\.co|getfn\.io|imgflip\.com)$/i.test(host);
  const isGifPath = /\.(gif|webp|mp4|webm)(\?.*)?$/i.test(parsedUrl.pathname);
  if (!isKnownGifHost && !isGifPath) return null;
  const rawPreview = String(gifObj.preview || rawUrl).trim().slice(0, 500);
  const preview = /^https:\/\/[^\s"'<>]+$/i.test(rawPreview) ? rawPreview : rawUrl;
  const title = String(gifObj.title || 'GIF').trim().slice(0, 80) || 'GIF';
  const id = String(gifObj.id || crypto.createHash('sha1').update(rawUrl).digest('hex').slice(0, 12)).slice(0, 48);
  return { id, url: rawUrl, preview, title };
}

function resolveAuthoritativeReply(replyObj, historyList) {
  if (!replyObj || typeof replyObj !== 'object') return null;
  const msgId = String(replyObj.msgId || '').trim().slice(0, 64);
  if (!msgId) return null;
  if (Array.isArray(historyList)) {
    const orig = historyList.find((m) => m.msgId === msgId);
    if (orig) {
      const origDev = orig.deviceId || orig.fromDeviceId || '';
      const fallbackText = orig.gif ? '[GIF]' : (orig.file ? `[Fil: ${orig.file.name}]` : '');
      return {
        msgId: orig.msgId,
        deviceId: origDev,
        user: orig.user || 'Bruker',
        handle: orig.handle || getHandleFor(origDev),
        deviceTag: deviceTagFor(origDev),
        color: orig.color || '#dbdee1',
        text: String(orig.text || fallbackText).trim().slice(0, 140)
      };
    }
  }
  return null;
}

function getMaxFileSizeMb() {
  const n = Number(state && state.settings && state.settings.maxFileSizeMb);
  if (Number.isFinite(n) && n >= 1 && n <= 50) return Math.round(n);
  return 6;
}
function getMaxFileBytes() {
  return getMaxFileSizeMb() * 1024 * 1024;
}

// Validates live file/image/video/audio attachment for transit ONLY
function sanitizeLiveAttachment(fileObj) {
  if (!fileObj || typeof fileObj !== 'object') return null;
  const maxBytes = getMaxFileBytes();
  const maxB64Len = Math.ceil(maxBytes * 1.45) + 4096;
  const data = typeof fileObj.data === 'string' ? fileObj.data : '';
  if (!data || data.length > maxB64Len) return null;
  const name = String(fileObj.name || 'fil').replace(/[<>:"/\\|?*\x00-\x1F]/g, '_').slice(0, 80) || 'fil';
  const size = typeof fileObj.size === 'number' && fileObj.size >= 0
    ? Math.min(maxBytes, Math.round(fileObj.size))
    : Math.round((data.length * 3) / 4);
  const mime = typeof fileObj.mime === 'string' ? fileObj.mime.slice(0, 64).toLowerCase() : '';
  const isImage = !!fileObj.isImage || mime.startsWith('image/') || /\.(png|jpe?g|gif|bmp|webp)$/i.test(name);
  const isAudio = !isImage && (!!fileObj.isAudio || mime.startsWith('audio/') || /\.(mp3|wav|ogg|m4a|flac|aac|opus)$/i.test(name));
  const isVideo = !isImage && !isAudio && (!!fileObj.isVideo || mime.startsWith('video/') || /\.(mp4|webm|mov|m4v)$/i.test(name));
  const hash = crypto.createHash('sha1').update(data).digest('hex').slice(0, 16);
  return { name, size, isImage, isVideo, isAudio, mime, hash, data };
}

// Strips binary data so server/DB NEVER stores images/videos/audio — ONLY lightweight reference!
function stripFileData(fileObj) {
  if (!fileObj) return null;
  const out = {
    name: fileObj.name,
    size: fileObj.size,
    isImage: !!fileObj.isImage,
    isVideo: !!fileObj.isVideo,
    isAudio: !!fileObj.isAudio
  };
  if (fileObj.mime) out.mime = String(fileObj.mime).slice(0, 64);
  if (fileObj.hash) out.hash = String(fileObj.hash).slice(0, 24);
  return out;
}

// v3.6.0: Server-side 256 MB RAM Media Ring-Buffer (NEVER persisted to DB/JSON/Vault!)
// Stores raw binary Buffers keyed by sha1 hash so offline users can fetch recent media into their own local PC cache.
const MEDIA_RAM_LIMIT_BYTES = Math.max(16, Number(process.env.MEDIA_RAM_LIMIT_MB) || 256) * 1024 * 1024;
const ramMediaCache = new Map(); // hash -> { buf, mime, name, size, storedAt, scopes: Set<string>, maxUnixMs: number }
let ramMediaBytes = 0;

function storeMediaInRam(liveFile, scopeKey, unixMs) {
  if (!liveFile || !liveFile.data || !liveFile.hash) return;
  let buf;
  try {
    buf = Buffer.from(liveFile.data, 'base64');
  } catch { return; }
  if (!buf || !buf.length || buf.length > MEDIA_RAM_LIMIT_BYTES) return;
  const hash = String(liveFile.hash);
  const ts = Number(unixMs) || Date.now();
  const existing = ramMediaCache.get(hash);
  if (existing) {
    ramMediaCache.delete(hash);
    if (scopeKey) existing.scopes.add(scopeKey);
    if (ts > existing.maxUnixMs) existing.maxUnixMs = ts;
    existing.storedAt = Date.now();
    ramMediaCache.set(hash, existing);
    return;
  }
  while (ramMediaBytes + buf.length > MEDIA_RAM_LIMIT_BYTES && ramMediaCache.size > 0) {
    const oldestKey = ramMediaCache.keys().next().value;
    const oldestVal = ramMediaCache.get(oldestKey);
    ramMediaCache.delete(oldestKey);
    if (oldestVal && oldestVal.buf) ramMediaBytes = Math.max(0, ramMediaBytes - oldestVal.buf.length);
  }
  const scopes = new Set();
  if (scopeKey) scopes.add(scopeKey);
  ramMediaCache.set(hash, {
    buf,
    mime: String(liveFile.mime || 'application/octet-stream').slice(0, 64),
    name: String(liveFile.name || 'fil').slice(0, 80),
    size: buf.length,
    storedAt: Date.now(),
    scopes,
    maxUnixMs: ts
  });
  ramMediaBytes += buf.length;
}

function clearRamMediaCache() {
  ramMediaCache.clear();
  ramMediaBytes = 0;
}

function canAccountAccessRamMedia(acc, entry) {
  if (!acc || !entry) return false;
  if (acc.handle === ADMIN_HANDLE) return true;
  const myId = acc.accountId;
  if (state.bannedDevices[myId]) return false;
  const firstJoined = Number(acc.firstJoinedMs) || 0;
  for (const sc of entry.scopes) {
    if (sc.startsWith('dm:')) {
      const rk = sc.slice(3);
      const parts = rk.split('|');
      if (parts.includes(myId) && entry.maxUnixMs >= firstJoined) return true;
    } else if (sc.startsWith('#')) {
      const canSeeCh = canAccessChannel({ status: 'approved', deviceId: myId, role: acc.role || 'verified', isAdminAccount: false }, sc);
      if (!canSeeCh) continue;
      let cutoff = firstJoined;
      const custom = state.customChannels[sc];
      if (custom && custom.memberJoinedMs && typeof custom.memberJoinedMs[myId] === 'number') {
        cutoff = Math.max(cutoff, custom.memberJoinedMs[myId]);
      }
      if (entry.maxUnixMs >= cutoff) return true;
    }
  }
  return false;
}

// v3.6.0: Hardware / PC Identifier sanitizer & multi-account detector (LOG-ONLY, zero blocking!)
function sanitizeHwInfo(raw, req) {
  const ip = req ? getRequestIp(req) : '';
  const ua = req ? describeUserAgent(req.headers['user-agent'] || '') : '';
  const obj = (raw && typeof raw === 'object') ? raw : {};
  const cleanStr = (v, max) => String(v || '').replace(/[\r\n\t\x00-\x1F]/g, ' ').trim().slice(0, max);
  const hwHash = cleanStr(obj.hwHash, 32).toLowerCase().replace(/[^a-f0-9]/g, '');
  const installId = cleanStr(obj.installId, 48).replace(/[^a-zA-Z0-9_-]/g, '');
  const gpu = cleanStr(obj.gpu, 100);
  const cores = Math.max(0, Math.min(256, Number(obj.cores) || 0));
  const ramGb = Math.max(0, Math.min(1024, Number(obj.ramGb) || 0));
  const screen = cleanStr(obj.screen, 32);
  const platform = cleanStr(obj.platform, 48);
  const tz = cleanStr(obj.tz, 48);
  let summary = cleanStr(obj.summary, 140);
  if (!summary) {
    const bits = [ua || platform, cores ? `${cores} kjerner` : '', ramGb ? `${ramGb} GB RAM` : '', screen, gpu].filter(Boolean);
    summary = bits.join(' · ').slice(0, 140) || 'Ukjent enhet';
  }
  return {
    hwHash,
    installId,
    gpu,
    cores,
    ramGb,
    screen,
    platform,
    tz,
    ua,
    ip,
    summary,
    at: formatIsoNow()
  };
}

function recordAccountDevice(acc, hwInfo, isCreation = false) {
  if (!acc || !hwInfo) return;
  if (isCreation && !acc.createdDevice) {
    acc.createdDevice = hwInfo;
  }
  if (!Array.isArray(acc.seenDevices)) acc.seenDevices = [];
  const key = `${hwInfo.installId}|${hwInfo.hwHash}`;
  if (key !== '|') {
    const idx = acc.seenDevices.findIndex((d) => d && `${d.installId || ''}|${d.hwHash || ''}` === key);
    if (idx >= 0) {
      acc.seenDevices[idx] = { ...acc.seenDevices[idx], ...hwInfo, at: formatIsoNow() };
    } else {
      acc.seenDevices.unshift(hwInfo);
      if (acc.seenDevices.length > 10) acc.seenDevices.pop();
    }
  }
}

function checkAndLogMultiAccount(newAcc, hwInfo) {
  if (!newAcc || !hwInfo) return;
  const pcMatches = [];
  const hwMatches = [];
  for (const [otherId, other] of Object.entries(state.accounts)) {
    if (!other || otherId === newAcc.accountId) continue;
    const devs = [];
    if (other.createdDevice) devs.push(other.createdDevice);
    if (Array.isArray(other.seenDevices)) devs.push(...other.seenDevices);
    const samePc = !!(hwInfo.installId && devs.some((d) => d && d.installId === hwInfo.installId));
    const sameHw = !!(hwInfo.hwHash && devs.some((d) => d && d.hwHash === hwInfo.hwHash));
    if (samePc) pcMatches.push('@' + other.handle);
    else if (sameHw) hwMatches.push('@' + other.handle);
  }
  if (!pcMatches.length && !hwMatches.length) return;
  if (!Array.isArray(state.multiAccountLogs)) state.multiAccountLogs = [];
  const entry = {
    at: formatIsoNow(),
    unixMs: Date.now(),
    accountId: newAcc.accountId,
    handle: newAcc.handle,
    user: newAcc.displayName,
    pcMatches,
    hwMatches,
    installId: hwInfo.installId || '',
    hwHash: hwInfo.hwHash || '',
    summary: hwInfo.summary || '',
    ip: hwInfo.ip || ''
  };
  state.multiAccountLogs.unshift(entry);
  if (state.multiAccountLogs.length > 150) state.multiAccountLogs.pop();
  const matchDesc = [
    pcMatches.length ? `samme PC-ID som ${pcMatches.join(', ')}` : '',
    hwMatches.length ? `samme maskinvare som ${hwMatches.join(', ')}` : ''
  ].filter(Boolean).join(' + ');
  appendVaultRecord({
    seq: nextSeq++,
    type: 'system',
    channel: '#admin-audit',
    user: 'MULTI-KONTO',
    handle: newAcc.handle,
    deviceId: newAcc.accountId,
    ip: hwInfo.ip || '',
    host: hwInfo.summary || '',
    text: `[Multi-konto logget] @${newAcc.handle} opprettet med ${matchDesc} (${hwInfo.summary || 'ukjent enhet'})`,
    time: formatShortTime(),
    isoTime: formatIsoNow(),
    unixMs: Date.now()
  });
}

function computeMultiAccountReport() {
  const byPc = new Map();
  const byHw = new Map();
  const byIp = new Map();
  const linkedByAcc = new Map();

  for (const [accId, acc] of Object.entries(state.accounts)) {
    if (!acc || !acc.handle) continue;
    const devs = [];
    if (acc.createdDevice) devs.push(acc.createdDevice);
    if (Array.isArray(acc.seenDevices)) devs.push(...acc.seenDevices);
    const kn = state.knownDevices[accId];
    const pcSet = new Set();
    const hwSet = new Set();
    const ipSet = new Set();
    for (const d of devs) {
      if (!d) continue;
      if (d.installId) pcSet.add(d.installId);
      if (d.hwHash) hwSet.add(d.hwHash);
      if (d.ip && d.ip !== 'ukjent') ipSet.add(d.ip);
    }
    if (kn && kn.ip && kn.ip !== 'ukjent') ipSet.add(kn.ip);
    const info = { accountId: accId, handle: acc.handle, user: acc.displayName || acc.handle, summary: (acc.createdDevice && acc.createdDevice.summary) || (devs[0] && devs[0].summary) || '' };
    for (const pc of pcSet) {
      if (!byPc.has(pc)) byPc.set(pc, []);
      byPc.get(pc).push(info);
    }
    for (const hw of hwSet) {
      if (!byHw.has(hw)) byHw.set(hw, []);
      byHw.get(hw).push(info);
    }
    for (const ip of ipSet) {
      if (!byIp.has(ip)) byIp.set(ip, []);
      byIp.get(ip).push(info);
    }
  }

  const groups = [];
  for (const [id, members] of byPc.entries()) {
    if (members.length < 2) continue;
    groups.push({ matchType: 'pc_id', id: id.slice(0, 14), summary: members[0].summary || '', accounts: members });
    for (const a of members) {
      if (!linkedByAcc.has(a.accountId)) linkedByAcc.set(a.accountId, new Set());
      for (const b of members) if (b.accountId !== a.accountId) linkedByAcc.get(a.accountId).add('@' + b.handle);
    }
  }
  for (const [id, members] of byHw.entries()) {
    if (members.length < 2) continue;
    groups.push({ matchType: 'hardware', id: id.slice(0, 12), summary: members[0].summary || '', accounts: members });
    for (const a of members) {
      if (!linkedByAcc.has(a.accountId)) linkedByAcc.set(a.accountId, new Set());
      for (const b of members) if (b.accountId !== a.accountId) linkedByAcc.get(a.accountId).add('@' + b.handle);
    }
  }
  for (const [ip, members] of byIp.entries()) {
    if (members.length < 2) continue;
    groups.push({ matchType: 'ip', id: ip, summary: 'Delt nettverk (f.eks. skole/Wi-Fi)', accounts: members });
  }
  return { groups, linkedByAcc };
}

function sanitizeAvatarDataUrl(raw) {
  if (raw === '' || raw === null) return '';
  if (typeof raw !== 'string') return null;
  const s = raw.trim();
  if (!s) return '';
  if (s.length > 28 * 1024) return null; // Client downscales to 128x128 WebP/JPEG (~4-12 KB)
  if (!/^data:image\/(webp|jpeg|png);base64,[A-Za-z0-9+/=]+$/.test(s)) return null;
  return s;
}

const RANDOM_USER_COLORS = [
  '#FF6B6B', '#FF8E53', '#FFA726', '#FFD54F', '#AED581', '#4DB6AC',
  '#26C6DA', '#42A5F5', '#5C6BC0', '#7E57C2', '#AB47BC', '#EC407A',
  '#F06292', '#2ECC71', '#1ABC9C', '#E67E22', '#E74C3C', '#9B59B6',
  '#3498DB', '#00B894', '#FD79A8', '#6C5CE7', '#00CEC9', '#FDCB6E'
];
function randomUserColor() {
  return RANDOM_USER_COLORS[crypto.randomInt(0, RANDOM_USER_COLORS.length)];
}

function dmRoomKey(devA, devB) {
  return [String(devA || ''), String(devB || '')].sort().join('|');
}

function sanitizePoll(raw) {
  if (!raw || typeof raw !== 'object') return null;
  const question = String(raw.question || '').trim().slice(0, 160);
  if (!question) return null;
  const rawOpts = Array.isArray(raw.options) ? raw.options : [];
  const options = [];
  for (const o of rawOpts) {
    const txt = typeof o === 'string' ? o.trim() : (o && typeof o.text === 'string' ? o.text.trim() : '');
    if (txt) options.push({ text: txt.slice(0, 80), votes: [] });
    if (options.length >= 6) break;
  }
  if (options.length < 2) return null;
  return { question, options };
}

const state = {
  epoch: STATE_EPOCH,
  settings: {
    heartbeatEnabled: true,
    heartbeatSec: 30,
    accessMode: 'open', // open | approval | invite | trusted_only
    secretTrustedOnly: false,
    webOnlyMode: true,
    gifApiKey: '', // Optional KLIPY API key (Tenor web search works automatically without any key!)
    maxMsgsPerChannel: 0, // 0 = unlimited; >0 trims each channel/DM to latest N messages
    retentionDays: 0,     // 0 = never auto-delete; >0 deletes messages older than N days
    maxFileSizeMb: 6,     // Admin-configurable global max live attachment size (1–50 MB)
    adminAppearOffline: false // v3.5.0: Stealth invisible mode for admin (NEVER exposed to non-admins)
  },
  updater: {
    latestVersion: SERVER_VERSION,
    minVersion: '3.0.0',
    notes: 'Chat v3.0: Brukernavn + passord med Chrome-lagring, forblir innlogget, Tenor GIFs med søk og favoritter, og 80 reaksjons-emojier!',
    downloadUrl: PUBLIC_WEB_URL,
    driveUrl: PUBLIC_WEB_URL,
    forceModal: false
  },
  announcement: null,
  cooldowns: {
    global: 0,
    channels: {}
  },
  pins: {},           // scopeKey (#channel or dm:<rk>) -> [msgId, ...] (max 25)
  accounts: {},       // accountId -> { accountId, handle, displayName, color, role, passwordSalt, passwordHash, createdAt, firstJoinedMs, lastSeenIso, gifFavorites }
  sessions: {},       // sessionToken -> { accountId, createdAt, lastUsedIso }
  handles: {},        // accountId -> lockedHandle
  handleOwners: {},   // lockedHandle -> accountId
  trustedDevices: {},
  verifiedDevices: {},
  bannedDevices: {},
  mutedDevices: {},
  heartbeatOffDevices: {},
  knownDevices: {},
  invites: {},
  friends: {},
  friendRequests: {},
  chatClearEpoch: 0, // v3.6.0: Incremented when admin wipes all chats so offline clients clear stale local cache
  multiAccountLogs: [], // v3.6.0: Log-only record of multi-account PC/hardware matches for Admin
  publicChannels: [...DEFAULT_CHANNELS], // v3.5.0: Admin-managed official public channels (#general-1 always kept)
  customChannels: {}
};

function getPublicChannels() {
  const raw = Array.isArray(state.publicChannels) ? state.publicChannels : DEFAULT_CHANNELS;
  const out = ['#general-1'];
  for (const ch of raw) {
    const slug = sanitizeChannelSlug(ch);
    if (slug && !out.includes(slug)) out.push(slug);
  }
  return out;
}

function isAdminInvisible() {
  return !!(state.settings && state.settings.adminAppearOffline);
}

function describeUserAgent(uaRaw) {
  const ua = String(uaRaw || '');
  if (!ua) return 'Ukjent enhet';
  let os = 'Ukjent OS';
  if (/Windows NT 10/i.test(ua)) os = 'Windows 10/11';
  else if (/Windows/i.test(ua)) os = 'Windows';
  else if (/CrOS/i.test(ua)) os = 'Chromebook';
  else if (/iPhone/i.test(ua)) os = 'iPhone';
  else if (/iPad/i.test(ua)) os = 'iPad';
  else if (/Android/i.test(ua)) os = 'Android';
  else if (/Mac OS X|Macintosh/i.test(ua)) os = 'macOS';
  else if (/Linux/i.test(ua)) os = 'Linux';

  let br = 'Nettleser';
  if (/Edg\//i.test(ua)) br = 'Edge';
  else if (/OPR\/|Opera/i.test(ua)) br = 'Opera';
  else if (/Firefox\//i.test(ua)) br = 'Firefox';
  else if (/Chrome\//i.test(ua)) br = 'Chrome';
  else if (/Safari\//i.test(ua)) br = 'Safari';
  return `${os} · ${br}`;
}

const channelHistory = new Map();
const dmHistory = new Map();
const lastMsgByDeviceChannel = new Map();
const vault = [];
const recoverChallenges = new Map(); // nonce -> expiresAtMs
const gifSearchCache = new Map();    // key -> { expiresAt, payload }
const gifResolveCache = new Map();   // url -> { expiresAt, payload }
let nextSeq = 1;
let nextConnNum = 1;

// =============================================================================
// Permanent Cloud Storage (Upstash Redis REST — 100% Free, Zero Data Loss on Render!)
// Architecture: User -> Server RAM -> Users (instant live relay).
// Cloud DB is strictly separated into 3 clearly marked keys:
//   - minchat:v3:users  -> Accounts (scrypt-hashed passwords ONLY!), sessions, handles, friends, bans/mutes
//   - minchat:v3:config -> Settings, cooldowns, customChannels, invites, announcements, metrics
//   - minchat:v3:chats  -> Chat & DM messages, links, lightweight image hash references (0 B image bytes!)
// Free tier limits: 250 MB storage, 10 GB/month bandwidth.
// =============================================================================
const UPSTASH_URL = (process.env.UPSTASH_REDIS_REST_URL || process.env.KV_REST_API_URL || '').trim().replace(/\/+$/, '');
const UPSTASH_TOKEN = (process.env.UPSTASH_REDIS_REST_TOKEN || process.env.KV_REST_API_TOKEN || '').trim();
const CLOUD_USERS_KEY = 'minchat:v3:users';
const CLOUD_CONFIG_KEY = 'minchat:v3:config';
const CLOUD_CHATS_KEY = 'minchat:v3:chats';
const LEGACY_CLOUD_STATE_KEY = 'minchat:v3:state';
const LEGACY_CLOUD_HISTORY_KEY = 'minchat:v3:history';
const CLOUD_LIMIT_STORAGE_BYTES = 250 * 1024 * 1024;           // 250 MB
const CLOUD_LIMIT_MONTHLY_BW_BYTES = 10 * 1024 * 1024 * 1024;  // 10 GB / month
const CLOUD_SAVE_DEBOUNCE_MS = 10000;                          // 10s batching for minimal bandwidth!

function currentMonthKey() {
  const d = new Date();
  return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}`;
}

function ensureCloudMetrics() {
  const mk = currentMonthKey();
  const prev = (state.cloudMetrics && typeof state.cloudMetrics === 'object') ? state.cloudMetrics : {};
  if (!state.cloudMetrics || typeof state.cloudMetrics !== 'object' || state.cloudMetrics.monthKey !== mk) {
    state.cloudMetrics = {
      monthKey: mk,
      monthBytesSent: 0,
      monthBytesRecv: 0,
      monthCommands: 0,
      monthSyncs: 0,
      allTimeBytesSent: Number(prev.allTimeBytesSent) || Number(prev.monthBytesSent) || 0,
      allTimeBytesRecv: Number(prev.allTimeBytesRecv) || Number(prev.monthBytesRecv) || 0,
      allTimeCommands: Number(prev.allTimeCommands) || Number(prev.monthCommands) || 0,
      allTimeWsBytesOut: Number(prev.allTimeWsBytesOut) || 0,
      allTimeWsBytesIn: Number(prev.allTimeWsBytesIn) || 0,
      lastUsersBytes: Number(prev.lastUsersBytes) || 0,
      lastConfigBytes: Number(prev.lastConfigBytes) || 0,
      lastChatsBytes: Number(prev.lastChatsBytes) || Number(prev.lastHistoryBytes) || 0,
      lastRawUsersBytes: Number(prev.lastRawUsersBytes) || 0,
      lastRawConfigBytes: Number(prev.lastRawConfigBytes) || 0,
      lastRawChatsBytes: Number(prev.lastRawChatsBytes) || Number(prev.lastRawHistoryBytes) || 0
    };
  } else {
    if (typeof state.cloudMetrics.allTimeBytesSent !== 'number') state.cloudMetrics.allTimeBytesSent = Number(prev.monthBytesSent) || 0;
    if (typeof state.cloudMetrics.allTimeBytesRecv !== 'number') state.cloudMetrics.allTimeBytesRecv = Number(prev.monthBytesRecv) || 0;
    if (typeof state.cloudMetrics.allTimeCommands !== 'number') state.cloudMetrics.allTimeCommands = Number(prev.monthCommands) || 0;
    if (typeof state.cloudMetrics.allTimeWsBytesOut !== 'number') state.cloudMetrics.allTimeWsBytesOut = 0;
    if (typeof state.cloudMetrics.allTimeWsBytesIn !== 'number') state.cloudMetrics.allTimeWsBytesIn = 0;
    if (typeof state.cloudMetrics.lastUsersBytes !== 'number') state.cloudMetrics.lastUsersBytes = 0;
    if (typeof state.cloudMetrics.lastConfigBytes !== 'number') state.cloudMetrics.lastConfigBytes = 0;
    if (typeof state.cloudMetrics.lastChatsBytes !== 'number') state.cloudMetrics.lastChatsBytes = Number(prev.lastHistoryBytes) || 0;
  }
  return state.cloudMetrics;
}

const cloudStorage = {
  enabled: !!(UPSTASH_URL && UPSTASH_TOKEN),
  connected: false,
  provider: 'upstash-redis',
  lastLoadedIso: '',
  lastSavedIso: '',
  lastError: ''
};
let cloudSaveTimer = null;
let cloudSaveInFlight = null;
let cloudStateDirty = false;
let cloudHistoryDirty = false;
let cloudBootReady = false;

function encodeCloudPayload(obj) {
  const rawStr = JSON.stringify(obj);
  const rawBytes = Buffer.byteLength(rawStr, 'utf8');
  const gz = zlib.gzipSync(Buffer.from(rawStr, 'utf8'), { level: 6 });
  const encoded = 'gz:' + gz.toString('base64');
  return { encoded, storedBytes: Buffer.byteLength(encoded, 'utf8'), rawBytes };
}

function decodeCloudPayload(str) {
  if (typeof str !== 'string' || !str) return null;
  if (str.startsWith('gz:')) {
    const buf = zlib.gunzipSync(Buffer.from(str.slice(3), 'base64'));
    return JSON.parse(buf.toString('utf8'));
  }
  return JSON.parse(str);
}

function upstashPost(endpointPath, bodyObj, cmdCount = 1) {
  return new Promise((resolve, reject) => {
    if (!UPSTASH_URL || !UPSTASH_TOKEN) return reject(new Error('Upstash not configured'));
    let parsed;
    try { parsed = new URL(UPSTASH_URL + endpointPath); } catch (e) { return reject(e); }
    const data = JSON.stringify(bodyObj);
    const reqBytes = Buffer.byteLength(data, 'utf8');
    const mod = parsed.protocol === 'http:' ? http : https;
    const req = mod.request({
      hostname: parsed.hostname,
      port: parsed.port || (parsed.protocol === 'http:' ? 80 : 443),
      path: parsed.pathname + parsed.search,
      method: 'POST',
      headers: {
        'Authorization': `Bearer ${UPSTASH_TOKEN}`,
        'Content-Type': 'application/json',
        'Content-Length': reqBytes
      },
      timeout: 8000
    }, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => {
        const respBuf = Buffer.concat(chunks);
        const txt = respBuf.toString('utf8');
        const m = ensureCloudMetrics();
        m.monthBytesSent += reqBytes;
        m.monthBytesRecv += respBuf.length;
        m.monthCommands += cmdCount;
        m.allTimeBytesSent += reqBytes;
        m.allTimeBytesRecv += respBuf.length;
        m.allTimeCommands += cmdCount;
        if (res.statusCode >= 400) return reject(new Error(`Upstash HTTP ${res.statusCode}: ${txt.slice(0, 160)}`));
        try { resolve(JSON.parse(txt)); } catch (e) { reject(e); }
      });
    });
    req.on('timeout', () => { req.destroy(); reject(new Error('Upstash timeout')); });
    req.on('error', reject);
    req.write(data);
    req.end();
  });
}

// Separate Users & scrypt-hashed credentials payload (isolated from chat messages!)
function buildUsersSnapshot() {
  return {
    section: 'users_auth_hashed',
    passwordHashAlgo: 'scrypt-64byte-random-salt',
    epoch: STATE_EPOCH,
    accounts: state.accounts,
    sessions: state.sessions,
    handles: state.handles,
    handleOwners: state.handleOwners,
    trustedDevices: state.trustedDevices,
    verifiedDevices: state.verifiedDevices,
    bannedDevices: state.bannedDevices,
    mutedDevices: state.mutedDevices,
    heartbeatOffDevices: state.heartbeatOffDevices,
    knownDevices: state.knownDevices,
    friends: state.friends,
    friendRequests: state.friendRequests,
    multiAccountLogs: Array.isArray(state.multiAccountLogs) ? state.multiAccountLogs.slice(0, 150) : []
  };
}

// Separate Server Config & Channels payload
function buildConfigSnapshot() {
  return {
    section: 'server_config',
    epoch: STATE_EPOCH,
    settings: state.settings,
    updater: state.updater,
    announcement: state.announcement,
    cooldowns: state.cooldowns,
    pins: state.pins,
    invites: state.invites,
    chatClearEpoch: Number(state.chatClearEpoch) || 0,
    publicChannels: getPublicChannels(),
    customChannels: state.customChannels,
    cloudMetrics: ensureCloudMetrics()
  };
}

// Separate Chat Messages & Links payload (ZERO passwords, ZERO image bytes!)
function buildCompactHistorySnapshot() {
  const chObj = {};
  for (const [k, arr] of channelHistory.entries()) {
    chObj[k] = (arr || []).slice(-MAX_CHANNEL_HISTORY).map((m) => ({
      ...m,
      file: m.file ? stripFileData(m.file) : null
    }));
  }
  const dmObj = {};
  for (const [k, arr] of dmHistory.entries()) {
    dmObj[k] = (arr || []).slice(-MAX_DM_HISTORY).map((m) => ({
      ...m,
      file: m.file ? stripFileData(m.file) : null
    }));
  }
  const compactVault = vault.slice(-400).map((r) => (r && r.file ? { ...r, file: stripFileData(r.file) } : r));
  return {
    section: 'chats_and_links_only',
    epoch: STATE_EPOCH,
    nextSeq,
    channelHistory: chObj,
    dmHistory: dmObj,
    vault: compactVault
  };
}

function buildCloudStatusForAdmin() {
  const m = ensureCloudMetrics();
  const usersBytes = m.lastUsersBytes || 0;
  const configBytes = m.lastConfigBytes || 0;
  const chatsBytes = m.lastChatsBytes || 0;
  const totalStoredBytes = usersBytes + configBytes + chatsBytes;
  const totalRawBytes = (m.lastRawUsersBytes || usersBytes) + (m.lastRawConfigBytes || configBytes) + (m.lastRawChatsBytes || chatsBytes);
  const monthTotalBytes = (m.monthBytesSent || 0) + (m.monthBytesRecv || 0);
  const allTimeTotalBytes = (m.allTimeBytesSent || 0) + (m.allTimeBytesRecv || 0);
  const allTimeWsTotalBytes = (m.allTimeWsBytesOut || 0) + (m.allTimeWsBytesIn || 0);
  let totalMessages = 0;
  let totalImageRefs = 0;
  for (const arr of channelHistory.values()) {
    totalMessages += arr.length;
    for (const msg of arr) if (msg && msg.file && msg.file.isImage) totalImageRefs++;
  }
  for (const arr of dmHistory.values()) {
    totalMessages += arr.length;
    for (const msg of arr) if (msg && msg.file && msg.file.isImage) totalImageRefs++;
  }
  return {
    ...cloudStorage,
    monthKey: m.monthKey,
    storageLimitBytes: CLOUD_LIMIT_STORAGE_BYTES,
    monthlyBwLimitBytes: CLOUD_LIMIT_MONTHLY_BW_BYTES,
    keys: { users: CLOUD_USERS_KEY, config: CLOUD_CONFIG_KEY, chats: CLOUD_CHATS_KEY },
    usersBytes,
    configBytes,
    chatsBytes,
    totalStoredBytes,
    totalRawBytes,
    monthBytesSent: m.monthBytesSent || 0,
    monthBytesRecv: m.monthBytesRecv || 0,
    monthTotalBytes,
    monthCommands: m.monthCommands || 0,
    monthSyncs: m.monthSyncs || 0,
    allTimeBytesSent: m.allTimeBytesSent || 0,
    allTimeBytesRecv: m.allTimeBytesRecv || 0,
    allTimeTotalBytes,
    allTimeCommands: m.allTimeCommands || 0,
    allTimeWsBytesOut: m.allTimeWsBytesOut || 0,
    allTimeWsBytesIn: m.allTimeWsBytesIn || 0,
    allTimeWsTotalBytes,
    totalAccounts: Object.keys(state.accounts).length,
    totalMessages,
    totalImageRefs,
    ramMediaBytes,
    ramMediaLimitBytes: MEDIA_RAM_LIMIT_BYTES,
    ramMediaCount: ramMediaCache.size,
    passwordHashAlgo: 'scrypt (salted)',
    debounceSec: Math.round(CLOUD_SAVE_DEBOUNCE_MS / 1000)
  };
}

async function flushCloudSaveNow(forceAll = false) {
  if (!cloudStorage.enabled) return;
  if (cloudSaveTimer) { clearTimeout(cloudSaveTimer); cloudSaveTimer = null; }
  if (forceAll) { cloudStateDirty = true; cloudHistoryDirty = true; }
  if (!cloudStateDirty && !cloudHistoryDirty) return;
  if (cloudSaveInFlight) return cloudSaveInFlight;

  const saveStateNow = cloudStateDirty;
  const saveHistoryNow = cloudHistoryDirty;
  cloudStateDirty = false;
  cloudHistoryDirty = false;

  cloudSaveInFlight = (async () => {
    try {
      const m = ensureCloudMetrics();
      const cmds = [];
      if (saveHistoryNow) {
        const chatsEnc = encodeCloudPayload(buildCompactHistorySnapshot());
        m.lastChatsBytes = chatsEnc.storedBytes;
        m.lastRawChatsBytes = chatsEnc.rawBytes;
        cmds.push(['SET', CLOUD_CHATS_KEY, chatsEnc.encoded]);
      }
      if (saveStateNow) {
        const usersEnc = encodeCloudPayload(buildUsersSnapshot());
        m.lastUsersBytes = usersEnc.storedBytes;
        m.lastRawUsersBytes = usersEnc.rawBytes;
        cmds.push(['SET', CLOUD_USERS_KEY, usersEnc.encoded]);

        const cfgEnc = encodeCloudPayload(buildConfigSnapshot());
        m.lastConfigBytes = cfgEnc.storedBytes;
        m.lastRawConfigBytes = cfgEnc.rawBytes;
        cmds.push(['SET', CLOUD_CONFIG_KEY, cfgEnc.encoded]);
      }
      if (cmds.length > 0) {
        await upstashPost('/pipeline', cmds, cmds.length);
        m.monthSyncs += 1;
        cloudStorage.connected = true;
        cloudStorage.lastSavedIso = formatIsoNow();
        cloudStorage.lastError = '';
      }
    } catch (err) {
      cloudStorage.lastError = String((err && err.message) || err || 'Ukjent feil').slice(0, 180);
      if (saveStateNow) cloudStateDirty = true;
      if (saveHistoryNow) cloudHistoryDirty = true;
    } finally {
      cloudSaveInFlight = null;
      if (cloudStateDirty || cloudHistoryDirty) {
        scheduleCloudSave(cloudStateDirty, cloudHistoryDirty, CLOUD_SAVE_DEBOUNCE_MS);
      }
    }
  })();
  return cloudSaveInFlight;
}

function scheduleCloudSave(markState = true, markHistory = false, delayMs = CLOUD_SAVE_DEBOUNCE_MS) {
  if (markState) cloudStateDirty = true;
  if (markHistory) cloudHistoryDirty = true;
  if (!cloudStorage.enabled || !cloudBootReady) return;
  if (cloudSaveTimer) return; // Keep existing batch timer so active chat flushes every 10s!
  cloudSaveTimer = setTimeout(() => {
    cloudSaveTimer = null;
    flushCloudSaveNow(false);
  }, delayMs);
}

function applySavedStateFields(saved) {
  if (!saved || typeof saved !== 'object') return;
  if (saved.settings) Object.assign(state.settings, saved.settings);
  if (saved.updater) Object.assign(state.updater, saved.updater);
  if (saved.announcement !== undefined) state.announcement = saved.announcement;
  if (saved.cooldowns) {
    state.cooldowns.global = Number(saved.cooldowns.global) || 0;
    if (saved.cooldowns.channels) Object.assign(state.cooldowns.channels, saved.cooldowns.channels);
  }
  if (saved.accounts) Object.assign(state.accounts, saved.accounts);
  if (saved.sessions) Object.assign(state.sessions, saved.sessions);
  if (saved.handles) Object.assign(state.handles, saved.handles);
  if (saved.handleOwners) Object.assign(state.handleOwners, saved.handleOwners);
  if (saved.trustedDevices) Object.assign(state.trustedDevices, saved.trustedDevices);
  if (saved.verifiedDevices) Object.assign(state.verifiedDevices, saved.verifiedDevices);
  if (saved.bannedDevices) Object.assign(state.bannedDevices, saved.bannedDevices);
  if (saved.mutedDevices) Object.assign(state.mutedDevices, saved.mutedDevices);
  if (saved.heartbeatOffDevices) Object.assign(state.heartbeatOffDevices, saved.heartbeatOffDevices);
  if (saved.knownDevices) Object.assign(state.knownDevices, saved.knownDevices);
  if (saved.invites) Object.assign(state.invites, saved.invites);
  if (saved.pins && typeof saved.pins === 'object') Object.assign(state.pins, saved.pins);
  if (saved.friends) Object.assign(state.friends, saved.friends);
  if (saved.friendRequests) Object.assign(state.friendRequests, saved.friendRequests);
  if (typeof saved.chatClearEpoch === 'number') state.chatClearEpoch = Math.max(state.chatClearEpoch || 0, saved.chatClearEpoch);
  if (Array.isArray(saved.multiAccountLogs)) state.multiAccountLogs = saved.multiAccountLogs.slice(0, 150);
  if (Array.isArray(saved.publicChannels) && saved.publicChannels.length) state.publicChannels = saved.publicChannels;
  if (saved.customChannels) Object.assign(state.customChannels, saved.customChannels);
  if (saved.cloudMetrics && typeof saved.cloudMetrics === 'object') {
    const curM = ensureCloudMetrics();
    const sameMonth = saved.cloudMetrics.monthKey === currentMonthKey();
    state.cloudMetrics = {
      ...curM,
      ...saved.cloudMetrics,
      monthKey: currentMonthKey(),
      monthBytesSent: (sameMonth ? (Number(saved.cloudMetrics.monthBytesSent) || 0) : 0) + curM.monthBytesSent,
      monthBytesRecv: (sameMonth ? (Number(saved.cloudMetrics.monthBytesRecv) || 0) : 0) + curM.monthBytesRecv,
      monthCommands: (sameMonth ? (Number(saved.cloudMetrics.monthCommands) || 0) : 0) + curM.monthCommands,
      allTimeBytesSent: (Number(saved.cloudMetrics.allTimeBytesSent) || Number(saved.cloudMetrics.monthBytesSent) || 0) + curM.allTimeBytesSent,
      allTimeBytesRecv: (Number(saved.cloudMetrics.allTimeBytesRecv) || Number(saved.cloudMetrics.monthBytesRecv) || 0) + curM.allTimeBytesRecv,
      allTimeCommands: (Number(saved.cloudMetrics.allTimeCommands) || Number(saved.cloudMetrics.monthCommands) || 0) + curM.allTimeCommands,
      allTimeWsBytesOut: (Number(saved.cloudMetrics.allTimeWsBytesOut) || 0) + curM.allTimeWsBytesOut,
      allTimeWsBytesIn: (Number(saved.cloudMetrics.allTimeWsBytesIn) || 0) + curM.allTimeWsBytesIn
    };
  }
}

function applySavedChatsPayload(h) {
  if (!h || h.epoch !== STATE_EPOCH) return;
  if (typeof h.nextSeq === 'number' && h.nextSeq > nextSeq) nextSeq = h.nextSeq;
  if (h.channelHistory && typeof h.channelHistory === 'object') {
    channelHistory.clear();
    for (const [ch, arr] of Object.entries(h.channelHistory)) {
      if (Array.isArray(arr)) channelHistory.set(ch, arr.slice(-MAX_CHANNEL_HISTORY));
    }
  }
  if (h.dmHistory && typeof h.dmHistory === 'object') {
    dmHistory.clear();
    for (const [rk, arr] of Object.entries(h.dmHistory)) {
      if (Array.isArray(arr)) dmHistory.set(rk, arr.slice(-MAX_DM_HISTORY));
    }
  }
  if (Array.isArray(h.vault)) {
    vault.length = 0;
    for (const r of h.vault.slice(-MAX_VAULT_MEMORY)) {
      vault.push(r);
      if (typeof r.seq === 'number' && r.seq >= nextSeq) nextSeq = r.seq + 1;
    }
  }
}

async function loadCloudStateOnBoot() {
  ensureCloudMetrics();
  if (!cloudStorage.enabled) {
    cloudBootReady = true;
    return;
  }
  try {
    // Read separated keys (users, config, chats) + legacy keys for seamless zero-data-loss migration!
    const res = await upstashPost('/pipeline', [
      ['GET', CLOUD_USERS_KEY],
      ['GET', CLOUD_CONFIG_KEY],
      ['GET', CLOUD_CHATS_KEY],
      ['GET', LEGACY_CLOUD_STATE_KEY],
      ['GET', LEGACY_CLOUD_HISTORY_KEY]
    ], 5);
    cloudStorage.connected = true;
    cloudStorage.lastError = '';
    const getStr = (i) => (Array.isArray(res) && res[i] && typeof res[i].result === 'string' ? res[i].result : '');
    const rawUsers = getStr(0);
    const rawConfig = getStr(1);
    const rawChats = getStr(2);
    const rawLegacyState = getStr(3);
    const rawLegacyHist = getStr(4);

    let loadedAny = false;
    let needsMigrationToSplitKeys = false;

    if (rawUsers || rawConfig) {
      if (rawUsers) {
        const u = decodeCloudPayload(rawUsers);
        if (u && u.epoch === STATE_EPOCH) { applySavedStateFields(u); loadedAny = true; }
      }
      if (rawConfig) {
        const c = decodeCloudPayload(rawConfig);
        if (c && c.epoch === STATE_EPOCH) { applySavedStateFields(c); loadedAny = true; }
      }
      const m = ensureCloudMetrics();
      if (rawUsers) m.lastUsersBytes = Buffer.byteLength(rawUsers, 'utf8');
      if (rawConfig) m.lastConfigBytes = Buffer.byteLength(rawConfig, 'utf8');
    } else if (rawLegacyState) {
      const legacy = decodeCloudPayload(rawLegacyState);
      if (legacy && legacy.epoch === STATE_EPOCH) {
        applySavedStateFields(legacy);
        loadedAny = true;
        needsMigrationToSplitKeys = true;
      }
    }

    const chatsRawToLoad = rawChats || rawLegacyHist;
    if (loadedAny && chatsRawToLoad) {
      const h = decodeCloudPayload(chatsRawToLoad);
      applySavedChatsPayload(h);
      const m = ensureCloudMetrics();
      m.lastChatsBytes = Buffer.byteLength(chatsRawToLoad, 'utf8');
      if (!rawChats && rawLegacyHist) needsMigrationToSplitKeys = true;
    }

    if (compareVersions(SERVER_VERSION, state.updater.latestVersion) > 0) {
      state.updater.latestVersion = SERVER_VERSION;
    }
    if (loadedAny) cloudStorage.lastLoadedIso = formatIsoNow();

    cloudBootReady = true;
    if (loadedAny) {
      try {
        fs.mkdirSync(DATA_DIR, { recursive: true });
        fs.writeFileSync(STATE_FILE, JSON.stringify(state, null, 2), 'utf8');
        const content = vault.length ? vault.map((r) => JSON.stringify(r)).join('\n') + '\n' : '';
        fs.writeFileSync(VAULT_FILE, content, 'utf8');
      } catch { }
      if (needsMigrationToSplitKeys) {
        await flushCloudSaveNow(true);
        console.log('Migrerte sky-lagring sømløst til adskilte nøkler (users / config / chats).');
      }
      console.log(`Sky-lagring (Upstash Redis) lastet: ${Object.keys(state.accounts).length} kontoer, ${Object.keys(state.customChannels).length} private kanaler.`);
    } else if (Object.keys(state.accounts).length > 0) {
      await flushCloudSaveNow(true);
      console.log('Sky-lagring (Upstash Redis) initialisert fra lokal tilstand.');
    } else {
      console.log('Sky-lagring (Upstash Redis) tilkoblet (klar for ny data).');
    }
  } catch (err) {
    cloudStorage.connected = false;
    cloudStorage.lastError = String((err && err.message) || err || 'Tilkoblingsfeil').slice(0, 180);
    cloudBootReady = true;
    console.error('Sky-lagring (Upstash Redis) feilet ved oppstart:', cloudStorage.lastError);
  }
}

function saveState() {
  try {
    fs.mkdirSync(DATA_DIR, { recursive: true });
    fs.writeFileSync(STATE_FILE, JSON.stringify(state, null, 2), 'utf8');
  } catch { }
  scheduleCloudSave(true, false);
}

function syncKnownDeviceFromAccount(acc, extra = {}) {
  if (!acc || !acc.accountId) return;
  const id = acc.accountId;
  state.handles[id] = acc.handle;
  state.handleOwners[acc.handle] = id;
  const prev = state.knownDevices[id] || {};
  state.knownDevices[id] = {
    deviceId: id,
    fingerprint: `${id.slice(0, 4).toUpperCase()}-${id.slice(4, 8).toUpperCase()}`,
    user: acc.displayName,
    handle: acc.handle,
    clientVersion: extra.clientVersion || prev.clientVersion || SERVER_VERSION,
    color: acc.color || '#3498DB',
    ip: extra.ip || prev.ip || '',
    host: extra.host || prev.host || 'Web',
    lastChannel: extra.lastChannel || prev.lastChannel || '#general-1',
    firstJoinedMs: acc.firstJoinedMs || Date.now(),
    lastSeenIso: acc.lastSeenIso || formatIsoNow()
  };
}

function getAvatarFor(accountId) {
  if (!accountId || !state.accounts[accountId]) return '';
  return typeof state.accounts[accountId].avatar === 'string' ? state.accounts[accountId].avatar : '';
}

function getBioFor(accountId) {
  if (!accountId || !state.accounts[accountId]) return '';
  return typeof state.accounts[accountId].bio === 'string' ? state.accounts[accountId].bio : '';
}

function publicAccountSummary(acc) {
  if (!acc) return null;
  return {
    accountId: acc.accountId,
    deviceTag: deviceTagFor(acc.accountId),
    handle: acc.handle,
    user: acc.displayName,
    color: acc.color || '#3498DB',
    avatar: typeof acc.avatar === 'string' ? acc.avatar : '',
    bio: typeof acc.bio === 'string' ? acc.bio : '',
    role: acc.handle === ADMIN_HANDLE ? 'admin' : (acc.role || 'verified'),
    gifFavorites: Array.isArray(acc.gifFavorites) ? acc.gifFavorites : [],
    profileNotes: (acc.profileNotes && typeof acc.profileNotes === 'object') ? acc.profileNotes : {},
    firstJoinedMs: Number(acc.firstJoinedMs) || Date.now(),
    createdAt: acc.createdAt || ''
  };
}

function createAccount({ handle, displayName, password, color, role = 'verified', hwInfo = null }) {
  const accountId = crypto.randomBytes(8).toString('hex');
  const { salt, hash } = hashPassword(password);
  const nowIso = formatIsoNow();
  const nowMs = Date.now();
  const finalRole = handle === ADMIN_HANDLE ? 'admin' : role;
  const acc = {
    accountId,
    handle,
    displayName: displayName || handle,
    color: /^#[0-9A-Fa-f]{6}$/.test(color) ? color : randomUserColor(),
    avatar: '',
    bio: '',
    role: finalRole,
    passwordSalt: salt,
    passwordHash: hash,
    createdAt: nowIso,
    firstJoinedMs: nowMs,
    lastSeenIso: nowIso,
    gifFavorites: [],
    profileNotes: {},
    createdDevice: hwInfo || null,
    seenDevices: hwInfo ? [hwInfo] : []
  };
  state.accounts[accountId] = acc;
  if (finalRole === 'admin' || finalRole === 'trusted') {
    state.trustedDevices[accountId] = { deviceId: accountId, fingerprint: deviceTagFor(accountId), user: acc.displayName, addedAt: nowIso };
  } else {
    state.verifiedDevices[accountId] = { deviceId: accountId, fingerprint: deviceTagFor(accountId), user: acc.displayName, addedAt: nowIso };
  }
  syncKnownDeviceFromAccount(acc);
  saveState();
  return acc;
}

function createSession(accountId) {
  const token = crypto.randomBytes(32).toString('hex');
  const now = formatIsoNow();
  state.sessions[token] = { accountId, createdAt: now, lastUsedIso: now };
  saveState();
  return token;
}

function getSessionAccount(token) {
  const t = String(token || '').trim();
  if (!t || !state.sessions[t]) return null;
  const sess = state.sessions[t];
  const acc = state.accounts[sess.accountId];
  if (!acc) {
    delete state.sessions[t];
    return null;
  }
  sess.lastUsedIso = formatIsoNow();
  return { token: t, session: sess, account: acc };
}

// Load saved state ONLY if it matches STATE_EPOCH === 3; otherwise start 100% clean!
try {
  let loadedEpochOk = false;
  if (fs.existsSync(STATE_FILE)) {
    const saved = JSON.parse(fs.readFileSync(STATE_FILE, 'utf8'));
    if (saved && saved.epoch === STATE_EPOCH) {
      loadedEpochOk = true;
      if (saved.settings) Object.assign(state.settings, saved.settings);
      if (saved.updater) Object.assign(state.updater, saved.updater);
      if (saved.announcement !== undefined) state.announcement = saved.announcement;
      if (saved.cooldowns) {
        state.cooldowns.global = Number(saved.cooldowns.global) || 0;
        if (saved.cooldowns.channels) Object.assign(state.cooldowns.channels, saved.cooldowns.channels);
      }
      if (saved.accounts) Object.assign(state.accounts, saved.accounts);
      if (saved.sessions) Object.assign(state.sessions, saved.sessions);
      if (saved.handles) Object.assign(state.handles, saved.handles);
      if (saved.handleOwners) Object.assign(state.handleOwners, saved.handleOwners);
      if (saved.trustedDevices) Object.assign(state.trustedDevices, saved.trustedDevices);
      if (saved.verifiedDevices) Object.assign(state.verifiedDevices, saved.verifiedDevices);
      if (saved.bannedDevices) Object.assign(state.bannedDevices, saved.bannedDevices);
      if (saved.mutedDevices) Object.assign(state.mutedDevices, saved.mutedDevices);
      if (saved.heartbeatOffDevices) Object.assign(state.heartbeatOffDevices, saved.heartbeatOffDevices);
      if (saved.knownDevices) Object.assign(state.knownDevices, saved.knownDevices);
      if (saved.invites) Object.assign(state.invites, saved.invites);
  if (saved.pins && typeof saved.pins === 'object') Object.assign(state.pins, saved.pins);
      if (saved.friends) Object.assign(state.friends, saved.friends);
      if (saved.friendRequests) Object.assign(state.friendRequests, saved.friendRequests);
      if (typeof saved.chatClearEpoch === 'number') state.chatClearEpoch = Math.max(state.chatClearEpoch || 0, saved.chatClearEpoch);
      if (Array.isArray(saved.multiAccountLogs)) state.multiAccountLogs = saved.multiAccountLogs.slice(0, 150);
      if (Array.isArray(saved.publicChannels) && saved.publicChannels.length) state.publicChannels = saved.publicChannels;
      if (saved.customChannels) Object.assign(state.customChannels, saved.customChannels);
    } else {
      // Wipe legacy pre-v3 state & vault cleanly!
      try { fs.unlinkSync(STATE_FILE); } catch { }
      try { fs.unlinkSync(VAULT_FILE); } catch { }
    }
  }
  if (loadedEpochOk && fs.existsSync(VAULT_FILE)) {
    const lines = fs.readFileSync(VAULT_FILE, 'utf8').split(/\r?\n/).filter(Boolean);
    for (const line of lines.slice(-MAX_VAULT_MEMORY)) {
      try {
        const rec = JSON.parse(line);
        if (rec.file && rec.file.data) delete rec.file.data;
        vault.push(rec);
        if (typeof rec.seq === 'number' && rec.seq >= nextSeq) nextSeq = rec.seq + 1;
        if (rec.type === 'chat' && rec.channel) {
          const arr = channelHistory.get(rec.channel) || [];
          arr.push(rec);
          if (arr.length > MAX_CHANNEL_HISTORY) arr.shift();
          channelHistory.set(rec.channel, arr);
        } else if (rec.type === 'dm' && rec.fromDeviceId && rec.toDeviceId) {
          const rk = dmRoomKey(rec.fromDeviceId, rec.toDeviceId);
          const arr = dmHistory.get(rk) || [];
          arr.push(rec);
          if (arr.length > MAX_DM_HISTORY) arr.shift();
          dmHistory.set(rk, arr);
        } else if (rec.type === 'delete' && rec.msgId) {
          if (rec.scope === 'channel' && rec.channel) {
            const arr = channelHistory.get(rec.channel) || [];
            channelHistory.set(rec.channel, arr.filter((m) => m.msgId !== rec.msgId));
          } else if (rec.scope === 'dm') {
            for (const [rk, arr] of dmHistory.entries()) {
              dmHistory.set(rk, arr.filter((m) => m.msgId !== rec.msgId));
            }
          }
        } else if (rec.type === 'edit' && rec.msgId && rec.scope === 'channel' && rec.channel) {
          const arr = channelHistory.get(rec.channel) || [];
          const found = arr.find((m) => m.msgId === rec.msgId);
          if (found) {
            found.text = rec.text;
            found.edited = true;
            found.editedAt = rec.time;
          }
        }
      } catch { }
    }
  }
} catch { }

// Optional Render env var: pre-seed @kvartsbuen with ADMIN_PASSWORD if configured (runs after cloud load!)
function ensureAdminPasswordSeed() {
  if (process.env.ADMIN_PASSWORD && process.env.ADMIN_PASSWORD.length >= 6 && !state.handleOwners[ADMIN_HANDLE]) {
    createAccount({
      handle: ADMIN_HANDLE,
      displayName: 'Kvartsbuen',
      password: process.env.ADMIN_PASSWORD,
      color: '#2ECC71',
      role: 'admin'
    });
  }
}

function appendVaultRecord(rec) {
  const metaRec = rec.file ? { ...rec, file: stripFileData(rec.file) } : rec;
  vault.push(metaRec);
  if (vault.length > MAX_VAULT_MEMORY) vault.shift();
  try {
    fs.mkdirSync(DATA_DIR, { recursive: true });
    fs.appendFileSync(VAULT_FILE, JSON.stringify(metaRec) + '\n', 'utf8');
  } catch { }
  scheduleCloudSave(false, true);
  sendToAdmins({ type: 'admin_log', record: metaRec });
}

function rewriteVaultFile() {
  try {
    fs.mkdirSync(DATA_DIR, { recursive: true });
    const content = vault.length ? vault.map((r) => JSON.stringify(r)).join('\n') + '\n' : '';
    fs.writeFileSync(VAULT_FILE, content, 'utf8');
  } catch { }
  scheduleCloudSave(false, true);
}

// =============================================================================
// HTTP Helpers (Cookies, JSON Body, Tenor/Klipy GIF Search Proxy)
// =============================================================================
function parseCookies(req) {
  const out = {};
  const raw = String(req.headers.cookie || '');
  for (const part of raw.split(';')) {
    const idx = part.indexOf('=');
    if (idx === -1) continue;
    const k = part.slice(0, idx).trim();
    const v = part.slice(idx + 1).trim();
    if (k) {
      try { out[k] = decodeURIComponent(v); } catch { out[k] = v; }
    }
  }
  return out;
}

function extractRequestToken(req) {
  const auth = String(req.headers.authorization || '');
  if (auth.startsWith('Bearer ')) return auth.slice(7).trim();
  const cookies = parseCookies(req);
  return cookies.chat_session || '';
}

function setSessionCookie(req, res, token) {
  const isHttps = req.headers['x-forwarded-proto'] === 'https' || req.socket.encrypted;
  const parts = [
    `chat_session=${encodeURIComponent(token)}`,
    'Path=/',
    'HttpOnly',
    'SameSite=Lax',
    'Max-Age=31536000'
  ];
  if (isHttps) parts.push('Secure');
  res.setHeader('Set-Cookie', parts.join('; '));
}

function clearSessionCookie(res) {
  res.setHeader('Set-Cookie', 'chat_session=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0');
}

function sendJsonRes(res, statusCode, obj) {
  res.writeHead(statusCode, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store'
  });
  res.end(JSON.stringify(obj));
}

function readJsonBody(req, maxBytes = 65536) {
  return new Promise((resolve) => {
    let size = 0;
    const chunks = [];
    req.on('data', (c) => {
      size += c.length;
      if (size <= maxBytes) chunks.push(c);
    });
    req.on('end', () => {
      try {
        const raw = Buffer.concat(chunks).toString('utf8');
        resolve(raw ? JSON.parse(raw) : {});
      } catch {
        resolve(null);
      }
    });
    req.on('error', () => resolve(null));
  });
}

function httpsGetText(targetUrl, redirects = 3) {
  return new Promise((resolve, reject) => {
    const req = https.get(targetUrl, {
      headers: {
        'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36',
        'Accept-Language': 'en-US,en;q=0.9,nb;q=0.8',
        'Accept': 'text/html,application/json;q=0.9,*/*;q=0.8'
      },
      timeout: 7000
    }, (res) => {
      if ([301, 302, 303, 307, 308].includes(res.statusCode) && res.headers.location && redirects > 0) {
        const nextUrl = new URL(res.headers.location, targetUrl).toString();
        res.resume();
        httpsGetText(nextUrl, redirects - 1).then(resolve, reject);
        return;
      }
      if (res.statusCode >= 400) {
        res.resume();
        reject(new Error('HTTP ' + res.statusCode));
        return;
      }
      const chunks = [];
      let total = 0;
      res.on('data', (c) => {
        total += c.length;
        if (total < 1.5 * 1024 * 1024) chunks.push(c);
      });
      res.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    });
    req.on('timeout', () => { req.destroy(); reject(new Error('Timeout')); });
    req.on('error', reject);
  });
}

async function searchTenorOrKlipyGifs(rawQuery) {
  const q = String(rawQuery || '').trim().slice(0, 60);
  const cacheKey = q.toLowerCase() || '__trending__';
  const cached = gifSearchCache.get(cacheKey);
  if (cached && cached.expiresAt > Date.now()) return cached.payload;

  const klipyKey = (process.env.KLIPY_API_KEY || state.settings.gifApiKey || '').trim();
  let results = [];
  let provider = 'tenor';

  // 1. Optional KLIPY Tenor-compatible v2 API if key is configured
  if (klipyKey) {
    try {
      const apiUrl = q
        ? `https://api.klipy.com/v2/search?q=${encodeURIComponent(q)}&key=${encodeURIComponent(klipyKey)}&limit=24&media_filter=gif,tinygif`
        : `https://api.klipy.com/v2/featured?key=${encodeURIComponent(klipyKey)}&limit=24&media_filter=gif,tinygif`;
      const txt = await httpsGetText(apiUrl);
      const data = JSON.parse(txt);
      const list = Array.isArray(data.results) ? data.results : [];
      for (const item of list) {
        const mf = item.media_formats || {};
        const full = (mf.gif && mf.gif.url) || (mf.mediumgif && mf.mediumgif.url) || (mf.tinygif && mf.tinygif.url) || '';
        const prev = (mf.tinygif && mf.tinygif.url) || (mf.nanogif && mf.nanogif.url) || full;
        if (full) {
          results.push({
            id: String(item.id || crypto.createHash('sha1').update(full).digest('hex').slice(0, 10)),
            title: String(item.content_description || item.title || q || 'GIF').slice(0, 60),
            preview: prev,
            url: full
          });
        }
      }
      if (results.length) provider = 'klipy';
    } catch { }
  }

  // 2. Zero-config Tenor web search (works out of the box with NO API key!)
  if (!results.length) {
    try {
      const slug = q.toLowerCase().replace(/[^a-z0-9æøå]+/g, '-').replace(/^-+|-+$/g, '');
      const tenorUrl = slug
        ? `https://tenor.com/search/${encodeURIComponent(slug)}-gifs`
        : 'https://tenor.com/en-GB/';
      const html = await httpsGetText(tenorUrl);
      const normalized = html.replace(/\\u002F/gi, '/').replace(/\\\//g, '/');
      const urlRe = /https:\/\/media[0-9]?\.tenor\.com\/(?:m\/)?([A-Za-z0-9_-]{8,30})\/([A-Za-z0-9_.-]+\.gif)/gi;
      const seenMap = new Map();
      let m;
      while ((m = urlRe.exec(normalized)) !== null && results.length < 24) {
        const fullUrl = m[0];
        const gifId = m[1];
        const baseId = gifId.replace(/AAAA[A-Za-z0-9_-]$/, '');
        const fileSlug = m[2].replace(/\.gif$/i, '').replace(/[-_]+/g, ' ').trim();
        const existing = seenMap.get(baseId);
        if (existing) {
          if (/AAAAM$/i.test(gifId)) existing.preview = fullUrl;
          else if (/AAAAC$/i.test(gifId)) existing.url = fullUrl;
          continue;
        }
        const entry = {
          id: gifId,
          title: (fileSlug || q || 'Tenor GIF').slice(0, 60),
          preview: fullUrl,
          url: fullUrl
        };
        seenMap.set(baseId, entry);
        results.push(entry);
      }
      provider = 'tenor';
    } catch { }
  }

  const payload = { ok: true, provider, query: q, results };
  if (results.length > 0) {
    if (gifSearchCache.size > 100) gifSearchCache.clear();
    gifSearchCache.set(cacheKey, { expiresAt: Date.now() + 5 * 60 * 1000, payload });
  }
  return payload;
}

function isSafeExternalGifUrl(rawUrl) {
  if (typeof rawUrl !== 'string') return null;
  let parsed;
  try { parsed = new URL(rawUrl.trim()); } catch { return null; }
  if (parsed.protocol !== 'https:') return null;
  const h = parsed.hostname.toLowerCase();
  if (!h || h === 'localhost' || h.endsWith('.local') || h.endsWith('.internal')) return null;
  if (/^(127\.|10\.|192\.168\.|169\.254\.|0\.|172\.(1[6-9]|2\d|3[0-1])\.)/.test(h)) return null;
  if (h.startsWith('[') || h.includes(':')) return null;
  return parsed;
}

function extractMetaContent(html, propOrName) {
  const re1 = new RegExp(`<meta[^>]+(?:property|name)=["']${propOrName}["'][^>]+content=["']([^"']+)["']`, 'i');
  const m1 = html.match(re1);
  if (m1) return m1[1];
  const re2 = new RegExp(`<meta[^>]+content=["']([^"']+)["'][^>]+(?:property|name)=["']${propOrName}["']`, 'i');
  const m2 = html.match(re2);
  return m2 ? m2[1] : '';
}

async function resolveGifUrl(rawUrl) {
  const parsed = isSafeExternalGifUrl(rawUrl);
  if (!parsed) return { ok: false, error: 'Ugyldig https:// lenke.' };
  const cleanUrl = parsed.toString().slice(0, 500);

  const cached = gifResolveCache.get(cleanUrl);
  if (cached && cached.expiresAt > Date.now()) return cached.payload;

  // Direct GIF/WebP/MP4/WebM URL
  if (/\.(gif|webp|mp4|webm)$/i.test(parsed.pathname)) {
    const fileSlug = parsed.pathname.split('/').pop().replace(/\.(gif|webp|mp4|webm)$/i, '').replace(/[-_]+/g, ' ').trim();
    const gif = sanitizeGifObj({ url: cleanUrl, preview: cleanUrl, title: fileSlug || 'GIF' });
    if (!gif) return { ok: false, error: 'Lenken støttes ikke.' };
    const payload = { ok: true, gif };
    if (gifResolveCache.size > 150) gifResolveCache.clear();
    gifResolveCache.set(cleanUrl, { expiresAt: Date.now() + 10 * 60 * 1000, payload });
    return payload;
  }

  // Page URL (iFunny, Tenor, Giphy, Imgur, etc.) — extract real animated media URL!
  try {
    const html = await httpsGetText(cleanUrl);
    const normalized = html.replace(/\\u002F/gi, '/').replace(/\\\//g, '/').replace(/&amp;/g, '&');
    const titleRaw = extractMetaContent(normalized, 'og:title')
      || (normalized.match(/<title[^>]*>([^<]+)<\/title>/i)?.[1] || '')
      || 'GIF';
    const title = titleRaw.replace(/\s*[-|]\s*(iFunny|Tenor|GIPHY|Imgur).*$/i, '').trim().slice(0, 80) || 'GIF';

    const ogVideo = extractMetaContent(normalized, 'og:video:secure_url')
      || extractMetaContent(normalized, 'og:video:url')
      || extractMetaContent(normalized, 'og:video')
      || extractMetaContent(normalized, 'twitter:player:stream');
    const ogImage = extractMetaContent(normalized, 'og:image:secure_url')
      || extractMetaContent(normalized, 'og:image')
      || extractMetaContent(normalized, 'twitter:image');

    let mediaUrl = '';
    if (ogVideo && /^https:\/\/.+\.(mp4|webm|gif)(\?.*)?$/i.test(ogVideo)) {
      mediaUrl = ogVideo;
    }
    if (!mediaUrl) {
      // Check for direct animated GIF/MP4/WebM links in page body (e.g. iFunny img.getfn.io/*.mp4, Tenor media*.tenor.com/*.gif)
      const candidates = [
        normalized.match(/https:\/\/img\.getfn\.io\/images\/[A-Za-z0-9_.-]+\.(?:mp4|gif)/i)?.[0],
        normalized.match(/https:\/\/media[0-9]?\.tenor\.com\/(?:m\/)?[A-Za-z0-9_-]{8,30}\/[A-Za-z0-9_.-]+\.gif/i)?.[0],
        normalized.match(/https:\/\/media[0-9]?\.giphy\.com\/media\/[^\s"'<>\\]+\.gif/i)?.[0],
        normalized.match(/https:\/\/i\.imgur\.com\/[A-Za-z0-9]+\.(?:mp4|gif)/i)?.[0],
        normalized.match(/https:\/\/[^\s"'<>\\]+\.(?:gif|mp4|webm)(?:\?[^\s"'<>\\]*)?/i)?.[0]
      ].filter(Boolean);
      mediaUrl = candidates[0] || '';
    }
    if (!mediaUrl && ogImage && /^https:\/\//i.test(ogImage)) {
      mediaUrl = ogImage;
    }

    const previewUrl = (ogImage && /^https:\/\//i.test(ogImage)) ? ogImage : mediaUrl;
    const gif = sanitizeGifObj({ url: mediaUrl, preview: previewUrl, title });
    if (!gif) {
      return { ok: false, error: 'Fant ingen GIF eller video på denne lenken.' };
    }
    const payload = { ok: true, gif };
    if (gifResolveCache.size > 150) gifResolveCache.clear();
    gifResolveCache.set(cleanUrl, { expiresAt: Date.now() + 10 * 60 * 1000, payload });
    return payload;
  } catch {
    return { ok: false, error: 'Kunne ikke hente GIF fra denne lenken.' };
  }
}

// Embedded gzipped Chat.html v2 (auto-populated by build script)
const WEB_CLIENT_HTML_GZIP_B64 = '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';
let WEB_CLIENT_HTML = Buffer.from('<!doctype html><html><body><h1>Chat v2.2</h1></body></html>', 'utf8');
try {
  if (WEB_CLIENT_HTML_GZIP_B64 && !WEB_CLIENT_HTML_GZIP_B64.startsWith('__EMBEDDED')) {
    WEB_CLIENT_HTML = zlib.gunzipSync(Buffer.from(WEB_CLIENT_HTML_GZIP_B64, 'base64'));
  }
} catch { }

// Server-delivered Admin UI bundle (sent ONLY over WebSocket after RSA-2048 adminSig verification!)
const ADMIN_BUNDLE_GZIP_B64 = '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';
let ADMIN_BUNDLE_OBJ = null;
try {
  if (ADMIN_BUNDLE_GZIP_B64 && !ADMIN_BUNDLE_GZIP_B64.startsWith('__EMBEDDED')) {
    ADMIN_BUNDLE_OBJ = JSON.parse(zlib.gunzipSync(Buffer.from(ADMIN_BUNDLE_GZIP_B64, 'base64')).toString('utf8'));
  }
} catch { }

const server = http.createServer(async (req, res) => {
  const parsedUrl = new URL(req.url || '/', 'http://localhost');
  const reqPath = parsedUrl.pathname;

  if (reqPath === '/health' || reqPath === '/status') {
    res.writeHead(200, { 'Content-Type': 'text/plain; charset=utf-8' });
    res.end(`Chat Smart Relay v${SERVER_VERSION} OK\n`);
    return;
  }

  if (reqPath === '/manifest.json') {
    res.writeHead(200, { 'Content-Type': 'application/manifest+json; charset=utf-8', 'Cache-Control': 'no-store' });
    res.end(JSON.stringify({
      name: 'Chat',
      short_name: 'Chat',
      start_url: '/',
      display: 'standalone',
      background_color: '#1e1f22',
      theme_color: '#1e1f22'
    }));
    return;
  }

  if (reqPath === '/version.json') {
    res.writeHead(200, {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store',
      'Access-Control-Allow-Origin': '*'
    });
    res.end(JSON.stringify({
      serverVersion: SERVER_VERSION,
      serverBootId: SERVER_BOOT_ID,
      ...state.updater,
      announcement: state.announcement
    }));
    return;
  }

  // --- v3.6.0: Authenticated RAM Media Ring-Buffer Endpoint (0 B stored in DB!) ---
  if (reqPath.startsWith('/api/media/') && req.method === 'GET') {
    const found = getSessionAccount(extractRequestToken(req));
    if (!found) {
      sendJsonRes(res, 401, { ok: false, error: 'Ikke innlogget.' });
      return;
    }
    const hash = decodeURIComponent(reqPath.slice('/api/media/'.length)).replace(/[^a-fA-F0-9]/g, '').slice(0, 32);
    const entry = hash ? ramMediaCache.get(hash) : null;
    if (!entry || !entry.buf) {
      res.writeHead(404, { 'Content-Type': 'application/json; charset=utf-8' });
      res.end(JSON.stringify({ ok: false, error: 'Media er ikke lenger i serverens RAM-buffer.' }));
      return;
    }
    if (!canAccountAccessRamMedia(found.account, entry)) {
      res.writeHead(403, { 'Content-Type': 'application/json; charset=utf-8' });
      res.end(JSON.stringify({ ok: false, error: 'Ingen tilgang.' }));
      return;
    }
    res.writeHead(200, {
      'Content-Type': entry.mime || 'application/octet-stream',
      'Content-Length': entry.buf.length,
      'Cache-Control': 'private, max-age=86400',
      'X-Content-Type-Options': 'nosniff',
      'X-Media-Name': encodeURIComponent(entry.name || 'fil')
    });
    res.end(entry.buf);
    return;
  }

  // --- Auth API (Chrome Password Manager + Persistent Cookie Sessions!) ---
  if (reqPath === '/api/auth/me' && req.method === 'GET') {
    const found = getSessionAccount(extractRequestToken(req));
    if (!found) {
      sendJsonRes(res, 200, {
        ok: false,
        adminClaimed: !!state.handleOwners[ADMIN_HANDLE],
        accessMode: state.settings.accessMode
      });
      return;
    }
    if (state.bannedDevices[found.account.accountId] && found.account.handle !== ADMIN_HANDLE) {
      clearSessionCookie(res);
      sendJsonRes(res, 403, { ok: false, banned: true, error: 'Denne kontoen er utestengt.' });
      return;
    }
    sendJsonRes(res, 200, {
      ok: true,
      token: found.token,
      account: publicAccountSummary(found.account)
    });
    return;
  }

  if (reqPath === '/api/auth/register' && req.method === 'POST') {
    const body = await readJsonBody(req);
    if (!body) { sendJsonRes(res, 400, { ok: false, error: 'Ugyldig forespørsel.' }); return; }

    // v3.4.1: Safety net against accidental / spam account creation (per IP).
    const regIp = getRequestIp(req);
    const regNow = Date.now();
    const regHits = (registerHitsByIp.get(regIp) || []).filter(t => regNow - t < REGISTER_WINDOW_MS);
    const regIsAdminClaim = sanitizeHandle(body.username, true) === ADMIN_HANDLE;
    if (!regIsAdminClaim && regHits.length >= REGISTER_MAX_PER_WINDOW) {
      const waitMin = Math.max(1, Math.ceil((REGISTER_WINDOW_MS - (regNow - regHits[0])) / 60000));
      sendJsonRes(res, 429, {
        ok: false,
        error: `Det er laget ${regHits.length} nye kontoer fra denne tilkoblingen nylig. Logg inn på en konto du allerede har, eller vent ca. ${waitMin} min.`
      });
      return;
    }

    const handle = sanitizeHandle(body.username, true);
    if (!handle) {
      sendJsonRes(res, 400, { ok: false, error: 'Ugyldig brukernavn (må være 3–20 tegn: bokstaver, tall, . _ -).' });
      return;
    }
    const password = String(body.password || '');
    if (password.length < 6 || password.length > 128) {
      sendJsonRes(res, 400, { ok: false, error: 'Passordet må være minst 6 tegn.' });
      return;
    }
    if (state.handleOwners[handle]) {
      sendJsonRes(res, 409, { ok: false, error: `Brukernavnet @${handle} er allerede i bruk. Logg inn isteden!` });
      return;
    }

    const isAdminClaim = handle === ADMIN_HANDLE;
    let role = isAdminClaim ? 'admin' : 'verified';

    if (!isAdminClaim && state.settings.accessMode === 'trusted_only') {
      sendJsonRes(res, 403, { ok: false, error: 'Registrering er midlertidig stengt.' });
      return;
    }
    if (!isAdminClaim && state.settings.accessMode === 'invite') {
      const code = String(body.inviteCode || '').trim().toUpperCase();
      const inv = code && state.invites[code];
      if (!inv || inv.usesLeft <= 0) {
        sendJsonRes(res, 403, { ok: false, error: 'Du trenger en gyldig invitasjonskode for å registrere deg.' });
        return;
      }
      inv.usesLeft -= 1;
      if (inv.usesLeft <= 0) delete state.invites[code];
      if (inv.autoTrust) role = 'trusted';
    }

    const rawDisp = String(body.displayName || '').trim() || (isAdminClaim ? 'Kvartsbuen' : handle);
    const dispCheck = validateDisplayName('', rawDisp, isAdminClaim);
    if (!dispCheck.ok) {
      sendJsonRes(res, 400, { ok: false, error: dispCheck.error });
      return;
    }

    const hwInfo = sanitizeHwInfo(body.hwInfo, req);
    const acc = createAccount({
      handle,
      displayName: dispCheck.name,
      password,
      color: body.color,
      role,
      hwInfo
    });
    checkAndLogMultiAccount(acc, hwInfo);
    regHits.push(regNow);
    registerHitsByIp.set(regIp, regHits);
    const token = createSession(acc.accountId);
    setSessionCookie(req, res, token);
    broadcastSocialStates();
    broadcastAdminState();
    sendJsonRes(res, 200, {
      ok: true,
      token,
      account: publicAccountSummary(acc)
    });
    return;
  }

  if (reqPath === '/api/auth/login' && req.method === 'POST') {
    const body = await readJsonBody(req);
    if (!body) { sendJsonRes(res, 400, { ok: false, error: 'Ugyldig forespørsel.' }); return; }

    const handle = String(body.username || '').trim().replace(/^@+/, '').toLowerCase();
    const password = String(body.password || '');
    const accId = state.handleOwners[handle];
    const acc = accId ? state.accounts[accId] : null;
    if (!acc || !verifyPassword(password, acc.passwordSalt, acc.passwordHash)) {
      sendJsonRes(res, 401, { ok: false, error: 'Feil brukernavn eller passord.' });
      return;
    }
    if (state.bannedDevices[acc.accountId] && acc.handle !== ADMIN_HANDLE) {
      sendJsonRes(res, 403, { ok: false, error: 'Denne kontoen er utestengt.' });
      return;
    }
    if (body.hwInfo) {
      recordAccountDevice(acc, sanitizeHwInfo(body.hwInfo, req), false);
    }
    const token = createSession(acc.accountId);
    setSessionCookie(req, res, token);
    sendJsonRes(res, 200, {
      ok: true,
      token,
      account: publicAccountSummary(acc)
    });
    return;
  }

  if (reqPath === '/api/auth/logout' && req.method === 'POST') {
    const body = await readJsonBody(req);
    const token = (body && body.token) || extractRequestToken(req);
    if (token && state.sessions[token]) {
      delete state.sessions[token];
      saveState();
    }
    clearSessionCookie(res);
    sendJsonRes(res, 200, { ok: true });
    return;
  }

  if (reqPath === '/api/auth/change-password' && req.method === 'POST') {
    const body = await readJsonBody(req);
    const found = getSessionAccount((body && body.token) || extractRequestToken(req));
    if (!found) { sendJsonRes(res, 401, { ok: false, error: 'Ikke innlogget.' }); return; }
    const cur = String(body.currentPassword || '');
    const next = String(body.newPassword || '');
    if (!verifyPassword(cur, found.account.passwordSalt, found.account.passwordHash)) {
      sendJsonRes(res, 400, { ok: false, error: 'Nåværende passord er feil.' });
      return;
    }
    if (next.length < 6 || next.length > 128) {
      sendJsonRes(res, 400, { ok: false, error: 'Nytt passord må være minst 6 tegn.' });
      return;
    }
    const { salt, hash } = hashPassword(next);
    found.account.passwordSalt = salt;
    found.account.passwordHash = hash;
    saveState();
    sendJsonRes(res, 200, { ok: true });
    return;
  }

  // Emergency RSA recovery for @kvartsbuen (if password ever forgotten!)
  if (reqPath === '/api/auth/recover-challenge' && req.method === 'GET') {
    const nonce = crypto.randomBytes(24).toString('hex');
    recoverChallenges.set(nonce, Date.now() + 5 * 60 * 1000);
    if (recoverChallenges.size > 50) {
      const now = Date.now();
      for (const [k, exp] of recoverChallenges.entries()) if (exp < now) recoverChallenges.delete(k);
    }
    sendJsonRes(res, 200, { ok: true, nonce });
    return;
  }

  if (reqPath === '/api/auth/admin-recover' && req.method === 'POST') {
    const body = await readJsonBody(req);
    if (!body || !body.nonce || !body.sig || !body.newPassword) {
      sendJsonRes(res, 400, { ok: false, error: 'Mangler nøkkel-signatur eller nytt passord.' });
      return;
    }
    const exp = recoverChallenges.get(body.nonce);
    recoverChallenges.delete(body.nonce);
    if (!exp || exp < Date.now()) {
      sendJsonRes(res, 400, { ok: false, error: 'Utløpt forespørsel. Prøv igjen.' });
      return;
    }
    const ok = verifyRsaSha256(ADMIN_PUBKEY_XML, `RECOVER:${body.nonce}`, body.sig);
    if (!ok) {
      sendJsonRes(res, 403, { ok: false, error: 'Ugyldig privat nøkkel.' });
      return;
    }
    const newPassword = String(body.newPassword);
    if (newPassword.length < 6 || newPassword.length > 128) {
      sendJsonRes(res, 400, { ok: false, error: 'Passordet må være minst 6 tegn.' });
      return;
    }
    let accId = state.handleOwners[ADMIN_HANDLE];
    let acc = accId ? state.accounts[accId] : null;
    if (!acc) {
      acc = createAccount({
        handle: ADMIN_HANDLE,
        displayName: 'Kvartsbuen',
        password: newPassword,
        color: '#2ECC71',
        role: 'admin'
      });
    } else {
      const { salt, hash } = hashPassword(newPassword);
      acc.passwordSalt = salt;
      acc.passwordHash = hash;
      acc.role = 'admin';
      for (const [tk, s] of Object.entries(state.sessions)) {
        if (s.accountId === acc.accountId) delete state.sessions[tk];
      }
      saveState();
    }
    const token = createSession(acc.accountId);
    setSessionCookie(req, res, token);
    sendJsonRes(res, 200, { ok: true, token, account: publicAccountSummary(acc) });
    return;
  }

  // --- Tenor / Klipy GIF Search Proxy & Page-Link Resolver ---
  if (reqPath === '/api/gifs' && req.method === 'GET') {
    const q = parsedUrl.searchParams.get('q') || '';
    const data = await searchTenorOrKlipyGifs(q);
    sendJsonRes(res, 200, data);
    return;
  }

  if (reqPath === '/api/gif-resolve' && req.method === 'GET') {
    const targetUrl = parsedUrl.searchParams.get('url') || '';
    const data = await resolveGifUrl(targetUrl);
    sendJsonRes(res, data.ok ? 200 : 400, data);
    return;
  }

  if (reqPath === '/api/link-preview' && req.method === 'GET') {
    const targetUrl = parsedUrl.searchParams.get('url') || '';
    const data = await fetchLinkPreview(targetUrl);
    sendJsonRes(res, data.ok ? 200 : 400, data);
    return;
  }

  if (reqPath === '/download' || reqPath === '/Chat.html' || reqPath === '/Chat-v2.html') {
    res.writeHead(200, {
      'Content-Type': 'text/html; charset=utf-8',
      'Content-Disposition': `attachment; filename="Chat-v${SERVER_VERSION}.html"`,
      'Cache-Control': 'no-store',
      'Access-Control-Allow-Origin': '*'
    });
    res.end(WEB_CLIENT_HTML);
    return;
  }

  if (reqPath === '/' || reqPath === '/index.html') {
    res.writeHead(200, {
      'Content-Type': 'text/html; charset=utf-8',
      'Cache-Control': 'no-store'
    });
    res.end(WEB_CLIENT_HTML);
    return;
  }

  res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
  res.end('Not found\n');
});

const linkPreviewCache = new Map(); // url -> { ts, data }
function isBlockedPreviewHost(hostname) {
  const h = String(hostname || '').toLowerCase().trim();
  if (!h || h === 'localhost' || h === '::1' || h.endsWith('.local') || h.endsWith('.internal')) return true;
  if (/^127\.|^10\.|^192\.168\.|^169\.254\.|^0\./.test(h)) return true;
  if (/^172\.(1[6-9]|2\d|3[01])\./.test(h)) return true;
  return false;
}
function decodeHtmlEntities(s) {
  return String(s || '')
    .replace(/&amp;/g, '&').replace(/&lt;/g, '<').replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"').replace(/&#39;/g, "'").replace(/&#x27;/g, "'")
    .replace(/\s+/g, ' ').trim();
}
function extractYouTubeId(u) {
  try {
    const host = u.hostname.toLowerCase().replace(/^www\./, '');
    if (host === 'youtu.be') {
      const id = u.pathname.replace(/^\/+/, '').split('/')[0];
      return /^[A-Za-z0-9_-]{11}$/.test(id) ? id : '';
    }
    if (host === 'youtube.com' || host === 'm.youtube.com') {
      if (u.pathname === '/watch') {
        const id = u.searchParams.get('v') || '';
        return /^[A-Za-z0-9_-]{11}$/.test(id) ? id : '';
      }
      const m = u.pathname.match(/^\/(shorts|embed|live)\/([A-Za-z0-9_-]{11})/);
      if (m) return m[2];
    }
  } catch {}
  return '';
}
async function fetchLinkPreview(rawUrl) {
  const clean = String(rawUrl || '').trim();
  if (!clean || clean.length > 1024) return { ok: false, error: 'Ugyldig URL' };
  let u;
  try { u = new URL(clean); } catch { return { ok: false, error: 'Ugyldig URL' }; }
  if (u.protocol !== 'http:' && u.protocol !== 'https:') return { ok: false, error: 'Kun http/https' };
  if (isBlockedPreviewHost(u.hostname)) return { ok: false, error: 'Blokkert vert' };

  const cached = linkPreviewCache.get(clean);
  if (cached && Date.now() - cached.ts < 30 * 60 * 1000) return cached.data;

  const cacheSet = (data) => {
    linkPreviewCache.set(clean, { ts: Date.now(), data });
    if (linkPreviewCache.size > 200) {
      const firstKey = linkPreviewCache.keys().next().value;
      if (firstKey) linkPreviewCache.delete(firstKey);
    }
    return data;
  };

  const ytId = extractYouTubeId(u);
  if (ytId) {
    let title = 'YouTube-video';
    try {
      const oembed = await fetchTextUrl(`https://www.youtube.com/oembed?url=${encodeURIComponent('https://www.youtube.com/watch?v=' + ytId)}&format=json`, 3500);
      const parsed = JSON.parse(oembed);
      if (parsed && parsed.title) title = String(parsed.title).slice(0, 140);
    } catch {}
    return cacheSet({
      ok: true,
      kind: 'youtube',
      videoId: ytId,
      url: clean,
      siteName: 'YouTube',
      title,
      image: `https://i.ytimg.com/vi/${ytId}/hqdefault.jpg`
    });
  }

  if (/\.(mp4|webm|mov|m4v)(\?.*)?$/i.test(u.pathname)) {
    return cacheSet({ ok: true, kind: 'video', url: clean, siteName: u.hostname });
  }
  if (/\.(mp3|wav|ogg|m4a|opus|aac)(\?.*)?$/i.test(u.pathname)) {
    return cacheSet({ ok: true, kind: 'audio', url: clean, siteName: u.hostname });
  }

  try {
    const html = await new Promise((resolve, reject) => {
      const lib = u.protocol === 'https:' ? https : http;
      const req = lib.get(clean, {
        headers: { 'User-Agent': 'Mozilla/5.0 (compatible; MinChatPreview/1.0)', 'Accept': 'text/html,application/xhtml+xml' },
        timeout: 4500
      }, (resp) => {
        if (resp.statusCode >= 300 && resp.statusCode < 400 && resp.headers.location) {
          resp.resume();
          resolve('');
          return;
        }
        const ct = String(resp.headers['content-type'] || '').toLowerCase();
        if (!ct.includes('text/html') && !ct.includes('application/xhtml')) {
          resp.resume();
          resolve('');
          return;
        }
        let buf = '';
        resp.setEncoding('utf8');
        resp.on('data', (chunk) => {
          buf += chunk;
          if (buf.length > 180 * 1024) { try { resp.destroy(); } catch {} resolve(buf); }
        });
        resp.on('end', () => resolve(buf));
      });
      req.on('timeout', () => { req.destroy(); reject(new Error('timeout')); });
      req.on('error', reject);
    });
    if (!html) return cacheSet({ ok: false });

    const pickMeta = (names) => {
      for (const n of names) {
        const rx1 = new RegExp(`<meta[^>]+(?:property|name)=["']${n}["'][^>]+content=["']([^"']+)["']`, 'i');
        const rx2 = new RegExp(`<meta[^>]+content=["']([^"']+)["'][^>]+(?:property|name)=["']${n}["']`, 'i');
        const m = html.match(rx1) || html.match(rx2);
        if (m && m[1]) return decodeHtmlEntities(m[1]);
      }
      return '';
    };
    let title = pickMeta(['og:title', 'twitter:title']);
    if (!title) {
      const tm = html.match(/<title[^>]*>([\s\S]*?)<\/title>/i);
      if (tm && tm[1]) title = decodeHtmlEntities(tm[1]);
    }
    const description = pickMeta(['og:description', 'twitter:description', 'description']).slice(0, 220);
    let image = pickMeta(['og:image', 'twitter:image']);
    if (image && !/^https?:\/\//i.test(image)) {
      try { image = new URL(image, clean).toString(); } catch { image = ''; }
    }
    const siteName = pickMeta(['og:site_name']) || u.hostname.replace(/^www\./, '');
    if (!title && !description && !image) return cacheSet({ ok: false });
    return cacheSet({
      ok: true,
      kind: 'card',
      url: clean,
      title: title.slice(0, 140),
      description,
      image: image.slice(0, 500),
      siteName: siteName.slice(0, 60)
    });
  } catch {
    return cacheSet({ ok: false });
  }
}

const wss = new WebSocketServer({ server, maxPayload: 75 * 1024 * 1024 });

function safeSend(ws, obj) {
  if (ws.readyState === WebSocket.OPEN) {
    try {
      const payload = typeof obj === 'string' ? obj : JSON.stringify(obj);
      ws.send(payload);
      ensureCloudMetrics().allTimeWsBytesOut += Buffer.byteLength(payload, 'utf8');
    } catch { }
  }
}

function sendToAdmins(obj) {
  const payload = JSON.stringify(obj);
  for (const c of wss.clients) {
    if (c.meta && c.meta.role === 'admin' && c.meta.adminUnlocked === true && c.meta.status === 'approved') {
      safeSend(c, payload);
    }
  }
}

function broadcastToAllApproved(obj) {
  const payload = JSON.stringify(obj);
  for (const c of wss.clients) {
    if (c.meta && c.meta.status === 'approved') {
      safeSend(c, payload);
    }
  }
}

// Mask admin role so non-admins NEVER see any difference between admin and a normal user!
function publicRoleFor(role, viewerIsAdmin) {
  if (viewerIsAdmin) return role;
  return role === 'admin' ? 'verified' : role;
}

function canAccessChannel(meta, channel) {
  if (!meta || meta.status !== 'approved') return false;
  if (getPublicChannels().includes(channel)) return true;
  const custom = state.customChannels[channel];
  if (!custom) return false;
  // Admin can silently access/read all custom channels without ever being listed as a member
  if (meta.role === 'admin') return true;
  if (custom.ownerDeviceId === meta.deviceId) return true;
  return Array.isArray(custom.members) && custom.members.includes(meta.deviceId);
}

function effectiveHeartbeatFor(deviceId) {
  if (!state.settings.heartbeatEnabled) return false;
  if (deviceId && state.heartbeatOffDevices[deviceId]) return false;
  return true;
}

function effectiveCooldownSec(channel) {
  const g = Math.max(0, Number(state.cooldowns.global) || 0);
  const c = Math.max(0, Number((state.cooldowns.channels && state.cooldowns.channels[channel]) || 0));
  return Math.max(g, c);
}

function pushConfigToClient(ws) {
  if (!ws.meta) return;
  safeSend(ws, {
    type: 'config_push',
    heartbeatEnabled: effectiveHeartbeatFor(ws.meta.deviceId),
    globalHeartbeatEnabled: state.settings.heartbeatEnabled,
    heartbeatSec: state.settings.heartbeatSec,
    maxFileSizeMb: getMaxFileSizeMb(),
    accessMode: state.settings.accessMode,
    role: ws.meta.role,
    status: ws.meta.status,
    muted: !!(ws.meta.deviceId && state.mutedDevices[ws.meta.deviceId]),
    fingerprint: ws.meta.fingerprint || '',
    handle: ws.meta.handle || '',
    cooldowns: state.cooldowns,
    updater: state.updater,
    announcement: state.announcement
  });
}

function broadcastUpdaterAndAnnouncement() {
  const payload = {
    type: 'updater_push',
    serverVersion: SERVER_VERSION,
    updater: state.updater,
    announcement: state.announcement
  };
  for (const c of wss.clients) {
    safeSend(c, payload);
  }
}

function broadcastCooldowns() {
  broadcastToAllApproved({
    type: 'cooldown_update',
    cooldowns: state.cooldowns
  });
}

function getOnlineByDevice() {
  const map = new Map();
  for (const c of wss.clients) {
    if (c.meta && c.meta.status === 'approved' && c.meta.deviceId) {
      map.set(c.meta.deviceId, c.meta);
    }
  }
  return map;
}

function getDisplayName(deviceId, onlineMap) {
  if (onlineMap && onlineMap.has(deviceId)) return onlineMap.get(deviceId).user;
  if (state.knownDevices[deviceId] && state.knownDevices[deviceId].user) return state.knownDevices[deviceId].user;
  return 'Bruker';
}

function getHandleFor(deviceId, onlineMap) {
  if (state.handles[deviceId]) return state.handles[deviceId];
  if (onlineMap && onlineMap.has(deviceId) && onlineMap.get(deviceId).handle) return onlineMap.get(deviceId).handle;
  if (state.knownDevices[deviceId] && state.knownDevices[deviceId].handle) return state.knownDevices[deviceId].handle;
  return '';
}

function resolveUserDeviceId(query, excludeDeviceId) {
  const raw = String(query || '').trim();
  if (!raw) return '';
  // Direct deviceId match
  if (state.knownDevices[raw] && raw !== excludeDeviceId) return raw;
  // Exact @handle match (highest priority!)
  const cleanHandle = raw.replace(/^@+/, '').toLowerCase();
  if (state.handleOwners[cleanHandle] && state.handleOwners[cleanHandle] !== excludeDeviceId) {
    return state.handleOwners[cleanHandle];
  }
  const lower = raw.toLowerCase();
  // Online display name match
  for (const c of wss.clients) {
    if (c.meta && c.meta.status === 'approved' && c.meta.deviceId !== excludeDeviceId) {
      if (String(c.meta.user || '').toLowerCase() === lower) return c.meta.deviceId;
    }
  }
  // Known devices display name match
  for (const [dId, kn] of Object.entries(state.knownDevices)) {
    if (dId !== excludeDeviceId && String(kn.user || '').toLowerCase() === lower) return dId;
  }
  return '';
}

function sendSocialState(ws) {
  if (!ws.meta || ws.meta.status !== 'approved' || !ws.meta.deviceId) return;
  const myId = ws.meta.deviceId;
  const isAdmin = ws.meta.role === 'admin';
  const onlineMap = getOnlineByDevice();
  const myFriends = Array.isArray(state.friends[myId]) ? state.friends[myId] : [];
  const myReqs = (Array.isArray(state.friendRequests[myId]) ? state.friendRequests[myId] : []).map((r) => ({
    ...r,
    fromUser: getDisplayName(r.fromDeviceId, onlineMap) || r.fromUser,
    fromHandle: getHandleFor(r.fromDeviceId, onlineMap) || r.fromHandle || ''
  }));

  const hideAdminOnline = isAdminInvisible() && !isAdmin;
  const users = [];
  const seen = new Set();
  for (const [devId, m] of onlineMap.entries()) {
    seen.add(devId);
    const isThisAdmin = !!(m.isAdminAccount || m.handle === ADMIN_HANDLE);
    users.push({
      deviceId: devId,
      deviceTag: deviceTagFor(devId),
      user: m.user,
      handle: getHandleFor(devId, onlineMap),
      color: m.color,
      avatar: getAvatarFor(devId),
      bio: getBioFor(devId),
      role: publicRoleFor(m.role, isAdmin),
      online: (hideAdminOnline && isThisAdmin) ? false : true
    });
  }
  for (const fId of myFriends) {
    if (seen.has(fId)) continue;
    const kn = state.knownDevices[fId];
    if (kn) {
      seen.add(fId);
      users.push({
        deviceId: fId,
        deviceTag: deviceTagFor(fId),
        user: kn.user || 'Venn',
        handle: getHandleFor(fId, onlineMap),
        color: kn.color || '#949BA4',
        avatar: getAvatarFor(fId),
        bio: getBioFor(fId),
        role: 'verified',
        online: false
      });
    }
  }
  // Include all other registered accounts in mention/avatar lookup without leaking private data
  const avatars = {};
  for (const [accId, acc] of Object.entries(state.accounts)) {
    if (acc && typeof acc.avatar === 'string' && acc.avatar) avatars[accId] = acc.avatar;
    if (!seen.has(accId) && acc && acc.handle && !state.bannedDevices[accId]) {
      seen.add(accId);
      users.push({
        deviceId: accId,
        deviceTag: deviceTagFor(accId),
        user: acc.displayName || acc.handle,
        handle: acc.handle,
        color: acc.color || '#949BA4',
        avatar: acc.avatar || '',
        bio: typeof acc.bio === 'string' ? acc.bio : '',
        role: 'verified',
        online: false
      });
    }
  }

  // Visible custom channels for this user (ONLY ones they own or were invited to — NEVER leak other private channels to non-admins!)
  const visibleChannels = [];
  for (const ch of Object.values(state.customChannels)) {
    const isOwner = ch.ownerDeviceId === myId;
    const isMember = Array.isArray(ch.members) && ch.members.includes(myId);
    if (isOwner || isMember) {
      visibleChannels.push({
        name: ch.name,
        ownerDeviceId: ch.ownerDeviceId,
        ownerName: getDisplayName(ch.ownerDeviceId, onlineMap),
        ownerHandle: getHandleFor(ch.ownerDeviceId, onlineMap),
        isOwner,
        members: (ch.members || []).map((id) => ({
          deviceId: id,
          deviceTag: deviceTagFor(id),
          user: getDisplayName(id, onlineMap),
          handle: getHandleFor(id, onlineMap)
        }))
      });
    }
  }

  safeSend(ws, {
    type: 'social_state',
    myDeviceId: myId,
    myDeviceTag: deviceTagFor(myId),
    myHandle: getHandleFor(myId, onlineMap),
    users,
    avatars,
    friends: myFriends,
    requests: myReqs,
    publicChannels: getPublicChannels(),
    customChannels: visibleChannels,
    cooldowns: state.cooldowns
  });
}

function broadcastSocialStates() {
  for (const c of wss.clients) {
    if (c.meta && c.meta.status === 'approved' && c.meta.deviceId) {
      sendSocialState(c);
    }
  }
}

function clearTypingFor(ws) {
  if (!ws || !ws.meta || !ws.meta.typingTarget) return;
  const prev = ws.meta.typingTarget;
  ws.meta.typingTarget = null;
  if (prev.scope === 'dm' && prev.toDeviceId) {
    for (const c of wss.clients) {
      if (c.meta && c.meta.status === 'approved' && c.meta.deviceId === prev.toDeviceId) {
        safeSend(c, {
          type: 'typing',
          scope: 'dm',
          fromDeviceId: ws.meta.deviceId,
          user: ws.meta.user,
          handle: ws.meta.handle || '',
          active: false
        });
      }
    }
  } else if (prev.scope === 'channel' && prev.channel) {
    for (const c of wss.clients) {
      if (c === ws || !c.meta || c.meta.status !== 'approved') continue;
      if (!canAccessChannel(c.meta, prev.channel)) continue;
      safeSend(c, {
        type: 'typing',
        scope: 'channel',
        channel: prev.channel,
        fromDeviceId: ws.meta.deviceId,
        user: ws.meta.user,
        handle: ws.meta.handle || '',
        active: false
      });
    }
  }
}

function formatChatPayload(m, viewerIsAdmin, liveFile) {
  return {
    type: 'chat',
    seq: Number(m.seq) || 0,
    msgId: m.msgId,
    channel: m.channel,
    user: m.user,
    handle: m.handle || getHandleFor(m.deviceId),
    deviceTag: m.deviceTag || deviceTagFor(m.deviceId),
    color: m.color,
    role: publicRoleFor(m.role, viewerIsAdmin),
    deviceId: m.deviceId || '',
    text: m.text,
    edited: !!m.edited,
    editedAt: m.editedAt || '',
    replyTo: m.replyTo || null,
    reactions: m.reactions || {},
    gif: m.gif || null,
    poll: m.poll || null,
    file: liveFile !== undefined ? liveFile : (m.file ? { ...stripFileData(m.file), inRam: !!(m.file.hash && ramMediaCache.has(m.file.hash)) } : null),
    time: m.time,
    isoTime: m.isoTime,
    unixMs: msgUnixMs(m)
  };
}

function formatDmPayload(m, viewerIsAdmin, liveFile) {
  return {
    type: 'dm',
    seq: Number(m.seq) || 0,
    msgId: m.msgId,
    fromDeviceId: m.fromDeviceId,
    toDeviceId: m.toDeviceId,
    user: m.user,
    handle: m.handle || getHandleFor(m.fromDeviceId),
    deviceTag: m.deviceTag || deviceTagFor(m.fromDeviceId),
    color: m.color,
    role: publicRoleFor(m.role, viewerIsAdmin),
    text: m.text,
    edited: !!m.edited,
    editedAt: m.editedAt || '',
    replyTo: m.replyTo || null,
    reactions: m.reactions || {},
    gif: m.gif || null,
    poll: m.poll || null,
    file: liveFile !== undefined ? liveFile : (m.file ? { ...stripFileData(m.file), inRam: !!(m.file.hash && ramMediaCache.has(m.file.hash)) } : null),
    time: m.time,
    isoTime: m.isoTime,
    unixMs: msgUnixMs(m)
  };
}

function canPinInScope(meta, scope, targetKey) {
  if (!meta || meta.status !== 'approved') return false;
  if (meta.role === 'admin' || meta.isAdminAccount) return true;
  if (scope === 'dm') return !!targetKey;
  const ch = String(targetKey || '').toLowerCase();
  if (getPublicChannels().includes(ch)) return false; // Public channels: admin-only pinning
  const custom = state.customChannels[ch];
  if (!custom) return false;
  return custom.ownerDeviceId === meta.deviceId || (Array.isArray(custom.members) && custom.members.includes(meta.deviceId));
}

function getViewerCutoffMs(meta, scope, ch) {
  if (!meta) return Date.now();
  if (meta.role === 'admin') return 0;
  let cutoff = Number(meta.firstJoinedMs) || Date.now();
  if (scope === 'channel' && ch) {
    const custom = state.customChannels[ch];
    if (custom && custom.memberJoinedMs && typeof custom.memberJoinedMs[meta.deviceId] === 'number') {
      cutoff = Math.max(cutoff, custom.memberJoinedMs[meta.deviceId]);
    }
  }
  return cutoff;
}

function resolvePinsForScope(scope, key, list, cutoffMs = 0) {
  const scopeKey = scope === 'dm' ? ('dm:' + key) : key;
  const ids = Array.isArray(state.pins[scopeKey]) ? state.pins[scopeKey] : [];
  if (!ids.length) return [];
  const byId = new Map();
  for (const m of (list || [])) { if (m && m.msgId) byId.set(m.msgId, m); }
  const out = [];
  for (const id of ids) {
    const m = byId.get(id);
    if (!m) continue;
    if (cutoffMs > 0 && msgUnixMs(m) < cutoffMs) continue;
    out.push({
      msgId: m.msgId,
      seq: Number(m.seq) || 0,
      user: m.user || 'Bruker',
      handle: m.handle || getHandleFor(m.deviceId || m.fromDeviceId),
      color: m.color || '#dbdee1',
      text: m.poll ? `📊 ${m.poll.question}` : (m.text || (m.gif ? '[GIF]' : (m.file ? `[Fil: ${m.file.name}]` : ''))),
      time: m.time || '',
      unixMs: msgUnixMs(m)
    });
  }
  return out;
}

// Discord-style on-demand history pagination: ONLY sends the requested slice (default 20 msgs)!
function sendHistoryPage(ws, { scope, channel, peerDeviceId, beforeSeq = 0, afterSeq = 0, oldestCachedSeq = 0, limit = HISTORY_PAGE_SIZE }) {
  if (!ws.meta || ws.meta.status !== 'approved') return;
  const isAdmin = ws.meta.role === 'admin';
  const myId = ws.meta.deviceId;
  const cursorBefore = Number(beforeSeq) || 0;
  const cursorAfter = Number(afterSeq) || 0;
  const pageLimit = Math.max(1, Math.min(cursorAfter > 0 ? 150 : 25, Number(limit) || HISTORY_PAGE_SIZE));

  if (scope === 'dm') {
    const peerId = String(peerDeviceId || '').trim();
    if (!peerId) return;
    const rk = dmRoomKey(myId, peerId);
    const all = dmHistory.get(rk) || [];
    const cutoffMs = getViewerCutoffMs(ws.meta, 'dm', '');
    const visible = isAdmin ? all : all.filter((m) => msgUnixMs(m) >= cutoffMs);
    if (cursorAfter > 0) {
      const newer = visible.filter((m) => (Number(m.seq) || 0) > cursorAfter);
      const slice = newer.slice(-pageLimit);
      const refOldest = Number(oldestCachedSeq) || (slice.length ? (Number(slice[0].seq) || 0) : cursorAfter);
      const hasMore = visible.some((m) => (Number(m.seq) || 0) < refOldest);
      safeSend(ws, {
        type: 'history_page',
        scope: 'dm',
        peerDeviceId: peerId,
        prepend: false,
        delta: true,
        hasMore,
        oldestSeq: refOldest,
        messages: slice.map((m) => formatDmPayload(m, isAdmin, undefined))
      });
      return;
    }
    const eligible = cursorBefore > 0 ? visible.filter((m) => (Number(m.seq) || 0) < cursorBefore) : visible;
    const startIdx = Math.max(0, eligible.length - pageLimit);
    const slice = eligible.slice(startIdx);
    const hasMore = startIdx > 0;
    const oldestSeq = slice.length ? (Number(slice[0].seq) || 0) : cursorBefore;
    safeSend(ws, {
      type: 'history_page',
      scope: 'dm',
      peerDeviceId: peerId,
      prepend: cursorBefore > 0,
      hasMore,
      oldestSeq,
      messages: slice.map((m) => formatDmPayload(m, isAdmin, undefined))
    });
    return;
  }

  const ch = typeof channel === 'string' && channel.startsWith('#') ? channel.slice(0, 32).toLowerCase() : '#general-1';
  if (!canAccessChannel(ws.meta, ch)) return;
  const all = channelHistory.get(ch) || [];
  const cutoffMs = getViewerCutoffMs(ws.meta, 'channel', ch);
  const visible = isAdmin ? all : all.filter((m) => msgUnixMs(m) >= cutoffMs);

  if (cursorAfter > 0) {
    const newer = visible.filter((m) => (Number(m.seq) || 0) > cursorAfter);
    const slice = newer.slice(-pageLimit);
    const refOldest = Number(oldestCachedSeq) || (slice.length ? (Number(slice[0].seq) || 0) : cursorAfter);
    const hasMore = visible.some((m) => (Number(m.seq) || 0) < refOldest);
    safeSend(ws, {
      type: 'history_page',
      scope: 'channel',
      channel: ch,
      prepend: false,
      delta: true,
      hasMore,
      oldestSeq: refOldest,
      messages: slice.map((m) => formatChatPayload(m, isAdmin, undefined))
    });
    return;
  }

  const eligible = cursorBefore > 0 ? visible.filter((m) => (Number(m.seq) || 0) < cursorBefore) : visible;
  const startIdx = Math.max(0, eligible.length - pageLimit);
  const slice = eligible.slice(startIdx);
  const hasMore = startIdx > 0;
  const oldestSeq = slice.length ? (Number(slice[0].seq) || 0) : cursorBefore;

  safeSend(ws, {
    type: 'history_page',
    scope: 'channel',
    channel: ch,
    prepend: cursorBefore > 0,
    hasMore,
    oldestSeq,
    messages: slice.map((m) => formatChatPayload(m, isAdmin, undefined))
  });
}

function replayHistoryToClient(ws) {
  if (!ws.meta || ws.meta.status !== 'approved') return;
  // On boot/connect, ONLY load the latest 20 messages of the user's active channel (other channels load on demand!)
  const activeCh = (ws.meta.channel && canAccessChannel(ws.meta, ws.meta.channel)) ? ws.meta.channel : '#general-1';
  sendHistoryPage(ws, { scope: 'channel', channel: activeCh, beforeSeq: 0, limit: HISTORY_PAGE_SIZE });
}

function purgeUserAccount(targetDev, actorLabel, keepBan = true) {
  if (!targetDev) return false;
  const oldHandle = state.handles[targetDev] || (state.accounts[targetDev] && state.accounts[targetDev].handle) || '';
  if (oldHandle === ADMIN_HANDLE) return false; // Never purge the admin handle!
  const oldUser = (state.accounts[targetDev] && state.accounts[targetDev].displayName)
    || (state.knownDevices[targetDev] && state.knownDevices[targetDev].user)
    || 'Bruker';

  if (oldHandle && state.handleOwners[oldHandle] === targetDev) {
    delete state.handleOwners[oldHandle];
  }
  delete state.accounts[targetDev];
  for (const [tk, s] of Object.entries(state.sessions)) {
    if (s && s.accountId === targetDev) delete state.sessions[tk];
  }
  delete state.handles[targetDev];
  delete state.knownDevices[targetDev];
  delete state.trustedDevices[targetDev];
  delete state.verifiedDevices[targetDev];
  delete state.mutedDevices[targetDev];
  delete state.heartbeatOffDevices[targetDev];
  if (!keepBan) delete state.bannedDevices[targetDev];

  // Remove from all friends & friend requests
  delete state.friends[targetDev];
  delete state.friendRequests[targetDev];
  for (const [uid, arr] of Object.entries(state.friends)) {
    if (Array.isArray(arr)) state.friends[uid] = arr.filter((id) => id !== targetDev);
  }
  for (const [uid, arr] of Object.entries(state.friendRequests)) {
    if (Array.isArray(arr)) state.friendRequests[uid] = arr.filter((r) => r.fromDeviceId !== targetDev);
  }

  // Remove owned private channels & remove from member lists of other private channels
  for (const [slug, ch] of Object.entries(state.customChannels)) {
    if (ch.ownerDeviceId === targetDev) {
      delete state.customChannels[slug];
      channelHistory.delete(slug);
      if (state.cooldowns.channels) delete state.cooldowns.channels[slug];
    } else if (Array.isArray(ch.members)) {
      ch.members = ch.members.filter((id) => id !== targetDev);
      if (ch.memberJoinedMs) delete ch.memberJoinedMs[targetDev];
    }
  }

  appendVaultRecord({
    seq: nextSeq++,
    type: 'system',
    channel: '#general-1',
    user: actorLabel || 'SYSTEM',
    handle: '',
    deviceId: targetDev,
    text: `[Bruker slettet: ${oldUser}${oldHandle ? ' (@' + oldHandle + ')' : ''} av ${actorLabel || 'SYSTEM'}]`,
    time: formatShortTime(),
    isoTime: formatIsoNow(),
    unixMs: Date.now()
  });

  // Disconnect active sockets of the deleted account
  for (const c of wss.clients) {
    if (c.meta && c.meta.deviceId === targetDev) {
      c.meta.status = 'deleted';
      safeSend(c, {
        type: 'account_deleted',
        text: 'Brukerkontoen din ble slettet.'
      });
      setTimeout(() => { try { c.close(); } catch { } }, 120);
    }
  }

  saveState();
  broadcastSocialStates();
  broadcastAdminState();
  return true;
}

function buildAdminStateSnapshot() {
  const activeByDevice = new Set();
  const onlineMap = getOnlineByDevice();
  const multiReport = computeMultiAccountReport();
  const clients = [];

  for (const ws of wss.clients) {
    const m = ws.meta;
    if (!m) continue;
    if (m.deviceId) activeByDevice.add(m.deviceId);
    clients.push({
      connId: m.connId,
      online: true,
      status: m.status,
      role: m.role,
      user: m.user,
      handle: m.handle || getHandleFor(m.deviceId, onlineMap),
      clientVersion: m.clientVersion || '1.0.0',
      color: m.color,
      deviceId: m.deviceId || '',
      fingerprint: m.fingerprint || 'UKJENT',
      ip: m.ip,
      host: m.host || '',
      channel: m.channel || '#general-1',
      winState: m.winState || 'Synlig',
      connectedAt: m.connectedAt,
      lastHeartbeatIso: m.lastHeartbeatIso || '',
      secondsSincePing: m.lastHeartbeatMs ? Math.max(0, Math.round((Date.now() - m.lastHeartbeatMs) / 1000)) : -1,
      rttMs: m.rttMs || 0,
      heartbeatActive: effectiveHeartbeatFor(m.deviceId),
      muted: !!(m.deviceId && state.mutedDevices[m.deviceId]),
      banned: !!(m.deviceId && state.bannedDevices[m.deviceId]),
      createdDevice: (m.deviceId && state.accounts[m.deviceId] && state.accounts[m.deviceId].createdDevice) || null,
      lastDevice: m.hwInfo || (m.deviceId && state.accounts[m.deviceId] && Array.isArray(state.accounts[m.deviceId].seenDevices) && state.accounts[m.deviceId].seenDevices[0]) || null,
      linkedAccounts: (m.deviceId && multiReport.linkedByAcc.has(m.deviceId)) ? Array.from(multiReport.linkedByAcc.get(m.deviceId)) : []
    });
  }

  for (const [devId, info] of Object.entries(state.knownDevices)) {
    if (activeByDevice.has(devId)) continue;
    const isBanned = !!state.bannedDevices[devId];
    const isTrusted = !!state.trustedDevices[devId];
    const isVerified = !!state.verifiedDevices[devId];
    clients.push({
      connId: '',
      online: false,
      status: isBanned ? 'banned' : 'offline',
      role: isTrusted ? 'trusted' : (isVerified ? 'verified' : 'guest'),
      user: info.user || 'Ukjent',
      handle: getHandleFor(devId, onlineMap),
      clientVersion: info.clientVersion || '1.0.0',
      color: info.color || '#949BA4',
      deviceId: devId,
      fingerprint: info.fingerprint || devId.slice(0, 8),
      ip: info.ip || '',
      host: info.host || '',
      channel: info.lastChannel || '-',
      winState: 'Frakoblet',
      connectedAt: '',
      lastHeartbeatIso: info.lastSeenIso || '',
      secondsSincePing: -1,
      rttMs: 0,
      heartbeatActive: effectiveHeartbeatFor(devId),
      muted: !!state.mutedDevices[devId],
      banned: isBanned,
      createdDevice: (state.accounts[devId] && state.accounts[devId].createdDevice) || null,
      lastDevice: (state.accounts[devId] && Array.isArray(state.accounts[devId].seenDevices) && state.accounts[devId].seenDevices[0]) || null,
      linkedAccounts: multiReport.linkedByAcc.has(devId) ? Array.from(multiReport.linkedByAcc.get(devId)) : []
    });
  }

  // All custom channels (stealth visibility ONLY for Admin!)
  const allCustomChannels = Object.values(state.customChannels).map((ch) => ({
    name: ch.name,
    ownerDeviceId: ch.ownerDeviceId,
    ownerName: getDisplayName(ch.ownerDeviceId, onlineMap),
    ownerHandle: getHandleFor(ch.ownerDeviceId, onlineMap),
    members: (ch.members || []).map((id) => ({
      deviceId: id,
      user: getDisplayName(id, onlineMap),
      handle: getHandleFor(id, onlineMap)
    })),
    createdAt: ch.createdAt || '',
    msgCount: (channelHistory.get(ch.name) || []).length,
    cooldownSec: Number((state.cooldowns.channels && state.cooldowns.channels[ch.name]) || 0)
  }));

  // Active DM rooms summary (stealth visibility ONLY for Admin!)
  const dmRooms = [];
  for (const [rk, arr] of dmHistory.entries()) {
    const [a, b] = rk.split('|');
    dmRooms.push({
      key: rk,
      devA: a,
      devB: b,
      nameA: getDisplayName(a, onlineMap),
      handleA: getHandleFor(a, onlineMap),
      nameB: getDisplayName(b, onlineMap),
      handleB: getHandleFor(b, onlineMap),
      msgCount: arr.length
    });
  }

  const nonAdminHandles = Object.values(state.handles).filter((h) => h && h !== ADMIN_HANDLE).length;
  const isFreshEmptyState = nonAdminHandles === 0
    && Object.keys(state.customChannels).length === 0
    && Object.keys(state.friends).length === 0
    && Object.keys(state.bannedDevices).length === 0;

  return {
    type: 'admin_state',
    serverMode: 'cloud-relay',
    serverVersion: SERVER_VERSION,
    adminHandle: ADMIN_HANDLE,
    isFreshEmptyState,
    serverTimeIso: formatIsoNow(),
    totalVaultRecords: vault.length,
    cloudStorage: buildCloudStatusForAdmin(),
    settings: state.settings,
    updater: state.updater,
    announcement: state.announcement,
    cooldowns: state.cooldowns,
    invites: Object.values(state.invites),
    publicChannels: getPublicChannels(),
    adminAppearOffline: isAdminInvisible(),
    multiAccountGroups: multiReport.groups,
    multiAccountLogs: Array.isArray(state.multiAccountLogs) ? state.multiAccountLogs.slice(0, 60) : [],
    customChannels: allCustomChannels,
    dmRooms,
    clients
  };
}

function broadcastAdminState() {
  sendToAdmins(buildAdminStateSnapshot());
}

function broadcastChatOrSystem(record, liveFile) {
  for (const c of wss.clients) {
    if (!c.meta || c.meta.status !== 'approved') continue;
    if (!canAccessChannel(c.meta, record.channel)) continue;
    const isAdmin = c.meta.role === 'admin';
    if (record.type === 'chat') {
      safeSend(c, formatChatPayload(record, isAdmin, liveFile || null));
    } else if (record.type === 'system') {
      safeSend(c, {
        type: 'system',
        msgId: record.msgId,
        channel: record.channel,
        text: record.text,
        time: record.time,
        isoTime: record.isoTime,
        unixMs: msgUnixMs(record)
      });
    }
  }
}

function recordAndBroadcastSystem(channel, text, actorMeta) {
  const seq = nextSeq++;
  const rec = {
    seq,
    msgId: `${Date.now()}-${seq}`,
    type: 'system',
    channel: channel || '#general-1',
    user: actorMeta ? actorMeta.user : 'SYSTEM',
    handle: actorMeta ? (actorMeta.handle || '') : '',
    color: '#E5C07B',
    role: actorMeta ? actorMeta.role : 'system',
    deviceId: actorMeta ? actorMeta.deviceId : '',
    fingerprint: actorMeta ? actorMeta.fingerprint : 'SYSTEM',
    ip: actorMeta ? actorMeta.ip : '',
    host: actorMeta ? actorMeta.host : '',
    text,
    time: formatShortTime(),
    isoTime: formatIsoNow(),
    unixMs: Date.now()
  };
  appendVaultRecord(rec);
  broadcastChatOrSystem(rec, null);
}

function admitClientSession(ws, newRole, announceText, opts = {}) {
  ws.meta.role = newRole;
  ws.meta.status = 'approved';
  ws.meta.lastHeartbeatMs = Date.now();
  ws.meta.lastHeartbeatIso = formatIsoNow();

  const lockedHandle = state.handles[ws.meta.deviceId] || '';
  ws.meta.handle = lockedHandle;

  const authMsg = {
    type: 'auth_status',
    status: 'approved',
    role: newRole,
    deviceId: ws.meta.deviceId,
    deviceTag: deviceTagFor(ws.meta.deviceId),
    fingerprint: ws.meta.fingerprint,
    handle: lockedHandle,
    needsHandle: !lockedHandle,
    user: ws.meta.user,
    color: ws.meta.color,
    avatar: getAvatarFor(ws.meta.deviceId),
    bio: getBioFor(ws.meta.deviceId),
    profileNotes: (ws.meta.deviceId && state.accounts[ws.meta.deviceId] && state.accounts[ws.meta.deviceId].profileNotes) || {},
    firstJoinedMs: Number(ws.meta.firstJoinedMs) || Date.now(),
    chatClearEpoch: Number(state.chatClearEpoch) || 0,
    serverVersion: SERVER_VERSION,
    updater: state.updater,
    announcement: state.announcement,
    cooldowns: state.cooldowns,
    heartbeatEnabled: effectiveHeartbeatFor(ws.meta.deviceId),
    heartbeatSec: state.settings.heartbeatSec,
    maxFileSizeMb: getMaxFileSizeMb(),
    text: ''
  };
  if (ws.meta.isAdminAccount) authMsg.uOk = true;
  safeSend(ws, authMsg);

  pushConfigToClient(ws);
  if (!opts.skipInitialReplay) replayHistoryToClient(ws);
  broadcastSocialStates();

  if (announceText) {
    recordAndBroadcastSystem('#general-1', announceText, ws.meta);
  }
}

wss.on('connection', (ws, req) => {
  const forwarded = req.headers['x-forwarded-for'];
  const rawIp = (typeof forwarded === 'string' ? forwarded.split(',')[0].trim() : req.socket.remoteAddress) || 'ukjent';
  const cleanIp = rawIp.replace(/^::ffff:/, '');
  const cookieToken = parseCookies(req).chat_session || '';

  ws.isAlive = true;
  ws.cookieSessionToken = cookieToken;
  ws.on('pong', () => { ws.isAlive = true; });

  const connId = `c${nextConnNum++}`;
  const nonce = crypto.randomBytes(32).toString('hex');

  const originHeader = String(req.headers.origin || '').trim();
  const uaDeviceInfo = describeUserAgent(req.headers['user-agent'] || '');

  ws.meta = {
    connId,
    nonce,
    origin: originHeader,
    ip: cleanIp,
    user: 'Kobler til...',
    handle: '',
    clientVersion: SERVER_VERSION,
    color: '#3498DB',
    channel: '#general-1',
    host: uaDeviceInfo,
    deviceInfo: uaDeviceInfo,
    winState: 'Synlig',
    deviceId: '',
    fingerprint: 'VENTER',
    role: 'unverified',
    isAdminAccount: false,
    adminUnlocked: false,
    adminUnlockNonce: '',
    adminUnlockExp: 0,
    unlockFailCount: 0,
    unlockFailWindowMs: 0,
    status: 'handshaking',
    typingTarget: null,
    connectedAt: formatIsoNow(),
    lastHeartbeatMs: Date.now(),
    lastHeartbeatIso: formatIsoNow(),
    rttMs: 0
  };

  safeSend(ws, {
    type: 'hello_challenge',
    nonce,
    serverMode: 'cloud-relay',
    serverVersion: SERVER_VERSION,
    serverBootId: SERVER_BOOT_ID,
    accessMode: state.settings.accessMode,
    heartbeatEnabled: state.settings.heartbeatEnabled,
    heartbeatSec: state.settings.heartbeatSec,
    maxFileSizeMb: getMaxFileSizeMb(),
    updater: state.updater,
    announcement: state.announcement,
    cooldowns: state.cooldowns
  });

  ws.on('message', (raw) => {
    if (raw) ensureCloudMetrics().allTimeWsBytesIn += (typeof raw === 'string' ? Buffer.byteLength(raw, 'utf8') : (raw.length || 0));
    let msg;
    try { msg = JSON.parse(raw.toString('utf8')); } catch { return; }
    if (!msg || typeof msg.type !== 'string') return;

    if (msg.type === 'ping') {
      safeSend(ws, { type: 'pong', ts: msg.ts || Date.now() });
      return;
    }

    // v3 Session Token Authentication (stays logged in permanently until logout!)
    if (msg.type === 'session_auth') {
      if (ws.meta.status === 'approved') return;
      const token = String(msg.token || ws.cookieSessionToken || '').trim();
      const found = getSessionAccount(token);
      if (!found) {
        ws.meta.status = 'logged_out';
        safeSend(ws, { type: 'auth_status', status: 'logged_out', text: 'Logg inn med brukernavn og passord.' });
        return;
      }

      const acc = found.account;
      const isAdminAcc = acc.handle === ADMIN_HANDLE;
      const clientVersion = String(msg.clientVersion || SERVER_VERSION).trim().slice(0, 20) || SERVER_VERSION;
      const channel = typeof msg.channel === 'string' && msg.channel.startsWith('#') ? msg.channel.slice(0, 32) : '#general-1';
      const rawHost = String(msg.host || '').trim().slice(0, 40);
      const host = (rawHost && rawHost.toLowerCase() !== 'web') ? `${rawHost} (${ws.meta.deviceInfo || 'Web'})`.slice(0, 64) : (ws.meta.deviceInfo || 'Web');

      if (state.bannedDevices[acc.accountId] && !isAdminAcc) {
        safeSend(ws, { type: 'auth_status', status: 'banned', text: 'Denne kontoen er utestengt.' });
        ws.close();
        broadcastAdminState();
        return;
      }

      ws.meta.deviceId = acc.accountId;
      ws.meta.fingerprint = `${acc.accountId.slice(0, 4).toUpperCase()}-${acc.accountId.slice(4, 8).toUpperCase()}`;
      ws.meta.handle = acc.handle;
      ws.meta.user = acc.displayName;
      ws.meta.color = acc.color || '#3498DB';
      ws.meta.channel = channel;
      ws.meta.host = host;
      ws.meta.clientVersion = clientVersion;
      ws.meta.firstJoinedMs = acc.firstJoinedMs || Date.now();
      ws.meta.sessionToken = token;
      ws.meta.isAdminAccount = isAdminAcc;
      ws.meta.adminUnlocked = false; // ALWAYS locked until Alt+U + verified private password file!

      if (msg.hwInfo && typeof msg.hwInfo === 'object') {
        const cleanHw = sanitizeHwInfo(msg.hwInfo, null);
        cleanHw.ip = ws.meta.ip;
        cleanHw.ua = ws.meta.deviceInfo || '';
        ws.meta.hwInfo = cleanHw;
        recordAccountDevice(acc, cleanHw, false);
      }
      acc.lastSeenIso = formatIsoNow();
      syncKnownDeviceFromAccount(acc, { clientVersion, ip: ws.meta.ip, host, lastChannel: channel });
      saveState();

      // Start as normal trusted/verified session — zero admin UI or admin perms until RSA-2048 password file verified!
      const role = (isAdminAcc || state.trustedDevices[acc.accountId]) ? 'trusted' : 'verified';
      admitClientSession(ws, role, '', { skipInitialReplay: !!msg.skipInitialReplay });

      safeSend(ws, {
        type: 'gif_favorites_sync',
        favorites: Array.isArray(acc.gifFavorites) ? acc.gifFavorites : []
      });

      broadcastAdminState();
      return;
    }

    // Legacy v1/v2 clients -> tell them to refresh/open the v3 website!
    if (msg.type === 'client_auth') {
      safeSend(ws, { type: 'reload_page', serverVersion: SERVER_VERSION });
      safeSend(ws, {
        type: 'auth_status',
        status: 'rejected',
        text: `Chat er oppgradert til v${SERVER_VERSION} med brukernavn og passord! Last inn nettsiden på nytt: ${PUBLIC_WEB_URL}`
      });
      setTimeout(() => { try { ws.close(); } catch { } }, 150);
      return;
    }

    // Step 1 of Alt+U secure unlock: issue single-use 256-bit challenge (ONLY for @kvartsbuen!)
    if (msg.type === 'admin_unlock_req') {
      if (ws.meta.status !== 'approved' || !ws.meta.isAdminAccount || ws.meta.handle !== ADMIN_HANDLE) return;
      ws.meta.adminUnlockNonce = crypto.randomBytes(32).toString('hex');
      ws.meta.adminUnlockExp = Date.now() + 2 * 60 * 1000;
      safeSend(ws, { type: 'admin_unlock_challenge', nonce: ws.meta.adminUnlockNonce });
      return;
    }

    // Step 2 of Alt+U secure unlock: verify RSA-2048-SHA256 signature from private password file!
    if (msg.type === 'admin_unlock_verify') {
      if (ws.meta.status !== 'approved' || !ws.meta.isAdminAccount || ws.meta.handle !== ADMIN_HANDLE) return;
      const now = Date.now();
      if (now - ws.meta.unlockFailWindowMs > 60000) {
        ws.meta.unlockFailWindowMs = now;
        ws.meta.unlockFailCount = 0;
      }
      if (ws.meta.unlockFailCount >= 5) {
        safeSend(ws, { type: 'admin_unlock_result', ok: false, error: 'For mange feilforsøk. Vent 1 minutt og prøv igjen.' });
        return;
      }
      const expectedNonce = ws.meta.adminUnlockNonce;
      const exp = ws.meta.adminUnlockExp;
      ws.meta.adminUnlockNonce = '';
      ws.meta.adminUnlockExp = 0;
      if (!expectedNonce || !exp || now > exp) {
        safeSend(ws, { type: 'admin_unlock_result', ok: false, error: 'Utfordringen utløp. Prøv på nytt.' });
        return;
      }
      const verified = verifyRsaSha256(ADMIN_PUBKEY_XML, `ADMIN_UNLOCK:${expectedNonce}`, String(msg.sig || ''));
      if (!verified) {
        ws.meta.unlockFailCount++;
        safeSend(ws, { type: 'admin_unlock_result', ok: false, error: 'Feil passordfil! Tilgang avslått.' });
        return;
      }
      ws.meta.unlockFailCount = 0;
      ws.meta.role = 'admin';
      ws.meta.adminUnlocked = true;

      safeSend(ws, { type: 'admin_unlock_result', ok: true });
      if (ADMIN_BUNDLE_OBJ) {
        safeSend(ws, { type: 'admin_ui_bundle', ...ADMIN_BUNDLE_OBJ });
      }
      const missing = vault.slice(-VAULT_PAGE_SIZE);
      if (missing.length > 0) {
        safeSend(ws, {
          type: 'admin_vault_sync',
          records: missing,
          hasMore: vault.length > missing.length,
          oldestSeq: missing[0] ? (Number(missing[0].seq) || 0) : 0
        });
      }
      pushConfigToClient(ws);
      safeSend(ws, buildAdminStateSnapshot());
      return;
    }

    // Lock admin panel manually without logging out of chat
    if (msg.type === 'admin_lock') {
      if (ws.meta.status !== 'approved' || !ws.meta.isAdminAccount) return;
      ws.meta.adminUnlocked = false;
      ws.meta.role = 'trusted';
      ws.meta.adminUnlockNonce = '';
      safeSend(ws, { type: 'admin_locked' });
      pushConfigToClient(ws);
      return;
    }

    if (msg.type === 'heartbeat') {
      ws.meta.lastHeartbeatMs = Date.now();
      ws.meta.lastHeartbeatIso = formatIsoNow();
      let changed = false;
      if (typeof msg.user === 'string' && msg.user.trim()) {
        const chk = validateDisplayName(ws.meta.deviceId, msg.user, ws.meta.role === 'admin' || ws.meta.isAdminAccount);
        if (chk.ok && chk.name !== ws.meta.user) { ws.meta.user = chk.name; changed = true; }
      }
      if (/^#[0-9A-Fa-f]{6}$/.test(msg.color) && msg.color !== ws.meta.color) {
        ws.meta.color = msg.color; changed = true;
      }
      if (typeof msg.channel === 'string' && msg.channel.startsWith('#')) ws.meta.channel = msg.channel.slice(0, 32);
      if (typeof msg.winState === 'string') ws.meta.winState = msg.winState.slice(0, 20);
      if (typeof msg.rttMs === 'number' && msg.rttMs >= 0) ws.meta.rttMs = Math.round(msg.rttMs);

      if (ws.meta.deviceId && state.accounts[ws.meta.deviceId]) {
        state.accounts[ws.meta.deviceId].displayName = ws.meta.user;
        state.accounts[ws.meta.deviceId].color = ws.meta.color;
        state.accounts[ws.meta.deviceId].lastSeenIso = ws.meta.lastHeartbeatIso;
      }
      if (ws.meta.deviceId && state.knownDevices[ws.meta.deviceId]) {
        state.knownDevices[ws.meta.deviceId].user = ws.meta.user;
        state.knownDevices[ws.meta.deviceId].color = ws.meta.color;
        state.knownDevices[ws.meta.deviceId].lastChannel = ws.meta.channel;
        state.knownDevices[ws.meta.deviceId].lastSeenIso = ws.meta.lastHeartbeatIso;
      }

      safeSend(ws, {
        type: 'heartbeat_ack',
        clientTs: msg.clientTs || Date.now(),
        heartbeatEnabled: effectiveHeartbeatFor(ws.meta.deviceId),
        heartbeatSec: state.settings.heartbeatSec
      });
      if (changed) { saveState(); broadcastSocialStates(); }
      broadcastAdminState();
      return;
    }

    if (msg.type === 'admin_cmd') {
      if (ws.meta.role !== 'admin' || ws.meta.adminUnlocked !== true || ws.meta.status !== 'approved') return;
      handleAdminCommand(ws, msg);
      return;
    }

    if (ws.meta.status !== 'approved') return;

    // Self-delete user account (never removes existing ban, never purges Admin)
    if (msg.type === 'delete_self') {
      if (ws.meta.role === 'admin' || ws.meta.handle === ADMIN_HANDLE) {
        safeSend(ws, { type: 'social_notice', text: 'Admin-kontoen kan ikke slettes herfra.' });
        return;
      }
      purgeUserAccount(ws.meta.deviceId, ws.meta.user, true);
      return;
    }

    // Per-account synced GIF Favorites toggle (just like Discord!)
    if (msg.type === 'gif_fav_toggle') {
      const acc = state.accounts[ws.meta.deviceId];
      if (!acc) return;
      const gif = sanitizeGifObj(msg.gif);
      if (!gif) return;
      if (!Array.isArray(acc.gifFavorites)) acc.gifFavorites = [];
      const idx = acc.gifFavorites.findIndex((f) => f.url === gif.url || f.id === gif.id);
      if (idx !== -1) {
        acc.gifFavorites.splice(idx, 1);
      } else {
        acc.gifFavorites.unshift(gif);
        if (acc.gifFavorites.length > MAX_GIF_FAVORITES) acc.gifFavorites.length = MAX_GIF_FAVORITES;
      }
      saveState();
      for (const c of wss.clients) {
        if (c.meta && c.meta.status === 'approved' && c.meta.deviceId === acc.accountId) {
          safeSend(c, { type: 'gif_favorites_sync', favorites: acc.gifFavorites });
        }
      }
      return;
    }

    // Instant live Display Name / color / avatar update (keeps permanent accountId & @handle intact, blocks impersonation!)
    if (msg.type === 'update_profile') {
      const nc = /^#[0-9A-Fa-f]{6}$/.test(msg.color) ? msg.color : ws.meta.color;
      if (typeof msg.user === 'string' && msg.user.trim()) {
        const chk = validateDisplayName(ws.meta.deviceId, msg.user, ws.meta.role === 'admin' || ws.meta.isAdminAccount);
        if (!chk.ok) {
          safeSend(ws, {
            type: 'profile_rejected',
            error: chk.error,
            user: ws.meta.user,
            color: ws.meta.color
          });
          return;
        }
        ws.meta.user = chk.name;
      }
      ws.meta.color = nc;
      let avatarUpdated = false;
      let newAvatar = getAvatarFor(ws.meta.deviceId);
      if (msg.avatar !== undefined) {
        const cleanAv = sanitizeAvatarDataUrl(msg.avatar);
        if (cleanAv === null) {
          safeSend(ws, {
            type: 'profile_rejected',
            error: 'Profilbildet er for stort eller ugyldig format.',
            user: ws.meta.user,
            color: ws.meta.color
          });
          return;
        }
        newAvatar = cleanAv;
        avatarUpdated = true;
      }
      let newBio = getBioFor(ws.meta.deviceId);
      if (typeof msg.bio === 'string') {
        newBio = msg.bio.replace(/[\r\n]+/g, ' ').trim().slice(0, 140);
      }
      if (ws.meta.deviceId && state.accounts[ws.meta.deviceId]) {
        state.accounts[ws.meta.deviceId].displayName = ws.meta.user;
        state.accounts[ws.meta.deviceId].color = ws.meta.color;
        if (avatarUpdated) state.accounts[ws.meta.deviceId].avatar = newAvatar;
        if (typeof msg.bio === 'string') state.accounts[ws.meta.deviceId].bio = newBio;
      }
      if (ws.meta.deviceId && state.knownDevices[ws.meta.deviceId]) {
        state.knownDevices[ws.meta.deviceId].user = ws.meta.user;
        state.knownDevices[ws.meta.deviceId].color = ws.meta.color;
      }
      // Keep all open tabs of this account in sync
      for (const c of wss.clients) {
        if (c.meta && c.meta.deviceId === ws.meta.deviceId) {
          c.meta.user = ws.meta.user;
          c.meta.color = ws.meta.color;
        }
      }
      saveState();
      safeSend(ws, {
        type: 'profile_updated',
        user: ws.meta.user,
        color: ws.meta.color,
        avatar: newAvatar,
        bio: newBio
      });
      broadcastSocialStates();
      broadcastAdminState();
      return;
    }

    // Self-service password change from User Settings modal
    if (msg.type === 'change_password') {
      const acc = ws.meta.deviceId ? state.accounts[ws.meta.deviceId] : null;
      if (!acc) {
        safeSend(ws, { type: 'password_changed', ok: false, error: 'Fant ikke kontoen din.' });
        return;
      }
      const curPw = String(msg.currentPassword || '');
      const newPw = String(msg.newPassword || '');
      if (!verifyPassword(curPw, acc.passwordSalt, acc.passwordHash)) {
        safeSend(ws, { type: 'password_changed', ok: false, error: 'Nåværende passord er feil.' });
        return;
      }
      if (newPw.length < 6 || newPw.length > 128) {
        safeSend(ws, { type: 'password_changed', ok: false, error: 'Nytt passord må være 6–128 tegn.' });
        return;
      }
      const { salt, hash } = hashPassword(newPw);
      acc.passwordSalt = salt;
      acc.passwordHash = hash;
      saveState();
      safeSend(ws, { type: 'password_changed', ok: true });
      return;
    }

    // Live Typing indicator (with automatic cleanup on switch/send/disconnect)
    if (msg.type === 'typing') {
      if (ws.meta.isAdminAccount && isAdminInvisible()) { clearTypingFor(ws); return; }
      const scope = msg.scope === 'dm' ? 'dm' : 'channel';
      const active = !!msg.active;
      if (!active) {
        clearTypingFor(ws);
        return;
      }
      if (scope === 'dm') {
        const toId = String(msg.toDeviceId || '').trim();
        if (!toId || toId === ws.meta.deviceId) return;
        if (ws.meta.typingTarget && (ws.meta.typingTarget.scope !== 'dm' || ws.meta.typingTarget.toDeviceId !== toId)) {
          clearTypingFor(ws);
        }
        ws.meta.typingTarget = { scope: 'dm', toDeviceId: toId };
        for (const c of wss.clients) {
          if (c.meta && c.meta.status === 'approved' && c.meta.deviceId === toId) {
            safeSend(c, {
              type: 'typing',
              scope: 'dm',
              fromDeviceId: ws.meta.deviceId,
              user: ws.meta.user,
              handle: ws.meta.handle || '',
              active: true
            });
          }
        }
      } else {
        const ch = typeof msg.channel === 'string' && msg.channel.startsWith('#') ? msg.channel.slice(0, 32).toLowerCase() : '#general-1';
        if (!canAccessChannel(ws.meta, ch)) return;
        if (ws.meta.typingTarget && (ws.meta.typingTarget.scope !== 'channel' || ws.meta.typingTarget.channel !== ch)) {
          clearTypingFor(ws);
        }
        ws.meta.typingTarget = { scope: 'channel', channel: ch };
        for (const c of wss.clients) {
          if (c === ws || !c.meta || c.meta.status !== 'approved') continue;
          if (!canAccessChannel(c.meta, ch)) continue;
          safeSend(c, {
            type: 'typing',
            scope: 'channel',
            channel: ch,
            fromDeviceId: ws.meta.deviceId,
            user: ws.meta.user,
            handle: ws.meta.handle || '',
            active: true
          });
        }
      }
      return;
    }

    // Delete message (Author can delete own; Admin can delete ANY message!)
    if (msg.type === 'delete_message') {
      const scope = msg.scope === 'dm' ? 'dm' : 'channel';
      const msgId = String(msg.msgId || '').trim();
      if (!msgId) return;

      if (scope === 'channel') {
        const ch = String(msg.channel || '').trim().toLowerCase();
        if (!canAccessChannel(ws.meta, ch)) return;
        const arr = channelHistory.get(ch) || [];
        const idx = arr.findIndex((m) => m.msgId === msgId);
        if (idx === -1) return;
        const target = arr[idx];
        if (target.deviceId !== ws.meta.deviceId && ws.meta.role !== 'admin') return;
        arr.splice(idx, 1);
        channelHistory.set(ch, arr);
        let pinsChanged = false;
        if (Array.isArray(state.pins[ch]) && state.pins[ch].includes(msgId)) {
          state.pins[ch] = state.pins[ch].filter((id) => id !== msgId);
          if (!state.pins[ch].length) delete state.pins[ch];
          pinsChanged = true;
          saveState();
        }

        appendVaultRecord({
          seq: nextSeq++,
          type: 'delete',
          scope: 'channel',
          channel: ch,
          msgId,
          user: ws.meta.user,
          handle: ws.meta.handle || '',
          deviceId: ws.meta.deviceId,
          text: `[Slettet melding av ${target.user}: ${String(target.text || '').slice(0, 80)}]`,
          time: formatShortTime(),
          isoTime: formatIsoNow()
        });

        const updatedPins = pinsChanged ? resolvePinsForScope('channel', ch, arr) : null;
        for (const c of wss.clients) {
          if (c.meta && c.meta.status === 'approved' && canAccessChannel(c.meta, ch)) {
            safeSend(c, { type: 'message_deleted', scope: 'channel', channel: ch, msgId });
            if (pinsChanged) safeSend(c, { type: 'pins_update', scope: 'channel', channel: ch, pins: updatedPins });
          }
        }
        return;
      }

      if (scope === 'dm') {
        const peerId = String(msg.peerDeviceId || '').trim();
        if (!peerId) return;
        const rk = dmRoomKey(ws.meta.deviceId, peerId);
        const arr = dmHistory.get(rk) || [];
        const idx = arr.findIndex((m) => m.msgId === msgId);
        if (idx === -1) return;
        const target = arr[idx];
        if (target.fromDeviceId !== ws.meta.deviceId && ws.meta.role !== 'admin') return;
        arr.splice(idx, 1);
        dmHistory.set(rk, arr);
        const dmPinKey = 'dm:' + rk;
        let dmPinsChanged = false;
        if (Array.isArray(state.pins[dmPinKey]) && state.pins[dmPinKey].includes(msgId)) {
          state.pins[dmPinKey] = state.pins[dmPinKey].filter((id) => id !== msgId);
          if (!state.pins[dmPinKey].length) delete state.pins[dmPinKey];
          dmPinsChanged = true;
          saveState();
        }

        appendVaultRecord({
          seq: nextSeq++,
          type: 'delete',
          scope: 'dm',
          channel: `@DM`,
          msgId,
          user: ws.meta.user,
          handle: ws.meta.handle || '',
          deviceId: ws.meta.deviceId,
          text: `[Slettet DM-melding: ${String(target.text || '').slice(0, 80)}]`,
          time: formatShortTime(),
          isoTime: formatIsoNow()
        });

        const updatedDmPins = dmPinsChanged ? resolvePinsForScope('dm', rk, arr) : null;
        for (const c of wss.clients) {
          if (!c.meta || c.meta.status !== 'approved') continue;
          if (c.meta.deviceId === target.fromDeviceId || c.meta.deviceId === target.toDeviceId) {
            safeSend(c, {
              type: 'message_deleted',
              scope: 'dm',
              fromDeviceId: target.fromDeviceId,
              toDeviceId: target.toDeviceId,
              msgId
            });
            if (dmPinsChanged) {
              const peerForC = c.meta.deviceId === target.fromDeviceId ? target.toDeviceId : target.fromDeviceId;
              safeSend(c, { type: 'pins_update', scope: 'dm', peerDeviceId: peerForC, pins: updatedDmPins });
            }
          }
        }
        return;
      }
    }

    // Edit own message
    if (msg.type === 'edit_message') {
      const scope = msg.scope === 'dm' ? 'dm' : 'channel';
      const msgId = String(msg.msgId || '').trim();
      const newText = typeof msg.text === 'string' ? msg.text.trim().slice(0, 1000) : '';
      if (!msgId || !newText) return;

      if (scope === 'channel') {
        const ch = String(msg.channel || '').trim().toLowerCase();
        if (!canAccessChannel(ws.meta, ch)) return;
        const arr = channelHistory.get(ch) || [];
        const target = arr.find((m) => m.msgId === msgId);
        if (!target || target.deviceId !== ws.meta.deviceId) return;
        target.text = newText;
        target.edited = true;
        target.editedAt = formatShortTime();

        appendVaultRecord({
          seq: nextSeq++,
          type: 'edit',
          scope: 'channel',
          channel: ch,
          msgId,
          user: ws.meta.user,
          handle: ws.meta.handle || '',
          deviceId: ws.meta.deviceId,
          text: newText,
          time: target.editedAt,
          isoTime: formatIsoNow()
        });

        for (const c of wss.clients) {
          if (c.meta && c.meta.status === 'approved' && canAccessChannel(c.meta, ch)) {
            safeSend(c, {
              type: 'message_edited',
              scope: 'channel',
              channel: ch,
              msgId,
              text: newText,
              editedAt: target.editedAt
            });
          }
        }
        return;
      }

      if (scope === 'dm') {
        const peerId = String(msg.peerDeviceId || '').trim();
        if (!peerId) return;
        const rk = dmRoomKey(ws.meta.deviceId, peerId);
        const arr = dmHistory.get(rk) || [];
        const target = arr.find((m) => m.msgId === msgId);
        if (!target || target.fromDeviceId !== ws.meta.deviceId) return;
        target.text = newText;
        target.edited = true;
        target.editedAt = formatShortTime();

        for (const c of wss.clients) {
          if (!c.meta || c.meta.status !== 'approved') continue;
          if (c.meta.deviceId === target.fromDeviceId || c.meta.deviceId === target.toDeviceId) {
            safeSend(c, {
              type: 'message_edited',
              scope: 'dm',
              fromDeviceId: target.fromDeviceId,
              toDeviceId: target.toDeviceId,
              msgId,
              text: newText,
              editedAt: target.editedAt
            });
          }
        }
        return;
      }
    }

    // Emoji reactions
    if (msg.type === 'toggle_reaction') {
      const scope = msg.scope === 'dm' ? 'dm' : 'channel';
      const msgId = String(msg.msgId || '').trim();
      const emoji = String(msg.emoji || '').trim();
      if (!msgId || !ALLOWED_REACTIONS.has(emoji)) return;

      let target = null;
      let ch = '';
      if (scope === 'channel') {
        ch = String(msg.channel || '').trim().toLowerCase();
        if (!canAccessChannel(ws.meta, ch)) return;
        target = (channelHistory.get(ch) || []).find((m) => m.msgId === msgId);
      } else {
        const peerId = String(msg.peerDeviceId || '').trim();
        if (!peerId) return;
        const rk = dmRoomKey(ws.meta.deviceId, peerId);
        target = (dmHistory.get(rk) || []).find((m) => m.msgId === msgId);
      }
      if (!target) return;

      if (!target.reactions || typeof target.reactions !== 'object') target.reactions = {};
      const list = Array.isArray(target.reactions[emoji]) ? target.reactions[emoji] : [];
      const myId = ws.meta.deviceId;
      if (list.includes(myId)) {
        target.reactions[emoji] = list.filter((id) => id !== myId);
        if (target.reactions[emoji].length === 0) delete target.reactions[emoji];
      } else {
        list.push(myId);
        target.reactions[emoji] = list;
      }

      if (scope === 'channel') {
        for (const c of wss.clients) {
          if (c.meta && c.meta.status === 'approved' && canAccessChannel(c.meta, ch)) {
            safeSend(c, { type: 'message_reactions', scope: 'channel', channel: ch, msgId, reactions: target.reactions });
          }
        }
      } else {
        for (const c of wss.clients) {
          if (!c.meta || c.meta.status !== 'approved') continue;
          if (c.meta.deviceId === target.fromDeviceId || c.meta.deviceId === target.toDeviceId) {
            safeSend(c, {
              type: 'message_reactions',
              scope: 'dm',
              fromDeviceId: target.fromDeviceId,
              toDeviceId: target.toDeviceId,
              msgId,
              reactions: target.reactions
            });
          }
        }
      }
      return;
    }

    // Custom Private Channels (up to 5 per user!)
    if (msg.type === 'create_channel') {
      const myId = ws.meta.deviceId;
      const ownedCount = Object.values(state.customChannels).filter((c) => c.ownerDeviceId === myId).length;
      if (ownedCount >= MAX_CUSTOM_CHANNELS_PER_USER && ws.meta.role !== 'admin') {
        safeSend(ws, { type: 'social_notice', text: `Du kan maks ha ${MAX_CUSTOM_CHANNELS_PER_USER} egne kanaler samtidig.` });
        return;
      }
      const slug = sanitizeChannelSlug(msg.name);
      if (!slug || slug.length < 2) {
        safeSend(ws, { type: 'social_notice', text: 'Ugyldig kanalnavn.' });
        return;
      }
      if (getPublicChannels().includes(slug) || state.customChannels[slug]) {
        safeSend(ws, { type: 'social_notice', text: `Kanalen ${slug} finnes allerede.` });
        return;
      }
      const nowMs = Date.now();
      state.customChannels[slug] = {
        name: slug,
        ownerDeviceId: myId,
        ownerName: ws.meta.user,
        members: [myId],
        memberJoinedMs: { [myId]: nowMs },
        createdAt: formatIsoNow()
      };
      saveState();
      safeSend(ws, { type: 'channel_created', channel: slug });
      broadcastSocialStates();
      broadcastAdminState();
      return;
    }

    if (msg.type === 'delete_channel') {
      const slug = String(msg.channel || '').trim().toLowerCase();
      const ch = state.customChannels[slug];
      if (!ch) return;
      if (ch.ownerDeviceId !== ws.meta.deviceId && ws.meta.role !== 'admin') {
        safeSend(ws, { type: 'social_notice', text: 'Bare eieren kan slette denne kanalen.' });
        return;
      }
      delete state.customChannels[slug];
      channelHistory.delete(slug);
      if (state.cooldowns.channels) delete state.cooldowns.channels[slug];
      saveState();
      broadcastSocialStates();
      broadcastAdminState();
      return;
    }

    if (msg.type === 'channel_invite') {
      const slug = String(msg.channel || '').trim().toLowerCase();
      const ch = state.customChannels[slug];
      if (!ch || ch.ownerDeviceId !== ws.meta.deviceId) return;

      let targetId = String(msg.targetDeviceId || '').trim();
      if (!targetId && msg.targetUser) {
        targetId = resolveUserDeviceId(msg.targetUser, ws.meta.deviceId);
      }
      if (!targetId) {
        safeSend(ws, { type: 'social_notice', text: 'Fant ingen bruker med det brukernavnet/@handle.' });
        return;
      }
      if (!Array.isArray(ch.members)) ch.members = [ch.ownerDeviceId];
      if (!ch.memberJoinedMs || typeof ch.memberJoinedMs !== 'object') ch.memberJoinedMs = {};
      if (!ch.members.includes(targetId)) {
        ch.members.push(targetId);
        // Record join timestamp so newly invited members CANNOT see messages sent before they joined!
        ch.memberJoinedMs[targetId] = Date.now();
        saveState();
        broadcastSocialStates();
        broadcastAdminState();
      }
      safeSend(ws, { type: 'social_notice', text: `Bruker lagt til i ${slug}!` });
      return;
    }

    if (msg.type === 'channel_kick') {
      const slug = String(msg.channel || '').trim().toLowerCase();
      const ch = state.customChannels[slug];
      const targetId = String(msg.targetDeviceId || '').trim();
      if (!ch || ch.ownerDeviceId !== ws.meta.deviceId || targetId === ch.ownerDeviceId) return;
      ch.members = (ch.members || []).filter((id) => id !== targetId);
      saveState();
      broadcastSocialStates();
      broadcastAdminState();
      return;
    }

    if (msg.type === 'chat') {
      if (ws.meta.deviceId && state.mutedDevices[ws.meta.deviceId] && ws.meta.role !== 'admin' && !ws.meta.isAdminAccount) {
        safeSend(ws, { type: 'system', channel: ws.meta.channel, text: 'Du kan ikke sende meldinger akkurat nå (dempet).' });
        return;
      }

      if (String(ws.meta.clientVersion || '').startsWith('2.') && !ws.meta.handle) {
        safeSend(ws, { type: 'social_notice', text: 'Velg ditt faste @brukernavn først.' });
        return;
      }

      const channel = typeof msg.channel === 'string' && msg.channel.startsWith('#') ? msg.channel.slice(0, 32).toLowerCase() : '#general-1';
      if (!canAccessChannel(ws.meta, channel)) return;

      // Enforce slowmode/cooldown for non-admins (Admin is ALWAYS exempt!)
      const cdSec = effectiveCooldownSec(channel);
      if (cdSec > 0 && ws.meta.role !== 'admin' && !ws.meta.isAdminAccount) {
        const key = `${ws.meta.deviceId}|${channel}`;
        const last = lastMsgByDeviceChannel.get(key) || 0;
        const elapsedMs = Date.now() - last;
        if (elapsedMs < cdSec * 1000) {
          const remainingSec = Math.max(1, Math.ceil((cdSec * 1000 - elapsedMs) / 1000));
          safeSend(ws, { type: 'cooldown_wait', channel, remainingSec });
          return;
        }
        lastMsgByDeviceChannel.set(key, Date.now());
      }

      const text = typeof msg.text === 'string' ? msg.text.trim().slice(0, 1000) : '';
      const liveFile = sanitizeLiveAttachment(msg.file);
      const gifObj = sanitizeGifObj(msg.gif);
      const pollObj = sanitizePoll(msg.poll);
      if (!text && !liveFile && !gifObj && !pollObj) return;

      const nameCheck = msg.user ? validateDisplayName(ws.meta.deviceId, msg.user, ws.meta.role === 'admin' || ws.meta.isAdminAccount) : { ok: false };
      const user = nameCheck.ok ? nameCheck.name : (ws.meta.user || 'Ukjent');
      const color = /^#[0-9A-Fa-f]{6}$/.test(msg.color) ? msg.color : ws.meta.color;
      const nameChanged = ws.meta.user !== user || ws.meta.color !== color;
      ws.meta.user = user;
      ws.meta.color = color;
      ws.meta.channel = channel;
      if (ws.meta.deviceId && state.accounts[ws.meta.deviceId]) {
        state.accounts[ws.meta.deviceId].displayName = user;
        state.accounts[ws.meta.deviceId].color = color;
      }
      if (ws.meta.deviceId && state.knownDevices[ws.meta.deviceId]) {
        state.knownDevices[ws.meta.deviceId].user = user;
        state.knownDevices[ws.meta.deviceId].color = color;
      }

      clearTypingFor(ws);

      const arr = channelHistory.get(channel) || [];
      const seq = nextSeq++;
      const metaFile = stripFileData(liveFile);
      const rec = {
        seq,
        msgId: `${Date.now()}-${seq}`,
        type: 'chat',
        channel,
        user,
        handle: ws.meta.handle || '',
        deviceTag: deviceTagFor(ws.meta.deviceId),
        color,
        role: ws.meta.role,
        deviceId: ws.meta.deviceId,
        fingerprint: ws.meta.fingerprint,
        ip: ws.meta.ip,
        host: ws.meta.host,
        text: text || (gifObj || pollObj ? '' : (metaFile ? `[Fil: ${metaFile.name} (${Math.round(metaFile.size / 1024)} KB)]` : '')),
        replyTo: resolveAuthoritativeReply(msg.replyTo, arr),
        reactions: {},
        edited: false,
        editedAt: '',
        gif: gifObj,
        poll: pollObj,
        file: metaFile, // NEVER store base64 image/file data on server!
        time: formatShortTime(),
        isoTime: formatIsoNow(),
        unixMs: Date.now()
      };

      if (liveFile) storeMediaInRam(liveFile, channel, rec.unixMs);
      arr.push(rec);
      if (arr.length > MAX_CHANNEL_HISTORY) arr.shift();
      channelHistory.set(channel, arr);

      appendVaultRecord(rec);
      broadcastChatOrSystem(rec, liveFile);
      if (nameChanged) { saveState(); broadcastSocialStates(); }
      broadcastAdminState();
      return;
    }

    if (msg.type === 'dm') {
      if (ws.meta.deviceId && state.mutedDevices[ws.meta.deviceId] && ws.meta.role !== 'admin' && !ws.meta.isAdminAccount) return;
      const toDeviceId = String(msg.toDeviceId || '').trim();
      if (!toDeviceId || toDeviceId === ws.meta.deviceId) return;

      const text = typeof msg.text === 'string' ? msg.text.trim().slice(0, 1000) : '';
      const liveFile = sanitizeLiveAttachment(msg.file);
      const gifObj = sanitizeGifObj(msg.gif);
      const pollObj = sanitizePoll(msg.poll);
      if (!text && !liveFile && !gifObj && !pollObj) return;

      const nameCheck = msg.user ? validateDisplayName(ws.meta.deviceId, msg.user, ws.meta.role === 'admin' || ws.meta.isAdminAccount) : { ok: false };
      const user = nameCheck.ok ? nameCheck.name : (ws.meta.user || 'Ukjent');
      const color = /^#[0-9A-Fa-f]{6}$/.test(msg.color) ? msg.color : ws.meta.color;
      ws.meta.user = user;
      ws.meta.color = color;

      clearTypingFor(ws);

      const rk = dmRoomKey(ws.meta.deviceId, toDeviceId);
      const arr = dmHistory.get(rk) || [];
      const targetInfo = state.knownDevices[toDeviceId] || { user: 'Bruker' };
      const seq = nextSeq++;
      const metaFile = stripFileData(liveFile);
      const dmRec = {
        seq,
        msgId: `DM-${Date.now()}-${seq}`,
        type: 'dm',
        channel: `@DM:${user}->${targetInfo.user || toDeviceId.slice(0, 8)}`,
        fromDeviceId: ws.meta.deviceId,
        toDeviceId,
        user,
        handle: ws.meta.handle || '',
        deviceTag: deviceTagFor(ws.meta.deviceId),
        color,
        role: ws.meta.role,
        deviceId: ws.meta.deviceId,
        fingerprint: ws.meta.fingerprint,
        ip: ws.meta.ip,
        host: ws.meta.host,
        text: text || (gifObj || pollObj ? '' : (metaFile ? `[Fil: ${metaFile.name} (${Math.round(metaFile.size / 1024)} KB)]` : '')),
        replyTo: resolveAuthoritativeReply(msg.replyTo, arr),
        reactions: {},
        edited: false,
        editedAt: '',
        gif: gifObj,
        poll: pollObj,
        file: metaFile, // NEVER store base64 data!
        time: formatShortTime(),
        isoTime: formatIsoNow(),
        unixMs: Date.now()
      };

      if (liveFile) storeMediaInRam(liveFile, 'dm:' + rk, dmRec.unixMs);
      arr.push(dmRec);
      if (arr.length > MAX_DM_HISTORY) arr.shift();
      dmHistory.set(rk, arr);

      appendVaultRecord(dmRec);

      for (const c of wss.clients) {
        if (!c.meta || c.meta.status !== 'approved') continue;
        if (c.meta.deviceId === ws.meta.deviceId || c.meta.deviceId === toDeviceId) {
          safeSend(c, formatDmPayload(dmRec, c.meta.role === 'admin', liveFile || null));
        }
      }
      broadcastAdminState();
      return;
    }

    if (msg.type === 'poll_vote') {
      const scope = msg.scope === 'dm' ? 'dm' : 'channel';
      const msgId = String(msg.msgId || '');
      const optIdx = Number(msg.optionIndex);
      if (!msgId || !Number.isInteger(optIdx) || optIdx < 0) return;

      if (scope === 'dm') {
        const peerId = String(msg.peerDeviceId || '').trim();
        if (!peerId) return;
        const rk = dmRoomKey(ws.meta.deviceId, peerId);
        const list = dmHistory.get(rk) || [];
        const target = list.find((m) => m.msgId === msgId && m.poll);
        if (!target || !target.poll.options[optIdx]) return;
        const myId = ws.meta.deviceId;
        const already = target.poll.options[optIdx].votes.includes(myId);
        for (const o of target.poll.options) o.votes = o.votes.filter((id) => id !== myId);
        if (!already) target.poll.options[optIdx].votes.push(myId);
        rewriteVaultFile();
        for (const c of wss.clients) {
          if (!c.meta || c.meta.status !== 'approved') continue;
          if (c.meta.deviceId === ws.meta.deviceId || c.meta.deviceId === peerId) {
            safeSend(c, { type: 'poll_update', scope: 'dm', peerDeviceId: c.meta.deviceId === ws.meta.deviceId ? peerId : ws.meta.deviceId, msgId, poll: target.poll });
          }
        }
      } else {
        const ch = typeof msg.channel === 'string' && msg.channel.startsWith('#') ? msg.channel.slice(0, 32).toLowerCase() : '#general-1';
        if (!canAccessChannel(ws.meta, ch)) return;
        const list = channelHistory.get(ch) || [];
        const target = list.find((m) => m.msgId === msgId && m.poll);
        if (!target || !target.poll.options[optIdx]) return;
        const myId = ws.meta.deviceId;
        const already = target.poll.options[optIdx].votes.includes(myId);
        for (const o of target.poll.options) o.votes = o.votes.filter((id) => id !== myId);
        if (!already) target.poll.options[optIdx].votes.push(myId);
        rewriteVaultFile();
        for (const c of wss.clients) {
          if (c.meta && c.meta.status === 'approved' && canAccessChannel(c.meta, ch)) {
            safeSend(c, { type: 'poll_update', scope: 'channel', channel: ch, msgId, poll: target.poll });
          }
        }
      }
      return;
    }

    if (msg.type === 'toggle_pin') {
      const scope = msg.scope === 'dm' ? 'dm' : 'channel';
      const msgId = String(msg.msgId || '');
      if (!msgId) return;

      if (scope === 'dm') {
        const peerId = String(msg.peerDeviceId || '').trim();
        if (!peerId || !canPinInScope(ws.meta, 'dm', peerId)) return;
        const rk = dmRoomKey(ws.meta.deviceId, peerId);
        const list = dmHistory.get(rk) || [];
        if (!list.some((m) => m.msgId === msgId)) return;
        const scopeKey = 'dm:' + rk;
        if (!Array.isArray(state.pins[scopeKey])) state.pins[scopeKey] = [];
        const idx = state.pins[scopeKey].indexOf(msgId);
        if (idx >= 0) state.pins[scopeKey].splice(idx, 1);
        else {
          state.pins[scopeKey].unshift(msgId);
          if (state.pins[scopeKey].length > 25) state.pins[scopeKey].pop();
        }
        saveState();
        const resolved = resolvePinsForScope('dm', rk, list);
        for (const c of wss.clients) {
          if (!c.meta || c.meta.status !== 'approved') continue;
          if (c.meta.deviceId === ws.meta.deviceId || c.meta.deviceId === peerId) {
            safeSend(c, { type: 'pins_update', scope: 'dm', peerDeviceId: c.meta.deviceId === ws.meta.deviceId ? peerId : ws.meta.deviceId, pins: resolved });
          }
        }
      } else {
        const ch = typeof msg.channel === 'string' && msg.channel.startsWith('#') ? msg.channel.slice(0, 32).toLowerCase() : '#general-1';
        if (!canPinInScope(ws.meta, 'channel', ch)) {
          safeSend(ws, { type: 'social_notice', text: 'Kun admin kan feste meldinger i offentlige kanaler.' });
          return;
        }
        const list = channelHistory.get(ch) || [];
        if (!list.some((m) => m.msgId === msgId)) return;
        if (!Array.isArray(state.pins[ch])) state.pins[ch] = [];
        const idx = state.pins[ch].indexOf(msgId);
        if (idx >= 0) state.pins[ch].splice(idx, 1);
        else {
          state.pins[ch].unshift(msgId);
          if (state.pins[ch].length > 25) state.pins[ch].pop();
        }
        saveState();
        for (const c of wss.clients) {
          if (c.meta && c.meta.status === 'approved' && canAccessChannel(c.meta, ch)) {
            safeSend(c, { type: 'pins_update', scope: 'channel', channel: ch, pins: resolvePinsForScope('channel', ch, list, getViewerCutoffMs(c.meta, 'channel', ch)) });
          }
        }
      }
      return;
    }

    if (msg.type === 'pins_req') {
      const scope = msg.scope === 'dm' ? 'dm' : 'channel';
      if (scope === 'dm') {
        const peerId = String(msg.peerDeviceId || '').trim();
        if (!peerId) return;
        const rk = dmRoomKey(ws.meta.deviceId, peerId);
        const list = dmHistory.get(rk) || [];
        safeSend(ws, { type: 'pins_update', scope: 'dm', peerDeviceId: peerId, pins: resolvePinsForScope('dm', rk, list, getViewerCutoffMs(ws.meta, 'dm', '')) });
      } else {
        const ch = typeof msg.channel === 'string' && msg.channel.startsWith('#') ? msg.channel.slice(0, 32).toLowerCase() : '#general-1';
        if (!canAccessChannel(ws.meta, ch)) return;
        const list = channelHistory.get(ch) || [];
        safeSend(ws, { type: 'pins_update', scope: 'channel', channel: ch, pins: resolvePinsForScope('channel', ch, list, getViewerCutoffMs(ws.meta, 'channel', ch)) });
      }
      return;
    }

    if (msg.type === 'history_page_req') {
      sendHistoryPage(ws, {
        scope: msg.scope === 'dm' ? 'dm' : 'channel',
        channel: msg.channel,
        peerDeviceId: msg.peerDeviceId,
        beforeSeq: msg.beforeSeq,
        afterSeq: msg.afterSeq,
        oldestCachedSeq: msg.oldestCachedSeq,
        limit: msg.limit
      });
      return;
    }

    // v3.6.0: Private per-user profile notes (ONLY visible to the owning account!)
    if (msg.type === 'set_profile_note') {
      const myId = ws.meta.deviceId;
      const acc = myId ? state.accounts[myId] : null;
      const targetId = String(msg.targetDeviceId || '').trim().slice(0, 64);
      if (!acc || !targetId) return;
      if (!acc.profileNotes || typeof acc.profileNotes !== 'object') acc.profileNotes = {};
      const cleanNote = String(msg.note || '').replace(/[\r\n]+/g, ' ').trim().slice(0, 200);
      if (!cleanNote) {
        delete acc.profileNotes[targetId];
      } else {
        const keys = Object.keys(acc.profileNotes);
        if (!Object.prototype.hasOwnProperty.call(acc.profileNotes, targetId) && keys.length >= 200) {
          delete acc.profileNotes[keys[0]];
        }
        acc.profileNotes[targetId] = cleanNote;
      }
      saveState();
      for (const c of wss.clients) {
        if (c.meta && c.meta.status === 'approved' && c.meta.deviceId === myId) {
          safeSend(c, { type: 'profile_notes_sync', profileNotes: acc.profileNotes });
        }
      }
      return;
    }

    if (msg.type === 'dm_history_req') {
      sendHistoryPage(ws, {
        scope: 'dm',
        peerDeviceId: msg.peerDeviceId,
        beforeSeq: msg.beforeSeq || 0,
        limit: msg.limit || HISTORY_PAGE_SIZE
      });
      return;
    }

    if (msg.type === 'friend_req') {
      const myId = ws.meta.deviceId;
      let targetId = String(msg.targetDeviceId || '').trim();
      if (!targetId && msg.targetUser) {
        targetId = resolveUserDeviceId(msg.targetUser, myId);
      }
      if (!targetId || targetId === myId) {
        safeSend(ws, { type: 'social_notice', text: 'Fant ingen bruker med det brukernavnet/@handle.' });
        return;
      }
      state.friends[myId] = Array.isArray(state.friends[myId]) ? state.friends[myId] : [];
      state.friends[targetId] = Array.isArray(state.friends[targetId]) ? state.friends[targetId] : [];
      if (state.friends[myId].includes(targetId)) {
        safeSend(ws, { type: 'social_notice', text: 'Dere er allerede venner!' });
        return;
      }
      const myIncoming = Array.isArray(state.friendRequests[myId]) ? state.friendRequests[myId] : [];
      if (myIncoming.some((r) => r.fromDeviceId === targetId)) {
        state.friendRequests[myId] = myIncoming.filter((r) => r.fromDeviceId !== targetId);
        state.friends[myId].push(targetId);
        if (!state.friends[targetId].includes(myId)) state.friends[targetId].push(myId);
        saveState();
        broadcastSocialStates();
        return;
      }
      state.friendRequests[targetId] = Array.isArray(state.friendRequests[targetId]) ? state.friendRequests[targetId] : [];
      if (!state.friendRequests[targetId].some((r) => r.fromDeviceId === myId)) {
        state.friendRequests[targetId].push({
          fromDeviceId: myId,
          fromUser: ws.meta.user,
          fromHandle: ws.meta.handle || '',
          fromColor: ws.meta.color,
          at: formatIsoNow()
        });
      }
      saveState();
      safeSend(ws, { type: 'social_notice', text: 'Venneforespørsel sendt!' });
      broadcastSocialStates();
      return;
    }

    if (msg.type === 'friend_accept') {
      const myId = ws.meta.deviceId;
      const fromId = String(msg.fromDeviceId || '').trim();
      if (!fromId || fromId === myId) return;
      state.friendRequests[myId] = (Array.isArray(state.friendRequests[myId]) ? state.friendRequests[myId] : []).filter((r) => r.fromDeviceId !== fromId);
      state.friends[myId] = Array.isArray(state.friends[myId]) ? state.friends[myId] : [];
      state.friends[fromId] = Array.isArray(state.friends[fromId]) ? state.friends[fromId] : [];
      if (!state.friends[myId].includes(fromId)) state.friends[myId].push(fromId);
      if (!state.friends[fromId].includes(myId)) state.friends[fromId].push(myId);
      saveState();
      broadcastSocialStates();
      return;
    }

    if (msg.type === 'friend_decline') {
      const myId = ws.meta.deviceId;
      const fromId = String(msg.fromDeviceId || '').trim();
      state.friendRequests[myId] = (Array.isArray(state.friendRequests[myId]) ? state.friendRequests[myId] : []).filter((r) => r.fromDeviceId !== fromId);
      saveState();
      broadcastSocialStates();
      return;
    }

    if (msg.type === 'friend_remove') {
      const myId = ws.meta.deviceId;
      const peerId = String(msg.peerDeviceId || '').trim();
      if (Array.isArray(state.friends[myId])) state.friends[myId] = state.friends[myId].filter((id) => id !== peerId);
      if (Array.isArray(state.friends[peerId])) state.friends[peerId] = state.friends[peerId].filter((id) => id !== myId);
      saveState();
      broadcastSocialStates();
      return;
    }
  });

  ws.on('close', () => {
    clearTypingFor(ws);
    if (ws.meta && ws.meta.status === 'approved') {
      const nowIso = formatIsoNow();
      if (ws.meta.deviceId && state.accounts[ws.meta.deviceId]) {
        state.accounts[ws.meta.deviceId].lastSeenIso = nowIso;
      }
      if (ws.meta.deviceId && state.knownDevices[ws.meta.deviceId]) {
        state.knownDevices[ws.meta.deviceId].lastSeenIso = nowIso;
      }
    }
    broadcastSocialStates();
    broadcastAdminState();
  });
});

function findDeviceIdByQuery(rawQuery) {
  const q = String(rawQuery || '').trim();
  if (!q) return '';
  if (state.accounts[q] || state.knownDevices[q] || state.handles[q]) return q;
  const cleanHandle = q.replace(/^@+/, '').toLowerCase();
  if (state.handleOwners[cleanHandle]) return state.handleOwners[cleanHandle];
  const lower = q.toLowerCase();
  for (const devId of Object.keys(state.knownDevices)) {
    if (devId.toLowerCase().startsWith(lower) && lower.length >= 6) return devId;
    const info = state.knownDevices[devId];
    if (info && String(info.user || '').toLowerCase() === lower) return devId;
  }
  for (const c of wss.clients) {
    if (c.meta && c.meta.deviceId) {
      if (c.meta.deviceId.toLowerCase().startsWith(lower) && lower.length >= 6) return c.meta.deviceId;
      if (String(c.meta.user || '').toLowerCase() === lower) return c.meta.deviceId;
    }
  }
  return '';
}

function renameUserPermanentHandle(targetDev, rawNewHandle, actorLabel) {
  if (!targetDev) return { ok: false, error: 'Ingen bruker valgt.' };
  const oldHandle = state.handles[targetDev] || (state.accounts[targetDev] && state.accounts[targetDev].handle) || '';
  if (oldHandle === ADMIN_HANDLE) {
    return { ok: false, error: `Admin-brukernavnet @${ADMIN_HANDLE} er låst og kan ikke endres.` };
  }
  const clean = sanitizeHandle(rawNewHandle, false);
  if (!clean) {
    return { ok: false, error: `Ugyldig @brukernavn. Bruk 3–20 tegn (a-å, 0-9, . _ -) og ikke @${ADMIN_HANDLE}.` };
  }
  if (state.handleOwners[clean] && state.handleOwners[clean] !== targetDev) {
    return { ok: false, error: `Brukernavnet @${clean} er allerede tatt av en annen bruker.` };
  }
  if (oldHandle && state.handleOwners[oldHandle] === targetDev) {
    delete state.handleOwners[oldHandle];
  }
  state.handles[targetDev] = clean;
  state.handleOwners[clean] = targetDev;
  if (state.accounts[targetDev]) {
    state.accounts[targetDev].handle = clean;
  }
  if (state.knownDevices[targetDev]) {
    state.knownDevices[targetDev].handle = clean;
  }
  for (const c of wss.clients) {
    if (c.meta && c.meta.deviceId === targetDev) {
      c.meta.handle = clean;
      safeSend(c, {
        type: 'handle_changed_by_admin',
        handle: clean,
        text: `Ditt faste brukernavn ble endret til @${clean}.`
      });
    }
  }
  appendVaultRecord({
    seq: nextSeq++,
    type: 'system',
    channel: '#general-1',
    user: actorLabel || 'ADMIN',
    handle: ADMIN_HANDLE,
    deviceId: targetDev,
    text: `[Fast @brukernavn endret: ${oldHandle ? '@' + oldHandle : '(ingen)'} -> @${clean}]`,
    time: formatShortTime(),
    isoTime: formatIsoNow(),
    unixMs: Date.now()
  });
  saveState();
  broadcastSocialStates();
  broadcastAdminState();
  return { ok: true, oldHandle, newHandle: clean };
}

function buildFullBackupObject() {
  const chObj = {};
  for (const [k, arr] of channelHistory.entries()) {
    chObj[k] = (arr || []).slice(-MAX_CHANNEL_HISTORY).map((m) => ({
      ...m,
      file: m.file ? stripFileData(m.file) : null
    }));
  }
  const dmObj = {};
  for (const [k, arr] of dmHistory.entries()) {
    dmObj[k] = (arr || []).slice(-MAX_DM_HISTORY).map((m) => ({
      ...m,
      file: m.file ? stripFileData(m.file) : null
    }));
  }
  return {
    version: SERVER_VERSION,
    epoch: STATE_EPOCH,
    exportedAt: formatIsoNow(),
    state,
    channelHistory: chObj,
    dmHistory: dmObj
  };
}

function restoreFullBackupObject(backup, adminDevId) {
  if (!backup || typeof backup !== 'object' || !backup.state || typeof backup.state !== 'object') {
    return { ok: false, error: 'Ugyldig backup-fil.' };
  }
  const src = backup.state;
  const copyObj = (v, fallback) => (v && typeof v === 'object' && !Array.isArray(v)) ? JSON.parse(JSON.stringify(v)) : fallback;

  // Keep current active admin account & session alive across restore!
  const currentAdminAcc = adminDevId && state.accounts[adminDevId] ? JSON.parse(JSON.stringify(state.accounts[adminDevId])) : null;
  const currentAdminSessions = {};
  if (adminDevId) {
    for (const [tk, s] of Object.entries(state.sessions)) {
      if (s && s.accountId === adminDevId) currentAdminSessions[tk] = s;
    }
  }

  state.epoch = STATE_EPOCH;
  state.settings = { ...state.settings, ...copyObj(src.settings, {}) };
  state.updater = { ...state.updater, ...copyObj(src.updater, {}) };
  state.announcement = src.announcement && typeof src.announcement === 'object' ? JSON.parse(JSON.stringify(src.announcement)) : null;
  state.cooldowns = {
    global: Number(src.cooldowns && src.cooldowns.global) || 0,
    channels: copyObj(src.cooldowns && src.cooldowns.channels, {})
  };
  state.accounts = copyObj(src.accounts, {});
  state.sessions = { ...copyObj(src.sessions, {}), ...currentAdminSessions };
  state.handles = copyObj(src.handles, {});
  state.handleOwners = {};
  for (const [devId, h] of Object.entries(state.handles)) {
    if (typeof h === 'string' && h) state.handleOwners[h] = devId;
  }
  for (const [accId, acc] of Object.entries(state.accounts)) {
    if (acc && acc.handle) {
      state.handles[accId] = acc.handle;
      state.handleOwners[acc.handle] = accId;
    }
  }
  state.trustedDevices = copyObj(src.trustedDevices, {});
  state.verifiedDevices = copyObj(src.verifiedDevices, {});
  state.bannedDevices = copyObj(src.bannedDevices, {});
  state.mutedDevices = copyObj(src.mutedDevices, {});
  state.heartbeatOffDevices = copyObj(src.heartbeatOffDevices, {});
  state.knownDevices = copyObj(src.knownDevices, {});
  state.invites = copyObj(src.invites, {});
  state.friends = copyObj(src.friends, {});
  state.friendRequests = copyObj(src.friendRequests, {});
  if (Array.isArray(src.publicChannels) && src.publicChannels.length) state.publicChannels = [...src.publicChannels];
  state.customChannels = copyObj(src.customChannels, {});

  // Always guarantee verified Admin account & @kvartsbuen survive restore
  if (adminDevId && currentAdminAcc) {
    const prevOwner = state.handleOwners[ADMIN_HANDLE];
    if (prevOwner && prevOwner !== adminDevId && !state.accounts[adminDevId]) {
      // If backup already has @kvartsbuen under another accountId, keep backup's admin account AND remap current session
      for (const tk of Object.keys(currentAdminSessions)) {
        state.sessions[tk] = { ...currentAdminSessions[tk], accountId: prevOwner };
      }
    } else {
      if (prevOwner && prevOwner !== adminDevId) delete state.handles[prevOwner];
      state.accounts[adminDevId] = currentAdminAcc;
      state.handles[adminDevId] = ADMIN_HANDLE;
      state.handleOwners[ADMIN_HANDLE] = adminDevId;
      syncKnownDeviceFromAccount(currentAdminAcc);
    }
  }

  if (backup.channelHistory && typeof backup.channelHistory === 'object') {
    channelHistory.clear();
    for (const [ch, arr] of Object.entries(backup.channelHistory)) {
      if (Array.isArray(arr)) {
        channelHistory.set(ch, arr.slice(-MAX_CHANNEL_HISTORY).map((m) => ({
          ...m,
          file: m && m.file ? stripFileData(m.file) : null
        })));
      }
    }
  }
  if (backup.dmHistory && typeof backup.dmHistory === 'object') {
    dmHistory.clear();
    for (const [rk, arr] of Object.entries(backup.dmHistory)) {
      if (Array.isArray(arr)) {
        dmHistory.set(rk, arr.slice(-MAX_DM_HISTORY).map((m) => ({
          ...m,
          file: m && m.file ? stripFileData(m.file) : null
        })));
      }
    }
  }

  // Sync handles to currently connected clients
  for (const c of wss.clients) {
    if (c.meta && c.meta.deviceId && state.handles[c.meta.deviceId]) {
      c.meta.handle = state.handles[c.meta.deviceId];
    }
  }

  saveState();
  broadcastCooldowns();
  broadcastUpdaterAndAnnouncement();
  broadcastSocialStates();
  broadcastAdminState();

  const userCount = Object.keys(state.accounts).length || Object.keys(state.knownDevices).length;
  const chCount = Object.keys(state.customChannels).length;
  return { ok: true, userCount, chCount };
}

// Shared Console Command Runner (used by BOTH local server stdin AND Admin Panel Console!)
function executeConsoleCommand(rawLine) {
  const line = String(rawLine || '').trim();
  if (!line) return '';
  const parts = line.split(/\s+/);
  const cmd = parts[0].toLowerCase();
  const rest = line.slice(parts[0].length).trim();

  if (cmd === 'help' || cmd === '?') {
    return [
      'Kommandoer:',
      '  broadcast <melding>           - Send global kunngjøring til alle',
      '  warn <melding>                - Send rød/gul advarsel til alle',
      '  clear-banner                  - Fjern aktiv kunngjøring',
      '  update <versjon> [notater]    - Publiser ny versjon & varsle alle om oppdatering',
      '  minver <versjon>              - Sett minimumsversjon (eldre klienter får utdatert-popup)',
      '  force-update <on|off>         - Tving oppdaterings-popup for eldre versjoner',
      '  cooldown <kanal|global> <sek> - Sett slowmode/cooldown i sekunder (0 = av)',
      '  rename <@gammel|id> <@ny>     - Endre fast @brukernavn for en bruker',
      '  setpass <@bruker> <passord>   - Sett nytt passord for en bruker',
      '  deluser <@bruker|id>          - Slett en brukerkonto permanent',
      '  clear <kanal|*>               - Tøm meldingshistorikk i kanal',
      '  reload-all                    - Last inn nettsiden på nytt for alle',
      '  status                        - Vis serverstatus, online brukere og versjon'
    ].join('\n');
  }

  if (cmd === 'status') {
    const online = Array.from(wss.clients).filter((c) => c.meta && c.meta.status === 'approved');
    const names = online.map((c) => `${c.meta.user}${c.meta.handle ? '(@' + c.meta.handle + ')' : ''}[v${c.meta.clientVersion}]`).join(', ');
    return `Server v${SERVER_VERSION} | Online: ${online.length} (${names || 'ingen'}) | Kontoer: ${Object.keys(state.accounts).length} | Global cooldown: ${state.cooldowns.global}s`;
  }

  if (cmd === 'rename') {
    const targetQuery = (parts[1] || '').trim();
    const newHandle = (parts[2] || '').trim();
    if (!targetQuery || !newHandle) return 'Bruk: rename <@gammelt|deviceId> <@nytt>';
    const targetDev = findDeviceIdByQuery(targetQuery);
    if (!targetDev) return `Fant ingen bruker for "${targetQuery}".`;
    const res = renameUserPermanentHandle(targetDev, newHandle, 'KONSOLLE');
    return res.ok ? `Endret fast brukernavn: ${res.oldHandle ? '@' + res.oldHandle : '(ingen)'} -> @${res.newHandle}` : `Feil: ${res.error}`;
  }

  if (cmd === 'setpass') {
    const targetQuery = (parts[1] || '').trim();
    const newPass = parts.slice(2).join(' ').trim();
    if (!targetQuery || newPass.length < 6) return 'Bruk: setpass <@brukernavn> <nytt_passord_min_6_tegn>';
    const targetDev = findDeviceIdByQuery(targetQuery);
    const acc = targetDev ? state.accounts[targetDev] : null;
    if (!acc) return `Fant ingen konto for "${targetQuery}".`;
    const { salt, hash } = hashPassword(newPass);
    acc.passwordSalt = salt;
    acc.passwordHash = hash;
    saveState();
    return `Passord oppdatert for @${acc.handle}!`;
  }

  if (cmd === 'deluser') {
    const targetQuery = (parts[1] || '').trim();
    if (!targetQuery) return 'Bruk: deluser <@brukernavn|deviceId>';
    const targetDev = findDeviceIdByQuery(targetQuery);
    if (!targetDev) return `Fant ingen bruker for "${targetQuery}".`;
    const ok = purgeUserAccount(targetDev, 'KONSOLLE', true);
    return ok ? `Slettet bruker (${targetQuery}).` : 'Kan ikke slette denne kontoen (f.eks. Admin).';
  }

  if (cmd === 'broadcast' || cmd === 'say' || cmd === 'warn') {
    if (!rest) return 'Bruk: broadcast <melding>';
    state.announcement = {
      id: `ann-${Date.now()}`,
      text: rest.slice(0, 400),
      level: cmd === 'warn' ? 'warn' : 'info',
      createdAt: formatIsoNow()
    };
    saveState();
    broadcastUpdaterAndAnnouncement();
    broadcastAdminState();
    return `Kunngjøring sendt til alle: "${state.announcement.text}"`;
  }

  if (cmd === 'clear-banner' || cmd === 'clearbanner') {
    state.announcement = null;
    saveState();
    broadcastUpdaterAndAnnouncement();
    broadcastAdminState();
    return 'Aktiv kunngjøring fjernet.';
  }

  if (cmd === 'update') {
    const ver = (parts[1] || '').trim().replace(/^v/i, '');
    if (!ver) return 'Bruk: update <versjon> [endringslogg]  (f.eks. update 2.1.0 Nye emojis og fiks!)';
    const notes = line.slice(line.indexOf(parts[1]) + parts[1].length).trim();
    state.updater.latestVersion = ver.slice(0, 20);
    if (notes) state.updater.notes = notes.slice(0, 400);
    saveState();
    broadcastUpdaterAndAnnouncement();
    broadcastAdminState();
    return `Oppdatering satt til v${state.updater.latestVersion}. Alle eldre klienter får nå oppdateringsvarsel!`;
  }

  if (cmd === 'minver') {
    const ver = (parts[1] || '').trim().replace(/^v/i, '');
    if (!ver) return 'Bruk: minver <versjon>  (f.eks. minver 2.0.0)';
    state.updater.minVersion = ver.slice(0, 20);
    saveState();
    broadcastUpdaterAndAnnouncement();
    broadcastAdminState();
    return `Minimumsversjon satt til v${state.updater.minVersion}.`;
  }

  if (cmd === 'force-update') {
    const val = (parts[1] || '').toLowerCase();
    state.updater.forceModal = val === 'on' || val === 'true' || val === '1';
    saveState();
    broadcastUpdaterAndAnnouncement();
    broadcastAdminState();
    return `Tvunget oppdateringsvindu: ${state.updater.forceModal ? 'PÅ' : 'AV'}.`;
  }

  if (cmd === 'cooldown' || cmd === 'slowmode') {
    const target = (parts[1] || '').trim().toLowerCase();
    const sec = Math.max(0, Math.min(300, parseInt(parts[2], 10) || 0));
    if (!target) return 'Bruk: cooldown <global|#general-1> <sekunder>';
    if (target === 'global' || target === 'all' || target === '*') {
      state.cooldowns.global = sec;
    } else {
      const slug = target.startsWith('#') ? target : '#' + target;
      if (sec === 0) delete state.cooldowns.channels[slug];
      else state.cooldowns.channels[slug] = sec;
    }
    saveState();
    broadcastCooldowns();
    broadcastAdminState();
    return `Cooldown for ${target} satt til ${sec}s.`;
  }

  if (cmd === 'clear') {
    const ch = (parts[1] || '*').trim().toLowerCase();
    if (ch === '*') {
      channelHistory.clear();
      for (let i = vault.length - 1; i >= 0; i--) {
        if (vault[i].type === 'chat' || (vault[i].scope === 'channel' && (vault[i].type === 'edit' || vault[i].type === 'delete'))) {
          vault.splice(i, 1);
        }
      }
      rewriteVaultFile();
    } else {
      channelHistory.delete(ch);
      for (let i = vault.length - 1; i >= 0; i--) {
        if (vault[i].channel === ch && (vault[i].type === 'chat' || vault[i].type === 'edit' || vault[i].type === 'delete')) {
          vault.splice(i, 1);
        }
      }
      rewriteVaultFile();
    }
    broadcastToAllApproved({ type: 'admin_notice', action: 'clear_chat', channel: ch });
    broadcastAdminState();
    return `Tømte historikk for ${ch}.`;
  }

  if (cmd === 'clear-all' || cmd === 'wipe-chats') {
    clearAllChatsAndDms();
    return 'Slettet ALLE meldinger i ALLE kanaler (offentlige + private) OG ALLE DM-er!';
  }

  if (cmd === 'reload-all' || cmd === 'reload') {
    broadcastToAllApproved({ type: 'reload_page', serverVersion: SERVER_VERSION });
    return 'Sendte oppdaterings-/reload-signal til alle tilkoblede nettlesere.';
  }

  return `Ukjent kommando: "${cmd}". Skriv "help" for liste.`;
}

function clearAllChatsAndDms() {
  channelHistory.clear();
  dmHistory.clear();
  clearRamMediaCache();
  state.chatClearEpoch = (Number(state.chatClearEpoch) || 0) + 1;
  saveState();
  for (let i = vault.length - 1; i >= 0; i--) {
    const t = vault[i] && vault[i].type;
    if (t === 'chat' || t === 'dm' || t === 'edit' || t === 'delete') {
      vault.splice(i, 1);
    }
  }
  rewriteVaultFile();
  broadcastToAllApproved({ type: 'admin_notice', action: 'clear_all_chats_and_dms' });
  const vSlice = vault.slice(-VAULT_PAGE_SIZE);
  sendToAdmins({
    type: 'admin_vault_sync',
    records: vSlice,
    hasMore: vault.length > vSlice.length,
    oldestSeq: vSlice.length ? (Number(vSlice[0].seq) || 0) : 0
  });
  broadcastAdminState();
}

function handleAdminCommand(adminWs, cmd) {
  const action = String(cmd.action || '');
  const targetDev = String(cmd.deviceId || '');
  const targetConn = String(cmd.connId || '');

  const findTargetSockets = () => {
    const list = [];
    for (const c of wss.clients) {
      if (!c.meta) continue;
      if ((targetConn && c.meta.connId === targetConn) || (targetDev && c.meta.deviceId === targetDev)) {
        list.push(c);
      }
    }
    return list;
  };

  if (action === 'request_state') {
    safeSend(adminWs, buildAdminStateSnapshot());
    return;
  }

  if (action === 'export_state') {
    safeSend(adminWs, {
      type: 'admin_state_backup',
      quiet: !!cmd.quiet,
      backup: buildFullBackupObject()
    });
    return;
  }

  if (action === 'restore_state') {
    const res = restoreFullBackupObject(cmd.backup, adminWs.meta.deviceId);
    if (res.ok) {
      safeSend(adminWs, {
        type: 'social_notice',
        text: `Server-data gjenopprettet (${res.userCount} brukere, ${res.chCount} kanaler)!`
      });
    } else {
      safeSend(adminWs, { type: 'social_notice', text: res.error });
    }
    return;
  }

  if (action === 'delete_user') {
    if (!targetDev || targetDev === adminWs.meta.deviceId) {
      safeSend(adminWs, { type: 'social_notice', text: 'Du kan ikke slette din egen Admin-konto.' });
      return;
    }
    const ok = purgeUserAccount(targetDev, adminWs.meta.user || ADMIN_HANDLE, true);
    safeSend(adminWs, {
      type: 'social_notice',
      text: ok ? 'Brukerkontoen ble slettet.' : 'Kunne ikke slette denne brukeren.'
    });
    return;
  }

  if (action === 'set_user_handle') {
    const res = renameUserPermanentHandle(targetDev, cmd.newHandle, adminWs.meta.user || ADMIN_HANDLE);
    safeSend(adminWs, {
      type: 'social_notice',
      text: res.ok
        ? `Endret fast brukernavn til @${res.newHandle}!`
        : res.error
    });
    return;
  }

  if (action === 'set_display_name') {
    const acc = targetDev ? state.accounts[targetDev] : null;
    if (!acc) {
      safeSend(adminWs, { type: 'social_notice', text: 'Fant ingen konto for denne brukeren.' });
      return;
    }
    const cleanName = String(cmd.newName || '').replace(/@/g, '').replace(/\s+/g, ' ').trim().slice(0, 24);
    if (!cleanName) {
      safeSend(adminWs, { type: 'social_notice', text: 'Visningsnavnet kan ikke være tomt.' });
      return;
    }
    const oldName = acc.displayName || acc.handle || 'Bruker';
    acc.displayName = cleanName;
    if (state.knownDevices[targetDev]) state.knownDevices[targetDev].user = cleanName;
    if (state.trustedDevices[targetDev]) state.trustedDevices[targetDev].user = cleanName;
    if (state.verifiedDevices[targetDev]) state.verifiedDevices[targetDev].user = cleanName;
    for (const sock of wss.clients) {
      if (sock.meta && sock.meta.deviceId === targetDev) {
        sock.meta.user = cleanName;
        safeSend(sock, {
          type: 'profile_updated',
          user: cleanName,
          color: acc.color || '#3498DB',
          avatar: typeof acc.avatar === 'string' ? acc.avatar : '',
          bio: typeof acc.bio === 'string' ? acc.bio : ''
        });
      }
    }
    appendVaultRecord({
      seq: nextSeq++,
      type: 'system',
      channel: '#general-1',
      user: adminWs.meta.user || 'ADMIN',
      handle: ADMIN_HANDLE,
      deviceId: targetDev,
      text: `[Visningsnavn endret av admin: ${oldName} -> ${cleanName} (@${acc.handle})]`,
      time: formatShortTime(),
      isoTime: formatIsoNow(),
      unixMs: Date.now()
    });
    saveState();
    broadcastSocialStates();
    broadcastAdminState();
    safeSend(adminWs, { type: 'social_notice', text: `Endret visningsnavn for @${acc.handle} til «${cleanName}»!` });
    return;
  }

  if (action === 'admin_set_password') {
    const acc = targetDev ? state.accounts[targetDev] : null;
    const nextPass = String(cmd.newPassword || '').trim();
    if (!acc) {
      safeSend(adminWs, { type: 'social_notice', text: 'Fant ingen konto for denne brukeren.' });
      return;
    }
    if (nextPass.length < 6 || nextPass.length > 128) {
      safeSend(adminWs, { type: 'social_notice', text: 'Passordet må være minst 6 tegn.' });
      return;
    }
    const { salt, hash } = hashPassword(nextPass);
    acc.passwordSalt = salt;
    acc.passwordHash = hash;
    saveState();
    safeSend(adminWs, { type: 'social_notice', text: `Nytt passord lagret for @${acc.handle}!` });
    return;
  }

  if (action === 'reload_all') {
    broadcastToAllApproved({ type: 'reload_page', serverVersion: SERVER_VERSION });
    return;
  }

  if (action === 'console_cmd') {
    const out = executeConsoleCommand(cmd.command || '');
    safeSend(adminWs, { type: 'admin_console_out', command: String(cmd.command || ''), text: out });
    return;
  }

  if (action === 'set_cooldown') {
    const target = String(cmd.channel || 'global').trim().toLowerCase();
    const sec = Math.max(0, Math.min(300, Math.round(Number(cmd.seconds) || 0)));
    if (target === 'global' || target === '*' || target === 'all') {
      state.cooldowns.global = sec;
    } else {
      const slug = target.startsWith('#') ? target : '#' + target;
      if (sec === 0) delete state.cooldowns.channels[slug];
      else state.cooldowns.channels[slug] = sec;
    }
    saveState();
    broadcastCooldowns();
    broadcastAdminState();
    return;
  }

  if (action === 'set_announcement') {
    const text = String(cmd.text || '').trim().slice(0, 400);
    const level = ['info', 'warn', 'update'].includes(cmd.level) ? cmd.level : 'info';
    if (!text) {
      state.announcement = null;
    } else {
      state.announcement = {
        id: `ann-${Date.now()}`,
        text,
        level,
        createdAt: formatIsoNow()
      };
    }
    saveState();
    broadcastUpdaterAndAnnouncement();
    broadcastAdminState();
    return;
  }

  if (action === 'set_updater') {
    if (typeof cmd.latestVersion === 'string' && cmd.latestVersion.trim()) {
      state.updater.latestVersion = cmd.latestVersion.trim().replace(/^v/i, '').slice(0, 20);
    }
    if (typeof cmd.minVersion === 'string' && cmd.minVersion.trim()) {
      state.updater.minVersion = cmd.minVersion.trim().replace(/^v/i, '').slice(0, 20);
    }
    if (typeof cmd.notes === 'string') {
      state.updater.notes = cmd.notes.trim().slice(0, 400);
    }
    if (typeof cmd.downloadUrl === 'string' && cmd.downloadUrl.trim()) {
      state.updater.downloadUrl = cmd.downloadUrl.trim().slice(0, 300);
    }
    if (typeof cmd.driveUrl === 'string' && cmd.driveUrl.trim()) {
      state.updater.driveUrl = cmd.driveUrl.trim().slice(0, 300);
    }
    if (typeof cmd.forceModal === 'boolean') {
      state.updater.forceModal = cmd.forceModal;
    }
    saveState();
    broadcastUpdaterAndAnnouncement();
    broadcastAdminState();
    return;
  }

  if (action === 'reset_handle') {
    if (targetDev && state.handles[targetDev] && state.handles[targetDev] !== ADMIN_HANDLE) {
      const oldHandle = state.handles[targetDev];
      delete state.handles[targetDev];
      if (state.handleOwners[oldHandle] === targetDev) delete state.handleOwners[oldHandle];
      if (state.knownDevices[targetDev]) state.knownDevices[targetDev].handle = '';
      for (const sock of findTargetSockets()) {
        sock.meta.handle = '';
        safeSend(sock, { type: 'handle_reset', text: 'Brukernavnet ditt ble tilbakestilt. Velg et nytt @brukernavn.' });
      }
      saveState();
      broadcastSocialStates();
      broadcastAdminState();
    }
    return;
  }

  if (action === 'inspect_channel') {
    const slug = String(cmd.channel || '').trim().toLowerCase();
    const msgs = channelHistory.get(slug) || [];
    safeSend(adminWs, { type: 'admin_channel_msgs', channel: slug, messages: msgs });
    return;
  }

  if (action === 'inspect_dm') {
    const key = String(cmd.key || '').trim() || dmRoomKey(cmd.devA, cmd.devB);
    const msgs = dmHistory.get(key) || [];
    safeSend(adminWs, { type: 'admin_dm_msgs', key, messages: msgs });
    return;
  }

  if (action === 'set_appear_offline') {
    state.settings.adminAppearOffline = !!cmd.enabled;
    if (state.settings.adminAppearOffline) clearTypingFor(adminWs);
    saveState();
    broadcastSocialStates();
    broadcastAdminState();
    return;
  }

  if (action === 'create_public_channel') {
    const slug = sanitizeChannelSlug(cmd.name || cmd.channel || '');
    if (!slug) {
      safeSend(adminWs, { type: 'admin_notice', action: 'info', text: 'Ugyldig kanalnavn (bruk bokstaver, tall, - eller _).' });
      return;
    }
    const pub = getPublicChannels();
    if (pub.length >= 20) {
      safeSend(adminWs, { type: 'admin_notice', action: 'info', text: 'Maks 20 offisielle kanaler.' });
      return;
    }
    if (pub.includes(slug) || state.customChannels[slug]) {
      safeSend(adminWs, { type: 'admin_notice', action: 'info', text: `Kanalen ${slug} finnes allerede.` });
      return;
    }
    state.publicChannels = [...pub, slug];
    saveState();
    broadcastSocialStates();
    broadcastAdminState();
    return;
  }

  if (action === 'delete_public_channel') {
    const slug = sanitizeChannelSlug(cmd.channel || '');
    if (!slug || slug === '#general-1') return;
    const pub = getPublicChannels();
    if (!pub.includes(slug)) return;
    state.publicChannels = pub.filter((c) => c !== slug);
    channelHistory.delete(slug);
    if (state.cooldowns.channels) delete state.cooldowns.channels[slug];
    if (state.pins[slug]) delete state.pins[slug];
    for (const c of wss.clients) {
      if (c.meta && c.meta.channel === slug) c.meta.channel = '#general-1';
    }
    saveState();
    broadcastSocialStates();
    broadcastAdminState();
    return;
  }

  if (action === 'delete_channel') {
    const slug = String(cmd.channel || '').trim().toLowerCase();
    if (state.customChannels[slug]) {
      delete state.customChannels[slug];
      channelHistory.delete(slug);
      if (state.cooldowns.channels) delete state.cooldowns.channels[slug];
      saveState();
      broadcastSocialStates();
      broadcastAdminState();
    }
    return;
  }

  if (action === 'approve_user') {
    if (targetDev) {
      const known = state.knownDevices[targetDev] || {};
      state.verifiedDevices[targetDev] = { deviceId: targetDev, fingerprint: known.fingerprint || targetDev.slice(0, 8), user: known.user || 'Bruker', addedAt: formatIsoNow() };
      delete state.bannedDevices[targetDev];
    }
    for (const sock of findTargetSockets()) {
      if (sock.meta.role === 'admin') continue;
      const newRole = state.trustedDevices[sock.meta.deviceId] ? 'trusted' : 'verified';
      admitClientSession(sock, newRole, '');
    }
    saveState();
    broadcastAdminState();
    return;
  }

  if (action === 'trust_user') {
    const makeTrusted = cmd.trusted !== false;
    if (targetDev) {
      const known = state.knownDevices[targetDev] || {};
      if (makeTrusted) {
        state.trustedDevices[targetDev] = { deviceId: targetDev, fingerprint: known.fingerprint || targetDev.slice(0, 8), user: known.user || 'Bruker', addedAt: formatIsoNow() };
        delete state.bannedDevices[targetDev];
      } else {
        delete state.trustedDevices[targetDev];
        state.verifiedDevices[targetDev] = { deviceId: targetDev, fingerprint: known.fingerprint || targetDev.slice(0, 8), user: known.user || 'Bruker', addedAt: formatIsoNow() };
      }
    }
    for (const sock of findTargetSockets()) {
      if (sock.meta.role === 'admin') continue;
      if (sock.meta.status !== 'approved' && makeTrusted) {
        admitClientSession(sock, 'trusted', '');
      } else {
        sock.meta.role = makeTrusted ? 'trusted' : 'verified';
        pushConfigToClient(sock);
      }
    }
    saveState();
    broadcastAdminState();
    return;
  }

  if (action === 'disconnect_user') {
    for (const sock of findTargetSockets()) {
      if (sock === adminWs) continue;
      safeSend(sock, { type: 'admin_notice', action: 'disconnect', text: 'Tilkoblingen ble avsluttet.' });
      sock.close();
    }
    broadcastAdminState();
    return;
  }

  if (action === 'ban_device') {
    const makeBanned = cmd.banned !== false;
    if (targetDev) {
      const known = state.knownDevices[targetDev] || {};
      if (makeBanned) {
        state.bannedDevices[targetDev] = { deviceId: targetDev, fingerprint: known.fingerprint || targetDev.slice(0, 8), user: known.user || 'Ukjent', addedAt: formatIsoNow() };
        delete state.trustedDevices[targetDev];
        delete state.verifiedDevices[targetDev];
        for (const [tk, s] of Object.entries(state.sessions)) {
          if (s && s.accountId === targetDev) delete state.sessions[tk];
        }
      } else {
        delete state.bannedDevices[targetDev];
      }
    }
    if (makeBanned) {
      for (const sock of findTargetSockets()) {
        if (sock === adminWs) continue;
        safeSend(sock, { type: 'auth_status', status: 'banned', text: 'Denne enheten har ikke tilgang.' });
        sock.close();
      }
    }
    saveState();
    broadcastAdminState();
    return;
  }

  if (action === 'mute_device') {
    if (targetDev) {
      if (cmd.muted) state.mutedDevices[targetDev] = true;
      else delete state.mutedDevices[targetDev];
      for (const sock of findTargetSockets()) pushConfigToClient(sock);
      saveState();
      broadcastAdminState();
    }
    return;
  }

  if (action === 'set_user_heartbeat') {
    if (targetDev) {
      if (cmd.enabled === false) state.heartbeatOffDevices[targetDev] = true;
      else delete state.heartbeatOffDevices[targetDev];
      for (const sock of findTargetSockets()) pushConfigToClient(sock);
      saveState();
      broadcastAdminState();
    }
    return;
  }

  if (action === 'set_server_settings') {
    if (typeof cmd.heartbeatEnabled === 'boolean') state.settings.heartbeatEnabled = cmd.heartbeatEnabled;
    if (typeof cmd.heartbeatSec === 'number' && cmd.heartbeatSec >= 5 && cmd.heartbeatSec <= 600) state.settings.heartbeatSec = Math.round(cmd.heartbeatSec);
    if (['approval', 'invite', 'trusted_only', 'open'].includes(cmd.accessMode)) state.settings.accessMode = cmd.accessMode;
    if (typeof cmd.gifApiKey === 'string') {
      state.settings.gifApiKey = cmd.gifApiKey.trim().slice(0, 120);
      gifSearchCache.clear();
    }
    if (typeof cmd.webOnlyMode === 'boolean') {
      state.settings.webOnlyMode = cmd.webOnlyMode;
    }
    if (typeof cmd.maxMsgsPerChannel === 'number' && cmd.maxMsgsPerChannel >= 0 && cmd.maxMsgsPerChannel <= 50000) {
      state.settings.maxMsgsPerChannel = Math.round(cmd.maxMsgsPerChannel);
    }
    if (typeof cmd.retentionDays === 'number' && cmd.retentionDays >= 0 && cmd.retentionDays <= 3650) {
      state.settings.retentionDays = Math.round(cmd.retentionDays);
    }
    if (typeof cmd.maxFileSizeMb === 'number' && cmd.maxFileSizeMb >= 1 && cmd.maxFileSizeMb <= 50) {
      state.settings.maxFileSizeMb = Math.round(cmd.maxFileSizeMb);
    }
    saveState();
    runAutoPrune();
    for (const c of wss.clients) pushConfigToClient(c);
    broadcastAdminState();
    return;
  }

  if (action === 'run_prune') {
    const res = runAutoPrune(true);
    safeSend(adminWs, {
      type: 'admin_console_out',
      text: `Auto-Prune fullført: fjernet ${res.removedMsgs} meldinger og ${res.removedVault} logglinjer.`
    });
    return;
  }

  if (action === 'create_invite') {
    const rand = crypto.randomInt(1000, 9999);
    const prefix = cmd.autoTrust ? 'STJERNE' : 'CHAT';
    const code = `${prefix}-${rand}`;
    state.invites[code] = {
      code,
      label: cmd.autoTrust ? 'Klarert' : 'Standard',
      autoTrust: !!cmd.autoTrust,
      usesLeft: typeof cmd.maxUses === 'number' && cmd.maxUses > 0 ? Math.min(999, Math.round(cmd.maxUses)) : 1,
      createdAt: formatIsoNow()
    };
    saveState();
    broadcastAdminState();
    return;
  }

  if (action === 'revoke_invite') {
    delete state.invites[String(cmd.code || '').toUpperCase()];
    saveState();
    broadcastAdminState();
    return;
  }

  if (action === 'probe_ping') {
    const targets = (targetConn || targetDev) ? findTargetSockets() : Array.from(wss.clients);
    for (const sock of targets) {
      if (sock.meta && sock.meta.status === 'approved') safeSend(sock, { type: 'admin_notice', action: 'probe_ping' });
    }
    return;
  }

  if (action === 'clear_history') {
    const ch = String(cmd.channel || '*');
    if (ch === '*') {
      channelHistory.clear();
      for (let i = vault.length - 1; i >= 0; i--) {
        if (vault[i].type === 'chat' || (vault[i].scope === 'channel' && (vault[i].type === 'edit' || vault[i].type === 'delete'))) {
          vault.splice(i, 1);
        }
      }
      rewriteVaultFile();
    } else {
      channelHistory.delete(ch);
      for (let i = vault.length - 1; i >= 0; i--) {
        if (vault[i].channel === ch && (vault[i].type === 'chat' || vault[i].type === 'edit' || vault[i].type === 'delete')) {
          vault.splice(i, 1);
        }
      }
      rewriteVaultFile();
    }
    for (const c of wss.clients) {
      if (c.meta && c.meta.status === 'approved') safeSend(c, { type: 'admin_notice', action: 'clear_chat', channel: ch });
    }
    broadcastAdminState();
    return;
  }

  if (action === 'clear_all_chats_and_dms') {
    clearAllChatsAndDms();
    safeSend(adminWs, { type: 'social_notice', text: 'Slettet ALLE meldinger i ALLE kanaler og DM-er!' });
    return;
  }

  if (action === 'cloud_sync_now') {
    if (!cloudStorage.enabled) {
      safeSend(adminWs, { type: 'social_notice', text: 'Sky-lagring er ikke konfigurert ennå.' });
      return;
    }
    flushCloudSaveNow(true).then(() => {
      safeSend(adminWs, { type: 'social_notice', text: cloudStorage.lastError ? `Sky-lagring feilet: ${cloudStorage.lastError}` : '☁️ Arkivert til skyen nå!' });
      broadcastAdminState();
    });
    return;
  }

  if (action === 'vault_page_req') {
    const cursor = Number(cmd.beforeSeq) || 0;
    const pageLimit = Math.max(1, Math.min(80, Number(cmd.limit) || VAULT_PAGE_SIZE));
    const q = String(cmd.query || '').trim().toLowerCase();
    const evType = String(cmd.eventType || '').trim().toLowerCase();
    let eligible = vault;
    if (evType && evType !== 'all') {
      eligible = eligible.filter((r) => String(r && r.type || '').toLowerCase() === evType);
    }
    if (q) {
      eligible = eligible.filter((r) => {
        if (!r) return false;
        const hay = `${r.text || ''} ${r.user || ''} ${r.handle || ''} ${r.channel || ''} ${r.type || ''}`.toLowerCase();
        return hay.includes(q);
      });
    }
    if (cursor > 0) eligible = eligible.filter((r) => (Number(r.seq) || 0) < cursor);
    const startIdx = Math.max(0, eligible.length - pageLimit);
    const slice = eligible.slice(startIdx);
    safeSend(adminWs, {
      type: 'admin_vault_page',
      prepend: cursor > 0,
      hasMore: startIdx > 0,
      oldestSeq: slice.length ? (Number(slice[0].seq) || 0) : cursor,
      totalMatches: eligible.length,
      records: slice
    });
    return;
  }
}

function runAutoPrune(forceBroadcast = false) {
  const maxMsgs = Math.max(0, Number(state.settings.maxMsgsPerChannel) || 0);
  const retDays = Math.max(0, Number(state.settings.retentionDays) || 0);
  if (!maxMsgs && !retDays) return { removedMsgs: 0, removedVault: 0 };

  const cutoffMs = retDays > 0 ? (Date.now() - retDays * 86400000) : 0;
  let removedMsgs = 0;
  const keptMsgIds = new Set();

  for (const [ch, list] of channelHistory.entries()) {
    let arr = list;
    const before = arr.length;
    if (cutoffMs > 0) arr = arr.filter((m) => (Number(m.unixMs) || 0) >= cutoffMs);
    if (maxMsgs > 0 && arr.length > maxMsgs) arr = arr.slice(-maxMsgs);
    if (arr.length !== before) {
      removedMsgs += (before - arr.length);
      channelHistory.set(ch, arr);
    }
    for (const m of arr) { if (m && m.msgId) keptMsgIds.add(m.msgId); }
  }

  for (const [rk, list] of dmHistory.entries()) {
    let arr = list;
    const before = arr.length;
    if (cutoffMs > 0) arr = arr.filter((m) => (Number(m.unixMs) || 0) >= cutoffMs);
    if (maxMsgs > 0 && arr.length > maxMsgs) arr = arr.slice(-maxMsgs);
    if (arr.length !== before) {
      removedMsgs += (before - arr.length);
      dmHistory.set(rk, arr);
    }
    for (const m of arr) { if (m && m.msgId) keptMsgIds.add(m.msgId); }
  }

  let removedVault = 0;
  if (removedMsgs > 0 || cutoffMs > 0) {
    for (let i = vault.length - 1; i >= 0; i--) {
      const r = vault[i];
      if (!r) continue;
      const isChatOrDm = r.type === 'chat' || r.type === 'dm';
      if (isChatOrDm && r.msgId && !keptMsgIds.has(r.msgId)) {
        vault.splice(i, 1);
        removedVault++;
      } else if (cutoffMs > 0 && isChatOrDm && (Number(r.unixMs) || 0) > 0 && Number(r.unixMs) < cutoffMs) {
        vault.splice(i, 1);
        removedVault++;
      }
    }
  }

  if (removedMsgs > 0 || removedVault > 0) {
    rewriteVaultFile();
    saveState();
    broadcastAdminState();
  } else if (forceBroadcast) {
    broadcastAdminState();
  }
  return { removedMsgs, removedVault };
}

setInterval(() => runAutoPrune(), 30 * 60 * 1000);

setInterval(() => {
  for (const ws of wss.clients) {
    if (!ws.isAlive) { ws.terminate(); continue; }
    ws.isAlive = false;
    ws.ping();
  }
}, 40000);

// Interactive Server Console when running in a terminal (stdin)
if (process.stdin && process.stdin.isTTY) {
  const rl = readline.createInterface({ input: process.stdin, output: process.stdout, prompt: 'chat-server> ' });
  rl.prompt();
  rl.on('line', (line) => {
    const out = executeConsoleCommand(line);
    if (out) console.log(out);
    rl.prompt();
  });
}

let shuttingDown = false;
async function gracefulShutdown(sig) {
  if (shuttingDown) return;
  shuttingDown = true;
  if (cloudStorage.enabled) {
    try {
      await Promise.race([
        flushCloudSaveNow(true),
        new Promise((r) => setTimeout(r, 4000))
      ]);
    } catch { }
  }
  process.exit(0);
}
process.on('SIGTERM', () => gracefulShutdown('SIGTERM'));
process.on('SIGINT', () => gracefulShutdown('SIGINT'));

(async () => {
  await loadCloudStateOnBoot();
  ensureAdminPasswordSeed();
  runAutoPrune();
  server.listen(PORT, () => {
    console.log(`Chat Smart Relay v${SERVER_VERSION} (v5) lytter på port ${PORT}${cloudStorage.enabled ? ` | Sky-lagring: ${cloudStorage.connected ? 'TILKOBLET' : 'FEIL'}` : ''}`);
  });
})();
