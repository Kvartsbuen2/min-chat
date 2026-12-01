const http = require('http');
const https = require('https');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const zlib = require('zlib');
const readline = require('readline');
const { WebSocketServer, WebSocket } = require('ws');

const PORT = process.env.PORT || 3000;
const SERVER_VERSION = '3.8.2';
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
const LEGACY_FILE = path.join(DATA_DIR, 'chat_relay_legacy.json');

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
  deletedUsers: {},     // v3.6.4: accountId -> { accountId, deviceTag, oldUser, oldHandle, color, deletedAt, deletedBy, ip, host, createdDevice, lastDevice }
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
const MAX_LEGACY_ARCHIVE = 5000;
const legacyArchive = []; // v3.7.0: Admin-only archive of deleted/wiped/cleared messages (NEVER sent to non-admins!)

function saveLegacyArchiveLocal() {
  try {
    fs.mkdirSync(DATA_DIR, { recursive: true });
    fs.writeFileSync(LEGACY_FILE, JSON.stringify(legacyArchive.slice(-MAX_LEGACY_ARCHIVE)), 'utf8');
  } catch { }
}

function archiveMessageToLegacy(m, scope, scopeTarget, deletedBy, reason) {
  if (!m) return null;
  const archived = {
    archiveId: `${Date.now()}-${Math.random().toString(36).slice(2, 8)}`,
    seq: Number(m.seq) || 0,
    msgId: m.msgId || '',
    scope: scope === 'dm' ? 'dm' : 'channel',
    channel: scope === 'dm' ? (m.channel || '@DM') : (scopeTarget || m.channel || '#general-1'),
    dmRoomKey: scope === 'dm' ? (scopeTarget || '') : '',
    fromDeviceId: m.fromDeviceId || m.deviceId || '',
    toDeviceId: m.toDeviceId || '',
    deviceId: m.deviceId || m.fromDeviceId || '',
    user: m.user || 'Bruker',
    handle: m.handle || getHandleFor(m.deviceId || m.fromDeviceId),
    deviceTag: m.deviceTag || deviceTagFor(m.deviceId || m.fromDeviceId),
    color: m.color || '#dbdee1',
    text: m.text || '',
    edited: !!m.edited,
    editedAt: m.editedAt || '',
    replyTo: m.replyTo || null,
    reactions: m.reactions || {},
    gif: m.gif || null,
    poll: m.poll || null,
    file: m.file ? stripFileData(m.file) : null, // NEVER store binary bytes in DB!
    time: m.time || '',
    isoTime: m.isoTime || '',
    unixMs: msgUnixMs(m) || Date.now(),
    deletedAt: formatIsoNow(),
    deletedUnixMs: Date.now(),
    deletedBy: String(deletedBy || 'SYSTEM').slice(0, 48),
    reason: String(reason || 'deleted')
  };
  legacyArchive.push(archived);
  if (legacyArchive.length > MAX_LEGACY_ARCHIVE) {
    legacyArchive.splice(0, legacyArchive.length - MAX_LEGACY_ARCHIVE);
  }
  return archived;
}

function archiveListToLegacy(list, scope, scopeTarget, deletedBy, reason) {
  if (!Array.isArray(list) || !list.length) return 0;
  let n = 0;
  for (const m of list) {
    if (!m || m.type === 'system') continue;
    archiveMessageToLegacy(m, scope, scopeTarget, deletedBy, reason);
    n++;
  }
  if (n > 0) {
    saveLegacyArchiveLocal();
    scheduleCloudSave(false, true);
  }
  return n;
}

// =========================================================================
// v3.8.0: WebAssembly Multiplayer Chess Engine & Lobbies (4.8 KB chess.wasm!)
// =========================================================================
const CHESS_WASM_B64 = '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AXEiCUEARyEDIAYgBDoAACAIQQA6AABBA0EBIAkbIQQCQCAFQQZHDQACQCAAQTxHIgYNACABQT5HDQBBAEEALQCfioCAADoAnYqAgABBAEEAOgCfioCAACAEQQRyIQRBfyEGDAMLAkAgBg0AIAFBOkcNAEEAQQAtAJiKgIAAOgCbioCAAEEAQQA6AJiKgIAAIARBCHIhBEF/IQYMAwsCQCAAQQRHIgINACABQQZHDQBBAEEALQDniYCAADoA5YmAgABBAEEAOgDniYCAACAEQQRyIQRBfyEGDAMLQX8hBiACDQIgAUECRw0CQQBBAC0A4ImAgAA6AOOJgIAAQQBBADoA4ImAgAAgBEEIciEEDAILQX8hBiAFQQFHDQELAkACQCABQQhJDQAgAUF4cUE4Rw0BCyABQeCJgIAAaiAHQQN0IAJBBSACQX5qQQRJG3I6AAAgBEEgciEECwJAIAAgAWtBEEYNAEF/IQYgASAAa0EQRw0BCyABIABqQQF1IQYLQQAgBjYC1ImAgAACQAJAIABBPEYNACABQTxHDQELQQBBACgC0ImAgABBfHE2AtCJgIAACwJAAkAgAEE/Rg0AIAFBP0cNAQtBAEEAKALQiYCAAEF+cTYC0ImAgAALAkACQCAAQThGDQAgAUE4Rw0BC0EAQQAoAtCJgIAAQX1xNgLQiYCAAAsCQAJAIABBBEYNACABQQRHDQELQQBBACgC0ImAgABBc3E2AtCJgIAACwJAAkAgAEEHRg0AIAFBB0cNAQtBAEEAKALQiYCAAEF7cTYC0ImAgAALAkACQCAARQ0AIAENAQtBAEEAKALQiYCAAEF3cTYC0ImAgAALQQBBAEEAQQAoAuSKgIAAQQFqIAMbIAVBAUYbNgLkioCAAAJAIAdBAUcNAEEAQQAoAtiJgIAAQQFqNgLYiYCAAAtBACAHQQFzIgc2AuCKgIAAIARBwAByIAQgBxCJgICAABshAwsgAwvGAgEHf0EAKALgioCAABCJgICAACEAQQAhAQN/AkACQCABQcAARg0AIAFB4ImAgABqLQAAIgJFDQFBACgC4IqAgAAgAkEDdkEBcUcNASABEIuAgIAAQQFIDQFBfyEDQQAhBEEAIQFBACEFAkACQAJAA0AgAUHAAEYNAQJAIAFB4ImAgABqLQAAIgJFDQAgAkEHcSIGQQRGDQMgAkEDcUEBRg0DIAZBBnFBAkcNACAFQQFKDQMgBUEBaiEFIAZBA0cNACAEQQFqIQQgASABQQN2akEBcSECAkAgA0EATg0AIAIhAwwBCyADIAJHIQYgAiEDIAYNAwsgAUEBaiEBDAALC0EEIQEgBUECSA0BIAVBAkcNACAEQQJGDQELQQUgAEEAKALkioCAAEHjAEobIQELIAEPC0ECQQMgABsPCyABQQFqIQEMAAsLC+oBAgBBgAgL0AEEAgMFBgMCBAAAAAAAAAAA/v////7//////////////wEAAAABAAAAAgAAAAIAAAD/////AQAAAP7///8CAAAA/v///wIAAAD/////AQAAAP//////////AQAAAAEAAAD/////AQAAAP////8BAAAA/////wEAAAAAAAAAAAAAAAAAAAAAAAAA/////wEAAAD///////////////8AAAAAAAAAAAEAAAABAAAAAQAAAP////8AAAAAAQAAAP////8BAAAA/////wAAAAABAAAAAEHQCQsMDwAAAP////8BAAAA';
const CHESS_WASM_BUF = Buffer.from(CHESS_WASM_B64, 'base64');
let CHESS_WASM_MOD = null;
try {
  CHESS_WASM_MOD = new WebAssembly.Module(CHESS_WASM_BUF);
} catch (err) {
  console.error('Failed to compile chess.wasm:', err);
}

const chessLobbies = new Map(); // lobbyId -> lobby object
const MAX_CHESS_LOBBIES = 30;

function createChessInstance() {
  if (!CHESS_WASM_MOD) return null;
  const inst = new WebAssembly.Instance(CHESS_WASM_MOD);
  inst.exports.init_board();
  return inst;
}

function chessPositionKey(ex) {
  if (!ex) return '';
  const mem = new Uint8Array(ex.memory.buffer);
  const bp = ex.get_board_ptr();
  let s = '';
  for (let i = 0; i < 64; i++) s += String.fromCharCode(65 + (mem[bp + i] & 15));
  return `${s}|${ex.get_turn()}|${ex.get_castling()}|${ex.get_ep_sq()}`;
}

function getChessStats(deviceId) {
  const acc = deviceId ? state.accounts[deviceId] : null;
  const st = (acc && acc.chessStats && typeof acc.chessStats === 'object') ? acc.chessStats : null;
  return {
    wins: Number(st && st.wins) || 0,
    losses: Number(st && st.losses) || 0,
    draws: Number(st && st.draws) || 0
  };
}

function recordChessResult(winnerId, loserId, isDraw = false) {
  if (!winnerId || !loserId || winnerId === loserId) return;
  const accA = state.accounts[winnerId];
  const accB = state.accounts[loserId];
  if (accA) {
    if (!accA.chessStats || typeof accA.chessStats !== 'object') accA.chessStats = { wins: 0, losses: 0, draws: 0 };
    if (isDraw) accA.chessStats.draws = (Number(accA.chessStats.draws) || 0) + 1;
    else accA.chessStats.wins = (Number(accA.chessStats.wins) || 0) + 1;
  }
  if (accB) {
    if (!accB.chessStats || typeof accB.chessStats !== 'object') accB.chessStats = { wins: 0, losses: 0, draws: 0 };
    if (isDraw) accB.chessStats.draws = (Number(accB.chessStats.draws) || 0) + 1;
    else accB.chessStats.losses = (Number(accB.chessStats.losses) || 0) + 1;
  }
  saveState();
}

function sqToAlg(sq) {
  if (sq < 0 || sq >= 64) return '??';
  return String.fromCharCode(97 + (sq & 7)) + String(8 - (sq >> 3));
}

function formatChessMoveLabel(pieceBefore, from, to, promo, flags, nextStatus) {
  const pt = pieceBefore & 7;
  let txt = '';
  if (flags & 4) txt = 'O-O';
  else if (flags & 8) txt = 'O-O-O';
  else {
    const pNames = ['', '', 'N', 'B', 'R', 'Q', 'K'];
    const cap = (flags & 2) ? 'x' : '';
    if (pt === 1) {
      txt = (cap ? String.fromCharCode(97 + (from & 7)) + 'x' : '') + sqToAlg(to);
    } else {
      txt = (pNames[pt] || '') + cap + sqToAlg(to);
    }
    if (flags & 32) {
      const pr = (promo >= 2 && promo <= 5) ? promo : 5;
      txt += '=' + (pNames[pr] || 'Q');
    }
  }
  if (nextStatus === 2) txt += '#';
  else if (flags & 64) txt += '+';
  return txt;
}

function chessPlayerSummary(seat, onlineMap) {
  if (!seat || !seat.deviceId) return null;
  const st = getChessStats(seat.deviceId);
  return {
    deviceId: seat.deviceId,
    user: getDisplayName(seat.deviceId, onlineMap) || seat.user || 'Spiller',
    handle: getHandleFor(seat.deviceId, onlineMap) || seat.handle || '',
    color: (state.accounts[seat.deviceId] && state.accounts[seat.deviceId].color) || seat.color || '#dbdee1',
    wins: st.wins,
    losses: st.losses,
    draws: st.draws
  };
}

function serializeChessLobbySummary(lobby, onlineMap) {
  return {
    id: lobby.id,
    name: lobby.name,
    hostDeviceId: lobby.hostDeviceId,
    status: lobby.status,
    white: chessPlayerSummary(lobby.white, onlineMap),
    black: chessPlayerSummary(lobby.black, onlineMap),
    spectatorCount: lobby.spectators.size,
    moveCount: lobby.moves.length,
    result: lobby.result || null,
    createdAt: lobby.createdAt
  };
}

const chessHubChat = []; // Recent chat messages on the Spill / Sjakk lobby hub

function pushChessLobbySysChat(lobby, text) {
  if (!lobby || !text) return;
  if (!Array.isArray(lobby.chat)) lobby.chat = [];
  const rec = {
    id: 'cc_' + crypto.randomBytes(4).toString('hex'),
    system: true,
    text: String(text).slice(0, 260),
    time: formatShortTime()
  };
  lobby.chat.push(rec);
  if (lobby.chat.length > 150) lobby.chat.shift();
}

function serializeChessLobbyDetail(lobby, onlineMap) {
  const ex = lobby.wasm ? lobby.wasm.exports : null;
  let boardArr = [];
  let turn = 0;
  let engineStatus = 0;
  let checkKingSq = -1;
  if (ex) {
    const mem = new Uint8Array(ex.memory.buffer);
    const bp = ex.get_board_ptr();
    boardArr = Array.from(mem.subarray(bp, bp + 64));
    turn = ex.get_turn();
    engineStatus = ex.get_status();
    if (ex.is_in_check(turn)) checkKingSq = ex.get_king_sq(turn);
  }
  return {
    ...serializeChessLobbySummary(lobby, onlineMap),
    board: boardArr,
    turn,
    engineStatus,
    checkKingSq,
    moves: lobby.moves,
    chat: Array.isArray(lobby.chat) ? lobby.chat : [],
    drawOfferBy: lobby.drawOfferBy || null,
    rematchBy: lobby.rematchBy || null
  };
}

function broadcastChessLobbies() {
  const onlineMap = getOnlineByDevice();
  const list = Array.from(chessLobbies.values())
    .sort((a, b) => {
      const ord = { waiting: 0, playing: 1, finished: 2 };
      const d = (ord[a.status] ?? 9) - (ord[b.status] ?? 9);
      return d !== 0 ? d : (b.createdAt - a.createdAt);
    })
    .map((l) => serializeChessLobbySummary(l, onlineMap));
  for (const c of wss.clients) {
    if (c.meta && c.meta.status === 'approved') {
      safeSend(c, { type: 'chess_lobbies', lobbies: list });
    }
  }
}

function broadcastChessLobbyState(lobby) {
  if (!lobby) return;
  const onlineMap = getOnlineByDevice();
  const detail = serializeChessLobbyDetail(lobby, onlineMap);
  const participants = new Set(lobby.spectators);
  if (lobby.white && lobby.white.deviceId) participants.add(lobby.white.deviceId);
  if (lobby.black && lobby.black.deviceId) participants.add(lobby.black.deviceId);
  for (const c of wss.clients) {
    if (c.meta && c.meta.status === 'approved' && participants.has(c.meta.deviceId)) {
      safeSend(c, { type: 'chess_state', lobby: detail });
    }
  }
}

function pruneStaleChessLobbies() {
  const now = Date.now();
  let changed = false;
  for (const [id, l] of chessLobbies.entries()) {
    const age = now - (l.lastActivityAt || l.createdAt || now);
    if (l.status === 'finished' && age > 30 * 60 * 1000 && l.spectators.size === 0) {
      chessLobbies.delete(id);
      changed = true;
    } else if (l.status === 'waiting' && age > 20 * 60 * 1000) {
      chessLobbies.delete(id);
      changed = true;
    } else if (age > 4 * 60 * 60 * 1000) {
      chessLobbies.delete(id);
      changed = true;
    }
  }
  if (changed) broadcastChessLobbies();
}
setInterval(pruneStaleChessLobbies, 5 * 60 * 1000).unref();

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
    deletedUsers: state.deletedUsers || {},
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
    vault: compactVault,
    legacyArchive: legacyArchive.slice(-MAX_LEGACY_ARCHIVE)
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
  if (saved.deletedUsers && typeof saved.deletedUsers === 'object') Object.assign(state.deletedUsers, saved.deletedUsers);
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
  if (Array.isArray(h.legacyArchive)) {
    legacyArchive.length = 0;
    for (const r of h.legacyArchive.slice(-MAX_LEGACY_ARCHIVE)) {
      if (r) legacyArchive.push(r);
    }
    saveLegacyArchiveLocal();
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
    chessWins: getChessStats(acc.accountId).wins,
    chessStats: getChessStats(acc.accountId),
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
      if (saved.deletedUsers && typeof saved.deletedUsers === 'object') Object.assign(state.deletedUsers, saved.deletedUsers);
      if (Array.isArray(saved.multiAccountLogs)) state.multiAccountLogs = saved.multiAccountLogs.slice(0, 150);
      if (Array.isArray(saved.publicChannels) && saved.publicChannels.length) state.publicChannels = saved.publicChannels;
      if (saved.customChannels) Object.assign(state.customChannels, saved.customChannels);
    } else {
      // Wipe legacy pre-v3 state & vault cleanly!
      try { fs.unlinkSync(STATE_FILE); } catch { }
      try { fs.unlinkSync(VAULT_FILE); } catch { }
    }
  }
  if (loadedEpochOk && fs.existsSync(LEGACY_FILE)) {
    try {
      const parsedLeg = JSON.parse(fs.readFileSync(LEGACY_FILE, 'utf8'));
      if (Array.isArray(parsedLeg)) {
        for (const r of parsedLeg.slice(-MAX_LEGACY_ARCHIVE)) if (r) legacyArchive.push(r);
      }
    } catch { }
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
const WEB_CLIENT_HTML_GZIP_B64 = 'H4sIAJoTD2sC/+y9aZfc2HUg+F2/ApWUKiOKEUEEYs8kU+JetEgWzWSV7CnRNAJARKAyIhAEEJlMUdnHp6c9i8dtS/Ii2eNepqc03ePuttuzdOucWfqcrn+iPzD9E+be9x6AtwKIzCzZnjOyixkA3nrffffd/d3+4MEn91/95ouH1iJdLY++cRv/WEt3Pb+zt4728EXg+vBnFaSu5S3cOAnSO3ufvnrUHu9lr9fuKrizdxoGZ5soTvcsL1qnwRqKnYV+urjjB6ehF7TJQ8sK12Eaust24rnL4E63Y0vNpItgFbS9aBnFXEs3ukF35jhYdhmuT6w4WN7ZW7nrcBYk0OMiDmZ39m5lLzpfJNEay6ZhugyO7i/c9PYt+vsbt5P0HP9+w7IO4ihKrffwy7La7em8vXLD9YHF+jos3iehH0zdGD45U8fvdblPnhv7+L7n9J0x/x76hPe9bq/X49+H682WfBj33L7NfVhEpwH20Bv0Rj2P++B6aXgawJe+3Xf6k/xLFPukQtftTrtB9jrZTotPztAZO3lbafAOe/anfhB0+ZftaRzOF/ht5sx6s4HwbbVNA5zhpD+Zun3hkx+u4MPYHvfHef+u58GCwevBeDiYOeLrfJL90cDx8sbmcRCsCRDdwcAV3uY1usE46PvZNx8QlLz2XR5a9HVex+3y0z9zY+xkZk9hsfDlBeLAR9Z7axq9gyX+QbieH1gUdgDCd4fWyo3niBD2obVxfZ98h98XUA23SQsK++cMfxYBBWHXtr9Fe5y63sk8jrZrgN6pGzdyDGvS7wTFs08IT/Z+BjjfnrmrcHl+YO0dB/MosD59steykvMkDVbtbdiy2u5mswza9E3LehlNozSCEu46aSdBHM64pmBmgD3dweYdfYnAmS2jswNrEfp+sM5B0YFGARp+mGyWLvQ9WwYABPwXVjoOAA0jAAYMe7taH/IT9k8XhxbZ3uTx9OyQNnjrI+tVtIGNY310C9tP6YMIsME4G9gqhOVW3laBMV+wNI0AHbubd1YSLUM/K0w+s7Li1MgrdxnO1+0QwJjA3ABHg5h+mLsbnE02jAIBrG4/e0lgcxZjyXWEfyksYaqrYL1tT9M1m2ze8Tpas63C4NUbZo1lUy/esKnFrh9uYXRj8b0612LvN0tgRyiQCQcZKWiq+JP37m3jBCttorCAlhGMX2yTNJydtxklFz8S+CWLGCg67qwMeNPYXfsErio66jqia4UD5OpDVX74E/xKXpwxOI9t2MtmAFjLIIXG28nG9cjCt+1OL+8C9lB7Ey6XbH35nrqdfKsJ/Y1sW0IlaE5e1HyxJ5NJ6Q4oX0VCtJs7Yot2YVOAZRLSrV8MxLI7XSdp0Z7pQ756GWgOCBlG8qqMn54GzRz8N2azmQTYTrRNfRdmoW0AaTlXnR2BGQwFeLCiwBmsXDqNzXaZBJaTACsyQ24koF1/5yQ4n8XAgySsxHvL/laLEHT4GSEapICGXShtDcR3dmfk4GtKRpPUTbcJjx45Dodr4F6Cdl3yM1KoD9AGq+tcEmeQV9Hs7J4WXYcZumrRojZSmfFnkDBCuIDpk20WKGSUA2UJOmXcU/NQqOUjc5fRWbL/MxJLHiTgwZIemjFNolTK6DpA39ZwRAK+it2rLRK+plnaxPscs4fTwJlMzIUBKSo7ZFMoa+K9pdszSg3A4/rzpMxYZTPFXGf9kTeaMd6hswAaDiyObhcVh2j59hko22eA28euPF8rNk9t5N9ll5XScMMe0W7OCwl6O2wcrlYnWURn/PHLky6ltJWkcaTikXig0nWlTCCdC44KG6RUlXzexNEsXAaEX4ijZXI5DkBpZelOg6XEEjjkoDZDXl0pQ+PkLP48Pd+g+AoN7L1uacslwRJwnmHzVXmz+kygAcvFM8UW0JNBKGd04TDG1ee3nsyu1gVNQZK7fce8YGrFg1nkbZMyyNISRKBT+YCc52CHNEKe49D/vrHjw1J2/BIMx2UY9RyIdWkMFQofL6Opu7TurtdQ0AtAVkqtD61PN8jvWffcOCnkxfbUhYMiNp8AORZPEIvHOizuGRjynPbWhwmhWu1pkJ4FVHDO5ESZJVPF0Xg+dRt2y2L/33EGzRyOxUQVssvRW64UcK6RBO0bzrDXHUwKptifBoOcrebq4uEu1+37juP0eX7cH/kTte6WrpFUu+v1fMcranvj2cj3lNpEkxWtdyfpKvNF8egeql+gGaBODGPOoviErBF/sEid8WoGaExRh8BOyhjWOFi6qHwrujymmkDWHdMLiiTEGQoajeytY5eyF6wpiWYzFcuOOg2Dysao/bGsHwAZ8hFcPW5z0xG1cbh+HG1K9mAOsFn4LmBKunCdBCkjFuKc2U4g/9cZDJrSEJyBcQjK7pguI+/kUCyceHAkLHkEyObchhruNo04dR5uXHL4Udqha+ngACjG9CRM2TNZ8Gyxh/UrtdPFdjVV9o4oumaHC9M0kIbpMrZRES+vwWXouoaGieAAQFhDHSGt1GzIKhO7qEBOMyIMzqIYCON2swliz02Cavb3QobCwSyMk7TtLcIlyg9s9G2gNIA9+YLA5gu5A/66+K0C7aUlGyqMFbBP1kQHSOcSEneZIqZQO7I519G9UOxau6cEay6BWYRA5/Mr9L/fksCA+NTt5jSRKNXzA7Inc1FG+GrFMwKVjRvDsOrIUQJza8DmQbYMpDaZ/QFg9iy9Vi1ZBvd6nFOpVMW11qHGIlNz9Gt5ewahB3vAgjxd5Y43+7Cu3SBvLRPJ1AOYDKh4HSyX4SYJk0OtGFw0CPy2JOF1TRKeH66ah9fT83YdA0mCI8qfB0ZSk+lCeBQlSk+VxtbUHSOhHlXpAZloFSQBsNmX0Ydp1V58g52ICBjVii6x0mymqXVj6I+ckZdRpjh4S5QuZfRbUcqUiLljQcyVyFBOvHcmgGMO1DhkxpobNkleDI3dErZSOUWzAUt267WgMI6HKnN22z+kcgiMBX/M1j4mM8Z4LEvczrhUF6HfGMqm+tuUizOYdPCw3dRQA0sVSg4FziquVPYDz7gZRW2sXKWkQ96mnnMNwWqTnrcXANm6OjWKMQJrRNjucc7ognT1zA3X6GSSQkGYBxWy0NabmdnYpiohCFD5coKRsE8lsSaXA3NTOfZDeNFAsWf3tfbsfqWCwKA04g3P40tTqYzwXeSDJ+4w0uoNNRRoVEGBzGSFdOMHiSfTuXKt61VJGqdQxkFE0dKPztbXY0hQxFinb7es7mjcgvMStTrdoVE9qy3fHyhMgd8bBnVFBpUv6JdZODgDYZnVTYBZHUMA2QeXVu/QHbXDEaKe7SOcdU+r/NvV7CIKfZVC42VEtRJ7DqWVgRfFzFhdAOG6zy4esy/YCuxgK8LTYxOHwEed72rj56pWCqpqp+QELD1S9T1SL7OdTlZyQpLzr/xM1XfInNR2OFpZRY2GttTtIa+YrAp1CGfsVAhJdohF63Wlgl3g0HtUT1x+kN0YTp2pEyh0DTXKkrrJrqO0vz71/IU0a6O2nbIjj4LAZ0zIDH9qmBBFtShNEMlxofndkSUhY+fNaziKUnVkocM0FDUoIanDq0xn+wWqrJJ5O0ZYlXBG2vlJ5hGRYlda4s2UlNN50aFp95lsdOkOsn0m1iKPxfnFO/swyt4OTgHFkkyBzLcB8tNmed5Oo/ZKpwHQnvv2WBRbUb9EHcJ4ZpDudx5wrCAvdGajmC3dZAE8+XyxxBMMpsH5PEGhR/jdApEusQLUu8pOT3kROgXi4aTMYzxGj6huy3L6DuFfHAZQK3OUMmnnSKkCmXJgSwjlTgEAwAmy9UeVbrtAn8wgYl+aEe7t5ld6HfZ1TsWJwqLrIxNrU04N/xHsIb2MISycyzJpRMTDgkLzm4TVyncIZ1cZCBgD8DcoxxWVqsqPVTirGAV7kyl9WCrw/wokeRks16OV5RoEQXtZyQmonASVtaMvwvYm2tDaZoub5vCex6EPI1vB+5QEVcDZkiDV3gRu2oC93AMoN7/eDaEh/jlmkC1ZCMzuu1xgdnq27LAunrHiZiKGq54j76ahbFwcF0oaAa4KJ4CQO+QLeoso9ALJW6SveIv0a9szRrXsGbIP8690R/Azr7clOAsfCfBpdLMzlwQYnLqpbC7vKWSiZ/KJHmSmpSvZPwX9nVaY1vvZKFp7RfeXa5VzSyR5uU3QJko9lHJ0yAkEjSGp0Bcjf/F2G6XBFR2KtYTWKVjtCk9yhasZDFrZf8DT5MqMUqYmEwy1K1xuQ5WU9gOecCj2R72ng0mXtLOb5WWMftxCmtlVmcXqjmscNTyK1PPFlCp1Ys4GYFLfamwDBUdHYvh20P0g/dNZg/moGk6biF3gTsqUiYJ+Ug50KqpkcypzZsi29nQAi9EtwXWr+AfQfVSh6lMqDGWVbpf3tDBthXIfAT+YudtlKpCUNFxdxpKDVQM/pE7Zsk2yAicwphKoUQrL7fFIQU3GpfFuhIDl0WSd/kCzFzdx0C524xlAClA5cIHwkj9tfCOCAPt1Oefykes6yFMpCjZY4SDGMeT8FoAA4/9UXM5JqEDn+zm+5TWJhlCnLtA4lX5NbsBlVHasC2rb0QE4s9EyOY4qB7Q+APxOznWOAgQLJyrS3nVEzgx0UlitYKsrOfOKXnylEZ6XDr6RALWDyraohI5CQZ3DB71Uy92pNRILbsBw5c6DLIaPX+yxQJ5JMbbW3CkOw2v0+4CSNP6qqcoHPcekPCowOQPeD6JoBXtK4h2p72AN3wKqTyP+5oU7gjylK2Er5z5c1zf0EnKYGstK9a/9EjaqmDvza9Cwp+Qz789Q13lBpjQawu4ul3wvWFi2OJdbE2WOPHOqPM9IFu/llfEnZov2jWDg2aOpxpJdchJiHPT5BuOsPrTuM9sacmnhJjNxA+vUpi/eK6Zjp6+lZYj/hYxx3R6hV5YPVIs89QYncFBiewWbYgXLqLRTm99llfwoTS7ReU/unLQDsJNCSJQIkmGVOKvCTT3n5dFy1ItT89KR3SNhFcBLcTGuROcLm7gNJ7m8GvlEDtbpgrrVNpwmr0AGjol0jtJIclhZuWeo3BsmitpZGHKmem4B7ShibzmlAvmJyqzfbNjoK1BE4ALfyBTRvZJKbaLvEqN5FbP3OkqJqkcbFKkKH9kef4niFGzxu2nqegsS1TItglmosAUvWlbHJSXaRehAhd2tPEqA0Lb6fiRjwea2g9tIPgOiLBOmURa2kldT/Ed/hU4hupHUphtsnpnpjO1zGr2WbXL6pNFrW9H0iwDYrlmIuicc8KG03EInsvvg376DIEXuJ0SkKUJfiIjSduGQzlTSAn4NBcbiCnk3apwpGRrKsXx9hRL3h5U8o0Zte31Re06VE6NOzaTTM16TAlQCX/2oAcK6Vwm5/a9RyDUYqcqYXZvLgaNPjKMGucpOgRfC5OvGmwp1DmDhvGABRw0BdalG5hQV7xSxFVld0VJLVYDaeTAsGt0vWPtZziRp1CDADafDqSTQcbwFafkFyYzR7XRLsmdwBYUUGqLFhv4f1ZR1x63BoDXM4sHyBBtqjVFm4eHqNGnqjXzyMHHj0VrC38m+4QTSw8xFVSRvOmKvp1mYMaznDA81OJwvRA5xmn1L7wejTrDs0C0KCl7/FHOK1E118mAAIvT9/kwNBjDghowZ3Fh4xaSqv4U9ELrwd71dBXHoAd/mTrdLOK3hRSIYRvp9PjxOiONWiQ+3cRznWug/8zOrDuYYXAu5v+CnuZsDW14LcMSdLolml+OZB4Bs2SCA6UVpOzoL/Ay0GHJJOAXArjrRn6LvBgsA1es29MomR6L3KOf6brII6mg1C3ajCCW1r2wcZAe3XSv6wHR+mXw3LmQoVzikvYrcJM2D4/F3iTtAZlMZ9yXvmYILuazJX1iGqrnnyqYuYwwrdmB10EeuHZV8AIhGZFz4AORuX32TU41eSBznPhF61xo07+U1yXOVi06Okd2+zUX9wwpmK85LpGZ5Nw+UiHx3mUmWK3z42sK0cyCOHNmZYnKl7VUgBu/iKE6m5Ii7AQzHPVasZd3YrlEhci8HAh9PnikqSdtl4WT1FK2lSta+MR6W0672hyp7yp9NAlYjC4KqcGVBhk0RataiVy7Myun8ZOsrp5on7W20zQnZcXjtrdQaZZJU6x7fQxYDKgf0axSwdYJSRKUv02/b1kCalyZfT/aJumnkj/iVk3GVNf27k8RnIiSGM8Q56yQcFQXULKThegEcWSqhWyUYYWFF9QhXuYCsoOweE5Y0DujY4VBMQ89dVqweywwkN72LeEaozjLEE1XjhqbJICEjO9kBNUOgCzsy13nhXX3duvyqyFlVtClFOe35rGoL6ayMMUHKwAmwgF3lI4N44w0lJxrfEKqNmkXUZn+9CdxqmNAcQdNlCGGo6fsw0O5JIXohm2keJCLgdu5rjq7mA5Sn+8SAq3NHz4vYE8GMG9gTN4/gC7yTNk3dpwviUzWRguHK1pwKBdrzjXeiE1PSQ6FYEMd8wsDZ2BvnVmfi9V7gwPUzQOOxzAB1B9fDATl9rcmaN9VksysT+nMIhKs5o2NZtH8fkzLzhG3iYNJmHX7nTOZprwPIYd3dpgvr2CNRV437izgCGf6FmyRorLWeuWsXw6O8aLVx0xBEzCbjSoFMLjDuhARrXWFFOGFOt0YwciAzc/wLkG14YewtA8tNMXSgRbQvs/6AaKFudMfdSde3hoPMn+Cqq1bqoXwhAaFs4UgxzrmA94JwZC8IUbvE5Z3XaJh6g96439fTMlVBgv75BBeNzCi+twYDHTPKpTMj01lG84hNR2Ni19I5PqqlaGPRVb33DIr0cU153JDaWe17o3Ec7NUzhssuYkLjqTtN5F1BPM7LvPa7sxj/07nzqimlZqofbcWRJq/GUDNoc4Tu5XPyiCysvQv70evsrmET5pPnyzGwDTpFR6bqKxoiaoD3l47wy3K+cA2GwdLPhCOj19IO4eG1UFVxq67I2aVm++rrJ8JbikpFKAF1dxadbvSGvYmB2k1Uxq17KYlJO7cdJA1SVZM4Q3TQzS7VMDiakkYIL1THeyC3l1johzysl6dALK5mKZh4k9kuomm3JDhfmFNpjj96nm6nq9CIT9IC9ysWuJRMz6IozWOuBGFE9sniZJQS14wbTtCzs+tgvlaXLdm1nb+khU9bZCkSlXgI4l07VwkRvDEO3K7ONOKUxjJx163o0yIUXtvKeHMLSe7WP/b6uXMq8LUPMP147FNXPevxk0fWdAuUb92yXrAguw8tvDKIfLoPXFmmaJ2HM52lSWtq7ppcjc2Oxjd6017QH+ttiPmtQzvkCHYMx+O4Rr7GXWxTDC4U8K38uSwZXU4Ud/UtxrbFWMi6YkV2vI3kaOKCj1f5bs9deg1yp43VJlxnsyk6OZCyI7HsAsp2kZNpXoZl93qzvluhXJZUxH2jiljJrjoZXy5H7IUE/DJxhhXTcrlSZoB+RZo2kTuYdj3Hrso+wdPYEoRlA9Rmliplb284ruP1ejuxtqOS4INxRUzebpwtN7Va+09NXYItJIEbewvmpqvzGbf5yKXLML0j4fzRLxEbxa+MfURh2dklm2C3QijRc4/y1HbgHrGqtwg3VdtKueyr/U6TnyTfPX3zYlhWkTuEAT9dZLEUxacMjfrD/mQwlBkEcez6DCZ5prTNu8PqCvo8JrT3Q314T51GY2itKodF3oQkDJsEEeUgH4gckj/wJ4FTFZck+P5PdsnOXJ5W2BjyWrIvcfJ1fAV3OdtZ06j60JFkMWl7ndQ74zyxt5ospFLVwhIkOC3seOW+wzO1O4uz85zUwj7RaoMHc1fMaCB5Vxdce+rG6fXvKhxOzSzlJcWvtKWMbdbeUWmYh+ma0gspxD+3nHTHVey2PhpcPD2Ifth8PNi9XnbVZNnpixMpdkctkk7mTpT2dTyq7CpoFCHwiuu5QZlUnEspptvPZZzSvDxDiY/eJbOrMRSmZix1ob+QFR3dEWzVMRQkLmWjcdMc46111RNNcnXybVw1CYXWKUnN5+PQvE2i61H2VraVmDBSWORW5pmML4kKwFSIf9GZuafyhXhymRz/dflAdAZJcdUmg6amUdZxfnDQi1xNFlA+29awyYuPJHktQ3BCySnZh5lYt6x297DUZlEYS8aCeql+3vmeHtM6A2HNUJPRJllw36sp5S7PdnNudubzveh7s+uVWSZ3n0wsmRU3Lhvun6qS+MpUatpE6joVmAZ0tVRsGpjJe6huijw1jk8OiS831xgONM251e+N+nbFeSfFXvckq+MFN8sSi0RFK1KGp0FZoDbfo5Bc33QkKZncafYZbcYbu1wtJiTZr8zPUXUCybpz/v5ts2MwyZl/ZvBpEQTdClalnguLGPjA/OYExxM2mEVfn7W+xO3Q6GXImmTyvaEcxpasAj90rQaHXiN0FGsy0HC3LZekKVbuazLoCRl3U9xAXeCWnb2guJU/ZgzPyC7q6Jx4f6PR7tq5+4F40osOxdyhLmr7xmRlHCVvYIZl4kw7q2iKcfPRhqTM1Y/JzlM4Gu5NbEm3cYoqV+uDcLWJ4tTN2Pld7wGc5OKJlDRcEyYpBHwol3JnRQQlcZ40kvqjkpWjv1n/1KEvpx85fnJ+ML2OfWDdpdnLSMqKzCSQZTTTxFlecN+pQw7PsYvcemmQKDOA6eJ0aJDHlCRGahPuKEPFPh/oQ590DewQBG/iYdVUQUZXXSrsy3FEBtBx07oO8MmrKVqB6OqTjGXWp5hl6gXFYOsBVGZrTUbj47NqECxRQNQyAeiDuK92ef2kgtXL59Nm2/XKd0ApKhvxQoVyU1+/5LAdVicE5tKsKRPbIUdOUdc9zdJU6C4E1N6Mw1fWZIoUs0TWzG6422bUWwxUX30lbE3dhKXeMOp0r2ePCq36UWpm+jKy3u5SWFLq3e7K8RddIeKxWwZ4c0b5jMdyOLkj38PSqLWJcsRLKYrCumuArucKjh0C/yWhzVFGqb8cqFwS/NoHVZ29WDTk1cta3BOyOvRMWR2uZ6PKBFGA70hz9amKbdeTrJg7GrsH1qPtcpm57orHJDkaj4MUL41PrIYD1Bt4oQN2WlofWvfi7Ql0l92PykrKwWky311oNuvf6kPXtNB4OXysrNRtmbE6L5wsgjztXAkZk9ow2srzdtfyWUAF34oItF2ugC1sQ1naDebFa+8alNIvwTl+QvxlpOXsHwrVJY6EGhcUexCsKnRqhnuktCNV0oLQZVQud6xJRSoGpnqZGYxxauCWNnlMDc1zVUqDS+SplQF4PenQ5Vav4bJKtd0k2HDG5K680dDHyu/3pRBB7upfeYz59S9FkoahN5yVFzcn99W4YfLhLO7Yl1tmBwevW6xzsTFxB+oTnpoggekyM01XYujIyLFV6HjLKAn06k5G0WnCPUJPYs74Uwt3C6Le05Af2nexrXfN42bw5eiVp/TQKNlmfafvHcqXsDtjJzjUKvvqpXLSbfg6F0c442aViDSA7c5bS7J3woNkXSqBvxbLMy8aObvMYDq0h4GkCTDkaOuSHG2mXnOqURYmr1Z9J7GvfTU6WcgnN9E3czLVnXt2RYzyjUl/MnX7ZpclLYK5QKpU07ua2jZTU+sO0x4cpuXBvPkENyQVqzY5mVCmoNv6e9j5srprBh1HzyXUVyEPVYpEOlNvAO5VGayklp0iTjnTYW7i4DQMzkx30WaCoNGXc3JY40aM7lATK+kIsccKhykPULjJS6ezKOIWRbP8iAvfRxEauUj6L4lubQuhQHKvaWRSkXDW6B1Ylr5xAXI+urSzniDOjQS9y8ioB80Wb6AT8EVVX5vGsl+PlobtiGENtakqO+u89aq1NhqwXpvuRm47cVebZaALoHC4pFr8K4OVF06VUWbRqrO/myp5S6jEo93C1L/e4BTKJ0srM6MNs8SapaF0yngUi5pzXUJUfbLXdVSKqs3ozokVWoxX4vPljmxtRwdLN0lp8ljVEJhpV6dhRB1mq/Sy5Cjf7Q5STlvn2MUYsUt6CY4iRpJbasQ7axSlsElxVHZUmFMyyXnilM0w1kmMVydUZoayr2Eo+zIPWbCQAjTryZSl/nMa5yK731SWrixcpEyzbDMpJovr+JZ1E5ewyZ9sQ9EZr0c3Eh95b8uR946jTymi4Q2Faxll4aPbH9UhS2NKVWtcljUYNGveGoausIdCAIce5GW3ahWFERd1gcVVGhlRUyJce2rX3RyqlrnkyskaiI1zMcpF5CAx35DF00RdclWeSHWHZh2iSC12CYDQs6sieAt9lSJN6cMdxDntEOzA6SWQthSJl/sq5d1xNqVwk3GEl7NYslONQ4rDO6TISmWj1vVCKr/mjfiU95KrwnF5KDnvSMpitnvKL5rPNMhqiIj+iNCMlGiBW1oFnMl1Q1bMij4YxtTdZoWYmI6jyJamqcfprChhp8yI4B6i8/v4DqZyJ1mMcJSY6QT4rQDwY7PdWB9a6BOTp+KjJdv0mzE+UUowOxQTI+4SLEiPgaqUpkqWxJ5tJP7qUVUn2mKo5N6ccAmTeaiUxncLJXW6A5ODSQlzXNOKMM6UKMJAuLOpNkOpxuzkWYRrqviVIeShtfzLuvpzpTWt1fkSueXVhrWG4no3tFDHLP525QwXitugqjPIyu7+3sTzZ1PtBulrwrZL840qo+rUv+9ZGdhs5k9GvnKJc9b8DjdJT650k3SRfEQkep+uYzTx+eFpiInKmQcUednOXr6/hDVK9TOVHFIcoGm9wzpWRY3U289Mh+Y7N8U5HBxMA6AYQUv94M6K3A+5XLS/z4mYZitTNgtOnzwaGIbAXyGjbUTQAglKXx1NYZFZGndneYlfht7CeooZHl5QdU0Cp9kTYkSxPoORRdYt6z4IhtHKurv1w8h6Acuc4wINElB1o8rFbnze074xR7pR/yJycRRp+ztcdidyrxTjDNcmcZdxiWhM5XoSvKemohCcS2TlugIlg3Bg95ze+FBTp8b1sEL5BO/62clRR1Y6b97p2tWdxf1yraVtu+OZp3RguOmLXOGo6Zj5AteJQlHjT3oDTv+RRScCP3SYP5AK3tJd4Q1Ph3yZdhSHZM8XWUgNnqoioMRbYsaCsEKfNNpUHdIq2iSdboAM4DwF8XMa+LxF9le7D4E42bZtG4PnzVaMfOzUpUTjP1sn72QVlyL2wl8MmmGpYV+LtTeUAkoSmptscD1JRRTNgW5OCiDaGlduHui2bRfdEOzJvNs16s3d+uXS6JToBY2DMqC7MMzrMB1orK7QBxapivxh7vzEhEOjNsgvjWG40R5gEkj8V3T4Gwh63L5tcgPQ3whMhaeJJkOccn3A1RWxGjeAoT4OJOcpT8k5XoMiZMla5Rs2NRk3NLtbxR19jDHnZMg4iwdufKJjL7y2S17WGLp9VWJWeUOms6sfHe+NxmbCDKWXNktkRCJrjspwhsQxO1FIYx6IXdx1Odd/YZj+0nT9c86AGCivNs/0DuEtwprVupC1JMRF7xJZTPJ6POSy9rw0Xu6CK5xVLWtiU9zZslsIQq0bcPRZPNT7/Eq9F68ScqSxfJe7ORo09zy4KlOaiJEiQlWdUxJV7/PR7FkVkvZD489X6N3qnhfKqc5RjLGtoUJF+KP2zFa045IRShYzVQpR4miYjWFWaHREXiEjdd86rJFWRhoJv/ykHdQHjBMiEbixSo1DLfnsVvkL1bipykxPK8gI9vE1hDRQ75Ict4YmYvn17VZFZqyGw3UGNfSpQiuchYFPNRvtYxLOQJiPZ8SWcy96ZzWevehZN61nL/pNgB1g0MdkDA+is/UyArEh40yI9YcLzdYx6jWYrYpcZjT1wa7si1nQysadpO68JNOOSBfEIfW7g+74WmJf1BF16NrzoxPT+1RzXGKSDO6SW34WlB4UGeO7vYEfzDE9vA+EbkhTxTtDZ9Ib8pkLTFr6bA4AD09z/ah4H13lXXv1rkVzxOQ4cnlM+qhVgF9lzfS3oZkD2BUA4d0F2DteSClBrRoEvYHB3WNYHK20xYy6p8vr5I65zctOqquxyzJweDFN6EcQyGxRjDTK7VW4SqhnwZnr5GpCt8aceZT8zo17A9HrRbhVsqcToUc1s2WMneZhWRKo7D8uA5R8e+Yu4sSVRXIud5Mpb9Mgy9skO+PrtkiWgUleqpb6KvekUDIxKSVr5OpT0/FlreQ5HHY092iuTS2Nhje6fjq9fm8qGTDIkf4EMzEQP0OLzhBV9CyZs9VIXGDI3fW5lWBMC8naYLnAD0ZAO0hq55l7GsUw8ixakdzRi8XK/Av1+XtUAnGhaVHKsFYPebRNaRN1lfenTdvFwdM5sO6uvUUUB37Leh6t2w/C1QqJdZYJAZNjb1OSEFtIftHxlqF3greLshGg7U18ydtM8w+og5Wll3yqYhtFOjFzHnDJAZkO1hCcVPjvde1DnYOG0Z1PzQd9eJmIAK3DhmNi3yrzPTPV37jZYtckd/NrkgWaafea0r2XaOQgpljUTpE4SMVNnECSeW0YMz9xdwHTCk/WiL49Svv4m4y4i6LzkuygjqOVbleoAUII90K8Huf5a9II/ql3l2bGQjQznx9lymI8RXFvkiGaToqu0DZIbXl81prc9acygkLXYJ6iok5YRN3UY+2+9jZHWxcDkg1DZF3GQgz92KnSNA31QRfXxa72zJf3VkVY7BBNkYPi+oMpaNO1smH0+GQYPV7KFMwc3bJEnMX1yx01HEakdNk1JTma9U2AgdF3Iupb8L4k0YauqinwioTOBVoyS5IC1nKPRkXlJW5vLNsOGu+qyc4Rb6pjsslkXpshGxkuUORm4Afo2uhnZredY2v7srnW4K4neLGMzF4s2vhpOMqGJOK1RFTgig0GYow1uzJQXTe981rNAEJCOntq7BptuioqPcNX7akB8ix/FdTfRr4FjQuH6YzLbXaqNaDaX6M/0GhPNzHlZ81bIHdOpYgNTP/ZIogDNXW448hWzm7PGI1hmF6H5Y/VgMsPV3kOCFQwwr5JYbN4+oVdR2mQeT1U3Y4qJiMt2YG6ONK+CS3JCLTXe9omtKdTNDWmU2Fkl/mqMR35mXKJUAWnN+j5WjWDeOvGpPRCY91W17gQae5NFqxNSgiU8WgAGO0QAaGrfQB44gWLaOnzaSlqrZDxMt5CXleOByFE05GuByVS+DM3PgHBZG19aB2DILcM4twbHlMr+4H27C4JbdJHXKruulinUOdlS7sN26toHZEN07KOHz2Dh/bLYI72mZb1LFgvo5aVlxAwAGQJLmqSC7O7YLMBSnQ9kxmar73JnWNpHJPhBo/rmrJ0vmX5KvR0OQNDQpe5DBSsvbKorb6wVznfa0UroDrzViS54BJaaMbdiYPTAIQ/X5ugRRSYJ+VGJmFk+EndHi+iIjxkA79r+8r2bJVNqHRpMUaCGG6svsiH9VZ27qxIaVEjTQPnlkC6iDZpXbtTeXqmWndoTSpOB3nHtZUM0iUzVXBUr7e5lAgrnfWch4f2miEBvjtcPJFV6ZzCseJXVak00XSHQsOFn4HZbS8LsLUPuQzLNexhWaiSNnu21hGAS6gszJ2salX6iq7OYCQ2swpSt24z9aJijKFwtFOaR3831wXNXaI5qRqj/vdeOMdcV/cXQZJ0vGhl3YuQVt20Hr4D1sG6v3STJPSsxyQxIJz2qEuzXi0C1OXdJPeEo6LXs54HEbACqFrH90/RMYbcp8i4Ajdcd+aoAIRTC7iDG7Mg8Fu6Lx0EK/CncbjRfr8RB5vl+T045LRf3TR1vYXxM9NKv8BQM32J0yj0gpeBZ2qiQ7MRwPHm6mL9+MTY+fUKpDZ3r4NG+Xy5i4+keAIncKaaBLsC3S8G00lxFdtEO6o71u1Zt88lWFQAYZ7W1S5HoYYoD+Tf80Kd3257U4b0eMuAcO2iY2OEvnRv42Bik5djTLxYM5syYF2Qeosa17dQ+ixfflN4dfCmIWesxEDx0qYmrrjbFQKLZVhcAhq9MYXGyC6gcWEewHgoZNqvXHnLGDqTJd3nMxPwOet3m1uXLaowN9RrNjG5XjG18ktRStCyGJV8bQC3xNIel9abEmE2h6ambLazEQl0TXGbn7g5K2UuuE0yRWotONBc5oaYgXwZqvsuu8hDnE6zNLk4jIcGS3CcwHXfeCxFFeYOCEPdhbwG2/MQmIqumZF0QXzrld//UaYJGCay2X+YVJFfLehEIWvU9R0xqDWT35wxcMYj/SqweOF2uo3XQr6NvPa4Ox32PR2YoD9npLNFEmsjsRNQbw5ngu4cwKeNhpnjzk7z1Q1SmLvvDHtjzQRJ6v5LJrDPKZGcsz7rg1q628lbKZNvX7nhrG8wrJTd2nS5a8O0t5eZd2M+hc6ZHH0YTAPP54xhbFPoNoQ7dieT7FInoVX15sB+v4squlyd0of/02tJhr3BbDA5lJfUEOLQL7+9J+8P2pz1yi5LKvHOKrkYk6PveX4EOnDkm+HTWoha2i0EocDJnvaOzx0uLhqZrkQsLhXVBJcPYPtO+nCEDsVr9gx2Fql835GdssawX/ulEM0WHXc8H+yvqqOvOvO+2QlNIluOfGmT5wTBxCmFhdxGnlGjYt6eW3adbzmSONoLiOWbz7yJN/J6ZbdJlw6RoDVlLojjRsUNZ+LB0e3Oup58GlesjiZZ1VBzuXkBYJnlNl9gbjqCDHMUhaCx7Wf3pfHZpspujJYhKC903Ztos6RbmqL0ClpdOQUuUsCodUu88VxdCj3d1CZXsPLYacPnNNp6C2aDkHIyUADlp+vu97/a+rtTrnC6Gn1o2VA7q+hU8mKbx+70UF+qiA/iC08BgwotDFOy5MoXUd1C1Czo1IjZh3zqK4WAtug9DckiSjM/xrzzJULHdNiL4/QxEkIqOepNBgNHLkka7ZB8jTC5oKX5SNde0a+TE3nc1XVtao98MzU3nXhuXz++7NmL0GIMDPpJq6oQvQApp5n6yRMwVbStlpGaLlaALvwnG0R2d8kUaveW2yBbbrLMszBOUs06lxMz0/r7Iz8IslQTlU3o8GIwHWLqmpot6PClZiXjwvd9Z7bTFHbtvxTvBpPxYDreaf4GnLlMZQmZdluMEvy9RF1pKAVmifshdueEyzan1Nnh1mueOSBfmAza5z1ehauix06z/LJNLmnZUKXzwM7Db+/kekbPM55w2LrLIhDJC2MP3aUZYw185LAH/43IhchOkwQm6b71hk3gvr/V4o2tfORSjWk70rQL1KhzD3hPvHG1r+FJSYKVBoovLdQWDE4XLSLHNct4et1N3JeezEx3vbz+BtmedK/537UJbcLAC9q66+JFdsmQEr3+hfHr1A3Xh0afb/PQ6zCISBZMDjVFAIQ9lCx3AlmZo2dKEnsayPBJRZyBcI4vgznsO507rQF+fSkoQAJf/qLOvXKyEJNL2OargKWBexqHby3N6X9LPw/jMBV37KsMlpD9+SJKTFEYUrpI+F8VWlXldSnCArNse7DrU5wSXgLGjo2GbeU3G8jz6w+aTfM0Kh27TVeOvgAuLiK53j+0HqNw+Qna6PEfKJ0IXPsGi5LTEj61mIYAj2YSysXe11t+W4Jwt29S+mBCQdRdkONkOOZCWgjcMiBOl9u44ZRZ0MqMC5cTw8QLMiQ6SGBlvJZDp9nnHdr7g77T882hOKbs/tc6+SLjnEb14eR3OMmIOhw0tcDQZWkblPqeZ2pSta2q/P9KBSVF/siR1eMjp1xdootxzkQxdYmZIGW+W/batAFCCujSyOeuJiV+ol0rPge+LrR5rKS/z+wzetDvGHdCD/eMWeeIDLehMhNguG70egPkdSbOt5qHX9dmqxP7hh7c1kC3J0YZny/GotFAtHFVIFrNKLQ86Mzhg86MIWeaIDMe1NwtiiYmpCBA4yzfV2EA4b3khERhZfkOxjbNd9DzepNen+U78JyJI+Q7MGYP55ZSO5/OWbiWJGbjEAb+2O05dAj9/nDiOGwIhqaXUZLUbXvk9nq9MW17MHZ6zsjYNskMXkfSGUuSwVhOSzVW7IHjqhuty9MtyUiuGCbyC5y1FjKjFlOevfnGQpE90kBPd8OXrZw5Eynajosz59rSXODF+bQZ5PuxLgrH4LHHdyaHY3bzjHo0InOneLBucSRyXZwmOyv8u7OYuoPAj51s15KZvDvtTi7j1zDW5sArozfKrDV57kzAqwgl0+W/4zuqdX22lt0RXKz0iXPMye4MzpmU2y80+C+J9u6YeQ81ML+hdct6Bi0m8Df3i8z19rKnUZ64zTab9wtSQxyhzN461k0Sidu8VieYy/LDtaLcHemiAoEO1XAqEYEpJVdybMfXe9BMe/2+4GCC7QhHdb4xusJpbDR8ms/S3rDXc2aHX5931Lja3VOaojQNxxn3xgoj2rN77oDbkaS+KenOwGC8n5R5bOxsCh/x8iEbEaXwV3CqlZbauSS6qyHDzMnFcDu1iTGopNQ9800igm+XkkjWRkvCeNTrYgaJoZBZttI3gp3myrqPKla9psR2/UoF0XXCJMnZY8V5j09rVSygPqX7xPYGsk9TnftrCY2WhR5+hdQmNWxT1xS9w+dadoqmPJKNl8tpJ5LLGfATrvmAGPcGPbsmjk6ERECX2UjSTmdDZyHSdcKjM8R1QUaYeDuGSw94Ro8DG4kF+Dw93wR39rDBvdfGjS35cg66vZILfkBMG5VLEEK8awFaHVXVugnpr+2qmp0hjFXSUTBCbNYlCeAkZTehd6Ij2sJtOoO6YpWghehNAVV7+lzRY6cvws0f+j0vUOHmGLOJmMlaOeOcTzu/0WcX51w9kXaMRDqPqYim0xAYAo6zuW4WZAfXRWlPFlDT7ktmbtTtTWmG5+1liCaInaS5kZIlYDzQZgkQrDOkN2OykmskoeMrk9CBokwvRm8IIbwxnA5Hg5lmyvUTm9cKdRxKymXaSc0rq7Sy3tUlu8LwSJIlMDdV5ZIdzVjqZjrZoePOmRvilXba8GXpdqjumE9+MvQmw545aYpUt1eoe5QhZJk839cjRfkQpoPAHc0O6/rQ9kuGMAvXYbLQR3F3h+gIOUTn5MFYgQOj7MZByJV7vN6LoiP1UE9Kbjq74Y28/jQ4vOaNoc/fw+8UFhr6Ne9HFvFqumfoxmQ4ccZTTUXgV5NdctsPpO5Z9pX6FNZ3CZbc6AVw/A/rSlKOQGNNivZ8ttPJaKK5dNYpjiSqHLpLD3hiBX4BkviS0/1Q3BayzpmyqIpHQbfUC7x+lITIEs0cryTEvj/od7OsnJrxd1bnLISnJoEQDxujQz23h2eD6ejQ0HvmtKUnkYL7lNPX9y4VG4pZpPy+PxTQMg6S7VLKGVifS9s1pKASLyYCXlRJ6r3y8ArRHeKsYpLKEVQZQyKW79eepMgHafedEInSH42uSeqkh9Em8PisR1ohoQggmc6mE5MHhmzTsM0wu9G3e35vXFMkHBYpkLiRoyNswgn7RuVYl7+zcYd7YeVM9pPuyMz6cjrQyiUfaOdC5csdDS1EtYzWltzQwl9oXiL5CCxdZbyfhiZrRn+wThdAssKl30C/p6YpNY2IJTKHRlpbb1ecU+7YG4/HXZ0mSKMukpvaLM8r7qMwLKpSJPd9nwV+4JbJz4ZtrCSEEZeix27vLV2KK/uIKDfei7AyG1HVpZs0teCWNABVB0jPbuqMGNqyw0GFSoCdY1SraFAEVmxl4lJwKep9GZKsuoSx0euT6l2KBVbYe7O4GTj+zJ8casZTpFCvz/f2pQ0pN9WhOcTzu4OMmXB52qlw06zVZEkv9JXuF6S3HsmaPU3Wbsrc3tuGwAKFa2oCpTlfyL0qhUmUpEXkDJ4elOGQbUcsMJ9bA324/zUcReb7VdhsdJbCYUn2+3qGQgf48emh4b6iGnz+dDTtudNL6tWuJ3hdURAKYMMsQNdjqxPSPl4pBYZBlONGTRMaa7z7MW+kePINg36Qhdvq85jqGu8k54l4g94Nd+xNRgIXL+QaNfGiQtP0+qsi2i0YuaP+oS4FKPOs4WIhxJaAGGFLYrGenK3MUeoRK5tx14vrwO+jeltIvUQi2z/CIIhZw4R1fCIImY4Mu/2uY6YjZlVDKYtebbThOCKz2SafWbWNhrdAUMWR5pB2Lg31cvcGWZdVdrKz3KV6S5KiFCsUV9KlHN/4xu1bZLscwQ+k1PAXvQTgjx+eYlhPktzZczebvSPo+zaWgHORvYbpTd2YfIFv7J6R0L+zB0fxs2C93csKruABFV17FvGJuLP3XXftYsbMD90VjA4YfJCf945++bN/d/sWbYa1yY1hCvSZXujMOtR83jvCM/b2LXiflyG3yeOggEi+CJfLfFDEYYq8YIN6/EWwhAPMD/CG6+SLaL13RDPBAYigETakonF+xlTdIrTPq8aB5q+RvK7nBQiW4ckJ4HJsffVz6yTC0Ok0XFobeFqfp+meOAGxTT+C7/yo+HnSMq/QKHn0XWw3xoY7nY44DQHO3Exo1m9hJvSVCKxi+CewHaMWbJEEuCDfiuYWbMSIxCLlk/jP/+yPfwJDBE5tPZd6oQP9DqIhftUOj1tninPUMBAjEIrl4EpliX4z7rCAJjWLw7ihqXfppwk28lmYrGG0ydo9XR/cvkWK5BUoScQxZ+UtzuyLaoBlsJ6nizt7Tn/P4pIR39nj290jJzOwfBvMKH9nL5rNtINKguV9pEp7R4/gBAmU4dAoMrrQeVH2ET5HJHbaOnWXW+jkhvPw/v1Rd+/ocfzVL9br27foZ3P5Xn8yfnBvz8pCfY/uLb/6eXW1yb3B5N5w7+gprKdbXfzhqH+/d3/v6OVXv/CrSz/q3u/bj2AO22V14e7de/cn0PSrbXwSJjWGMhw9dJy9o0+Q+/siqFFh0n047MHYo0SZKeAwgVv+LJLEYzwoCvKATwJR/MyNof7y3Lfc01tAB/aOYNv8ibgVlEafRnM4+F5Fm5KGoQxuSmzvz/9S2lrZ/qHUP4iP8AgkWwk7cNfre0S5ucftv0zfGa5nUUb8c+qT16D7WqA54jZmzWQn2Z5hgnfX6wdhsgqTJB8DSnrJCs6Lv/gT42zID34q243vpoF5NvS7Mh++2nVN6WWA12c+j86kGVnk1g+y7P/IeupiiN16DadBkKSBtcaNWGeyrEngoE8IldzjhkrIBnUDvcfC2Qq8oe/bWZybSFxd/MzXl+uJpzJX8NgDCrxUukno6yPxtM5XCwjtg8g7yavRGFl8w+1NuTS7mkut1N5kX3SnL5z5cWDRIlYDqXXLmiH1bbGX0xAIesuahlGT616Ed9EXu4VIKMkNFsvcJWnC9nR1946+LYBEwwUUxTWMgMSklA2U28DaUT53VzpYouvB3tG9eHsSxLqh8k18TM55TSOUASAHvzxW8YX8KG4lPJCPQT7HYzY7mGkJTZ88TaTDh/0FQvkS5AZM9NtgPAzxFU/oy5a1pNQTVv6Xf/5n/88v/lAhyNwuuUW2CdmL8ITJQclA8QdaNwuGGF5o2dhcYxLEOkTHz69wAntCBTKnvaMb8wCoj7tsd2Wg8fUfBIknVvfxzdEvf+ePyQW//gky55a5jQjYm+hsLbCI2UvKJB798g//BiBlHS+jM0yLamqKTvQuo5Y5u0neFkRUpBA5sZMGpZxU+IoRZB6UOWUvqqh0XYNptOjLII3PBbK9iUOQ9c/3jl4AjwWDmX8RrFVibRw4qnny9siDgSISb3UBiQr/9byOBqOKnNFaKMCWATw3QICDFV3e51EaeoG66mv6XpZJ9FPOslTnzZAXbf4M0ZQmQ1RqkIzeEsg05y2Uvu+uvWBZzUMYh52nz87boG/kgWPcaVH+1WK7mso1UvrSXaZ39nRzpsWeIHmWalKSXT7du6Soeb7Woy+CeF1z1nxWcF6epxdYkrdHhqpcuvBC6MZ37TjwZKjx51tRSHu+kbJHr9zYijYbK3WXwTRITr4IfEnGlcR/NppXIXeoFT2hAnDvyD6wbX0TREkCOxSVYt1DM7UQjyC2Ip9hNyULcvd0Gp+n8orUafQ44EQKkYv85T/90sLPFkgUNRabtVGkcBdwOheCkYt6EXonhRxM+Sqq/K/ASWXncAcyGSpjtMj1zy0cOLoiwslMGLOVe5JYQ+vZPTiKb5qBxXp8HM4KShnOWF8CIPmeXwVrYAbxGlzWI70MF9AP3lV29oLncMt7e+rOgeEEEQ+Y+hWqB6zGLbzCoLmX4VimbLSJGhTFgT/6Pc0IijVZJfMn+FDsT7z3lr7hdRXIuLEjH06OBO/FRV2fpLU4PolxA1sFNwH7ymp89NEsSD/6qGX98Ifs3pgf/rBlfWcdILeczUDVcbBXMVoX4A3AIdkAhIk3Eowr3gLugITltpebcA5LEAgvu5u25i25qJVOLEoXiIluTK465ztHLfCeccE+Y9RAXjSLUoQSZCH6PJTLOMKDa/QHX1ZiibBZk4BJ6Uf4uiY1RrmM5UnJGyI5SVgmFGhsGQJRLNtHC+R0i70ksK/Il3IiZTaKvP9gFX0R4sXHpxyjRV6SO7VOOZXcN25/0G5bILp7EcnCDqjNbTJKQqyb1iN26XRitdtHRUewHHI3uEJ5J5Kwy761U3eaSPporUzAlbeohwFDLfgA73B13BjoFYriP7eOv/rFiV5hWtW41Gp2wzaM8Zf/9kfZ3DGLWqM4qKAwfLgfbddAfLLTqHkt/YNIc0Lm9FPrabgiWLwM1icB33ihVuDW4piAg3KfjEplJgdicZBMiMyCyA5LzmJpH+6pihNyKzfpQFLvFxQuH4JI57iaArljqyfRNVhFol7PsTAhhG3WCU6SjrVwF27Lms/xBoW0BXCD07pZqrXl4HN/EW4SYVgeeVN1lEsV2HK9Ra6QYB6yXcuv/qc4qMsbGBvE6WGjP/uHZKZXbm8+J0TvrwBiV24rIkj5439sRSdXbussOsPGvvxrC35duTVABWztR3+DSHHl1ghOYXs/+S8pfl25xSVQQ6Al/+RLlLbx4cotJi45zX72Lyz4deXWZkASGCrjz1LViWjIYRvrcRz6QvvovMgJQFpq9RTInCgpQ0WkfVRYlikYsRfnjD0dwuYoI5DAqwGpaBM6ac1il5KPlvU43CzOW1b4aLtew98nq/k2ZqcsEsKTNLBu422PRx3o/fYt8tO6lb1bbfrs3cHtWxvWqUDvcBL1qN02XkqkbpGmm+Tg1q1whoPreNEtqHsLqR0dYPad3G7TSXFC6I2EJebhzEz0CJB19B/ty2PCrH6jhuTymM5OkV2YKgXFIkXeIky6hhWv0xEcp6rYBecvsOJxkHP65dp1Pb+BLgK8yeDoAd6lmAJ3z50y1n/6D9ar+PzkxPrlz3430zkvpb45mwLPCbyII2Ti4nt4g8LeEWm0KGxi09LITVLOyIFPR0qpVeS7S8UMQN5yRgBp5uRzNuVFr2iIqiWhl0Uv20PFR6JzPNJhOvn8RJVVSlEwr/g05OZJR47hjapdOK8hKxtpJVXXKIMWmdnTXqfX6VqPtstl+5ikn5b4W9RGW5k62mo41gZkrOTAonYJ60OLap2bIq+75XTYqlWGfTCvSF4iWQTLfGnWrlpgjdYFjczPFyDK50y7L6jHRbVk2TkgtIcbTmCx4SuCJTfSEz7iXzEY1dvehn7kDlzPo1w0MBdfWpnBQurABIck2Miq2DJSAwtITbFmKMCRP0fZBa2wFrPJykQHymbWA93AmO+g2Q2mKIlZrGQ7VNUM7mOlPUNbgkV5C9RMMp48TDzJOiZ4roiNvWOaV8VyRV5g85pvJ1Pf0Bx82TuCAdy+Bb9421FdtZcMYR5ouPVf4CVi3Xwn4/4thkylHuaTkWJR2RCZN4+ImW0Hk4FOKJzZdrLtUWLYE+sl2ymcF+ESbVrWAo4ZQD/L31pIooD24jHkErtnaKFGCCbdEcFj8qnZwBEXBmckNtpkPUQw0GKSUUZuJLPPmOyIhmppJJtXtZ3fPTV2bDK0ikxO4fZoSxxiRc/UdJoxMbnDIkmYyjsmY5gH9ULMrtcusawa+spsrGpv6HbKWp/0J1O3D61/Z2puXrcKJQZebpXDKO+fSz2Xz5YOhzprsgFNB3CidQ8FJpzzA+bcgHP3ZuLR6K7PzxZBHBzujDT0rhAVbwrPuXw+z5I5dfXiYcotWbFIhEgdWB8H4QfW8TI8IfuL9Qz7LVzjZsu3mAUn0X9XDt/yTVgc9pToyBtw0Re82VrWc/g3IM4MzNkSlgp4tL4ZbHkXMYrSMrAKzg3KPaCLJ/gJ5NU1CujrcJbTj4Q4wmV2CZWmo5ccG0n2wHyuguXcWucwUnupODFfwt6LVtQNTxIxsi6ABs+CpR/OLdYFsDv/i5W/VWXssm1Xa414t9gwoguhc0lRwUj28W4L2e3b0kp+N4pT9JUBaZf5q6bBSZJajVN3OZ+huIOa6QTzzIIgRPfKCdQBucmHj806q1+xMjCPh6iV3uPhQPXUos0ppT5W5BNsUyhGtB+/p18VgfpNWR+ynrroSlaJ705sr0wMXhT+S1bjxaMXzWvb+y9mG0Fso/wOhkht0jt7IMjPg1sfqXbBetvq0w16yEEXsm0z97b4z//sT/9PVHoRNzm0A3OeWqbFq9zMAYYdqr1ibz/9MfZGLOdWSSdVx+Vs83EI3KXmrHaUs5o7SIdEt/I48lM3ttboDwhC1RIkTjKUJP3qF3EcLBNi2QmBK7d6zlc/7YH8+a5poV9PcoLu9rDjcGdhMujkBJrxicd51xl/9VP4BwpbM2gIoYnXAwEedC6LkIg+Gn6A5IaUsbRiUY7dU4WdxmXJfSV/8n8zRc5GK0FqD3nS3DEhTnX5pkovO/T+9ag7sEZ2wOvkCctQKTvcZVKrlq3fTWgwcJIVQsN30aEfHU3ilYthEIJvf+EZ17kycSIdGQgSAwgDxvF2Rba9bq14ptKf+kHQPeRDz7qdoY5V1AyeRGDlC5Ekj+B5zzgd+ZCCN+sITrgQ/YXVuT6kPqYUkJo5i7QViiH/+TEhnpnhHvVExPeyRFFWlKGE10rdKbnv4s5eu8vs5PQLs6hfy1lwfxvjkCtYB5w8MvQSu/D8q5+fookLA28YfORZedsYQ+fbeQvXyCwJE3kenF1hIufATWRbhdHhoZUG87XC0qxBHDFMxjAk53JjuhecxHgR9Job2w6DuRJkq5RNC9SHCeCWjABoOPqx9cmGuODHxeYxnO4CiYeyV6XvWn4MicSVpLOcfl6FE6s6MzEE5FU0n0tnJoPpn1h5qMmBdfezy7JL6Aw6M/bypz8nHsDoTBRgOGRCTg4MDDX1WO0Jnh+wZvOhQW/f7zjW3bW3iOLAB6E4WrcfhKsVel8xZgBN7RHsuvuYr1BQzzNhnn5X9UnsNYb9olHMXUZzRmdJ4FbmaU7L7wmmSqhrUo+RVlXtmFa9wcqiJ5c5Eo6VkmMT+LFIQQlKTVlhVmw4KPIgMsFGdeKsCNpj1QT94m29AzkUFZQPUhMlkQp8E1KQgtRIHqmgUZyprtr6NjTGBB4Jwuh7kqK+ZJ1BvCSYtXf0ycpaBfOSifHivNqM3rNeA+EoDeqPD6cqsf4sfwNJ+KA6L5ubwlxSzB5VpZOWYaMfgU29Kf8JbPoQkB0YNjgirMbJdk304X4wb6pEiMdyBEV2rJSMmao9NE7C0tSRg0NXW7550eavaR1pzRl8ckR9mm1r/TiDFE9UbrLM3Yk4KKDiq9npdHCk2Vgq0UG2oMp0QhO2UUWd7Y5Nrar0Ul80joVr65b1MpiHCXGPw3h16/4ijkieQMqrWM/ctYumJ2RlQKadYiYVgXQDn7OghtrC8xhesW4USyr5xpEd5RvQ9iJg6vaii9Lnv7FozDk8ZR82R8S6h4qlFd5NjSoKRj0Q4ihGZWwiCueAetNliPGUa4w1QveBXEovTOZ6mkmGxXk9lp3aUIwAdk+unBuksmHXd7KA2tkiKc1Ce+4cOE8aIW5wr+CjHqDew1hqJ4hjMcCgENOWOBlBSCM1ZuTNKkgXEUFY9BCgSHln75a7CW9hqVukstaEShsJgyVPdvgQbVKVRo7fyxdVitMWuPiiwqUkOWFXPwhTAZmAGgRvtyGwNZJ2vfKIqjdPwp8fvchY74pJUm6eTrKQSGQJpUK400w4l1yKyYbrbLJDUR/tjA1zF5A42U5XYbrHhVGH62P2TiONULJBvxu2iSAbFFgas+1xWUSN8+2lc1u7HAZDmxR/H8mkqXGCh90JurpF8cxdJidB0ixb9qypq2N275e/80eOTeRlqzGNTuAQPcX4y9RdLltWx3pjtZt6BOhJJ6GBUSFgWaD6lexbS9sHdZBrW40t6lhX8Bit4NRpdurxfXVAz6xmYt4JCnkSiZxg+GBsJdHKWgTLJK2Cf9YeWwKfN8qZV2EdeieaVfgss9GQo4lYxlLmKECW+bqJDIxfIDGS4qRi6pehN4K6Q5o8WgNhvrjfTq6J6hRxjPMn69OQsdIa+JTvbwVqtLG9I/KX6GmTExJqWwowVouBLCRP96FalfOdNkQI+JtQ7P0SlBfYBw3dJdp9kep+stnEaK8j3AQzZi9rUGIFG6Mo5UKCqccRSVDD+EvciNQ9kyEAM0xKwa1l2pFPNgFMzEPr37m41jQE4/EXwTpi80EWcf3VL4DmLstdUAWumSnGLQwSbRUsMVWqWR9a1BnNeobujSJTHPpX9PkEYP3lX1rPgENnjF3u8Vl0QfrNtfZ5bOEswuSGomywMSjo8hUiZoL2kwftgLDOuBSEpw6yjEJH3AmW5xFCW9YSpQOQ6nizF9qciensxX1gLrHBVTQNidv2luATyWyyJuWQBKKubk1wYpvOQyCC88yFl2itsfkP2HJlrHp+9ntUxXkmnP2bMwID1X5QCBZ9qvk02gy4Pe1trsdQoG36PmXN8shB+vjiehg7rd5/R0rLD/Z5cJYNdE115lc8DUr1+TsONM9TsJHUByQQMlMY6LUWQ1VtoqeoBi06tY7yFgA9uVQyBwiu0dnY5DSWYhZLU8qbJ77kHYuDPHPjTFts8ojVNPQgwJU7DpYzoTHqXStY64+XhL4CoZrqfX/lpkX/10yXTb1Ra1Pmh6sgBpLhnVvfDc6t7BRglLgRzqwM3awwQVIyj9AzTNJcnATnV6fSQEL4gyYNl3MAknjgFN76R5T7IfzvkgW/oP8aVR8FWRUSis2iWNJ3KYtiaRLbMGOfeFTLiCV0PnVBmECH4SAbCvE5VWMCYPKPgCI/WW/0ziXYb6sDpVqdd6tlmbZRNAtnwBHUbtDMCzxMSG/C/r/98vguLOFnmPnriOQW4F+oOrOC7kObbN0p5S8zFYujLyIkZYj8iu3BYue5XTSnr+3N10xgS+mqwdeUuuqS3JZ7BtrGJlRGhU1JBaVQET0RAfxQEz3sHekzPKh17242y3Odn8srbv9UML8ltOk4gEO50KC2cZtZn66XkXeSEahkEZ2trU+eP/1NC0Z2d5ne/JQ6iwP3GsXAnfkWi6uQw1hIM9dAtX5kPf3q5wlx6kJSxRCEuPbI1IqnT0U5DX0qIu9g8XOalTFyQRzOQtgpOWHqWI+I/y4G6YM8nvGZ7tKPw4LDJNntQT5O4e8J0D0ggURuSKgGJSTflgE2rCd0FGS/OlpH+zOQu4cC5Yf/yIeUxDwWsAWgLIJYazOQMOFr22IUXy+9y2h140YjCPhZhhEC9tXaZhkQluh9RBh91kf+gtTKsgRlb5+s5nxCoNskdYNQ4jN8Q6kr6gdg+0ewQbYpbhF4ToBeYvLtPCG+Tp1Q3PI9cU7PDrk7TCb26eJQzM2c2+vIWLgpJl4cbtKjbzQaTevOEUmRvA8HjYVZprx0/xAFbxgGUPP7T588fP7qzWcPXx4/+eS5dcfaJwl19w/zEg8ePrr76dNXb753/ObTl0+xxFlCQlPJlUVu2n6bLu1OtCZyAolS1VT++NWrF2/u3T1+iPXz4NY6LTy7+xtvHj15+vDNvd989fAYqg+tj6yu7fTZn6Lkr3/65P533zx89smvPcFynxMs2Mew9f0W+fsH+JeGYtM3//J/oH9/8t+zv3/O/v4Z+/sX+62slT/9kr77krX2kz9mf/+U/v3ZP2Tf/0f2/G/Z398t2vjZ77F3rI2f/zv2/Afs+X9lbfw1e/837O9fcW38C/buf2Nl2Ti+/FfsPZvbn/0j9vxv2Pc/Ktr41/+cvvvX2Vj/G/b3v2ZlGVx+/H+wOf4OgdzP/jmBXA7X/4uVZhD4yf9M//7xz0npvyAD+uWfZzD+Ofv710ULf/Df0nd/wODyh/8V6/fHrCyDy49/h42XtfXlPyna+DM23x9n8/59VvcvWZ1/T0fz+/mqf/lPWY3fL1r5kq34l6z2v2QQ+sf/kf39EwqBP2ED/iv2938vmvjRv6fvfsQW7Ue/oH9/+h/pAH6XYt/v0z9/RP/8dB+qv1b3y/2P7z5//vBpgcfvCWN3YO0XSX+gBcwLCO/4pID71kXLUMPR1nD2Sdby1xxRWAWr4zSCw/aO9f4CBzfbrqkXbIKvHwdp4wQTcC6XyDXglt5vsjzsKQhS71kzp/AFKLm7xMbcedCZB+mTNFg1TpqHIJ6T29ZOrQ/u3LHWW+CZvg0PB3mrh9YFpnTwFtAcK4sBjcXYvp3//PzktViRJWIXR31MR32ajZSvfcc6PeSGLww6yQaNdblR6XuhHuoww+ymACIL850ZO4pJ1RxAUkd4YcktNMUPO/aBdQzsRQoCOVS37qG3ARyE9104wa3GExQeAv/BPevUadJaL4J45a6Ddbo8p6NMrLtPnwLvRAwofuiC1IvhAEmekMjd+mF0i6RaamFOoiBpWnefP+CrkfRUibWBnhm7iexougCZ+cX9D2jHz8IkQReuOMB7NlhfKFQHMDM4FqGCH8DQQAiNoxVUJjYMYNb2E8sZYPYj6+XdZ1YMbbSn29kMHQ1s6x7iwYN7TbR6AJBISwSSMD1gGAOo3ynOj4cPntx98+Dem+d3n5HTB0+cN6T4GzKeN6c9/rghxY9fffLyYV6DwoYvdPxYKpKBQ2jp1V2lVOqSEoATFBgPpi9g4sDHWHQTFNXD9YzwFc+w2CMCrwQLBWfWM3fTaBYlZy6sj0/KfYw3R2bFEOGbZFfnKBptgvUz2m8jw9BwBpKdMJZmtuHE14d5cWSDo5kV5ph2B/bw/hYeZ8Dg+Pt5A6wmoHYSLWFb4BTZnU7q9GHI7KnRYBVy7iXfMrnVhM49Dt5C1XwgHZxgQ1jylpVdWYj/g/LAaGw3c+CggCoGPqDOHash9FO07k/hI1ahdyUecgUQDB/40040/SLwUrK30Z6HdwatUxcE5YaMSc2m0EPWB/z/Heio4wGXngafFM0pDbSAYBBdCF4PsQ+/gHA3D4Umk5S1Q4hAY59tzCc+njb8w3truw7fbgNCNgH8VQ0lLpwXd1NspvhZ3sjFbtAStpQBVqvECCuheg1IrZJrgpTcUOIBDn4XukRQFb+vFVYiZVGAZcCmVzshUzGkC3n7JFsQfZMk3zjZ7i52irLjgjgGSV6uwJEDSzju+c9sJNnojKTpQqB05Ds5EQH+Dcy/6LesfF0ziLHGfvub7/NP1g9/SIIig87q/EFwCgcgfbfvgny2f3HwzfeksYvfPpTPf3ifd5g317IyJGhZpOLlu/7hN99nbeFvYRjwj5ucrz2OG4FtSviDJ3h6ZRDAoxywgqf9H5BP2M8H7Cv/u4MJOzJ6nt34g3sRRv0Eaad5wLQ0/b7MR0JAhEyVNCTaUXHGZK8XcKQ1S1rZXxzsWzctvri2Tf704Ki7i1eTi+dihpBsI4qTzyqn7ygpIpeSUXWIhmDvwzb0zzCh4H7ebPqO39rqMdHZbNNGsaFhax4YsRnQqZWXzPHogH4qvtAK+SPC6ECAGFm0/aIElRyyEuQmeywBL7hCq5AvhE9yM/QKqKwEPmEJuyiA63MgrBZXmZ4zB9YDXPp1dNZoZpSCwVLlkHPsX0bRyXZDIOYThDmGzVGyCege+PBDA6IBjGiRZs7a6AvOM7xuUlgo+Ix9CJAv7VOD3HVGoKvGj4c1QB91xIPw55TzBAJ7TFjyl+6qQVviaEeGPAoPSoYvjpeHho671VTRFsMZkmI8Odrg4UJn0ajkGmn++iQXb4v9TmGawOkGYHgVnaDZj5Xu3GX6dZeACBjee4Ebg0SCoFbrHSqcapKTGwLext0XT6hK7Ka1T7wJyS6/hc0Fa9R/f/ryyf1otYlQcqMzbgknPXVMhOP78cNX3K6DHmNgbNdpCJzGATJsq6ANA5+Ha6EUm1dxzjdFWHwAQ+5EJyJ3gR/wPVUTE8a/b/cRBZS3vaYGLVzf5xcv4xEEBBHZD3bcFMQaO3Lj2D2/RyTCRlMG9fQ8zYWgT8N1Or6LpRvuVJ4gKdihZqumbhTsFSn3KrrnJsGw3yBPKtvyDeNsLmAnrol0WhTSYjZVFojwybifbJraignbEi1rI7JJG9MOn2M2rArugG2WMCV6nBoEtdjfUCkHKPw+lLkNoHofmEiiSjEud3ZDGWhZYLqKBlDf8KBopFL4vNTJH62X5/sCpvNSayUjQA4T3clv5rma0r7Sses6yQqPXixQsPAIu+KJsYHfll9ZB8J+yUFPSr+XwhUrWUGOXZMpTt5rTX5QqqFt+0J4yqQOpeCFClK9OLPPr7VMTSnC5ahNH6VNzvMzRH/2PEJFEFVuWS/uU2WXdR6kVvuIniJUcaZTmjF9GfTtngIZdqfLoIUaNioaZAqzD+owKNlzuAYmgChsiRDblDZl7K7uDfviKadhIoS9zm9YWl/dq2mEKSagXSrPdlw4ZefrxvuLnPKgNEt5STYGHvp0NDp5CPcNIExbYZZarM+mchTQ9qV1MzBVnGY4DjfAxrqPovhZMqf7PQ48kdCCbHeunSSWLCgoFuuQgFhYmfyhI265opCuwfxrPj+mphabO1RnhwUqJc5nVBnaINIquu7HQMmIBMzNmRwGOkL2QV6ePEGV7G+H0XJVGF2hEYL2R3WR/mofiBX8AWJwgDrfg/0mLHLedB1JtgA5R22OsQ9CbT5fnbyWdwCwJXlDmuKiCBn6eJJAFYD42qfqo8Y7QlHe0amSuRQTF6t7y8Bdk94MyMVvLezr6I5lN7G/z+EJbR6khawUJqeBXYTD2WyTRYN8bB6SF0kUp42G27KmZHSN59vVFBgvFwjuWyJYQLvt/PWUe12ob64mhBMU2E2BWFtql1SHdWR2sS+txC4qg/B0W520uMWsI7dn6p4DpiZ64hPFz8nFb3NlgrcHFoM8tp7DXhD/D8xoUilUV2zz5B6W12/2ZNfdTjj1TphQjp22wHa/zKj/Cvf/ByUEwPgJTbev+X6m56SbzIJjrNhZwVdGCD5nlKBlvXud8XboE9VgJ64VzQQ4s4OUMG8ZucR+CWsUd3L+UYcLWfsXst5OmRddJeQ8GqRxcvVq0mg2r0Qp/l5TCM6YU04ssgr8KsIRp6xjLoMrxx9OKFxvg4I3SVKJBO1OhMrIUD1CVIsU1SRGPPt8UY8sYTq6pzm2ZrRJIUsiy/W10A1Z8/cBLSgQu1wOyEiEjs14ClMKfEpmVJ2ftCuh+awtczuInXGGOb/Krfa+ik5y8MjlMrY7orNkFzl9x30sy+g8b1Zx7IeSxa95qLdO++9QlL+7XDbk3dOsa1qTz8Xc0CaI5ICyn7+uaXvjCl7InOU2jWYzDrMfhXGS/lqEtv1nCdnRYgXM6I+WclipvG96isW0z/w8KjY4ihkpEIrGihRZEV1NJ9cONdggbgPTSvBt1dmuw3e0+/w3sLS0XJNr+MpnUPnhh5PNyjGkLV7J2sA63IEl0wITiaNCWoWIJei76rJd1y1Y1RSayqBjZo8yxBFFJdRK8GLS/6cFDqYo5s93eZXpUc+MVjVZe5T5YoG3h/OZQN94jtbAsGvEqzrb6e/g6Xf9jObVzic8kXCK97cxEMvGkwf34PNLDPfq4HGIx5S8pPmJ1RRPqeBUe/x6WzxxgtMOXUDFgYoosrYxMgbwJ8Pn5iF5yhjcRrPgBS5qovAmDnJOkGj6kobi9SGyb9XuF1peTtZAUzR7hCftnTvMNi8sfEkFWvya/RSug2GqZ9YokX1km4aezwL5JZTdsKqZKQrjKg5KNeAwhnIHloo3AKDr5uLcj2Ex/btrVNgSXThfhBftojMi2kGXsj2ECOrwGVmj6KzgfPBhV/tJ3kCrqK61o8DHugYUVtTY4oXBf42bPapDYfZMAc20BLRnDLxfB8uPQ/RHPldc2LhGVtgEtKTCgzhu5KrwD1Y6Rbi8+Mxd2GjQzMC4EvXjYqe0ESReXJ+oUCXvDyX8IGeOZGySjU9XA6a/+v/hWA5HYpMuWkNaibFGj4LAb0gmUyoe8Za8egKVIk5VnlUcP88ZpVTfvPJzhO7cgiPMaeLfH4+3bPCXs3XvwNZSjgDOXJac5eq8QaWnI+k8A7GWf+XckPS8K1fgmteUBYMA8ywvymvRk2IXbpc2Sq1IBuWnGaNoZT0eccQswUEgQaPlVZuxlkEmtZqlvEYVa0yZjiomuC4bfAlGmKNHF1VekEHiuZvg43S1bCSS3/FxikE1jYQyuE0YGQk1btz68NYcoE/i1/nXt+lrGDz/9oi+nYtv9+jbt9sI36vmcJINNA4+C2L0lkuYqobffxs8BdgQXTJEm+/gt05vhS0y7GSzDIFl6cBP1DetcRk2mDr7CWzudcvq2ky1I/gKTovWp9fYOsFP5A9DaN8+hD+3rWduuoDK7xobl9mvWtB/ZsqCMjdvykZkHye/cT8PX1PlOd3im2n2QtiZLlF8FPsbax9hjW9bXeBd212NEd9Wl4QdYtRJ49N42RDX423mTffyaXbReOyukgZSKqzfobfeUpelfeaNwvksvEXG4tZvnSXJtw++f+v7t26FnTRI0sZb2PvhqtEsXL6yN0XdvI9NHGHaiiVVGNAg4iLUiEUlI+ua11hESVqrIeB4YYBCPb5hc7usjBgjnUUGUNjlcdMqjIsYrtwX9E7VhBEFSmeC8ss+KlGU2OtDzdnobsJfS4DublzEzGiTUq9YyQUw95eVfEms/fvsvstX55tg/wDOww3sGTq6W19AwxiOSprtZI3A+N9fNGU9Ie86S7hQrddtsVWu4pR78Y2abrkUKPKcS7xrc0ixSTcFusO428KLFQHUaHYI/Wah+tB+dMKChFoW4TShk0/n5+R+MkzRT9I90C3WwaAd0eHzPbvR64Dzx6XOb/TcyAJJ0bEYjlzr5fHdtmP3xxZODkM1F8ESQzob2wQYD5JkBBZpS+6kxAvBgjx30klwjpZEkjupydMSnbcsWzckjtOQrNM+DxlvsV2jRtB+N7Zt20xNeYddfHPzDq1a4AW2fjOj7sREfX/hxphAsdHpdGj9ZDsl/sMNIPPQBmuiqaGU0zRyG9BkUwn2mZLZwSyxxca0cFtjtn4ySTeNpvitOFu+n9wkh+O+iBmYCFDxV4Y28nPCDJG8EDtLoCk8KO6QLx6b+920EYp4AsWUOSUL1xkMX2yBUxJWjY7xu3ksugXr1HfGrjObjFv2u1G3N+r3J134OR149mzqzeBnMJkO/Kk7gJ+9yWDoOYMp/BxMZt1ud4ZlJ05vNnbcPvx0p11vEPiDVt68P7ZHrkua7zrj3mBqYxWn3+uOB9MAGxrY3sj3eti/Mw0G/ggbGtt+MO3OsMBk6nv20B3BT687mc66UCBvPuhPpsOJh20Gs2nQH42H8NOeQUnfG5KebM/teh7+9IOJ4w1xTn131B/3XRf796a2C4Wx/yHAYey7RfOTcS8YdAcOTm3c63rDoY/Ase2eM/JwTtPZYDKaeWRww8C2pzOciD9wR5NuH9/aQ88d9gY4wG7fmTiT4aho3hlNR7Y7RtA6QXfqdHvYZt+HUfozHNGg1wNIdLHN4cB2R71Bn4xz6NruFJdh3PUcb+IQODkjx/HGHOxdZzoLxm6XjL7rDod9rOI5/ekY+sWfo6E36LpkyF1oZdyd4M/hZGIPHexp1reD3oAMsAtr4Noju2i+O3H7XreLUO4GPWjKxtE7ANnRqI+j7/Wn9tSbUszperY3xZ76gT923T6B/XTieW4fV2Q4doLhDKCXNw/tAFoFOLXR2B0Me2Tlxn1vPBp3CY543sh2SKcTexrMZjNs0+0PAOYBzhTeTdzejC7OqDsazxzSOhOJcAN+jHsBenftSTAcYsnpdDhyAzLlHizprDciqz/oz2aDHhl01w4GzmhGUNMeDMdjnGt3Nu75E5dsjWlgewBP0WcoTJ8GSEp4ymd9ZI0Fftb1aaFGQyh205rAf8Ne0/rQ+gfwR2h4O1MpDm2IlYMSRB/IhzvAu8/5Ll4zmi2ccqesYfTv+CwMzhrYEvVGZs34p9gydtxzWKdW2xq3KLc8W0YgebGZ30KMsdn/mi3meFzWTL+VQe3o6AjZZ74KY8m4qfccOneg4BKVpTZwoLPEDs2gTJ/ghOEdlXWEuTtkBPl7lBzDYOf5YEkbUOwjHC0/Pqkt0gg0NuxLkkIuwNtk2aGPdnfwGiY8av4we7p92xkAY/1bwvfumC/Q7dMCxfeeqtfv5l04pIWsCwcb4Hugnyf8517RPv1qc+0zyNDeh6+RY7PhH3wckaduk66hKPDSLfi525q2vJbfClqz1rxFUPHjw5IFMcLwmE4wgK6GMPYA4DZks8J33S572eVeAmTJy1FTgReI4qgSgD03I+X/Af6cK8VS0ituUugfeRD457sIEAKA19LM87HS9XZxCDAC9/btns2Ghe8A3uQlLELx0mElu7Y62JX7BQmcgyFOSQ385ZFfU/JLGbaD5Y9xnaCuMkqc+/zQmqNZ5NDC/RMcWqjhavhozc0X1EKllndoeUjaDi2iwzq0SAhKiuBIHcPSE8rb+Phz+/VNtwkl7BY8dF/fnOYPzuubXv7Qe33Tzx/6r28G+cPg9c1Z/jB8fXOeP4xe31yQh9equKBl1HqOyMypFBCqiRRQh6DjjIMT6BojEh8DToikooSRW0X+iwjorktkiHebFr7heXAq9XSZPITlrG/dwUL0xdkCbQENqGnBEqxF51J8+yHUbbJW0KoIY8RGmta3ikZYu1CA/NWWID0cFSMRmG9oV2W7mWwRzlEFo8gWiwC1fvv2u/3aMgRCHKvdZGcswLmTRkw71B02O0D3j1M3ThtOiyiKBOizgUADGhGBfMtEhHULRrhWB7sWeuMi6IJ32Tn+Lctp5lNDwRZ+V0oPy/wgL4IiKZfAtXzLcvgyCc4TbTrkIGU1yiFJjsRc8KANwMn2mqiwmKYMO0yWIcg/iMxOixx8DhRz4EDPJ12Cz8G7NAZh9TdWy1fuvPFutURHlLnkygk9wpfOigjTCIyXwfzhu01j//Y+cSSZY5zt0fe/n3zU+Py3bsPf1zeb+HT7Fv99X5KnV5hnCghMHugmDIxMkV5VFcDocGiSIpMGRGkmsP9iX1ift+aSvy6W9EsafSC16pc0+0BqNywp+2QNYn4S/Dqv1PuAjAO9Yd5mP/z8lZ+/I83m2rQsyVGhsGCkYHMgb25BwsaGm7m/8tvywm+Fwn5F077Ytl/RuC+2/hZAU16BAoA6KF6oQnc4X38vTBcAbrR6UeSGJRDx6CTbTxKycatxooTNMhQI50GSvoiDWfhOJRMgxfRQpuuhuEd+2T6RP/EfFOuG+I6Ix30UmYgcPkQxx0apzEaJynayDzb5YGcfHPu1gGEknvAOr2fA0byC2T4kAe9xo9mhoe8NAgKhcrBSRw/NsDLBClgCIo3YQJ0CsmXJUzf7jhbmZQOE01kLaRBGSratLvzHAygjjG0yVlH9Ao3uUCkfTNY9ylJ8rWwI9bvnwrxpVbVQQQtFjAxWYgFkPhmXsILz5aQDPMJJxyf/bsSijlz0LSlK/n0rLu9n7hLPe3gPmwJofKOxQlitkNZju7SnJvsrnDxkmNgTliUNfYTtC6RCUiwKxyttgACm2TzUZcxLMQLW8onx9tbCjf0zNw6sYH0axtF6henp2D15VgMPO6Y2BlbHD935OkrS0EuaLHcbdVCghuDsetIigZsaav8CTV14J3z6BGbrLpdP/AbPCoQ0joDlVqQp6jbem9B/c4ppHvPA4qsEwl86pdTXEzD/6urx8q/UcPl9hBoFMUBvv0Y0fOa+YQ59J642LH9K81piwT8IiadXFhL+nq4/CwkvslUqeBD6giGYNdXU+bitfZVadp2mbHo+C9d+dNbx4vMNXtkDEh/5hbB86cKnFUmlDzy2/n0D+hHaJFGkOl4RCoo8N7yg4j+n8yE/Y9I+QPMjqyDvmXEeWWAACHJsXBAajoJYaKe4BNNy/r3Z+SIK1w1pLcuBrklLUsT0Ewusfhnqo77k6qB1m3mlyRNFA70ktG9ZBGcPEGAXmtFr0w0o2CRAW1iaAsA9ADBl7R101y5SNQlFirCKSiALEmDo6yzVrv+9YDpfPt5sG0LWWTGGBQEfeVsk7Cwb3sNlgE/Qubs+dRPZpXqOZ5eHGE5smu+g4Bn2s0+2vvgB5NYgDrE1d9lmpQSHm/lSk0+G8THv8JybL7HBh+/gTMBjprH/vYf3Hj994wfT7fwNdU4L4jd4H5M8zpiy6CCX0DaIKT7AiAh42/n0+bO7x999+ODNy4fPHzx8+fDlG9JwE+QXuTg8Z4WaUiQKW7pY8Q75rbvPHz99CFLT9xsgRTVRhGp2PvomcZj4ZhdKUus9wwm7ZU1s2UuLg4t1oV3e+2R9jsP5da1vh2RUR43HGMiR16EZ1eG5N5RwQEEBhztE5oSFPMas7bgzbnSD7sxxYBr0w0vYqjhl+H/op2VxiA8FIsLe7Hf7m3dWAtSgnWAG+7xy0epgPBzMnH2x01dkMHnC9MVZ+7QH22YMDI8jL54Hew81T5++fJqvRHtcbx1kz7louYRZCYyOkDhWwwjliK/5JoibGSeU8xQmRomvNd9siSsFTwQESzJzaGPRXWv3NJy7QHY6GccHK0uvvfLOm5w7TZ7B5PFUV5uyjc+CFTrZKtWSMzz/2VnKbkjGvG7kF0U+TaVFWSWKomotzy+rRW6YeBBsdP35mzg7beNou/YbWSt0bi/Cd8HyJbpRYM1uk6TXt5vWLfwjjJt0BRSCRPAQ/3V0KP82hgYnZxfv4N/FxXe++R76u3j321yCIKYRWbopuYYnd8HiwIx+BnfnsPqIv9iy4VMna4VMsyiUN87oVk6G+uNmYb1Lf8A5INBE3OQVCBDLDh5hr4C0471AbtpoZrmL/U825M4LPNrg838BjB8LDpEP0ixpzZZYAhRUWrnvXuG3F8CFpIkGL8L5SxcR6vNsNi2K1S2Kni1AN/gPhEAPUyZt8HJUbA/+/KCF+6MlE9HXjOP54b4ijd9jqdLqiOR0YKJQvjj7mMr0HDeWt1uAH00Pl2bQMiNnTHyTZKhQxCM/L6yTL4IYGHKKdQxetAD5eWE9JrmRsu8a9P3qpwR/sxIAzjzg8F4U0ZwodFRaETB3TyJwyXREOanLXuAq5QcPLm1GwckCZ9wS2WgHxYbLPuQQyPyrf5BXofc5HlBoMTha/+k/WPxe6PZtThllVZDrTI6+c13/o83d3WxQJE+D628912WnxYqcJQdEPG9lGLUmnWOkIfyGIw6QkSVHJFfSMx+qfbyThb3n/cgOZGGdfXyT4tc35GwG/KUVC4/xgzw7avbulTvnX34MDPYyUFpfkNdSs9QFDJAy5RtGMqnUx5dSbXoXkVyQvFWGf/cUSG7Mj/NeGPGPQnz4QZbvgalTnkdACg6AODLwksa4FwkeRp9oQIrv2ViAKlAXxy7r0w+SkzTaQNvhTKm5xremmqdhcIbOiiTIlMQgZesOSHAaPKZ3ZmBWxYR9IL+fRtNpiPP4/DX39i6pg9/OBfzCb8cBsk6Bf/wW3XD5poK5u3wQJKnc2gtg+wEPUa0SKc09WoabzC+wePsSGfPzF0u1++yLew5NmiriQRcrVYFFmoXx6mWAumm16nHoB6iuBDBRgZCHE8LvE8DLB2GyCpMk8HnkJCVeLYKViuLk05sUvzGdF7ntKUdX/PzxdnofyhZQW53fJwOC3YoIZQFDQ9DPWkbQNf3pxy5ufju7FoXdeXqfrr10oQpf4sHqRRDEwvD5D88ponDbjltO6sbvf0rfZpg+i0NYYa4YXlEq4sFmOwUyzQaH78X7Xvi7XDLM2QIkV1wN9n4ezh65pxGqFbi3JLTksfbThgAvGytUxyuShdWHd6/cKfq8Em/v/fztS6IoEzvH0BUZ89hr4KXWXiB/AbTHy0eQzrwK1lGcAR1OXeBSydhAhI2m7pKsq5fP+P1Fvras7KfrNFxylCh7/yr0TkR8hzaAzHhEcOTf+xn63l2vEQUkbM0/v4EG3pw6AmUVIhtx1PwaEhgJ64hv8gnQup+ukYNTq9pyzRyr8wjAYgX9Vd4Me7OgRZ4FmCgxe7l0k/QlFDvG5D3Zyy2p+SAkCyJ8QUDBQffMJYlnua1I35Msdjnc2UvC3RVEEO+PeYLbIL+khMPNInLqoLjrRP6eh07/v+y9a48cR5Ig+J2/IorNnswQs7KKD3HUVSKp4kvkiEVyWUX19JIUKzIzMjNUmRmpiMgqVlfnYA64nQUGt/PY7nnc3tz14QAtdnEzBxwOOytg99Pwn+gPXP+Es4e/3SMfEjXdi9vGjFjpYe5u7m5ubm5uD70BHZ8qY3yOM5X+IgV72A41HWaTY2B0eGKEAabMsDE9oEk8qC05OySPH7M47WUoZuyjX5tZXp1NsTiZ2otySMUHMIUYBH3bhD2Ao89j3UPYlFUnTUBwx5cO6AIdJp1vB2l3J7omlyd5i6gfZD9P92Fb33BgvR7Q2puEpfove1WVjqcaX6KuqjL2IpZQFl8gujKf6BUEKfDe2SQZZ11KGAmIDVJ8eJrhiwwZok/z6WyEHpzR3oPD+89F6svLQhLa5CSR8FXZtKs8viiHbMRCbhf5BS3+wwkRgYuOUEltMHaxxFzlD8cj/QWfW/A19ukECctqDfEnhc79kTlLWLyfi7W/QPK3Elcv4W0ata9wP1J6LdQQslLrztmjXlMoSUVyrbR4hplGb0aXmg3xo2F8Z9N/DaJ/+1CHrJNUUPjbhGL5U7elf4ehdHt2mQldva3weGQw8cPCLB3dRWlU4CV+mRCdanKAMiJDyF8OBCe1PsynCkqVmJDAdu8g6xXdqZ9BGD08q8iEnU0xc7DZpFlSB6kbdkutmQGm3EnkxPCPwHeZ59WCk4UB+INukStiMYtMWDz9DrOK7rqX+DCkny4MiLddDYK/LAhxHmuKMkssmiJ/mj1ONypIyiyyW7UXUf8OQ+nZtstM6H6aCvrCv8wvA3xAfZZMxEyonxaNE7fW/ejfodnAy0w3teeDy0xoOlzuyOWXv0IQul+zxKLoqoJzTTWmfvowh8PZuGNCUYEP92jSz02wR+oBQ8xnhtwApTAxq+q3s2/hUFY7Fv62Zh5kxXxKqX156tVvB0q6Kqo1Mosc2Md41puQsiDY5iNKEGw3SmUO9KdF1lNg+MP5DmL4XcqcJ2FkgTteIRvfSXoDjaJVatZA13mNofzl8s7UZJ2pzTmRR+A1DtPYEoxRYMKl4/zLzFoNs8TaCzkc/PfFdqcfFsaYVtjmWFaRB2swIf3bg9JsSP30YMyZUr89qMcc4k4C4U8PxmJTZom1T1C9xHp73ifqtwt1vyg0CPwwv4/yQTZ5wGp0gFA/bT4wwKeUQoOZJdbaJJ3H2IJYHPHLgXguKisgWWDCHadn9ioaBQ7cgcgVIqD4pzVGkVZZDFH8CkE8Gg9sICgIwVGCZhuSihjWz5L4WAA1Z8XICstBv82ACli69ardHE+v/+I07Yzj5qvb7Q/i25ekpzPW0E/rBp5tygLdFkmg8WGCdI67IciiazxcRPawxFfop+az200HJdqathDGcUw912FNOFR4uGIyK41QKCEMa/Ffcx4CIw1OpznO+QUTvE15v3ErU1qaRjnMT414BUIoZfsfFZEQNT0IIiVS5zNpUPG7EMnb+IwsnKQRmxM0prCTbiO0lF4dcOHBzBpS9Ov+za9/9SsKkAd//BXn8YZ7E1UVpmmUufUuGZ5IezRtrowaQbw/0vtfIISf6Mmmbf/xnZsXz4d71CG/l+NjliiGXXCcVeZHy0ACmnBDknB8NYF+bA0Ert3wl23VJr+3haYflbzlrMQLG6UgVd/RjGtsEKUwmqeTQQGJhIllF9YMn+lc8EHCHr02/KdQqiGhyTamRsV1LjODePFDn5R9k+4ZWnGS9dQe3aObN25st4x2WceIX+Jw9fQtZ4TKktHzZDw9zM3GPvqopjGguu329k+0RQJg3qb/OOgA1I0l+Oi6C3GBlravLMDmyg1rhEKD0MSG7a7kF9VSDzhqNuGIAGYT5H7QdIryabMehd9fnkqOr2KHSYdEDMtss8orsnjd9gKznyyJe8aqOTgRuInLcPk/8UKJLGlKKvjqW1GKhEpISwx3K9rG987mpXP6PY8jVKvTkyf+oROY8BhRF4UKnxBHQZZ5iBBN02ZdyHoOM9M8QH6v5b8Rx2zCbuGu3tQ4xEYDEikgYAnIR5XfPKfWlj20omtXt7cDgWn69OaP+jDbtUgnC8PZ5T8+jq5sX9V+DU31eRsN4RrRHSNqpFmD7CqMiipAzJWWaZzBVbYYllv87I6dvk/BNM120fLuQfY27bFFXiPavxPISDMAMir3cZdickedyx2LzFGb5fhULjI/W8XMeek9n8KomB/b2aQ7msF+bTa2GjrKiwli2fjTjbUpjANU3kk7FM8UdrQ0x4XBPs5P0+JuosUO6dk4Nd7jp/gSwYm8t6b41Bt9OdUlX05TLkq9sgG+L4oi+BtK4GCbqiL8AWWdsS6Cv1WaPRAHoZxyqm/B31x7rIrwRwOd805U0VczuA2jgQmWXz+xa6tWr2GkFUrRPmY0T5MTVQR/Q0k+GKgS+JuaS4xqiEx/lHRVEf6AssQoSqgkn9JTuGgKfjQC1gMw3S9h9V5zUDQjCEzerdJqE8gjTcYhQkwrfl5+gIZL+CTe7InXcmv36cJANkn5kUjRC9OmMmzKl2wnmr4sdkPSiJdqXV8UvJTduWH5ve8mPc4sCbKknD86hrU1AjVWe7vPEJOZ6AUtVuTfhm+aObW4CmJo90fNdNRSDbci3vUkrJKHKCxXVsnZMaY9HQVz/56QDapZi4ygVQZ4QM75vLNwpYWHywjYxSQtHh7uPzYuCiTsnXAEKUryRftMB5FKToybFbTBNwBkL4NC6Ie1raYdRZnujXVmpJm8RBIS6t6RnJhlyYh8LxWn0umU2jD/IIveHWajXhNAw9enML60MNSgaw6auqdqU7PJ28r+Fn2hVEn+AhCxOGTI7BYtjvG6cw9uS070r+RE6m1gqo55EW3jrMnYhMCnccfUrGd+ZysXy5WQukBvQWoJ/8AqNu3Z9Iw1/OiQLWOPmTEbuUsxJy3zrmbNcsvlFNwzIhW8mS3o5k4xQ62m0QCvc1c8ango9K/2r/U/FBVw9MEeVR9wGfxEB7lSxTuREwn+MBkYritOlmT59gsXHthS6H/ohAnk526Ee4Oi5puTa+QN0FwQldPzcKR43KInejytNeouyO6RX2wZJXwCe1Sl42YIVTddg37JRhNhaOt21PyDg6dP2uQ52YSSWEQfi3ZURE1tDx1qBaDEbomcDFh1A7LRLxeg34oIOZacsr4M4W8iwNjGu+79xPT1T4pjet7GOjJM/zFmgsCsFBYzP/5+sfiPnfQ3pJ6k1B+YRtGr78Ymfgn1RZqaWJOpbS1hwhgGuyAe83IIY1pvojithLakXRj2WLx66eZE7hGVB8TUMpRwW+LuY41GaWqTKHoyf9HJRhZgGHv5L2wodIKk5hR1u+TmMHGM5jbKMAgfPttFzx48i8hgBsgQX+mTbjfFsH7JaJzTK+YZ5WXH3CnXrr69djWavgVJAKqnxWa3yKcg8MC1DmjyuISbVHTl6kcYgiv6adp5tvUHz+5/Gt25/+Dp8/twL8aNvWHSour2WX+KlgVN9gewOErIcRAtlvF+azkQEsmSWS0eBxQempQr1i++8pfoQN0U8nfDcl7khsmo+T466jUbn6ejQZSC5Mkh9TpwPIPQMoqaz558ClvyGfwHxwonLUxf9OmjB3HbSqtrK63mBraEFc9tdPVDcSFT971FON1BJOD6UxDl4laokKiOMaEr5nPtv/sGio9xQYFXrISQkDoLPHdfPH8sFVykR0DPECsstykOIVocjtoSfvIJLncgrL6dYD2izor0JD82OkPtt+t6iI1OEkA9Gf2U3HM+BnrE1TU+PGRHHfzihiJfNolwXUxhDt99HZ28+/dFGo3RCBvaefc3SPLZcQlz6UykP5luGHH5GIKmPehOdPUj31mVvY/WcE8SVilQpvyUuIcAgPJcCkBw76QwFdB1jkyms0EvlV4hMEPeorT81Qi18tb24/TXdpN6Qm+Sq6H6Z/X1BQnUNlC9bdO+PxjneTWE3SHMn6xkL3Ww/2KWAJ3QM8EQumm40Gg8ynsBMALhEDhlCScroiL/yw5fvBzy39hNGIHXlhe0Fe1s2Swx6K9i3bT/lq1m2G5/dDX2/E3MON+iJYrAwX9bHFJfn7hJL1/AclSEXoRRWRBtX3YvIhoAR7wRYIVr9nnjo9o+zfTdLyx2I6ermbrJDwQPwfKAk6zN/Ww37/N6NhfgTJ/NQMaJsuPjFKgBLn905lTEfOxunJeteWypYoEa+9VBWqEVYSnu1calexclAX0Fxy8oXQ3SHlqnktccakHxF9FBu91uML/31d2yF2H+6FwIJ/ie3CSzrOoev7TxnU88hrleo5+ImKfidrrKjUmaxkiDJORkcFWStiK6o7qrnKevCM2eq7QIwewE1UQyPGOuZ+JOllPwZeOXQFM3AaWxqShgWDHL0lipRiMQugVb9fdOULftX4kn5CsFt+XkJA50K5bOvm1OxvWQ9kVWYWaByjv+d7zE2j6DMM33NSHI2cpyU4VAMGYc4Ny7QUOZFV1cQrlPxhoOEeT342jHepCe+yPeLwdsw7jKTGrg4GQ66eNPM+BfkiwPk05zClzRCTRFAYIG4gYmUhvQNU79jWEC2CWn4TwPfTVLizP2V8kLTK3UwIsr9bY5SU42O9XkJbKMTSjFTl4D3iBj3U/QOqBjyYMd49WlygcDuAQ02LMG1eSU4AUaaYuGCFsZb2Zu+/uhD5pecwAWTmmOW+Bet2tBicweJmlQUzG3uAi9KU/e1O6HWoBWY+prhfqJiUFAJbuvza5fZM2xk/pgYtxLO6aKjAvbWfkgm4Bs25yw7ys+K/Eft6IPt0OpYiwzb9sF2AkRV032lEXYHtnvWTsMCmMCUu+JR2RERsdZK6KHilY0OuuJuxPdqugWo/LJmajM4WYTH1kuyspsyDM3E0IFFMcE5myyo4NRNp0uxGSIUc1Xweaf7flXqneM51ux8ifxd30MXrXN7/s0bOifzjrpPcMd76xJTcJuz3uhNJGm6x4LqhKVYdbrpRPfsEo8OlIN8azEO00d3ZQVwfzenqYFeuggKB7yjUGRAK30GstMWybiBmw2xgOiY5smoQXiHw5uRyURgR+ey/mVq7AbdfSVCciQXfh2bMiQwlSmDxNQYo6XCXCXvOR0L0r7475uK6AW7Pft7VoDBhAGKecRX+Y3q3zz00cPIuX4FXGqnR669/+YlZajsyibRB1MVgd75ds//hUQA78xQ/GLKSxfOdyIbdWucidbqkNG0DeDrP+mn5yUb06ufEdFsuvA9h3VyWHEHYUIqzhZk+wqks28gEbaJhM1L8kgqSFvU7O6uqeADjSjs2IzO/pUWwo3/XkiheFK8xTWVYfnpk5d7XakdwBaI8ThvMhAnI/6EWYISqIKL/hwdQaJK8pHaNvDeEVIKBFIhEhIxdmFkLqpfsqWYmeFov4hJkJTk3NhX30ls9Jdx17z2Em+a2j1zVSUfsJ4exrycdpsDoijDPg7JoNGtooNepjAhoDjuCJecphLrO7xZVteultk309JtpYrfS2xEejhszSdwmrDjR89vNows1FSbmYljvLjm9GV9lU4oQ1t69YrhFEGtrJnwYcp4p2tgqBGbixSy7IGQSlk+Jl8J7Ka7vMUVm22Bhln5AasDUSsgFuLVLPvR9sqjV3e/pTCGW0HlGuokMfMqa5O7hZXu03PFz+NtjwIZHJX/AZPlcLQs1ry+viAu48DSr/hSs0I9d+CdrrrqlqVlvXUigU1rFWmLtaj+mpCVgmetqKhpwjkUM0hJSB/6S7S/W0v1P1hAyhOYazxJTq/2r60cm87MNMY1pb2gQrdY+0MEr5Ntc+r9ssv2q8vX9oi5Q8ao7UJg1C+TbXpdhA7ufNkj3KfLR0bXniN35FtzmUHw3OOpNVZAA20zWZk1v7HonDAvUW6xPfbqVYjitZsVaIX4otvsUS9e+ZpQ2sLN42WxspKT6r8OHAcApas//hPkWYYMOfExvhEHICa0FnhJtnGVg0VdujRWiaODp9uaFxFruhLjjjxEgVt3bqJhpvniwU6skLEMOa9tyA/xNYDrS9vqc/KRrbxgOITVZTCa5Tjex4+MG7KM0UnzXOshJTr4okKlrbGgRya8yWia3s2KYdZv2qeG5kxgeQIcLPB1gAtW3z6DCNRWsVCfDE90UnywV2O+LclmurTlNVjdZ95X9A3smBTH3hH0Af8U3+gq9vOEtp7nAwKykyGDOyCG7NVWwT606RfN67HtXNJBqvrE8u3//AXkcCMaAXjqdrUstGIXUsExkFE79Cmixy6g2/NfdlrQ6ZB/pSdE5vK4NDOjWyEUr7evroT7U26Q7w6tuCWPNm8l43HmDhOBsFC3z84X+4mhXJJIQUZl3Ndw5TcBVAXQQliSaF48xUdMbjzMjGVCqSpCWSp8lCDBP+ptQ7fNaIB1eAcLcbYVZFM8zLDP2zEE2r1/mjdAWzQCHyOOCV58YqV0OHkVPvpkGklSWUWxNCBYIFr10YJhUucs7zfh8sRi3awca7ZvQHEQwtQCG8IKWMI4nKP0j7e9/KpYd8pJsOwMZdFKH3dQbEQiIztXDDQpiBlMcUN17oHV2txA3rLAWVjOKO0iApCF7VKwKVBHI2qYRqR0iZFTSIJlVGZR8B+e3laThrIhtHzFeGQnWwJg1ygFlR6RJ1ZVQE+Km1RH+Wuoo1/mNyFPlzmib6Fi7aJqxnLClyAH6ncq/mxBU0QtqnTFMSxO+koR2o4wcf4ot3JAbOx3aABvdeBcRGusEx+t0aLt27yul+ObpiXqYroWPUDX/VlmI421Qx3taQZgQVCbHpNaXBYygfCtQBOg1EynmLsPbRxwFNlimY1sLC8XkweTk9Gut5eS5tF0KSJ3umLOTDjnh90kORlCbQswnCq5WXrBp02vQ4jWU8ihfWu2fkrcQ/yy5LZPVfEEpLGpzJNjoY2+mTgCpmNhrUZG4dAMZmatjCXLh74zKV/8QOf/n2XLdDfHy8ECjgkiZbPih6C0Q7GIwqXPX2LaU8xaysF7drirkXKIxyQeVIYh4QKlS+OCeRUgUMCSw1eFjpGbt6sBbkXdAPQvC1w/NnBf00aCB5hqmd8Mlp2nPUMpaw6jL+PQ4Pdq5Dky33kNBsb2o0DdTeLXDrsFDfpSESdaG5QW2ZtJQCZEdnwluiXareNaCeA5D0GRUxlLxsbZj9N/MmokD2sMTVKStymajM7huqEr9TU6m2zYo2dxD7cZMmCVnqEICxNrbnnCPQAcK5QsmXTCif8K7WoOvYNyWX7DGn1oNFpykHTtNOf7XzUe6jrOIFc5VO3nlK4s//oo+2Prn+U4oW9aU+Eb9lhjZ0+W6jd9SvEvs2GM+g7UGi02lFmGnZmt8kom6QO7qRzDeEtYoyypCJ8WOkFageJXfTETdoYYi6qm8rfpyfN+GMx3YLkcNbwIiYLjGDHjtMH2VPEYvMiO82ni0xN1OAEZ4GOEMek2BwUSQ/lp+aVax/20kEr+tH1a9dvXO/DH1c7V3vXrsTy9rQTHdXVwWC9sEJz/Ve3K5+B6TYuu3dlOrLiYfRtHxQMKmp7Dv3m13/zl//vN3/eML4HvYKufXQtub7dCN65PUMbo98aV6rYMQ6BGvfySs2ytjCxaJ/MSgybF7MinT9C5yaPwc0p8enNHkDgE5qgSmhJEGhDLrjNY6QJDVQ3PXT4k2OHYm/Ozocwb1ewWRXeQNUz5z0tu8k0fViNR02+XF82lpMQ/BhEPrzGwahuXpTjEVx4s4NxbC7eEosX2czr4y2seiswNqiOQbtFRPIAOxLt71UU5hnDIcumL517MNYD0fzIW5caw6bm0LZoGmpLJpoG3NOi80vn8EO07E2Rhd4xNJ8TjmKAVMtccAB+9u7rEUg8KVv4YMmDIjnOO9CGz/kMGnDspwLbLmRD1biXoi0jrwnhl07Q5LpklNsN27TK8fDG2IBnjo5LGG/hgmnDq+9myOVf6UMdLhzeo8kgndAZAeN89/Va4zGlo0lepT8tkqnecqLA2ZdQ+mhiQxkBiEywg8qCMuPl8AqqLjFuPrdjZ+40pRUSYsyblqy9LFCMOsZnBaJBrkN04JnhnrXcZZaajrOWs2Qk8VXBVETrPoA0IGNDa0tKtXMs8ZTFYuqcZZbIwxb69u9+KbRsJg8O3C3rJ8gKVLMQVaN5n2RACC/1CWdGjiIBvax1jrWXUuz1+72sWvAyxpoJfYISvH3cdKoJhqzEgPJROW7YkM62+c2v/+w/RM9TzGVXiMDfTgXf+iV4m6ErGMqv0txxH+NoNQ2jPP2YQpNietlSTz53qZUoJkzAdXPUy070BCGsPCRLGTGzgWldNtHlZ+fK1enbXY6qLoTZ3YZV15mxz+AcJIvwErWt0b19Yao2SoGXR1U2Qh+l0jwINC/yBo4dhJmcue/9pG6de+M1aCRC+JVohCE9Gvm3fx+RweC9fQdyHeK4N27awpdJEiGiuDeOlUJM3+ceUDBudYcVsbl1vArHN92YswfFenP2oPDnDOaKT36BBp7lHPDclG9kdXsizUrIvT5PSZbHit/+b38VPQYCIvo5gfKG3RAwLekcI1txM9OJYttRAut6a2Q5cSAV/0GZT5rnpL8FXHhG34gY5w1U+Oo8COoomjv+V/r944jG1cf0GNN33xRlOqJOKhrbpXNc+fnGkVN9kYbEeog1nUd8knlQxCEHP3kR9rbRPq/MGkSxT2ABsnBhnE30SfQkPZl4UIsWZ9mcyPiQ6vBtOiW3HRDjhb/8gF73o0asxFlL/sUANI1gZ9Lo8UJgafwFwUG6alZHdXmSlVkn0+5caEtq6DcXxBpa8j6zu7CjhvdCdm0nusuPs+jQlE8ytGXjGNXRi0n2NsLwLsB1xlOc6TjKgLeTahL1OI1SGL9JM0wE/jkIGG07XAOZDKAXATS4XzbHlknYWBmEWZmFTNPy9owq0gN9uyoNMTJgZ44CJWqv7KBF7Ks3MaqOoVZ+aIQQsi0xhdGIhnKEeMmacza6NGIHHZJlB7YC1x/8JCkQqAvI75AJ71+6qfLIXBOZHeUlZONNaN562XWHy3VozKK6OXAuCqQq3K6LJkVvvbBQFBJt7OQsL8kry1tLQ8GNBCIDwAg/9SpzbCbENVhYk+FYka4CK/okedLs4XMYIRPHqzbNT4tCtytW8a2fuMnSLg7HKFocXToHKO70YT4rYMfH8x2jcD+bzOgBHO7a9o3n1ByP1TYq7++R6E1NPJiNRj9Lk6LJmV6gplOKqgDqC9jo0IaSRRKEOzMhzO7pzYo7V1OHAzWRO0spUKzC3EOn5fTdsnvC/NJ2WvbyZymGWe3Vjhi7XGHIEmzBmCWIO2gDBzXwo0fR4N3XBRzFOAVzQ4O30qrodgxq4H7jedukEIHuZZiXudPbd2kCPjgI2q3WbmKs8P+zXYyHxEHatb2zxxyXTrkevL9FWJlVmMUHmHuiR8VREyd/B1oSiM/j2iWlyKQ0g2XatU5P90Sg7/gUAxPxsXEWNLZ3trcbbt51Y6KwwlZ0Y9tmXj7MjzWMnssxDlKsUumvkkGrIHfAsCnzBUXS3eRcoveS4jiiMMYRZoESYRHuPD18GNHYo2Z7PL0WpVW3HZOVPUdHxtLrW2ioOeZvlv0NybV3KeUQNX0nf4s5iLMJRl4quq1I+P5gJBC0YCbhdm7vl6yUcZixHj+PkMeW7fNJgZ9XuJqrQL5SkO5ujhG1TQwWbb1Ygsw1WPG+T6DhZumTuL3xQG6jezXqXilEngCQd046M4quKxH1RgsQSbQg0xuFsRii3clmT2tZAHBYpOgxCb1Z2d+NpYgRTBYQAvqbjjCG6gMEVHEuGm86o2Ry3NjF0iIdsdILL+NAVZOcjGcKdN1WtyWsLRzLGhi7JkL/alMp1PM0r9/+/b82vxo3GnYVSCmWK8jo02TAblmmESOslnlh6I1spSxFEcKJM880Wj29MPR9waqc6FDhCjy8OCY1S0C2yTXWhotRh1g+ku+KZsQK8R2mm9eqMU6rBHWKjfphU52wIkiODg8X2v/NePWeaoYgSDkru6tq0RA2PGf4pWGB+SrG/+TE76uq0aodA2i4X96zRKwNE9iJXas8AB+f9Uw6NtegiWi3sHboRaBbFStii5BhZNEIpchHpc3XOtXkGauiV1NACHgVq1p8tT86/fM0IbU6cO4u/ut/dAEkHziYYrqX5ATOxGcYJt4ZRFKI95JVeD4Dh5GEj5un+NKyaze/ctO1zVot9jl5zQpNImS4TfzS0P2aWxk/OaO1NCIUnNA0GsjEC+8KCDFsGCWKPWuBOSuMUg8soRB+bDLcny1UqHtkiPC1ZEgfgziO4YsD5zGLX/2pCyHp8F46nsIAytG7r6Mp/P/orOfICWeTLoUId7Vpgt/NCqVI0VIis0j4xmHJUWlmlYCAsG1zr+6Cdsyw66opM3q50VpwmUCCdOVcqA4i8lbkf+nhlyPZHpErq7qkpxQOWbiGXzpXVpFwB2hF2Cw0ik2IlOHzH9Pb9vaPpV2FZdtCxnmCXTW9gG/iKEL20IuNI7IuGYUQV4xqKjyeWFL+lPR6909gZh5Tcvm0wJQpmA1QnXQtteqifl09nG123Vy9DrHNlnrbqGOdf/4NSFCBvBRTTuJKb1/LeiLGurwr5NJOV/LJfI3eONXC++otQHdERISGdaRo2VCTkym313+XzKBOX84jRf5Cln7GT/WaGWQ4Zj1O0/GvZZqOP7W3gWTmnnzraEzJxp1OhSXm63RnRXAxa+g4tYw5odbX5k4f34y23YQcUndbkcWcMkTeNgyjr8DiI5NGtP4QDcsRDzYw3oo0UrErNRuc7Kbo4QMHJSVhiT3mbmySkoTgJQijJWe3JZhiSy5XvEDuV6fXg3KdB3OED59d8uOys0s14myX/+UfXQB5dKG6pMQk92MHov79R3NV8RJHbVDCKclgvQ/13FY90hizLwQSxMOWe3HHiwWifdmiWramA2B8DY2pZqBTihUYzToNg+NtvkBLIePYNxaqK8KW7r5VAm6uLBkdJiqGz7IQbUYkqFDgtBXiSluBw0Ix0W5GW1/86OX25k/2Nh8km/3X5zfml7bYR96wqNU20Gzyh4mwr13/yUf3zLwVRiSzOBDW7KZlPus4ccqITGWJ8/aQn+NUM26512LtiGcF1jVq2N+fpKerfL9aCyAeAaV5lbs5bdiEk48vBqT0ehXlXGLXhJqoaE6ap+hzfGsagXS6Ez17969U1iezfO9ze8a5K4pdI7vSfC78PYiKFaOH8Pnrr8kk87jITtJOXvTKE8CC4gtr3OphFJ5zy96pezAbq+BdInAXFKE1iWnYxoAuw2Yr6WCwcz+qjDSWdj8sNpr+9o9/ZdgYExaWEdaR4rIfw+3q1sclXM4ng1sPUOH1CZtITpKTyc7HW+JL9Mmlc8NINkDs1OX84y1sL9z6Z2gLtPnontHqx928l96ymobZwWbog9XakbkQfmQ5zdIIHScWWk1wSEXqM4NF6rR/S/Ks6bg1FGZhgkHRcgzjNUo6mLWiQ7bq++WAtpUkA8/KHnMwpjruGec6ts9gLt8kPQRSg1sDrbqc/UA4GDHQJC4WNRrJY11LVQm/60Evskjw3b/9SiGv1brsVUxgMLHmQ4dNfatuL2XE7H2yjKUjJx20Z8cSCPt4GTv1q68xUcFKdRMVeVkvzCeVm+/rf9zc3gxEc87z2YruDoscKPKZTE++n0wSNJz8vehZWpR0vaqig5TCl5XvHx0rUBTjcrdIe5zHrYl7mH0aZPr0VtTTskoojBRSk/AhlmPSDZL1SHKSDTCtHkrVorys/dCmyGS+mRWCCA12bW9N0/IJQxao4RjlcmA7eojGVw4yYAwZOaFsRpsrGaZLC0bRxJJ6cXpZ8jmk2T1O/0ovrwPbzsfkQyJLbI0cor8v3hhBR8Jgy2PJ1PyGl3F5HBEeNsh/FT+3Ruq4eGTl83QgWDw/GMpUtlJVKXLWLgrPuUGtxKqCzF+7qI5ZRSXZDbjzIHqmK09/lL5V2dp00t36mlTBCTLrhf5rSnDO5csRZKGSzADMBbG0rWtFV7dV2Bc1Q+5V0VgPboWn3pygRVUKIwtwiHKZ52GMbfcEt1L88VFQpMJPzkz2R3CPMD8FSOwCcAhFVSdNLEB9qJ2Wel9weCVZTmPJy1QGa9AfdOhFN8SSBLEiQOitwSNcdErZtM1TEas1FjJPA1+PlJdgK2o8QutwEDeFd09cQxT24uu1v77tB++4shM9T8cpKofQ4xkG+QkfmWVUDbNSGR0OkxI5Hj7q59FpinaM0WmC13UyyOUWQSDOkNlR4Ei6c6OPdRL1Zpz9LY1EJNy2k/Dtswlct/nMXxS+kaMvGnEXiaF+mmJcL4woeYzNvBH4vzm51mCbl5evXTPAEefurovF2AYJF4irOaTckRx8YuhlNRzaIR9Fy0nJlyYLMUaJMLJiNSAwut4gPtq4EYvhlkaF01k55AKbG/NXHVjRi/op4WSgyLltLcpLbsy7Y8pMp4ks8kOLiAn0ls6auSEFWhWNCI6JWMtIQtYXmrGD+qX0Yix6ExDXhVfGjYZHMFJgT1wqm1V+jIJX0rVMfajUjfpUstx1iN9Igwz/6tdeC20B+oZgGG1u0mQRxt7bG50mZ2U0xIAUFIIChUJWuUXAl7hQWArjFuTUPSD0zMpWlJ4AVNaXbSawNuU4hXFGLx4JMR+2J4bk6CcZSFdNjKUEE1FGF/vJcXoxoqhj0Ggfk7gnsMxolpwNJrNp3K5nZiEhoeasFnd1d0KNa/hNHFJbsAWOK+DC7AbrHtJtBCv3zIu+B+TWfiid3LHqUF2z7c92JdK9cQWphgtVlnnAzbso+84itPJad7KC6wMptCmdG1ngKLLDP+KEO1wN+h5YMUgtVwAVDMqMlOrWMc31a4KUuh4Uzr7QDLAVuWOqq4PzadagoAa10DShJrjpf00TtTB5u/RZWZzCXU+yDEmExCuUusbxEJpjmS1CkryROsKNKmanKtXQsZNW1IV+XdP23EIdIVzXTGM41icaVE7RxYODsoFlHHLgFMBFmufzltdiXIeVgUE/K8rqD3JUj+8LFCb0fNWQ02FD3DID9ZkT/sBuyK8aQsZLTqiBXNWJGdbV1xvUr2ocCdMqsiKmgH1lsyakSX22GjyJc3waBTGs2ag96YzDAI+BtLcDW8RMcDP3ksfJ0wnfCsshnAzlDM6dsuzPRnzn2eJToo2uR+jqPSv6CQAA5MVJWsH1+ZjPlostbrCTdvEZOkoqliqnMP+VebY93DswzzYiUkI+fQtHThlbAmOf0KKrBONFwQ21dsLOvhhUaWAFeeoIRm5pN8zPzHdczmvy3XopgxoSoobZqCOt2UtrL6w3Wnf9Vj6k54aaVN2r9qoKfdZ10gKeNfHVvP0IJB30BKBLW+SzRHH3mdKpITN1EWJ9Z0Z5vkSM6gvmhdo3LShnnXGGXoMcrtR6I0dGRKLNvbSfzEaV6akgO3ISYSxSLkjVDr9EmHcp9nZjJyXt9PbFJ5e3WouTj0vaMpo0X6UMzwDVOT7bGyTtovzgbDSKZjIYBr4qRPmA+gH4doPSTtF4jYupmHBtVMovQKQGOOD5jU2XUA0oc5bVZUkYnoqQSzIW6QhzxzAvEw9omiuKwLZAWRI+mWbkK9rYgr+2ENUt1jy0DIYHsu0wxwfbZ08PDhtaQceZF5zrwXkUUlsKNOexiulZE47emWwjXxd6XifHlWRdsOuiZ8W7b06ibPAlSu1oJB+9++Ys7YwAvl2jRkMmRtdkU1ln7wfzja52hQzY+QUr65uKl9vOj/Xfkv/UDJQYloyU3iYeznfoB2k2MkmNXdMNaqvVFS7l1nRrY12RpRn7HWIBSrX23RmAqT2WbYoHf9VsXXo0K4FCPVeBFn2eItSlkxMQ5O+SspTehQH2EZW5KdpMB0ycOzkRKmZ+dC3AjO4oykCz+ndfw2VV5teMqnQwCfAjCqgn8NeN3wg0/oypzG35Rqhl94L96SyB6UkGSSYemAMKKk89VbbNgNZ4HVtR1yEny5g/qi7G576oCS0Kg6g1/jBuj0HupGaF63Tc/hIkpibqAB1NVn78JD2lNGETkGzHTcUUjzgsD6xHhRkGgU/BzMEtH/ctiEG0l0UYCfh06RxxmbdfTV5NjqLLupXPYdv3ZtFJVhyno2wQjdBhBio8vP/4MHryM24gan5y6VyOfR7f9lo5LM6Oj6N/+j/3TjrFWfVP/wVPKkQAioCzDVCnCYXDExANobNOUmB4zhEWkz0u9Mf9wEc1ABhNWz6326ZvNCdERwFFtl6Ul9uv4+D5LpcEAFyiFQS24Cx9ng5+105SpZB/L4epwcjMk1VzmB/qlD34MgUigvPVpAKY3ojV4UQtrFLFvzDGK1PP5KyC844SJkPNKZ7VcHTRaf2eTueaNf/eZzPCC4e/2oPZPXMMH3lakqT8EsjqOO+ldm5X8wzgKFTL4jzN15MYjMXMp3A2wz1DRq35vtKCExRkdJyPx3jDAi4UuNjNN6LPdFiy4xHyDVPocNIf9GA2B2YccVo1yV8bgiESzaH4nZxEPZfT3m7E9VnFFgm8GMz2e2xSumjuhLTWxlYMZAcTyrTn4s4Y1mTHZgZBRyUu35T9S1/QbvIRXcOrM7aZtH1B/3mNuGAXZD1CQ1mZBe25fkhrLmw7or138yKgAIfRZpVPd65P3+5etPs8XtvQS4RXFK3bwaicSFUXbzWDyFt52Bj9WIReXH8Yn2flBE3B6A4xefe1MZJA56R5MSfrSK1ad7q+sWh3epetzMOmnt0piA11n5YbdRowtpn3MO0eb7I5WcOJUnmnmqj0mo96HJPsIB31rQyXBBYLcI9Jq1h72QnQsfHAkExeTJB/xzURRbPeyvZ4l4gnTAbps1O8mQH8+7mbmV5PofWxwn9wfDV3nSxHegUQCIWIFmfWLUO91LhL+gTkBXmzpRvHybt/DwKpfenQDz31q42asEb9UeeLfqsIc7wQm/I8/D7HhfC5eKZsn6CghcZUuoRm3Ts8DEkGBJjYyr7nzKaWClyhIJ30YFaVBsF82FlxSuuyqQU1vjZnaNHIgi9LSxjFQlYRIid9ewXpAyQh1MQX1cZqFJRr8cvIA6Ob7FCIetVmnZjt0zgIKyAFH5f9NBtZCqy1SXuuJSnDokvEfss7X/oGpqdGNNDTso1Jas90YOyfpp0DYFtp1X767P4T9+kY4LHxpkPM2I9r8bq1Fe3TbV7cITCqcIZ3iR4GKIT7ZTqAP188ip4+efwz8QguniPg/zF8RhntjarLL6LnB3ubV7evf6T1LXgL27CS3pKlOtW+M6On287MtaewOLUt5fMnzp6QnTydPM4T1vkGytXNIrIalKZqeNOMddyFxXyHLJgJUYxh6RtYlouC2NFR1LCeZF1jZ9W0BtLJfWHdLYchw8glMsZGwUvIkbmsQjH4RCdDkBv8AZyu7EGO/0NoS/4z2jagKDNEk4DpOZHQj3UnyG+tkbmgC4bxZWAV+jIH8QNBbsCBqreYPl3VCU0cygNAKxPLAlYLWaaFq9ywVplkOGahH8Ks5quMjdSykunhrWCPTCk/p6ReocCRKr/CWAl06FRwSI51+BjcGzc42YKQdJhX3xs/S9PCDPrrJqWjJpWTk10r2rHL73Ja7lBjYzJ7FI0BMjskWHWHOxRzDrqyK4l4s2P5eN8bP8zwunX2EkBfcypfqwLZr1vJwZdU4EjlosqQYffTKnk5PnYg5eUNr2Bo30hxlkJjnCZnIvSHit4pGn4zTQYpxvBEQ4tujp/0VIiZIKSRPMk28CD9agfTX44yEBB3oqsfmoEd7RkS3bansCaGiZA3pzRFElj0F4JT55CAtSN/mqQJN5ZjDrqyV3SHQJ8g/GBYr8XUOW7TFCiyXEp7zXG7D4LJvUW5TNC7v61Do8KU2pViKunWE6hQK1vk7lDdTj2B+WtjGxRh644RkXF7RwcZvEZYuV9wt75tc9pHHPGY/3YoT9iB+E3DkdV+MxjmNKqx+HPXA1IxszNKVMU7VAkaQRYSZgUyHyTpHDYWNSNJ3WvrrqRJK7WkO1bGNfbS65n/m1+o+zW3WWu/SMshZqN/kSm+Klp+CCdtijvd7slobe7Zsqg6TrmL5QLpxbPIqZFjAlZFAYnGT6HqmFD4BhSpeJyiU5JFNLZLITOFeg+piS/N1cpxhvWUjTymLS/ys9q0dKYVulMnYHNu2m7os10bn9t4SZHJCLqvCtF0Gij0ieFpES2EErYkUkZzAAO2JbbQpnHEaHNNwRQjmC9hLQb7Q1o/2ewodvFzudVrrf/wP8HmfflaPdIJXr4xJnW7ZCIW8svRU0zUw8xgrwZSVuna+IT2YTARp4zMiNoeqdNhTYhdxpKuCc16EhNWa07sLJsgKbA6iWI1ayN9seIpBaNgiD8cj2zNGLf8AIRmqBxWsDEI3GurIIzjL0SqJu4Msz5DhxgC+A/HTrY4xHqiowwzSN079wZ5FCB3ggFhi1TbWGhzftzr9IvB2aiXKesbWOON6PN0NIiK7LjCcmo2mrz75vg4HcHnqNmu3lbRVoTkFes7t9XJalqQwNrU65xopELpQVXgwBihWsznBf6S0ozsrjAdd1DTMY5K1PMU0ayCndXDJaAsx3zFbrfXHbTWS3iB5ZPeOJu84WZINDXOM38OZDhhNK9XZsD2ZJhPHc4ng27FFTmjB4tsMBG0+Fl6xsTTihp79/YfPXnz4snjp3c/28GXCurWdGMKrRyvUjZYjfgMnRpikWqtGmopJt+LuPzZW4TJ56Q2wSewwkABDt7KW/W11nzJipO2BsMp4VKEYnXAXh8M0uJZAifEHr8qrqCXCcoiq+0tpXw3Df6lX/qGnf1Ng5AhJ68BwSTTaQEHb6/heODUkc0yel20dN9lWezTZaG728pbVr43uGcGbBtSfLvRkYSCBFONieikeMKyUbtdgtYcep36Ia+mQqpZAP65fe5iWj6WWYXDY+gMAkmpnI0qVQc1m3sUQ6DZ59HtXpA2A1x1Dy2HeXi2P2Wg+dpjMnZbvZsAkxkFmj1fTEC1C+pbE9NIHHj/UYh6x3Bg5pLh/KcqlCxaTVnNmMlNa0+2NTC1NNRbW9FB2sUE6qzZBbCi6s4quC1OMD0DyoBFOpiNkoJMXsrdKCmPSyrnQzy1lcDR6TCd4Lv3cdrDZxKlA/QnA056jCoUno5kVMG5wVQLgLZNB98hZg1bZ7zh3UM2vKc/+4Gk7h0uCnLI0OTt5x0c9IebVTKNgLOeYHQC+JcS9XEofIyKPYMziJco6o/y041YGH0D+GEyJbchaXCui8lx17gwQCnFbVhAVs40rjsjBjqXL+/6LsgGXsbJbA7i1s3oQ70qgeEtmVw7WIU9D55f77nXQTRvRVevqrjr9lrdh2YG6aR7RiooNPiH6mdA6X1NwuS+AcQ9yCuY21jxkacg/j0XNWr5CDS78DDR35edJJdod9SK/xKgPpQTfFx+DknuC8C/uwfLef1kyHuMOGacm4zUqi4+doDJ+GeOeLL3Rv+WxH7RbQ1ageuUfLBX78h8wfQXcMHtC7o27l61lCYvXvpmpcXdFchviazLhgNqGEH7gVrU6P4HzG1imhOgPWLYkOD7Y7sAEy2Wi4nSgvjqm9S3V+gOF5udEv/Y7EpRFG0VtI3Cp/cPG65FQXfYNq0i5U++NEXVsMhPaR8Je1FOzanvl65xdPBqBpQFF7Pn9+8+/fz+c7qT2d04sS7ZIbZujCTGboqRfh9bDOp7x0aFLjSWQUatKQag2Q6YY9SRhALXlhlPmDAw1Skc8MnJCTJQ40FjXfpcyzhD4eO65Bljb0UelGW3ET4CwhFt6h32VB/Cac/tM643x8A0dJ3kOC3h32ojQsN2tDOeTHCzxbZneL37XWS43gWNOWq3uaEH6IMIhQbPaYQmHcL8FmitxtJjvbWdeydK7X1j1TUx4ZbfIvwbhFE/Xq1TQ05633G9JhMglC4ZGIC0ED3G56ifpp0yg7sD0Fy++ZzTKoDYfCBywJEBzw8Y1ovVxiZmjtVtMpkoXVhigBknNIIgU4Z/ifIoDAL8nZmvmL2sHGdlCftpMjHTiyYrhqur19eNTlAWednIJn2M1dpA71P8V0Tefq3t3hGpEQi2I4rmIn/gyzTVFSGqbIQkyVf5dJMj9NEGp5iA0LPlSgX/4CvnCb/uMSKUefPf/e8Y7RLfwJvqq0CPQ2b+uz+ORGDMX/4fypMnWRAskPq6HMkp33UcaHOmpAPYqL2Z43PgKr+QDAUVMrmhZAOSgZuJB2BwdNKQe1rkVd7NxWiGVTUtd0hltQBip2HGhqwfHPYlVv12dETT8+SMrpRfAt7NS+eMIc7dCelO+SdMoDR5wzN/HkuzfuC5KJ0Wym+IRC+cpzGgWh4DH5b23Dvvoz/uAzgr+ZpsHPmjXkxcgjbUXTQU2hBufwjUsxOz4yLh7TZAA1b4twCBmAllvBumZ7/vXy9/GKZ5N89HqBwBfnl4NoVp/gGZ4QAjy+LDu3ikl30HdMLqtX/DfO0P59Ic6FyaUuPL7ZbtwSjvJCOyJ7CqdHUVr47ozDCV9L+9DNkccCp1J32YCtUO8mQ3FIIPM4nJiSD9As2IkQjNxuEFyE0jiqlBiTQn+SnlccPcZZTyYbs+UJts4pCCVFtXxioUsFzK4SqVWjfNRu58SXw2DXxiOykdryu2w5HtDSO7VbFkdPgDRkLuprWxFSkMO6a2rnEIC6STX9jy0bd//n9TLOVRfooxD3cwmXMVXTqHAc1L9m6bYEZGuHiM8OEOmd1CZExGMDfzEeAq2E8K9mSwakrNF4K3omvb2wGyyko0qeEdfW/cnJJ9jX3icFpPvWqeqQAe2sZzPCkO5IN8RS3vJ9PYVo1inXb6dpqB+L5HWjrsBnYSfbBttlSxZ5gl0RV7SE+YledVLao9dBa5eOjNVYZs2W5JEz9yFh1zK3dJT+XQkTFRL49bNJDXxmwBjRTZutP1MWIYO1GlAjMXB1AzqcqxTFS9vzTNEjGBVTZxSTHIhD2TKxcn71vXMMMK8UpzkDrcHlaNnW1ah45JQKvSVdDqbBVUHNUUgQmdFLZrMDWeaxK6THNmyZ/8aNKo6xxXZDZH3PdIemxZblmZcskSX48o66EMhYaRoBc4nF281fzEaU6EAFQeZUd2snskf4q3bfHW0NivxAoQEx2NK4JAF+95VFL8+cLkiGpN3XauLmgnH0RG0ZVFTde10fJaoEZNLDajq3PMvgmX90DrNQt7xNNOwuPNiwxEKc/Q9c7/0surUny5JX356n+YZYArDm1ufztytaYOY5AmjgcgKHekzTFCmweJyTFb8uQ2WeoEkw+cCZYqbSddke39vbMv2fJLdrH/5M1zr82msSEMDyl5w064yZY0aZ3bj0bLGORaqGibbfFX2Bzex8VytqG3wZLXOBqmoylcrWwzsrxMGUxRghQv+XdAPTAm+E20HVXmBAy82kO1UlTtp5NZ/Zs4R9OYkjvzho8NHlMYQ2QRPoGw0SZwi5pfOgRZlYZg1CHpzK2mB+PP7Q+k33pO2xStuUQ/rYhtFOHutp+WJQaz+8FVWTXkc9AtcrhDu0eemYX+U7iMl6t5BDGskzAiJTQ20XmpYYFZnTKzpPyWgkU2dgOImj5C3IydwnFEt1SYVPnkq6xdoexx3umgj5ptWDqie3xbaG2FhiqrKGgxqm2sLyrXmjh8luE4To7TJ8nJnUr7FNFxQDqtP/u/IhqweuwoZ53H/NUZh0gc+O3//Gu60nyZYHCY/0znoAkHx+AxcBu3mM97lWM5bXCaCbM1hQKzq52g8f4A51tBzib4bOqiKr/mk7u4z7RhPW5LWrBnQO/4+hribSpqTGwv6/AepWVehQQBcjkBIlCA/D5LJskoLVYmQGhG4mlcK7pD6jrXhnKzDszFXamfQPJr/GiAqvpktHml8do0jl6HkhQtcY/6yWzRIq7kgeE2KNfaMh1/QYUvGZbMtbd1DW/9OU+O6KTJlZZQgRkHx6IGfPZekRwQdCk9iLNMKHJ0FFtKfybXTfKLLo6n287Kp6ewgjYj4O58OfOWeKiPjpnCUHcqu5tvfRjbUqHKpvckPcXe10kHK6rYQx5nk2wTPjY8MEcbczl6cuYD6TMTN/FdTg3Hs0KRQMyxO/nsRBPx0q2Ela1876EVCF/deLrSVZ1WnYS4+Jh4tjnMJlVDQzjTws/mU2cN08nk3dfayLp2bGnYdsniGJHyhrGHbIUKWI83mCfNr/5tJN7t3Twu74FVeG0u5hYE7rKLFRhGe7IKxzB4RmSHINNUJZI1Knq65VPT8Hn61aoEhbBLWYwAC7CGzzEYErp9ltN331CyN+QOQUznDqNYuKOgO7mhLGKDNjW1yQ4CmYISMkNa0Q8coe05gJY3sbSx6zSccbC2FRtmrZTbsPEuaWgJx6s3Oxn7jSJ9NSwQ1wbkK1JNvRAh7UUMx4aDrLkIk7Hj+CfbcBOGGZS3xqwDUQVmnVVEDQcslDzMxsYKre6OZNgLBiJXR9XT4zUSv0Zcw0Ydn27xkBJhrRsusJvi9e9+6YH4SXbce3y/yKDsjeiiFZmqxh01H0r5OI93/aE+ydcd6pO8Zqi9tIse1A0X2hvrX3kgK49V9rHeYHE/i8SzSAstnuEWd24GT6hlQNhEmBMLQn9A+K16tRTQy2V7CRiQ74nVwrU7GU93o3v7tpyv1nev1+M21pG7VKVlkpcG9GSvx+lggDZRIWBbBlPlpvwlB+6IYAp2uRAmWrDvXmVeUB4IXChO+QPUhjl/OGRc3EaAZjMB2vBy0W9sJGiuC+RHisONjY74qd6I1Pfb0eYVuJVecbL2CFvaRCcSMdKIoB0tvsCP0rv5GP1vZfDHjgLv2OAtjOyl3BzsgeqUBCBL4WBnGLtzPEZtrPe8mpUgJ5FNhvVgNxPJVQxfffmEVaWHbysz/pidUMIvfakbex2bkdk0DnvdanHIj3p/fd243SgLbzqN7VgIbgYyxrO8sW0w1MCCO+pMLcnMXBJxhmpJUOtAeIrRTujv/g0qKrRynyyG5IzejppoH/S/RuwtSIUY8aE5068sfNypAvpoZcEB0ohjjcQUpLGU7Etnmj4b/BfpUPJ+n5mqd+emRXFvzgvuxbidLcJpLZmqFS7N5rsPUzAZvzC94F+MVYzLJuLj5dOkm1UUxHS7/ftXracjNakILhOpHwGNJtVOdOlcfJ4fOVsXoJ108/xqRkxGchTFXYwIhuqqPcMp0jNDPCSU8IXL+orxC7s2YzPGhjWQgcBv+UZ5wufR+7tIzlCyN8YXL2jNYnfI6+iRPKhwyathWjzlffCelmxj+ZohmNx+sfXmP1S4rCI5MPBywUHAhbQ3774WIZNRb6Mno+ZatuCE5XqmosNv7rdFjfyEOlVjfa9EaQzzvRIl8+F/ZqrcqCNLhc1KdMnQKxCmAAxQ5oMiOc47I5MyBfD6pMkVfdq0GvxtEWdfDFQE4k+L9H3Tphj+OsRJcXasECRsoXqYdA7xmAyFczZlJJmeXco8LSV4yHfjlhQgpOAAp7v1AMuC18rXFHv6J8nJZlalYxSOhH0Ayjmi74ZpWoJ1jTsII6PPVIm3Sxi9fGE8RKBMTRsAa6MnG0XrC5LuZIGsgUiZCwRwsW8IvySioYkEhR30pggJ0o5gMV2olDdbxL/9FmndGwaETfP02cDIivk4Vep00mgK0nEnHspXnniA9VGEwoYJYGMou5UQPpqzjrUU7lJhBTNpCt86AprY1YfhDIKb3CRH64aGsceh+v3JT5Dyf/KTy0j14hYppOQ6auvEAeNGIfTae76bTJ5lk4fAtAIm056rNZsEkmcMOstR5mC4Xkbwf3uPH0fazjm6t18uM7xRjS4M/ihhVn2w1Cdj0EiQkJdPXgpfODLPiPdO4HwjP8DSTz9LnAcm6wDtbND7UE6YQLHurou3QIosebnOzqg+XqUfbx8QKEOx9hfH2DRZBAcxDAwnYLtqhwsUSwAYUHTBWEUkVEVGFmWl9UPMlGuIUgFiFTv0JNtQmeEia6yo1HVyZ2FzK9pBqUspzi7PrLK8xJOS3Et++T9FD9Aiu6dssvktxDD2m8dH8i4N1NfdiUxDQNjAn2EKMZkCRzRCNId5kHLYvKhfw/wTpEOQsoXX6VDeytrqho8d3ZnBvk8LuLx38rdOqEtDqJiiUEFRHwP6/YJsmVdW8AO4o1HEyduE4oYLxhf5ZJQNJo/gUMfbdaM/St9ukq+CBf5dXmLEowD30i3JXV52sXNlF916T7NeNdzZ3oW1B3F8h5JWpsVuw2vElmSNPAheigVhVWvbx1o2sVOdKbjxo/7V/rX+h414fvGWAzRzXm0Mm9wFJrgXmTxvXrRaC0TtbU5jr1M/9C9BWbkgagZ/DQYvEOl1emkK86szRODMoIPvZgcW7HiH/ruJBbveqKXfYUPl0DjyFsOz75P6JeJ/u9GXs/H0MBeWatCmCEVqB6VFAjQPR8sOW55R5jkYB8PEdl5M1npcoXP5hSNhoUxcjqMeWtIWDR/YuWA8fvdNOUkDcGHDx0CwXIP56v8ZbJgtFN9MKT3juoy4FdGE70Ri5p0Apw6LDna1srGq25MXXNWiDDvQqv3TpQeYTzuWsPE3MFP7npWfhqKXSk7MVFDCIQijhqWEAT6eoQkbYFfiKVVklJimpZWtGu1o/vqCVpI6wgfhgGc/22fiHc0+/1c61bvCiGjdY10eYzu2zxtQ87N1rnjPQpuhYXy2yb9rGhjSGXzpnMrYSBBLrMpC/dv4PCv9g9OEtF+slEQldBo0wXs0796L1bO4zjtIxvYUi2K3EvLbECvS43SENV6M+hrS9a4gDEOOpsv8y2DeevPyaDdUd0GoN8+1JFgtHKZrofTP5ppeCsW80znTJm5ouMnTgtaxKho4ZrQiFYZ7M6Xa2hQVhDMsIdscSTDSrBUtVNm41PJDQfhA3oTpXd1Bu5ymXcAvL9ggz3xv0hX4OY0rCvrFLn/z67/8Hxg1+jSXf2grWBABy+MZZkff0T+kVaxpVgKTcA+OU2cOmgLHkMHwbcr4FH2eouDDwWvyCiCReNnP3asrTYpl3Wfvvh68+5qRw98P0qKXDTBB2mUedMAk4XCYjtN1rRKo0gJmYYFh0AL6Tqa+VHZIR00I2NEVaEoTeOKwy5F28/+z/xAdpuNkJ7ozeve1cPhXZZ8W776ZTELduOczn30aQfOIWshwCDpk6vFglE3XnVass3xWCcoRRH7z61/9j9HBZBZ1MPpIAN6X1Iy5FbhuOEUyhLmwvZ6kTVt0Wzgx2IBjwSQoGIMvLw7K/3u/F1nEvmHZzwfzbvm3JSS40ZoSIdVZVSJkYG8h/uYvkYWQWOFDLze9odl/Q1IHiCE0DShX8XxkrmC1cAnujhYbXqFny7okinWWkyhBuZZIf/IXER0U1jRKYHdiRmlykspDF2YEU5isvCmxxbje9zvMm4ljshKAzyBx96crcCqScHdGWYRv4llEkShhNI3/zlP/O0/9bfDUcNKp5UpdW6abPe18qSNzi4fPSc979qz3pbatefBWKiaamr5N/7AKJXhLRWC/CZFTUjSCr/nYiuH6TFmwddk8tiWwmo6imwrBZeKqGshlAyGzUoCFWMhq4x8hmkk7gHtZkR5Xqbj5xFpa0w+yLojsF+/WGJ23TbnrhzmqFPFCcYD2TaSfvHQuEZ+32+2o+cEH/bT64IMWHJrlNM+Ah/3iF61oa5qPRvGRsvEOXl9dizFl2Vjz0r0KeSARr7GDETx4HNOzo0JJuqcNijR1a7txkHSVB1+mBRvSUGVtRMllViv1+hwOEiTMJOtNafkStqr+3GBhnKGqvlnUqHN0ttVbVfxmMbexjMGcwO12wHbziv0wz4+bVsMt59WjVaNCckLv1IQps7K69g2ryO/58kRaN7yM1mm4+NWg8bTfz8oMxAEQDtCFmXx6GiBm7BjpV2S2VXTIqXcKAz4rXMImiTiIw49iF5ZsUlJAUOsGf69hbIZPD9WgvpcwtiNiYZxYg8YbNdMMXzMunYtGcvRoI7bT0oXjFOMtKRcUlJxG7fhoNW6W6XYmS9jZJ5P0ZOJzNT0ryuXOUx5gMuDJybpCBVTx2RJxH0+yQFDPXJtTwRc+pMtnKIM3AbPmVCxyQDbaT8frjgKqLJeMEMjBfx+WMR2PXfwRMoT/PlPBsgHcS0frDgCq+APgm5o3DoR1xnEAZ62gZx82NBJOGm36L/rjCbHUJq9uS8xSS/Sx4Iry3/qqLjxYoKrr3eEoMmtY16KskYtudSQt4GFxG48MzPzVxROffLb17C1nR6H+1+FLdtyW39KJaivHe3laive5fQzQm8PqNHEKTWuTDfkWuGFndo69uFzKntHLD29nWbACtr8VEdufp4P7b6fNo+YXv3j56lXZfB2DkD+EqaAFaW69bH9w+fYXl87nzRgAXr969Xpr0Ioar15d+r1GPG/evnmJ6rVbG7d3duPX8RF8zBp2cL7iLRBIWfEQ694KODnlflIck5ZfxCNJi1ZkzoyIo4exi5/jRttqUsjO2zuvtl5tvfziVfnx68vxL5pHL784ejV5ffkI/n71i1e/ePnFL/An/oklH7z64OUXH1AJ/Aklf/RHL7/4I/z9R39E39VX+PXJy73Nf5ls/nx78yftN5uvz6+2rm7P462BDmAGG58CHLeisbAC4wS6TeQjAtd2+jbt8gzEpFtDucWOUgYnJkzE2+gWNRhHagocozmLL+GzPiaxo6aFjw9WB1y4uTi2RMoxRmXyuF6ygOElJq9L2sOCBEBsxyyWwYqjxpvOKJmYergEo22SnVqOTAyDtOfQSArbprDAbC5i9xCejCQUxmz88mpgiF2YpAWjxM+WhywmBrQtOXqbBOTAuEhffS1W4Uor2rwSLxsBthEexLXXoWeXlc3r0FLRG4Dgkw0LSL0RsiJOqOCSk3JEEbbDdZxRX5Ojvgqjvmoj4elfQ9GAMG9LMtJxYOtnrJyG5+v667XTe6M5ycL83thqzcBqkKvCyH0YQK63UPjqpSMTtZ4nSmGja+HW86UfRu5GALmFMlA6NlHzxBpsca1NYMomJmK/H0BsKLVU+Fn2EodOOsOHKZ+xh01I69acEVU2Z46nop+hSATz8zzk4TBHraM0x5Snr3Z1Cp/H4TbJ5UnhC7hg86G3lrV4QYAbsOSxSWp32qAYOFXoePbZsHxsG5XX7v7ff+0CBFkK5rQmh8mGA25wiDRgupO2QdKdPivyaTKg8M2uMQvrg3CaOAMvOWU+y6cY+Nl96GoZFNBy1kcLb6McPirZ7pAOtziQo9vvT62d4SGoy7hX/VvmgdAlK/Q9d2wDFzPJwFUnWlO2oJ1Ym6E4kgKQFGAuA0lsv7Yi7RhBPRH2YxLqBMT3lHSEgGPLlCBLHmMsRcwRtFCUhENApwAyzO9MYbmPTgwsbh4dHTVv77wEcRCEQpAIQSAESTG+3Xz5qnx18PqD2zFAhGXDviMc9pHDiqZZOgRcaoXDvisdLpOaoTFLHOwredDR/BeLxCL4qnc//PAkiqnh2YPfbdbQRyFOXya+eDW5DIL45Ut0h7Cy2QTWH5rTgVJ5GvuaxPrLaQynQJLYetMVIikYWJF0qwdZUVaPgbxeFKPwpU3d0GyrprFNZ3F7jGlPmlv+BWYrM/Okjr32xE+aAH1Ri1vtjdu7O69hdtXk0gg4+5UaB1yau0McwDOQueAue3eU4VLPipE1Evotegql4R4ZLSTdYQqsrKRGYtv234MDbkZwdUmXMLKOSklEyDaPLp0/PDx89ubO3sH9OSUnwlaR9rDZ29DazUvnsJOAO7x4/giDC+QTOab5kUPwmO1GtY+dtb8sc+/p5SRB4axJwHCOq9xDt7m+qXeO6kZa8khb2JijWMeicPqbZW0Ra3Aa07j4yd55QxvrTTx0aq31lPQMUxpgcMmn7eNswg+SjTM45WadlOIVTNsnWS/NzbiwKzlxWbbqvhfXWbWJmq4eRfh1oigMOdzBaqGeALamZTvWE8IFwg3bJub9/vXe9Z607C6ywbDauUFW79/+9T9GP8tnhzAt0lo8ifCi7BiiT9tEkRfF49HNi3xXvgiTPrp5MXA99g3ESbDCI0r0t0kLQObiya2jUJSHNd79MIQ5qy/5m/nJncZqOBt3jFgpkRVuwBH8UMjEpFsRYZtOyGMjI/0hnBRWC/YyZONBVBZdbx6zcTKQkjrMZzKCybwYYU4P4K83L46Sn585kaEBZbRmYgczWjI3OJftM+m+OQpZv18smFL4ikGpLGm+qCFARMaORgWgMFQcNqeh2do6PT1ti+22Ocm7eX6coXA63qImtoI8T2/J+W3MkIL93LxyZPeTjEbk19LAyEpwuc/HKXp+RLICxqzIpp08KXAPZlW6G0FXxdm0AszHaS9LdqPBWZGTxfpuNM26wDTSzQyvE/TnLqXoKrv0OBzo+4H66sXUx2UQpxpmtWtCHf8R1XBgJC0tqfddtohArmhgcjLeOszHjONP1efVvUt69n0c9J38bfM8wgZ2ZO0WkucON9CSzlH0q11ORxkQxRbcJaf5tMkxYT4XtVD+QHJ9Qo+fjYYVcdpHNZn1su+OKtdeF9XHZ5jdfH1cKYyceyAsiU9nKBn92HTmYW8HqSNYoZGkkVgfanWS9HUFpeRyl1bruOksQBvTIlqG1dM2pqqisKq+2mp1N69yQZ/Ygam2c61tFAbG5rNvkXEoa4U4hXy0q9XRrhagTa03TFgXb4KoQ7qqQRpfoIpsikJRQBe3OuqLiBP7aJigLuYGEnX49zz8jehutiuzHBqdhv6g8PBccFiNLd0n/Fy0JnjaN2xoPqxE7/YnOI+dbEFYKo5nahwOaOcrHF+UrFMevVgm3CjCke6E59p4UGOeR7ABn28p2vp+xPfH+ZcZ6nFO0qKZTLrDvLjPblZyclMDIujBYviVpmN0LP0XLx7d/ezN/f2nf/DoYB1neU88c0NxACKbgCFcWWvd5dOx/rJAx7ZQv8YK+udpQtPUhLloRenYUv8aU7Is+6E6wK1a9W768kpIgdPkiuAV8g4qzDABB91enxv5RGvw8Rx5hPojn/6UZsqolPf7cN36KXrH4kF47eq2U+NhuMbDFO8EWOXq9e0AMuyLO0r7lUz1hRnLrmy3xI9s0jyFUzQ/ZcpiBDYZxc0I4XAi2nTzEOXkZtKYvm1ojRMuZV5SANQuvq9MGfQh/PORvtEJqI+h2VhXCeIhhqVaUYh08gpNrS5HH8W1o8X+ncFybybiuNZqHyzPj3phTbLTSotB1sfM7xQUCP5W1WXyC5l0NTazoJNGDsTLT7O+sYHRWeBT1UQzmKH+PWemuJeBvA0SOc1sdJiCxBJ9+uhB9IzTlv1edHA26aa9SOT6jR4kJzkK7z9kuoqshEmQHfWaAz1HpFmA36RbgH/bpkbJMF5AOPycleR6rUDEb7d5jiD5WXpm2xio9VWDbpdwq2n2kWKobxJOBR6IE3dKji99meSVi0LaP44UxMiQl5sVGmSgy+PI+OHwY6H+awaQFc6klNkQ32CEGsiZARuuFs0HadqDWgdAv6XCsw+F7a9maXF2AFe+bpUXe6NRs4G+w5uACulaIkSKAhDQzT5uw3F2P+kOm2hCFAirSdNKNzbUigELxPoveH7d8Jd9itK54jppBaGhfbAejKE5jJGbnNgKDFv9DF2iLfjf/is2+P7bPwkqKwQY2ybDFR431Waf8auE3+HjZFCkUeZ+2q31TmY8jbVbdW/U7AonnmnvrZpMn0jwXfMR6smbzQGt2kDtGkXmzjYSj2jQ7C0ne2RdJ3hn7KZYpRWZT7yYAN3duaUpURiZxWnK04omfZQfJ7AczgQ7L6MeG1cFh0mHr5992WdDav0BkU+LrGfiwB9wnzSXOHe8z+xb535u9UeYzrzKRsILoaSE2TA0Ec5kadro06R8QBsrwIidmDPKjh2+vYFZesMkCrsIKVHe6TVuomm5M8QyBfbGt//wFxHtj8rbIBuNUDJWwAiQlSEq1t4Xv6NLgUqrs2fJGSU/v6ki9kMhv+HCTIqslcDLsgEsyLzlQ2HkIxBtU9jDaS/IC5Dsxdy0yVGuJD1ZA1nwDl3Gthqxd9W4cT1Sx5+2ym+0GvimoZqjLa2hgIU87TPQZUxBuONxdYx/IgW8AmVyOCpuXJfH1AfRNcxSe915XKHncjVR0gMAuyWbfDw8JAm1T9POFFVX0E8LiPwRjm+HVIZwMctkPfyL6vH4RSWaERr6fHdJ2s3Vkt6pOwChLbbTqmnu8O1/x7I+4IcF2+hAhMjAsy1DBZ05V3M3O4EmuBgu4kxFOYn++ovBeCUnmC6zgrbGh1r65bFIfidHd8FIgPxc7zHjsS8sxhuGyX24lxjH16LD4btQ1D8jPRGXt3NFrzPD3vwGk6z+M1DOex/HhUU0UkMhIfpwc0OTrv9TEojN53VxY9l61W6Op9d/AbxqHDdf3W5/EN++tJWxqbQMaShF6ZCszwojOkh7WXJ/hHwbWeRhppWzgkmTpo6/YOg95JhCs4fNq4N2J2oaFyQDylKZwBrRyKhJc4zQDb0cNEVPmCDYAlAdwRc6510s5E/jqmaGApc9u9vnJFukvxUvpCbFbMhZgm+OSQvfhtQphwBy+ryx3qaZ3ZGomj2Yo+Fg7u5EyKllJKZ5WZF9ovHJxEG+zDnPZfhplJOOxS0ezyovYzX1BK2Uj2REbu9rkYpjuTFOqwRP0IZrupD1fOFnZV2zNf2e0tmefq1lhv/qItYu40Tp53AQO41KYU2zVCyMBws200/hGmyKpOvaM/jWDOYF27YIwn2LMZ2CG5lDaQtugx/UfbXpD520aRH63RybD+/wT1m9+6ZQRlrcUNi3CL48Rk1fJ3+rdqoVRpdCLD/qPwFGeYdVf+4zOUUcIUUDAyvVoVF2SBpJKuiS8paB4ujj6OoN6+bpVLoZeS07Hk2awsSEJYMn0smz8fmje/efwkTxJ1/LiDST9ojgW4GxtjD5A+WYwC2jrkt0BC5qctXGLJvEpFj5ZQCBw3Ybptql/nZYJY6FgqUBQlWUUI9gS5Y5MFV19D43bV7IyK2mk2HY96WSodZq3zwWvHiE9TahzBhkSbKiDTbBhtmCGfGYwRxvOmZtbnhpJnG6QIJ0RBVtjai0fghaMfI59KDIx2Qi69vFwhKWQcNYy2xRWy3euvj68tbAMlzEJgL2ZGZuu+QUn8gY0NEsovSWnC6xb5R9oSwFc4my1PQXtULVTNsmnmOncNHGlEH4liE3otXoF3qMzds7p6enr9rxbfirQs37KzTEebWF5/SrrV8MsunwTBQBIiUUZTDnEyqjIiwZD2ayHjSTYL0EQ9ycvdqKb2s3s9eXYxPlc0NrVYM8nRUa+/mSR0/HIrRIy3x0kjJNCHNQmPsXWmQ1tb2CJBhAOUsU2dh0jN8wJw8J5GLj41u4dHJcpqFoyLxU4IR6ooXmpR7cMvPSczbgnCsT0GSa0XWgQYaluCNFm2RXihywxrIUmTjISMMcTWw+vX/YcFP52Laj6s+B+Y4U1Y1DGXyqOrsuHcgvrl+vMCidX1ilecOedOH7uKNKFQMY8O8FwRwzVCKScnahrtaqIsIhq6q3a5XQUAFGG3hQ0QHEofR5Ws5GVWmkythQbZs65McsNurVCQ6PYgALq0IkF8qKcfHWb379q38THbz75lhEElTvc2W73eZgvo3FWoQNHjj6/OAfNSk8QjjJ0VzQ0Wzr0ERl7b1ZNAQRI6Nw2vbxydrOjY87xa2H+agX4Z03YigRjiuFkw/jamv7zSgfCLFThH++Bae6DtcsZNERHdc9kBXEZFzQ8XDrkH2QTCqNZklNQQtVGpU40dAU4PmsePfNCaKF+oQKkB2AUHbMEHnRAwGmnR6X7ejjdHwLiOXjLfi3Rb9GyWwwNH4PBvQjloHHipkeEizv30SPszGgM4lgZY5TNcLFq+seeqi+gEOPltg99apstHJuFoT1JTcsbVgg1q1BqpBvc6jY6DE+uogFhWVg8Q6FPvuKcYDhe+ieYStyF99gKN+KhUsoFJ/zEqAiiXwHWXiRNLyiPPy9JOL1BN5lIm9Q3C3h1iU/2O18PwOfsMCrRV6xgL7sqSAlX7Js8TLl26g8E/BtBWAP4DLUHR5Q3mYylgm5qQBWZZPerG1JZHzGFS9fNlvaNQ48zc0tJUfwQdAXEr7Scg71HhJzVhcoyttf1ckRXy2VInioG6wQU0O1H8WcQae9p3C3dJQ77mHoRbwmaaLgj9LPRf42UlgYLQFBoW6N9icCT9VvPNvhRJieUXTDzx4/evYzomE6ExuOnkw2c4fuMJFbEoxHYgCF3Wi+w9TpiZFjnUf9bAIS+lmg2Ztes65IZ5GgYfBSS4em4O6+mOKNDQ74ZpV0ZE+2OBXBl10pk0nDpoC5BzKzaT7dBHDDvqODDKMTMLMQuaXghmle9SshwCE2seqV5wIDLArjr15WSp2llPjQqpSIYpKL3JyYkKKh2iBHpdVaoIrYAjW162vrbJSsuRATUdJn1swZtxfKdsSX7Vo0uGotImRj58LqlHXWTo0NZqdw5teFk2SkzlDlGI/tbqipCFo5+Lat5hOGS0BkTGGyC7Z2c60nBS3EHpktsLIM2E1JswRJ0hYdI6MV0xWy3jt0phSj/1WYqgNdr1mmcGZQvM+0omvbsbQ11Fpf93GnZmaM3etNjbQ4XGF2fONEWifRZM0BXnt4e/Ywcd1jlXJVdz+RxsBAdantZQCZ2GljZZ7TNBNQdwKyoSQQl/Uw6vRfIUzcSztAW90UKQGPI3mFdWjBH16G5Tg8AxV6CZQ05Taul9ft0yPEJZu6hYbFxlCW4nqcnqEnjmsIi2SQto+FaVfj/oTMpkCqSOkdCZ+M034CJ1uTUhEvHNtSRiROKMWKzI7JP69RQ4Q8xktNFKZBNpyWQAg1lNKFzyaZ4G9zeYahMMBaCPWwxvsJ1pFE9JVjnbjCckercei5Hmmtig11rnjIUe1mSMHW5FlSQDAXPI7vpWsLGDzJ2yywuMHZqJcNIul4SEoBuuR6dk+Os7HV4EPOo4C6ArLoowbabdviXqqiTB9sT/2oNXg0QlknOAxbSSDu7vToS3qYHmZtZlwmy0cjQ5aJDuWJAUvCXBpXBW/DsA6aBnmxLR7CV/3AGJ31Nyy8cM/WLT1p1bzrstiP810XQzhsfxgE6x9J9BVYr4xhGIgrk0WeYWAkB+CbzmqXkxYb+1tGgmOR16rGODAQg9u3gxTJlwrR0fdJ9iTQEZjar4PrdLxu6qdgv060QQqgKWlm/N5nkdt/M+YO3sMkLpu92g6/4+QFZw2tmMWc3e9lFRLhBCbDeyfD02OitQUCJsSqGZW0R6ln9qnjm87Txwa3BpVFszcxqI54nLNtluWKLTdCC60ZYvEeV0xaZzHWS5avpu/vTPmhrl3zbu82bRp6jW2p37TYvak4ntOrKGXTtbGXrVB+5/BOCGHGFpNfGXNBOWOV/A/+RB0xXCxfAtd8TXmIxpganaLwv3yQjTAGNJdwmObXHIg/jmNhwbvdiq5sb8emVQQN6w5IOhg9yQqy8O2f/EfKjHWSFDAKjMUudd5W0AVvdmjURl5GGavVBHGyByxsToRCk2kF5jjKhRVoY8yP7PEtuoyGjfas+6BrBKgSTNhkQfs21KdzxXMoz87NKHivyY99bsxsZpL30lJawPhy80uUbTfRoiDrvZajNV1RR/jkQI3YYaXSkRKLmRcSyzHx4p0srG4eTaqcssKcR510mJxkaKbZKMd5Xg1RR4R5gXAvkxzYcGLqB2apDyXDzWE2GI7QnMf09jjJsx5WMpwxaxqjZV7Qkq3um4dF16dFNkBdn8yNN4HBAPfCaNX4psQvXwWKkRjoOp9OQZoZQu8gzhxrwTJkUyZWmwOpmas9NmImlGclJnb38rFnJ6s+B8EP+9UCmrTyzor3lLMSLzZISn6607HVmpNGTdZEHgRbnX/NX0dH6tGIWZhlac9QMbcnHzoC6VjHrlwOFQLJB1bOxivfnnkv5zJA41jZBhuxGc0UWAoglIXFBVUgGwEQBxEV6FkiQtx+eTNkNRCKFy3kAnngeXmHgRfg6nM8Rz0N+GxFQ9ys8k0V31FGfZQ4cvBHDhDpBIFkypWMCrp1+Ic8Ii1TKWibzU2NIJk1c3lz2Vx2E8xIbbYl4nfrNZUBvRk0LaCsGbuNcGB5uRyMPSpox+03A0yXRkbKAnGUyKgtrxUUDhe3IZrg4r6wi94Yt43HTmtObQ7AN4SVA4IIcJ8WxIeG87zaIcpYJwwBVQi2bweDYjgvHxmKGh6QDBqFIohxZ1e82K0QUBXaAp07HVaAAQKN/YlIutV6EwEVVpoIhPPygfztH3sgchrgp5n3Tnz21cNB1bAfyILrg+BsZr2qmRkoju1cHjU5oMWswbf1ciVAheVzJuC8OVO5bTWInDPMRB9tRSNKDi0px4VelCFaXVRqrlEXftBk0eNgsuj3nSh6HEgUbXhdBWkC5s14nrQpA5lfgCgET1yDKrDGSmRBgC5T+bs/N5mKgtLbqZeh0BYgCgKsSynnXNXluebcw5fNH81RKCKROoICM7h2XhYvK4sxf6gBajiw4QyaHpRizJS1JTCBoawtrsJpyQRZSVkuhNORi4pxQCRMTpLFJkLG+ciw9kSJ+joCtgW6WiBrAbwOh7aDRo+NYNFj4QQ3VsGhx7VBoSX1wVyNzvYIi/ujJqPTisKtUlu2wwEGJ1ttBhHSJzQR3MyQZQwxW4vUppW5kui/WlW0Kb6yO2Yp9qtZbgQ5A5jwig3hxkbO3VHuXvTMyi4pO/d1NRIW1eybVXEXJ5YYhQSjqcYLkxVI1NJqOMDx/KKdVBGQspU1f/UP3/7qjyOhsxGKmujSOfc+v1XTuKeq0Z8MFY0VMLP4apM/Xbz1SU2rUmMjI2kG9TbO+s91vE2kJXOXF1+FNji6oa1GIwjpEyeWWtYhqDK7P1rRcYOB/VZJ4+cyDQHMNiNdRQ78F6r+ftS/2r/W/9AGd6Lpa2Xii+MvocwBXokhCeDfHkOipTDXljGy2U6VDEhZflNxqsNkIDSg6j4IV9EfNUi5IIu0jvM6Zml4Ab3IjArePVWrXUVnLv8ZrkwJEcL6hMA9NEwYd0HVDms2PuGhiI0D+Aq0rOpiiY8eJBTpBe/hqIRqHsPmRG0TrjpapBynZcyqYNWD3QE5Bf7TfxZ2vfNH9wBYdKi3obdUw/uj0D6ssjW2DQP7s4XlDQvEMZatV0pJ+BW0SN6QuK593UbxLvXu22lvDYJAYH+M3HDDAnLkrWbBMmllpJl1ccZ6XpxVU7HgKT/wqpD3HR1IL+3mqAB5np8KnwuhnjSDoNTVaIIg1iLUcNNz1xZOHg9HWHOeA6K0Qt0WsG8qEduLXZK/XTkEa/7WiZMIfYB88tZRg2aTRe68bBWkzXAnU2VTjgvZMD/I93n9ftOwvucTYbcTMsyusd0JPD6qrtw0tXVWOOcLHhzdK4wbnFFM+wGgsY5GBOGDmYMHVhhohnN2BJkJOCCemmeVaRG4300m3bUuUaLGwjSOEsbBfe+kU5xVHtSK98rgipj0LGzuYagtnpiW7CKuFaWgnjbIcA3TcNKUWeSVbTucB3MZqZ3eaGqd5dYXr+jx8VXZvvzq9aUtti5iWPHSHXtxh/DjQo5q+7QQdODYMHedmduFK7TkK3ntfDBc7GVsH7cxTySOzjaG5/J2PuV7pxev5e7icNbWoAjYHhM27kSy5nZXvg1Nvwq0+FXD+Oxrz/6Uk3KKsX01g+XDZypkWXsn+P40ycx8aIy3lZHlK2ebVXmVjD6HG1hJHNCcM5D6ezMQ05rlDPZpzht4htFCm/ZU5+2TnBz2bkfiT+n4thNtA4Fu65g8dgfKQBAKWhgRLxix/0Rg53Q6rYxu5Q/LzUGtCamFjZHeirahkhnxysJ6y4CNow/oIR6HshtArFf/JMJtOumzjSeRUDrfddPW1nlKBTI+EH3BRBEFMer4SER/eUnCpH98sXpU7Y6rl6EOobRhw/Dd6pRC496ktQEZ98cNt+/qbbVGdjSADo/WZjwM6DyLqrn49u9+aTjQIU2Zr6HmbfZgncxtXKEGPeNua8A6ecQvnZv0OY+al85h3uY/jo/s9ZZ5k1F1BANtieYckvkhdOg4njeI5HuxRWL+QPEvdyhQZq1SPdTvd7ZD8rsNa9l9tmqmrpi7ofLyfOWw+ggbIBQsblgwHoFojjWPzF+0cleQuvF4EC/B/GfRmOPVktUQ+GaXUtKkgVJJENRR/WGCmNQf2AQfOq/RNIq0iiqY1HldG3ZMH35xrRN2PMuLtKJokhjpOxgyw5E4yOFf1IkdCV+Wtzlcg53McQnW50BKaDQ37mwi61VN6WiNm1duwClJESHMr61IRJFyi0XiDworAuS2NE8gGo2M8jVyOwTGhA1YECGbbxPNuF0N00mzqQ2/vayQHPlN2JLjnRL6gPP9rowDGjvwEUOYqWXsqVZ9OYke33dYo/XDG7l5F/1f81B2xnBsxz4msONYPaGUdg5di+yDok4oD2kX40n0MLmYjkgcyvmm2jBHxQ9hqgG0gFHBT90505ZwyuPcTWummwpkCMWasU+bEzMDc802+K4bYZWtENVl5FMTJvYC7ufAPlhpYqb+lOhJWW33BPaPN3U/5Hb5LhvG3TLeFrIXvibBqXX+9DMz9Y3YUnT7wS+OlqncFwESQMjH4AuPZNoy/MFBFMWPPUzRZMfiFpXxFt4nK6tAUnOid2h/lOfHsyltth51gqkAmko26Tv7mevFEbeLVEMFoWdqAcJR8nkAPh7rpPurC5FHkXvtjH9mykbmWEcU0vfS+QAur+U+6nw5ZjAMkWIAx/PdTlKmN663Lp0z5vOj3feaFkehGsyGIzANZcNhRO0vStWP2JIpN0rnrNo+yH6Oo8PAx/E8RllLuNKMOGZHFvWySTRJK2gCX4wWBP87cjPtLAv/J4bhJ9JOTiiGPAxmmJSUhkDalBAd2yM0AgBRyA0/nwO353WzZtCPxWE/VorokclQ54GYHsGoHqpCKK6HE9kjs+KoLwh2r8N8cIQdsdIY88OEdPtZ9ZmPbYhoC++Zi9HstyThtpQO3rJsMePOAQU5kT8Cpxx50AdyutvcxAnm+r63e41ovVJCPzUfQlxevkOP3ER5Ipq5IWLXTgRz/9+VibDSBf6QE+EfZ8Uaidj8RIF4AttqVf3e089XbxmhAy1jsddyf7J6u/1JoFWcm4YF42iYtOBAUZv++r+i5QfyCi1E0Ic/+3tVSvQkSv8Ta6V+8+tf/llEqqkwm+6vkXSwXwbGgavfsGCcp10iywumAsinngumnkaKQI7a6ChIdnhAXjrHyZo8T8akuOCoiGhPII4r3G0J4NqjZh9CUVpSYEH+jq8XMGeUB0I4emQqDUQZXf3wRrR/J3q+t7/ZmfX7gl8Ln2dk6hpUw6D78/zIUUD9tkZQg3o2YizdHSAYfn8CXKZcmIMPoN0boyexKqY2Wi0PKLmhBN7jpgWIX8WZ+S4nQL0nRbwVpT0XTDKngExG30U+0e/HcgOz1BsFLukh5qw1X8EbiHQbLpEaREaR4/SsND/F8jXilhk6UBiqPV/ViyYiWNfsTnRhORcZvmYvU3yX7ZWv0eVMoAcNF1lqY+hqyTbsFxpogYLJw79OIETM1pZNZh4HwyTTa0mNWCEwuE0sZ6mwt+gFhr1ksknqyYvUsKdkTceoXNXjMcmFarhyecgP3vRre+5YyWIjQVNjXkWEATZgUYZvgwegttpV2+Iqw1KsZccMBSDf/22QVg/JRe5sP62SJmnYWxGQqhPMjUZMX3XmjNv4zw7NbHe4Q+eWcJRFUwd2rzYcp3lxhrq3l+Pj166Bi/OZMlVw1G8RQbcVARPdz4tU/c5BDC+rg/SrnWi7JfOLO/F2534eOqcnf2qGZ71C+wYSM9/DGA3NIu1iDod7sNicffAzPV0iFEaXsiPBv/wyDz/k34Ln+u6jS/QEWF9oCmRTxuRKZcG53Y/WGji+6IA0XS6o/WDbQqHF2Drh4zf8MURex/iP49dYAfHvUQgmpCacQW1otHpiFhHVTE682mt4BG8salQ+G3kti/cip2E7HZFCPQ4kJjOiE3hBZegNX+yxZzjbeo+R/h93rUU9tPl8+qCR3YzsPbjr7VECC+xMaHXXt9it3/5mnP4qkdkaNGIWZu9pUY/1cr6fxdQDkdasuLjokUxX/nvjC1JgFUdHbyym4yVUfU1YBD9g/MFY4rqj0p1x1zVNhL5yO2I2t7YwfxfGnIsoinJED5Vp796dSMRi4Oi6FbAuQQekf46aP0+LPAKwqkj6/ay7ERtjpqb26NjlMDK4lLT5D7AJwd5Ke+110nibQGWjgucO2WZOT6s8uGBCn8zGnbRo6m8vt1+3SwzCCFMiPhJpKf4di9SaO6py8LvclzBdd4cpnMWAJ8/Xs7vM7qJkBFJC7wyPCkK10BPYSWEKAaI8xqCPwOSE7L3hja/gMLw31QwiewNhvIku4sARFZJqVNuoGjenRgcTLNN08qjH9wCpvrE4jO4xKBaqU2I4m+A+N8DFE+PVbYz7P5XY+WnsKKMFp/RSoSoCUEJ7vkNGb/bjo5DhivTkwHw0uKk5wG1f32/b1ZiZBVD4pPHYVxCShqSVqT17GEagcDw7yCS79qiWB/WxpcLUkr1BurNJOcz6VRMuWoyVbbSh6RAGLJae4Ey6tgF9nSmcIrRoT0cck1WRFiVYXUxYzmZwsBNSEb3v2b2gJLJBMEzpDxnSvgvKFbROt3Nca6rEKVGeUpwHmdnPo4P5koAOMoCGia7KA1mbKtKVM8zjyImfK+hTZy3Uy8zGJELmezMFKnkDR7MK8xJJ2xJ9fIrTU1ia6Ksg8Q+SNo2drr+PsnEGU3R12zXY5Vm+B0ssEGybljPRTX1CC6thCdaVB5oJoTOkiZxqdjf1okow9Dmw0keTrMqA3WFjO3JDRaMEDUijqx9G/SIfu2w2G1OQ6SodnW2oE0ORtGZjZPjunRFOzHz5eptRWGS9MQR3+/AH5m4uY6J+3fvvWmxpPaYkt4gxT9NZOURuxKhY9B/gRQRl8qJtq4bmD/4CUVXxcykdnUfyeZeZgpNsaX5h1Ryw9sau3dbi5Tw9hQGz2EKjdkehJQ755aULshldeW2yVHUwmTLNel1sL2rQZ0TL2NBqTMhgQduyLOmDZEJF9kzJ7zw4vlQazMsFE9zLmW22pr3y4XakGJuRx2s1praMpdUwNJMMF7KRYDgxDD2LAgkfU3uzKv90xu8XtFAkq/hBXJm+nYizpDC1jRtuwWSEA0Gh7u4eEj/8aYZnxC+bQYw+jm58GGxM3PdqL1Q+mZi1yeck8vQ24StY2Ipyd+nNdMT3Ka+X2jsV3HmWXpoA5vveV9nmzOJ+FNbF5DRQMDKIyZK5w5QzyU/1Sbrwcm/k1qAImnhCTfEwOnGSyjkJfIiI82lV2jo4LW/ZZjVAirsOmBLMqRnD7wx/tn0BHtdsQqytIYztA1A7dbY8kkObKQe/u2nRlauCidLX+qRF329jcCTwz97X9liwEepVDAoHSfBL9AkefGCD6HHdrtksCkJKQabHZcrv3U1XRrd0QJ7v3+pOBNo9oFuWwrG4ISL372CM/t0vZ3B/6Z9tdlktv8Nx6nanwKZRrfvR9C0cRleuTt/uOn456/lWLPCs8PwqXA8z+O6NoZN0jwfkarLzo6udq71rV3Y7eQGbeecKYFzmo6wX/eha//qV67+/yyEGftTr9NJUgm0WMLezcucnP/kJDE2O9gbUvXIdCvowG/R6u2MPHXGB6UP/dvZTMRfKGqvt72yyQDSQ+fP/J8KnOAyghw8QKqwTvY2S6czf/wk+adN7HcajvrrtQlo4uc8k9ZxSkaOTiwgppc4An89t86OydDGNxgUxO+dBLbvXdk3Vk7xaOceTquATBU76ZjKCy4ckY7H0H21/dP2j1F1Vc9W3ed0bfi9OqhXvSeZOOjhDrgECFcfpyor0uEp1LA183HaBLp2rddBPXt40KySCMSCOHfbTXOG9yGJGNn+HSWYxHBrWkrdIQT5B/d69jJLLABS/JDlCOAp/PQZ5NCnTgj0FjDQRxpVvjFc+pIzYeehw6mOkP8ZLXGuDuppbEmiFEITGDdNH1lRufId4k4GIkzxzm6Krhg1pp9CjeCFPfnY/2r//+N6jJ5/efy5iiJgWJC6JQDPeldYDCgXd9K+PUnSR0oiniLIlNcvqmDz/xslbjEBhyE2Xw4KJFpkCvicWGvbVdwECNaKSY1TlVTOEqLAqVQ9mtyYPEU/0YY5S5KM+35yEFh4FJOPNkvyjnna+tMVM8zVHVwu84HzfFzt8GXE78F913sMT3orxLWku1ghy6Ucu5RaWhS+1oJbHMN1gxJfEKuVGlUu4DmgZDkyqwe1omfyGGFr2APNW82xIkFplZPJRxa2GWa+XThwUN+qZuslihd8KSCDPAc7h+s5jyYIWtcIs2N5/++z2B7qOrcbHmaFY2miNSbyGewgfvzbdxNE4KY7p2RKXLMzVrL49ykNrJWPf0k+1L2Jjf1Lc5w0j7rO5Fw1Kw5vLMxCsDsjN3LGwC20ku0sHIfslbJycddJ7aXlc5VMQu+Ba1Dy6dC4QVCGonpypqH9k7/v/sffmvY4qW77g//0pskqtvueIU4fZ4KoutZgHgw0GbEOpdMUMZjIzdqu+ewf23pl7Z+a551a/6lY96Vl7MBBErFixht+K8Q+0l9f/8tzL6I1NzznAH83Gd1n9bLHaDwj7D1j1Wfl/Qs97B3pUOU8F+bevZP37c57RHz58KTv0Bf00UvIpWv4bOf5hih+yfR2JZvuBvc6o/uWTTP3XC8H/BK3+fl6DBewYiLZ++fWP4Ec/50OYvbnjX8LsvW4w/OW5V82bv34LXPz+y9oW76PyZexPgIw/Oy7j26jhz9HBN35+thd/f1fRb3+jW+k/0zv0aSOmdbkHlwFruaq7f187Fd/5+L//8pfKz+v1EMS//PqTTfhT4E/6f6qAif266d1TMgBt63y7Z1Dz6QyT1a29HlqAGmZ47/L+8kPFvu8f+zms+hJmH3FC5kcvLfoj5Qqzf//mmT9l/EOyr5T9XOl+PO/hhzmF3/WTgUx//fJHTz4cHfoB8jwxDTAAn2u5gu3jq5J/jkE+VvIPgMcv39gGnMnX3J/Y5f/6dv3dMNLPu74/bYLw6UgVGeTx7VzBn6rt3z+c90r5JmY/72T/3iv/jLKfDQf+6/fDgf/392Pb3zaByOv+NVD2t/aACLPvzuX9h++6fv7h+6lsP3RKfcr2ty8f9eo//sbxJN8f5MlXv9zedr5Y/69o8OMUv/9l1v7/MGtfp0f+QUz65dVEf5jmDcO/N+DHs4P+xBR+RS6vEv7AEv6Q6n/cEH4bW3jL8xvQ+u7BH5jBZ4gHfeLM/wSm8Os+NF8j9P8mlvBHwv7rDeFPNuF5lfg/bgw/kP+fsIX/2xPs/et/1eeV3YT/Tv+O/vOXdR/Rf7LCdbPCL0+jA/hYfbHWnvcv+lgO+WqCAER+Pvvyy5mxdCDPfOen/wffNbdf/+uJe0kmJwuW9de1uL+yG+K546AkPgJTYMCHVVIvZRgRdsGFC/4zl23K1Nvnf1bewglOswnG8Am+3qN5gaGZrx9T4ZhZEViTAb/izJgCy5o6yzCKxK15OfKcp6bG0i7Lp97gndEprAuOYdDauxwTt9pmYXVMQvl4B7kdPeyEXLCl9DCxv2Aq6pXbOZIVUE72TB/Jp3uQMhwvRWUkbq/uZY8EUjl6M8Nz5+e9MhS3jxDQ85amcc9LFZy3mGcy4tu9Kjov/ds9iavK0f9Ki8mw8/Asy8dAvugzL4XDyscFXF+wfeOd9x3DFMZnWo9liB8fDNOrwVnsvNN2CHCvZBhk90yH7xH3ckTDmTlwtznn55QxY05NQdW49bvP7V7fe8Y0mYYZv7se3tO+X1ufr0fru/T56zlFs4ypwqbDZAyjAnIYzgTc502WjTlhvU4ZwdkzgPumlz/z8AuBPQCJUBiWpZUKJGBb0yw2oH1AWinNG5CB1KzflVx5fh/As5yxG1AgyCd+le3nDGua2f09L+bcABrmlcYP+dxYhn97zxRbxWR0wEPNBPTxD5dDXuWzjCDC+1RzchckFASQVsDe67imZXiXI5T2La3AgLTFM39mUBhThJ/l40eWk0WWrZWMcQQGlMWZzB405VovGeQb7tdynjSkK41y+izvVb+Ucdw9Y32mExSv6YzAJcian/DkLXi+KKBJV96kK18KAbyGAB6Au4LAhsvatiAhJ7DcnWE5uBcZc4BBu2VMqr7RI8BWijz5xuJCxswqY162LMiIlda2MveYkh5bJVVZFun3gH8cuIcAugCdAh+t5eSC+MwLAe0LrhUTlM+Bpr9s27D4XDfWkYFuixK/pkEE+ZgiLId8eAfU+Y/fETTzDGh/tjegIfVYplZZeAZ8MJ0njxVGFfkXfzgz4JSXfKTgihH8XAHvRRq/0l7I5ptMNeAqZbAmX9vzxT/AC6RZ6/oqh2Hv7zrk58gqQyKgWwA8BbwAvDGVlyy9aJNM07ubCc2G1pMv/ErL0UTYJ48KaX6r27NcVgLlOoJszWu5Kvsmh+1ubUVmD/i+ylm6f8lttOPf+Q6uf+STu2cZIE+FAOoqcDyQGUAjoOd0V8wwZQuBB+8AXgoZJ6xyVLzxrGRZ4Slz/Pqdqc38KZPf+JNzVbPWjTGjjzxVtJcszCnLMRrgL/O6Ft7yZV8yY618YhXQLittMpA3FmSRchjIE/AY1BvQ54BSmN1KtwIqzEvgmcWIn/muiICPzLu8sBajgHYANDspi7zLiK496wBsAGe+bACot/D311tiPrTPt3on/w3qfWdEhcmeugPqLj9lbLUVwIZwjsCCPNS3NleBXKqAR4AXirHyi4MBYeb2pfum+qTReOkz811Zq6wyz3TAdu0Y7WU/X3qPvWzOXn7KoSDIQMaFl81zM0DTqr8PxXQBH97sS7GmUeTVFvBPI7ryTmSTO8NLd0VRmNM321J8tW0vG5OCespKzjmf5PxpY0zTTZmlz7hv74A6FatNYQTlzqxFvdUj5YC/aN5ttvW0hYCPt2cdgDwIqy6ZdrYAPyKEuaJ84sfTHoB0T9vEmNenrWXFlx5+81Hcy7ewL5stAL6bKQNkhytWO6/wrzqJQH/1lVbAM7V9s0VPXilMs6bPuc++ANTdWdtIesonDuzdRXzxnmMA74C6s5z+tPEMwvLM2t4Zy3Aph77siPyUvfe0x7e0qx82+z+hX2VX+pl01aGBdTnA46fsvNtY5Wc2VgS6oP6RjV1tHffVxmYvG/us+1o3M+XWtv676r/S9/+mTYCcSe916lf6gVyiT/ljin6Vq5csPWlSDgBCAHwJfA6oN/fyu2s7guvj6otScI8D5pD7zibqL1uArPX/aEMzPgdyZxbAZgjcm1/QQb3aV/r0zXYUqw0A9X76BH715TyQizffzj/rsPLtvrYpsB/pjSXefIZmAh1I6dXugGegXma6tv3uk5ysbc981/bXT3zSgWwAXrkpjwA/AzBa6IRPO/GU0e/0S2FE9k23WvD8hd1etmjVM+2VZ/+GYSKAiQAuWvHPExf1H/ipfONn8kf8/GSb/xc/V34WTyyZKiaQYYDzAB++Yc30ZbvY7A0HgsKedn/lf87wTx0WnjbefPJ15T2w7292c2BU7InTn37m673NT+5B3+45gnAEWMa00dXevJcLrslP1x/radrE9/UEdKgrHcIr//FjmW/32p/cq35yL/+eNsG0h4+0gGtgEwphA7C+ubbhy5boILjs322c+jdtnPvf1satPnqtM8Aa+xcu/qG9j9/a+3BWf2jbg/+Te7H6gaf6s73N06oT39rb9D5df2pv0/1Je2crHewr/8PHMt/u7X5yT/rJPe572lYM/5EWcK2s7b36s7f2Zn7wh8z1e74KWj0LLHuhQbqv7ZeD4GWNr8Snv//WrjnzvK9Ia0y6+g/2GUsxa73f/Iv+FgOu9mFgYwCjgG0KAJ+APxK/2iAlTVcZWd9X3t5fMd2z/UDWT2wKbMuTnwCLimt5X2OxJ/0r/mQ+0pyyD1C3V5zAhvNIsLMgv+JKHRTJaa+YUVn1J2VXWc76FduxbzGN9KzPK8ZfcahwfOLa4ze7tcYawrNtgb0JX7HJaqeedvID7554U+A/9kOAd79hxw/85F78BDRFAH8CWVtt6EuWX7E6qOtxfsnZN965KfvSD8m8ZCzQJVnCPvQDvOM84Ate7QTiX0SwAaP1pzw8Ywph9R3M8S7wqw1/y++tLQCeXGMRpgjAjdVWiEDu5Seme2LKRQY0vNrBJuW1L2SlWTO55ClnIK/a/daXcEjf7gN8CPQSxAZHgJMFiWd0beUHm77qdyhedf9o38C7wfPd1/3N+/21XYDNydinrLk688I9IM0R0Ka8yYj3gTa+fvIT0Ea61Qfa3u7/hDbzQmcskPhnTO8IHGgH7tlXAtrs1RaAnnedfvahNO/3VzlRQiAnK3Z9ywfw8GX/nr7sSV+mvmRYJIBOE6tOr/0Z33A6wHHPOB3YvjXmupDtGv9IuPLSC0FI1zK4WX36Q+Y8gFvum/6BOMICeQA38J6v8rRRIgqeaU8duLpvePpdd1cf+t6uy5PWV33Tr/1Iibz2G733pX3razm+taGBgDYEes98tMeCCIX2e18U817/NTaR3uL+V90R4VNfHcCwyz59y2P1WW80su80grb+GY0h/lMa5Xca2Z/TSP2Mxhd2EX6WHv+Y3nyTs499iU8by+jA9q167Qbf+tTWekRfdf1jf+P6DkjnvuoMylyx/Bp7piH21ZYA2QcQ/r7aZnZZ6wnSsn3GrH5xniQmfdm9rzEu+5aGE5i3WAf+KoMhqGP62b688OEaC4lPvr76BZ8x7zecB+ymoIzMG80K/4x9nzYvY5/xxvrus5/oZfeQp60GfANt94zTf1be17haemFn/Vkm0A321R/iPXE2UzxxpvgWd6bsy9+K63MGeT4TXv7NXHVg9ZPY2icLbDz38iECYz/rDPzlPK+6seJl+akz+dMe7p+8fPPjz74HBCg0iI1AWRzAQOyzTYv3stRXH97a5/GSkVc7C/KVEZrgzc+u/RXAfqy+qDeeev6OowHm5aCGBRrJAqilIWsmqS6yqc6x30YKGHiCwYeCP33m1xjEM8HqI1dLwPDPRwzgK2Os6Wnu6/vz98+/ZfW8ZoSfPKef+X8o76efb8/5zzTCH8Y7mA/0fsuf+e76Q3nMt/SCDJxRr/Pz53TPAdt1PUC4Dgud/b7Sm2h8bvz6WgH13VPt6zrkHx6vQ0lvw3bfVk99HAOybOZo/5U9MEd+HWR9jpSh2G8o8huK/obiv6HE8wu4xN5W3W5/++nP6yHy209//j99iP7205/XQ+K3L9hvX/DfvpC/fdk8v4BLAjz7989rGeO6H7uYe2fpLx8nQHzXDO+LSr8YXVPlffz72zb/P6T7lx9z0D5vTPRDG74NH//Ysr+8dmr6fELK21Ky54np/tAEv3we1/v+BLP769yiOp6/OHk90K9t8cDrbwuMPu8usMpQ/hzlB//+zy/fkoFrCPr1ld2/5evw+PoszPyOa6KYGX7JvxX8gwC/NvU5xwHT93EVlPd1RPSWl/Evz/y+2/bh+wze96/65dffQ39YT2qKu+4HljRl/Du433S//OU1sPocV30r58vzyT//5bf1y4+E/qhLH6j5dus/Pm9W97Nm/I/X4K3Rxf/0XvSHHShAe71WSY23L30DFDb1yy/rNJMvUTP0X/qsmb+AdkW+VP0XIJ7rzj9T3N3ftlB6LldbN7H4QWz/5W1A22qS4duQ8z89F3t9ASIEMlqXcEVf5qZZZxgHzbpOuF9ngq4D0HHw5bXTK2Mov315btQUL0Pc1YA6H7TY0P/60bw803LD8oFdXzVqHdp+EvCaZrpOu31XqgFU5LMMMxzIYgZJmvn3V6brmrHXjM+323McFPnw8eGn+QIM9/3WK8/bn8j89UeqgS4w3OcZs5/S/N5/m/TQj/06m/w56eFzImABxir+JpUvkfz+5J3XSvvPb76fdptX8fcHoT2Xf/ySdHELZLWOxOeXaOx++5L6eX3y1x2U38+Q7HK/Tsv11KHmudjoy3OXgZ8cXtb04Y80PCfGH/owL0tgRrpfflhWkP7BOxIg5GNqkPv7OtX13+cHyXPSRh3efwcEntYjFplnvd+quHIHeiP/1z96M15ugC/1uvfL0V9P0v6Yz9dlVATylWO/fs54PfBm/LjPePr7yszvKfrK4D8g6u2tv0kN8juCoH9S+lq5t6k0v6Sf8n+/+5nr6yYYef3cfv27XJ625Je/wcN13tsvPxID/gJC0W/LMj5qwnOq/FP0V8v0l48Tv1fx/AXDAKO3wLOCLDbPfwAufJDGn21T/i3P0L8Bdf1Jtii1OutXtq/cMeC0/9L789A0Q/bpnLU1Pb62N7rSAl54kYH8Z8joh/LPKvdj3T4eI/j+BrnSgfytV35HKPJPyFk3ifuRGnKlBqefdQSAbP27WXmybhb7E1I2a0ryxRKA3N7+fkfKn1ACNOhHOoiV188/IEv6pxl/TwtJAi48/7wa8qe0bH+oAbldhWC7PsVfxeHfv4XS3+9q/OVpgIHp/WGiazDmZfTVUSrAqq0Hnq6Hb+lAtvtfVgnvf/syAi02ys8bpP4R/vsGB350aHn93Fxh9S8fwc57uX+AFb+eGb36pjWLp4nphv7rApLl97zOh78+3fYv371V5tV3i0lf34GN/u4s0rWu68zF55cPh2P+9j5d8isbnnNB/yYwBKW+IcLvfU21rkV7FgFg4udVJv9QTQBBAh9SfDh8eAFkF/Ffn5Nt3xcqT7+vW3n9+pUwcGNoPl3ewPPmu80W/+Mzbls5+S+fBOSX707c+TlkfJ5MdP+AGH/9Y0D4s72Kn1lpK7TjgeHuV2F7orSyCYL7b89Nyqz2k6g9nzz3wPsjofs8D/ZNzP5MuJ/Z/v5sitdmHL99+fHer5/DgNfioXpdZP7Tov9ARt82fgSYb3ieB7ae1PXXJ7z96+q9+l/eav15omz1Y1yyikNcNd3999cG85/euA3d97mDVH8Ft3/5lK4Zhw9zh38mvk9K3wQYpH5tYwYK/re1COhL/u+fkT5I8nUSPYDZzLhuPDzk4Yfpnfu4+WLkcRh/sW7roTQAV6MIuoDf1RQY72ekAQz+Or0PBAPP7eq+5dA/Z4yCGGB47o36MV43FIET/uocNWvdqOsf0X/853987ir/PEAIBhj59r6HvFOU0nFsRIZhL0dHNU8lQ5yZ5r1fgvHefk1nMa3DOkOTYQvpEQxVQUH3KMeoYCDVqsQ0b8Ao8EsTw3Lx4+jEurfAeqDl5iF2llIx/KMmJ3JzPd+A+AR0uKHq6yCUrOHLYm+iHW8YEx4nUe850MkW5aPBOcyQlPzcQZf0JKNavZNzXySOFOrMOyKjZNXOL9s8JpHwXic5pSRFH7InhVs0hBsFd1eI2UH1la1+WE5n07nWTm7ivC4KtVBYmcUgoXqCuIG53M4uu7G217K37POxEodenXHH2m2Ke3nVPZaY8Jbbzp22b0S87zEbmVkVqqncQE3pnuVHuTlncIbYETcjKcngpF7YFyU+QtagXBQ1l90inANWCLKNtC1FPUwfxW2/h5hOFQq6FQpu0HONm/tJ3luNGC/CWcwIE9HR2+3QCDDJg/BN3Gddfsg2utjoLacsSSogGaFvZroI3K4QPOoqE43Ftl62n1j47tqlhhtj9uBOWHLPzZ1NJAdrn/Kyquhdj+cHJL7bt04QLfqYqHW+yQPohvYwz+onoqC8w7hMStNmdObDqJvtQwcuesRAD3PdbjHRmlqT8tFTKWcTHu1DKfXN7XmDZOWEITYhlk6ZtY12k9qcSpLoRGnuSKHhqdvcu2pn58e7HGzac2dxt/pM7nXRr0/BeTx2oWi0mBhslnlfioE91Fp32kBLAl9apQu2rdkzq5wqB4YH8jhLDBcx1q1kJIcxMuSQFVLGGm13Tk0mtJBU6tF6G5YJ7VNGQtaQIl9OUTGd4J06ucZdIbWoDaAeiFoxRcIDRhKJP04wHUAlnLO0a2y1LSYPO3g3UTA8TqEElzU9ww+ZHLd5R4nypq38w20+7p2wIo89BYnaPi+CgCQ7aqOnV0Mb6ht9IE7QlafzR/HQo+lKpgtysWS2oCT2CO+6La3ZEbuZ41x2WKTEG/16vrsBU5XqUYGlDWJp5qE3LIN1tT1PiPzyMExnkDZH3KU814bFjfbs+XTZlFMw+OLs9jTKwzfU2UDFNO8gw6BiCtR+m19vQCD6BYYf4ybzrOucZPMt1+urZ+OKaeVRyQF/KWhJvkmcEpqlc3SZyZ0unMhoOWt3gdiVujNZhoZd5Qp3z2dMSE7X4zRoZhmppOomZ1+azuY+SCwiQ85H9TLcChsOjonrlqeJ33gXd9JuBrsRaYtmlH3swHdx2KPVDtWXLGlYjRROg1knTXQ329j0DtoGe1Abcc89qEEKceYyU+fzbdKJ0wGBbq18xCD/5PEqH5xKktvonaGn+9spGArq3HBxaOYkz237QAyrY1PdKtO9yvdB148EHA+irJSCKfcScJHJnc9aiWIwOILxDlGp9IAk6MZZDp43nzxzf7QclplwrdewjUx2OlwdNhsbTWDcY094qc2yfLXny1Ztu2ER6ocdLLcupHcmJAF8Z5XBbqTzuHssuxioxB0905JOAJ70tg9tip2Xb1q/yCbdjfd9NObQzaztTW0UUjQftUP7IItE1e4BWY0R2xX8NsIzWUFPunS+3fYMLk9FUgfbarInPjJxIAG8Fs0BPzgsQewXonk0bUTaWsbdsm6m4oNML3pES4uxD7h6g5z588Q5kEUJqX49+QdZPE1G9xi7xyDPSbNXJa3MGP3ktQH8EBUrOkY3IhxF43TjaFqJ8SR9RBh5kmVIEugCJ4wWqOflVLbS0cK9M9lv8AYKjZ0U+Yh3vwjjfSDQwINAzdn2iMKkyu9L5ZBb3pXdjsokwyUXoaLzMIdZZtNd9jg9cljVtweC0ZYl3lNLQN1yAeck7ArVN3OcusskJ8lYQKTA7+7RdkisVEFHYebMOj/fW37JDibRM5kJU0dOCKIbS9OjpKUKDicKYnOQWwfyWXeP4+AHp4zsxxyD5M7f8/BlOR0c/rGXlh1yuNOOf57pYHu+hrf8JDmbGmp2TjHddvYhnXs3xHxVhkmiSaYOzuDizo7bqnU6r9hC3FY7VcIsSsNjKdD2mAyGpMqLGLQJUpUiteUN5L7PjA1Ww3F+ueq2VR5v05aqOxJ2cvyAPYJUys7DvcybPoZxlhPmksYOvTQYpS9TMJLHff4+CvGv//qPv/0j9ido4EYofxcakJ+DdWwhHwOMEvAtCSnnaMQCk3whASqIlqIcdNqrDeVAQYZWxRuKevhpdNRNATFobTPjjStv9m5mUTeyjITwBNuPA+lCD9sIcae5Uhv3Rlbe9dxDl6quTim8v3b7SXM9oqtOCvJox4d4rgfTNmlt780XCiEreiwOaXuxZohwTjG+1XVSZsUhIIKT4BXkdfIC/EYgS6ZDI+yc4DgWfMRWj2fdjDk87jkvQjNUG9mivZUzzO0tQXpIfFo5OnFV98T1dttwTj+WlOT1Ftp7jQezkFrpfE4geO7lEr0PNmmu3Hv5Os/aoXfYixykBzstaSEmjjllOww/CWYbpdtE3I3uhOb+aZPnvNjvl5vJ7j2aO4TAr1hh0+as5N89MQT+3OnPk8P5oe+jrrEi8ezYif3FhXfoXkJYTJd8gsh27V6+hDuiPZSzuhdmw7sztHO90QKRKlNbbExU6tMA31iecNT3Lr3Eegst02Mr70h+fzrdO0nmoaYSiu1h6xrqjT5dKG0MlHuedNkuK+k28AsXNdTAtElBiuu5gE8wuxM2BoGR55vGAgt07hbVzHduOaZ4rzZ7TUoUnS8lm1m8RD/bc55GV+OoHi0tLkkMGJI0qEX8zJtudBWDqxvPlzzID7e7tJcGzzqKOjRTyHXmwiBSq9yXNjlfS65eC2Wekgez61PvEWaPhbFqpSv93KvZO1uKi33nxkK0fOzI80fhUanSwDjqTus74VxmltlfsZp4QMmpdy+5qk0KfS7D9O7Su7nsZABI2SN23kFmiNbjBTPltNqwrOUpVmq30u6gCLRg51iniI50o8i9U53DY+2xF+ZQTwVqad68QQuVE80ADaw7wReUMvLi9eZuPFF5PLo7eXb4NGVSdx31yxkVYXeVw3gmA8nmXTR9QZjqwzoJa9Esxk8rDy+DIkgWmbYSxKevyYaCdtOZhpjkbBTjpCfn6+YBAbwT0puR1uDa2IawcqWL0TozLHRIHlfYTMqOTA83HKPhEW+OAGbSA+RKDZPccShLqIACuDqFl2QIt/1EXoE/3JZwZCwPaLYhHX7wsArjly2Z0CoMw22xjSdg/pYI6lTanl19G5P8xG6DQB/YjkhuhaT2paXgd50ri8rpD1KKhvtiSHSggB3yODpe180Hzbh0R4VwdYZruZaucCAkfAAsq0EpS0yXFyjB1HQjhBCxtR1qGHAhMcZRExi9KCyMMSv+VkUWVqSIQ/Fpblzx1lU1KBY3AzdacH2uzmqEKe3sJw9TPlm+9UROV2qZ6ZTuKbh+kNdIQOUKuGgF1TTkViee7vKKKiwBOsCVGiXp6SYT1dG/sRhl+XurQgZavFVUwMa6fz4KXXQ0qDRjIPSkAlnQ4vhg72oAcwDovxE5dM2viDLeRQxg5JPBNTs7pLK6P1DMxgEmZSJyGEaKnD3zUKYg5eF6q8QTSkdcF50m9p7fz/0YH02/PpsNeYKVYbjW4XnMdSgYMzdBLpedvy98rtVgU+Qp8toywPDh+zq53k9wtofsbdEYyhnP7zsEafvLJSlPXdgA/bXkdA9FE1xFRg5xzNhZSGZxWngiaoZOsTqErNtDGG0Im8dodhkHCuTqaN1d5M6011wYh/Ms5DWe1jXs17vDtVa7YI/pPGxdNERcOEi4bGDIJQVGqGvnyt2ul1pQHNCej2DLOnvNoPVgZzicTJwy13CX/ByHXUJv+3P6uFaRKkXQ1aEirumU/ZUR7gZSYbAQswDLHhCLRYSTiqlYqhL0QyCssI5unUmatHi1ixgldheF5MdTO0OsNdSPHOM4xrbsgpNMmL2aniVacHGDoN1Jvm0uggQ8HMFQfFfyPQ7Dvcjl1n3ca35IyuGDPhpIbE0LnHMP+pRpEvw4dza+TSxLdy/oogFsW+2uDYRD8OZyPMr4oY3220MVLxVaXNqW0BCQxC6heyXc1BA1jjHyoKcV718YWYft6BgP/GYTzw1E9nbY3d0hHS5HX53SQ2ZOWLrNa9OaeW7Ykg1hIzHaW8J+uLehm5HTGaL52L+wsWWfBPrh5vowiRgxL1y35+kd0iTq5USPFdTaXG5nLilmVw4nbs3FM2Z5lyqBFVCSqtENTN36W9eYFQn0wzkwG5JlN94cZpqsGwpN1GVaH9tLgqVtmEqH25FQgkWKHRK9D2nBYhGI9DAk3VteIYnUlUXD3U2ghKDNttqDQglM1ZJtKPIjiuswcmxR4lLPbS/b3EW7dvZ0iCdrPLTTiapQ/G4KdPeY/F3bTlgLOdMBD/B70zfQTiLUBINrB5vmISHzBXUx4g67wpDtZc/1IZhCzNaC4URk+ROLxHXDY0Nry574WGCnVA0Vyg+lSNeUQyqasw/dB19rWwCnY224qURD2pSHD3EHb1pyMPtQ0mcPWvrLPAjqDIAuUR7lM109nJuWs/OJEDIhwIsLdFC6oTjJj2jXkcRN5aN4oVvV3e6KuWTdwAhvxFJgeQ4iwXacK+3h6Hcke5RcRhk6ShTIsY769sr6pHlKZR5JZE8S9xYf8dKW0tTSal3jHHr7ee7IsjkGCG5rah1gMm2KTi5yar7cb70eCcGAJ8nE5vpdI+6IzCW9wO12sQdppMWEQjJhh4126jH8jAjg4QRtN1gCVCbFuFPQwVvIsKsbn0mJ1wF3MydtK513x4F5jLCt0bIEpxsv9Y/ILMACWapZ6owojPA9IqfuxlEv7O5ubqx2No7Q9QoCGi9ScL7NdRJVrh4Gn7PicMfj27kLgIX2lmlpEDuFbB+Ol5TQ9fHkRBjnlcwejxtsdB1iz+zb2eRKee85acwuBYSSZ3ZK4gy9jDJ9bsIMtNMUhHV9Zs/LYI2B3exjHFGEma40CttvbeiwOaYD8MwVznWi7eOFSOETbenayYYztloOneETdV3G8QNDeeYg10BcA/dCtg3XV0Tq0Ho+goiQodH7vp00lEpu6fVRW4rP00cyxMqNd0YX1rBoR7Z9e4Lh2YXYjkO3+9JAiWgfPXE6QOn4n6D0yvz7ULpKvKH001DcRRWykvNQ4cHHX7JjKa/qNpGUoAq3uQ9XpVKGEBdsgSVq+HRiTprHJ3HB9Vl0e0yo61lqMZDy8XFljNbfbUM+ZAsKL6/yLCOaiV4WH53vqEiZAzO6u1MjZ1lzE7F82p/UePJKSSi1uuL5h+6il7O5nGYU1cVKbqsNVXHiAS/PFL1zEBQERju110wEWy4nwr6qh73OwtFW9jtZLoaxLGrrYnGgtEK5XC87Z8+FSmRiDMPJfKQpHSQc/b418g63Jem8beTabDxsYLh5Oepu3ewnmbAYYB3ICmMm/+gdETSlmc2tTJkqh8W4EUKjwDhqaxGX5iHvN5s0BKFLo0JJe54fy0knbNff8rQyOFg4klw+yerWtK+VztIID+98trk+ZIeSfId92FlBS3skxBsN6JKlo6ma91prnatOVev7PcN4ZRJuA3hRvs1Deu4rhzYzM+uRW8lHHO5ultrpN/lF0wmTkm74Uc9SrTWb0ORF+qSW0czm/c19iOlBgREcZ/2dWBT3nIiXACFEz+QOwpZAGSolxXiH3dPzdd4wUn9vSgbLTY44p7hYWK2zc1Ln7OIys4FFwmCDFK1cAKxL1acE1/TpTf6gkLzbN6ITDlqGaedUbOVeuo9q4hvHjWe214HMgflnJ8NjiuXsDWp0VrLRyxWeskZuQ2m+cbo6W1TeOfacOORt3+pQxik7PVMvG2k2a2miWvdYutwZE25CxCYHfC8QKpU5+Y5f1DsC4oFi3AQw0FXMRo/VTOxIfaSH647xLuRpf7sxsaTs3ZOHan2eghiasDSEHWpG15rNYAmsK9Wnpryc+cfjSg2qz58Xqpi7jCYXS4zZjrQcJPOk3j6nckOlWLYj5vS6EeSa8e0RoMCtJNQT7UnCpWE2yZLJrS73J+DtSg6GBe7ZV7ljxFUl5flTX6WeOVLG7lr2Or/1VbbEZpJiSmqvE+TBxwtBwkhCuwlGUpkxUptHMnqNBPf7bQWrV5s3yAz2p7tJSHIJbwUYWGkluUZIGi0GnBj3hmzsJYDwmFBhCSY7eEqoPXS6LAqMTuQpHjWSggljFBIA6rOE7CAcHjsIhlE1XrStD3sCbDckdqm4MdzqMPkoZU+JqNJyo+hCWCWCw8gy7mLrUA+CjFJSIMjjxmOtEQXYhLmb+GFTdsJVm6lcZUoCpcrilEnSnrTExHZzPK7kCd+cfB4KTWRLtw/xypW5dqyZVjB7Q6G2V+/C52eBEIY4f6R2eVPgZdvZj8adFl+CGIaHYAKivWmzoUeSGgThQW/4jU21TgLX06OMLlEqqjwiyxOD1zB7gh7bw3LX/MZY5Pt4HHKBE7SAOUjLLthd+R28u0OsvJutbbwpnYiUbK2/sCqSC7XriAM8Vt5hj8nxbox9PRSNcjamM3PabfLrg9k+dg0XCBk1S9054ZtKHN0t1jGXncrDsCoYUO/gszdiVwpuiPMBx2kpwKk4yy1ZKK5F0Fr7ROI9wNgrW1TaLYzqAw6hcXaXxxAKlHqzo1t7qK5kiWMEci6jjuBOGM1QFu9e8G2jtyLnNQoBytqUJEHNxBGvBK1EPBidz7o1Q0uYwLkYz3haZvd5h6rnDmYiM3f2PWkRx9h+sCEChKyhb2RaXoagcnyvfIQlP84tnkC7ocZ1yoKCyNogzIZnax6N/SPQQGcb7FggIQq8Ew1cc3jyzPlb2n9ss2rAFZgepiNcPY4b4UDBYUt5GnnpbkQAx+T1Rl6PvO9Um+M81Jh5CBGMDesb1TUTfNze6gV68GHatDvq4gjRuc2jQ+mJmzu2EOTIcKVNjl48LaI0FTIVjtrF2Vx2sORpiYHBkG7xNG8yw+zwyXBI4KwssUW75FVtJDkNZSbrOMrlFFLx42ZNLDtRh2SzZ4yTEXjT3RhrjmsVIaQjg7EXehyohDtiSYCesUt5nUbDZS/P0EE6ojsWNCCt19tFlWe60I0LsYh369iYB66373meh50S1hAci34juvx0xKKY3XbOrWc8gZmcoWjsqpJrinePt4wrysA7KsVFP/rDzj4M4yV60Pe7T7cXLcD4Zladhd3eYZTxqvkYHMIrkuzz5TKlLLfEe08voNi+Rtz1ge8A1LEG3fF2RyOoam9BLhs9CBid0HTkkKAcR9KM3YKGnXybFGQVOmJt4hCHYLxHaS7bimamQZ/KB7tjIbqkryQLb/djKR3yGGPtWdFvUgqZQNS32APT0z0/g0jPRQtaffjeTndlKpJRbcrZdus0EPSIHexhOnWb+x56gLYs6QmSbd1ZWbgSKeLGia1U/EaUzv4V7/a7QnQ019UEdl8go1Iu1Qbdn8t6OODwtaCEc0GITDqMrdpczu7N3aV1Rt8vyyk+54tKPvg8mgb6pNvOOcTHfoCc6xGFI7S5ilZ/sA3+PGxj2Y1NYE61MqluAlHbRgNpxOU647CNjwpu7UrBjHwfJ6ArzhwjM02PDb5BTJ9jrkrUneTF1xj5LhnIno+IutGOVmgfCytGU31n8Fx2X0pnV9MwhFXFnRgusCtWqjFOPmXmdxCTDrW1UFY73AqJLMhpFhm40LdH3zcqDoag4y4NTnfOgDsOydj8SGZULdNTADxFJThEkN9R4GtjEFaovnpUe2L3aKqaiHS16bGz4W7JOS9lhX/E23qPtSZj65ifLbe1G/UcPA5BupSnkm9pNfRRxk/dOIJHHLtv4rw83cazlYT3LX8uWyO2D2SPieWVADE2yiunc9T3SbutmR1uCh5unfqEQGClcmErvpj1xXMc4INhHa7h0e93mn854Y/9zoi2EptUslDf7Q7DYKku5yXAbGhhxgvOWdf43ihe5AiEq+S7Mttp0F1HbMaLq44yipabksyYSglqzzzmn8LF66fBLfmbWSrRtw5wgKyJP0HWQyr/Xciab17Imj+99X9vFX8YsSAaMHxj+E90PfQPDAuIpBMXEYNAeOVv/H4RFsZWkgf12I/zI+61xqhPj6Q/nPGLiz4sG79H5GQdy3pJgE2kb0Qi8g+OgWEaDUfqVp8LrrxuQWiCygfrSN1Fcrq39aXdLEToKGzhNlKZwLu2wcqA8Jvq0vbu0ES5c1PcSSdK5eIP5wuKoA6Pa/0eaYadpUSa6+84hcTJtHCsxUZo+6xcNce/7ZSTks5Y38+Lk9V5mNEt5eRIie3RB0N4VSR6SnJyj6Lng5imuRyswurzZYOMeZ+BGFLQ7Xi3j4wDB8XQYF6jEc9uE3rDsvPN9Dx5fmRXBRoPmc8zJ47QlU6XbIpjI7/U5Uk7LYyWeiRnhCNDn8iRi7iDiY47JPJG3g3DtO5Hj8PyBrhfPcwPG2nkDlB1VJer5GZFltJFeEPnclsoYZD7/T7mNhwFYtGjPpWFeYAzzCwf2TiDFyA6XpShD/ZlDKBaP4suwejqpWzR/iAcOYbyJQ54qGyDGW5B5tW8A/gZ4e9ihfV31sDUDXvURBFgxGPX7nZYY3U798GTIa+Tt0buSbhT9OXUjf38gO8erMLMpONqeej3tsgst1FjdVU6VdxNnnMLc6X2xO30Q7E5ED15rZgKrbG0RPK48AGEhYHvfpiLSbqFw+b5ic2zDbS3orAbk92G9fhxk4fbrXrVTvw5RTlxxqp8d+dRJ6KOFjsq23wfWeMOQMijGZsH08h4UUkdU/VNmc6E0pvmW0gUVnHYKXt2bz5wausnk3LZss/+6phx1lVjyef+6o1o5oLgV7H23l99g+rl2GuRIXRwlXgUfEruzOZhjBHFw6O2SSXkDJEJptGlcblAVMwZ4wADTx5tHXw7wkqSNSaTOBrMJiVFpodGRKg4XeA6uTtb25jZiZtcBs4vNAxjBpkm5IWAk+0V2iZXliqmJoAziLjAikFu4WZ6ALWHHwG04FtATgd7yuMxt7utZ2GI8ahgtNqbgYbd91TqhKPUepJzNraIgW0NWkkuivIoFZ6v9s00DoeMa3c6dNvND1SB3U6fxZtLEGlxrisGKXZNp094Q3LkfYNKhDDq3l0dSi2/cDQyqvcFny75NJiCWROlZwHDyJkX/Di3RFS5hLuuX4KMieE5GFh/Ab60W38bkRkTP4je66Ymm2FRBnXJzqFEcrF5XHr+XsMGE4vhtEhoJbk6pPZWtZdpF3EkZ4yGbggi8dJipbA1NMdB+xnIi80n6iCGkJkAeBgLhXqdvF2vq3q0VVvEPNjyVLD57bSr3QPD8UqfY/kGhu1Dx41UQRMdaA9bC3TXLSvWsLsQZkJ3S0Axu3SZdIsdow0CkdsZYXlP6fxBLo9EriDtVGH8cBLiu7rXDXISo7ZoWYSw4TvasyHdJQt6ursADtv5pLAwdjNPnl9f+GGusXreywezp1vggU5hpW0cPizImox06t5ciPrMajB3HFk0oMKyscSNYMRjV53u+UlflEmDBMLYZNXWJxTIR3oncznCKyfeoBfqyh7bdtqhWF5rNGoIJnUjZr0E3s1RmaZ/cEhtb7c9uq9bzZW56ZYkHENaD1qkxYU5bA5qnAYFfhmFvlYdSIalmWWk+7a46nIYN75Z8Jt247YT7Byl85Q3enC2HSI0Nk4wQoDukJx8Sd62s9i2MEOHrlYwMctK8KOMs8jsQGTDjSXE3RgiPgpG6jRb094hPsI4IRCSa2ynV3jZbW6GoeqMLlw0eshxnYSMGJMUan5oOME18vbRM/uDook2MyVoEnDXwUdpBY67mplNaNEeTAIL8W1z3ik3LL2weXslCD7oShdFi4NxL7G4lYsrFEHSrtmM1kh59d5i73E9HD17N+6UKNl5IOqsZCo7eG4ejCk2s/kDByjWhNbltdyeRYlmv4uSMYf5+iiOdOlBsJLag8tCapHu/UPNj0t1YXCSx7FthDe+bSr6yTp1s38RoIm5a/D+GKX8RBha6pZHK4ZJ2qMk0WkaWgyl7oALiLfg/oHM8JpHLluXLPAZ8y4MG55vqliRfeXD0HlwvI0+H6UO5hlEtLu9YqjkPrklp/0589jhAcKOywWg7o4SVEyf4ILqWWvDVXV1FfaNK5JRA/l3YDRG+0D7SVEs7J1vJ3sXtETfufe7VNy2Wi6h56vlijozGV6QoHbJ+8BHPdBAqoixvLl2anaieyKF894ylg5ASEvTLJij6EPGdiGhL4yXNIScoIM7ESLJL9q96w9Khp9YMlwogYJLAGfu5RbULg96j5lipRWPVJogfA3M0p7aBcNp4ybtg9lIVVcMGgVP/Q5lZK0u9oNfkmY545pdLzxhyiWAsHSNe6iFORfHvqkADSocasZGUmo7Ito1ZT+NIMKxuObA4q4QbF1bs7IpVVReDCzhxJyO2Gmj4AzjuGWrHOZwt1zwYMqvJ7jbVZ17ym7c2ZJicY8Mtj3eEuPqRa7E8Fc5Q52A66ZdOrtUDcM5W8YjddF4U1Dp1vHCijCMzPcwbJqsQ52WDHJNYZxvwlOGnh8RZG0Upp3kZpl7nJJ1s+tvVFmWeTSkQfaw8SDvrDK/p3rm8PnBL6MZO7i1Arx7SDKGklQ7q3Nv0mIa5Wj7Iy4kaguduDtBxxMxwmIvPxiLnLFN7GT7miwIMtKk2j3L09iHFQWx2LJQuyPJJGjICMoVqMXq6UP9giTWiDCcrjz7fck/QadXRfu70Knk8E90ukOf/b4wgulo9zZH8zU7Y5BPUzQl4ZElz6fieF7wK6bkTM0k86iVyg11qMzB5fhK7KxHt9VvUFzH19t98bZk6ejdNUUxiCMvSVHBo9EObUCrxeMKP8Arj9KarydkIqPLTS5HmRKD0wnILyU8NqhDX6E0CB6Lfk9c/iY99qx/AaD3oB6P2F5Pl51skCcnUmqyfsxyzm8VJ4pgEA9CVkoc/Pxm8LbJ7W52RbR+VbSLduNHssvrunVZgklkb7Yy43AYr9m6ucnU3iA3Ci7ubVOd/XuBtbe5JnVcDF0QwhomblvH0HxUm7TSh+XsuA7vdjfTOA/DtjWTG5X49L3PyNEfeXnbxUPblXu6bs0rTkTbK6xejWHjkxjjnSkbxDQVdNqmuxAT4CXGxLuRVpBXYfZhEpFbbrikZ1TVdaC1CtehyFOHoJfwo3nzjBbuOxB99BPpPMb4YV92oW89PHwCvL/5vUF6WNScXQgEYoGUj5vgcWqwq306q2MYOdkiVCN52EXNKd+IR2feMrdFSPvNuZD7oxvknooHmHYQKKX3o2xP9a1hT+woWbWL3OHD2QnVOcMTDjnicYzo26V2mKutu4uNHhcZTjd8N5W+gCqUDqQ1dm82frziFS6zeCrbJ8SLmDPB+jXAhZeY7yM7ltE988gXPTrfY8/Z50ueBc2mvXWHXeW6j4vo3VEu2R7zkURCgp2xa1oN/UF3VBv3pZB8KEEPg3j+trk2IQF8HbTRzop8dgamY9JRIJhtc1GNemZSnzwMvqGYFVuGBsZGl7KQKdphTnFUggjF9w6LQmXLmS2qzR3e3nONOOO+Y0AeE7KGlIUZxFsm9qAMu9oPHLsju3i2PIG0yy2rWjvHuLhIum2qcay4zqs6rc1D0bNPYTpsoBzf+ZzV291o1qoEW7pwcuiTM1jHk0A0B8f05OhclOX+fFgC+RxmiSsdmFibj+GhdicF8/cpA4W4RfqO4xA8RackR5C5MhpuS4uUT6NpxG3sfRaSfh4olnu7pGn7QJF9g6tc9Ziyhi5l8xLnkVq1VjO0R8u/tQBVSc7UQVB+9S89khFoX0t0HpRFuNO1YSd5nrGDdIojivKWyOLxQG1vTVhZVm/ZWD5a1c2IUS5jzeV4PCNAVXXEGcTANgsp2PvIaRAMe5vBfFdCSu2qmL9tpnaPOrfTobK9ybMHDh7nV7RwS0OGMYDB+nF2iyiM2PIeLZzOR9JQuBPBwxsW4vDkAXD7coD9btAMLhmOEIkP7aEyuuNWgnVjO8CQTElJys/MtFwgF8Zwekg22/mWMvDygJKEnKAFHhYQUhgXGEDLw/ZhdBp8m04ifIDpI2zB+AHEGrMbEwb9oFKZvsJNDTXwdCHtxLJhBqYDeJ8UW8pbJ8dQMHWFtYQxYNXYyHADUwFE15ANA9ekwEGCORN6OkIuv+B6eXG7yBEFT/RY1lNNvng8uMErjwzNo9BCOmG0zz2OOzIjRJ3naeBEbzqVDkwt1WxuqmbgpyVDCtx8MGbBhKFidBFxFVTj8bCvN8q1CvP2aKeomwit2nbQTT53EnS8Q0YBhdgDceS9klbgYYKtZ6JYELZVsqJk79R2YrHat2d6Jke658yqhdwrdR29+AGAw85wKrR1knO9P9GzEHiGh7z62rfSndjlgFPorQPWT5MCtEWXkuX33XYgz5hbBsN2QxHKTdGvAA9IVwpu054z+Bo6zEf8ThIcXYUPMgzMFOlxEiX0a3uzYwshHkR35x6teT9eDsh4H2/uGVU5snZoBpJ6k4Dt9q6og0kFl/tRaC00PGT9Cd5WIDpwtPGKTywpH3LoevV7CUZOrh9FB9sa0/DQuoBcTxbQvepMuHO9jtI1leahGK4RjEoPDCgrLAVHiZogN8cb5IK1ZK1MLV1qNR3edHivuUVqbdpguqW9RTeQQ8EbF08hWlvaMnLxG9w8nEMbnndIJOLZYhYQzZ82MxLPB8FEGdhBsjgpM6izQNiv4KbsRH1zk9NN0huPm3RNwh0sO+opWo4F/qDVYDHPm5Y4i1wf1DpUeT0e6WFwz+fN3sTp/ZY6RwXhj1o9b7eQHFFMx047lYNzKA/MFj8ZmcoT1R72R1MoWa6iNPayJQ3xTDKFNZjG1Jlbixzurbg51fgG7Yi6RY4IMK13t9ncMMS8qSgAvCAiwuSJO1kQzbIOlKv6RXGgFqaprDcmuTJ7qjnEuG5RoZclfc9hvsqgl4ayIT0yGNRxIAYAT9X3JiQTnPzqlKp6VDKKuc4u2k+6N2aYhZ0s/XGiz6LbBk4pxA68O3fQ3FIBfh3EAoWvNw5gt7sDnc+2bBOTwJ5g5BIuk69x4ekWXGFLxZt461LeBbJjuB9hQZAvCrMEiHy/y3ddGS5TJBTko90ntikBtQnz680jLhMWiCfZ0qG9L+720mOG6Dvh2m3dh04sqf31wMI0iGljBmL4zfZ6hcvzaG0Xd3sW0+L+gNS2CaaSKSnTu+8gvuTLu05QcaukV4q7WVXpNMVhX1wjM7kSOkO7xHgvo1uvCOdjnWyAcSPsjbRIiITIi/WorLu99yY7RzqBOPMzf+tGrDGRDWOg+NaKCLhoWlQdN07B27ecfmT3ynCcU6KwCzUsmH6VQ0n0YFp6GPthCU4Ito8FnKBxPqXUwo2InWs+VyFcHoF6Lsx9fVA1ckyGuT2qLnpJXRg9Zr3zsHiqTwdX7SG8DgZIlPXpRCmPzr7HlEDwaqs2CJNxF4lMiFjdch13lJkHCEnQoqPIS1ekoCzIow4DEvRYJgWHx+QZ4S4yL20m1KOyQ7ildBD+LBbYeTYeyey74ancdnv7OGDBgt8IgL/tObxsrnaDIBsRwaBDGZ5PBHvWypxCVJhfCk8PI96pqstuiwV17qogYtPQg5KL4mifYHX25m7jeCpcX+9JpjYXGS5heyyagYH9ddjKNTiyZPf9mCKIhOkPSYcLpC41DKmoQYhJVxpZ0fUlU1FI1OHyTOmnG3A9tqtcHRmLyZK3aLIDwfgh2x3r7XiA7VijjbOEAvlSYrKmzbFJSH1ojJLKJJWfJMoanfgw5COr3E6m24u1gRpn2w02cui4CIWmfIlzoj9U50enhf0pRivieA5I+0AiMH5Xt0p3TrbFqOwRDB03XaxVWbLBb2iY5fCgZImC7S67VOyTlpePxLGKEDeNcJ5NgCu0zMqzPI1C4xMPDCqSyhomlmM04PjRQCWdRFnngam1bS++fHYZpT1Hx2OtSIcDZQZREJlLhbuoNTQHeXA92fp/2Huv5dmRND/sVQ6HG+zewEzDu5mdZcDbQsEVCoUNxi689yiYWs6FbnTLkIIypAxfQA/Ae72JXkB8BKGO6T5nu3enxWBIF1J0n39Vpfky88vP/aqQX2rIFAqJJra7uaArnIGUOZio5mlhYj0LbtwyGwlTeOgcwXhuqEltEG5IinXHfGcCTfzJ2msGyvaN0+8qgT9xHeWtiXTP4JMsnQCLFybYk3rBpdap5EgaZwmz6HuIllcy65dQvuEmW+Js5dtKglbZxLCEldBJuquxjkqXHK92Vdx8t+ZmsiXg9AFIZIxg9WIzc0Fnie3fhyF1s5ZpwsMoCXN7PR4qrnsHELFxISE9fr07sisBxSi9eOR4VLNbC/vEn4AnOL0lAY/yHEgWIMaiQcszKzj1s+vAobGPubkPFqRCUZAtEqvY2La6PH3LhlZF8XyScULbb0wuetlGa/a1LAtiFXvyVveIv0z321VV/Nf24J6oXW7S6yq4KOXP00SIejdkWXadvS7GIPYxbjQpLsrrBemrMw08+fR0uYrrSzmX5hXmHuTs0ZRP1buflTHJrDg0lQxRAz2/zHnDOsJFv7vILMZdawy0+2QqIqfYjMUksF45bLxveHC3+gCrgJUGqScu5r18oaFdutb3SFllzhlO10NKGPg63IsFXpx8AgGWuNp0zbgnW50b0FVj1N87Pxg5tuWTHKYDAwThXTzm7cuPNicqJv4MKp7fCc9+zQnGG/c1Ko49b0LOCCwyVteMo3CpYGSm99iHLzEt214guQhVWqWa88AzASyRnHi74rC2QCB5XPUKIbORWH04XimK69/PE/oDsfjaqnhi8bgDBYHdq8K7NecH3RY1e3TcoxCH19OXj/AmjPfIU4ZrAmLoiQJQbNidfu3YflisYx7CWLo1kpx2E7Et0yOUG10FdgP2blcHqJZQO56EtJHdGPnxS89PeFv2J2p5NoR8enZZTDZ8oBH94p4aUAEwf4eyq/kYRgMJHkgG1taE6R1k2wQsZSuczCnWy8xx3GTT7TN17xLD41PPZKAaGEVRGBf0btiRps8dTR2jQuSgWptbtyHjyneyJ79GIXzdqYNvON1CHPm0jrK2cn4pnqGduIuuY/aH73CLcLqroeGavW6PWdS2Jh1ztzDdRzNwhWSMRQ2/irBnuBB9NBbEQCYFOE/3whcYl+uDKc43fWxDzYtLHEdCR+G7Lsc3/5a762gpApGpMWMSwvJqtiu0bvl9VBRGe/J3upoazHJFERa4A4/Jw3jKg0Yp7VhxrPdCUg9jUA/tLZRX6iDJTEuZCo51JI7moJa+1XXE+aSl8K1qB6TuWFCFy949t/tkyx+v6a41l4UxIYAt7WEPj1CEnDZ/ESrTQ9FteNmO2xtKZ7nwDFsucexdzau2HtqMAskvR43eh2anzHoMbxqI8swcn8EP8IFwDGsKUDnmaRWIl85vH09TplJadw8ccB11kEP7ouYVFhAEc1XMIrROmTBljBxqIlmZmeYsrTtNrorDqtCDzISLTeUS/AnV58NWzU1O8fBxO8KMWZ2+sHxFA8wYA7WA2cdFjcqZHBQmCBaRqOVLN2+SlXDAK2dfso9PF6yfWe72cA+eeh0EVpWVCqRxMj+x5hiGU2X79iimZEeKw2XzGG9CiYpeheFo9p6Wo32kLWBfAsCuqXrLB0lHrDEA7ftwvp9AnUfAbVM9CTrV3cgQdosNfpX3/NTTSyqfH0klA3tG+HQy9MJI7/SOqvULT1udSx2/nAzt1cbH16o1hRCsVsxKGZPCQRGkDwCuKTFdfTIExmmR1jk4Ya7SUW1WkMAIiGs80bsJqBk0Ufn60rGtZ2RsAS8guYA3EInATb6y6PD+wakGDxUfup1HWBOfQHelV9DPkJ3GXQAGNxA3UzSjGnCXgRe4gxsH7isQgjj5fhbLBzMTLEAsU3VCA0/J5iZHvxKLo0I9N+EZaI789T40W2lgFs9RVXND0etcHQdrBLMG6lcbWIfTzSyvDshk+L4wbBmAaT+R+20KnOf1ASd9cJpg4Qw4ns8hpUZyTV9+LFjG/jjKuF6NviZ5KVyeYFFaDbpDF7ms5P0xlu6kXZS8bjfFbKhp7NayG5mOIehDcLknMnr74s684j/vFwhoWidi4CHk5O3z71qxJDNZYuLpiVd9I6IqL6FrRPa0HjP0lTL0NrfhJoa5ft2TS8B38128znwQJ/ljY+5MBECs8krVx2EI6FiXmXCNRLwSxlmB/LtOToxWU5Tn0azHpBxjaGS35EeXxSl2GnnwjnoDXPEw5h1BNHu3e5wUo8/IPG20xBNZ65au3MEuFht4iWgHdMllUZ63CajlzctpbHM7D8tP8DA3GY7uJTbFuUx1HZ7R9EQIkoi7BNztFt2Nha+bflPOTjmMXehQTQTYdHRoL4xlGo3PXtIaX/ari9w9o9nLez6hdzHUYPKwpg5nBiN/8a8bd0OLOzZ2dhRRHG+esKSkZyOOkAgg4OvCr9VkyKxV4rtKQYrlGOBTczWJGT3MB4Qy1y5FlJb682oJ0emuiu1ugcNrMdm8qgMuJa3Hw9QAF7xuHkRftUR+EQQM0LC3ZejhUpQoFNSTNlWViBhD0SnGmA1gHnpov6jUfiWjTLkRLxslrm0G6vFWTWzrJSCkkxv4yDy7NImdHBtLFOeecQABUL2KdMrLpES0SPMlKqy+39UsCbHJrDqpY6ynLJtzbS9YH1/tubktFx6NStRgr9Ozfkgapgg2X9cddWoHv4ckHY1VszFIH2fzFNY8N5sJpNY3DuYQ2dSMXm9pJSuucHpM69Amwwu+8jcmhEDenFJtlcvF1XMqbaLX1cgpdFypofOMFwm4+IAwuFY1IF4aKUjfjmEPdpu69k29XNQaZRWJe5yeilrycYWDMXi5Mi7qieP13viAX5f3oz1sExPqczYDZeqDYw1dgw5twqnJUnBP63xG03TDtaIdav2sqVZ/i5z0ah5C6CEMd4eiwnuSUvjQ/NwwszWrk8ERy5U/XvStfOyH2EknsPOcCHmlw6VvaJPQsxVgtntoH/ACTsECQBfAbICR7CXzRO8IQ7mtItwoz22F2W/mmsom7QSLgDElid4cCQEWrim40oVPM3YwyekY1GbruX5I0NYhpCI4sYKPi/vF8zTgaWyuKFWHj6eQCnAFNXJ3lOvAS3buha2iYZa1CDJHumRnWqPw8hP05X7CzqAfif2+cWfKcv3lEU2KXHfDtbXa6yUq9JluSOz1WsGqu0b8g6uYquDFDGxnzGPQw8zE5+HLUQJ2i07dQsUjnir9KuzUuVJ8FD3zGLGk4fTseRW5rzsmBPb2xJed4Utcvo8X8tGeyNmVuJZRZeHwhBJ4Py6nXi4UI4O8GwzuXOJxFwuQzFend4coBYnjQ3yKlrRaXg8KZ8Qkt4wzwauMpmQnwSi1lkEl4jmLxsPqI4nJ6zdYUF+t0d0pseeohs1e4AFAebaZVdiUD8JsrVN0/S58kqeHOZEdjGF4ZYMvbJD1NZxsesV8NEKmAXuCOChlMk2q9O6qmiFgegwmgHiQ+1x0i8TgdgWnxKwe7zBhY9TteU19yRtyzG8Bk7kZhx/cCUKrwdh8ai27bJraZuiO1zUB70s2Wv61vxXyaqb7iOlFGzYKQAyaLdhsftUCqAdHnIwSFDTKztYAuqqj4DE1S33vQrtUBIx63YJo1DtCRs8IAWsZiPMnE5GV40bvLdTuAjkhd5rY0PYIk/k4sWguPKb60RibiHmVxFuOvV5KqkYFTzqdi8u7K5kkQBw96car6deM0UGcwmu42cvJAbQrpPm2Xp4GeYmUwNuLMengVPUhiyDthRRW2ySbiToF0UIyGLr4jEFIrD2wq/bYvAAsuHyAnVe35o3QOaLJRPsNaKY1vmOvAEqPF36PBqBNVSRG7vJt96bpOtmWtyTl9tAKwOIXWmfMHItvgeLfZbC0LRq9XaQ8ou+xQoC4c9Mz0OOhzJ51/9HsgLanxKTY8e1pvgQuiICjspNZQc1cFL2RxIlhhFek36zoDFGLMjDVrAHpQK/hZfU6Y7sezysTlWSGgiBIYPlXT7vRfwY5rYrw65CT8l8k9ws/4hgOo6bs6BovIVfdKiZESrPsCQDk4xiostaeYyz07APUzMqPO25cS/96kwVowipUG3Jv56GrswprdAFfCt5cQQOxMjbEuNESOX8UY+Zwe/4d4LkEluTj5YTV10EorlKoqSd+Fk9B7zFroowHYzrzxkMdKeth3dbVRY9Cl2372oPVRpceR7UnKyTiBXKPLH1lg0s35FxEm+glGxmx4evRsBad5vsnGbAFfxTdFvTP2YorqiGs2XoJ113ZS6RUUB4SSU17kGzHOmEE8XeH1fEbq4mh/c72EqVXp7NGulRmnd/YPJhcJ7POaFCiREYjeU9IeOihW8GttkuQUSfeCtACZ5D9/TwSKhn7NrO3FxelPNhuHec/M49vBX0GxUteVxgQCy4jXR0nQO1VSHq67pKboi1YCUTGCYdQ2q0CQNLGaWeRg/aK1A48PtBgcCS4ECtAFV+XkR5Mj6yVJosrBC4HbdWzZ+hgBkMVhAFPvJ4tfYfp2sCz3uZbBnxBAOA4NVzN0BEbfLjxrt4qVbWEwlBzSmB0XZzwjHOuI7LE1R3TMm/WYLjKA21EmuiZ3SeYLsG0u9kISN5YL7CuHP8xNfeFVZjOEsbAYhuGxxJe8dje8krzdsIAWVgUdtxKpaMl0lqJHbLkAQJeJSurNpe60GvMbl1/LpSEHjsUEdxtpbGHewbAeVzH081dxv7KJ6si2lk2Re4DJpH5MTwx+pm56xFM9Blx7H6gI5l9r/XTNFPgs+hq8/HkN3dGZ2lEiT7MYdLmXwtiUyt/kQqp3+UlPDeuZkHRCY+ohi+oa3/6XQVhHmdAdXkq8F1cuFIHg47iIepQ77qJJGjB+77ePSoFyFyB6XNq0iYiPPxndJkTWrm4eUJp84IlWOUNBmlA1I0tBZKiG9jVHzlr6wd1DE020fDrlhSMT8NDDBXCi0r1OoNQ4A4Wq1WgpSUh95ZO7qhInYG3SXrAY4AmeY6f98c28mq2LAHM8SuZg3KcRQVAkSh7Rj/l1Kn2GeVyL26zrztbwm2NRXApmgGhOvdBUXsbMgRgoUZkgEg0KIxmkAKKqEJxG4RBEoZqyj3EsWycAR6ifzP6bBduKFb2KuYZYO/1COAeWTfXXNcXJCQJu8s+eQUDK0ogbvSjmRPHhRYwx7Wr+hpNgkGwTfMlaSHRTOeYKBObhUle7gtwiVxVaQ+LW6QBA83nOkef4bWRB9tCqIs5yoocIx6WDtDjTnO+LV/Lh36vradDsFBXxXUBSZwo04gQc3CwYFsImUjjvXwQFLCMikGYd93OgPG6dEwYaku/CAvoxmZ4UrtE9IwL4+GqulPs8kw6RPJ6XWRC77qpJDDQr45bRwgYXM1nPDc7LjoOQihD81NVyGyHeQEnZK2oBOyFktdoqcLFVVDPJgNyBBX/hGGysVOWNAsp6vl+hFYl5V9tSiG7YlCCOlctR5ee+kZAyJYg/arudU2vtH10LwXq8kiTpatvIzbd6brk+mIDghOY1IYBzYrMllVfUbdODqvufkBkbuRNfEWKKRBo2+13BVbTFlschnhONKNXziSsua6lstei/C1ns/veRaxk9m3IkvO1sC8hr1PiVbDHNgzuo8V0Uv7Zg8HQn3FhtSL9KhfGWp++/ONe6tI2EXXEzw5Bo2VEkOiduOTjvxUrDQEPcITem8qcdsEWEB7UiVe4IB0WLhh74XboaYuv8Mpc94uG9ZIPCnnqWs3jWhUXDp4hUaCu8GE17oFYpsgq4JU77TsbCMyVH+pnMFj3liW4WBq4lHqVWFyy3Wa6mxICMvjo7rQQMnHvPZyBW92FI16YOI6307f48zYaaq0YsAF3FVuM0JbEF9pHbqEUFGOwkhoNtbkErDenBQvLdpiONWNVFhMmifp7ze8iDW08HjeIhVqzh6T96SgIrb9QttCgvftUw9NodKB0y1ErbSq7hxE10JbwDJBkYUD1Ok8Bmb0PGDIL+2uJk5nS0ld3jenIWlu6zt2Nwrt1DqL7iUESo6vKGKgWa78As47um99XS4y0Ssmp1+rJI4dFmqHknKYiSorjNCOsbxhpD2137SqYTw8KLZIjD/uuBpKEL7lRKXTwujzAxGjGajWYNNDl6UI8r3p2odwN815cEKT9hgNOwu6LiyF3kDM0wGe6DrT4e1GPeNdryCzyDkNzgAEIPGZAvXGub/L9MU+aGtqpw09O0Xk+hkvRsKjHtlwTp03gdN41MRb76AFqhfC69w43zlDZPDTEfnAgCd/T0pFrfWebFSnoM8LHvInxnO6W3jl98eY+xS8V5l8F6c5fGmEY040Sw7tGNY6nzYbrh71z4pNBqzYvO6TRWfzcsSnCliOLUjYKBPpPRwqZ/H2rgCXmv/Allzn4LfP5S64uPT1SlB36coKIJDUwn8apASzMQZozuS8CAh06hM/gjjjdFDjSVOqf2IPTXohcn6E+C60WeEIhOQ3n8hX3Iz4euk4fW+UlHs3PzaDEnmMqj1IcMPugp+d42f1lRQTzfml3mr2Y0EOgTntzwZcxFcsTWRJwAXn3E7/BKJxSasGzlQoOIrWctrC4qhb8OAOVuHFrha2Xlkn6MThknHL8B33d9iT+cuTvWQN9Spo5+yp3OX85JEglpJ0RZvxMCz3tF+8RmHi4XlRoCyfXX5kqya7POqZWVkJ8/4EI1xlajSWjvTNyzo4ou4hliQ6stPKJT9tJ2vngwN47fNepML3d+GtRpfF+zH4dOsvStA2Jgq9HgZtSZuqP+5h35+4ZYI1ZeXqc0Lpv0sm66/rjMb3ShNufwo2XIWDyVtRFQFgSeCPjzcrDBzwpYt5XOunFQVrRvHj7ImWYceEnqubAhXlkTvkkkxOHFWt5o3F/uvXQpUWlknluQPIYGtlMQo1EJTGyruMjOi42JDUOqCFH5CLv701bI07uRfsEKxWa1oiZO/EF07ls3p7wSjXl1Mo+zJ/Klb54maZQNCko7LSMswelE66/76/lS4EYYMkM/R24wQQL0hQVp0zFh5zYchUJDBjb7PCj7V4dv8i0WNBFFyMmYgdHBDtka9kbDaKzqFiyu1zoBEg2Wq7MiiIXgmSQ10ASIWJvQ+33Jllpx7LcpdpOeTqwJ4cSVfKFzpYMjdNW4tcnJLiCj5bYM1kngn9M7uMR8lsAWWF+jJeoQYyZWU2uDYQ0xPD29VAbVBJeWCZnyc70JAs7sJijvB54pFynDrnyUlbelmaALWiV+SRH29CmCuZ2XB1yhomBxeIBRZ94TwuIamcX/wxlL/wF7H394oRKUfDEQ74xBID7PuQVBeXr5QTmhRR3DKAkp6PnTgRzfe4L6jyz4cgt5HL3y1ou+OUGGRKYwM2KqZdjSrqEC059CmPpeS1Rr0XoWzPUC6uydQY+XnsC3iYWL4mykEyT4zK8V4BEsEDaG5CV9mukNiYOe9Q2KMDgzJIgIl/b4HFHkPuOUqQOmBY1RJ3YyM4NgCnexq7UAL9PgN/gouyHVn08nNsjK9lcCIyesa6X7m6PUYF0mYksRXI8Zau3pxRsLV686iPDstvRqskJoY5g9LRBuowTb7M7w9h02Dk7cnThU5h1c4ftKazhmSjrY2sFdbfNOKvv0LVXdmwmcO+6c6vDei2g19s7LUgmHFNOruMqHfzItuHWNj5zvU8dpB3hI4qWDBmLrkFQmaOF3b4Yrd0cmmRTplEyNax2GoPq7/8h7zFBxvGsGCLL6GjzdtF0JM2zFqZHOQNNgeA45uKdien4HIL8uQyqU//rQhCV+nXZGMaJdP/JbAx+iv1T2RiudRQRe4XphNiHkxA2/7nZGPCWg9/ZGDDuSzYG8ZezMZBVeUOPwx30gQ8x2xKmfWg0qTrdXB8xCs+zbX0bv83GQH3MxhB+zsagfJWNARP/s7IxoO9sDK9/JBsD81U2hgcp/9psDOCXbAzoJS4GL5YeFDMkecxSG2otyHV+GPq1b47X9YT6YwK5yoMjak0WmP1EeIEfM49J86HHRd1loKWwKbBmob35FaCmHTNoTLB1ptTLsalM+x26lVAsWwzcepdeujmMX0ICdhk9hw1rriQFDDM9zGQx/TQJr1bhboPuPSqN9bvbLUtnL1iUsRKHVLUfEGM86Pye7DppS6bLybdkvVguURoBqQmt9pIHftxrcb/sTBLCm+8H0QkYtO457FYJ8ERhqIsdQYrN2q2qoRbCXQgYFF3uMjHOHeuUqtfx+z6+Q0xNsJ10OE1cOscNmmVU3qVHWl6QTvVUEW1m/MFrGTfNJyzf9svE6dchqW/MGSsydtob84MtTnM35e9bp8JFGIVtprCdtO45PAO4TuzPGB+ciYGpQQ+ZvroHq8XXwR5ZRfKwXJrj0dxQdEuDiIpzUfDy4jSISa7Y1sESj2hkWjjF6U9Y69PTqDRzYRie8X7padRqNNYvT6P2j8IH3RTWARLGnsBLCzEjWcyDwyvQtGkL2DLcAW8+2BPORRxY9R7BbH436SRq7+6Yc5d6f5LqPm3FTqyplGyqe2nzYthRNBZmT4gbKsKPW9V5vuTRXj2Pt3nuXk/vngeIpxvNtG7CFULvGdCvYpp2Ye505WQ6DWHJTAdj0ioAWL/eWJ6YEWiPuYT2QnUorwYukA05k5A2Wib68S4sOpe01wnZaWJU6VZ/GU1HFmkicMLrQT82zM/ky8QiCeigc+CJKziarlL3GTlU+GRjC1ix3jvTdISSk1djp4rQ++7FRnjRmOdRTqvgZS/L4ubUyRBNpVMJFaKBG8vGmLUqXSdhgaQsApjCgwDyliyHzSXrfLpcXn/hhbcyGmWUwBxymWIh5sQyAYVWhj+xNGgcDx1Wx0ZQmPZm8g2C+HlEEchrHdTbU75ZvjXCNxpoDXTtgIZsZijWRGUxczVP7XIstcsNy/udrRy93S85oGQPMH+N6mquQY8SFYb3+AoBzlIjlo2JhRtYzyrANkl9IqYB8HMiXik5QsC9Twp6zVJLOWZBBZ2uOyVekh+eSoiSV3RVaOhnhLLgV10cBbMxKbUytntEmqSgYQhIjAm/lPoRtRm6dQDY3fXWRpFUVX3o/grxNnXpW/eAyxYlFI7PNykWIMPdCqAf0sW6+k2SDgMwTVLENqUQj9fudvEHYnev+waYNYffUeyVdtV4l4KTnxwWWXn34IAVHhpfz+B1GTvQvN9zCKUNGX/UFc3al6DTtuB2uZU464rN04+bxBRuVGCKCWBbgxLyl3IT7lgVa5t7Z8SETyJs23nH8CqA00EKWPTlJs0jzIfuhVV82wG7yusOHxCM4eamtiNPrXREueGU5xQaqaxTHTaOeLbseuNTw7iXV2ua+Ak0CwVSiQwpbKSf6Waj2smR1+5OjX6RE4d3H3VQBq53shIrLVYahynZ5VU/8mtC5OcOXxHLiNtSh9OGuuH8bDrY6OKbDmhxIsg3LaASetpA4NabGWjj18aj+6Wu3nkRAy9K1/3AwKZjW6QhBlJO0eKopgVf41dtaAsczrh2eWEOXMkJhAeHoZbA0Z4eI2P1cnTjJYuZ28UjrVgBYeqQFvWOcC8eqx1oz3tPU27rpJ34E9pThWFQjNETiSdxo8Iod/X0ttkeNey3ccyhsYNUM889ymcEHKY3x/4lXiSCYtfLSzyiWQLaaoFI43UQtQda+cbeqz1vTUZQZKRa1MOprscdNG7QVeOjIcvMy0u1aJRFmWjtX0AmxrceecHJBKcGBNohNLPLVkwgJHgFJ3MeUYpiwWJRWz+t8RHCap2OfsO2jlvNP/3OAP+5tLK1Jf3/x+r/P36sXmxTC/14rD7/f/ZYvVJ8PFZ/wpHN+RXH6p+vl1VYeNx6xf8bx+rxd2giM+7XoYlkjYLlCOLRwP0ZmhTv0GQmAPWSYI0c6IcfgNmJvK3gRtfreje83asMluo6+GKxV6TdpViLRYUEk2JzIV03ZQLpDwjLHo03k0C/i7SjKRrRLtaIq2IpBf16cAMrTC2oCch8ashERKT8asJ7o96rh1i6h76AqIlcUR33mvziPB9qMDGSdHMHlHvIpGoHBm1wVlEjONl0QnwzIrGmPqdaPQ1VNuhjnSxXa5+LURSeJrICgtLmh9uxG1ck4hMmwZWA2XLFAIIKBxBXUsBw3RWvSJ/M64El5Bep3jjzwV+vQvR4baJy3ZUoyHioMhYe59ZOpZ4hd2p5jAdnMD9QKLgOClE3k0UGNe5kL8V5cghpr1dwxxUXGWDwaYCU9lw01gM31UZ3GmbK9QLKo6vqcIUdrxYuu4SvgQGGtxWvoSdcX4V0Cv3AXBN+RgKFrOEJgMQzkmDj04Q1jD6ZhW3S3KpCa62GaHyafIktzWcYNYXn0FApUunTnzhqHHdzrfMrWefGqxkpv+ElbL85kieJSu2sLOhnWeJSEghK4qMdU8dOAL/SwJdZtPnpVAolbhFSvhDSIZGvMmIZaknjKtWPEgfumhY0VRF7kj7jt6ZIb7YwL0nsd9kZmBzu5uH+yysjSkcehMbzRAIf/X3mkgwiVJiSLh7UITPFEq0yk8Zl6SgeeyZXE3bvTkXICLgBbVBvS+5VQ4ZmqQiJeIA4m5hIe/BCLF86kRA7KbUr5kY42+hC44za0M8MmmLF6IyO14R6qdZC4BWjQnh5AxjuQGPFNjIjuxG3OeJcbUZ78W4/C/9Qw+BZU6JsgiReMZEpASiuriRKuB5Mv+g87NDDIwjKpwCd50bF5el0vtEys5EYd4hrSo+wB1/PmGvqWcVMlYIdryOncffATco1qXHbh3tOAp0Bw+qEB1XTu+zRIfM0Cs5PSjNTCo4uLyOiELNlea2uy2HZDFMFvaj1wUYbGzeVwU2z4DDCSGK+rde7/uTIQvb4HBHk06ts1n1ckVuhSkuImhFsuUz6qqUdx3kDvgIWLszTzifJhTEK+Bqy7t4oxiWjlNsrgUPbDO8vuGGMachZVcVKjuHjXE7jtB+NOxSN3q27pJv4NAygKhvPKk2hfmITGXae+dhp2222pwwAo+b1QcBlc3QpEEUfzOCmVYDQAZeCBdob14Hp9X21LplQY6KOL6l7MDmASq/lslgPbtPJNhf5+HawIgEoYY3dSN4qZktfLhOE+e7dBhF6TfYGMFF8NocFfcSzbzP4er/zBWznV7QsaDPctQzEinOg7kBNwXVChPHZO1MGK+qD5KmXZci8zyc8AOJpvb5Kbg//ubyZ46/M7qP03z4pfktf33xTM4cIfkRATk2XUhke5I6/ww8re7181RGJaGO71FEYj8cioEH6nGI66wFZgHkjL0zHppbIC+IebvDAX3gau/ds8OAQI3/dn95+xIt7kzIhISkJosU9D1PntkGNM2xXTGE14JE/mWZ0s6y9r1m/jazvqb4rQ47EyrjK8y4sWmzZPex3WtaxySM5c8IkaOYECCm1S1y3EIOOEvLsRUuG77/WTWdqQACkhonhy4EazyJg1q5TGZ2ZMWHnHwoIQfFtuRwyZGY1uSVgUB66YOwMrl+7wOPK6Bi5kCpgRrwI3XIr/Vi6MWDaHgzuPxruztIv/jYZD0ER9C081+nsp7ZdloS260TBYrHu2spmRmyCt0UK5urgKCj3AS0UD38KK/646qXeb4oZaKOqoy9X0nJvEAD8RonC1Mi+eUZhW6cNrooD0P064xM2VDpzYpUX56VJKF9NWXs+GATYwmmQLpmmXLsTbjyvsvNinz2uwXW+H88oT692nTFQFaRMOtjV62oUqs1nZQjRAkoxtKuLKSYxLhSs2LOQmpx/Jo+W2JqH0DTsK3vI/QXPC+e4yNRglhJqiS/+3sa7Lj687R6kEEXQ8HBGM84ye67TtvA0DSO71MU6h75eNkGkzD7M66hlX8G5EiNvz8nBnezDMZpZI9zkkGAYRlDIU5M8Bx1wOa3bJjF6YJwibl9lWj8FOR2O4/owIvtqLIYhecP9VMXzFYZew7VPkATpwogr+mBSyMvujDIZ7LMdEyZ48xfKa6/HFL0P8C28x7cBjCfPoA/rgdRJ1zAeliEhL09Ebff2niICL6JuG9BiNWZQOSYgOroBuaJ0HaynZpdwOievshxuU0Pg8wRUmf/peQ7s/XBRzM5fP88RcGdwpFgPBApigZHez3MMjnGlBJ+uSM+kZMD0H0ZKBfagdUCHPfB7UUfrkri43xgKkPNond3N/gDJ7cnWLvPUlGedz9NxAJY8xdHsyh6pAyo6BTpT4kKweW0tQ4PHDEZ3P2cRPI5r8wTo+pQ0y6l9augOSir4boCHnC7TA8CvuxDzPVnyBzm6eSoh8cpyRixRyvXAT7xdNOm9PNE+xlP2ekkc3LqsNSNsYmgnsW7k8vRKdAPRMJmUszlUkeWStaKc+dfWOeR4lSzNJqebgM1TTq1WN5+eMiWUgpYfH8OoE2o7MZFnTdZOADKU9bOO7fuJXezTiyDdChygRSHXYs31jifgCDerWzCypaD1aq5sQH3lNXyVHvKTfjHzY0Oki8haVqESYQoSUJ7PIHHdHR51q6UhAoleQdzJG0nMomvFwJG4o52OZsdUkXCxyfCmyZ1naLy5NHWWrytHuQJ2qZCBH3WuS0GIXmRvpOr0VoDPAZxxXlvunZmkNKJnD2wP0CK+h+xsCa2OvMYMrcDYJiBa0kTh+vKxJXzdhC0L2GttGvzzdrkuVa5I3Lzf5TTlJgE8HqNYI753S+MBZfI7cCHdcvLl43BiLZpGFCMNkZUtLrw2lgWXj8uKQhPyUE9OSBEu6TgNQq8Mf55wos0XlhUflzLkxWgN5pBcdi0ggpvD7Tckp/oqzFdv9ThSuYcINo+bsg0PuldxBrRusRg/0WaYXiec1sX1JtwZIqO3bi1MjjBiYGzZ5DDpoJ6JRGYJddsZEBYjEOdPjMGv4MTT74RG73TdMkt7Ah3At+4Uq6yKMofAewyJYbwTqqP2YM6/rmU6hz16U0J3uvnr9VABzXGfN1Gc6trDNF+lzgBnHUladTAp2iTiwrPdBZAgzfeTnexJaGSJF+/6hej1RB0i/RUj4RYi5eU6rQm41MOVdSW0OF2kwrb3iyUQPoCaValkzMhNDq80aDA1/BKwvL+izhQ9lAs2WDsgY5KPJsnEXFLagQPTlwMQjZ5hLmxzYikSed2Ti0LzQd7lyS3RKkHFfLAARDVD0KJnZ/VGlKiy2xUcxtgDK1V58fvlfoyWXbnPpm1erH47HnQ6AiV6QYYYKPZH5Z5RFnwhBB9HaRGgKXhcQ2QfRyIP+/Th9UA4Fu4hOGEXyDefcKSM3teUqUytKorsgPaj0oHiOr/vj0hCoPSGEQXC5AX31QxcrUEGJzXgLtxTMHOGuS/LiZM2v5iCy6WPJFKEcOiMp576eEzK/Gg0K3vO7YMldzkgfNsjaf4mcLcbYBkyQZFrm7UQeKeW0yCt+eb1beTBo0xds51yET8G5tVqmDE9LtXBmwoDJSBiSjK/NBnF8JU+XV/NRGRDoRhTB+NietwBxwBfEqV6cmYPXre+Bcl5VYYSEQxISGFLJ6mWyjLsUs/rJsynh3Rp3AF1YVgKYLX5pqJhHgYCrewK+uVcusE+CO0J2uJB0BdJnfEmuwmB8GQDDJtmYndu4G2boYvOeFhcjLW+ANU9Y5mDMx6pkSWd8gQWuxEwetz0SdP3mFMXl8dVOAD9EyN4W5XYME+sNwidYRR7NLtI+owVPZOxBN6nh1rryc5EycdrejdFvGA2EAbbIFTfp84dLKM90oT01sNy8HYsbaTvdxoJj7SZTkGBOQsY0S2+gHlFOaKvB2htFYxzMoEhJiRpGwBYiYwCwQc9dWZx6OcWn/Hi9ukcIvznkkd21q8LL+X82/DSTioEnj6GltIALO9nkZK7fULbTrRjZxxB4HKIY/rx4iQdRHILHeF4VY5L2fskna6OTUZ3p2OzKMRO7ZGtKe4TJuGeBwx3Ec1uUGhoFWjckgzIoeAq8zl2eSBhXGE3AN+oIZ3q5JkAlWlDF1ZNXlXDl8kMzXlCFDX2GK6ZAfKlLrbHRjrz6/ISsddTSIeqZf1FIyrj5fhRCyqiyjX9mr4PgxBoX0M2BAULYbN1lVRwU5C3zqZCRWpAZbumAXlFDuPmz2Ca0WCrhKgkv/OpXx4pYm6HX88mgQppcJ9zdLrVu/Go1tTYXWlp9hUfBfipX9X6/jKlI3reFceNeXGGyCsGe1FxMwr5ue3sEKkJTCjS/fnQwhJvXehaDpfNQRUBUGwLm6zpkPXbDRoGAF1nIGixB+i6/YkUrcWC9ndAyKDHRbmAdilMt6R2jpoKT9zjQnLIaIv9sEnCEfszVrwsNrezyk5YO1XaI4NxzNDssn/TWusK6Yek1459vyloCZQsdJE3KWBTBZGbnuXlpd+blXm8Kuf+MgqKgee9k9KespOLbLcXdpVrGR5zoaIOY6GEysp2jlNH7jZge1JqDGdATOwaZaKwAJZzaHXB8vklZVtAm7ILsw9u7dAXgylefS2sOrOAQEYIdj6cfSIHWZWvxdzMdfIYR/yFl6Eqlc/Dxtuh78BR7edA6VQe1m3vHl/FscLES65F23PansOpI0iH2ogQhXxjPpylFK09zH1dxtFa35aJVxOknO53+9GMBzydaGS6MTDa0I5Np8RtESo7hFpZjKT6ig8ly6MeLJBWCEE8y3r9o5bE9bXzrH3HLFw6d0g7DGT3ngSS9iaNMp/CyPs7jBTY7RfCyOAY0fpTGGlhzCXLjOqZHeZKvgDeLwwwv94PunofUzN2mVqSKSLrq5juJLg8T9kG8Cpr+QBoLBTwM6QC66Tioah6H43mxvbmgt2wueW8kpHGlIMSh7vIDBODziF+Y+rnmBGKao0cYoo+sSUjcWTbZewZfAepF7wMfrtdT4C9H4d6+EEx2OSQWUrh5wE45qHHwK/5Sdz1F0PbygvHUA3foRo5rsYdrmDqQXCSMgNkej0a5iY8W0U6aKXt5ZR9LbRSVrHLDDUGdln+xGjEdI4zLjGhBeE5yUTiWn3E7x8Hp7uCjsXlVtZu5VcUuqUu+II43cI4NIcUJI/XKGWhHlvD1pp3D/eLp7+RwYuStLqqTysOK6fVRYs24Z8RsAm6olJ+4W4MtnGPvDtkfIS9Sgblgb9dI1TyNQS7Hxe9VhV7PAmasENXWBKROojd0EqLsrWiw2xTsHH2NsG4lHxlNWrnolyi0ZWy+qsdvthXYaNpLj0JUxguhZIYgWFyWPMAk8PhGJlkWuDlBjMvKAsh2XQAhOTjhdh6BUHHPQvWfQW9LXdlaY4Y+QQ3s3IQdl2rp6EKIOe64lB0Iv6BWiwhCvw6dvGOkcGyL+TZDVSYu8q3/PRzTkKishrzhoRJBBuZEt7zcQfeu8wmOQwzF90UzSObgADJcA+zxMDD8BNWoihHtQikLAdbEXvqrm+Z22/gUHFlxqusxG4GqpY+ufMvMt7RlEIuZX3DcB67d9vYXzOzf5GQRrobb4CnucdccN9FW6+vlwvPaZmIkCtewsBLt4tSQ9ExCJ5mfXkM9atLDVYuKwB9eHESXcNHEo8yO6GPOsGRfa9dHHYYy+DhMDOOGwtKGTpR3KVa6Wf1rFlNd0FwfjBwWT1CglOhrOjXp4XEOQulBKy3uEnc6pu6ExGxIfeXPap2fuy3oLT6iUEO1yNGmLxeSUzQgfXcCY9f4eWSYkdBAhMQnlY4Y1qWEt8Jtx7RLWkz5I7BBavQ4j170D5QAbhf2VsR1y7c60vg6mCKnsErje2GisqQroWBdwJT3iiXW6HRcnNzWrUsdvDaojIgB/UrOWM90sfJMJR2uBdPjWa4yPHxpkeOKhuOqJSHCGJo+urJ/awtvbskZkgQfJeG3NIXuw9Lek9eJ3TvBPTAxBULjo5tVX0L92fab6HfyHW8hhVvERKmkzz0UOXaDuw8VKwpDXN8P+H+xUFbfMSqi0hdLkjePrCrFGn5ArLmwGNEfWCp21NSqXTEg7YZbjio02oTteQnVURbxKte8ohl2cdoXVG/7meOSnN/BZlATDqGSBYi5Wgm9N85HC+MesSzCY4aBOHkE7bbRYOHdlCNnJhmNz1x1xi1ab8UfThOHanUrSmZPK9vBHygB5rA4hauqeKY+ZJY3LMqAY0Gprs46M0lwXiOBVMXN0CdGNmhR11pJZ6cQiDr7BIJ0A0NzehdSUy76YzxEVkLOxCwCV4YXLVsmY4DkMbT26HSKyHhRWKL+VqruwvviuHVdnd9P35asAmSl6QDZmvqW3LqvKhNrxvlonlQH1zkual3caaeJiw7RwSqxNV9STUK+TdqavLLPa/ACjj6ZC4xzKKB+2g8xsUG8fKVZuLtiW0O4IEzrbo0VAfJbsqACWTgQnAPxBs9ySUp96e04n/6wzfXun+8l/3j9d7y0jbfn7HYj1fJf7qn+zk1H/74s9u6/8ZZprLLP7X/V1/dsH42//GC9e++++au8b/7q7LNP8RNOM9//M3HcX83vAf+3Vn8mw/zFP/xN3/x92f/P/3mQ9gsf/zNbz4kU5jnYdSkf/xNFjZz+pu//rs//Oxi+qXP8yb9eNu4W6Rt+v2X+c9LuKQ/xD9WnMv4edEf//jhu7k5S7/78C8/fJe/Lyr/7sPvv5T94TOhfkqddPn+u7gIl7/92P1vl3f/v13h7377M6o/XrHeJekkp+H59/tvyk44k85m2KWfir9dT/Qsm+TjcrhzNL3sUqH5vv12U5qz9FxO0sfPNu2WH+JTN5ezXfr+9P13Sbl+93nAd8sfPvLcCD+y4Ls4/t17Gb9713z3AfjwffvDfMxL2r4Z8OF8+3H9X/q/N/VLgy9z+Ey17Lpzee5FP6n+3V/NQ9j9uLmfh1jK9tyzv/j7dI7D4ZOAtT+8Cz/863/9HuJPfwW+u/2sRbovX1r83R8+D/lZiN4jfyr601f8mPomVc6350zaH94fPm3s9nFT/49/92/fS/r+65roc82//1nNPKTxx8r/9B/+m//q//yP/+YzNz6z46fh3nM9h/tx5H/5j/Dg3eDNgy8Nv6z57z7S/WqT/kuy88sE//RX8zL1XX6K6PHWorhv+un3/4DCx8KPJP55hp//oSelnw3znNNPbdjpWafT2eT352gfif/1hz+/f/9g976V+HAYTrX4UeTtfnN7vm+/b3/7oZz1PoqOd/G3GpClaSK8N+Av3lr5uad4Fn4tuP/sU6svBunrLUz3c5+XNDkpfDXGe9+b94ePu148o+9+IvaJ1g9vTD2np8qdzS+n9fvwz06p+ULtF0dqh+X4ONXPFMZnOh1O2pw9+un77374sr0fG349/c89//ILiR+mtD0R6xdb8pncF+6dVuP7f8R2fNthjk/xaNx++GlKn4rktMyL5c9ZJLbfvz/N1xzm6fzbDx+5pSTfbk7U77/OOp0Nf9k4nRXffXRUX0gWpxn9dTTfLX+Z6Lvmu68a/Vzj/vo//Yf/9n87xfnzqt7i4Axl07y7fxQJpwrr+iO1735U5G/m+aNc/oqZfmb+L871XffdN83K5GP9N7L+TYOfSeYfP3y1jn8o1t94k/PPHz8w0xQeP5Tzx9cft/gvz85f3p+9/+YrZ//u98P7auel+Gg7oZ8cxI+i/+s48eHd9JcZ8Ukrvm720Zb9EJ/O9m1n3k0/WrV/TqZkSGJ/yPpu+d18xka/h5Fh/8PbGP0ubMq8+318DptOfxjCJDljl4/VH4izyTfU3+25k8TZ9lsGOvVUrh/S7uRG8+7/YSmbD22/nN7/7dM/pE1z/j0L5/pU8PSHH374JDHlKWzl59p5+N//4/ShWE9nO/fth/WkML/lK/1nP87hF7T6nNZnPv3ppDOnP3I5O+32959Y3X7os48b+Zf/9+3Cn74R4H5q/4lNe1f/KL/n+39Eet+tvjaCZfdPScJZ+1x+tHzduQnH8JHeezO++6n4H6iA8rHbT9W/OJXyHzRqw13/LLIfUAj6qSJ8Ln3ct0OTLh8J9Fn2VbehCeO06Jv3Tv+CWJSf9vE94ik5P+79l7ofrcbnym/UL1q6f4I30XNZ+u5Hg7l0PzJnfkZt+WVp74pP7Dnf/bjTzikBXzX4hkHvYef2w6eQ9yvq38j/d58p/LTfp/II61mpn7KWnvbz+y/z+O3psNa//PDHv/5RPNP1h2FK3435NAufzfL9j+r+aeXLR/19s3cNm2f6w4kp2p/afPTgZ5NvneoZjp9TUue++/7vP7xZ8fvPEvG3H63yjx7p9z9u0sdI5Lcf3gv7/cch//TTEF+Gfi/1MxPetV8t96MWfX82/O2bPV/5rc81b0/y288699uPfT63OU2xe8Zm/XP5/vtPbPm1DvjDn3572tJvAqdzwJ/75Xcw8BG6Sc0xFN+/P37rh98DGM82OnfpXfnhX/yLj31++Ai7/vLNGOgbJZ3Zs8P3w4d/8YH6y49xzTfVw3uz3pXk16Wbc7ztxd+8WXwG1P/u08v/+Onlf/j08t9/evnvPr382+/+1dcEom8J/IdPL//rp5f/5dPL//zp5X/69PLvvxD4zJz3vP/lh+/fhP5mWP7V59DzHdhv3xb9nIXv/QqXe9nNehilzffdtwzcfmJg9zW/Pg+8fXR78Ce08G/+6/PdnJZncHwO/XcfC/7i77c/vcum9BeA6wkrh4+aaqendTmY0/78iF3fsv8VrPzU4i1O01c+tknDSXm7tFOE/7HWPyrNL1afy+ueTfM1oPpZQ/P893Z3p6y+MfjP1/GeR/f8tBT+ROzfLCL+Uuq86f40+Z/X/ZAX/by8w91fLv8H0e8vkpin+BcIfCz9ZPzeVusLoe8+fr1wLu13Z4Pv/imyZ+vpF+h+Kv5HCP/uXfsT1W+7/ozv33K0Py3L5+8I8vQXZGIt08396AXeiDVpv3uL5i9VnSbxjHGb7/6v9t5tOY7sSBB8r68ISNWTmc1EEkTxVkCRFC6kil28YAhUVWspDhiZGQlEITMiGRGZIIYFsx6zmX3Yh9GutabHVjZrtTa2tQ97e9i2mZHZ7lPXn+gHWp+wfjn3cyIyE2RJ6h3JJBEZx8/Njx8/7n7c/Wi8T+Li7HAAHbwAvlXb3AP+Z0u30I3qYQXJzIoCWf3kIEkKYLtb9vc9bqhj0lqWV+noAppDUxJRl+SdTl9R6wTRITg0qHyTOM3QgNLqGOiHo6nNgOsTkH8l8pOsnBVsIPo6LuGA6VWnSSaZsrHqoRlyv52w4SZSR4mxX/MsE2tMKwA/STWENuoOLhTbjovkTUs1x70dpsOkHzu2o5XtSbA758kO/D1nHHwF82s75iQ8KW3zGFcgxVgZwXxuJfi4xwAMHQFbcPWCtPz6NK2UgtI7p19wOhk/e8Nkng4SICTEI49scrEvPm477e2CeHam2uvTL9Ue/VyuPZI55PCggTXRtJ5BvfxBiPYEEJTKtMBxGea0BrYt1mCAsMEgGR6+AYj1G175k+QkHu8nZVXiYfrKKz+AUcM2OyjySV7Xh2T4tYMAwXCUFpMXSQn6lHkiRCsT98p0DPxjOE4eZyCjwzyI2Gif2SQmRBUQOxfQs6ScQxaHqQYsOP5LgvS9e2r9tp2WnwJrB3xnZDui+lDR1p6pGTwMSH/Wv6S6vGWLVllybjRqN8WjUG0ZP2saO4/LR2mWlqfCuiVHSKNAlMxK5k0jAWVrauWz/Nyoz/0tUY32yVPE5dpa+6r7sGO3SfvQbnN1XiHledzbukm7Bb2/ZW1FYLif3kXnICJuWX3iFxIJcceXZeIU8zcBAALBuVNOn6g4urSUex6mxKaNvJWGyeiuHSYX1w9TrJY/TI3NNUFcUNy2NlCQXPRczOIpi5etjjs32raPxumUiNjAx5paRC3c1p5NS/C3ZTmcBYes6jlIePtpOUkBhcPHQ1OHZBxdvx6h9ByBhlyNk4iGCAICGn9m2TA6BzEkikklA+6G6mQZ5UWEIkcksFYalGvuS0SDsc817nCCTBPYRbuF6ntn9fFrUjRZ032L/bmn+nii2AWxp5dm1fXoxiv70B6hlXSMt05toWKNJ73ROD4pWdPqaL4mDPBj0D1v3+x4c4QJDc4MU6IcOlVo34y+BXU2UCsuYVHqqm2GKkxB63NruFA49ZZjWKuRj2oFgLEpdv24EsCq9HWlrabpYLUdZ3FEZ3jhvu7xvIK8pHFIRldrVl/vOXVDy6tT4tZMPUN25qiA9i2oqUN9EO1GC7ch4axWQDMk2veT7dDuOqu0fhIQ7GhlHG1CmGH06Pt5XIDgzd4Kh0c7L46Od5/vvNjvlWMQBdqdroIknvEFbIfDN1uwmXQBtgiMR3+Yji+s31VexeODcYonqfE5zXjdt5iAdQGopxXS2hYRg/5+vhdPS7xQ0Z/6/qdJXO2noxF0JfHt334Tt11BbjSucaR1nse+vLg3JeqW9cTQHkRP4+oULextECb47zRrm7Jqt3nf4l2TLdmGwDsd0eGWBS2Y2TipmA5qMEJlHUOwwt/mNdbtmwpdXCaIJ2ogrG3VtUFYaExFXQhvZqg5qwxxm9HB19LrY0JsKSaP7RKl34us9vib0ZBqh0ro/NQMXi4yzHwg2cXTfDgbJ55+ntGFoL41QtDHGd50DZJHcH4Q7+SF7SItWMYzrG2yFHnhTgRTVr3k7TQvqnLbAZgkE2bM0ZdpVt3lJUve9uB7XsBSzEYjw56prMcoHgLUSVId02odTyuLcdmkMCrQryCZ9EAki6mHPhr2p9E1lCyMagLdomX8ZTZqLzIApeVxmh3T5zYC44qKumcAdly+EZ/1ompjgGmJEcwCNVLYF/dB7BZb4iX+Rikq2jJOFbEbvwKWg4c+bLsb3egT+u+tbvRpN9qwNvr08GLy9SrW+pZXfXcVW71dnTieIZuIFXS+IrGfA/OI1PUD7WjrC1184ueUvsE/nyG+4I9r11xiBrHNvgYpX6av5FUI/t0Tgt3QtPCLAweKOthOlWazxJZf6ToEG1cXIsJ2HIsLlHc2q+9NZ+Vpm1DoXEkIIJzhtXu8mBJCjca5+RVnhW7z62Cb/eY2jZNEHqW8X7omhXdpM9A+71qnn83YJX/pKiLu8sS7PNauPstoqus8usvAxUhS7VkMH5UQ5PsrGy210IATt862NetsCznuwDl2gCzcPDmhlZevOurAaZD8wkchNNlVN0piUqTs+CpBWEOzbVJLiFaGe2TgnulPC5XkbEig7E1iNrQiZoIXaOIqa0mRvlbk9YXwmt4MwUZd0DgA9+8RchYqLBtL3tFVheRTNcOvvQiEXacuE23tQRDJAgKRJELkESaNwDXVWlgNaVyYyHEIuLTGST5H7XE9lfFAw+vFhgdclOlKw6mhlLqR1ixy05iuRUpuaDI5NNCimNVVaP6yG93d2Ahxl+LikNw/qEVk+rzHuxFKWnR25Pj/kwu8zHK9BFkyM0RtXq5tW7dBmwU6LKBEikAvuelXnv8CnchmBcdVYZiU6FyKuwQGFd2/H32imQVWpst8kAzabR4v8yH8oqoyY0KDpwFywwW50wmbMx0TzDvC0paBqy2BL3ZpE2iTOt9KLKnuPoaIJXBJ1a0dyxRHu4UG4M6HsUktcWqB4PxU0DggoM4SED6JlEVZCjVyXOo+8iqXCLKxDbetK1xyyLZuWN4kPEzHE4B9uQ7fzOIi2QNd86xdvln98BZ7SVBsGLvGEcxwn8GSA4LFrzV1IcaKjKS4VTf0ACeRDO0dXQZ2c1o+P88kmFXrPu/JdrttfSah+wFsxi3cooh4wXW2Pwod0gbp3he7PEi4vTQbjGewuxHzelfXc75gH/BZs8EFgsQbg2qcZoJcJbgJF2/DlSUcvSKLh1G+WTSMEyHl649oWSAbpkTkm4Xnkq0V/Yg4uQxFLYwvdpF8uS/49lVazkDRahNRoztgaaz/WPXXjYQNyuBnooot84qPdsTAzniMQQMUP1W+aXV6oAw/jAen7XYyDohtpVZ+E+0jbqA2MT2YWFtot+TA0e+HqVGToFGxdmA02fVhXnUj6wsox+aIhzTgoXLtsoSYcWgLdnzLUpoNl/UyRzOtHRwg+M8rdHlyBxpt2d9gOi3dUmK7WEPDQZt4Az8/yFMUuPfz86ydMIMo3yDZKGLQBJL02BGY3TJDOtYf+RxY8RiYrsb/pw7jny7F8a9fjx6P+OxA7SjmPRhVcQEzB1zjIkRw+I8TKOMm0zKKx0BBwwtF8tH6/Sh5mwxmIDLQXW06mSTDFLA8vlj7EU6WpNZr+sOfOeZVvs/cm+dlK0iLOO8yvDdaiqmu3+jiFYlgoq5qFZhfHUKVu8wOr7gcuaOJmRNCTvim4yoVKx5ni87MOkRRVwyy1OEDiz80zxtLWCugFvUJ5wuMfRdVSfSrGqeAqBdQqLDkeq6q6BPSFLawH6mYIvnIH0x38hcPRPzwUd7V53NR/fVWhDGrOJC/tgp+oQt+oRoWTrzOvVv55hBDgGiavfN0WJ2qEvQG3mJOKy9byZHXvqATXsf2R4Hbj9RFHFHYOfD+/DwQGTFlBi9UrnZiHM9sXXaco31eOsRbE4WMaN1zbSZ8WTUujBq/qKnxi+26QfQkPonRQvd/iWO4hs3CX6CD3Y82bxkm9prKpiEqWuSPTX67YWdsnhOtxbJnPAE7sUB0iJNXNpW2bFgOKCMikYbbgiwr7riJptAU05q+DbZxSgEcV27EDEh0A/PtVjiCQ9ZWeOnnwwtLKqF2a5zQpWM9Mi/8yxX3GwijznP/XWNHAknjZFRZVG2jorFuRUEzmrydqnzTaIVfJkwkyIxJ3mpr1qLbceOSSEA4fEO4SfBWmoTkvAQmZsne1l1cQ+hAAGeiAMUp3Z0l3F492KCmsuP1dmmM2pixP9ShLawIbUJXMbUKSz43QAK7felB62b8mysRrbWIBc+mV2XApdyLCmxlobvBPX4VO5ZhxhiWajt6Mbd/NOoXtXOSZYxGHkSNFGNdiRMt5obgjDO1yQ+LbSqrlYqhsm2Ghg+OOFxnoQfVYb/IgZMOycRwfpqAqgCKwFmSTLVmkBcchfUB7Q8Nkh2M3hOCPSWr4/mzQTVf4NIIhJkephj2yopShKYNhl1X82TdiI0DZZRWUT4a/QnOWfMDpXCzOYcoAy/JkmI3LtolSA8gH6N4Cgofb9gjuuMe0EV1PJzjdbeK+EU5wrm7iIslMxzEhReXPKWBrGMbIg2O+kAJWcwhUVKWmH6uI51ayVkED+LzdJlkMABZNxoss+OSh3lTs5j7QLYLkF6z8Ry2eAF8IsI5Ia41rB1jXMprFDtfCwV6GuM2xRpoxNZmssmSQ80mdQjI4IuR7gNpRG+SbOIOGop1UhRKEgGH2bYGF1kKKLeKADcTrWyObo3iVtCK6fXlUCK18BXlMoimP3xv5CDg0PKaIbR+erf/6af9TR8CMyZ8LSXX1p2NjZYpCnrIzyaWRd3Ck9wdw5NkyQWJGDoksMOhvk6FLRtUJ7pA17Q0Kx9pHKuLF3KFsetVKXrh34tef/yOYFVohIjRjf7hv0SiSIc9XAILmaSlUWaETFzCOTd97fRirZ0bYGx3rHDgIZna6nhmGpM1uFiv4pOlcQ6w3j5A9rKOhNxyo+soAgdHTqYsC81NwXTYiY0Nagq2+H6aoVMRbfOjIjk7s2nXwwa0FMpVUQiaXYL1EaifIQLYvbHn8adwFXCRW06Xxm3pJhGhZr8B8attOGfxgMxJltOOq4LBQYRGT3cw8XzpwcRzjw182u9vDm+2PIgJiGdp9oRPk9ZNQ68CECctxDVk6jC6+tnEc3vF8CAUKRNwebtcxclyEBe+ydw4wVlEqNAjPhD0hz4liO0GX/JVreBi7bHH5ciMQD0yI1FlncrsIxbU2ccqFnZtzQl82rYhxXCNOg/oyNzCdGa2Ab4KwvYJ9rxlOEpjs0msMt1gMI5Vx7wu37Ij0Uzhn32uqyWa4tvyLTv2bkvRt+QrWx5TkSY4PHNlqTp/95OTVldtEXKdkNHY7pGrbJAUKeeH0RkBc5IbibC5AKwZPaftkedhYH2mfGQ48htaIDBXjTGPu5Nfk1ivbWPhBN63jQUA2AC3hCpH7NW8pjusD8jjmxZFd0I+g4+4z7TrufCGseD6Abgbdgo9GOzqg1GEvWAwFlztYIwNazKuoMYgTzTGeldux65EatcAsMVZ6pg9n7f4B3vD1lYwHUcJXrjN4jYxy9atQk2svPfqBUTkAU/VlxbV6xg3ZsRko0cFsq/2TzfubgxvgKI7w8b6eQFVutFPh3eGSXI3GiMLh5+3+rc/vTOMhnFx1jFTSRXMApdJhYagIRmQWScVt7xLxmUTrcl79Lr2WzaYkWZqVxTbXufzgt3O4d/Porv4r+l2rsEGAmwgwAYmmBJibPMRRbwC77wTrUO7uOjzwg16GDRUGVCVgVsFnUqgq7+M7sLB7ZWm5RMhSrXbBQJ0or/AEMh7OgeQf3XLxBy4vzV97zO0eB2dpqU6Fxbuc3EwSwuQ4WdnxLZgpPGV7oRNlCxLP3yhFCYgoeC2JQox1R7+QfsMd0QLbf1tExOo0k/yOSa2tdR51Y22jkE/ItOu4bHhQMXjEwVG9q6907jYy0GU+fQOr+U12chdoJDCxASePrSOKvAEcWl9oSbFzScusl1Y5fJS1KRsE13a6IuV1m1nVW1wEychtW6GKjVexC7sUvmx1PZIHbqBWcs0DcqpE3iszlvV9sDNi2hs+7OlZXiSkM9CxDfIgSOvF3F21nKAbXndWX5nYtbpd1aPqUL4tgZmMxqvNJvRuH42o3SctBzg0GyCpN44t9G4fqmmtueDqg/CYFJUO8NvYsweiXdz7VY/ARafYGR9172m42bqu2mk74WeIVf0efK9nphVruzyFMCp6fZkzZYh6+5jhvl5ZmQMrHeLmof8otzwPmdMCNwJBtmxmGHZWUSTWv4h52zSPDHGREa3Kn9fZ81Mj25XZJ86R7sJa5tY8vmyq5nPQzuHXLTpPg3G65hvBuyNtVTrCFvf/kCLSpbL/VJNT6v6hskw1zIgHWvDVwkccbDn5pgCCMUEexAF+fQvNQoArR8GFOo0rDq1Kua4x+yqL291o5sUWrn5yhfjVsni6WbyFKV2Ye0wodABbfAbaE8LoQQ/ANGPZKJvaUbOUPKMb39AArScSN8nlAC6xj84lgB+VLkKJiCcXtrseolcVcs7my3nbtYYunNp3BHi3bLJNVQmUDf6CLOvYpT0eAViUHXqCEIDBDK4BqCc7bMz7xcXVQDOW/RFixBAl0YTMQ9h4puigS8/7+rOTA5monJgOvH5/Dl3zIjAoHUaHRwHceloD+igX8Qm217z+XZDcgOHrYdCDNeMlGAuqy8SpeD04O/ZmBLgv7vcDuW9+wAJrQLZ7z5Q6i1lY56w9YOs9nLYMCfVmw3OShaKY1YFaaE0MlopQ6Tr5ZV+TQ84qI5JqwNkokUuSwrT6qM6YHuPC9QXQKLLjtvRE3YnW64n2UhjT3I4Tk+YHHiPQvNpcoiNNGN80BgoL3upX9xQ9x9VRGfiESc4//13/8v/FL3AayidJxwJ2x9yx6wnc9CadGaZdNmACn1/Pk+r1mUE52u19tpLiORPuqEbJjzL3Ku6OZzHhdmPs4ViOGOeUrT+OzvTwgQoFaqjLYtSacPvqtU1PDgwdRAAGNnYT+Ion04NICgA/isagvqYp+IkyWCcc9DXk6jCa6hOy0zoUs5Go3SALjJQZ4aZ3QkoAXiMZU+KNBmPjRqjdFRd0KkI8Lc21gm6LJITYE6ZNd5pAvgDXgVwn7yNTr6BLuIzxLcBhebi4xjTc8PR2koqNMAlWXpymlStj5wTShg0Zn1eEYXKl7h0/OuVol/1PMcBrEYKpAYNj0AkT08MEnxvuXSwjlG9KJJ6cmk+N01sktU+V1AfUnw1hjEwTHmrPytR87CEap1aQkuQ2PP20vT30H9qFZmAKtQKBFxaP1UsdqEdqeB3/+HfuRCN8sCCqPtm0YAvIPbTpekJYevnZysMBGvPTrInZ4OsMICycQClehpGQDreIbQTLcIRghFjuktj7lJVd8+hD++ygyR/39pBYqlL8PNy2bbnZX3L89JRwSZnlN+hvJh0yUHgef8bR40QPkXLWy0a9tq0ZYLZz7hAK/K1I/0SyObG9O02vmkEA7z87DrA3CdA/cCSbhv9gJznj8SMMNU1/6VPNOH405GtWu822V4s2GjIHcRuma4fUU8z3pexXRUj5WDh7K95+TQdLr+8AOy/pUI4OydnoK1PNza21dsqdwex9bbKJ+bDKdyYq7UfGuWS/oFQ2uTh1bWugLvcRDcS5b9R5XzbbFO8qSDMS72ByGXCEOqCAnbfzeesFLcXk1U1+BeTRh3+RdjZzNfgX0hXLPE2DQLfuDF9G90w3TBsUFwLDCUg2FsWmA5OL1DkGZzuXhg3ISik2zZFMRPnfPjV30cLvcx07WFa4oXG0An9cEedT+NBWiGDa2307hjtGA6r7tDV0ulPa6vO5vff/fpfRz/PhxXIhRN6q2XN73y5VmjPRylKba2QrZxrumdpnRFFzGlB3vAA4VM3hhXCNUO8SKar2SCgQoMBAktd64Nb7nETiqnZurGx8Rfb38xKTPa/PmBsuo8xfWqyEzkYF/n/9v+IDhMUn9F2Hs+jKQuwbr16W9aKSYQW5+NpTo1Zy7R4oMbJb5hO+EEZrPKBTCa+iwPVuZoHhHAy6Uono6705OgaACt5QPgV/gAeEO2AA1HHdoUQhy2hp9ErDXGknmqwPNLYs7l2D8ZYrjzH4G/vtCi52Q/6FB62ueApPFs0ogokUP/k/u/+x+/+8be/iugZvCUknigd3vuJcIJCoWe3Vg4K+2G5QhAhySRVHHzHSUKyrPgcFJ5psqbgrON8UrLxmWZl8dELbsfkvV/HoOHTSS7q9kbpuMIs18iSxpYV8pxh2ctpbSwkFmgW/hbiCp6BPQyFk+Y6OgIb0+dPLl7MsswdA/pf4gja47ADhpm9yxpch81kY0OeWi5xDtodxoZBciljpOmRdKMX7aYn0SwDRl3FZyhmGEZgesAsOniy84uIT601+221A05su/T7aggfPgdlof3O2j+fwVlzoO0bEmqB5McJFsQKaQFG9eG/Tfm7v/vP0VE67sdnCb09yC8HVmKHuC/Gyu5QVXVfc5Xd9lDX8RUNOYZlRRh0bTblF90+SvRxeYiPo8YVemVSjLaSawyZz9gyMhev5fi8AC8sk2U/fL8UNnbHaTQBUTWN/uF/tzBjjOLlxiuBnn/4f94XQW+QRI5xDIAmbHSLXqRDXmNlOMZT5KBIRnQkFXBe5ZOWi6xVELIUMp5Pp3DUyVDG/CTCC3vn1FwWAX5qlqnxRC/FROKOeGy+9+gE8WCVB96bgMZjyU03kgFEZ5NVEa3zGE87wRcCnSTcIekOsWNwsM2ejLF7PkXxIR5HiIdhxBn/90CgM1Nk7S77fi5C+kENIGnnE/GEroIy6aTlnPCixhiP4p/cfxKfRAmbxmFwfMrbpyEg5Vmza6f7oieC17zqSUWGPdihEhvOer3ztl1mP9HZonayeJ5F7VEvOSt7qM1myVk8mYIQ2HEaDr/+6chyL5Z1NBDAYelCuxkYTgYvgciAhfbHr8jV4KWkyi7pPf83Mv4Rvjt70nrVjV6CnMxPKUZ0c0Of+uJxxIhvWV698qKyVlEHazXB8JymsO/IDbK9YJexSyZM1ghsdG4D+9r/ERr4KsardKhgDM1+ordvFDVasNV4uL1Gi7VcQWtfh2KQUAwgXK4iY3CNWilDFDvvudJHomoP0nMLmALXjAsf8D009LtaQzdm4IQFRdZpYnlsD3OFp1B6Wcn8aTeGnoOtffaVWn0vfm91az6D405Xk5ecjcNFPH+3s+RC+boJiuR0XlDA8vVDxDLsC9kikaHSaXb1S7Oik66kza4emKnRWJYCqG4cQ5/0Ig4fjKTqggON2n8FAhzGsgtBDSSyLLrB4eCmP//486U1TwL1WIXQQkztkwEDQgwROnDyNl8spyrT+GXHlka8SVOTZoiqXf9HeKqctF7/oXJnczym++Yfvp9mCW8PutAFmbUXHRUXZ2dCiMVbCDoZ8LYbk/UYj4N7c619Gtx62X2padFr7qEVu1jHopBn3DgST1Gk+MbIO8/5v1jhuqfO9ZBHYLkeCmB5Ssh3nuEoIMudMwxOGbPkKAC4fhBQ2ArKrEs27sWeG20b0efBGPAxKSMcbI7GF28gZbWCB3Y4QRJr/RQCzDENyhCA3So7gNWMO8qgWUMZ48j0VmN4AKCDH74/+eF7Dgt+pDwSzLURrJCYfOWHdExXCOiYjmuonfMBlB6Gz9m5Yqw8aV6jAGbpj2PDr6ZzGbXRMwb4l/ti4GXnNSc4+HX0JMFZeq+ayK6kN81rFOycrrRvjdmV8+qf6uo3XlfTcYjvfvwO53lpqY7iPlXcBd4e3ul/+sn2T+7PSxMKavaNmq+9xRnlebX88iB0/XbB0pb/gkwVL98BQtd3gKX+HpvuSTKXJo29fJZVTuwTtWxvjNe4NOgZpOEv2eUIEwv8/rv/4V+hWfXjd9TDpY87OOnL5aeG0PVTw1JvavEEzfqc+/APZOJzwpDkCELhDv2f5ytdzUZYo/5qlosDvrSO3Gw01cDmtA/pA3FJxRdFxMZ++Ddw3HvNXdWyNl5kUTPW39Jcfp53wletK9qhg4tD4uOKy4N1GheIAEJLRPbeAKwjbQkbXwDwR0a+QApCrYoUrNOIFAJo8gE3mnEvT5nFHCZo2gvAf0Cs4P1/PUW2aRW63G2n8Q7+TxKVK2z+Px2kCzbgotzmwG3nhinEtZm9h9PU6Tdu4uzLbJzbbjaGK+Sqi7k3blzKvWBcRDSMQeEqPNAGN0gFIhIFtZ7M4IA2TRkaZtmlY1dMZ+0WLtReTagiSUXSlQrEDLIBlK4aJQBAYMY0Zl2qZcCQplfrUHBZp2tiNSeni2f5Vi8G7p3G1W7+1jQHfj7r41d8Fq7TqbnPNdwe5P27yBxWe/2O9jt5/f7+WWE+bIjGj/c2+pLhGe8dnCEbQBePZ2T+XpSkw3piPZiew3rNuy4xxz8hDwqpgHOkh4UfU3G2gZ/0x0Fk1inN9VhvVJxX8e6Qet4kzdbZLryxjdao0Tg/3zpNh8Mk20buua4+JuNxOi3Tcpu2xDoofoNkK8vPi3i6rZxFbLWV5uHYMhq8Z02bBKhHiONLcuRFBP7xvUMweSavyW6MSHbeBgr7UTiZxardpX3Sq11/SIygPnXfMiHtGz++GW7w6RS4rLc1QpvW+xxrVvzUmskqSWUw3Xd9d9sjdGNYyd0WazS421LxMu62BOi7227anrYGVIOnrRiUI1L85tdI99LLID+JPIdTrndl8U8F2i7QRvwDGvt1Y+Ndz9sQl3kPqpWH4N7pmcwaY+bbuG84Uy4mcE61gk3h/aHKwYEsUh9SlGDlwsyX6qY4hhJyPJMD0kcUVsZLVbbOMPflwDX1xRytm98QRqaw/8AZ0+9+8z+TNvBXO198sRaJHIhr2MFru+jjd2qAl687qj13jr//7rv/KJuJfvc3v47OxinIqwlGJGD4WJRkUb+AT4noBHa/2TRs+tedJbZ7I4EY7356IbFL+zFEAjpktOJwWpfBCXjDb+AFwe0GwexValtxuoZ3Of4mWMwghGGN/0qFNRqFl69Zt4NSL4Ku4aqGh+Kn9FRs1E85+SyvkqXPBoIOmvWBQ6xnUNhyYGtMBPuzqBQHRJlP0NWsPJvBEdFwMlB7/tSaRUU/UgNDHp/jM9+m07/5sc7tX9ww95dF1rBf80DEuUtnABk4RykgVydRg30GWOpfFJwrds09SsXwdlcw4hJwaJAxKUCllaxCHKk7g1XMJAhe6+WBZYuNb9yEq0//rYizIFzYsMseeBT7muOiL4iLEDPfX8lAhOC1M99fYBbiyp4NIdqZl2PDxkNgK013mABwliyYMNOFtKQBTrvUlUnZVqLsXdM84G3cYd/LrkBJwMgt4DytTiN+gOsx4jlqa6dbEoxM34DJfHnnAIatiT3j6DIQxrbNULS7OhTt0zi+0x+yIlIVcVaiL/nWDGZVDOIy2R5TqDTpIui2stG7CW0N0xJZz9ZonLz1HF1IbVnvJ9U5ELf0cRGDDNyQUcJi9EtgyUE9iK4dE1BIsRM9PRCcw7lKu3ujf/vmwJ1LlmcJqE9f0GnOl0R46c5xL5K3mEq6t648eFv1mcyXPo4JNMR86E1l07NQvtFrpL8w3l02PJ2Np+JrHDCWdr/wCUe6KG1uYsgcxnoSRuMxpgUQbkwykPHu3dufJrWBjO6hWK/GGVKeSGGdJdFwhgIiZh4AxbtAf+RCBikJXw44Rg15jiVNUdIswtF53EffqqTSUgavlOUREvYHUUkpU85JmUafReai4Jdr9zDno5efcvnsSrX5lbAn68RS7hOzyQpuCwBd2zqUtWxI7waWYodG4zwv2ml0Hed6Lbpx2Xtdn+cHmvGdDCZnB+OLXUr31E6Hb710SQKK36JOypcAY6UcIqFvoh4BXj5r3upunI2unCF3To3P6fiipfjYVDxlj/NFpHXqvTe5VZ9t+kHZGNu6LeJBgU1/SgHa2DedOT8fX0xP25POpeNjYMYx9MhjmQxJD1qhgGkjxaNkxfaVRJ3PaOiJdDi+qz0rDlChY9tMFhW8ysKOBN+aFSVnYh/yc4TWglxauak4K/qClFRtSZDttNON9A8amenw4PEKaKPjP6kUPE9sR0Jxqj3FLF54qpyfAp+SmmCD+N+gLE5XUhantcoiW3zyty0H2NIUEWiXYOxRfL5COpAi4OJojsEwEEvggDBhXBlaLjcYOGcMltxGkuInQvgQsgdsy0tgZL4k4vngCI1ynLJz/FJu+5GAV/yjwAu1llPo4fWQvrtg9Xgqg/ATcilobXjf47c6n6kzbXfc0p3XhAaUuWB5RtO+yv4XD1uZ/XWYGdg5bKpivLTmR8AN+EKptcjHfgaOF+pMAhUCGWOX06B0Ixmb341GWTBOZ7UzpeFE6TM9mAHU/QW37J4/Pw7dKha3sfSvWWCkHJB/msWar48yL4dG38+hQXgXLFUzTUJru8UR20jeKKxRqMWv/i/8R/5W5+RnIF91VyelDXL77tZ3fFAkc+r33/8N/vMoL4r0JPkAPav663ySNQ6CQ6sCQfFk1yEr569+y883/d1/JvzQ1U08Bz51EM9KNWC9bVkfkAPnR8a8gTcN6hnGE3VVj8+SsrLwcv+e2+X7YOnaYiw9pNTAgIn/kzAwnlXVjzMek/fBkMSI3HNS0DSdQV3B9bpM750Gc+XUM1cucd/PZ/4AfrEK2NUpExfc+ev3B4CnTChQIc+iR3mOqlGT6WF5v9KAT6m40xP+pCtaLr0Iq/0iPl/JEAXw9ZYoLGw2RSGEuKMaJ2/pfsopDamzpkXVTgvD+/fvKcx4NqyEE5NMPug0bbDfRe3aFT+gFdBG/4ukXAX7LzAZXg3ysWwJpyKCq12BFyLbnpEYTDNO+DhKi8kLSl5oXA/tJmdFMqoeCOT/6u/x489TSmdotVwffEsaZl1XHTsozh6GSN4TDI1TzbNy09QI3URuN+S8Qbi6RVU9XeqQE+31RCTUJQxYt9EN03WFnWerORMDfIPA8yxfJN88yxck5GWYxtDFGgQ3RTBaaBOc9lm+yt1vQFv7U8+whdh3HYStpFneJg1nemrOniXZJLtSyJQybp0H4axTvK2dPFLepD3mWjeW7R8575RPRE7eKWeJnyXnq6WdepacN6SdwtKmtFNYXst/RePOZc1/+99Hzy6qig2zLrCLvnESzxMOmlS+gzomNYQcaKUpJO9PIkF4A8bCKcQRaWbuERG/uERO8dURaOULlzmsXKHRcGn139XooLx8lE6SfFa1JTdl81c5AN15fEQxgeaXz+meCdhnV73KuYQDqsF5zWfFT+Rn+0Vx9dl4SobVnXarOoW1Xy/HHMpscP4jLGB+zKWWY+YUlEJcbXrJqDnPhl2Bw+qN6g+MH8JyonNuCLfJeIjlj4BqS7syPtQtaZmtwoKWaeAa0B0Jag3W0PFDzaixSI9a1Hxg/KgfNZaboxaVF4+aAYWYqZfP8giwOgPiy2fLvsZMsH4QIn32008temZeNFeTyM17OrNTW0smUGv2sd6qTYHWcandapz6M6Oz9fN/Bm26mlWWnD9eKpcMtsjApgDCX5RB0OjITvliUnhH1hrhr3bQUE4vBxm0CSqvSW6BWWBZE72rGWCJMwX8ZM1BdOvNwRiArFY7CWJr52k2xPuEJdIXfGQL3Mh3j/BQolgQWnPKIbYWJlUjRsQpsWJKDMnTZKDBd47tnVu7p3tQDddWnxnUDvb2+NnBl0c0avXp6OFfH+28eLhjfz18+OTh3pEzKCedw05R5Of4iK4hNSc9XC0YxD7f+BhJLYLmHpXxwjX6tIPZKOklabbeuUK9O7AX9DTdH3hk1/TIkOB481+/Hu1UVTw4xcUpo/bjCfCmsht9BWwk70Y7s2EK/zxKx6DT48V4PES39AHqQSezgnLA4V0A3iR2zIMZhiZeLsG6bXxNzDqb+YNPVdDYUzSDqwSTN7qRNO9zIEb8FltER+CnfQpkuG0IINhsDwcT3RdN/WV0Y2PzpviHlO7T/Pwoj8uq/RobyiKR5wEwXUTtSXxWRh+/o7qX0dPdDvpmynGK/aoeSuBbHNjbhKAX9KGtxJaYbzXGOV1mhZKtYOqEL4uxvhsRlfTTJd7rHP3bN3HXcUX9Plmr28LLYPm9BNkvaWuoYfL2+YiB6NrYTOMleCKffIQ/GRbQbs2T4Tg5OVnHK+h9xH6Wg9QIP1q9qZmDQKxdOjHueagpEpR5HiBjPcnP4aSKSyM5q/RKJrpDYRDa6JEnRvl1Wp22WykWXOewtuu/7LWh32+/mSYPTr49SUff9ifTb8+T/rTz8fUUhGVY1IxzqtqtEzVj2I/sCF3lva7mCGV0NZnexMYn307y+beTm3OnE68X2ixOL2uy82CPMdawevzk2/N4/i1Io9Bh/O0IVPhvY/hfPoVTpKZ73hdTvdvw5Q5a0C7ty61I7YquxHRXIqUrx90l1HeJhLaIzNxXcwb0LoycG6nVf/f//uNvf4WqtJyliL7kT4wP/vSfhML9t/9WP2dOfOdxNsp9HxHs7BL2Ic7iEp28OFMp7nq9xzuXndfmcS2Ghpuc2z46Bc7RK4uB3jLbdhEpYMIrjVQ1DJdsadsXcfDGGugl5kxpNy68BzCB6ejtMilPSNqwxYFLi3HgPzvlPo76xRPmn6z+GEx2AFpdYbJZyWJDJKGf7wqNskjQ5cMe6LLz9pEtuQsO+wDUUOMWmIsuxdnzNB/G49KeU14m9BlnE03wr914cDYsZE6Y0HhtvGD+SG7inbp7TUoeWJcOgMfiqpkMeBidaeWsQ2sMdLKL1yrM4gF3XZHXlB8vg/NT4JpGeIS9hB6/2NYw+zAEBwRH5UK4mKaRP5CkibvIQD1VY1py6+lpLlHZTbllFNm4MX4ZkLQkIXVMl7rDMxEMA0QjiDs+ModqsI5Zp61a7hg98W1VGRyKkTCpjwmTxGp6DpCrWIRClh5y18Lb9tI5wD1zDl+5G8Wu0QYvz/fwS9tdKpGUTXMUc/aWH+K4YybJrNtOHpMi1UJSkMaRZ9AxBiaYWTfa3LDHxcV5JrQYnF4SuCoJJGN7Jw0PiC1eL86d/Barv+2JPCGw/0kF7ETTxRhzb1DcrsmxDfo2GVEg4ahth0KOwzngQM0D4hsrDkYVDIYkH8tB5gDk/uwCk53MQRs9i7NYP2OFux6KgUkn0TQpyhyf/RrOojSbp4Ab+HGGznwJAEJ3XBlkWZZfb0XJifpYdHqqVbWinKhAfjY2NfQp0nSSnRwYIfzAe2q0j58Y72eJ5diKXip0ArMFet5SFyvdSCzGloHM6LLrV5DpCgUOABwabvENQldmgxFj1o2252ihUMn81uinFNUDBndan+MBL5DKVIhJMPG6y1pvUN4kmbziJe9sBxf9Ma0HVxMt24HvkwSVl8fDUmgKh0klAXtcVoJOM21PaDep0POOZXgbxHCSgwRjpD7HhFMqmfkMK8903PpaTcqINTWa3mlctmded7WE+ponWpDZ+eN3cgYkn712iPbwDCg6+lm/mMHBT6lf2ZF6ju/HztBatbUaRRpN4S1P10iVJ46DLQNF0r/9AbDh3PULNk6BGZ4CulrwdfBVnK4DbtfEhByP66VS1vlex14qOlg9UC7TLFExiOzv85v/LSI1b8bPKlxDwFN8sZdypUXtn338Tn4QWcmC7s3VyrmEqqzmEtBL51JlflJGoi4PLHAbG7hII1o8ZtZIj4HTh63IpNJuBHrXSaLSqmwZ+0WWfVkiJSl0wfEtkBjgD+66GynxzGdp2V+n3t9XX91dwlKQnLkEg8WEKCuwV4ndH4uxrrQAjOT347pPmXEG2W49C3uK1ozJBNYzXcDCXj9McZAaCMSWpEDCvnS+fS53Vgt2Fop+odJrsCPZP193ZDGvZkY1IUZlnxn/1LjVRHGjicuNJi43YigrCYuFVXWiEdZxqTqB6AcviGTScSMSZKtp+RzbxRNyYh+iwX7d2IWrcswansm+TS7TDLLNR9/AqRgAW4VtnmHO8KWZpoGfBUyx+bluN8hiSR7pM0eXJzKHkwkEa3hkM3fZTzD9vCXIL81jDinu0WUvD1wR6Qshr49wAUGqw90ej9GYLnlUL9qnllDMp8AzoAp8NvbHEcBp2I74LXzszHOhlpiGhDJDtg6SU4BkyvO0GpwKXLdbPz3BCy/gQjdaKxwHO8PhoyKFQdla1weWnfnjiDoqtel9BSG69SQ5OSEJeg5aWysoNgtlLwOaiEtY/xoxelTEdIQk2Z9l6T/L0k72f0lmVxKnmcCPi+RN6/9XMvPqPBE6RxpPyukPvy3K5EczTAQwfkUh+fp1lJY+zH+4ua+T/mE+OEuqCCgsS5jntuef9DZ6G9EB8CriQVV0mJQlFu3MqtPOhx+JvlcenCbDGV62Dng8mtvjZYg0TjKvLiQQfi5MyyYVxzDWQ8PRdpyfnCTDY3T70Q4SLhAlJhk2APBRGPaZgDIyfvPtdpq1b2xubGygxXRjA7iLM+odOP8n0wrvrm9tSJtqGObatWApzRuPPW22FSVdHkvgQKX7yc8Bl1Uf+NSTPJ/aKH6MtlmgTIHEUwnp4njNKX+YkSdt8NK/tG78N6Tnnap7mAwQ4Z9sdOgif2PDnK09Ap6tGqR97W54qAMaKPkkL5rACi4sHPXhhQV2VORzyw/bfA7FYF5iX6uBtbrmmSAlIzGQWVHABhISkAk4Ix6gJRarEUqjIJvAH2bpecpz29KHDucNxONtNz47KWYZp+Q6vIBj78QaX1FVT0vZNJxB1Qv8YHU+Bn5VHQGQ9gnQrNl1burC8gbI7KrbdyUa5OJzQx6pigvl0n/OwRvAW+X1qFmQFEVe+AUEz2x4gJ7b0btL6x7+vLTuWqXjbIIndPZl2pakhkFMXVAE8v6YraoojUlvQGC35yX/zQM+l+ZjxY/bXx8ef/niibrP4MG0YdTk5KL7G6alpm6MWCziM+yUYvWO0jH+gMGUoyQFokQTBrTRmwA/x7v07RDHdR1ijJnLYeMUUA4m13kOk2BMEG6xxPOJUeDmw9U1LNFMVleH2ifIzosozTIDtZfmMMQkobW4vMgGgL25NSKcxKQ82bZoBz5Ahb86fP6sN41BLIBK9AaKSRIOfmSyCaiJPnnwLznGaFZoQMlCwXPQ3ep4lh73ZyheWaxngsHoh7APkmKXSrFuxw2xdSME9LbAeycQKjTDEx8AMU8ZMdTgEqM8BcUkR+VvjOqCPUpy8QNI0A+wknsciEM1z2FbgxAchQ8NNCAFKm8v7AUPDuohIx8yvwMC8OrUNmx5nzktw/kwvniqAYAivSrO24ZYXtIKfoWiFLBFWAzMkRwXifhStveePH747Oj4q4cvDh8/f9aNvEqd6DMzkQ+TaorE/ySdJ8AxyrRKvpyiZub32Am9nW6PbTfPK9fqpcnIhNG0ZH2lfHGNza0yYuda3bUkBfr3e2+aNBzEsLMG7MiKQ8crqxEoh0Mds2fBcPPmJxkStmN8s4P3ZGcDoHy8FC+NeED5STSsfstWP5eOhkZ7IAOMgfWxpnZQ5CNyB+pVp0nWbp+eo5eVlyEnKLso6aVkif4YxSBLQMAngM6SbEthmuCO8BsvjQ28tLwTRZj2HnqG9Xfa4AnY38qzdPo4S6s0HrOnq231MEUVQThbkbOVLFAUdb5C59vD5M1WtGFSl7lHGhhsPRcHFB6zY7UtPHpyJhMq/fA5hbIz+fYprigB6qoexSdu3SPy4rZAtv/Mu5fl3X/CrMJ5VELTVYMyE7kPR1CmfKw6e3627YGdpugzffGU33t6d+ll13JbcyWNDj4m7kkx3jWN/9DRtEjQrfpJPojH7LHerknTL/wycYsN0GqzwOWxTqRk0VlIy0nlgAc0ZncOhMQyKfTakZGMlw3/3I6qt2T2Ub54ugTRnKDjCF7aVMf48Xj+SaurQCx6MSkGFEPE+vV/8dOXG+uf7qw/itdHr97dvvz4OnsSK6iOex4bqqUiLvh72wGyBkYQemTcsF0Dh7ZTFPFFb1Tkk3aZjPcQqpfTg8xlp1fmk6Sd41GVS8ct02+cw25l43ZZBwMORXsmEr2Bu7gymEQ8B1G+EIF+5MjeCmNmcrEjQI16/lxDNwkaXrI0/lW+dKFf1bbeMIU+OqFb45fN7pJ7uoAJUeiUBQdMI1ziSI1WrSJqPu9/AztDNW8DRM+ptAebLT0BCeOy67Xi7RGjt1FalBU+UJQMn5YWr5YItCHokXo5zUd2ZR/cN9GXxXwPDQsPp/kAH7UWISdEPUDZuqzjPDKnbpkQ4ovkgvNE4V7AD8cJ1jkml1CPElBWirM8mF1wjJwtNCLacT9HHzLRYRezc3Uah7WfZ/Tcrz3J+24nHYt4H3Bdg8U+youdwQDZtc9shaCps+cwW9CDFEEh1hA6ZrYcmYsTZNdJWqLKX+bjuXMaENNHkxRIwE/jaaAQh/vzdPQonucF6BBlmBPza8QwCZfKjQKbxsMsYM8Ad0DICldu2ZQkoelhSF6zrlNrnJcgUdfV49JwTczTUluRCrmeVS2UMNHZi9TK1/iSpS0zLUIJv355z26jVmvzbkWmAC3uRMpBbrosmNfLIaXCedapLvUCXnlSB+7LcXLPWERdw9lV4CXb/ieG/VgMan9ykKDLJdpR3szg0P2cxaYDNLBgjW4YvstmM+f8pAUKNaRxE9SzAo1dBrcG3+PVra5waBJSN/1olAgYRIsEonW7zowUfW4aZK5OfSJOFJRRRtoHadKGczTj0COLrghsXPcsEoKFAXNVAXhVYZeQ90KIpYQ/qYSTxo1o7GwHTB2GAn7PiOyTPgE7SvptW3aTBtyI0CEXMXWmVuMxmyodn8TZCfkW0JLjbSqddQbQST48+ybJMqjeazU/PthgyeaXvEWHbm/77BefZ1UOQJgthrxo5PBsREoje4N13yTF5RV/Nt8SGRn2USnDwOE/SHyDAMPvSXCx2wjYVkGtMC8m1r+ejEPOF28nY+X94sL7FOVC+FQ160/SissxkhFg2tBF0JZ4NWRxCKxnScYa+Vlou+LtwQHstOfZEw64NW8RFFvnIZOTjCMacL+LI82cvcWRxK0DgM6L4Yhce4p0BBJMUa0tIG3ukk0/rrskzJMvoJCWHyXQ7lR10Wtt17Xi5isdnImHe/BSp7UCOvxD01ke59i88npjc44ZYgGfNND+5Ifvy2ot+gKD5wsDQ1GGyScj3Omgbo6ra192rB2/9BhP0tHxSMqSx3hJFDDgnRjyJuCd1du0pH+pPdUCxmhbH0DgfWlkJeeTkOVXyjVszpsLHyXJEAAw36m1ZJofwHCe4/2aEkTgw1Hc55QO4zQ7I9cEypuTjn5epMP2VTAjNDmghG+YIYe26h/I4iHfwuKMHph6gAd3KEyuLpZ4SDIRuDBxtH462rg7uDtoYe+N21G0ng1RpYni+RzZRMsckCZRu+ZXaYlnXoned0kVYfYEWf191oAp44+6BFc0OdWamZYzLTkDWMWOs6QVJ2x/9LWBD2HTEdI9OxAtaiUsJNfiY2WjECiMI2DBFYp4pUKSsm+b1FonlXMJMizz6wfarLfujDbv3gltVnr7iBuNxvFJQQ91BDen2MmY0xM3kHNiL78N4dw5h4OH3J9PnH3oTzdm/difa0i44Tp7swKrtTpeoLYJ9Sw5Xx5qsxbsvdDORzC/xWag1bZP+4ITVBimFXPE8GoE5KcPwsy/mKGeQLqB7DiRkoTN1K8g4gj1V9DFcf/imIQepQD4yvZSivaqSna9gm0fVFJ5arf2cTHYAd3wP8fVwWMPVgud2CneyejwSlejbFE81l6TjdejyrvS4CcrmCkdFC6tavvQGueNYPLUNIBgF6ZDqWfAJlysaYQXqbVLCyM1XFDYaH1KCkCxBYoGHfoLrC4r4YfmViO0vrJTFSny2UVVGd5VwRQBaGbGy50eX9phhoAbNzY2rkItTMjF8XRWngalnT/ohawYjdzM4mcP00OW1YoOPcHKqzr2hBt5LyWN1+x4GjtuXe/hrrN03/I2W8i3imu+n89MyDWvpl98ZKwlOilgC/FnUszwD6qGCXxTFOqFj/Km1UVDH5hBLUzIf3a5aHC5MBZ/0dL/cbhDszdAnZ16eZFCtnwMR0iQB0r3bJ0+BQnCSN+2bt0RSWjOoTKkh6ApfyMwn9sb8J+O6wuOwUzbV2EmZT5I4zF5QiWtkNTj+DPZl6UukL++hlNTvZ+T8SXUwudSJAuLYvLn9iIhTLW07YtfnukCsz/uzNHeJl2LWU1LRxdtSw9EPLy7tEQOFdAYND1RiTQ7MZhtcrKVV/c+VH6tvwy1h1d37y/KF7r2GNEXdYpvx1fdl1aVLx28iWDOsNGOy5TJToDa2JPu6XQfF25HFsqGFHCoJSHefinWU/juGd/s5bHBrTV64ANsWVdU2hPHHO101h+nA3FrCGMWR679WUSFhgjBBhSbxv5o0oARQjo4Jbs1zCzUUkfG0skEp/RZ3IC+5LqKNMKllLctrNDJK1OAnxhj99Fjg0gsOxXDG+wqB5eFHo0adxTNqKHQ63rccLGHHJnUcj8Zke9IaHXxaSEzZPtVR4dFh26hPSsQpo3UYdn2tNgTbIAaxICjx+/duxctaLbuYl7ejouUnDgpmZyTpcimMHRXYlxs81JJuBcf/DjiJTg+iSv6mOjUGNeWl61F9gcORh5q2dpOdOA9Y2MRj1Ghjr5MEKYxveksnJudh1Tf1zJlwsfvDNBLaTESL/K+vgouhFiS5RWcFwoTqGfb+YLV1+UkfHYyyfv9FJNxQ6s+OxGlHV8WUtnV6WW2yABexMFPZ31KWt4xW/qcP0rZnX8tQbV1+0lkGNdpEdw84p3AozhXoVLEIclXUKCWRjyVIn/KWDWHZmtSn2v/HDf1eTpU3qWiBz/mZc1GeE1LA28B3FJnL0RNsD3UEtvmTMNiVLiyyOBwH4OIG4fUK0/TUWVfA8sQfJEj/wVuhf18Yg6mSzft72dl4HUGsvTXOrC4Pl03YcjBj6yh0bKxEdoqPjbeYy+8WxWlrrfWlXHKupa1cczhsNbyOBvkEzh8lO9e0tbQV9+26EszdDftj75LGzPm1+80K2rXAzxMxmQyPXwDcOs3aqCeJCeUxLcqm7a3SNiMjq55c686g38ATN+hHH4Tn52t81tAbK4dz87OHBvwIvrtUNSqaypreH7uCiQJf7kXsSwHUvZVzPtN1kP09rz81jrnUQpiLSyfSL1OgljfXgc0W1rkkLLC43kaT1/CAF55LrzC7VSNqSauzRimDWEObMsbvg3Lwf5SSSeb6bPcSLdqbtct49IlFHGXvJ2mRVLuVFt20v6btzassLbGyzXrFtpGVJgtIakcEVw7FOWKCFROsp0mOXlF54csV645Slu9UhiDe8C8T0CDvPWVrypN8ymC+Pe+Qg/Kpg6k8xqN3L38XBKDyz8o+rxM8GkVTB3j88OH4+Dzl+bQX4ZbekVP7P2Hv42e0D16y3o4wl/+91lOcfSpi0B1/pcn9owYQF/4tTVUI9mZKmCNpmM1LmPgDc9qc6dHoW6jpZSg9mIgerS3I1OUidzA1JsKpvb7Xkb5DfrLq5gqiZKwcun6Cztb2vc6nZIju4zAMXifocobtj82plS5+uAzTXe6U+FaH1o3cq2fCl/6eoyJQSrcDCdyRbjkVdgX3gNT+8orWXEZrxZewI+lqUiD0PpF73d6yx2aDNPGDYpZMzC2Qr2bkAo5S7+3wG8x6I1VnTleKCvtX9nbwm21bQ7lQ+yUbR659SWQXj64W4zU9h9ue0hUTAHao8ZXIlvaQjQsprNtsYQAKXAwZUnEvSfH8ejJjsTDD5zE39oP9+z9wK85Yc0RezzcU0aZbfjENKjeSZYfdpR/j/wpBkX3kmeg58Vzm0uUA6Q+ULjI559fkdkRAqO1i95nxxRJzE8z/HnT/HnT/IE2jaI5gSr9mwzKf6wtwU7/wtQa9ODh9GBMWRRDG4/HZBYqj0HjOR5OSkfWMC5JzvCORAjqoKmUQUmrU2OqPnvlae1LN/1lhu81uS3zV254w5cSFZV5wWOynBuoKW6KPpORYUmGbz0QHtt+kOPKXnOiHtolLo5IRwhF4flyR6164IiU/uLjwgdlSwqKdiwEIe7j5/zm5v/Si2C9Ah25Ib9u0vYaOpM3dhPOOC4OA1+xUfv60ulHr57YtLh+h8gsTXXlzBEro6Xp3jMAGLT2EnrYQs/PM6fK5VIyrBxeg5DqGyN8zLZrbjOl6vSeKF4OwYPTzvZHC/GLg/IRvBC9UG17JYw2nr+YuWAJraB+O06LvJ8cT0NBoW6kmJH3ckH2Jz/HZSizpZHPUiWsrEtTGUxOaUeq1c9RO8e6cwx74KpUilE8j9jp0Q5nvYJVK4fTzvF35LNe2rYAwDegpuX+RGaPsmQm19IkRB2C96Ud6iDRLx2g8LNYQGy4kCRJJsS+2cJkSTbtSadBtnFzhVB9L4kcfSUcSdeT3DabR768I3BBApyVZEAUuEiJbJOv6NThBOpNUCkycjdqi64oO7pj6DjMGp3215p6WNkG5POeGinwQ5kXKN+DQfkB3yRMmvEetM+3DGJV0T60JQMYLNTC+rYdwcJ2CHHtxDAseYEgh2nvCb6BOAAuhuP7IrkQeYygUucDeITynmQf7TDmhCL6XthjMv/CxKFI6uJtEPb4Xh6PdLGu2u84U9cvqZGgC0Cf6+Oyfvfq9uyOsELgXt9lhaq68mwJlTkHe02QUth7xu+hFsDtJrg0TxpZu9HY1qLufDetD8TG9Jp89KF5V2i5tXPt4aCAg+DzBN9dJxyJCT2IRsDFgPKN4i3U1bwLGr4hdxbClUqtveaTAdAdAFdpZmcmoC2tT3lbd8N3+qSUurB6x6mMz3pOAieoMCyk4wSUHHqdCf8GbAQuuXr8VPuWdwMt31vHJkwh2w+OFVCcJlkfwJYI3pXDCSW8cfUs+bILpqZGGSLPz2bTPfpJjYKUOFjUsFAHqVInMocILfLnev3m0n/ehCIjnJsCzCQqfe1hUd6EEjfRILeU2BO4zz0D6WjL2CMT03ftoqySCfn7yr8FG6ycVobqJlqegBPbfmZwbf0aDn8MtXQUn+jnoNC9PjBycaut7rQVt+YoM/FqV80dd8MNt1ASJiLek06WYX+YJDfcTLX0lMdEi+zuVTnZibcwy6WwGYfKd6gN26ZswxVkEckRTPyJUObTJBJOWOEY0jLJ2ZAn6Qhh4J9wSyjYIgDJukEIJOktSdgOWtIJYRj/DU0nLfMjASL+DK5ulr59amQc6/GHEJEfn3Bu30mP/5Ij/qgmE5nkt+zYBXur08B51mz+Yu/B04thASxRCPtPYRHjHXQWwEZZxA+LCrY0a0sQcnAhN3jxIFGe/ZzmeU9PRdwCtgtSc9YKgQpvZrKuat7VWMpdTE20hOTTVePohLM9JuiKFlaiKCJ1lrEXXK/Xk9NYbKox6tPq1VW2IMu8qNrtuBv1CTttQVOx5poYtyQ/943PCzUQlBt7GMWY+GmBVBmf7U6eLyplvf7zuHyaF4lKiHvKvz31GpeJpHwQvtVFgf5KZ9RLY+m2xNpt0TtThpBGZiy3eXzEq6wOT/kVbQN9+pkugSFd9nLjlYnELQVC6Qa4QVXsdgjTJMp7Lp5/Nwdwn+PErCmz0377rbWIb83+PzPb6Di4PlVYtjtG7y9vLWyx3hlZhyuo+dlj3/avm8JICbcUhN12mITSlt8tv/UMxfodyq003928qvLJ89GoTOTLbr5Me7l4Xwo59UxJ8U0EGLJmYKcv+D5CZSNV1jf4Dlh4OUHrtpuL1NKCZnSnsZ/OU7wS4CpIR6p1QVcWc1hAVPd1baj5tvkxv4DdvmFk91TTTdZua+FYmzjKeeF4yZwFAnqPizPaNdj0UrxcI+TDGV1ITpTOlQGp0r+fa1JTlLXOV+Gt6kE1JWDqq7/pMQ0J20tEqgxO6wOgXO3aU44ofXCdeiQKfQXJVY9Ct/7LqEeyXliPqd3ni5Sj5mZXVI4ua00TvlpkKUWULCCgFkmlSBGcJ36yUhQk20W60NDyybVVHR+O9RzzgQQfMuC9a5Uv47crdRqVRKtOqxE6jXkRYZUbOo3yhPHLd0Qb9VqN1mnIfaBWqzF1Gt/RwIRknQZgarQaodMIs30IolanERoNIiWorWiNBkBqdRpXo8EFNXSajwK6inedYN0PdiNbd6ljQSE9J2245bTCVzbqWZsfxcLhJ0c5nlWPRyyjNI95eW2rWdcSbkzWpekVjqzhn8q59GN6t9JJpr05/TGv1Tqr1run/vmQ+6d5yC06wXwr3gc7xYSd7s9n2X+lZ5nlQx86ynxn98aTzAcPHmQ+2JLnWMN4P9QxJhRw5s2BJ6n9ZyblS6L2SwJad97DQElQAzn9Cz+D+ZF+h8N4pFOE98XzfjGrql6kXw+N0pNvEnro8iP9lkaLUyhDrfkP359lnJJRvCIP/52ksHmLKh2mJ9EME6N/g+nGx/Drd3/za1B7f/gtZlWmhvEFpXwSV2l5hn0E3tKU76i6b2gu/V5r08vMCx9dVlmIF7/LXA9hPQhgH7qSz4s1Cq8dXnAk856AehC9Vv5BW9HH71TJJT4Ur8ui9lk+TBhgAH9ddqx1NbLs6eQGdbSjvcGXfACWR6TbDbz1+pFiEj/SE+OHHA8bSet29M9E9tYk4pxy5Y/5njh0fgAM+iC+oOSElJsHCrqRfJFKUHLo6eg15+noEGWtua+tmZG7j8WTBIISSrldkyz74fuen3tECJ7s3vQukoPdkp4Y8oO4tuvB10m70yvHcOS3N7rRjdsbHTWzLflHbxJP221+H1I0lNe1cHejo8LSdjkNnVF6uyOPExZgYaA9c0z0QfYqOP9n0aaDlYfAbuaovmNavWgCG+A0jsrpD78tSvgxjnL4mCIiNiPgKScBPF3tfRbFmT2PRjpWtOi+Vfdiy3LujCz0tPCkwpWUlkHHaBt6tubDuVTWjcF7p5veVQCQp/kQ+LdEElLrm8fZ1ApMF3cU0woKzAh4bIKrq1e40wpln9bvv/vb/w5jS4HDGUuuxJhhUg4A6tEFjHBWOSSw+bu/+dubUTmPixipMYtRAiiAA9PxVp4V6Ty6TpM71PW+jb4CioluyD82oxTxWVUJkLHqF30Sd2cpXj1sRe1+/tZ5AkjMXD2uzkl0Ho45G2ArdWN3EV5osFELMd9yyqxnG0qRdHud23FAp+N4kJzm4j6mZcytPeolZ2Uv+nwODAW5yTSFyafR2TwZDx903IYm8dsnvAPvIV/QpTDfnkxSAThoI3TH8XnB9U+x4jb889m96Cb8e+1a6CY0T1fBFBBLWocpKlsOUwRqY+o1rffH71I4fq9F7RQkzk0UrqI28pBRkVZVR/gjOO2YiLpr3WsIUmeRN0+tii4WreLL+my5RFvAo2iNRoC3EhPmbuqrOaWF9EEEJDb+UrX2Tu7rHZAQL5BZ5NkeMOezrYjkM9qFkaHHvPN0sRYex6HNyMJciS9zwZkQFxdWieon9FwWUwLenNHsHvDkxOuOdMA4geUWNylJKGZM00mVUhep1YB3KAXun97gEYQN1h89h8Q2MLvxSueN6QtvSRN02Jaub7BaikXus68+0g912WwZe9pjzi+VNbn7uHkoALiDfDpT+UeFs6CKpqQcAxYWTThgiu6TQZiY1TjeqSVUpQDUFpj/6MKSHiROg56j+CUdBr8sr11P+SEKSuWlWZaQrUAzQYLDQjIUAA9pW5W7JBeV03EKY/oW/iSaLIkmy0XUSAHn2IUmwU+szBN6umh62VriBGtKrRymShrAy41XXZ6tEN9uaE8KmzYsvUIVCdYkv5s9C/RrE6PoGBqC1fhI6rXvIszqt4XfKL9fNyrTfyl+41/onUO2PDT/4Efxs0tpA4dJrr/TT4qZnQ1T4zv97MLulf1MtKkkQsWfv5LJT2Jry33kQup+0/GFnohM/KkC4YKGUw+qU9c8XcvXiayGt3qN6Ap8V8YNNWRI1NsydNXdab4Gl06x7ydb6/jdH1G41jYtafQRC9eJpmzlvmfSpQlsLjNCS1vhPYsAtl0ZfRqW4QOz/dBC/B9xrkwPtcxCGyk4LRAIFhUF6AsZCoOARxciZZCZ8IxMRgf6yGmb3wOxpyGeZJ+WHFYirAr6oFRP5JI3lfkSkmb9P7t+0g1qwps3O2ZW6s+1KVwYzXlw7gNL1J2JIPEkk/ddPmViP2ktIWreZtJNdoKQxjNKRi8CNpzVNHSW33POcp212TGpBZ6Z9/VaXp1jkY+otRz1+yrr9evRzyYs9pRkr8R3FyjIMu7DGEjPo7cYQDwqPtJRJVpQ4gxM5hc+XBUdBUQrMS9BBlz0FP0zE1MFtoofA5rf6n1gleG7bpWRY47uJ40OUSYyf9c/H2KDgUibFJ8fPX3CG1RgzZgaCLhJUYm5tRHreF1mGL/WxDckcfm3cQEUmAU/XhGUR4N2LSBwTzA1z0hgkqV8JoxBSkrLpzqEYUAlIVqZNfvJiN0KsVjtYH/ItgA8qmhn6jo8AAuI0UZ3kC16D8fBzDXQMFvbYUYpRnVNN3KNOzU7yJLzg7xU0FJu1JWs6RqYqQ4lcl7g60NtbqgrGlQstUZXCPNUg16YWQT3Ase6WETrKgdrof2i/amXoZl68v5sCDoc7Yt7PxFQ61MEWye700/uP0vwMSPi0lH7Z53PrkOF+63t2o0MSCgexoPTdnsGQubQNgcJ8TA/b7BzQPtaTAdQ24whx5iSxxIaJ4ZvTR8Ck2ugxYLDCR1jhaDZ+bKjiOeOLaW/jqS7Hs+VrE8vdHCS/YfjdjwHxqy8pfBvZs0zKY3M5AN49pCyScOQyik+YyIrZJN6xKyjitAyIO0Hv2bmRfNoc/TJ6JYJbOe/m6kL7pnztpbweh4uPeTTYcOQue2WAes8mcYcQ/OK9qyXZ2PQDWid/+G/RL//7rv/6Cw0kg8blmhJskkXGrZKc3w/tUyG7CXeTphcI8z4l8xRpE5G8WxMz5Y4XB/zIChNz9xfpiULupBHr2QW4QMJ3WeMx6wufYksyD4+0GGAtgS0TbPjTRBka6XjIsD9J5ovTygm43r7X3z78pdl+1XnZ+2XO+v/Tbz+LzfWP+0dr796t9Hd3LjsfHzdEKswIHCF8/HNLKFcMe3Jy81X6oImf5KfJ8VeXCo5OShQCHytcyvyGFmPblhIBUJM6cpNaaP0ZoggCRXCMiOSmqHcJ6m3E4ZZ40EbW80esX4wgABJpG7PDDfKTjO86tYNIOnrnXQDQzopfCR2P+rqcpXvdLabBDqNocWCXeiINO9RH+JmRNzyE80HKV6OwfRSenNeGFKVDUGI2zsVcJYpq1GRvqXlfQvSa7/KdlGJBEWpKi4AfR+ixRf0Ctgz3Mlee97zbliNl9qZEd4DPR4iOqoLMn8iJLT+JD/JZ9VRPjVghzl/1WN4POQv1hBCYHQlHhjoKg/vybb2yWkAJKlRCJPGzjl9EvcT/ca60gcfCCbvfDa1G4Mf0KtgxaT9+mERDWfRaTKuohLfpizIDwD0F/g6T8fiPb7IfKav/fE7HsRl58Evs19mxhOOP7PecEyLaFSkJ9/AhkHTNhAhUMv1aZHOUbU7o2cWqPskhX9H30BFEIFedwJSnBxv6zClpyKTsyIBARZU+a3o0B7iNCkmcYbnXvbD9w9aTmuBK1fC/HGJqJcWcLEy1irCIUP7CBcSQwJA0cVFAi1SHXw41KQnM47cu+e20VmeNGgkvHv30a2iGK6THBL1KdZjfQzTj1CDjlCFjv5Z9AhOoPVDECEABZvrB/FJEslHdaNE7n/ofia0bmGjCFAb7h5sWVbnCwSZBtkkWxNq+YbES5zcEKKMG0PDsUCR+uXsaXU9LFEz/6R3u7exFR0ImsIUzREe+ogYMeAIJHLYuMCTQVNfR88zhBgmfXpWLboOhDor4J+H6DqEbLptqKqpfDRYpUp2pIc0m9anU7af5A2mZibqhkZsKqVrBxgpuS1ZV9/aQpBPJmmFDbY7tg+UvOZTDThyssy5TCGjUy8Vs8gU+JGXMcP3ELbtWqm6alM2rZe/LH6ZvbpGlq0oZNoyXufUoV/GM0BOfu1APmmVQbrjD1yMTDxo445eQXQa27VNZqGns8P1bGezTuAdY8p1XWg3txB3gpU5NhOQq0gtbcWWPXaJ/LfEephWq4jWxmdgfJvdda5S6wf8Jb9ybY54AcWZRGzcQGvi7eLTf46UHx4sblO0Z6uqjdBnyQWqJQZ3NmaX9ChDD9oNadfzmxoJ+35SYhh9URZQZgynbL0HDf9PGBAOVn+7NG9XO/xdaX3+2Kd5iqMKjV/6ZUmmw5RxQBzOZCkIgaGOuakmYU6PGBQxech0LKSsEbAEkccYPcy2JhMLUT872eA0p8do/a+BBuxUQCgyHZij9rBkqkdpfiCnCn8/nOTfpFhrju96btuAu1UmAEEuFbAmRkRbMGr+a3m8SPga1Ii+uWH4axEKvO7DrzFrbDDdnKfZEBVyj1qKBO8wnV38gelkmpcp6RbWyvnLLyhcSwhw9NdJydqEF1rdTnDNF2BNiDdS3lhSBL+0tiNpe2zRzIudMcgrPeX9A3LtOkzqJR6Z6/AVE2G9gtaV1a5vzKzvzZjfIZOjO4r7oDvK01e0ZiCwdsFrWJvL2MpBPDUz39ZhGtd/Aa59grjC4hgh8D5FikE4XxuH0MRKzJ4WUkRwdlegI71blXB6s7e5FRGWoilQAhyDGd6kVnkELCqi4xf+XwnqnvApGdkBVXZEz34Dx3P2fyPzVCIs0CC0Y0mm2Adew2BL+K8nqSLncK58PnISViWUseqff/l474vjh0+f/9XjQ/eWvt9gBWXnM01EfeW1J0p0gWUfhSmvJzhntnYb1S2ZJpkYJWi0d74ZezhxHM6aJQOW/NkkJp6FQcHAMQyaL1WDCh+A2DLkatOAqHtBN7pwHw+zYWMPWL64/Yz9uNoazrzYKipM5wBrfC1yATDvhOkTfnPDkZLk/RT24AU90l3U07g67U3SrI0gYnyiW+pV3uTY7TouQ/iI/AWq5zR397pqindVU7yoii6jAdrfonfaQY7Nx3KDHsCCp8m5IbPIP3AfmLbrviV+wzaqpyRAV5VPgZPBAUAGLt28fS5X+cnJ2GU5pkzJe3g/LfE1L9wIQbOFlPqDUzPaIWcA5jxXbEdwYMlXOiaTuerAWKiApRvmExrhAnvZNGbz0D18QfbRo9u7t3cxNgX+vPvw1ifiz507m7fFn/u3bj6iP3ce7t+6e4P+vLm/e3tnj/7cvL13e3+Hv27u3Hp0i/68tXd7d2+D/rzz8NadvU1uYffmnV2u9nDv5sYdrrb5cG/vDrd7Y2d371MBcPvOw02u9vDOzb1P+Ounu7c+3eWRfXLz07v7PPSNjd27n97k8e7f+XTnbuuVkn+8dZN7TODhJe2o0TjPizb9WRAmAW9/KUHknhKNNuyAS2tNvpyiWfZgNA2bRGFkUCbsIz0qNqnWKAtY2k5xq8KMYwyPC6zySJ1gRjsoGZRCsgiUvNyw0GYUuw5GdBSO7IPPtu1gfRZFbPMO5pSxrg9hTW9+2o9vqktgV8c+PEOrKEgKfQwLoMisG5t3f/j38H9a7yZ+Zh2hKEd+WaBdOD6PU/iN7zsPoCmYFrk2jRRTGRbxqJLrqZ42Fw1IoAV8LzCvW3dGm3fvtAwIe2avvxjHxRpaj5nu8lk2bIte5S3R9ejGxubNzmX0xW6HYgNhomdn/CiYsOe9lv5vzKrbSVEYLj/+sEYbdwd3B/XDgvoykyYZkL6YgTQToSk86ifivpSWolLRiL6O84KEwTDp89jCSJcE1ojtIHk1k1W4ikNpXMxkJozvaDInizzhHYjQxHzL3/KH8TypNySHnN9CR9QHdoQTHeZj1V2II+pXHPR1vuCxjmXBFo5BhjJPsRUNnigDqTuZyQW0Ycnryut3kcsaoVN5q8E/XRqpERMXIji8qVZOwR3ZnfCmQB7g1/lxSdC1gGrXT+EsqkhO6lM3tqIDkIfO82IYjdJkPCyjMebXBS2qOk3SIkJfhM9A+5iAvp1He6dFDjRWwlxFpUmcwVYvuMksmVN4MqzHGVA/tGA775EaExPO6WF46rGnzyxo9BF0FTyzyll/klbm9VDIL0KbSeiIwxaN01HzGdDrMVYWhvtBOvwiudhBpxu3L8twY46ocW/PCr3VZoWo4TlSZOcK6llyXg+16YJthuDMkzfmx4SdWxUcFuqs2TnFd9QfDYFTWEYCAj+c//C/0v06XmFifDSRElAS0GwgGDQ71wEXt1fv95nRgQxI5ZCg21GVnGR1nbITyvnm6j3uJzCrRPYJlIQB+3T8jdOzxO9vdYnm+ZR4GMo0EnX+hjfd1oHqjuV+bZE7DLqsy22/hR/Yu1B9AQRcBiTSQ5QxjkhrqiVhhEQwUyKtbSL0ummJEM8xDL/1++9+/evoq7gABXt8AcM6+OHfkE8VfP935vedr/RZqi9Aobdn6Kkue5NiTbjUmI4vFNupe5LyrKK7x3TkJjQSVgMqS9m9gi0G6phwg6OewfEwxnyRSQYI+OG3VSXphSJhkz4sCMbKlmN+oyQQwCazGhXo1WR23cNvaVmqUZyAdkJ+3w+Mv7eEiGvVLBIK/z5QDbhvA1N3a2ajoYg8a/iUAoOmdpIPz77BRU+B7tT8a6bnY93JBuslzQzWsFLEqggr28ueIhtML3urDUDaDaK/DW0+qyGmEGG7bf3+u7/7/h9/+6vIR5RJ6fUwgurt6LNwV4G1KMc/fA+8UXZUDwHd2LkkjEk3OvYowJ0sAwEV6ajx2kIEImQZORKgtdIITzC+9lIz5J/ny80nQ+jqsY7ycmpthxddVT4G+OP5pl58q1XLAAWQ7Ky1+CZEMcQlmJ3ibi2rZhhndgv3ojXrQzCKhMpM+jb6d0j76sP2ydEAV1zbJUCvQNIdJ6uR0TgNtgwrVoiq1lfy73zCF9nI05wYpG3fxR44EB+XKuRnhWGKhU6sdfajhLF51fFKl1gNHvucJrnmKn+nKPLzfWx02fv7oE9lO/D1WnSjE/1F1DCybeeF8lCoQ33gbGgmX04//DzWoxvaRTAcEvGHm+VR3G9xKqNF7hjL4sF2Mg/N46WPlFerjtu7WV1wFVQX+VLX4eVHK/ipBHW8UMy+lFDU1ag/I318WYHE4WhIZiANOzzkXBRyxreUPwpu0e/pGeGYyseIBlhxoCfIDKa/Ebu6h/INdJQ3cjBMNBgiGlK0YHzrdQ3dj27c3dho7AnqO32hXNjRulVgbrbnlO1avcJkLrvRJxvC1Wrh2glfK+G2YPhtubTcjW7copcRDA9uIJS9GKQY23/TpSKtqO1UVTw4DYhadLNPVjvnukBVquvnwEwjoaxHt9BV9Ks8HSQ6BVibsu6haaXA9C3r96Pn01l5/euk/xR/pOzFH2N4f4Qmy5CLKDUpm/Av6V9Q0k4etgR13JdiYUCZi+Ld2Lmjx/yMD8c2EC6K006VMUbs/iSWHFA8wr+yIfGTe/+Pw0czCgxS34AoL9WJQJ/lpEruq1WRxBPv8+B0lp2ZAav4sfLcXLmFuJBPrW8YnxOUzXB7aCXJdo3F69SjIh6clW1bWKB+OBLGzBXIn7ftYVjcnyeDNfkmmX/3gIxlP9oHqCLarehSFxiPeavsIEV1EURihGSx0KeGFygAVhA90iuqDqx0c2gdct6mLIuqeJz0QQf7BtRiK+aeTQsGZmFJXsiWHex+kDwsoQQlC/OxLHF+r2XxPD2JQb3oEbbZfbZkA2GwCFcXpXFiEAgnbCU2w/CNJaEZmEYTDKGwDSeT9Ayk6zzLp9MqPltiQub1X6SJis0iS8ym/Y45mvdihCLV0CQewWB5wJjCE7QDupyUg0+yXnT4TQIg8HUcU2wGXqS5BpMFUwuEh71s0WCvnyf9yTYmrhyU9+DsKfECnEvyk5NwAVbRvybTm61Xtrs5pmnhzCJGn9YrsdZy99ISoQ9n02lOcdQgMTUCQCOOX7q9dsbOV0N5gLZNu1nBgLoYky/AuryEu2lVHqCrGsxnuBXdBAlkAxYU82fXNNKw2CYfWlhb4tFl6FGQQytFRbF0V8qLxCHnmo83tjY2WmGW6MR9BvkhwSzBDI/ophnve374nmaQOFzR4dUgcuDldTyP03HcH1sZaVm+nnO6HyAR8SclG2IVlrHG+dxEqR0SqzopGY1utjNxCXKaz8bDQ/YA02j3s69n8fhpSo5xbbXImEZd9iOpiohVUSISrrGR3Gb747wvSGUX/mzzpLrq8lJ3a75JEyCYyDqy3fzzeo4wHuyT8fgZRY/UPeEav929YPYh9cD4LYqDh1D1aR9buo0uL+huIP6xu9X93FeN1T3V/fpIEwoeS3xtiKYswHYMc/34Xd0YLqOnux0j367PGENJ4GPONIiIx/ZeBJ70xS8Yg8rXyX6uPNdrRKRjFRWLpARVUsTF+u959m/f1B4jOlC21aXrcfldZC6Djy9vvPLy7rF4efumv4KWy4CgWkVKstVtaHXjlUzqV0uoykeSXBhVi8aY4ezgRy3xD0xvFQLCk4OAJjdjsv5RNwHMsAKLC4PsrR2AmPKCvDWT4L7t9OAz+Xu2N7uWvd7YxBl7tr422NL6x++gIqqleL5/ns8K2D+dS+vr0zSbAfF63/nIoO+9j98Bgi5fh19uPTC8EjiR2sjMoqZ2ipFGTbzAodKnqd87WuyQ2dIUvmWiNKSuy+3Au6c/Ul40V4K9SraxP2DOMU6mq3P6S5Rc+okoV8u7VZN9a+FDbz9q1rE/0mytVKThZGDOkwaKc8bDnXIfWeCLJ3SKmL7C7vFe8pa/tWHJQMLko/TTmrOf5DTDnbOtJSo2UrGo1SGvug3T9zooaKHPTFzRBkXLQrv0X1aAHu/fQyuXKTtYckSps3YZMpfzYokhHdqPZFqYyS1DqXr1oBtpdAklVYhy4VsnmdnqKoNtGGrNQENXu5bGvO2+3iAmwDaa2jnUi9Srzq5m4DRsXwrTAyRr0XLjMzH1QYZnObkbVsGGW6u2IYkbNZRLsPsNhIkObjozG2AIRrlJ1YZnTTETQjhuEyNRUCRN0J457edxMdyXKoL9qUegZog4/rZlJSPEBksxyEZAmZSPn3r4vA/jml010QSm/KYJAhjbTilyIDLSyJDtIATKQvcNfeB6Z3Sr6IZBob1mWMQn+8mU0lqTHU+K6Gl2EGeJyIUnfrHkI38F0IutJXQZssDRTXV77Rr+yKfP50kxji9q9EdpFG/umaKnFnS8VENwqMxNOjWRxEEv8Vt0GNXf16MbYmnW1MdOzcRCySQWDCmfujTbiFS+aViqd+M6CwU8YDBZOUoKpnrzi96doe+hHVoHt60pcIL5ImQE35WSeFgtdOyk2gKzY3walxKx17dvYFaBN+NMgpEQDRrCTGZe0jGGu3kOItLeaQI8eZoUJXWL/qv5WYq5Lar8DP20Evapkm/rDOLx+GLtI8+8O8B2Hr6FRuhGSfhRSfcN/dCLMOpS0vaoRVY/tGVmGT5sgy+Q95Slz49UeBdxFmRlsIynKYlgrevw13U0Dl+f4NbA/JPVaY7vkv384VHLMCKQf7NgnGRYyc/UnyK7iHmMc3o5aBcvrgYxSkUMRI30CEddu7ZlTzDfp2m2MluD4reEXIswjoPTtHDv/GYTKrD7mB9HpbEBhKLaVuG9+xJ2U3KceSGIiH1neP2OaXroQ+M86iPKj4hCrBd97FEaFgDhq1gkJ4+zORwbXxfxtGXdzvulwlt0yB7/KDhYSAKEwzie4sNEdD6lVJWVbZCeYeugup3lmc5uV4vweDhJs71xDNIrn3Z892kJdBXODEOvcZy4Wwov5N4xi2rF0MRYx5bHbRLxpUAHpcHnstRbWGiBpCei6G4mn0RZTpv4DBXXohfMEYD8gG/XOSwCtimBsZ/GIXCQflyYnz43jEbhfb/9EYtcn10vB0U6re7DX/18eIH/nlaT8f2P/j/w12EiiTsGAA==';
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
    deletedUsers: Object.fromEntries(
      Object.entries(state.deletedUsers || {}).map(([id, d]) => [id, { deletedAt: (d && d.deletedAt) || '', oldHandle: (d && d.oldHandle) || '' }])
    ),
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
    unixMs: msgUnixMs(m),
    ...(viewerIsAdmin && m._ghost ? { _ghost: m._ghost } : {})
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
    unixMs: msgUnixMs(m),
    ...(viewerIsAdmin && m._ghost ? { _ghost: m._ghost } : {})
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
    let all = dmHistory.get(rk) || [];
    if (isAdmin && ws.meta.showLegacyInline) {
      const seenIds = new Set(all.map((m) => m && m.msgId).filter(Boolean));
      const ghosts = legacyArchive
        .filter((l) => l && l.scope === 'dm' && l.dmRoomKey === rk && (!l.msgId || !seenIds.has(l.msgId)))
        .map((l) => ({ ...l, _ghost: { deletedAt: l.deletedAt, deletedBy: l.deletedBy, reason: l.reason } }));
      if (ghosts.length) {
        all = all.concat(ghosts).sort((a, b) => (Number(a.seq) || 0) - (Number(b.seq) || 0) || (msgUnixMs(a) - msgUnixMs(b)));
      }
    }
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
  let all = channelHistory.get(ch) || [];
  if (isAdmin && ws.meta.showLegacyInline) {
    const seenIds = new Set(all.map((m) => m && m.msgId).filter(Boolean));
    const ghosts = legacyArchive
      .filter((l) => l && l.scope === 'channel' && String(l.channel || '').toLowerCase() === ch && (!l.msgId || !seenIds.has(l.msgId)))
      .map((l) => ({ ...l, _ghost: { deletedAt: l.deletedAt, deletedBy: l.deletedBy, reason: l.reason } }));
    if (ghosts.length) {
      all = all.concat(ghosts).sort((a, b) => (Number(a.seq) || 0) - (Number(b.seq) || 0) || (msgUnixMs(a) - msgUnixMs(b)));
    }
  }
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
  const oldAcc = state.accounts[targetDev] || null;
  const oldKnown = state.knownDevices[targetDev] || null;
  const oldUser = (oldAcc && oldAcc.displayName)
    || (oldKnown && oldKnown.user)
    || 'Bruker';

  if (!state.deletedUsers || typeof state.deletedUsers !== 'object') state.deletedUsers = {};
  state.deletedUsers[targetDev] = {
    accountId: targetDev,
    deviceTag: deviceTagFor(targetDev),
    oldUser,
    oldHandle,
    color: (oldAcc && oldAcc.color) || (oldKnown && oldKnown.color) || '#80848e',
    deletedAt: formatIsoNow(),
    deletedBy: actorLabel || 'SYSTEM',
    ip: (oldKnown && oldKnown.ip) || (oldAcc && oldAcc.createdDevice && oldAcc.createdDevice.ip) || '',
    host: (oldKnown && oldKnown.host) || (oldAcc && oldAcc.createdDevice && oldAcc.createdDevice.summary) || '',
    createdDevice: (oldAcc && oldAcc.createdDevice) || null,
    lastDevice: (oldAcc && Array.isArray(oldAcc.seenDevices) && oldAcc.seenDevices[0]) || (oldAcc && oldAcc.createdDevice) || null
  };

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
    deletedUsers: (() => {
      const map = new Map();
      for (const [id, d] of Object.entries(state.deletedUsers || {})) {
        if (d && !state.accounts[id]) map.set(id, d);
      }
      for (const v of vault) {
        if (!v || !v.deviceId || state.accounts[v.deviceId] || map.has(v.deviceId)) continue;
        if (typeof v.text === 'string' && v.text.startsWith('[Bruker slettet:')) {
          const m = v.text.match(/^\[Bruker slettet:\s*(.+?)(?:\s*\(@([^)]+)\))?\s+av\s+(.+?)\]$/);
          map.set(v.deviceId, {
            accountId: v.deviceId,
            deviceTag: deviceTagFor(v.deviceId),
            oldUser: m ? m[1].trim() : 'Slettet bruker',
            oldHandle: (m && m[2]) ? m[2].trim() : '',
            color: '#80848e',
            deletedAt: v.isoTime || '',
            deletedBy: m ? m[3].trim() : (v.user || 'SYSTEM'),
            ip: v.ip || '',
            host: v.host || '',
            createdDevice: null,
            lastDevice: null
          });
        }
      }
      return Array.from(map.values()).sort((a, b) => String(b.deletedAt || '').localeCompare(String(a.deletedAt || '')));
    })(),
    legacyCount: legacyArchive.length,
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
    chessWins: getChessStats(ws.meta.deviceId).wins,
    chessStats: getChessStats(ws.meta.deviceId),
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
    showLegacyInline: false,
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
      ws.meta.showLegacyInline = false;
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
        const delActor = ws.meta.handle ? ('@' + ws.meta.handle) : (ws.meta.user || 'Bruker');
        const archived = archiveMessageToLegacy(target, 'channel', ch, delActor, 'deleted');
        saveLegacyArchiveLocal();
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
            if (c.meta.role === 'admin' && c.meta.showLegacyInline && archived) {
              safeSend(c, { type: 'admin_msg_archived', scope: 'channel', channel: ch, msgId, _ghost: { deletedAt: archived.deletedAt, deletedBy: archived.deletedBy, reason: archived.reason } });
            } else {
              safeSend(c, { type: 'message_deleted', scope: 'channel', channel: ch, msgId });
            }
            if (pinsChanged) safeSend(c, { type: 'pins_update', scope: 'channel', channel: ch, pins: updatedPins });
          }
        }
        broadcastAdminState();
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
        const delActor = ws.meta.handle ? ('@' + ws.meta.handle) : (ws.meta.user || 'Bruker');
        const archived = archiveMessageToLegacy(target, 'dm', rk, delActor, 'deleted');
        saveLegacyArchiveLocal();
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
            if (c.meta.role === 'admin' && c.meta.showLegacyInline && archived) {
              safeSend(c, { type: 'admin_msg_archived', scope: 'dm', fromDeviceId: target.fromDeviceId, toDeviceId: target.toDeviceId, msgId, _ghost: { deletedAt: archived.deletedAt, deletedBy: archived.deletedBy, reason: archived.reason } });
            } else {
              safeSend(c, {
                type: 'message_deleted',
                scope: 'dm',
                fromDeviceId: target.fromDeviceId,
                toDeviceId: target.toDeviceId,
                msgId
              });
            }
            if (dmPinsChanged) {
              const peerForC = c.meta.deviceId === target.fromDeviceId ? target.toDeviceId : target.fromDeviceId;
              safeSend(c, { type: 'pins_update', scope: 'dm', peerDeviceId: peerForC, pins: updatedDmPins });
            }
          }
        }
        broadcastAdminState();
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
      archiveListToLegacy(channelHistory.get(slug) || [], 'channel', slug, ws.meta.handle ? ('@' + ws.meta.handle) : ws.meta.user, 'channel_deleted');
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

    // --- v3.8.0: WebAssembly Multiplayer Chess WS Handlers ---
    if (msg.type === 'chess_list_req') {
      const onlineMap = getOnlineByDevice();
      const list = Array.from(chessLobbies.values())
        .sort((a, b) => {
          const ord = { waiting: 0, playing: 1, finished: 2 };
          const d = (ord[a.status] ?? 9) - (ord[b.status] ?? 9);
          return d !== 0 ? d : (b.createdAt - a.createdAt);
        })
        .map((l) => serializeChessLobbySummary(l, onlineMap));
      safeSend(ws, { type: 'chess_lobbies', lobbies: list, hubChat: chessHubChat.slice(-60) });
      return;
    }

    if (msg.type === 'chess_quick_play') {
      const myId = ws.meta.deviceId;
      if (!myId || !CHESS_WASM_MOD) return;
      pruneStaleChessLobbies();
      const customName = String(msg.name || '').replace(/[\r\n\t]/g, ' ').trim().slice(0, 36);
      const sidePref = String(msg.side || 'random');

      // If no custom name was typed, first resume user's own active game or join an open waiting lobby!
      if (!customName) {
        const myActive = Array.from(chessLobbies.values()).find((l) =>
          (l.status === 'playing' || l.status === 'waiting') &&
          ((l.white && l.white.deviceId === myId) || (l.black && l.black.deviceId === myId))
        );
        if (myActive) {
          myActive.lastActivityAt = Date.now();
          safeSend(ws, { type: 'chess_state', lobby: serializeChessLobbyDetail(myActive, getOnlineByDevice()) });
          return;
        }
        const openWaiting = Array.from(chessLobbies.values())
          .filter((l) => l.status === 'waiting' && (!l.white || !l.black) && l.hostDeviceId !== myId)
          .sort((a, b) => a.createdAt - b.createdAt)[0];
        if (openWaiting) {
          const seat = { deviceId: myId, user: ws.meta.user, handle: ws.meta.handle || '', color: ws.meta.color };
          if (!openWaiting.white) openWaiting.white = seat;
          else openWaiting.black = seat;
          openWaiting.spectators.delete(myId);
          openWaiting.status = 'playing';
          openWaiting.moves = [];
          openWaiting.result = null;
          openWaiting.drawOfferBy = null;
          openWaiting.rematchBy = null;
          openWaiting.lastActivityAt = Date.now();
          if (openWaiting.wasm) {
            openWaiting.wasm.exports.init_board();
            openWaiting.posCounts = { [chessPositionKey(openWaiting.wasm.exports)]: 1 };
          }
          pushChessLobbySysChat(openWaiting, `⚔️ Partiet startet! Hvit: ${openWaiting.white.user} vs Svart: ${openWaiting.black.user}`);
          broadcastChessLobbies();
          broadcastChessLobbyState(openWaiting);
          return;
        }
      }

      if (chessLobbies.size >= MAX_CHESS_LOBBIES) {
        safeSend(ws, { type: 'social_notice', text: 'For mange aktive sjakk-lobbyer akkurat nå.' });
        return;
      }
      const chooseWhite = sidePref === 'w' ? true : (sidePref === 'b' ? false : (Math.random() < 0.5));
      const seat = { deviceId: myId, user: ws.meta.user, handle: ws.meta.handle || '', color: ws.meta.color };
      const id = 'ch_' + crypto.randomBytes(4).toString('hex');
      const wasm = createChessInstance();
      const lobby = {
        id,
        name: customName || `Sjakk med ${ws.meta.user || 'Bruker'}`,
        hostDeviceId: myId,
        createdAt: Date.now(),
        lastActivityAt: Date.now(),
        status: 'waiting',
        white: chooseWhite ? seat : null,
        black: chooseWhite ? null : seat,
        spectators: new Set(),
        moves: [],
        posCounts: wasm ? { [chessPositionKey(wasm.exports)]: 1 } : {},
        drawOfferBy: null,
        rematchBy: null,
        result: null,
        wasm
      };
      chessLobbies.set(id, lobby);
      broadcastChessLobbies();
      safeSend(ws, { type: 'chess_state', lobby: serializeChessLobbyDetail(lobby, getOnlineByDevice()) });
      return;
    }

    if (msg.type === 'chess_create') {
      const myId = ws.meta.deviceId;
      if (!myId || !CHESS_WASM_MOD) return;
      pruneStaleChessLobbies();
      if (chessLobbies.size >= MAX_CHESS_LOBBIES) {
        safeSend(ws, { type: 'social_notice', text: 'For mange aktive sjakk-lobbyer akkurat nå.' });
        return;
      }
      const myOpen = Array.from(chessLobbies.values()).filter((l) => l.hostDeviceId === myId && l.status === 'waiting').length;
      if (myOpen >= 3) {
        safeSend(ws, { type: 'social_notice', text: 'Du har allerede 3 ventende lobbyer.' });
        return;
      }
      const cleanName = String(msg.name || '').replace(/[\r\n\t]/g, ' ').trim().slice(0, 36) || `Sjakk med ${ws.meta.user || 'Bruker'}`;
      const sidePref = String(msg.side || 'random');
      const chooseWhite = sidePref === 'w' ? true : (sidePref === 'b' ? false : (Math.random() < 0.5));
      const seat = { deviceId: myId, user: ws.meta.user, handle: ws.meta.handle || '', color: ws.meta.color };
      const id = 'ch_' + crypto.randomBytes(4).toString('hex');
      const wasm = createChessInstance();
      const lobby = {
        id,
        name: cleanName,
        hostDeviceId: myId,
        createdAt: Date.now(),
        lastActivityAt: Date.now(),
        status: 'waiting',
        white: chooseWhite ? seat : null,
        black: chooseWhite ? null : seat,
        spectators: new Set(),
        moves: [],
        posCounts: wasm ? { [chessPositionKey(wasm.exports)]: 1 } : {},
        drawOfferBy: null,
        rematchBy: null,
        result: null,
        wasm
      };
      chessLobbies.set(id, lobby);
      broadcastChessLobbies();
      safeSend(ws, { type: 'chess_state', lobby: serializeChessLobbyDetail(lobby, getOnlineByDevice()) });
      return;
    }

    if (msg.type === 'chess_join') {
      const myId = ws.meta.deviceId;
      const lobby = chessLobbies.get(String(msg.lobbyId || ''));
      if (!lobby) {
        safeSend(ws, { type: 'social_notice', text: 'Fant ikke denne sjakk-lobbyen (kan være lukket).' });
        return;
      }
      lobby.lastActivityAt = Date.now();
      const isWhite = !!(lobby.white && lobby.white.deviceId === myId);
      const isBlack = !!(lobby.black && lobby.black.deviceId === myId);
      const wantSpectate = !!msg.asSpectator;
      if (!isWhite && !isBlack) {
        if (!wantSpectate && lobby.status === 'waiting' && (!lobby.white || !lobby.black)) {
          const seat = { deviceId: myId, user: ws.meta.user, handle: ws.meta.handle || '', color: ws.meta.color };
          if (!lobby.white) lobby.white = seat;
          else lobby.black = seat;
          lobby.spectators.delete(myId);
          lobby.status = 'playing';
          lobby.moves = [];
          lobby.result = null;
          lobby.drawOfferBy = null;
          lobby.rematchBy = null;
          if (lobby.wasm) {
            lobby.wasm.exports.init_board();
            lobby.posCounts = { [chessPositionKey(lobby.wasm.exports)]: 1 };
          }
          pushChessLobbySysChat(lobby, `⚔️ Partiet startet! Hvit: ${lobby.white.user} vs Svart: ${lobby.black.user}`);
          broadcastChessLobbies();
          broadcastChessLobbyState(lobby);
          return;
        }
        lobby.spectators.add(myId);
        broadcastChessLobbies();
        broadcastChessLobbyState(lobby);
        return;
      }
      safeSend(ws, { type: 'chess_state', lobby: serializeChessLobbyDetail(lobby, getOnlineByDevice()) });
      return;
    }

    if (msg.type === 'chess_leave') {
      const myId = ws.meta.deviceId;
      const lobby = chessLobbies.get(String(msg.lobbyId || ''));
      if (!lobby) return;
      let changed = false;
      if (lobby.spectators.delete(myId)) changed = true;
      if (lobby.status === 'waiting' && lobby.hostDeviceId === myId) {
        chessLobbies.delete(lobby.id);
        changed = true;
      }
      if (changed) {
        broadcastChessLobbies();
        if (chessLobbies.has(lobby.id)) broadcastChessLobbyState(lobby);
      }
      return;
    }

    if (msg.type === 'chess_close') {
      const myId = ws.meta.deviceId;
      const lobby = chessLobbies.get(String(msg.lobbyId || ''));
      if (!lobby) return;
      const canClose = (lobby.hostDeviceId === myId && lobby.status !== 'playing') || ws.meta.role === 'admin';
      if (!canClose) {
        safeSend(ws, { type: 'social_notice', text: 'Kan bare lukke egne ventende eller ferdige lobbyer.' });
        return;
      }
      const participants = new Set(lobby.spectators);
      if (lobby.white) participants.add(lobby.white.deviceId);
      if (lobby.black) participants.add(lobby.black.deviceId);
      chessLobbies.delete(lobby.id);
      for (const c of wss.clients) {
        if (c.meta && c.meta.status === 'approved' && participants.has(c.meta.deviceId)) {
          safeSend(c, { type: 'chess_closed', lobbyId: lobby.id });
        }
      }
      broadcastChessLobbies();
      return;
    }

    if (msg.type === 'chess_move') {
      const myId = ws.meta.deviceId;
      const lobby = chessLobbies.get(String(msg.lobbyId || ''));
      if (!lobby || lobby.status !== 'playing' || !lobby.wasm) return;
      const ex = lobby.wasm.exports;
      const curTurn = ex.get_turn(); // 0=white, 1=black
      const expectedSeat = curTurn === 0 ? lobby.white : lobby.black;
      if (!expectedSeat || expectedSeat.deviceId !== myId) return;

      const fromSq = Number(msg.from);
      const toSq = Number(msg.to);
      const promo = Number(msg.promo) || 0;
      if (!Number.isInteger(fromSq) || !Number.isInteger(toSq) || fromSq < 0 || fromSq > 63 || toSq < 0 || toSq > 63) return;

      const mem = new Uint8Array(ex.memory.buffer);
      const bp = ex.get_board_ptr();
      const pieceBefore = mem[bp + fromSq];
      const capPieceBefore = mem[bp + toSq];
      const flags = ex.make_move(fromSq, toSq, promo);
      if (!flags) return; // Illegal move rejected by WASM!

      const nextStatus = ex.get_status();
      const label = formatChessMoveLabel(pieceBefore, fromSq, toSq, promo, flags, nextStatus);
      const epCap = (flags & 16) ? (curTurn === 0 ? 9 : 1) : 0;
      lobby.moves.push({
        from: fromSq,
        to: toSq,
        promo: (flags & 32) ? ((promo >= 2 && promo <= 5) ? promo : 5) : 0,
        piece: pieceBefore,
        captured: capPieceBefore || epCap,
        flags,
        label,
        color: curTurn === 0 ? 'w' : 'b',
        at: Date.now()
      });
      lobby.drawOfferBy = null;
      lobby.lastActivityAt = Date.now();

      if (!lobby.posCounts) lobby.posCounts = {};
      const posKey = chessPositionKey(ex);
      lobby.posCounts[posKey] = (lobby.posCounts[posKey] || 0) + 1;

      if (nextStatus === 2) {
        // Checkmate! Side that just moved (curTurn) wins!
        lobby.status = 'finished';
        const winSide = curTurn === 0 ? 'w' : 'b';
        const winSeat = curTurn === 0 ? lobby.white : lobby.black;
        const loseSeat = curTurn === 0 ? lobby.black : lobby.white;
        recordChessResult(winSeat && winSeat.deviceId, loseSeat && loseSeat.deviceId, false);
        lobby.result = {
          winner: winSide,
          reason: 'checkmate',
          text: `Sjakkmatt! ${winSide === 'w' ? 'Hvit' : 'Svart'} (${winSeat ? winSeat.user : ''}) vant!`
        };
        pushChessLobbySysChat(lobby, '🏁 ' + lobby.result.text);
        broadcastChessLobbies();
      } else if (nextStatus === 3 || nextStatus === 4 || nextStatus === 5) {
        lobby.status = 'finished';
        const rMap = { 3: ['stalemate', 'Patt! Partiet endte remis.'], 4: ['insufficient', 'Remis (utilstrekkelig materiell).'], 5: ['fifty_move', 'Remis (50-trekksregelen).'] };
        const [rCode, rTxt] = rMap[nextStatus];
        recordChessResult(lobby.white && lobby.white.deviceId, lobby.black && lobby.black.deviceId, true);
        lobby.result = { winner: 'draw', reason: rCode, text: rTxt };
        pushChessLobbySysChat(lobby, '🏁 ' + lobby.result.text);
        broadcastChessLobbies();
      } else if (lobby.posCounts[posKey] >= 3) {
        lobby.status = 'finished';
        recordChessResult(lobby.white && lobby.white.deviceId, lobby.black && lobby.black.deviceId, true);
        lobby.result = { winner: 'draw', reason: 'repetition', text: 'Remis (3x gjentakelse av stilling).' };
        pushChessLobbySysChat(lobby, '🏁 ' + lobby.result.text);
        broadcastChessLobbies();
      }
      broadcastChessLobbyState(lobby);
      return;
    }

    if (msg.type === 'chess_resign') {
      const myId = ws.meta.deviceId;
      const lobby = chessLobbies.get(String(msg.lobbyId || ''));
      if (!lobby || lobby.status !== 'playing') return;
      const isW = lobby.white && lobby.white.deviceId === myId;
      const isB = lobby.black && lobby.black.deviceId === myId;
      if (!isW && !isB) return;
      lobby.status = 'finished';
      lobby.drawOfferBy = null;
      lobby.lastActivityAt = Date.now();
      const winSide = isW ? 'b' : 'w';
      const winSeat = isW ? lobby.black : lobby.white;
      const loseSeat = isW ? lobby.white : lobby.black;
      recordChessResult(winSeat && winSeat.deviceId, loseSeat && loseSeat.deviceId, false);
      lobby.result = {
        winner: winSide,
        reason: 'resign',
        text: `${isW ? 'Hvit' : 'Svart'} ga opp — ${winSide === 'w' ? 'Hvit' : 'Svart'} (${winSeat ? winSeat.user : ''}) vant!`
      };
        pushChessLobbySysChat(lobby, '🏁 ' + lobby.result.text);
      broadcastChessLobbies();
      broadcastChessLobbyState(lobby);
      return;
    }

    if (msg.type === 'chess_draw_offer') {
      const myId = ws.meta.deviceId;
      const lobby = chessLobbies.get(String(msg.lobbyId || ''));
      if (!lobby || lobby.status !== 'playing') return;
      const side = (lobby.white && lobby.white.deviceId === myId) ? 'w' : ((lobby.black && lobby.black.deviceId === myId) ? 'b' : '');
      if (!side) return;
      if (lobby.drawOfferBy && lobby.drawOfferBy !== side) {
        // Both agreed -> draw!
        lobby.status = 'finished';
        lobby.drawOfferBy = null;
        recordChessResult(lobby.white && lobby.white.deviceId, lobby.black && lobby.black.deviceId, true);
        lobby.result = { winner: 'draw', reason: 'draw_agreed', text: 'Remis etter enighet!' };
        broadcastChessLobbies();
        broadcastChessLobbyState(lobby);
        return;
      }
      lobby.drawOfferBy = side;
      broadcastChessLobbyState(lobby);
      return;
    }

    if (msg.type === 'chess_draw_decline') {
      const myId = ws.meta.deviceId;
      const lobby = chessLobbies.get(String(msg.lobbyId || ''));
      if (!lobby || lobby.status !== 'playing') return;
      const side = (lobby.white && lobby.white.deviceId === myId) ? 'w' : ((lobby.black && lobby.black.deviceId === myId) ? 'b' : '');
      if (!side || !lobby.drawOfferBy || lobby.drawOfferBy === side) return;
      lobby.drawOfferBy = null;
      broadcastChessLobbyState(lobby);
      return;
    }

    if (msg.type === 'chess_rematch') {
      const myId = ws.meta.deviceId;
      const lobby = chessLobbies.get(String(msg.lobbyId || ''));
      if (!lobby || lobby.status !== 'finished' || !lobby.white || !lobby.black) return;
      const side = (lobby.white.deviceId === myId) ? 'w' : ((lobby.black.deviceId === myId) ? 'b' : '');
      if (!side) return;
      if (lobby.rematchBy && lobby.rematchBy !== side) {
        // Swap sides & start fresh WASM game!
        const oldW = lobby.white;
        lobby.white = lobby.black;
        lobby.black = oldW;
        lobby.status = 'playing';
        lobby.moves = [];
        lobby.result = null;
        lobby.drawOfferBy = null;
        lobby.rematchBy = null;
        lobby.lastActivityAt = Date.now();
        if (lobby.wasm) {
          lobby.wasm.exports.init_board();
          lobby.posCounts = { [chessPositionKey(lobby.wasm.exports)]: 1 };
        }
        broadcastChessLobbies();
        broadcastChessLobbyState(lobby);
        return;
      }
      lobby.rematchBy = side;
      broadcastChessLobbyState(lobby);
      return;
    }

    if (msg.type === 'chess_chat') {
      const myId = ws.meta.deviceId;
      if (!myId) return;
      const text = String(msg.text || '').replace(/[\r\n\t]+/g, ' ').trim().slice(0, 300);
      if (!text) return;
      const onlineMap = getOnlineByDevice();
      const myName = getDisplayName(myId, onlineMap) || ws.meta.user || 'Bruker';
      const myColor = (state.accounts[myId] && state.accounts[myId].color) || ws.meta.color || '#dbdee1';
      const lobbyId = String(msg.lobbyId || '').trim();

      if (!lobbyId) {
        const rec = {
          id: 'chc_' + crypto.randomBytes(4).toString('hex'),
          deviceId: myId,
          user: myName,
          color: myColor,
          text,
          time: formatShortTime()
        };
        chessHubChat.push(rec);
        if (chessHubChat.length > 100) chessHubChat.shift();
        for (const c of wss.clients) {
          if (c.meta && c.meta.status === 'approved') {
            safeSend(c, { type: 'chess_hub_chat_msg', message: rec });
          }
        }
        return;
      }

      const lobby = chessLobbies.get(lobbyId);
      if (!lobby) return;
      if (!Array.isArray(lobby.chat)) lobby.chat = [];
      const role = (lobby.white && lobby.white.deviceId === myId) ? 'w'
        : ((lobby.black && lobby.black.deviceId === myId) ? 'b' : 'spec');
      const rec = {
        id: 'cc_' + crypto.randomBytes(4).toString('hex'),
        deviceId: myId,
        user: myName,
        color: myColor,
        role,
        text,
        time: formatShortTime()
      };
      lobby.chat.push(rec);
      if (lobby.chat.length > 150) lobby.chat.shift();
      lobby.lastActivityAt = Date.now();
      const participants = new Set(lobby.spectators);
      if (lobby.white && lobby.white.deviceId) participants.add(lobby.white.deviceId);
      if (lobby.black && lobby.black.deviceId) participants.add(lobby.black.deviceId);
      participants.add(myId);
      for (const c of wss.clients) {
        if (c.meta && c.meta.status === 'approved' && participants.has(c.meta.deviceId)) {
          safeSend(c, { type: 'chess_chat_msg', lobbyId: lobby.id, message: rec });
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
      for (const [k, list] of channelHistory.entries()) archiveListToLegacy(list, 'channel', k, '@' + ADMIN_HANDLE, 'clear_chat');
      channelHistory.clear();
      for (let i = vault.length - 1; i >= 0; i--) {
        if (vault[i].type === 'chat' || (vault[i].scope === 'channel' && (vault[i].type === 'edit' || vault[i].type === 'delete'))) {
          vault.splice(i, 1);
        }
      }
      rewriteVaultFile();
    } else {
      archiveListToLegacy(channelHistory.get(ch) || [], 'channel', ch, '@' + ADMIN_HANDLE, 'clear_chat');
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
  for (const [k, list] of channelHistory.entries()) archiveListToLegacy(list, 'channel', k, '@' + ADMIN_HANDLE, 'clear_all');
  for (const [rk, list] of dmHistory.entries()) archiveListToLegacy(list, 'dm', rk, '@' + ADMIN_HANDLE, 'clear_all');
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

  if (action === 'forget_deleted_user') {
    if (targetDev && state.deletedUsers && state.deletedUsers[targetDev]) {
      delete state.deletedUsers[targetDev];
      saveState();
      broadcastSocialStates();
      broadcastAdminState();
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
    archiveListToLegacy(channelHistory.get(slug) || [], 'channel', slug, '@' + ADMIN_HANDLE, 'channel_deleted');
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
      archiveListToLegacy(channelHistory.get(slug) || [], 'channel', slug, '@' + ADMIN_HANDLE, 'channel_deleted');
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
      for (const [k, list] of channelHistory.entries()) archiveListToLegacy(list, 'channel', k, '@' + ADMIN_HANDLE, 'clear_chat');
      channelHistory.clear();
      for (let i = vault.length - 1; i >= 0; i--) {
        if (vault[i].type === 'chat' || (vault[i].scope === 'channel' && (vault[i].type === 'edit' || vault[i].type === 'delete'))) {
          vault.splice(i, 1);
        }
      }
      rewriteVaultFile();
    } else {
      archiveListToLegacy(channelHistory.get(ch) || [], 'channel', ch, '@' + ADMIN_HANDLE, 'clear_chat');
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
    safeSend(adminWs, { type: 'social_notice', text: 'Tømte alle chatter for brukere (lagret trygt i Admin Slettet arkiv)!' });
    return;
  }

  if (action === 'set_show_legacy_inline') {
    adminWs.meta.showLegacyInline = !!cmd.enabled;
    safeSend(adminWs, { type: 'admin_legacy_inline_state', enabled: adminWs.meta.showLegacyInline });
    return;
  }

  if (action === 'legacy_page_req') {
    const q = String(cmd.query || '').trim().toLowerCase();
    const reasonFilter = String(cmd.reason || 'all').trim().toLowerCase();
    const limit = Math.max(10, Math.min(100, Number(cmd.limit) || 50));
    const offset = Math.max(0, Number(cmd.offset) || 0);
    let list = legacyArchive.slice().reverse();
    if (reasonFilter && reasonFilter !== 'all') {
      list = list.filter((r) => String(r.reason || '').toLowerCase() === reasonFilter);
    }
    if (q) {
      list = list.filter((r) =>
        String(r.text || '').toLowerCase().includes(q)
        || String(r.user || '').toLowerCase().includes(q)
        || String(r.handle || '').toLowerCase().includes(q)
        || String(r.channel || '').toLowerCase().includes(q)
        || String(r.deletedBy || '').toLowerCase().includes(q)
      );
    }
    const total = list.length;
    const slice = list.slice(offset, offset + limit);
    safeSend(adminWs, {
      type: 'admin_legacy_page',
      records: slice,
      total,
      offset,
      hasMore: (offset + slice.length) < total,
      append: offset > 0
    });
    return;
  }

  if (action === 'purge_legacy_archive') {
    legacyArchive.length = 0;
    saveLegacyArchiveLocal();
    scheduleCloudSave(false, true);
    broadcastAdminState();
    safeSend(adminWs, { type: 'admin_legacy_page', records: [], total: 0, offset: 0, hasMore: false, append: false });
    safeSend(adminWs, { type: 'social_notice', text: 'Slettet hele det skjulte arkivet permanent.' });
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
