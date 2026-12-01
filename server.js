const http = require('http');
const https = require('https');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const zlib = require('zlib');
const readline = require('readline');
const { WebSocketServer, WebSocket } = require('ws');

const PORT = process.env.PORT || 3000;
const SERVER_VERSION = '3.8.1';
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
      safeSend(ws, { type: 'chess_lobbies', lobbies: list });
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
        broadcastChessLobbies();
      } else if (nextStatus === 3 || nextStatus === 4 || nextStatus === 5) {
        lobby.status = 'finished';
        const rMap = { 3: ['stalemate', 'Patt! Partiet endte remis.'], 4: ['insufficient', 'Remis (utilstrekkelig materiell).'], 5: ['fifty_move', 'Remis (50-trekksregelen).'] };
        const [rCode, rTxt] = rMap[nextStatus];
        recordChessResult(lobby.white && lobby.white.deviceId, lobby.black && lobby.black.deviceId, true);
        lobby.result = { winner: 'draw', reason: rCode, text: rTxt };
        broadcastChessLobbies();
      } else if (lobby.posCounts[posKey] >= 3) {
        lobby.status = 'finished';
        recordChessResult(lobby.white && lobby.white.deviceId, lobby.black && lobby.black.deviceId, true);
        lobby.result = { winner: 'draw', reason: 'repetition', text: 'Remis (3x gjentakelse av stilling).' };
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
