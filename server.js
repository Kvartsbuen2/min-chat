const http = require('http');
const https = require('https');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const zlib = require('zlib');
const readline = require('readline');
const { WebSocketServer, WebSocket } = require('ws');

const PORT = process.env.PORT || 3000;
const SERVER_VERSION = '3.8.0';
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
const WEB_CLIENT_HTML_GZIP_B64 = 'H4sIACkKD2sC/+y9a5cjyXUY+J2/IqeanAKmATSQeFd1F1n9mmmxe6bV1TOUdthqJTIDQE4BSHRmoqqLzfLR8Vr70MoSST1IaSXb6x2uvbItWfuwec4+fI7nn/APrH/C3hsRGRmvTCSqaihrz4qaLmRmPG/cuHHfcfe9h588ePmbzx8583S5OPrGXfzjLLzV7N7eKtrDF8QL4M+SpJ7jz704Iem9vU9fPm6O9rLXK29J7u2dheR8HcXpnuNHq5SsoNh5GKTzewE5C33SpA8NJ1yFaegtmonvLci9TqutNZPOyZI0/WgRxVJLtzqkM3VdLLsIV6dOTBb39pbeKpySBHqcx2R6b+9O9qL1RRKtsGwapgty9GDupXfvsN/fuJukF/j3G45zEEdR6ryDX47TbE5mzaUXrg4c3tdh/j4JAzLxYvjkTtyg25E++V4c4Puu23NH8nvoE953O91uV34frtYb+mHU9Xpt6cM8OiPYQ7ffHXZ96YPnp+EZgS+9ds/tjcWXKA5ohY7XmXRI9jrZTPJP7sAduaKtlLzFnoNJQEhHftmcxOFsjt+m7rQ77SvflpuU4AzHvfHE6ymfgnAJH0btUW8k+vd8HxYMXvdHg/7UVV+LSfaGfdcXjc1iQlYUiF6/7ylvRY0OGZFekH0LAEHp68CTocVeizpeR57+uRdjJ9P2BBYLX14iDnzgvHMm0VtY4h+Eq9mBw2AHIHx76Cy9eIYI0T501l4Q0O/w+xKq4TZpQOHgguPPnDAQdtrtb7EeJ55/OoujzQqgd+bFNYFhdfadonj2CeHJ308B55tTbxkuLg6cvRMyi4jz6ZO9hpNcJClZNjdhw2l66/WCNNmbhvMimkRpBCW8VdJMSBxOpaZgZoA9nf76LXuJwJkuovMDZx4GAVkJULSgUYBGECbrhQd9TxcEgID/wkrHBNAwAmDAsDfL1aE84eBsfujQ7U0fz84PWYN3PnBeRmvYOM4Hd7D9lD2oAOuPsoEtQ1hu4+02MIoFS9MI0LGzfusk0SIMssL0My+rTo2+8hbhbNUMAYwJzA1wlMTsw8xb42yyYeQI4HR62UsKm/MYS64i/MtgCVNdktWmOUlXfLKi41W04luFw6s7yBrLpp6/4VOLvSDcwOhG6ntzrvner5fAjlKgIhzkpKBu4o/o3d/ECVZaR2EOrUIwfrFJ0nB60eSUXP1I4ZfMY6DouLMy4E1ibxVQuJroaOuIrRUOUKoPVeXhj/ErfXHO4Txqw14uBoCzICk03kzWnk8XvtludUUXsIea63Cx4Osr99Rpia2m9DdstzVUgub0RRWLPR6PS3dA+SpSol3fEVusC5sCLJOQbf18IE671XGTBuuZPYjVy0BzQMkwkldj/Ow0qAvw35pOpxpgW9EmDTyYhbUBpOVSdX4EZjBU4MGLAmew9Ng01ptFQhw3AVZkitwIYV1/55RcTGPgQRJe4p3T/laDEnT4GSEapICGHSjt9NV37dbQxdeMjCapl24SGT0EDocr4F5Isyr5GRrUB2iD03GviDPIq1h2dteKroMMXa1oURmpivGnn3BCOIfp021GDDIqgbIEnTLuqX6o1AqQucvoLN3/GYmlDxrwYEkPizFNo1TG6FpA31ZwRAK+qt2bLVK+pl7axDuB2YMJccfj4sKAFFs75FMoa+KdY9szRg3A4+rzZMzY1mbyuU57Q3845bxDaw40HFgc2y7KD9Hy7dM3tk8ft0976/m6ZfNURv5ddlkpDS/YI9bNealBb4eNI9VqJfPoXD5+ZdJllHaSNI5MPFIPVLaujAlkc8FRYYOMqtLP6ziahgtC+YU4WiRX4wCMVhbehCw0lsClB3Ux5M2VKmicnsWfpxdrFF+hgb1XDWu5hCwA5zk2X5c3q84EFmC5eqa0FfTkEBKMLhzGuPry1tPZ1aqgyUlyp+cWL5hZ8WAa+ZukDLKsBBXoTD5A8Bz8kEbISxz63zd2fFDKjl+B4bgKoy6AWJXGMKHww0U08RbO8WoFBX0CslLqvO98ukZ+z7nvxUkuLzYnHhwUcfEJILB4jFg8smFxt4AhF7S3Okwo1WpOSHpOmOCcyYk6S2aKo/Fs4tXaDYf/f8vt1wUc84kaZFeit1Ip4FwjDdq33EG30x/nTHEwIX3BVkt18XDX6/YC13V7Mj8eDIOxWXfD1kir3fG7gevntf3RdBj4Rm2qyYpWu5N0k/lieHQf1S/QDFAnjjHnUXxK10g+WLTOZDUDNGaoQ2AnZQxrTBYeKt/yLk+YJpB3x/WCKglxB4pGI3vrtkvZC96URrO5imVHnUaByqZQ++M4PwAyFCC4utLmZiNq4nCDOFqX7EEBsGn4lnAlXbhKSMqJhTpnvhPo/1r9fl0bgtsvHIKxOyaLyD89VAsnPhwJCxkBsjk3oYa3SSNJnYcblx5+jHbYWjo4AIoxOQ1T/kwXPFvsQfVKzXS+WU6MvaOKrtnhwjUNtGG2jE1UxOtrcBW6bqFhKjgAEM7ARki3ajZ0lUk7r0BPMyoMTqMYCONmvSax7yVkO/t7qUPhYBrGSdr05+EC5Qc++iZQGsAesSCw+ULpgL8pfitHe23JBgZjBeyTM7YB0r2CxF2miMnVjnzOVXQvDLtW3hnFmitgFiXQYn65/vdbGhgQnzodQROpUl0ckF2diyqEr1U8o1BZezEMq4ocpTC3Bdjcz5aB1qazPwDMnqY3qiXL4F6NcyqVqqTWWsxYVNQc+1reXoHQgz1gQZmuSsdb+7Cq3UC0lolk5gFMB5S/JotFuE7C5NAqBucNAr+tSXidIgkvCJf1w5vpebOKgSTBERXMSCGpyXQhMopSpadJYyvqjpFQD7fpAbloRRICbPZV9GFWtZfcYCuiAsZ2RZdaaTq11Lo1CIbu0M8oU0zeUKVLGf02lDIlYu5IEXM1MiSI984EcCSBGofMWfOCTSKKobFbw1Ymp1g2YMluvREUxvEwZc5u+4dWDoGxkI/ZysdkxhiPdInbHZXqIuwbw9hUf5dycQaTFh626wpqYK1CyaEgWcWNygHxCzejqo3Vq5R0KNvUBddAluv0ojkHyFbVqTGMUVgjynaPBKML0tUzL1yhk0kKBWEeTMhCW29mZuObqoQgQOWrCUbKPtXEGiEHClM59kN5UWLYs3tWe3Zvq4KgQGkkG55HV6ZSGeG7FIOn7jDa6g0sFGi4hQIVkxXaTUASX6dz5VrX65I0SaGMg4iiRRCdr27GkGCIsW6v3XA6w1EDzkvU6nQGhepZa/le32AKgu6AVBUZTL6gV2bhkAyEZVY3BWZVDAF0H1xZvcN21A5HiHm2D3HWXavyb1eziyr0bRUaryKqldhzGK0kfhRzY3UOhJs+u2TMvuQrsIOtCE+PdRwCH3Wxq41fqrpVUDU7pSdg6ZFq75F5me10stITkp5/5WeqvUPupLbD0corWjS0pW4PomKyzNUhkrHTICTZIRatVlsV7AqH3mV64vKD7NZg4k5cYtA11Chr6qZ2FaX9zannL7VZF2rbGTvymJCAMyFT/GlhQgzVojZBJMe55ndHloSOXTav4ShK1ZG5DrOgaIESkjm86nS2l6PKMpk1Y4RVCWdknZ9mHlEp9lZLfDEllXRebGjWfaYbXTr9bJ+ptehjfn7Jzj6csjfJGaBYkimQ5TZAflovLppp1FzaNADWc789UsVW1C8xhzCZGWT7XQYcLygLndkopgsvmQNPPpsv8ASDaUg+T1DoMX53QKRLHIJ6V93pSRRhU6AeTsY8RiP0iOo0HLfnUv7F5QB1MkepIu0cLZUjkwC2hlDeBAAAnCBff1TpNnP0yQwi7Sszwt3d/Epvwr4uqThRWPQCZGLbjFPDfxR7SDdjCHPnskwaUfEwp9DyJuG1xA6R7Cp9BWMA/gXKcUOlavJjW5xVCgX7IlP6oFTg/xVI8jpYbkYrKzUIgvZiKydgchJM1o6+CJvraM1qF1vcLIf3LA4DGNkS3qc0qALOlgSp9pp4aQ32chegXP96N4SF+AvMoFsyF5i9t0Jgdrtt3WFdPWPVzUQNV11X300D3bg4ypU0ClwNTgAhdygX9OdR6BPNW6RneIv0KtszhpXsGboP8690R8gzr7YlJAsfDfCpdbIzlwYYnHmpbi7vGmSiW+QT3c9MS9eyfyr6O6swbfezMbT2hu5PaJWFJZK+3CRoE2UeSgIdBIFgMSRb9MXIX7zZRCm5pkOxldC6Oau9xZPc4Gr6/Ub2H/A0QplRytRkgqF1hcttqJrSvi8TDsP+aPd0KNIl7exmeRWjn7SQxeyqzmJ1RhWOGhlFqvliapVasWQDKFLfWmwDOUdHY/h20P0g/bNZg+WoGkmbiF3gTsqUiYp+Ug90yqtkcypzZsi29qQPi9EpwXUn/wfQfbhF1WdUGOgq3Y7saVG0Fcp9BAIy9TaLVCEpabi8iiUHq5IgZE7Zuk1yC05gTCVQoxSW25eRgpmMS+PdKAET0WStXt+yF9cxaea78RwgBahMPCC89E8T36ggwH49ybl86Hku8lSGgg1WmMQ4BsFvAQgw/s/EZUFCFTrfE/gmalINoU1dYHEq/ZrcgMuo7MgW1LajA3Bmo+VyHFMOWH0A5J0sdI4KBHMnKtreTUTO9G1SWKVgq2s586pefKURnlcOvtEAtYPKNq+EjkKkyuGDXqrl7tQWiQU3YLj0ZiSL4ZMXe6SQZ1qMr7V0isPwar0eoCSLv6qb8kHXLVIe5ZicAe8HUbSEPaXxjsx3sIJvAdOnUX/z3B1Bn9K1sFVyH67qG3oFOcyMZWX6114JG5XPnfs1WNhT+ln2Z6jqvKBTGgth9xYLuRcsrFucy62JOkeeOVVeZCRL9vLK+JNii/Yt0vfbw4nFkl1yEmIc9MUa46zedx5w2xpyaeE6M3ED69RkL94ZpmO3Z6VliP+5jHHTHqHXlg9MizzzBqdwMGJ7FZviFpbRaKcyv8srBVGaXKHzrt45bQdgp4WQGBEkg23irAk385zXRytRL0nNy0Z2n4ZVAC8lxbhSnS9s4iac5PpqiIkcrNI5c6utuXVZgQwcE+0cpZHkcGvlbkHl7iAx1M7KkDPVcwNoRx57KykV6E9UZv1mrY2+AnkELvCNXBHdLanUpPouNZrXMHuvopSqeqxBkabwke3xFyhOwRY/TlPPn9OolkkezMKELXjRcFoeLdHMQwe22N3KowQobavuRzJSbG47uI2IGVBlmTKNsrAVUc3wH/0VOoXYRlKZbvB5ZqYzvs9Z9Fq2ydmTRa/tRJMvCLBd0xB1TzjgQ225lU5098G/ewdBhtxPqEiTh75QEaXpwSGdqaQV/BoojMU18m5UOFMyNNRj+XoGJe4NtvKMFrXtzUXtuducGG1qJpue8YYUoBr4qkcNUNZ9m5Db+xqF3AIjVRmz25Zy4NgT45hBrrpT4KUy+arxpkqdA1g4n8zhqKGgLtXInKHinSG2IasbWmqtClA7H4bFovsVaz/PmaSNGgS4wWQw0QQ6ibegLT+nmTE6rU5J9gypoJJCQ7XYsP8xTVln1Oj3G4MsHkwk2DBrDDMLj1SnzlJviMnDxAuP1hL+TvcNp5AeZC6qKnmzEXs7zcKMYV13cGjBYbEQAuIs+5bdD8acYNmhmxdUvP4Z5uSpm6rkwQBE6AW9qRkMUIAbOmZIY5EVk6b+FvZA6MHf1WZJ4tAHvs2bbBZwWsOLRDGM9HpyeJwSx20SH2njuO6N0H/uZ7Y9mKN/I+T+Up7mbg5sohbgiDdZUM2uxDP3AdmyQQDTi9J2dE6CDLQYckk5BcCuKtGfqu8GDwC16zbsyiZXo/co5wZeMidVtJo5u5GHkravbRzkB3e7UvRB0flV5LtxqUN5i0Pay8hLUhEcj79L3AEym8qop3nP5FzIVU3+yjJsm7tQNnU4Y7hlB24P+hDaUc0HgGpERrkPgHD76hU51diFxJHwibC71qB5T9Skz9tcdARGdnptKeofVjBbcVkiLZZ3RaBEFHiLTLJc4sPXFqYtgDh0dWeK8bW2V44YsoujOpmSI+4WMBz3ebGGc2uzQoXIfQEEOZ48U1TStsvCyaopWkuVrL3CeFhJu9obmOypfDYpWI0sCKrCjQUZ1FWoOfNuuTCrp/PTra+Sap62t7Y2p2THkbW3WmuMSTKte3IPWQyoHtBvUcBWCUpRlb5cv912+tq8LPl6sk/MTUM84ldJxjXW9D+fJD5jJTFcQZyzTcIxUcDMQhqu5sCRpRq6bQUjLKyqHpEq55BVlN0jypLGhI0dDsU09L3FltXjmYH0pncRzyjVWYR4olrc0CwZJHRkpzugYgh0bkeWOs+9q29al78tctYUbUpRzno+m9pCNqvCmCBj4BRYwK7KkUGy8YaRE4tvCNNGTSNms7/ZBG4VTGiuoukqCGGo6PvQt+5JJXohm6kIElFwW/iao6t5H+XpHjXg2tzRRZH2WDHjkvbYExF8xD9tstR9tiA+UxOpGK7allMhR3u58VZ0WpT0UClG4lhOGDgd+SNhdaZe7zkO3DwDNBrpDFCnfzMckNuzmqxlU002uzKhX0AgXM44Hcui/XuYlFkmbGMXkzbb8FswmWfdFiCHc7xJ586JT6Ouag/mcQQy/HMvSdBY6zzzVh6GR/nRcu2lIYiYdc6VApmcY9wJDda6xopIwpxtjWDkQGZm+BcgW/PD2F8Qx0sxdKBBtS/TXp9qoW51Rp1xJ3AG/cyf4LqrVuqhfKkBoWzhaDHJuUD2gnB1LwhVuyTlnbdomLr97qjXs9MyU0GC/vkUFwuZUXzv9Ps2ZlRKZ0ans4hmEZ+OxcRupXNyVEvexrxjeu8VKNJHFeXxgtTOZt9ri+Ngt5oxXHcRUxpPvUmi7wrqcV7mtd+ZxvifzZ3XTCk1Nf1otxxp+moMLIMujtC9ek4elYVt78J+dFu7a9iU+Yh8OQVsg03Rkan68oaoGuDdlSP8spwvUoMhWQSZcFTotbRDeHglVDXcqrfk7DKzffXsE5EtRaUilIK6O4tOt7qD7riA2o1Nxq1zJYnJOrcdJA1a1ZI4Q3XQzS7VKHA0pY1QXqiK94CwlzjohzyolqdALW5mKRj74+kuommnJDhfmVNpjj92nm4my7AQn7QF7m1Z4FIyPY2iVMRcKcKI7pMlySglrhm3XNJtZ9fBfK0uW7pru3xJi5y2yDEkKvUQxLt2rhMieGtEvI7NNOKWxjJJ163Y0yLkXtvGeIWFRLj1j/yecE4FvvYhph+PA+aq53z45LEz2QDlWzWc5zzI7n0Hrwyinx4AV5YpWmfh1GZpspqaO0WuxsWOxre6ky7pjew2RHHr0A45gt2C43FUIV/jLrYpDhcG+IZ4LktGJ4jirr7F2LYaC1lVrMiOt6EeTZzz8Sbf7XsLv0bvtHGalOus11UnB1p2qJadQ9kOcjL1q7Dsfnfa87YolzUVca9QRWxkVx2PrpYj9lIDfpk4w4tZuVwtM0BvS5o2lTuYdHy3vS37hExjSxCWD9CaWaqUvb3leq7f7e7E2g5Lgg9GW2LyduNspalV2n9m6hJsISFe7M+5m67NZ7wtRy5dhekdKuePfYn4KH5l7CMKy+4u2QQ7W4QSO/eoT20H7hGr+vNwvW1bGZd9Nd9a8pOI3dMrXgzHyXOHcOCn8yyWIv+UoVFv0Bv3BzqDoI7dnsFEZEpbvz3cXsGex4T1fmgP76nSaAytbcthIZrQhOEiQcQ4yPsqhxT0gzFxt8UlKb7/412yM5enFS4MeS3Zlzj5Kr6Cu5ztvGlUfdhIspq0vUrqnZFI7G0mC9mqauEJEtwGdrz03uKZ2pnG2XlOa2GfaLXBg7mjZjTQvKtzrj314vTmdxUOp2KW8pLi19pShW1W3lFpKMJ0i9ILGcRfWE46o23stj0aXD09qH64+Hhod7vZVZNlpy9OJN8dlUg6nTtV2lfxqGpvg0YeAm+4nhcok/JzKcV0+0LGKc3LM9D46F0yuxaGwlSMpc71F7qiozOErTqCgtSlbDiqF8d4W131VJNclXwb101CYXVKMvP5uCxvk+p6lL3VbSVFGKksciPzTMaXVAVQVEh+0Zp6Z/qFeHoZgf+2fCA2g6S6auN+3dIo71gcHOwi1yILqJxta1CXxUeavJYjOKXkjOzDTJw7TrNzWGqzyI0lI0W9VD3vfNeOaa2+smaoyWjSLLjvzJRyV2e7JTe74vM973u965VZRe4+mVgyzW9cLrh/apvEV6ZSsyZSt6nALKCrpGKzwEzfQ1VT5JlxfHpIfLm5puBAs5xbve6w195y3mmx113N6ngpzbLEIrGlFS3DU78sUFvuUUmuX3QkGZncWfYZa8abdrlaTEmyvzU/x7YTSNedy/dvFzsG05z55wU+LYqgu4VVqebCogY+cL85xfGED2bes2etL3E7LPQy5E1y+b6gHMaWLEkQek5NQq8hOorVOWik25ZL0hQb9zUV6Ak5d5PfQJ3jVjt7wXBLPGYMz7Cd17E58f5GrdlpC/cD9aRXHYqlQ13V9o3oyrhG3sAMy9SZtpbRBOPmozVNmWsfU1ukcCy4N7Gh3capqlyd98LlOopTL2Pnd70HcCzEEy1puCVMUgn4MC7lzoooSmKRNJL5o9KVY795/8yhT9APgZ+SH0y31T5wjln2MpqyIjMJZBnNLHGWl9J35pAjc+wqt14aJMoNYLY4HRbkMaGJkZqUO8pQsScH+rAnWwM7BMEX8bBmqqBCV10m7OtxRAWgk6Z1E+DTV1O1ArHVpxnLnE8xy9RzhsHOQ6jM15qOJsBn0yBYooCoZAKwB3Ff7/L68RZWT8ynybfrte+AMlQ26oUK5aa+XslhO9ieEFhKs2ZMbIccOXld7yxLU2G7ENB6M45c2ZIpUs0SWTG74W6b0W4xMH31jbA1cxOWesOY072ZPaq0GkRpMdOXkfVmh8GSUe9mR4+/6CgRj50ywBdnlM94LFeSO8Qe1kZtTZSjXkqRF7ZdA3QzV3DsEPivCW2uMUr75UDlkuDXPqjt2YtVQ161rMVdJatDtyirw81sVJ0gKvAdWq4+NbHtZpIVS0dj58B5vFksMtdd9ZikR+MJSfHS+MSpuUC9gRc64Kel875zP96cQnfZ/ai8pB6cpvPduWaz+q0+bE1zjZcrx8pq3ZYZq0XhZE5E2rkSMqa1UWgrF+2u9LOACb5bItB2uQI2tw1laTe4F29716CUXgnOyROSLyMtZ/9QqC5xJLS4oLT7ZLlFp1Zwj5R1pEZaELaMxuWOFanIloGZXmYFxjgzcMuaPKaC5nlbSoMr5KnVAXgz6dD1Vm/gskqz3YSsJWNyR99o6GMV9HpaiKB09a8+RnH9S56kYeAPpuXFi5P7Wtww5XAWbxToLfODQ9YtVrnYmLoD9ShPTZGg6DIzS1dq6MjQbZvQ8RdRQuzqTk7RWcI9Sk9iyfhTCXdzot61kB/Wd76td83jVuDL0S1P6WFRsk17bs8/1C9hd0cuObQq+6qlcrJt+CoXR7ij+jYRqQ/bXbaWZO+UB826VAJ/K5ZnXjR6dpn+ZNAeEE0TUJCjrUNztBX1KqhGWZi8WfWtxr72zOhkJZ/c2N7M6cR27rW3xCjfGvfGE69X7LJkRTAPSJVpejdT22Zqatth2oXDtDyYV0xwTVOxWpOTKWVyum2/h10ua7tm0HXtXEJ1FfLApEi0M/MG4O42g5XWspvHKWc6zHVMzkJyXnQXbSYIFvpyjg8r3IjRGVhiJV0l9tjgMPUBKjd52XQWedyiapYfSuH7KEIjF8n+pdGtTSUUSO81jYpUJJI1egeWpVe4AIKPLu2sq4hzQ0XvMizUg2aL17cJ+Kqqr8li2W9GS8N3xKCC2tSUnW3eetu1Nhaw3pjuRm878ZbrBbEFULhSUi35VYGVF06VYWbRqrK/6yZ5S5jEY93CzL++wClUTpZWZkYbZIk1S0PpjPEYFjX3poSo6mSv45oU1ZrRXRIrrBhvxOfrHbWtHR0svCRlyWNNQ2CmXZ2EEXOY3aaXpUf5bneQSto6t52PEbtkl+AYYiS9pUa9s8ZQChcpjsqOiuKUTHqeOGMzjGwS4/UJVTFD2bMwlD2dh8xZSAWa1WTKUv85i3NRu1c3lq4sXKRMs9zmUkwW1/Et5zYuYV0+2QaqM16XbSQ58r6tR967rj2liIU3VK5l1IWPTm9YhSyNGFWtcFlWv1+veGsYusIeKgEcdpCX3aqVF0ZctAUWb9PIqJoS5drTdtXNYWqZS66crIDYOJdCuYgeJMU3ZMk00ZZcVSZSnUGxDlGlFrsEQNjZVRW8ub7KkKbs4Q7qnHYIdpD0Ekhb8sTLPZPy7jibUrjpOCLLWTzZqcUhxZUdUnSlcqHW9VIrv5KN+Iz30qvCcXmoOe9oymK+e8ovms80yGaIiP2IsIyUaoEbVgVckeuGrphVfTAKU3cXK8TUdBx5tjRLPUlnxQg7Y0YU9xCb38d3MJU7zWKEo8RMJ8BvEcCP9WbtvO+gT4xIxcdKNtm3wvhELcHsQE2MuEuwIDsGtqU0NbIkdtuFxN88qqpEWwyM3JtjKWGyDJXS+G6lpE13UORgUsIcV7QijDIlijIQ6WyqzFCaMTsii3BFFb8xBBFaK7+sqj83WrNana+QW95s2GoornZDC3PMkm9XznAhvw1qewZZ3d3fH/vBdGLdID1L2HZpvlFjVK3q9z0bA5tOg/EwMC5xzprf4Sbp8bVuks6Tj6hE79NVjCa+IDwLMVE594CiL5vZy3dXsEaZfqaaQ4oLNK17WMWqaJF6e5npsPjOTXUOBwcTAhSDNMwP3jTP/SDkov19ScQstjJls5D0ycN+wRDkK2SsjShaIEXpa6MpPDLL4u6sL/GL0J87TzHDw3OmrkngNHtCjSjOZzCyyLnjPADBMFo6x5sgjJznsMwCF1iQgKkbNS52k/Oe9gpzpBfqX1QujiFtb4fL7lTulWFcwbVJ0mVcKhozuZ4G75mpKBTnEl25bkCpQDhod93u6NBSp8L1sEr5BO/62clRR1c6r9/a2rWdxb1yrWW77Y2mvtFBwU1f9ApHS8fcF7hKFIoZf9LtS/qPLDoR+KFD8UAr+AtviTc8HcplmlEc0j2fZyEt8FRVAaXeEjNShBX2ZNGm2pDW0CbZdAN0ABcpiJ8TEsgW2V/tPgTi1G6324XB88VWDDF25lJi8Z+tkndyG5ei9iJfDJphacG+VmuvGQXUJDQvWeN60ooomgPdHOdAbFtcuWWgt9vtvBuKPZl3u0W9uVu/UhqdEr1g4aAK0F0Z5k2YDixWV+gDi2yL/OHu/NSEw6I26C+LYbjW7GMSSPxXdfjrK3rcXrvIDcB+IzATnsaWDHHG9QHXV8Ra3AAG9jgQwVOe0XO8AkXIkrXqN2xaMm5YdreJO/YYY8nJkHMWD7341MZe+E2Pvqww9PZ1idnWGzLdXf3oZG80PhNuKL2yWSIjEllzTIYrSByzE4UszAOxi7uu5PqvDDNYFF3/LBiQAsprzTO9Q3iLsmaVLmQtCXGxu0Tmk7wZD7msPT+NF7vgimRVy5pY53e27BaCUOkGHHsWD/M+v1LvxeuEHFks3+VujgWaexlcW1OaqJEiSlWbUxJT78vR7FkVmvbD4s+X692qnhfGqS5RjFHbQoXy8EfrmW1oxzUjlC5mmhSixNEwG8M01+iovEJG6r51WCGtjDYSeflpO6gPGCVUIvBikxqHVvLZ2eYvVOGmqmJ6uoWMYB9fQ0gD8y4RuDUoIpZf3241ZMbtcLjJoIYeU2iF05AETLPRPKHhDJT5eEZtOfejt07t2fOuc9t59rxXB9gBBn1Ex/AwOl8tIhAbMs6EWn+k0Gwbo16B2dqSy4ylPtiVfSkWtLJxJ6k3K8m0o9IFdUi9Tr8zupHYF3NELbb28ujU9D7bOS41SYZ0ya08C0YP8ozxnW4/IDNMDx8AoRuwVPHuwB13B3LmgiItfTYHgIdvuX5UvY9u61171a5Fc9XkOHp5TPpoVYBfZ83st6EVB7AbAMK7C7B3vJBSg9p2EHT7Be4eg/xoZS1m1D1d3CR3LG1eflJdj13WgSOLaUo/ikDWVsXIQrl9G65S6plz5ja5mtKtkWQepb+Fca+ver0ot0p2bSL0sGK2jJFbPyxLApX9J2WA0m/P3EWcuLZILuVuKsrb1M/yNunO+LYtkmVg0peqYb4SnhRGJiajZIVcfWY6vqwVkcNhR3OP5drU0mj4QtdPt9vrTjQDBj3Sn2AmBupn6LAZooqeJ3N2aokHDLm3unASjGmhWRscD/jBCGgHTe089c6iGEaeRSvSO3qxWJl/oT1/j0kgLi0tahnWqiGPtSlroq7y/qxpuyR4ugfO8cqfRzEJGs7H0ar5MFwukVhnmRAwOfYmpQmxleQXLX8R+qd4uygfAdre1JeyzVR8QB2sLr2Iqapt5OnEivOAaw7IbLAFwUm5/16nfWhz0Ch05zPzQR9eJSLA6rDhFrFvW/M9c9XfqN7g1yR3xDXJCs1sd+vavZdo5KCmWNRO0ThIw02cQpJ7bRRmfpLuAmYVnqwQfbuM9sk3GUkXRYuS/KCOo6VtV5gBQgj3XLweifw1aQT/VLtLM2Mh6pnPjzFlNZ4ivzepIJpOi66wNshseXLWGuH6szWCwtagSFFRJSyiauqxZs96m2PbFgOSDUNlXUZKDP3I3aZpGtiDLm6KXe0WX967LcJih2gKAYqbD6ZgTVfKhtGVk2F0ZSlTMXN0yhJx5tcvt8xwGJXSZdeUCDTrFQEGRt+KmG/Bu5JEG7aqRYFXNHSOWMksTQpYyT0aFZVXuL2xbDtYvKvGO0e8mY7JRSbzygzZsOACRWkGAUHXxiAzu+0cW9vTzbUF7nqKF8uw2IvFGj8NR9mARryWiApSsX5fjbHmVwaa62Z3XqsYQEhJZ9eMXWNNb4tKz/DVemqAPCtfBfV3kW/B4sJRdMYJm51pDdjur9HrW7Sn65jxs8VbQDinMsQGpv98TmJipg53Xd3K2ekWRmMUTK/F88dawBWES5EDAhWMsG9S2Cy+fWFXUUoyr4dtt6OqyUhLdqAtjrRXhJZ0BNbrPdtFaM+mWNSYTYWRXeZrxnSIM+UKoQput98NrGoG9daNcemFxratbnEhstybrFibjBCowqMBYLRDBISt9gHgiU/m0SKQ01JUWqHCy3hzed04HpQQTVe7HpRK4c+8+BQEk5XzvnMCgtyCxMIbHlMrB8R6dpeENtkjLk13XayTq/Oypd2EzWW0iuiGaTgnj5/BQ/MFmaF9puE8I6tF1HBECQUDQJaQoialMLtLPhugRDczmUHxtTfCOZbFMRXc4HFTU9bOtyxfhZ0uZ2BI2DKXgYK3Vxa11VP2quR7bWgFTGfeLUkupIQWlnG3YnJGQPgLrAlaVIF5XG5kUkaGn8zt8TzKw0PW8Luyr2y3bbIJW11aCiNBCm6svhTDeqM7d25JaVEhTYPklkC7iNZpVbtTeXqmSndojbecDvqOaxoZpEtmauCoXW9zJRFWO+slDw/rNUMKfHe4eCKr0jqDYyXYVmWriaYzUBrO/QyK3fayANv2oZRhuYI9LAtVsmbPtjoCSAmVlbnTVd2WvqJjMxipzSxJ6lVtplpUTGEoHOuU5dHfzXXBcpeoIFUjJFUnNNTmo80EjvLvkclxkpDlZHHhPNss0pC7vj6YkyRxaieoR7vzMYmcl3OyzFXoXrhqzVC5BycSnPy3poQEDduXFoIMeM84XFu/34rJenFxHw4w61cvTT1/XviZa5yfYxiZvcRZFPrkBfGLmmixTANwdHm2OD456bW4OoHWlu5ssCiWr3apkW6FH7td/QPT+5ddiO62v0WN23RPjTu4p/rwj8vuU0HdsXRaO32Rpjw/OEY8p6C4x+XSCrliOGj3zdByctpFxYoyMsKF2hJIrnT5hZyHg/XueyCgRbOd7+LmsfD0Dih0ZxIXRblddueBdFmUJ90MK7qW7zvaOeGyLYGQq1xHomKM7/JMatJpqej2Jt1eb1BslahyoZ7Ve8g4xrfKTjRHmcHQFSUlE5AsOPduDSajtqfHTriu63Unh1oT2l3gajsjz+v6wx28SdwO9BEwbxLYr51uV/YmsXhyjzKTDZ52XTjsxrgve5I/dz7SJIpU+2FrkLMkAZl6QLAPbZWKwMQRwIo2WjvN0Nc8FXo9/Z6n3vbb5lWvhVE7KLt5q9/r9Ac3fOuS7M/S23Ypjpg8P+jLkjvnhW0xU/1STTDKnL3paAelrnS1m+jXTIMmMxu3xp43nAQqP5BHfZ17yVKOud1+b8pwp3tTpDsNTV+QLiL/ALC/Mx7zY6n0XjCjQk+/bGUI8uyo6LZj+f5xHxmbpg/nPdL5IpPDBHZyuxBRYRv1y6y75k1OUtx/0Ymm3s299Whol87Jdg9Haep+t+hmpnan73aKt2yn6/fdXS6IN64s51th9/tVq8y6QAmX0fmihpiob8WMm4ZHpzI8CqFR4rVIZ7aIJpMLOZXzTV9Jb7tyzHLVvDGaeVdRkBzY8vlsudo8gxoZkMm0d8UbNEbGXmKDXIRJenMsY7eznWWUe78qcfK7g96kMnGidtH+zdw1V87wFU6yiFvpTQedoX9oVkqjdUVMliK6d8PmIpQoCMeqiKWwt/tTful7gZFL7ZQZbYrO6U7Fc7pbci25dE4X3BFsHw4wECEm3LEqV7XcFXi85zAY+ONBt9ikq9Xt5lE1xhAyP2PLELoo8w7gn7E5gv4wGIyCwhFoVcsGMA1XIQi2Vg2zlcnJ/bWHQZcMDiszPMYogMaU3A6+ddP2rVea62eRPw0GxNWRALpmWSOvRm2HdkbD7QzdXjFV67lBr13xYB3kBkHbuFv0F78rLZvqkIx8r1di1WWNnKMCWQpW3i3yMAdC13q19w589/AKfLfbQ9Qe9xrOYKDerlu0F9XyXSO7zShwB72q1INRUOlq0K+FDxmty7hqXRiyjZALf8VK11sjfzyetC0n0yS12V23iHV2Xx3WrHyJrX6rJ3F9c/kCjxIktJyTfq8qG8Buuc2v3yq4FVeIll2vMynj2TOV8zHTtTBt8nFMVp6sU74fIYuz9FJ/jmQ8JlMCRXzCvLgzZTMDBKorvR1O/pvnYQ23tJtkw9q6sU6ZtRTmsrsSsXxOChfT2pmPMcaKXPFNMWfGXNyKMsYEEQv5yGuckCMtFh1vuu33KAsvvMPn6B2O1/zUgVtwz87rplw9MgV1ZmKRTGdfLx1UsXbYCdxJmY541HW3phpUjatuFf5/RHMIZ+pQ9qYQLlxH20w38cquqB0SrxuMbFpW/J/IedtxB5yPcjsDNchOgQocY92RfTj0rsh31xIsbZckliMw3g8leQLL6RAUDazb23aT4tehSJXEnYIIX2USrXM9DxZX1wl60hmAUNuzOjyMB15vMjq0tjsx8mtNej049HQ6ZWu3PxlgYj7LgheIeL3dRTy7s0BJsGAhF6XazMYmTcGd0ky92TWkxKtylcV7TIgRo8CfDss1vHojskWEK+i8dXLVjeja2G1DFTkZ+oKo2IBlnDA0wGXLTfCFFhDZf3G31K6oUO6KlEDAnmNs5SCLCS7iSCiRm9jmcVUdV5Yi3FIU5KyCckY4vJbeyrnjdMpvYrdvK2sqSEdkeiv4nEYbf849JuGM91bherOgEU46MXuzZZ2NeSnRIDdLi8v1vcmb1gK7LqK6atEAkyNoJS3EERvFyxuWAP0sm6Yla2aRKxB9L65/LCIkmeoHvfJQ3hyUeQAZk2arS4KvaXjUPwkFYT663shi5aVtZFwI5auEu6GT/9NuDd2dpgbsA/z2T4vTlV51ZlY/kkYm/7sg+gNNHgxp0PaonnuWaN+6bt0ZDL6lOpdIlvAK0/Qj1IhC9dNijzK+Z2WKLlIUVtWniCNbuxWsdJyOHKRnG7d0sXbRuOXUm/QFD+b6Oxy7IBXGGjS2FWITdqSL3ywkgxKXLW2bZbSmLXRrHRIQepKz2RaiXHBd1Gik0Wjxwhb0WgxXGGiKpyxePstJQK3N5alOvvsVV49uv14vz6qB6YwUN0aDwlnAsCVtBtNRkRnsdVuAYQHUelr+Bw1q3YJcgdabti2QaFcnDmzoviUI1krp+t+yz6RwoJxd6kmisGXAOxDtdRwtI8rm5xnaqpHn3JPUrQLF4ai+hXvcUftxNZakyJbJ4FAtrbDuIkNlN6OtbRdWGRWMO50GA12OHgwq8ODG3fCc5plsvuyOUuFq32uAXb4Op5yqdCyXOCXWxZJvbbJRlaFxYRPGVUsZRTTYM/pUEimdaYuZmvgExHvnubciC6d2Qo1tDapHjlbw4wWhGQ+fRQEwKc9gkM7TMElVVTHVD+TKv0KXl6HkeSqE6+6ofS1juGUH0Km8212DjF5G3m6G/N5NGPKlscck2Sy0FAlV/CILFQMNu3m2V9/VAaxfr6qjRFbK7nckFDWV9TwSaILYOy8GjN0O3ttmb1PL9+xzHG/xJCo16U5HQW84PLyuWlzBEZbCWeTJ28Wu2213g37/ikt5lfGPi8b/NfpHWRekXI0Y+KQ/7dlHWpqp6YasB/0iMInOWyy5kXCKLUzRYV6PY7aaLKSbRkwNEUvLatP9l2tCUFmRSJipXHo02nLpkYrGnc7AdYtpdd+d9tyKu3VgwBbHaXOp2KqI61Lf0mmM/0mrJ2hYISIoWt8iI0KZk4hl9AerdM4u96whY1wvirtUFCFtV/Nsoa2tNssi3wwlSNFwftYbWi8utqRaLVhSo4jwNOwRT7mVU7s+qGC720MkFBet4bZl2I7sOF9rGrgCl6RB3QoyLUZiq8ZfSHIqW2gvLHTUGvOoWZMZx1fuaGS1aMtORrL4vCa+nLyg1BIwnk7avl/Zfd3dkXtxC7gX05VpKOXTAzb57h3qmnQEP/C8gr+YbAr+BOGZ4y+8JLm3563Xe0dQ/C6WAETgr9NoPfFi+gW+8ex5YXBvD+j4M7La7GUFl/CAfPueQ6W2e3vf9VYexoG/7y3Xhw7sbGB59o5++bN/e/cOa4a3KY1hAruHXVPCO7R83jt6MPfSu3fgvShD70jCQQEGPw8XCzEozHC4pi/4oD78giwCAoIy3tuSfBGt9o5YfCOACBrhQ8obl2fMXPiU9mVHSzjBVsg/rGY5CBbh6SmgTOx89XPnNMK0dmm4cNbwtLpI0z11AmqbQQTf5VHJ82RlXqKz+tF3sd0YG261Wuo0FDhLM2G5bJSZsFcqsPLhnwLWRw3ArwQoSeBEM2eTLqLZDCebje4//dM//gkMEY751UzrhQ30O4iG+NU6PGmdGc4xc2aMQMiXQyqVpa/IWIscmiwfDowbmnqbfppgI5+FyQovelx5Z6uDu3doEVGB3aeKY87KO1I4AJ7/C7KapfN7e25vz5FSbNzbk9vdU66AvLcXTafWQSVk8QApxt7RYy+eEWM4PI6ALrQoyj/C52hNbwY/8xYb6OSW++jBg2Fn7+jD+KtfrFZ377DPxeW7vfHo4f09J9MKHt1ffPXz7dXG9/vj+4O9o6ewnt724o+GvQfdB3tHL776RbC99OPOg177Mcxhs9heuHN8/8EYmn65iU/DpMJQBsNHrrt39AmezV+QChXGnUeDLow9SoyZAg5TuIlnlSSeIMHPyQONvZWJ4mdeDPUXF4Hjnd0BOrB3BNvmT9StYDT6NJpFm/RltC5pGMrgpsT2/vyvtK2V7R9G/Ul8hIoTupWwA5BF71N5dE/af5mIGq6mUUb8BfURNdi+VmiOuo15M9mxvFcwwePV6mGYLMMkEWOgGqAlnBd/8SeFs6E/5Kls1gHwucWzYd+N+cjVbmpKLwgmhf84Otdm5NBcdnTZ/5Hz1Etgm69WcBqQBFiMFW7EKpPlTZ5H8SmlknvSUCnZALkISOh94EHQyJDjDXvfnGQfFOLq4We5vl5PPZWlgic+UOCF0U3CXh+pp7VYLSC0DyP/VFSjxvYA30h7Uy/NE86alZrr7Ivt9IUzPyYOK+LUkFo3nClS3wZ/OQEBBNMwh1Fd6l6Fd94Xz62plJQGi2WOaf7bPVvdvaNvKyCxcAF5cQsjoDEpZQOVNrB1lB97Sxss0Ztp7+h+vDklsW2ochMf0XPe0ghjAOjBr49VfaE/qlsJD+QTfk9zdjCzEpY+ZZrIhg/7KwHmaAHVgQTUOA/TwFD1hL1sOAtGPWHlf/nnf/b//OIPDYIs7ZI7dJvQvQhPmN+ADhR/oPo5Z4jhhZWN9YF/bTJKbEN0/PwSJ7CnVKBz2ju6NSNAfbxFs6MDTa7/kCS+Wh0vSoTZ/c4f02srglNkzp3iNiJgb6LzlcIiZi8Zk3j0yz/8W4CUc7KIzjGzQ1FTbKJcE5+zm/RtTkRVCiGInTYo46TCV5wgy6AUlD2vYtJ1C6axoi9IGl8oZHsdh0sP3h09Bx4LBjP7gqxMYl04cExzItqjDwUUkWadUJAoz5Yh6lgwKs+WYoUCbBnA8wIISLBiy/txlIY+MVd9xd7rMol9yll+FtEMfdGUzxBLaTpEowZNJ6GBzHLeQukH3soni+08ROGwReIY0QZ7ow8cs/jm5V/ifYd6jZS99BbpvT3bnFmxJ0ietZqMZJdP95gWLZ6v8/gLEq8qzlrOhyPL8/ll61bkowJ3nignF7rxXTMmvg41+XzLC1nPN1r26KUXO9F67aTegkxIcvoFCTQZVxP/+WhehtKhlveEtzrtHbUP2m17E1RJAjsUddOdw2JqoR5BfEU+w25KFuT4bBJfpPqKVGn0hEgihcpF/vKffOngZwckigqLzdvIkxcpOC2EYOSinof+aS4HM76K+U1uwUlj50gHMh0qZ7TopSYNHDj6MsPJTBmzpXeaOAPn2X04im8XA4v3+GE4zSllOOV9KYCUe35JVsAM4uUOvEd2xQOgH7zb2tlzmcMt7+2pNwOGE0Q8YOqXqB5wancwMVd9L8OxTFPXpop+FAf+6PcsI8jXZJnMnuBDvj/xNgf2RtZVIOPGj3w4ORK87QF1fZrW4uQ0xg3s5NwE7Cun9sEHU5J+8EHD+eEPeTbEH/6w4XxnRZBbzmZg6jj4qxjNZ/AG4JCsAcLU9RDGFW8Ad0DC8pqLdTiDJSDKy866aXlLrx9gE4vSOWIi3qrWVDtHB5q9wgX7jFMDfdEcRhFKkIXq81AukwgPrtEffLkVS5TNmhAupR/h64rUGOWyT5gDkGiIeopxryBobBECUSzbR3PkdPO9pLCvyJdKImU2CtE/WUZfhHidx5nEaNGXNFPsmaSS+8bd95pNB0R3H/3vKGpLm4yREOe285hfpZI4zeZR3hEsh94NrpDoRBN2+bdm6k0STR9tlQmk8g4zTHDUgg/wDlfHi4FeoSj+c+fkq1+c2hWm2xrXWs3ujYEx/vLf/CibO3rf1vKDCgrDhwfRZgXEJzuN6jfSP143Tuf0U+dpuKRYvCCrUyI3nqsVpLU4oeBg3CenUpnthJpONBs5N5Hzw1JKVtc+3DMVJ/SuGdqBpt7PKZwYgkrnpJoKueOrp9E1WEWqXhdYmFDCNm2R06TlzL2513BmM4zFSxsANzit66VaWwk+D+bhOlGG5dM3245yrQJfrjfIFVLMQ7Zr8dX/FJOqvEFhgzg9bPRn/5DO9NrtzWaU6P01QOzabUUUKX/8j53o9NptnUfn2NiXf+PAr2u3BqiArf3obxEprt0axSls7yf/JcOva7e4AGoItOQvv0RpGx+u3WLi0dPsZ//cgV/Xbm0KJIGjMv4sVZ2ohhy+sT6Mw0BpH70WJAHISq2eAplTJWWoiLSPCcs6BaOutoKxZ0NYH2UEEng1IBVNSiedaewx8tFwPgzX84uGEz7erFbw98lyton5KYuE8DQlzl3MYX6Ed2ndvUN/Oneyd8t1j787uHtnzTtV6B1Oohq128QLjdTN03SdHNy5E05xcC0/ugN17yC1YwPMvtNr2lopTggKLbHELJwWEz0KZBv9RwP5iDKr36gguXzIZmfILlyVgmKRIW9RJt3CilfpCI5TU+yC8xdY8ZgITr9cu27nNzDzhGwyOHqIGcJT4O6lU8b5j//eeRlfnJ46v/zZ72Y654XWt2RTkDmB53GETFx8HxOE7B3RRvPCRWxaGnlJKhk58OnIKLWMAm9hmAHoW8kIoM2cfs6mPO/mDTG1JPQy72Z7KP9IdY5HNkynn5+YskopCoqK6KmrjRwzbJl2YVFDVzaySqauUQctMrNn3Va31XEebxaL5omPUrbG36I22snU0U7NddYgYyUH/CI8532HaZ3rKq+7kXTYplWGfyheEVGC5sPNwLTyzAIrtC5YZH65AFU+Z9p9RT2uqiXLzgGlPdxwCosNXxEswkhP+Yh/yWFUbXsX9KN34Pk+46KBufjSyQwWWgdFcEjIWlfFlpEaWEBmii2GAhz5M5Rd0ArrcJusTnSgbGY9sA2Me0IWu8HkJRdRQnQ71LYZPMBKewVtKRblDVAzzXjyKPE165jiuaI29pZrXg3LFX2BzVu+nU6Cgubgy94RDODuHfgl246qqr10CMtAw63/HO8A7YidjPs3HzKTerhPRopFdUOkaH5N7xJl26HIQKcUzmw72fYoMeyp9ZLNBM6LcIE2LWcOxwygnxNsHCRRQHvxGPKo3TN0UCMEk26p4CnyqVnDEReSc5pnr8h6iGBgxTSjjN5IZp8psiMWVEsj3bxq7fz4rLDjIkOryuTksR1tjUPc0jMznWZMjPALpLfnyS6e6HLKPASzS2NKLKsFfWU2VrM3dBXlrY9744nXg9a/Mylu3rYKJQZeaZXDSPQv5cMSs2XDYTfG8AFN+nCidQ4VJlxKYCjlL1Tv6BJXdO2MNImH7ISJN7nnnJjPs2TGXL1kmEpLli8SJVIHzkckfM85WYSndH/xnmG/hSvcbGKLOXAS/Xfl8C3fhPlhz4iOvgHnPcWbreF8DP8S6szAnS1hqYBH6xWDTXQRoyitAyvn3KDcQ7Z4ip+AqG5RQN+Es5x9JNQRLrNLmDQdveT4SLIH7nNFFjNnJWBk9rLlxHwBey9aMjc8TcTIugAaPCWLIJw5vAtgd/4XR7w1ZeyybVdpjWS32DBiC2FzSTHBSPfxbgvZ6bW1lfxuFKfoKwPSLvdXTclpkjq1M28xm6K4g5rpBK/xBUGI7ZVTqANyUwAf61VWf8vKwDweoVZ6T4YD01OrNqeU+VjRT7BNoRjVfvyefVUU6jfhfeh66rwrXSW+O7G9NjF4nvsvObXnj5/Xb2zvP5+uFbGN8TsYV7NO7+3RdHt3PjDtgtW21adr9JCDLnTbpvC2+E//9E//T1R6UTc5tANLnlpFi7d1MxOMVjB7xd5++mPsjVrOnZJOth2X0/VHIXCXlrPaNc5q6SAdUN3Kh1GA19Sv0B8QhKoFSJx0KEn61S/imCwSatkJgSt3uu5XP+2C/Pm27qBfT3KK7vaw43Bn4XXbySk0E1CP8447+uqn8A8UdqbQEEIT87IAHrSuipCIPhZ+gEZC6li6ZVFOvDODncZlEb6SP/m/uSJnbZUgrYc8bY5FAlflm7Z62aH3r8/cgS2yg3vABdCtssMxl1qtbP1uQkMBJ7lFaPguOvSjo0m89DAMQvHtzz3jWtcmTrSjAoLEAcKBcbJZ0m1vWyuZqeSXEMqpTDqtgY1VtAyeRrWLhUiSx/C8Vzgd/ZCCN6sITrgQ/YXNuT5iPqYMkJY5q7QViiH/+RElnpnhHvVE1PeyRFGWl2GE10m9Cc39cG+v2eF2cvaFW9Rv5Cx4sIlxyFtYB5w8MvQau/DxVz8/QxMXBt5w+Oiz8jcxRs01RQs3yCwpE/mYnF9jIhfATWRbhdPhgZOS2cpgaVYgjhRMpmBI7tXGdJ+cxphtciWNbYfBXAuy25RNc9SHKeDWjABoOPqx88mauuDH+eYpON0VEg9lr0vfrfwYEolrSWeCfl6HE9t2ZmIIyMtoNtPOTA7TP3FEqMmBc/zZVdkldAadFvbypz+nHsDoTEQwJjGhJweGMhb1uN0TXBywxebDAr19r+U6xyt/HsUkAKE4WjUfhsslel9xZgBN7RHsugeYvFBRz3Nhnn039Un8dRwxoxjeCcfpLA3cyjzNWfk9xVQJdYvUY/zOcF07ZlVv8LLoyVUcCZdd5Hxm0R3zsWhBCUZNXWGWbzgo8jAqgo3pxLklaI9XU/SLd+0O5FBUUT7o114XRyrITWhBClojIlLBojgzXbXtbViMCTIShNH3NEV9yTqDeEkxa+/ok6WzJLOSicnivNmM3bPeAuEoJdXHh1PVWH+epY4GHZvOy8VNiWvuC7neQtjYR9Bm3pR/CZs+BGQHhg2OCKd2ullRfXhAZnWTCMlYjqDIjpWSMTO1h8VJWJs6cnD0nlCpedXmb2kdac05fHJVfVq7bfXjJCmeqNJkubsTdVBAxVe91WrhSLOxbEUH3YJqvypeNcFuoc7tVptZVRNmVX0awaI5d5wXZBYm1D0OM3c4D+ZxtMREToxXcZ55Kw9NT8jKgEw7WRDNsgp8zpwZanPPY3jFuzEsqfSbRHaMb0Db84Cpu/MOSp//2mEx5/CUfVgfUeseKpaWIGRPUUXBqQdCHMWojE1E4RxQb7IIMZ5yhbFG6D4gpPTcZG6nmXRYktdj2akNxShg9/TKwiCVDbu6kwXUzhbJaBba82bAebII8QL3CjnqAeo9irV2SByrAQa5mLbAyShCGq0xpW+WJJ1HFGHRQ4Ah5b29O946vIOl7tDKVhMqayQkC5nsyCHatCqLHL8vFlWL01a4+LzClSQ5ZVc/DFMFmYAakDebENgaTbu+9YiqNk/Knx89z1jvLZNk3DybZC6R6BLKFuHOMmEhueSTDVfZZAeqPtodFcxdQeJkM1mG6Z4URh2uTvg7izTCyAb7XrBNFNkgx9KYb4+rImostpfNbe1qGAxtMvx9rJOm2ikedqfo6hbFU2+RnJKkXrbsWVPXx+zuL3/nj9w2lZed2iQ6hUP0DOMvUw9vvGs5r51m3Y4AXe0kLGBUKFjmqH6l+9ax9sEc5JpObYM61iU8Rks4deqtanxfFdBzq5mad4JBnkYiJxg+GDtJtHTmZJGk2+CftceXIJCNcsWrsAr9U8sqfJbZaOjRRC1jKXcUoMt800QGxq+QGE1xsmXqV6E3irpDmzxaA2G+uN9Ob4jq5HGMsyers5Cz0hb4lO9vA2qssb0j+pfqaZNTGmpbCjBei4MspE8PoNo25ztriBDwN6Ha+xUoL7APFrpLtfsq1f1kvY7RXke5CW7MXlSgxAY2RlEqhQQzjyOaoIbzl7gRmXsmRwBumNSCW8u0I5+sCUzMR+vfhbrWLATjwy/IKuLzQRZx9dUvgOYuyl1QFa6ZK8YdDBJt5CwxU6o57zvMGQ2zmnoLlSkOg2v6fAKw/uqvnGfAoXPGTnh85l3QfoXWXsQWTiNMnafKBusCBZ1YIWomaD552CSUdcaloDw1yTIKHUknmMgjhLasBUoHINXJZi+0OVPT2fMHwFxig8toElK37Q3FJ5rZZEXLIQlEXd2K4sQmnYVABGeZCy/VWmPz7/Hlylh1cfb7TMV5rpz963MKA9N+kAsWPab5LLQZSHvaX9+MocDa9APGmonIQfb4/GYYO6vef0dKKw/2Y3KeDXTFdObXPA1K9fk7DlTkKVhr6gMaCJkpDOxai4GpNrFT1AItOrOOyhYAO7k0MgcortHZ2PSknGq6z6KUN08CzTsWB3nuxZm2uMgj1tLQQ4Ird0IWU6Ux5l2rWOtPFpS+AqGa2H1/9aZV/9dMl828UStT5kdLEgPJ8C+c75ILJzsFOCWuhVMnQzcnTJCUzCL0DNM0F6fk4vpUGkiIfNCk4WIGQFIPnNxb/4hxP5T/XfDgF/RfY+ojklWhodg8iiV9m/Ioljq1DXP2SUa1jFhC5xMPhAl0GCbZUKjPqRkTAJN/DBT5yWptdy7BfhstKNVovV0uyrSNqlk4A46idoNmnuNhQntT9v/dFyfHsISfYeavI5pbQH5h6sxyug9t8nVnlL/MVKyOPo+Q1CHyK7YHq50Lu6igr83110xgS+lqga8pc9WlWX73Cmgbn1AZFS5KKqiFitiJCOCHmehh78ie4cGse7xeLy5sfi4vpf2zhfktoU0nBA7lXIPaxG3mfLrCi0kyApXMo/OV88nHT3/TgZEdL9LbnzJnceBeoxi4s8DhcRV6GAtt5gao1o+cp1/9PKFOXUiqOIJQ1x6dWsn0KS9noU955B0svqBZGSNH4nAawk4RhKnlPKb+uxikD/J4xmd6iyAOcw6TJsUF+TiFv6dA94AEUrkhYRqUkH5bEGzYTugYyH51tI71V0DuHimUH/6jH1Ia85jDFoAyJ7HVZqBhwte2xRi+XnmXseqFG40i4GcZRijYV2mbZUCg9xtRRp/3IV7QWlmWoOztk+VMTgh0l6ZuUEp8hm8YdaUXViyiCDbIBu/uweeEXRfuiGzqNnVCfisF3i17KCUvH7fP5odq7mBhr6NjkaaY+HG4To++UavVnXtHNPnxPhw0DmaZ8tP9QxS8YRhAzR88ffLo45evP3v04uTJJx8795x9mlCX3i3GSjx89Pj406cvX3/v5PWnL55iifOEhqbS+8m8tPkmXbRb0YrKCTRK1VL5o5cvn7++f3zyCOuL4NYqLTw7/o3Xj588ffT6/m++fHQC1QfOB06n7fb4n7zkr3/65MF3Xz969smvPcFyn1Ms2Mew9f0G/fsH+JeFYrM3/+J/YH9/8t/zv3/O//4Z//sX+42slT/9kr37krf2kz/mf/+U/f3ZP+Tf/0f+/G/439/N2/jZ7/F3vI2f/1v+/Af8+X/lbfwNf/+3/O9fS238c/7uf+Nl+Ti+/Jf8PZ/bn/0j/vyv+fc/ytv4V/+MvftX2Vj/G/73v+ZlOVx+/H/wOf4OhdzP/hmFnIDr/8VLcwj85H9mf//457T0X9AB/fLPMxj/nP/9m7yFP/hv2bs/4HD5w/+K9/tjXpbD5ce/w8fL2/ryL/M2/ozP98fZvH+f1/0rXuffsdH8vlj1L/8Jr/H7eStf8hX/ktf+FxxC//g/8L9/wiDwJ3zAf83//u95Ez/6d+zdj/ii/egX7O9P/wMbwO8y7Pt99ueP2J+f7kP1V+Z+efDR8ccfP3qa4/E7ytgdOPt50h9oAfMCwjs5KeC+c9koqOFaa7j7NGP6K4koLMnyJMXLFO857y5xcNPNinnBJvj6Q5LWTjEB52KBXANu6f06z7CegiD1jjdzBl+AknsLbMybkdaMpE9Ssqyd1g9BPKcXPZ85792756w2wDN9Gx4ORKuHziWmdPDn0BwviwGN+di+LX5+fvpKrciTwKujPmGjPstGKte+55wdSsNXBp1kg8a60qjsvTAPdZhhlsCeysJyZ4UdxbSqAJDWEd6WdAdN8YNW+8A5AfYiBYEcqjv30dsADsIHHpzgTu0JCg8keHjfOXPrrNZzEi+9FVmliws2ysQ5fvoUeCdqQAlCD6ReDAdIREIibxOE0R2aaqmBOYlIUneOP34oV6PpqRJnDT1zdhPZ0XQOMvPzB++xjp+FSYIuXDHBeyh4XyhUE5gZHItQISAwNBBC42gJlakNA5i1/cRx+5j9yHlx/MyJoY3mZDOdoqNB27mPePDwfh2tHgAk2hKFJEwP7wCF+q38/Hj08Mnx64f3X398/IyePnjivKbFX9PxvD7ryscNLX7y8pMXj0QNBhu50MmHWpEMHEpLL4+NUqlHSwBOMGA8nDyHiQMf47BNkFcPV1PKVzzDYo8pvBIsRM6dZ966Vs9LTj1Yn4CW+8hL8mKI8HW6qwWKRmuyesb6rWUYGk5BslPGUs82nPr6UBRHNjiaOqHAtHuwh/c38DgFBifYFw3wmoDaSbSAbYFT5LcgmNOHIfOnWo1XENyL2DLCasLmHpM3UFUMpIUTrClL3nCyixro7ZvkDTAamzVeXgVUkQSAOvecmtJP3nowgY9YhV2JdSgVQDC8F0xa0eQL4qd0b6M9L2khd+eBoFzTMaleV3rI+oD/vwcdtXzg0lPySd6c0UADCAbVheBFOfvwCwh3/VBpMkl5O5QI1Pb5xnwS4GkjP7xzNqvwzYZQsgng39ZQ4sF5cZxiM/nP8kYud4OWsqUKYLVMCmGlVK8AqWVyQ5DSG0p8wMHvQpcIqvz3jcJKpSwGsAqw6eVOyJQP6VLfPskGRN8kERsn2935TjF2HIljkOT1ChI5cJTjXv7MR5KNrpA0XSqUjn6nJyLAv4b5F4OGI9Y1gxhv7Le/+U58cn74QxoUSVrLi4fkDA5A9m7fA/ls//Lgm+9oY5e/faif//BedCiaazgZEjQcWvHqXf/wm++ytvC3Moxv4JXqFytf4kZgm1L+4AmeXhkE8CgHrJBp/3v0E/bzHv8q/25hwo6Mnmf35eBehFE/QdpZPGBWmn1fiJFQECFTpQ2JdZSfMdnrORxp9ZJW9ucH+85tRy5ubVM+PSTq7p17YaqeixlC8o2oTj6rnL5lpIheGcXUIRaCvQ/bMDjHhIL7otn0rby1zWOitd6ktXxDw9Y8KMRmQKeGKCnw6IB9yr+wCuIRYXSgQIwu2n5egkkOWQl8oiXghVRoGcqF8Elvht20lJXAJyzRzgvg+hwoqyVVZufMgfMQl34VndfqGaXgsDQ5ZIH9iyg63awpxAKKMCewOUo2AdsD779fgGgAI1akLlgbe8FZhtd1BgsDn7EPBfKlfVqQu8oIbNXk8fAG2KONeFD+nHGeQGBPKEv+wlvWWEsS7ciQx+BB6fDV8crQsHG3lirWYjhDWkwmR2s8XNgsalu5Rpa/PhHibb7fGUwTON0ADC+jUzT78dKtY65f9yiIgOG9T7wYJBIEtVnv0OBUE0FuKHhrx8+fMJXYbWefehPSXX4HmyMr1H9/+uLJg2i5jlByYzNuKCc9c0yE4/vDRy+lXQc9xsDYrtIQOI0DZNiWpAkDn4UrpRSfV37O11VYvAdDbkWnKneBH/A9UxNTxr/X7iEKGG+7dQtaeEEgL17GIygIorIf/LjJiTV25MWxd3GfSoS1ug7qyUUqhKBPw1U6OsbSNW+iT5AWbDGzVd02Cv6KlnsZ3fcSMujV6JPJtnyjcDaXsBNXVDrNC1kxmykLVPhk3E82TWvFhG+JhrNW2aR10Q6fYTasLdwB3yxhSvU4FQhqvr+hkgAo/D7UuQ2geu8VkUSTYlzt7IYy0LLCdOUNoL7hYd7IVuHzSid/tFpc7CuYLkutWxkBepjYTv5inquu7Ssbu26TrPDoxQI5C4+wy584G/ht/ZVzoOwXAXpa+p0WrriVFZTYNZ3iiF4r8oNaDWvbl8pTJnUYBS9NkNrFmX15rXVqyhBOoDZ71Da5zM9Q/dnHESqCmHLLef6AKbucC5I6zSN2ijDFmU1pxvVl0Ld3BmTYmyxIAzVsTDTIFGbvVWFQsudwBUwAVdhSIbaubcrYW94f9NRTzsJEKHtd3rCsvrlX0whTTEC7TJ5teXDKzla1d5eC8qA0y3hJPgYZ+mw0NnkI9w0gTNNglhq8z7pxFLD2tXUrYKokzXAcroGN9R5H8bNkxvZ7THyV0IJsd2GdJJbMKSgWa9GAWFgZ8dBSt1xeyNag+Crmx9XUanOH5uywwFaJ8xlThtaotIqu+zFQMioBS3Omh4GNkL0nytMnqJL9bXFabgqjSzRCsP6YLjJY7gOxgj9ADA5Q53uwX4dFFk1XkWRzkEvU5gT7oNTm8+XpK30HAFsiGrIUV0XIMMCTBKoAxFcBUx/V3lKK8pZNlc4ln7ha3V8Qb0V7K0AueWthX0f3nHYd+/scntDmQVvISmFyGthFOJz1JpnX6Mf6IX2RRHFaq3kNZ0JHV/t4s5wA4+UBwX1DBQtotyleT6TXufrmekI4RYHdFIiVpXZNdVhFZlf7skrsqjIIT7flaUNazCpye6buOeBqoicBVfycXv62VIa8OXA45LF1AXtF/D8oRpOtQvWWbZ7cx/L2zZ7sutspp94KE8axsxb47tcZ9V/h/n+vhAAUfkLT7Su5n8kF7Saz4BRWbC3hKycEn3NK0HDevsp4O/SJqvET14mmCpz5QUqZt4xcYr+UNYpbgn+04ULW/qWutzPmxVYJOY8abZxevZrU6vVrUYq/1xRCMuaUE4usgryKcMQZ6yhkcOP4wwmFqw3JeZMk1UjQ7kSojAxVI0SVSFFFYiSzz5fVyBKmo3sqsDWjTQZZUlmur4Vu6Jq/91hBhdgJOSAjETY24ylMiQSMzJg6P21XQvNZW8XtIHbGGeb8Krfau210UoKHkMv47ojOk13k9B33sS6jy7zZlmM/1Cx+9UO7dTp4i6L88WJR03dPvappTT8XhaFNEckBZT9/VdH2JhW81DnLTRpNpxJmPw7jJP21CG37zxK6o9UKmNEfLeWwUqJvdorFrE9xHuUbHMWMFAhFbUmLLKmupiW0QzU+iLvAtFJ8W7Y2q/At6178BpaWlatLDV/7DCo//HCyWTmOtPkrXRtYhTtwdFpQROKYkLZFxFL0XVXZrpsWrCoKTWXQKWaPMsRRRSXUSshi0v+nBQ6uKJbPd32V2VHPjVYVWXuU+WKFt4fzmUK/8BytgGE3iFdVttN/hqffzTOa1zuf8ETCKT7YxEAsa08e3ofPLzDcq4XHIR5T+pKKE6uunlLkzHr8+hs8cchZiy2g4UBFFVmbGBkD+JPhc/2QPmUMbq2e8wKXFVF4HRPBCVJNX1IzvD5U9m27+4WVl9M10AzNHuNJe+8et80rC19SgRW/YT+Fm2CYqpk1SmQf3aZh57NAfgl1N6ztzBSD8TYOyjTgcIZyB5ZKNgCg6+b8IohhMYPjFSpsqS5cLiKLdtE5Fe2gS90eQgV1+IysUXSecz74sKv9RDTQyKtb7SjwsaoBhRctbPGywH9Nmj2qQ2H2XAHNtQSsZwy8X5HFRyH6I18YLmxSI0tsAloy4UEdN4Qq/L2lTRGuLz53Fy40aGZgXKr6cbVT1ggSL6lPVKjS94caftAzRzM26can6wEzWP7/cCyHI7VJ560hrcRYo8eEBDXNZMrEI9mSV02gMsSprWeVxM9LRinTN6/8HGE7N+cIBU38++Pxlg3+arbuHdhaxhHAmcuTs1yfN9jq6Ug7z0Bs5V8lNyQ77yoVuOE15cEgwDzri/JK9aTYhdtljTIrUoHysxijWGU7HknELMFBIEFj5U2bsZVBprXqpbzGNtaYMR3bmOCqbPAVGGGJHl1u84Ikie+tyUfpclFLNL/jkxSDamoJY3DrMDIaaly78/6dGUCfxq/Lr++y1zB4+e0ReztT3+6xt282Eb43zeE0G2hMPiMxesslXFUj7781ngJ8iB4dYlvu4LfO7oQNOuxkvQiBZWnBT9Q3rXAZ1pg6+wls7lXD6bS5akfxFZzkrU9usHWKn8gfhtB++xD+3HWeeekcKr+trT1uv2pA/5kpC8rcvq0bkQOc/Nr7PHzFlOdsi68n2QtlZ3pU8ZHvb6x9hDW+7XSAd212LEb8trkk/BBjThqfxouauh5vMm+6F0+zi8Zjb5nUkFJh/Ra79Za5LO1zbxTJZ+ENMhZ3fus8Sb598P07379zJ2ylJElrb2Dvh8taPXf5yt7kdUUf6zjCtBULpjBgQcR5qBGPSkbWVdSYR0laqSHgeGGASj254eJ2eRk1RjqLDGCwE3HTJozzGC7hC3pv24QRBUpngvLLPipRjNjrQ8vZ6K3DX0uA7q49xMxonTKvWM0FUPjLar4kzv4Dft/ly4s12T+A83ANe4aN7s4X0DCGo9JmW1kjMP53l3VdTyi7zlIu1Op1m2+V6zjlXn6jolsuA4o+5xLvWgEpPum6Qnc4d5t7sSKAavUWpd88VB/aj055kFDDoZwmdPLp7ILeT4Yp+mm6B7bFWhi0ozp8vuM3eh1I/rjM+Y2dG1kgKToWw5HrvDg5brrt3sjByWGo5pwsMKSztkmA8aBJRmCRNvROSrwQjIjcSafkAi2JNHdSXaYlNm9Zvm5IHCchXad9GTL+fLNCjWD77ajdbhdTU9lhF9/cvseq5niBrd/OqDs1UT+YezEmUKy1Wi1WP9lMqP9wDcg8tMGbqFso5SSNvBo0WTeCfSZ0djBLbLE2yd3WuK2fTtJLowl+y8+W7ye36eG4r2IGJgI0/JWhDXFOFENEFOJnCTSFB8U9+sXncz9Oa6GKJ1DMmFMy99z+4PkGOCVl1dgYvyti0R1Yp5478tzpeNRovx12usNeb9yBn5O+355O/Cn8JONJP5h4ffjZHfcHvtufwM/+eNrpdKZYdux2pyPX68FPb9Lx+yToN0Tzwag99DzafMcddfuTNlZxe93OqD8h2FC/7Q8Dv4v9uxPSD4bY0KgdkElnigXGk8BvD7wh/PQ748m0AwVE86Q3ngzGPrZJphPSG44G8LM9hZKBP6A9tX2v4/v4MyBj1x/gnHresDfqeR7270/aHhTG/gcAh1Hg5c2PR13S7/RdnNqo2/EHgwCB02533aGPc5pM++Ph1KeDG5B2ezLFiQR9bzju9PBte+B7g24fB9jpuWN3PBjmzbvDybDtjRC0LulM3E4X2+wFMMpgiiPqd7sAiQ62Oei3vWG336PjHHhtb4LLMOr4rj92KZzcoev6Iwn2njuZkpHXoaPveINBD6v4bm8ygn7x53Dg9zseHXIHWhl1xvhzMB63By72NO21SbdPB9iBNfDaw3befGfs9fxOB6HcIV1oqo2jdwGyw2EPR9/tTdoTf8Iwp+O3/Qn21CPByPN6FPaTse97PVyRwcglgylATzQP7QBaEZzacOT1B126cqOePxqOOhRHfH/Ydmmn4/aETKdTbNPr9QHmBGcK78Zed8oWZ9gZjqYubZ2LRLgBP8K9AL177TEZDLDkZDIYeoROuQtLOu0O6er3e9Npv0sH3WmTvjucUtRs9wejEc61Mx11g7FHt8aEtH2Ap+ozFKZPCZISmfI5HzgjhZ/1AlaoVlOK3XbG8N+gW3fed/4B/FEa3kxNisMa4uWgBNUHyuEO8O5zuYtXnGYrp9wZbxj9Oz4LyXkNW2LeyLyZ4Axbxo67Lu/UaTqjBuOWp4sIJC8+8zuIMW3+f/UGdzwua6bXyKB2dHSE7LNchbNk0tS7Lps7UHCNyjIbONBZaofmUGZPcMLIjso2wtwZcIL8PUaOYbAzMVjaBhT7AEcrj09rizYCjQ16mqQgBPg2XXboo9npv4IJD+s/zJ7u3nX7wFj/lvK9M5ILdHqsQP69a+r1O6ILl7aQdeFiA3IP7PNY/tzN22df21L7HDKs98Er5Nja8A8+DulTp87WUBV42Rb83GtMGn4jaJDGtDFrUFT86LBkQQpheMImSKCrAYydANwGfFb4rtPhLzvSS4AsfTmsG/ACURxVArDnprT8P8CfM6NYSnvFTQr9Iw8C/3wXAUIB8EqbuRgrW28PhwAj8O7e7bb5sPAdwJu+hEXIX7q8ZKdtDnbpfUED52CIE1oDf/n014T+MobtYvkTXCeoa4wS5z47dGZoFjl0cP+QQwc1XLUArbliQR1UavmHjo+k7dChOqxDh4agpAiO1C1Yekp5ax993n5126tDiXYDHjqvbk/Eg/vqti8euq9uB+Kh9+o2EQ/9V7en4mHw6vZMPAxf3Z7Th1emuGBl1LquysyZFBCqqRTQhqCjjINT6BonEh8BTqikooSRW0bB8wjorkdliLfrBr6ReXAm9XS4PITlnG/dw0LsxfkcbQE1qOnAEqxU51J8+z7UrfNW0KoIY8RG6s638kZ4u1CA/rWWoD0c5SNRmG9o12S7uWwRzlAFY8gWc4Jav/322/3KMgRCHKvd5mcswLmVRlw71BnUW0D3T1IvTmtugyqKFOjzgUADFhGBfstEhFUDRrgyB7tSepMi6Mjb7Bz/luPWxdRQsIXfW6WHhTjI86BIxiVILd9xXLlMgvNEmw49SHmNckjSI1EIHqwBONleURUW15Rhh8kiBPkHkdlt0IPPhWIuHOhi0iX4TN6mMQirv7FcvPRmtbfLBTqizDRXTugRvrSWVJhGYLwgs0dv17X9u/vUkWSGcbZH3/9+8kHt89+6C39f3a7j09078vd9TZ5eYp4pIDAi0E0ZGJ0iu6qKwOhwaJoikwVEWSaw/3xfWZ83xSV/XS0ZlDT6UGs1KGn2odZuWFL2yQrE/IT8uqzUe4+OA71h3mQ/AvEqEO9os0KbliU5yhUWnBSsD/TNrUjY2HBd+Cu/KS/8RikcbGk6UNsOtjQeqK2/AdCUV2AAYA6Kl6bQHc5W3wvTOYAbrV4MuWEJVDw6zfaThmzSapwaYbMcBcIZSdLnMZmGb00yAVJMF2W6Lop79Fc7oPIn/oNi3QDfUfG4hyITlcMHKOa0USpro0TVdrMPbfqhnX1w268UDKPxhPdkPQOO5iXM9hENeI9r9RYLfa9RECiVydIcPTTDy5AlsARUGmkDdSJ0y9KnTvYdLcyLGgin0wbSIIyUbDod+E8GUEYYm3SsqvoFGt2hkhhM1j3KUnKtbAjVu5fCvFlVs1BOC1WMJEu1ADKfnEtYwvly2gIe4bQV0H/XalFXL/qGFqX/vlGX9zNvgec9vIdNATS+VlsirJZI67Fd1lOd/1VOHjpM7AnL0oY+wPYVUqEpFpXjlTVAAVOvH9oy5qUYAesE1Hh7Z+7FwbkXE4eszsI4Wi0xPR2/J8+p4WHH1cbA6gShN1tFSRr6SZ3nbmMOCswQnF1PmidwM0Ptn6OpC++ET5/AbL3F4klQk1mBkMUR8NyKLEXd2n8dBq/PMM2jCCy+TiD8lVNKfT0B8y+vHy//0gyX30eoMRAD9PYrRMNn7hvFoe/U1YbnT6nfSCz4eyH19MpCwt+x9ech4Xm2SgMPwkAxBPOm6jYft1VgUsuOW9dNz+fhKojOW358scYre0Dio78Qli88+LSkqfSBx7a/r0E/Sps0itTGK0JBleeGF0z8l3Q+9GdM2wdofuDk5D0zziMLDABBjk0KQsNRUAvtBJdgUs6/11tfROGqpq1lOdAtaUnymH5qgbUvQ3XU11wdrG4zLy15oligl4b2DYfi7AEC7NIyemu6AQObFGgrS5MDuAsAZqy9i+7aeaompUgeVrEVyIoEGAY2S7UXfI9MZosP15uaknVWjWFBwEf+Bgk7z4b3aEHwCTr3VmdeortUz/Ds8hHDqU3zLRQ8x3726dZXP4DcSuIQW/MWTV5KcbiZLSz5ZDgf8xbPudkCG3z0Fs4EPGZq+997dP/Dp68DMtnMXjPnNBK/xvuY9HHGjEUHuYS1QU3xBCMi4G3r04+fHZ9899HD1y8effzw0YtHL17Thusgv+jF4TkrVNciUfjSxYZ3yG8df/zh00cgNX2/BlJUHUWoeuuDb1KHiW92oCSz3nOcaDeccVv30pLg4lxal/cBXZ+TcHZT69uiGdVR4zECcuS3WEZ1eO4ONBwwUMCVDpEZZSFPMGs77oxbHdKZui5Mg314AVsVpwz/D/00HAnxoUBE2Zv9Tm/91kmAGjQTzGAvKuet9keD/tTdVzt9SQcjEqbPz5tnXdg2I2B4XH3xfNh7qHn69MVTsRLNUbV10D3nosUCZqUwOkriWAsjJBDf8k0RNzNOSPAURYySXGu23lBXCpkIKJZk7tDGo7tW3lk484DstDKOD1aWXXvlX9QldxqRweTDia02YxufkSU62RrVknM8//lZym9Ixrxu9BdDPkuleVklhqJmLT8oq0VvmHhI1rb+gnWcnbZxtFkFtawVNrfn4VuyeIFuFFizU6fp9dt15w7+UcZNuwIKQSN4qP86OpR/G0ODk/PLt/Dv/PI733wH/V2+/W0pQRDXiCy8lF7DI1ywJDCjn8HxDFYf8RdbLvjUylqh08wLicY53RJkqDeq59a79AeSAwJLxE1fgQCxaOER9hJIO94L5KW1epa7OPhkTe+8wKMNPv8XwPjx4BD9IM2S1myoJcBApaX39iV+ew5cSJpY8CKcvfAQoT7PZtNgWN1g6NkAdIP/QAj0MWXSGi9Hxfbgzw8auD8aOhF9xTmeH+4b0vh9niqtikjOBqYK5fPzj5hML3Fjot0c/Gh6uDKDlhk5Y+qbpEOFIR79eemcfkFiYMgZ1nF4sQL056XzIc2NlH23oO9XP6X4m5UAcIqAw/tRxHKisFFZRUDhnkThkumIBKnLXuAqiYMHlzaj4HSBM26JbrSDfMNlHwQEMv/qH4gq7D7HAwYtDkfnP/57R94LnV5bUkY5W8h1Jkffu6n/Y80dr9cokqfk5lsXuuw0X5Hz5ICK540Mo1a0c4w0hN9wxAEy8uSI9Ep67kO1j3ey8PeyH9mBLqzzj69T/Pqans2Av6xi7jF+ILKjZu9eejP55UfAYC+I0fqcvtaaZS5ggJSp3DCSSaM+vtRqs7uI9IL0rTH84zMgubE8zvthJD8q8eEHWb4Hrk75OAJScADEkYOXNia9SPAw+sQCUnzPxwJUgbk4dnifAUlO02gNbYdTo+YK3xbVPAvJOTor0iBTGoOUrTsgwRn5kN2ZgVkVE/6B/n4aTSYhzuPzV9LbY1oHv10o+IXfTgiyTiQ4eYNuuHJTZOYtHpIk1Vt7Dmw/4CGqVSKjuceLcJ35BeZvXyBjfvF8YXafffEuoMmiinjQxUZVYJGmYbx8QVA3rVRdXjygU4PtgSvoAAdB19tZRElC2M8g9nC3tbN7SPglow8YsLUbTOQSD5fPCYllZFY+fMxWRsJzCX7Mbz74lL3NUGsahwBSqRjeCaoCfr2ZAF3kg8P36gUr8uUp2VJtAN2WUg3+fhZOH3tnEcrx0lsay/Gh9dOaAi8bK1THO4kVcMO7l94EnUype/W+ePuCaqbUzjFWRF9q/hqYl5VP9C+AZ3jbB27sl2QVxRnQ4ZgDtpCODWTGaOIt6Lr6YsbvLsXa8rKfrtJwIW397P3L0D9VEQzagH3tU0lNfh+EyTIEHAqOVytEAW1Li8+voYHXZ65CypRQQhy1vIYURso64hsxAVb30xWyTGbVtl5TYLUIuctXMFiKZvibOSvyjGBmwuzlwkvSF1DsBLPlZC83tObDkC6I8gUBBSfLM49mes1XnL+naeME3PlLyk7lVAcvbHmC20DcCiLhZh6qdJBfLqJ/F7HK+QbUgpik+WnRS/mXjJOG7VDQYbg6fR4TJNH2AmtGIfE+Phl5UD1x8ZKG2MivSRDiuf4MA8nk9+nFGl97a3VRXtLXJwBCzDrelsuewFlj0Mo5bMp0QjzglNG0AF1ghKL27YT4B043Wx7vLQ79JPwBeQbbeqCVNXpA92rKnRR/OU5Tslzn46XYlabSXsQ39NpcQLokWuUrCGzXw4uVtwx9ekMjDGxG0NKzQRMI9fxeR+vNAkMmnePHLx+94HdN3uasR5PdyghfhRO5uDgXD/736pxR5hf6KfSH3UAIVHSBWmGJsPMlZlV+Y7nIv6B9A82fn6wQsZTWcPxUg/JoIUMJXz+L+Np/gzK8gj/8JoqvqO4EgUQoklAlx7RI9y+eBDWuleS3WZH4OV7tec/5Zm2fP+xL35mvfV4kfzZLvWRKQFEKn+VSjOHL28qf7aXy9tR3cun0bYrHIyvGH5SRkcUDZP/4uPiTXGKSrk6QKWMlsietBLtF+mW0FqXEG7kkkN37SHp5d+LRWiafnvJKLrtZ41W9cpPym6KSecP6WwUyQJQnXgYY9mD5nl2sqpTLXlrKn/hxJJBFfiWXxdPvZZhS4fKb7DCkj3oZ4Cf9vAg+KSX4eZxjlPxGwSkawHLM7vfkKCW/UltVFzF/tpfKoa2+k0tPCeH4hb/kLzO0WD73VhwS4lHBcUqt837yZxs0UHrwiQoP9k4uTQ+X+9nyZ0+2Enm/8hsFo9MUzjXRmHg0y7ycb5YTuRR9YZZ7sppGcrEnwmLA4RkiNUAujENVPGv7Fg5lsWPhtwJ54BWjNb1Ll4FePGulsthAsUbyK63sUzzr5ZLZC2ubT+iNvGqj9J1W+sM4DEQxfNC+Axv+gF5Vl5XJXujz5bzxfS+Y5UNU3so1MFY9H2H2pNNOIpNOolJOpBGfAETx3lhaRnohlyPL6ItQWQ35jbIXIjj4H/HtTh+UEeM9virFUl4ZZSUilD8bpXIyJB6NMjKkxLNR6inLKZcVwkejjEKm5DfKPkF9DlOUs30invVSj+I4LwIP8vdFNAtXj5neGkqIR5UOzNB2EefF5DfK2niTp9gCXxz+pJV4wSuLQtkLudwpuVBXUXqhlTvhl3PwUuxRmSO/x5hPkT/ZSjxZztRC8MJWjt6IrJakr1hZ81rCp7xQbRMvlDwY9FnOYIBv73y/VVuuez88J5Nlvfb9b7f+X/betTmOI0kQ/K5fkWCzpyrFQgEEKTYF8CEQIEi2CJIiSKklkiKyqrKqUqiqLFVmAUSjMTYfbmfNxm5nZrd7Hrc3d312Zlq7s5s5s7OznZXZ7afhP9Ef2P4J5494R2Q9JKq7x+7aZkRUpEeER4SHh4eHP96Pb1+UrsVYQ79lG3g2Ke1yU2RdxpcAUvJthSAnbeOlILKHJb5CPxWf3W5aKNFWtIUwjifomY4jwrG5wxWTaWHEHglhWIn/kvMQGGlwOs1xnr9ngjcp0TZuZcoDU8NM9kaAACGUssGNCgGImh4EkRKp85lUlvhdiORNfLcVXsmIzTFaL9hZrhFaSq8OuHAZZpUkOlL/7re/+Q1FpIM//oYTZ8O9iaoKWzBKlbpDlh7SAEzbB6MKDu+P9OAWiJknerJp23/t5ubFe902dcgP1Ph6JIphFxxlpfnRskiAJtwYIBzQTKAfWwOBazf8ZZuRye9NoVpHrWoxLfDCRjk/1Xe0mxoaRCms1OlkUEAiQ2HRhjXDdzEXvJewC60Nfw9KNSQ02cRcpLjORWYQL37okrJv1D5Fs0kyV9qme3T92rX1htEu6xjxSxyunr7hFExZMniaDMfPcrOx69crGgOqW2+uf6hNAADzJv3HQQegrs3BR9ediQu0tH55BjaXr1kjFBqEOjZsdyW/qJY6wFGzEbvgm02QvX/dKcrH9WoUfjY/dxtfxZ4lLRIxLDvJMi/JxHTdi4R+PCfQGKvm4ETgJi7B5f/Yi90xpymp4KtuRSkSSiEtMdytaB0fGOsXz+j3eRztwCWN3hjxD50xhMeIuihU+IQ4CrLMZwhRN43EhaznMDPNA+T3Sv4bcZAk7Bbu6nWNQ2w0IJECApaAfFT5zXMua9lDI7qysb4eiATTpUd21IfZvjw6OxfOLv9xI7q8vqEdCerq8zpantWiO0aYRrMGGTIYFVVElssN0xqCq6wxLLf48R07X56CqZvtoqnbXvYm7bAJXC3avxNIAdMDMir2cZdiNkWdPB2LzFGb5fg2LVItW8XMeekBneKWmB+b2ag9mMJ+rdfWajqsigliGdXTjbUuXuNVokc79s0YdrS0f4XBPsxP0slOosUO6Uo4Nh7Ax/gSwZmz18b4thp9NdYlX41TLkq9sh4+6Iki+BtK4GAbqyL8AWWtoS6Cv1VeOxAHoZySmK/B31x7qIrwRw294Y5V0ddTuA2jRQeWXz22a6tWr2BoE8qJPmQ0T5JjVQR/Q0ne66kS+JuaS4xqiEx3kLRVEf6AssQoSqgkH9Pbs2gKftQCz/Uw3S9g9V5xFDIj6kreLtNyFcgjTYYhQkxLfs/dQ0shfIOud8TztLX7dGEgfaP8SKToxUVTKS3l07ETvl4WuzFgxNOwri8KXsju3Dj43neTHqeWBFlQkh0dNNoagRqrvd2niMlU9IImIvJvwxnMnFpcBTG0u4N6OmiohhsR73oSVsklE5YrK+XsGNOeDoLJdo/J6NOsRVbHKuU6IOd83py50sKlZADsYpRO7j/bf2hcFEjYO+aQTZRVi/aZjtqUHBs3K2iDbwDIXnoToR/WxpF22GK6N1bZbWbyEklIqHtHcmyWJQNydlScSucvasL8gyy6088GnTqAhq9PYXxpYahB1/4ydU/VumaTt5XBKzofqZL8OSBicciQnSua+OJ1ZxduS064reRY6m1gqo54EW1rqNHQhMCncce2q2N+Z7MSy3ePukD3PGoJ/8AqNu3Z9Iw1/HCMDWOPmUESuUsxJw3zrmbNcsPlFNwzIhW8mc3o5s5kilpNowFe57Z41PBQ6G50r3Q/EBVw9MEeVR9wGfxIR5VSxZuRE3r9WdIzfEWctMTy7RcuPLCl0OHPicvHz90I9xpFzdfHV8j8vj4jDKbnUkgBsEVP9HhaaUU9IUNDfrFllPAJ7EGZDushVN38CPolG21yoa3bUf3nB48fNclVsQ4lsQj3FW2qEJbaADnUCkCJ3RI5KaeqBmSjX8xAvxERciw5ZV0ZM99EgLGNt9z7ielcn0yO6Hkb68i4+EeYegHTQFjM/OiHBb8/cvLNkHqScm1g3kKvvhsM+AXUF3lhYk2mtrWECWNYyIJ4zMshrFe9ieI8Dtp0dWacYfHqpZsTyT5U4g1Ty1DAbYm7jzUahalNonDF/EVn95iBYewlnLCh0OuQmlPU7ZKbw8QxfNogw6h3+GwXPdl7EpHBDJAhvtIn7XaKcfSSwTCnV8xTSoSOyUqubLy5shGN34AkANXTyWp7ko9B4IFrHdDkUQE3qejyxnWMeRV9lraerP38yd170Z27e4+f3oV7MW7sFZMWVbdPumO0LKizAb7FUUKeemgijPdby2OPSJbsWPE4oHjMpFyxfvGVv0CP5bqQv2uWtyA3TFbEd9Ezrl77NB30ohQkT45h14LjGYSWQVR/8ugebMkn8B8cK5y0MH3RvQd7cdPKY2srrc4NbAkrntto4wNxIVP3vVk43UEk4PozIcrFrVAiUR1hBlVMoNp9+y0UH+GCAq9YCCEhdU7w3H3+9KFUcJEeAV0xrDjYpjiEaHH8Z0v4yUe43IE49nZG84g6m6TH+ZHRGWq/XV8/bHSUAOrJ4DPyh7kB9Iira3y4z54x+MWN/T1vEuG6mMIcvv0mOn77nyZpNESrZ2jn7d8hyWdHBcylM5H+ZLpxu+VjCJr2oP/OxnXfO5TdfZbwBxJWKVCmHIO4hwCAchUKQHDvpDAV0FWeQ6Z1fyeVbhgwQ96iNPzVCLXyxnac9Nd2lXpC942NUP3T6vqCBCobKN80ad8fDPO87MPuEOZPVnaVKthPpgnQCT0T9KGbmguNxqO8FwAjEA6BUxZwsiIq8r/sYcXLIf+N3QwNeG15TlvRTk/NEoP+KtZNO0zZaob15vWN2HPwMANri5Yo5AX/bXFIfX3iJr0A/fNREXoRRmVGeHvZvQghABzxWoAVLtnnteuVfZr5sp9b7EZOVz11sw0IHoLlAa9Um/vZftVn1WwuwJk+noKME2VHRylQA1z+6MwpifnY3TgvW+expYoFauyWB2mJVoSFuFcbl+4tlAT0FRy/oHTVSztonUpuaqgFxV9EB81ms8b83ld3y16E+aNzIRzhe3KdzLLKXX5p4zufeAxz3TQ/EkFGxe10kRuTNI2RBknIyeCqJG1FdEdVVzlPXxGaPVdpEYLZDKqJZDzEXM/EnSynaMfGL4GmbgJKY1NRwLBilqWxUoVGIHQLtupvH6Nu278Sj8g5CW7LyXEc6FYsnX3bHA2rIe2LrMLMApV3/O95ibWd9GCa72pCkLOV5aYKgWDMwLu5d4OGMiuct4Ryn4w1HCLI78fRpvUgfe6PeL/osQ3jIjOpgYOT6eRrP8mAf0myfJa06mPgik5kJ4rI0xM3MJFLgK5x6m/0y2cfmJrzPPT1NJ2csoNIPsFcRjW8uFJvq6PkeLVVjl4gy1iFUuzkFeANMtbdBK0DWpY82DJeXcq814NLQI1dWVBNThlVoJGmaIiwlQFezm0HO3T60msOwMILzPHD2263LSiRSsMkDWoq5hZnoTfmyRvb/VAL0GpMfS1QPzExCKhk97XZ9fOsPnRyDYyMe2nLVJFxYTMr9rIRyLb1ETub4rMS/3Er+mA9lJvFMvO2fW6dmGzlaFtZhG2T/Z61w6AwJiD1nnhIRmR0nDUieqhoRIPTjrg70a2KbjEqgZuJyjncbOJDyydYmQ155mZCqIDimMCcTXZ4MMjG45mY9DGM+CLY/N6ef6V6x3i+FSt/HH/fx+BF2/yhT8OG/um0le4a/m+ndWoSdnveCeVlNH3lWFCVqPSzTicd+YZV4tGRaohnJd5p6uimNATm9+Y4naCHDoLiIV/rTRKglU5tnmnLSNyAzcZ4QHRs0yQ0QPzDwW2qrB3ww/PxvrwBu1GHOxmBDNmGb0eGDClMZbowAQUmVRkBd8kLzq+itD/u67YCasB+X1+vNGAAYZCSDPFlfrXMV+892IuU41fEuW066E//U1ZaDk6jbBS1MDsc7JXv/uw3QAz8xgzFz8ewfEV/JbZVu8qdbK4OGUFf97Lu625yXLw+vvw9FcmuA9v3VCeHEXcUIqziZE2yq0g2E/EZeZJM1LysfqSGvE3N6uqeAjrQjE5DzezonrYUrvvzRArDheYprKsOz02VutrtSO8AtEaIw4mIgTgfdCNMyZNEJV7w4eoMEleUD9C2h/GKkFAikAiRkCan74XUTdVTNhc7K/bzjzERmpqcC/viK5kV7jp26kdOtltDq2/mfvQztNvTkA/Ter1HHKXH3zH7MrJVbNDDBDYEHMcl8ZJnucRqly/b8tLdIPt+ymo1X+lriY1ADx+n6RhWG2786OHVhJmNkmI1K3CUN25Gl5sbcEIb2ta1lwijDGxlz4IPU4g5WwVBjVybpZZlDYJSyPAz+WZkNd3lKSybbA0yzMgNWBuIWBGuZqlm3422VRq7vPmM4getB5RrqJDHVKWuTu4WV7tNzxefRWseBDK5y36DJ0ph6FkteX28z93HAaVff6FmhPpvRjvtZVWtSst6YgVf6lcqU2frUX01IasETxpR31MEcmzkkBKQv7Rn6f7WZ+r+sAEUpzC49xydX2VfWrm3HphpjCNL+0DFyrF2BgnfptrnZfPFl81Xly6ukfIHjdGahEEowaXadJuIndx5ske5z+aODS+8xu/INueyo885R9LiLIAG2mQzMmv/Y1E4wt0sXeK77VSrEUVrtirRi6nFt1ii3m3ztKG1hZtGQ2Nl5QNVfhw4DgFL1n/8p8jrC5hzJmF8Ig5AjeiscLNaY6uGCjv0aC0zNYdPNzSuIlf0OUeceImCtm7dRMPNs9kCHVkhYtzwzhuQH2LrgdaXt9RnZSNb26OAQCXlzBrk+J6HD4yr8kzRWeocKyHlunisopMtcSCH5nyO6Nqcjop+1i3rZ0YqSiA5AlytsTVAwxafPsbQj1axEF9MT3SSfHCXI/5Niab6NGb1WNVn3hf0jSzY1AfeEfQB/9Qf6Oq2OYf2Hia9CaUCQwb2nhskVVsE+tOkXzeuxpVzSQaryxPLd//015HAjGgFA5ja1LJSi11LBMZBRO/QposcuoNvzV3Za03mHb7Hzol1ZXBoJyM2YhdfbW5sRtujdh+vjg24JY9Wd7PhEDO1yahT6PsH58tOMlEuKaQg43Kua5iSuwDqIihBLCkUb76iIwZ3XibGUoE0NoEsVR5qkOA/ldbhW0b4nQqco9kYuyqScV5k+IeNeEKt3h0sO4AVGoHPEcckL162Migcn2g/HTKtJKnMgug7ECxwbdkooXCJc5Z3u3A5YtEONs4VuzeAuG8BCuENIWXQPlzuQdrF+14+Nuw7xWQYNuayCKWvOygWApGxnQtGthSkLKa45lr34GrNbkBvOaBsDHeeTqIJoYtaJeDSII5GZT+NSGmToiaRhMqoyCNgv508LUY1ZMPo+YpwyE7WhEEuUAsqPaLWtCwBH5UnqIty16SJf5jchT5c4om+hYu2iqsZywpcgB+p3Kt5w4ImCNvUaQzi2J10kCM1HONj/KTZygGzod2gAb3dgnERrrBMfrdGi7du8rpfiq6Zl6mS6Fj1A1/1ZZiONtUMdzWnGYEFQqx6TWlwWMo94VoAp8EgGY4x2B3aOOCpMkazGlhYXi8mD6cnIz9up6HNImjSRO/0xRyYcc8POkjysgRaFnEv1fKydYPOU16FkawnkcJ6V+yEkbgH+WXJ7J4rYglJ42OZl0ZDG30ycInMRsPajI1DoJhMTVuYSxcPfObSv/iBT//eYQv0d8cLgQKekUTLZ0UHwWgH4xGFy56+wTyjmCaVgnatcdcixxAOyDwpjENCxaYXxwRyqsAhgaUGLwsdIzdvVoLsBt0ANG8LHH92tF2TBoJHmOoZn4zmHWcdQymrDuMf4tBg9yok+WIfOc3KinbjQN3NLJcOO6dMOhBRJ+or1JZZWwlAZkQ2vCX6pdptI9oMILnLoIip7GVlxeynjj8ZFbKHNaZGSYnrVG1qBy0d8ZWaWr1tVqywk9iHmyxZ0EqPEISlqTX3HIEeAM4lSrZsWuHEW6UWVce+IblsnyGtHjQ6dTlomnb6s5kPOvd1HSdyqnzq1lMKd/afXF+/fvV6ihf2uj0RvmWHNXb6bKG241eIfZsNZ9B3oNBotaXMNOxUaqNBNkod3EnnGsJbBPVkSUX4sNIL1CYSu+iJm7QxxORPN5W/T0ea8cdiugXJ4azhRUwWGNGFHacPsqeIxeZFdpqPZ5maqMEJzgIdIY7JZLU3STooP9UvX/mgk/Ya0U+uXrl67WoX/thobXSuXI7l7WkzOqyqg9FxYYXO9V/ttnwGptu47N6V6ciKh9G3fVAwiqftOfS73/7dv/9v3/5Vzfge9Aq6cv1KcnW9Frxze4Y2Rr8VrlSxYxwCNXbzUs2ytjCxaJ/MSgybF7MinT9C5yaPwdUx8enVDkDgE5qgSmhJEGhNLrjNY6QJDVQ3PXT4k2OHYm/O1gcwb5exWRXeQNUz5z0t2sk4vV8OB3W+XF8ylpMQvAEiH17jYFQ3L8jxCC682sI4NhduicWLbOZ1Yw2r3gqMDapjlGwRAjzAjkT72yXFVcb4w7Lpi2cejPVAdH7orUuFYVO9b1s09bUlE00D7mnR+cUz+CFa9qbIQu8Ims8JRzFAqmUuOAA/efvNACSelC18sGRvkhzlLWjD53wGDTj2U4FtF7Khqu2maMvIa0L4pSM0uS4Y5WbNNq1yPLwxNuCpo+MSxlu4YNrw6vsZcvlX+lCHM4f3YNRLR3RGwDjffrPUeEzpaJSX6WeTZKy3nChw9iWUPhjZUEYAIhPsoLSgzHg5vIKqSwxUz+3YqTJNaYWEGPOmJWvPCxSjjvHpBNEg1yE68Mz4ylruMktNx1nLWTKS+KpgKqJ1H0AakLGhtSWl2kmNeMpiMXXOMkvkYQt99w+/Flo2kwcH7pbVE2QFqpmJqtG8TzIghBf6hDMjR5GAXlQ6x9pLKfb63U5WzngZY82EPkEJ3j5uWuUIQ1ZiBPeoGNZsSGfb/O63f/m/RU9TTB43EZG2nQq+9UvwNkNXMJRfpbnjPsbRqhtGefoxhSbF9LKlnnzuUilRjJiAq+aokx3rCUJYeUgWMmJmDfOorKLLz+bljfGbLQ5jLoTZrZpV15mxj+EcJIvwArWt0e6+MFUbpMDLozIboI9SYR4Emhd5A8cOwkzO3Pd+FrXW7nAJGokQfiEaYUiPRv7DP0ZkMLi770AuQxy7w7otfJkkESKK3WGsFGL6PrdHwbjVHVbE5tbxKhzfdGPO9ibLzdnexJ8zmCs++QUaeJb3KAicKd/I6vZEmpWQe32akiyPFb/7n/8meggERPRzDOU1uyFgWtI5RrbipoITxbajBNb11shy4kAq/nmRj+pnpL8FXHhGX4sY5zVU+OrEA+ooOnf8r/T7xyGNq4v5KMZvv50U6YA6KWlsF89w5c9XDp3qszQk1kOs6Tzik8zeJA45+MmLsLeN9nllliCKfQILkIUL42yij6JH6fHIg5q1OPPmRMaHVIdv3Sm57YAYL/zF+/S6H9ViJc5a8i8GoKkFO5NGj+8FlsZfEBykq2Z1VJfHWZG1Mu3Ohbakhn5zRqyhOe8zWzM7qnkvZFc2ox1+nEWHpnyUoS0bx6iOno+yNxGGdwGuMxzjTMdRBrydVJOox6kVwvhNmmEi8C9BwGja4RrIZAC9CKDB/aI+tEzChsogzErlY5qWN6dUkR7om2VhiJEBO3MUKFF7ZQctYl+9kVF1CLXyZ0YIIdsSUxiNaChHiJesOWejSyN20DOy7MBW4PqDnyQFAnUB+T1jwvvCzU1H5prI7CgRIBtvQvPWy647XK5DYxbVzYFzUSA34HpVNCl664WFopBoQydJeEFeWd5aGgpuJBAZAEb4qZeZYzMhrsHCmgzHinQVWNFHyaN6B5/DCJk4XrRpfloUul2xim+qUtEL7WJ/iKLF4cUzgOJO7+fTCez4+HzTKNzPRlN6AIe7tn3jOTHHY7WNyvtdEr2pib3pYPB5mkzqnFoFajqlqAqgvoCN9m0oWSRBuDMTwuye3qy4czV1OFATudOUAsUqzD10Gk7fDbsnTOhs50EvPk8xzGqncsTY5QJDlmAzxixB3EEbOKiBHz6Iem+/mcBRjFNwbmjwFloV3Y5BDdxvfN40KUSgewnm5dzp7fs0AR8cBO1WKzcxVvj/2C7GQ+Igbdve2UOOS6dcD97dIizMKsziA8w90aHiqI6TvwktCcTP48olpcikNINF2rZOT/dEoO/4FAMTccM4C2rrm+vrNTfRuTFRWGEturZuMy8f5qcaRs/lEAcpVqnwV8mgVZA7YNiU+YIi6a5y8s7dZHIUURjjCNMuibAIdx4/ux/R2KN6czi+EqVluxmTlT1HR8bSq2toqDnkb5b9Dcm1O5RyiJq+k7/BpL/ZCCMvTdqNSPj+YCQQtGAm4fbc3i9ZIeMwYz1+HiGPLdvnkwI/L3A1V4F8pSDdXh0iaqsYLNp6sQSZq7fgfZ9Aw83SJ3F744HcRvdq1L1SiDwBIO+cdGZM2q5E1BnMQCTRgkxnEMaij3Ynqx2tZQHA/iRFj0nozUq3bixFjGCygBDQ33SEMVQfIKCKc1F73Roko6PaFpZO0gErvfAyDlQ1ysl4ZoKu2+q2hLWFY1kNY9dE6F9tKoU6nub1u3/8t+ZX40bDrgIpxXIFGX2c9NgtyzRihNUyLwydga2UpShCOHHmmUarpxeGvs9YlWMdKlyBhxfHpGYJyDa5xtpwMeoQiwfyXdGMWCG+w3TzWtWGaZmgTrFWPWyqE1YEydHh4UL7vx4v3lPFEAQpZ0V7US0awobnDL/ULDBfxfifnfh9ZTlYtGMADffLe5aItWYCO7FrlQfgw9OOScfmGtQR7QbWDr0ItMvJgtgiZBhZNEKZ5IPC5mutcvSEVdGLKSAEvIpVLb7aH53+eZqQWh04dxf/7T+7AJIPHIwx3UtyDGfiEwwT7wwimYj3kkV4PgOHkYSPqyf40rJlN79w05XNWi12OXnNAk0iZLhN/FLT/ZpbGT85o7U0IhSc0DQayMQL7wIIMWwYJYo9a4E5K4xSDyyhEH5sMtyfzlSoe2SI8JVkSB+DOA7hiwPnMYvf/IULIelwNx2OYQDF4O030Rj+f3DaceSE01GbQoS72jTB76YTpUjRUiKzSPjGYclRaWaVgICwbnOv9ox2zLDrqikzernRWnCZQIJ05VyoDiLyWuR/6eCXQ9kekSuruqSnFA5ZuIZfPFNWkXAHaETYLDSKTYgc3ec/pbft9Z9KuwrLtoWM8wS7qnsB38RRhOyhExtHZFUyCiGuGNVUeDyxpPwp6XTuHsPMPKRs7ukEU6ZgNkB10jXUqov6VfVwttl1c/E6xDYb6m2jinX+1bcgQQXyUow5ayq9fc3riRjr/K6QSztdySfzJXrjVAvvqrcA3RERERrWkaJlQ01Optxe/V0ygyp9OY8U+QtZ+hk/1WtmkOGY9ThNx7+VaTr+wt4Gkpl78q2jMSUbdzoV5piv050VwcWsoePUPOaEWl+bO924Ga27CTmk7rYkizlliLxuGEZfhsVHJo1o/QINyxEPNjBeizRSsSs1G5zspujhfQclJWGJPeZubJKShOAlCKMhZ7chmGJDLlc8Q+5Xp9descyDOcKHzy75cd7ZpRpxtsv/+M8ugDy6UF1SYFb5oQNR/f6juap4iaM2KOGUZLDeh2puqx5pjNkXAgniYcu9uOPFAtG+bFAtW9MBML6GxlQz0CnFCox6lYbB8TafoaWQcexrM9UVYUt33yoBN1eWDJ4lKobPvBBtRiSoUOC0BeJKW4HDQjHRbkZrX/7kxfrqh9ure8lq99XZtfOLa+wjb1jUahtoNvnDRNhXrn54fdfMW2FEMosDYc1uWuazjhOnjMhUFDhv9/k5TjXjlnstVo54OsG6Rg37+6P0ZJHvG5UA4hFQmle5m9OGTTj5+GxASq9XUs4ldk2oiIrmpHmKPsW3pgFIp5vRk7f/RmV9Msu3P7VnnLui2DWyK83nwt+DqFgxegifv/2GTDKPJtlx2sonneIYsKD4whq3ahiF57ll79Q+mA5V8C4RuAuK0JrENGxjQJdhs5V0MNi5H1VGGku7H2YbTX/3Z78xbIwJC8sI61Bx2Rtwu7p1o4DL+ah3aw8VXh+xieQoOR5t3lgTX6KPLp4ZRrIBYqcuz2+sYXvh1j9GW6DVB7tGqzfaeSe9ZTUNs4PN0AertUNzIfzIcpqlETpOLLSK4JCK1KcGi9Rp/+bkWdNxayjMwgiDouUYxmuQtDBrRYts1feLHm0rSQaelT3mYEx13DPOdWyfwVy+SnoIpAa3Blp1OfuBcDBioElcLGo0kse6lqoSfsuDnmWR4Lt/+5VCXqtV2auYwGBizYcOm/oW3V7KiNn7ZBlLR046aM+OJRD28RJ26ldfYqKClaomKvKyXphPKjff1f+4ue0piOac57MR7fQnOVDkE5mefD8ZJWg4+SfRk3RS0PWqjA5SCl9WvHt0rEBRjMvOJO1wHrc67mH2aZDp0xtRR8sqoTBSSE3Ch1iOSTdI1iPJcdbDtHooVYvyovJDkyKT+WZWCCI02JW91U3LJwxZoIZjlMuBbeohGl85yIAxZOSEshltrmSYLs0YRR1LqsXpecnnkGa3Of0rvbz2bDsfkw+JLLEVcoj+PntjBB0Jgy0PJVPzG57H5XFEeNgg/1X83Bqp4+KRFU/TnmDx/GAoU9lKVaXIWTsrPOcKtRKrCjJ/7aw6ZhWVZDfgzoPoma483UH6RmVr00l3q2tSBSfIrBf6ry7BOZcvR5CFSjIDMBfE0rauEW2sq7Avaobcq6KxHtwKT705QbOqTIwswCHKZZ6HMbbdE9xK8cdHwSQVfnJmsj+Ce4D5KUBiF4B9KCpbaWIB6kPtpND7gsMryXIaS16kMliD/qBDL7ohliSIFQFCbw0e4axTyqZtnopYrbGQeWr4eqS8BBtR7QFah4O4Kbx74gqisBdfr/3VdT94x+XN6Gk6TFE5hB7PMMiP+MgsorKfFcrosJ8UyPHwUT+PTlK0Y4xOEryuk0EutwgCcYbMjgJH0p0bfayTqDPl7G9pJCLhNp2Ebx+P4LrNZ/6s8I0cfdGIu0gM9V6Kcb0wouQRNvNa4P/6+EqNbV5evHLNAAecu7sqFmMTJFwgrnqfckdy8Im+l9Wwb4d8FC0nBV+aLMQYJcLIitWAwOh6g/ho40YshlsaFY6nRZ8LbG7MX3VgRS/qp4STgSLPbWtRXnJj3h1TZjpNZJEfWkRMoLd01sz1KdCqaERwTMRaRhKyvtCMHVQvpRdj0ZuAuCq8Mm40PIKRAjviUlkv8yMUvJK2ZepDpW7Up4Llrmf4jTTI8K9+7bXQFqCvCYbR5iZNFmHsve3BSXJaRH0MSEEhKFAoZJVbBHyJC4WlMG5BTt0DQs+0aETpMUBlXdlmAmtTDFMYZ/T8gRDzYXtiSI5ukoF0VcdYSjARRXShmxylFyKKOgaNdjGJewLLjGbJWW80HcfNamYWEhIqzmpxV3cn1LiG38QhNQVb4LgCLsxWsO4zuo1g5Y550feA3Nr3pZM7Vu2ra7b92a5EujeuINVwocoyD7h5F2XfWYRWXutOVnB9IIU2pXMjCxxFdvhHnHCHq0HfPSsGqeUKoIJBmZFS3TqmuX5FkFLXg8LZF5oBNiJ3TFV1cD7NGhTUoBKaJtQEN/2vaaJmJm+XPiuzU7jrSZYhiZB4hVLXOB5CcyyzRUiSN1JHuFHF7FSlGjp20oq60K8q2j63UEcI1zXTGI71iQaVU3Tx4KBsYBmHHDgFcJH62XnDazGuwsrAoJtNivLnOarH9wUKI3q+qsnpsCFumYH6zAnfsxvyq4aQ8ZITaiBXdWKGdfX1BtWrGkfCtIqsiClgX1GvCGlSna0GT+Icn0ZBDKvXKk864zDAYyDtbMIWMRPcnHvJ4+TphG+FRR9OhmIK505RdKcDvvOs8SnRRNcjdPWeTroJAADkhVFawvX5iM+WCw1usJW28Rk6SkqWKscw/6V5tt3fPjDPNiJSQj59A0dOEVsCY5fQoqsE40XBDbV2ws6+GFRpYAV56ghGbmk3zM/Md1zOa/LdaimDGhKihtmoI63ZS2svrDdad/0WPqTPDTWpuldtlyX6rOukBTxr4qt5+xFIOugJQJe2yGeJ4u4zpVNDZuoixPrOlPJ8iRjV75kXat+0oJi2hhl6DXK4UuuNHBkRiTa7aTeZDkrTU0F25CTCmKVckKodfokw71Ls7cZOStrp7cuPLq01Zicfl7RlNGm+ShmeAapzfLY3SNpFee90MIimMhgGvipEeY/6AfhmjdJO0XiNi6mYcG1Uyi9ApAY44PmNTZdQDShzllVlSeifiJBLMhbpAHPHMC8TD2iaK4rAtkBZEj4ZZ+QrWluDv9YQ1TXWPDQMhgeybT/HB9snjw+e1bSCjjMvONeDsyikthRonscqpmdFOHpnso18Xeh5nRyVknXBroueTN5+exxlva9Qakcj+ejtt6dpawDwzQo1GjIxuiabyjp7P5hvdJUrZMCev2dlfVPxcpv5kf5b8p+KgRLDkpHSm8TD+Q69l2YDk9TYNd2gtkpd4VxuTbc21hVZmrE/IhagVGvfnwGY2mPZpnjwV81WpUezEihUcxVo0ecpQl06OgZBfoeUpfQuDLAPqMxN0WY6YOLcyYlQMfOjKwFmdEdRBprVv/0GLqsyv2ZUpr1RgB9RQD2Bv278WqDxJ0xlbsvXQi27F+x70wSmJ+klmXhgDiioPPVU0TQDWuN1bEFdh5wsY/6ouhif+6ImtCgMotb4g7g5BLmTmhWu03HzK5CY6qgDdDRZ+dGj9ITShI1Ash3WFVM85LA8sB4lZhgEPgUzB7d83LcgBtFeFmEk4NPFM8TlvPly9HJ0GF3SrXwK274zjY6zyVE6yHrRAB1moML9uw+fRY8+5wai+kcXz+TYz+PbXivPJqdHR9G//B/bx63Jafkv/w+eVIgAFAFn66FOEwr7xyAaQmetZILhOQdYTPa40B/3Ax/VAGA0Tfncbpu+0ZwQHQUU2XpRXqy/ioPnu1wSAHCJVhDYjLP0adr7YztJlUL+nRymBiMzT1bNYX6sU/bgqxSICM5XkwpgeiNWhxO1sEoV/8IYr0w9o9MSzjtKmAw1x3hWw9FFp/U7Op0r1vwHn80ILxz+Kg9m98wxfORpSZLiKyCro7yT2rldzTOAo1DNi/N0vpzEYCxmPoazGe4ZMmrND5UWnKAgg6N8OMQbFnChwMXufCX6WIclOxog3zCFDif9QQdms2fGEadVk/y1Jhgi0RyK38lx1HE57e1aXJ1VbJbAi8Fsf8AmpYvmZkhrbWzFQHYwoUx7Ku6MYU12bGYQdFTi8k3Zv/QF7SYf0DW8PGWbSdsX9PdrxAW7IOsQGsrKLGjP9WNac2HbEe29mxcABTiMVst8vHl1/Gbrgt3n0dKGXiK8omjdDkblRKq6cKseRN7Kw8boxyL04vLD+DQrRmgKRneI0dtvjJEEOifNizlZh2rV2uPljUXb4x22Mg+berbHIDZUfZpv1GnA2Gbe/bR9tMrmZDUnSuWdcqTSaz7ocEyyg3TQtTJcElgswD0mrWLtZcdAx8YDQzJ6PkL+HVdEFM06C9vjXSSeMOqlT07wZgbw7+ZuZno9hdbHCv/B8dXcdbIc6RVAIBQiWpxZtwz1UuMu6SOQF+TNlm4cx2//Ewik9qVDP/RUrzZqwmrVR50v+i0izPFCrMrz8IccF8Ln4omyfYKCBhpT6RKade/wMCQZEGBiK/ueM5taKnCFgnTUgVlVGgTzYWfBKa3KphbU+NqcoUEjC74szWEUM1lFiJz07RWkD5CEUBM/KVcWo6Bci19GHhjdZItC1Ks2q8Rsn8ZBWAEp+KjoptnAUmAtTdrnWpIyLLpE7Le89ZVvYHpiRAM9KZqYpPZUB8b+LG0dANtKy+bjJ3cfuU/HAI+N1x1ixn5ci9e1tWifbvPiDoFRhTO8S3QwQCHcL9Me/Pn8QfT40cPPxSO4eI6A/8fwGUW0PSgvPY+eHmyvbqxfva71LXgLW7GS3pKlOtW+M6Wn29bUtaewOLUt5fMnzp6QHT8ePcwT1vkGytXNIrIalKZqeNOMddyF2XyHLJgJUYxh6RtYFrOC2NFRVLOeZF1jZ9W0BtLJfWHdLYchw8glMsZGwUvIkbkoQzH4RCd9kBv8AZws7EGO/0NoS/4z2jagKDNEnYDpOZHQj3UnyG+tkbmgM4bxVWAVujIH8Z4gN+BA5RtMn67qhCYO5QGglZFlAauFLNPCVW5Yq0wyHLPQD2FW8VXGRmpYyfTwVrBNppSfUlKvUOBIlV9hqAQ6dCp4Ro51+BjcGdY42YKQdJhX7w6fpOnEDPrrJqWjJpWTk10r2rTLdzgtd6ixIZk9isYAmU0SrNr9TYo5B13ZlUS82aF8vO8M72d43Tp9AaCvOJWvVYHs163k4HMqcKRyUaXPsPtpmbwYHjmQ8vKGVzC0b6Q4S6ExjpNTEfpDRe8UDb8eJ70UY3iioUU7x096KsRMENJInmQbeJB+vYnpLwcZCIib0cYHZmBHe4ZEt80xrIlhIuTNKU2RBBb9heDUOSRg7cifJmnCjeWIg65sT9p9oE8QfjCs12zqHDZpChRZzqW9+rDZBcFkd1YuE/Tub+rQqDCldqWYStrVBCrUyha5O1S3WU1g/trYBkXYumNEZNze0UEGrxFW7hfcrW+anPYRRzzkvx3KE3YgftNwZDVf9/o5jWoo/tzygFTM7IwSVfEOVYJGkIWEWYHMB0k6h5VZzUhS99rakTRppZZ0x8q4xl56PfN/5+9V/Tq3WWt3khZ9zEb/PFN8VbR8H07aFHe63ZPR2rlny6LqOOUuljOkF88ip0KOCVgVBSQaP4WqY0LhG1Ck4nGKTkkW0dguhcwUqj2kRr40VynHGdZTNvKYtnySn1ampTOt0J06AZtz03ZDn+3a+NzGS4pMRtB9VYim00ChjwxPi2gmlLAlkTKaAxiwLbGFNo0jRpurC6YYwXwJazHYH9L6yWZHsYufy61eaf2H/wk274tX6pFO8PKVIanbJROxkJ+PnmKiHmYGezWQskqXxie0D4OJOGVkRtT2SJ0Oa0LsMpZ0TWjWk5iwWnNiZ9kESYHVSRSrWRvpixVPKRgFQ/xiOLA1Y9zyHgjNUDmsYGMQuNeWQRjHX4hUTdwZZn2GDjEE8C+GTrY4xHqkowwzSNU79wp5FCB3ggFhi1TbWGhzftzr9PPe6aCTKesbWOOV6NN00Ism2VGJ5dRsNHr77dFROoDPUb1ZvimjtQjJK9Z3bquTxbQggbWp1jnRSIXSg6rAgTFAtZjPC/wlpRnZWmA67qCmYxgVqOeZRNMSdlYHl4CyHPMVu9lcdtBaL+EFlk86w2z0mpsh0dQ4z/w5kOGE0bxemQHbk2E+dTifDLoVV+SMHiyy3kjQ4sfpKRNPI6pt7+4/ePT6+aOHj3c+3sSXCurWdGMKrRyvUtZbjPgMnRpikWqtGmopRj+IuPzZm4XJp6Q2wSewiYECHLylt+pLrfmcFSdtDYZTwqUIxeqAvd7rpZMnCZwQ2/yquIBeJiiLLLa3lPLdNPiXfukrdvY3DUKGnLwGBJOMxxM4eDs1xwOnimzm0euspfs+y2KfLjPd3RbesvK9wT0zYNuQ4tuNjiQUJJhqTEQnxROWjdrtErTm0OvUDXk1TaSaBeCf2ucupuVjmVU4PIbOIJCUiumgVHVQs7lNMQTqXR7d1nvSZoCrbqPlMA/P9qcMNF95TMZuqzsJMJlBoNmz2QRUuaC+NTGNxIH3H4WodwwHZi4Zzn+qQsmi1ZTVjJnctPJkWwJTS0O9thYdpG1MoM6aXQCblO1pCbfFEaZnQBlwkvamg2RCJi/FVpQURwWV8yGe2krg6KSfjvDd+yjt4DOJ0gH6kwEnPUYVCk9HMijh3GCqBUDbpoPvENOarTNe8e4hK97Tn/1AUvUOFwU5ZGjy9vMWDvqD1TIZR8BZjzE6AfxLifo4FD5GxZ7CGcRLFHUH+clKLIy+AfxZMia3IWlwrovJcde4MEApxW2YQVbONC47IwY6ly5t+S7IBl7GyWwO4tbN6AO9KoHhzZlcO1iFPQ+eX++Z10F03og2NlTcdXut7kIzvXTUPiUVFBr8Q/VToPSuJmFy3wDi7uUlzG2s+MhjEP+eihqVfASanXmY6O/zTpKLtDsqxX8JUB3KCT7OP4ck9wXgP96D5ax6MuQ9Rhwzzk1GalVnHzvAZPwzRzzZe6N/Q2K/6LYCrcB1Sj7Yq3dkvmD6Czjj9gVdG3evSkqTFy99s9Li7gLkN0fWZcMBNYyg/UAlanT/A+Y2Ms0J0B4xbEjww7GdgYkWy8VEaUF88U3q2yu0+7PNTol/rLalKIq2CtpG4d7dZzXXoqDdb5pWkfInX5qisj/JT2gfCXtRTs2p75eucXTwagaUBRezp3d3Hn969yndyexunFiX7BBbNUYSY1fFSH+ILQb1vWmjQhcayyCj0hQD0GwGzDGqSEKBa8uMR0wYmOoUDvjk+BgZqPGgsSx9LmWcofBxXfKMsTciD8qy2wgfAeGINtUOe6oP4bTn9hlXm2NgGrpWcpQW8G+5EqFhO9oZj0a42WLbM7za/S4yXO+CxhyV29zQA3RBhEKD5zRCkw5hfgu0VmHpsdzannsnSuV9Y9E1MeHm3yL8G4RRP16sU0NOetdxvUYjIJQ2GRiAtBA9xOeoz9JWkcHdAWguX33KaRVAbD4QOeDIgOdHDOvFamMTM8fqNhmNlC4sMcCMExpBkCnDv0R5FAYB/s7MV8xOVgyzooD9NBqZ6UWTBcPVVevrBscoi7yoZaMuxmqtofcp/isib7/Sdu+I1AAE2wFFc5E/8GWa6ooQVTZCkuTLfLzKEfpog1NMQOjZcqWCf/CV85hf9xgRyrz5H/8XjHaJb+B19VWgxyEz/+OfRSIw5q//V+XJk8wIFkh9XYrklG85DrQ5U9IBbNTO1PE5cJVfSIaCCpncULIBycDNxAMwODppyD2e5GXezsVo+mU5LjZJZTUDYrNmxoasHhz2JVb9dnRI0/PolK6UXwHe9YtnjCHO3THpTvknTKA0ecMz/zyWZv3Ac1E6nSi/IRK9cJ6GgGpxBHxY2nNvvov+uA/grORrsnLoj3o2cQnaUHfRUGhDuP0hUMdOzI6LhLfbAA1Y4d8CBGImlPFumJ79vn+9/HGY5k6eD1A5Avzy2ekYpvlHZIY9jCyLD+/ikV72HdAJq9f+FfO1P5xLs6dzaUqNL7dbNHuDvJUMyJ7AqtLWVbw6ojPDVNL/9iJkc8Cp1J30YSpUO8iT7VAIPswkJieC9As0I0YiNBuH5yA3DSimBiXSHOUnlMcNc5dRyof16kBtsolnFKTaujKWoYDlUg5XqdTaaTZw50vis2rgE9tJ6XhdsR2ObG8Y2S2KJaPDHzAScjutjK1IYdgxtXWFQ1ggnfzMlg+/+6v/i2IpD/ITjHm4icmcy+jiGQzovGDvthFmZISLxwAf7pDZzUTGZATnZj4CXAX7ScGeDFZNqflC8EZ0ZX09QFZZgSY1vKN3h/Ux2dfYJw6n9dSr5pkK4KFtPMeT4kA+yJfU8n4yjm3VKNZppm/GGYjv26Slw25gJ9EH22ZLFXuGWRJdsYf0hFl5XtWi2kNnkYuHXl9kyJbtljTxI2fRIbeyQ3oqh46MiXpx1KCBvDJmC2hkki07XTcQw9iJKhWYuTiAmklVjmWi6v2FaZaICayykUuKQSbsmVy5OHnf2oYZVohXmoPU4fawauxs0yp0TAJalK6CVmeLoOKopghM6KSwXYOp8VyT0GWaM0v+5EeTRl3nsCSzOeK+h9Jjy3LLypRLlvh6SFkPZSg0jAQ9w+Hswq36R05zIgSg8ig7tJPdI/lTvG2Lt4bGfjlWgJjoaFgSBLp4n0cFxZ+fmBxRranbzsaMdvJeZBRdntV0VRsNrwVq1MRiNdo4x+ybcHkPtF6xsIc87SQ83rzAQJTyDF3v/C+dvCzEl1vSl6/6h1kGuOLQzu1vh67W1GEM0sTxAATllrQ5RmjzIDE5ZkOe3CZLHWHygVPBUqXtpCuyvbt39jlbfs4u9p+8ee612TQ2hOEhJW/YDDfZkCat5/aj0TwGuRQq2mZb/BU2h/dxsZxt6G2w4DWO+ulgDFcr24wsL1IGU5QgxUv+HVAPDAl+FW1HlTkBAy/2UK0UVfvpaFr9Js7RNMbkzrziY4PHFMYQmYVPIGy0Cdyg5ucOQValIRh1SDpzq+nB+HP7I+m3ntI2RWsu0U8jYhtFuLvtp0WBwex+dFVWBfkctCc53KHdI8/MQn8PLuPFYh5BDOskjEgJjVV0XqpZYFanzCwpv6VgkbWtAKKmjxA3Y6dwHNAtFSZVPvkqa1coe5i3WuijZhuWDuge3xRaW6GhykoKWoxqG+uLyrUmDp95OA6To/RRcnyn1D5FdByQTusv/8+IBqweO4pp6yF/dcYhEgd+9z/8lq40XyUYHOa/0DlowsExeATcxi3m817lWE5rnGbCaq3+WdraLop02BqcxgohZl6bQVP+Hs6+gpyO8BHVRVx+zUc7uOu0mT1uUlq+J0D9+BYb4nQqhkxsL3J/l5I0L0KQADmfHBEoQIwfJ6NkkE4WJkdoRuJpXDLafeo612Zz0xbMxY7UViAx1n7SQ8V9Mli9XHtlmkovQ1eKsrhH/YA2axEX8sdwG5RrbRmSP6fCFwxLxtvruoa3/pw1R3RS50pzqMCMimNRAz6CL0gOCDqXHsTJJtQ6OqYtJUOT6ya5RxvH025mxeMTWEGbLXB3vtR5SzzbR0dMYahJld2dr30Q2zKiyq33KD3B3pdJDiuq2EMeZqNsFT7WPDBHN3MpenTqA+kTFDfxDieK41mhuCDm2J3sdqKJeO5WwspW9vfQCoQvcjxd6aIurE56XHxaPF3tZ6OypiGcaeFH9LGzhulo9PYbbXJdObY0bMlkcYxI+cbYQ7YCByzHG8xz5zf/IRKv+G5Wl3fAKrw2Z3MLAnfZxQIMozlahGMYPCOyA5JpqhKpGxU93fKpqf80/XpRgkLYuSxGgAVYw6cYGgmdQIvx228p9RtyhyCm5w6jmLmjoDu5oSxigzY1tckOAnmDEjJKWtArHKHtOYCWV7G0tuU0nHHotgUbZh2V27DxSmnoDIeLNzsa+o0ifdUsENci5GtSVD0XAe5FRMeag6y5CKOh4wYo23DThxmUt8SsA1EFZp0VRjUHLJRKzMbGCrTujqTfCYYlV0fV46Ml0sBGXMNGHR9y8ZASQa5rLrCb8PUffu2B+Cl33Ft9d5JB2WvRRSMyFY+baj6UKvI83vKH+ihfdqiP8oqhdtI2+lPXXGhvrH/jgSw8VtnHcoPF/SzS0CItNHiGG9y5GUqhkgFhE2FOLAh9j/Bb9KIpoOfL9hIwIN8Tq4VLeDIcb0W7+7acr9Z3u9PhNpaRu1SleZKXBvRkr4dpr4cWUiFgWwZT5ab8JQfuiGAKdr4QJlqw715FPqGsELhQnAAIqA0zAHEAubiJAPV6ArThZaZfWUnQeBfIj9SIKyst8VO9GKnvt6PVy3BHvezk8BGWtYlOK2IkFUGrWnyPH6Q7+RC9cWUoyJYCb9ngDYzzpZwe7IHqBAUgS+FgpxjJczhE3az32JoVICeRhYb1fDcVqVYMz335oFWmz96UZjQyO72EX/pCN/YqNuO0aRy22+XsACDV3vu6cbtRFt50UtuhENwMZIxHemPbYOCBGXfUqVqSqbkk4gzVkqDWiPAUo9XQP/w7VFtoVT/ZD8kZvR3V0Vrof4rYd5AKMf5DfarfXPi4UwX00cqJA6QRxxqJMUhjKVmbTjV91vgv0qjk3S4zVe/OTYvi3pxn3ItxO1uE05gzVQtcms1XIKZgMoVhesG/GKsYl01Ey8vHSTsrKaTpevNnG9ZDkppUBJdp1Q+BRpNyM7p4Jj6fHzpbF6Cd5PP8hkZMRnIUxV2MeIbqqj3FKdIzQzwklP6Fy7qK8QsrN2MzxoZtkIHAH/hGeczn0bu7SE5RsjfGF89ozWJ3yOvoyTyocMnLfjp5zPvgHS3Zyvw1QzC5/WLLAqCvcFlEcmDg+YKDgAtpb95+IwIoo95GT0bFtWzGCcv1TEWH39wfihr5QXWsxvpOidIY5jslSubDv2eqXKkiS4XNQnTJ0AsQpgAMUObeJDnKWwOTMgXw8qTJFX3atBr8QxFnVwxUhOVPJ+m7pk0x/GWIk6LuWAFJ2F71WdJ6hsdkKLizKSPJZO1S5mkowUO+IjekACEFBzjdredYFrwWvqbY0z9KjlezMh2icCSsBVDOEX3XTEMTrGvcQRgZfaZKvF3C6OQzoyMCZWraAFgbPdko2mKQdCcLZA1EylwggIt9s/g58Q1NJCgIoTdFSJB2PIvxTKW82SL+7bdI614zIGyap88GRlYEyLFSp5NGU5COO/FQvvDEA6yPIhTWTAAbQ9mthPDRnLaspXCXCiuYKVT41hHQxC4+DGcQ3OQquV3XNIw9DtXvhx8i5X/44SWkenGLFFJyFbW14oCpoxB67T3fTkZPstF9YFoBA2rP8ZoNBMlPBl3nKI8wXC8j+L/thw8jbfUc7e4X88xwVKMzQ0FKmEUfLPXJGDQZJOTlk5fCF47MU+K9IzjfyCuw8JPREueByTpAqxv0RZQTJlCsuuviLZDiTF6qsjqqjl7pR98HBIpQ5P3ZETdNFsEhDQPDCViy2sEDxRIABhRrMFbxCVWRkVNZaf0QM+UoolSAWMUORMkWVWbwyAqbKnWd3JzZ3IJWUepSirPLM6vsMPGkJGeTX//30R7aZ3eUhTa/hRimf+fxobxLA/W1NyPTLBA28MeYUEwmxBGNEM1hVqQcNi/q1zAbBekQpGzhddqXt7KmuuFjR3emsO/TCVzeW/kbJ/ClIVSMUaigGJAB/f6ELJsXVvADuKNRxMlbheKaC8YX+WSQ9UYP4FDH23WtO0jfrJLnggX+fV5ixKMA99IuyHledrF5eQudfE+yTtnfXN+CtQdxfJNSWKaTrZrXiC3JGlkRvIQLwsbWtpa1LGTHOm9w7Sfdje6V7ge1+PzCLQdo6rzaGBa6MwxyLzB53rxgtRaI4Vsfx16nfiBggrIyQ1QM/goMXiDSaXXSFOZX54vAmUF339UWLNjRJv13FQu2vFFLL8Sayqhx6C2GZ+0n9UvE/7air6bD8bNc2K1BmyIwqR2iFgnQPBwtq2x5RpnnYBwMGtt6PlrqcYXO5eeOhIUycTGMOmhXO6n5wM4F4+Hbb4tRGoALm0EGQucazFf/z2DDbK/4ekzJGpdlxI2IJnwzEjPvhDt1WHSwq4VNV92evFCrFmXYYVftny49wHzakYWNv4GZ2ves/CQUy1RyYqaCAg5BGDUsJQzw4fQIvZ/bgwJPqUlGaWoaWtmq0Y7OX72nlaSO8EE44NnP1pp4R7PP/4VO9bYwIlr2WJfH2KbtAQfU/GSZK96T0GaoGZ9t8m+b5oZ0Bl88ozI2GcQSq7JQ/9Y+zQr/4DQh7RcrJVEJnQZN8DbNu/di9SSu8hWSkT7FotithLw4xIp0ODlhhU+jvoa0vSsIw5Db6TxvM5i3znlxuBWqOyPwm+doEqwWDto1U/pnc00voWLeap1qEzc03ORpQVtZFRsc81uRCsO9mVJtbZgKwhmWkG2OJBhl5Go2tgvHUqit9zS7rHNTQbPc25RXSdvBfpqiZMGxYvISqiB1sFu514i04PUaefL2m97bbyaOJaxIf6XB9tIJxs+pP8XUo6ersNjQMjo3x7U4fk/zYK6FI4+MBlcLaqdIMP9alPGojWOJPGywzDfBga2AVuzLWhtgnRk8wIRy7Qz+/K+j7QGlC7SR1DXcM3GQJsep3FdAS5izwDwaZm50bDGe4ewpJuHpTOPf4Bw8da2AQ1OAQM4M/O63v/nvosfCld2Hnm90QRvqNQr/bpTVOXPxNO16OS/sQA/zr/r2Tp8+bn2lo7cKdfio4ynDq/3t7DdelFXEdFLTt+kfFqyDsgsC+02IvGOiEXzjwVYM9zjKlKrL4MpnZOWKqjqKbioE5zExNZBLBkJzmJWFrH4Sxi1vvA7tZpP0CO5efB5qXmKo6V0Q2S9KXBjBsUn5jfs5XjTxmDnAV2+6tV48k4ifN5vNqP7++920fP/9Bsj3BVy1BunkV79qRGvjfDCID5XlX1Coce0IlL1LxfvHIuQBNLy3xDZF8KDYTspohZJ0YehN0tSt7cbK0FX2vkon/LxKlbVpDZdZrVRL+RxIQhjPVBtY8dG8qFbF4AecxaS6WdSzcASfxVtVYvhMZrNnmQg4wX3toL6m4HU/z4/qVsMNRxfWqLhYOOEZKkLZWJn/uoatzA/UR9JdDEWUqnsP65Jqj7vdrMhSOMDffoNubmTpDTwcaEiH6JcZ+dBMu9pVAPiscBTgFOlV3tUiwE31JiWxlFo3+HsFYzMsvakG9T2HsR0SC+Pg6zTeqJ5mqOMCcZYbydHPgdhOQxcOU4zJoQyT4QrQGTTjw8W4WabbGc1hZx+N0uORz9X0rChHjJDk8GB0vKzkAFV8tkTcx5MfENQz4uN0wRMf0uUzlOWVgPk+LRY5YHC6nw6XHQVUmS//IJCD/z4sYwqS6sSHDOG/z1QwbwC75Oi91ACgij8A1uh440BYZxwHcNYKevZhQyPhxKKmV4s/nhBLrfPqNsQsNUQfC0i1/1pXdebBAlVdm1/nelvBumZlFqvgXCRZkbSAh8VtPDIwO0wbT3zy5NOzN58dhfpfhi/Zvv1/oBPVVpl08rQQWtt9DOKYw+rUcQqtrN1SQ7xiZ/+MvdgtysrFyyFsR+K2gvq+EVF9n6a9u2/G9cP6l7968fJlUX8Vg5Dfh6mgBamvvWi+f+n2lxfPzusxALx6+fLVWq8R1V6+vPgntfi8fvvmRarXbKzc3tyKX8WH8DGr2QGcJm+AQIqSh1ilQeIEZvvJ5Ih0P8JnPZ00InNmRKwljG/5FDfaWp3Cut3efLn2cu3Fly+LG68uxb+qH7748vDl6NWlQ/j75a9e/urFl7/Cn/gnlrz/8v0XX75PJfAnlPzpn7748k/x95/+KX1XX+HXRy+2V79IVn+5vvph8/Xqq7ONxsb6ebzW00FuBgm9Fq43oqGwDeAki3XkIwLXZvombfMMxGTlhHKLHckGTkyYiDfRLWowjtQUOKYUFl/Cxx5MdERNC8tvrA64cHNxbImUQ4zc4XG9ZAbDS0xelzT7ExIAsR2zWAa0jGqvW4NkdFQzP044CMooRyaGgXxzaCSFbTOxwGwuYvcQnowkFOpm+GIjMERMKT5jlPjZ8pvC5FH2+15nlYAcGBfpjVdiFS43otXL8bwRYBvhQVwJDKIYL2x0gfYr3gAEn6xZQEpzzG+04lE2OS4GFIU1XMcZ9RU56g0Y9YaNhKebCUWMwNj+yUDHCqyesWIcnq+rr5ZOAYuPjDNzwGKrFQOrQK4MI/dBALnOTOGrkw5M1DqeKIWNLoVbx5d+GLlrAeRmykDp0ETNE2uwxaU2gSmbmIj9LIBYX2qp8LPsJQ6ddIZlez5lu+uQ1q0+JaqsTx3/FT+LhQj45PlNwmGOgVdWnDzd2gA+fB6H2yRDeIUv4ILNh+wVluIFAW7AkscqqcVpg2JwPaHj2Wdzw6Ftali5+3/2ygUIshTMe0puNDUH3OAQaeBBN22CpDt+MsnHSY9CfLpPnKwPwmniLI3kqvMkH2NwUNea2Myb3ojczOpSeBvk8FHJds/ocIsDeVz9/tTaGX4juox71b9lrHBdskDf547FyGwmGbjqREvKFrQTK7NYRlIAkgLMJSCJ9VdW/AUj8BvC3iChTkD8QElHCDi2TAmy5BHG28I8EjNFSTgEdJoIwyjDFJa7aNrK4ubh4WH99uYLEAdBKASJEARCkBTj2/UXL4uXB6/evx0DRFg27DrCYRc5rGiapUPApVI47LrS4TypGRqzxMGukgcdzf9kllgEX/Xuhx+eRDE27L3xu80auijE6cvEly9Hl0AQv3SR7hBWxoPA+kNzOpgeT2NXk1h3Po3hFEgSW266QiQFA5sk7XIPM6E/BPJ6PhmEL23qhma/dQ9tOoubQwyNX1/zLzBrmZlLb+i1J37SBOiLWtxortze2nwFs6sml0bAGVLUOODS3O7jAJ6AzAV32Z1Bhks9nQyskdBv0VMoVevAaCFp91NgZQU1EtsWoR4ccDOCq0rMgfEWVNoKQrZ+ePHs/rNnT17f2T64e04JLLBVpD1s9ja0dvPiGewk4A7Pnz5Al9N8JMd0fugQPGZEUO1jZ82vitx7ejlOUDirEzCc4yo/xW2ub+qdo6qRFjzSBjbmKNaxKJwiYV5bxBqcxjQufkJg3tDGehMPHVtrPSY9w5gGGFzycfMoG/GDZO0UTrlpKyUv1nHzOOukuRk7cCHTfsuC0bftPy1XUdPVoSiQjm9tn51gFwsAkiadipbtCCAIFwhJaRsedrtXO1c70t5vkvX65eY1soX87m//Ofo8nz6DaZE2hEmEF2XHPHHcJIq8IB6Pbl7gu/IFmPTBzQuB67FvNkiCFR5Ror9VWgAyIkxuHYZ8f5d498Mwt6y+5G/mJ3cay/502DI86CPLCdUR/FDIxMQsEWGbjsiONyP9IZwUVgv2MmTDXlRM2t48ZsOkJyV1mM9kAJN5IcK478Bfb14YJL88daKHAspkJUJuB7RkbsgW25PGfXMUsn53MmNK4SuGKrGk+UkFASIydowSAIWh4rA5VcHa2snJSVNst9VR3s7zowyF0+EaNbEW5Hl6S57fxij62M/Ny4d2P8lgQNbONYy3AZf7fJiiPXAkK6AnczZu5ckE92BWplsRdDU5HZeA+TDtZMlW1Dud5GTHuBWNszYwjXQ1w+sE/blFaVyKNj0OB/reU1+9uMu4DOJUw8xHdajjP6Iabi2kpSX1vssWEcgVDUxOxluH+Zhx/Kn6vLo7pGffx0Hfyd/UzyJsYFPWbiB5bnIDDWkyT7+axXiQAVGswV1ynI/rHCngU1EL5Q8k10f0+FmrWVFJfVSTaSf7/qhy7WVRfXiKGXCXx5WCC7kHwpyoRYaS0Y9YZB72dugighUaSRqJ9aFSJ0lfF1BKznd0so6b1gy0MXWWZVo2bmI6Ewq256utFjf+L2b0iR2YajvX2kZhYGw++xYZhyKbi1PIR7tcHO1yBtrUes2EdfEmiCqkywqk8QVqko1RKAro4hZHfRZxYh81E9TF3ECiCv+Oh78R88d2cJNDo9PQHxQenjMOq6Gl+4Sfs9YET/uaDc2Hlejd/gTnsZNRAkvF8UyNwwHtfIXjixK6yaMXy4RxbTj+kfBnGPYqzPMINuAJKEVb37vs7jD/KkM9znE6qSejdj+f3GXjezm5qQERtGs2vI3SIbobffL8wc7Hr+/uP/75g4NlXCg98cx10AZEVgFDuLJWOlGmQ/1lho5tpn6NFfRP04SmqQ5z0YjSoaX+NaZkXoYsdYBbtaqdN+WVkMLpyBXBK+QdVJhhkHa6vT41cs5V4OOZdwv1Rz7+jGbKqJR3u3Dd+gx9pvAgvLKx7tS4H65xP8U7AVbZuLoeQIY9tAZpt5TpYDCrzeX1hviRjeoncIrmJ0xZjMAqo7gaIRxORJNuHqI8xsw1tfGbmtY44VLmBYXFa+P7yphB78M/1/WNTkDdgGZjXSWIhxiWakUh0spLNLW6FF2PK0eL/TuD5d5MxM9nJ58OZuJeguy00qKXdTE7MIWKgL9VdRkgXSbmi81MuaSRA/HyXtY183vnRXpPNRHOOP2Oo5fvZiBvg0ROMxs9S0Fiie492IuecGqbP4kOTkfttBOJfJDRXnKco/D+Y4Y0zwqYBNlRp97Tc0SaBfhNugX4t2lqlAzjBYTDz1lBDnkKRPx2m+e4Yh+np7aNgVpfNehmAbeaehcphvom4VTggThxpxRdpCsTAXJRSPvH8SMYGYoObDmM93R5HBk/HH4s1H/1ALLCxYiyX+EbjFADOTNgw1WiuZemHah1APRbKDy7UNj8eppOTg/gytcu88n2YFCvoUfZKqBCupYIkSK3VLrZx004zu4m7X4dTYgCwdZoWunGhloxYIFY/znPrxsUrUux2xZcJ60gNLQP1oMxNIeRE5NjW4Fhq5+hS7QF//t/wwbff//nQWWFAGPbZLjC46Za7TJ+JXuv1B4mvUkaZe6nrUqfNcbTWLtF90bFrnCi3HXeqMn0iQTfNR+gnrxe79Gq9dSuUWTubCPxiAbN3nIyjFV1gnfGdopVGpH5xItJct2dW5gShZF9lqY8LWnSB/lRAsvhTLDzMuqxcVXwLGnx9bMr+6xJrT8gcm+SdUwc+APuk/oc5453maHlzM+/+wBT3pbZQHghFJRUFYYmnNznphY9SYo92lgBRuxEIlB27PDtNczSayZR2EVIifJOr3ETTcudIZYpsDe++6e/jmh/lN4GWamFEvYBRoCsdFxeel/8kS4FKq1OnySnlCD3porjDIX8hgszKTKbAS/LerAg5w0fCuNhgGibwh5OO0FegGQv5qZJEQQK0pPVkAVv0mVsrRZ7V41rVyN1/Gmr/Fqjhm8aqjna0hoKWMjjLgNdwjRVmx5XR694KeBNUCaHo+LaVXlMvR9dwUyGV53HFXouVxMlPQCwW7LJx8NDklDzJG2NUXUF/TSAyB/g+DZJZQgXs0zWw7+oHo9fVKIZoaGfb81JzbZYYiR1ByC0xXZaNBUSvv1vWtYH/LBgGx0Ix2k82zJU0Jlzde7GrNYEF8NFnKkoJ9FffzEYr+QE43lW0Nb4UEs/30P9j3J07xlJMp/qPWY89oXFeMMwuQv3EuP4mnU4fB+K+j3SE3F5O5/oMjPszW8wEd/vgXLe+Tjem0UjFRQSog83fyjp+u+RQGw+r4sby9rLZn04vvor4FXDuP7ydvP9+PbFtYxNpWWgKylKh2R9VhjRQdrJkrsD5NvIIp9lWjkrmDRp6vgL+nMjxxSaPWxeHbSbUd24IBlQlsoE1ohGRk2aY4Ru6OWgLnrCJJIWgOoIvtA572IhfxpXNTNArOzZ3T7H2Sz9rXghNSlmRc4SfHNMWvg2pE45BJDT5431Ns3spkTV7MEcDYf4dSdCTi0jMc4p+/dNcxpMHOTLnPNchp8GOelY3OLhtPSymlJP0ErxQMZp9b5y9my2ECwTPEFrrulC1vGFn4V1zdb0e0pne/q1lhn+q4tYu4wTpZ/DQew0KoU1zVKxMOzN2EyfwTXYFEmXtWfwrRnMC7ZtEYT7FiN9BDcyB1gV3AY/qPtq3R86adMi9Ls5Mh/e4Z+ifPvtRBlpcUNh3yL48hA1fa38jdqpVnBFCrz5oPsIGOUdVv25z+S4uHVSNDCwUh0aZc9II0kFbVLeMlAc3Yg2rlk3T6fSzchrOZgDmmyHecKS3iPp5Fn79MHu3ccwUfzJ1zIizaQdIvhGYKwNDAlOkcdxy6jrEh2Bs5pctDHLJjGZLPwygMBhuw1T7VJ9OywTx0LB0gChKkqoR7AlyxyYqjp6n5s2L2TkFtPJMOy7UslQa5VvHjNePMJ6m1C8dLIkWdAGm2DDbMGMg8lgjjcdszY36CiTOF0gQTqiirZGVFo/BK0Y+Rzam+RDMpH17WJhCYugYaxltqitFm9deHVprWcZLmITAXsyM+NRcoJPZAzoaBZRektO5tg3yr5QloK5RFlq/KtKoWqqbRPPsFO4aGMiCXzLkBvRavRLPcb67c2Tk5OXzfg2/FWi5v0lGuK8XMNz+uXar3rZuH8qigCRAooymPMRlVERlgx7U1kPmkmwXjIYpJPTl2vxbe1m9upSbKJ8ZmitKpCns0Jjfz7n0dOxCJ2kRT44TpkmhDkozP1zLbKa2l5BEgygnCUm2dB0jF8xJw8J5ELtxi1cOjku01A0ZF4qcEI90UzzUg9unnnpGRtwnisT0GSc0XWgRoaluCNFm2RXihywwrIUmTjISP0cTWzu3X1WcxM82Laj6s+e+Y4UVY1DGXyqOlsuHcgvrl+vMCg9f2+R5g170pnv444qVQygx79nhPjKUIlIytmZulqrigiSqarerlRCQwUYbeBBRYeVhdKnaTEdlIURQH1FtW3qkB+y2KhXJzg8igwprAqRXChW+oVbv/vtb/5ddPD22yMR/kq9zxXNZpNDPNZmaxFWeODo84N/VAR2D+EkR2ME7apCE5W1u9OoDyJGRkFW7eOTtZ0rN1qTW/fzQSfCO2/EUCDrUHZFOPkw2qq238Q88Cx2iqCgt+BU10E8hSw6oOO6A7KCmAwzQlcFsnvJqNRoFtQUtFCmUYETDU0Bnk8mb789RrRQn1ACsj0Qyo4YIp90QIBppkdFM7qRDm8BsdxYg38b9GuQTHt943evRz9iMVKMZ6+GBMv7d9HDbAjojCJYmaNUjXD26rqHHqov4NCjJXZPvTIbLByxH2F9yQ1LaxaIdWuQKuTbHEAweoiPLmJBYRlYvEOhz75iHGD4Hrpn2Irc2TcYisJv4RIK0+W8BKhIIt9DFp4lDS8oD/8giXg5gXeeyBsUdwu4dckPdjs/zMAnLPBqkVcsoC97KkjJlyxbvEz5NirPBHxbAdgDuAy1+weUzZOMZUJuKoBVUac3a1sSGZ5yxUuXzJa2jANPc3NLyRF8EPSFhK+1nEO9h8ScxQWK4vbXVXLE13OlCB7qCivE1FDtRzFn0GnnMdwtHeWOexh6cVBJmpjwR+nnIn8bgc2NloCgULdG+xOBx+o3nu1wIoxPKbbjxw8fPPmcaJjOxJqjJ5PN3KE7TOSWBOORGEBhN5rvMXV6YuRYz6NuNgIJ/TTQ7E2vWVeks0jQMHippENTcHdfTPHGBgd8vUxasidbnIrgy5aUyaRhU8DcA5nZOB+vArhh39FChtEKmFmIjCNwwzSv+qUQ4BCbWPXKc/EkGaXC+KuTFVJnKSU+tColohjlImMbhimvqTbIUWmxFqgitkBNbfnaOhslay7ERBT0mTVzxu2FcmDwZbsSDa5aiQjZ2LmwOpGRtVNjg9kpnPl14TgZqDNUOcZjuytqKoJWDr5tq/mE4RIQGVOY7IKt3VzrSUELsUdmM6wsA3ZT0ixBkrRFx8hoxXSFrPeeOVOK0f9KDOCOrtcsUzgzKN5nGtGV9VjaGmqtr/u4UzEzxu71pkZaHC4wO75xIq2TaLLiAK88vD17mLjqsUq5qrufSGNgoDrX9jKATOy0sTDPqZtpSVsB2VASiMt6GHX6rxAmdtMW0FY7RUrA40heYR1a8IeXYTkOz0CFXgIlTbmN6+V1+/QIcc6mbqBhsTGUubgepafoieMawiIZpM0jYdpVuzsisymQKlJ6R8In47SbwMlWpwSVM8c2lxGJE0qxIrNj8s+rVRAhj/FiHYVpkA3HBRBCBaW04bNJJvjbXB74WemnF8Ia7ydYRxLR14514gLLHS3Goc/1SCtVbKhzxUOOatdDCrY6z5ICgrngcfwgXVvA4EneZoHF9U4HGEpbOh6SUoAuuZ7dk+NsbDV4n4N/o66ALPqogWbTtriXqijTB9tTP2oNHo1Q1gkOw1YSiLs7PfqSHqaDuTwZl9H80ciQZaJDeWLAkjCXxlXB2zCsg6ZBXmyLh/BVPzBGZ/0NCy/cs1VLT1o177os9uP5loshHLY/DoLVjyT6CqxXxjAMxJXJIs8wMJID8E1ntctJg439LSPBoch2UmEcGIjB7dtBipQcE9HRD0kBItARmNqvg8t0vGxCkGC/TrRBCqApaWb4zmeR23895A7ewSTOm73KDr/n5AVnDa2YxZzd7WQlEuEIJsN7J8PTY6S1BQImxKoZlbRDiRP2qeObztPHCrcGlUWzNzGojnics22W5YrNN0ILrRli8Q5XTFpnMdZzlq+i7+9N+aGuXfNu7zZtGnoNbanftNi9qTie06soZdO1oZfDSn7n8E4IYcYWk18Zc0E5Q5USCv5EHTFcLF8A13xFyTOGmDCXovC/2MsGGAOaSzhM8ysOxB/HsbDgXW9El9fXY9MqgoZ1ByQdjJ5kBVn47s//d8qXcpxMYBQYi13qvK2gC97s0KiNbF0yVqsJ4mQPmNmcCIUm0wqc4yhnVqCNIbOby/HNuoyGjfas+6BrBAj7LkQWtG9DfTpXPIfy7Ixdgvea/NjnxsxmRnknLaQFjC83v0DZdhUtCrLOKzla0xV1gE8O1IgdViodKLGYeSGxHBMv3snC6ubBqMwpkchZ1Er7yXGGZpq1YpjnZR91RJgtE/cyyYE1J6Z+YJa6UNJf7We9/gDNeUxvj+M862AlwxmzojFa5hkt2eq+87Do+niS9VDXJzMmjWAwwL0wWjW+KfHL1wTFSAx0nY/HIM30oXcQZ460YBmyKROrzYHUzNUeGjETitMC0/16WXqz40Wfg+CHk7D6tLCyEYr3lNMCLzZISn4SvKHVmq13rcuayINgq/Ov81fRoXo0YhZmWdozVMztyYeOQJK+oSuXQ4VA8oGFczTKt2fey7kM0DhUtsFGbEYzz7gCCGVhcUFnZi13EFGBniUixO3nN0NWA6F40UIukAeel40SeAGuPsdz1NOAz1Y0xNUyX1XxHWXUR4kjB3/kAJFOEEimXMmooFuHf8gj0jKVgrbZ3NQIklkxlzfnzWU7wTylZlsifrdeUxnQm0HTCZTVY7cRDiwvl4OxRwXtsPm6188LWpy6QBwlMmrLawWFw9ltiCa4uCvsoleGTeOx05pTmwPwDWHhgCAC3KcF8aHmPK+2iDKWCUNAFYLt28GgGM7LY4Wihgckg0ahCGLc2RUvdisEVIW2QOdOhxVggEBjfyKSdrncRECFhSYC4bx8IH//Zx6InAb4aebHFJ999XBQNewHsuD6IDibqUErZgaKYzuXR0VmUDFr8G25XAlQYf6cCThvzlTGQw0i5wzzE0dr0YBShkrKcaFn5Q1VF5WKa9R7P2oK0WEwhei7Th86DKQPNbyugjQB82Y8T9qUgcwvQBSCJy5BFVhjIbIgQJep/MNfmUxFQent1MlQaAsQBQH6aXaDV3V5rjn38HnzR3MUikikjqDADC6dl8XLymLMH2qAag6st7X+7t87c0hQijFT1pbABIaytrgKpzkTZCVleS+cpFZUjAMiYXKczDYRMs5HhrUnStTXEbAt0MUCWQvgZTi0HTR6aASLHgonuKEKDj2sDAotqQ/manC6TVjcHdQZnUYUbpXash0OMDjZYjOIkD6hieBmhixjiNlapDatzJVE//Wios3ka7tjlmK/nuZGkDOACa+YTjGfuxc9s7JLys59XY1EZNq2R7JD2c5vGgPm/OdwYapOku4Ax+cX7KSKgJStrPmbf/ruN38WCZ2NTMJ+8Yx7P79V0binqtGfDBWNFTBz8vUqf7pw66OKVqXGRkbSDOptnPU/1/E2kZas9NJfhzY4uqEtRiMI6RMnllrWIagyuztY0HGDgf1WSePnMg0BzDYjbUUO/Beq/n7S3ehe6X5ggzvR9LUy8fnRV1DmAC/EkATwH44h0VKYa8sY2WynTHqkLL+pONWzpCc0oOo+CFfRn9RIuSCLtI7zKmZpeA69yIwK3j1Vq11FZy7/6S9MCRHC+oTAPdRMGHdB1Q6r1z7ioYiNA/gKtKzqYokP9xKK9IL3cFRC1Y9gc6K2CVcdLVKO0iJmVbDqwe6AnAL/5b8Iu97zB7sALDrU29Bbqv7dQWgfltkS24aB/dnC8poF4hjLViulJPwCWiRvSFzXvm6jeJd69+20swRBILA/Rm64ZgE58lZ9wjJpaaSZdXHGel6cVVOx4Ck/8KqQdx0dSCdt56gAeZqfCJ8LoZ40g6BU1aiDINYg1HDTc9cWTh4PR1hzngOitELdFrBvKhHbi12Sv1k4BGv+xomTCH2AfPLGUYNmo1nuvGwVpM1wR2NlU44LWTM/yPd5/X5Ts77nI2G3EzLMrrDdCTw+qq7cNLVVVjhnMx4c3SuMG5xRTPsBoLGMRgThg5mDe1YYaIZzdgSZCTggnppnkWkRuO8ko/ZSlyhRY2YaRwnj4L593Jqclh7UgvfK4IqY9Cxs7mGoDZ6YhuwirhSloJ42yHAN03DSlFnk5XU7nAdzGamdXqlrneXaly/p8fFl0bz08tXFNbYuYljx0h17cYfw40yOavu0EHTg2DB3nZnbhSs05Ct55XwwXOxlbB82MU8kjs42hufyZj7me6cXr2Vndjhra1AEbI8JG3ciWXO7C9+Gxl8HWvy6Znz2tWd/wUk5xdi+nsLy4TMVsqztY3x/GmVmPjTG28rI8rWzzcq8TAafwg2sIA5ozhlI/Z0piGn1Ygr7NOcNPMVooXV7qvPmcU4Oe7cj8ad0fNuM1oFA13VMHrsDZSAIBQ2MiBeM2H8ssHM6HZdGt/KH5eag1oTUwsZIb0XrUMmMeGVhvWbAxtH79BCPQ9kKINapfhLhNp302caTSCid77Jpa6s8pQIZH4i+YKKIghh1fCSiv7wkYdI/frJ4VO2Wq5ehDqG0ZsPw3eqEQuPepLUBGfenNbfv8k25RHY0gA6P1mY8DOg8i6q5+O4ffm040CFNma+h5m32YJnMbVyhAj3jbmvAOnnEL56Z9Hke1S+ewbyd/zQ+tNdb5k1G1REMtCGac0jmx9Ch43heI5LvxBaJ+QPFv9ykQJmVSvVQv9/bDsnvNqxl99mqmbri3A2Vl+cLh9VH2AChYHHNgvEIRHOs88j8RSt3GakbjwfxEsx/TmrneLVkNQS+2aWUNKmnVBIEdVh9mCAm1Qc2wYfOazSNIq2iCiZ1VtWGHdOHX1yrhB3P8iItKZokRvoOhsxwJA5y+Bd1YkfCl+VNDtdgJ3Ocg/UZkBIazQ1bq8h6VVM6WuPq5WtwSlJECPNrIxJRpNxikfiDwooAuc3NE4hGI4N8idwOgTFhAxZEyObbRDNulv10VK9rw28vKyRHfhO25HinhD7gfN+RcUBjBz5iCDO1jD3Vqi8n0eO7Dmu0fHgjN++i/+s8lJ0xHNuxiwnsOFZPKKWdQ9ci+6CoE8pD2sZ4Eh1MLqYjEodyvqk2zFHxQ5hqAC1gVPBTd860JZzyOHfTmummAhlCsWbs0+bIzMBcsQ2+70ZYZCtEVRn51ISJvYD7ObAPFpqYsT8lelIW2z2B/eNN3Y+5Xb7PhnG3jLeF7IWvSHBqnT/dzEx9I7YU3X7wi6NlKvZFgAQQ8jH4wgOZtgx/cBBF8WMbUzTZsbhFZbyFd8nKKpDUnOgd2h/k+dF0TJutQ51gKoC6kk26zn7menHE7SLVUEHomVqAcJR8HoCPxzLp/qpC5FHkXjvjn5mykTnWIYX0vXjWg8trsY86X44ZDEOkGMDx+VYrKdJrVxsXzxjz88Otd5oWR6EazIYjMA1lw2FE7S9K1Y/Ykik3Sues2j7Ifomjw8DH8XmMspZwpRlwzI4s6mSjaJSW0AS+GM0I/nfoZtqZF/5PDMNPpJ0cUwx5GEw/KSgNgbQpITq2R2gEAKKQG34+B27P62bJoB+zw34sFNEjk6HOAzE9glE9VIVQXA8nskdmxVGfEexeh/ngCDtipTHmhwnp9rPoMx/bENEW3jYXo95tSMJtKB28Zdlixp0DCnIifwROOfKgD+R0t7mJE8z1XW/3CtF6oYR+aj6EuDx/hx66ifJENHNDxK6cCOb+fywTYaUL/DEnwj/OJkskYvMTBeIJbKtV9XtPN1+8ZYQOtIzFXsvd0eLtdkeBVnFuahaMo2HSggNFbfrb/4qWH8grtBBBH/7yH1Up0ZMo/c+slfrdb3/9lxGppsJsurtE0sFuERgHrn7NgnGedoks3zMVQD71vGfqaaQI5KiNDoNkhwfkxTOcrNHTZEiKC46KiPYE4rjC3ZYArh1q9j4UpQUFFuTv+HoBc0Z5IISjR6bSQBTRxgfXov070dPt/dXWtNsV/Fr4PCNT16AaBt2fzw8dBdQfagQVqGcDxtLdAYLhd0fAZYqZOfgA2r0xehKrYmqDxfKAkhtK4D1uPAHxa3JqvssJUO9JEW9FaccFk8wpIJPRd5FP9Iex3MAsdQaBS3qIOWvNV/AGIt2GC6QGkVHkKD0tzE+xfI24ZYYOFIZqTxf1ookI1jW7E11YzkWGr9mLFN9lO8UrdDkT6EHDkyy1MXS1ZCv2Cw20QMHk4V8nECJma8tGU4+DYZLppaRGrBAY3CqWs1TYmfUCw14y2Sj15EVq2FOypkNUrurxmORCNVy5POQHb/q1PXWsZLGRoKkxryLCABuwKMO3wQNQW+2qbXGVYSnWsmOGApDv/9ZLy/vkIne6n5ZJnTTsjQhI1QnmRiOmrzpzxm38Z5Nmtt3fpHNLOMqiqQO7VxuO07w4fd3bi+HRK9fAxflMmSo46reIoNuIgInu55NU/c5BDC/Kg/TrzWi9IfOLO/F2z/08dE5P/tT0TzsT7RtIzHwbYzTUJ2kbczjswmJz9sGP9XSJUBhtyo4E//LLPPyQfwue67uPztETYH2hKZBNGZMrlQVndj9aa+D4ogPSdLmg9oNtC4UWY+uEj1/xxxB5HeM/jl9jCcS/TSGYkJpwBrWh0eKJWURUMznxaq/hEbwyq1H5bOS1LN6LnIbtdEQK9TiQmMyITuAFlaE3fLHHnuBs6z1G+n/ctRb10Obz6YNGdjOy9+CWt0cJLLAzodUt32K3evubcfrLRGZr0IhZmL2jRT3Sy/luFlMPRFqz4uKiRzJd+XeH70mBVRwdnaGYjhdQ9RVhEfyA8QdjieumSnfGXVc0EfrK7YjZXFvD/F0Ycy6iKMoRPVSmnd07kYjFwNF1S2Bdgg5I/xzVf5lO8gjAyknS7WbtldgYMzW1Tccuh5HBpaTNf4BNCPZW2Guvk8bbBCobFTy3zzZzelrlwQUT+mg6bKWTuv72Yv1Vs8AgjDAl4iORluLfsUituakqB7/LfQnTtdNP4SwGPHm+nuwwu4uSAUgJnVM8KgjViZ7AVgpTCBDFEQZ9BCYnZO8Vb3wTDsN7U80gsjcQxuvoIg4cUSGpRrWOqnFzanQwwSJNRw86fA+Q6huLw+geg2KhOiX60xHucwNcPDFurGPc/7HEzk9jRxktOKWXClURgBLa800yerMfH4UMN0mPD8xHg5uaA9z29f22XY2ZWQCFTxqPfQUhaUhamdqzh2EEJo5nB5lkVx7V8qA+slSYWrI3SHc6KvpZt6zDRYuxso02NB3CgMXSE5xJ1zagrzOFU4QW7fGAY7Iq0qIEq7MJy9kMDnZCKqL3PbsXlERWCIYp/T5D2ndBuYLW6XaGa02VOCXKY4rzIDP7eXRwPieggwygYaKr8kBWpop05QzzOHLi5wr61FkL9TKzMYmQ+V6PgUpew9GswrxE0rZEH5/i9BSWJvoqSPyDpE1jp+vvg2yYwRRtrLsGuzzLu7DEAsGmaTkT3dQntLAalmBteaCZEDpDmsipZndTLaoEQ58DK30wysoM2B02tik3VDRI0IA02vgg6k7yoctmsyEFmS7TwemKOjEUSWs2Robv3hnhxMyXr7cZhUXWG0Nwtw9+ZO7mMibq173/LsWWlmNKcosY8zSeFn3kRoyKRf8BXkRQJi9at2po/uAvEFUVP+fS0Vkkn3eZKTjJls7fWzQHrL2xK7e1eDlPT2DALLbQqN1RaIlDfnnhgqxGl1+ZLFUdTKZMs1wX67Ma9BnRPDa0GBMyWNC6LEu6IJlQkT1T8jsPji+VBvNywQT3cmabrWkvf7AeKcZm5PFajKnNY2kVDM0kw5lsJBhODEPPokDCx9T2tMzvTfn9ghaKZBU/iCvTtxNxlhSmtnHDLZiMcCAo1N3tIvHDn2Z4RvyyGsToRnTtg2Bj4r5XeaHyycSsTT4nkae3CV/BwlaUW3NvpgO+T3m9VN6p4M4z99IEMD/0vso2Zxb3o7AuJqeBgoFBTJbMHaacUX6iT9KZl3sjtwZF0MQTaoyH0bGTVM5J4ENEnI/LwtbBaXnLNqsBUtxywJRgTs0Yfmf4s+kL8LhmI2JtNWFsH4DarLLlkRzaTDn4/U2LLm8IJkpfq5MW/bCNwZHAP35X22PGRqhWMSgcJMHP0Sd48IENosd1u2KzKAgpBZkelym/d9ddGd3SAXm+f4s7EWj3gHZRCMfimojcv4kx+re+msL9pXu62ma1/CbHqdsaA5tGte718Rs4jC5vjN9sOX45y/lWzPCs8PwqXA8z+O6NoZW0j3rkarL5k43WRufK5a1WPoHNvHkZMC7yQdaJfnKle/Xy1Z9tcYiBn3RanTSVYKsTmNtpsfnhhx/C0ORor0Hdy1ehoAuzQa+3m/bQEReYPvRvZz8Vc6Gssdr+ziYLRAOZv/q/I3yKwwB6+AChwjrR2yiZzvzjn+OTNr3XYTzqjXUX0sLJfSap5pSKHJ1cREgpVQb4fG6bH5Wli2k0LojZOQ8q2b22ayof5eXCOZ5UBZ8ocNJXkwFcPiQZi6W/vn796vXUXVVz1dd53Wt+L06qFe9J5k7aO0WuAQIVx+nKJulRmepYGvi47QJdPFProJ+8vGlWSARjQBw57Ke+wHuRxYxs/g6TzGI4NKwlb5GCfIT6vd2MkssAFL8kOUI4Cn8dBnkwKtIJewoYaSKMK98Qr3xIGbHz0OHUx0h/jJe41gZ1Nbck0AIhCI0bpo+sqdz4HvEmAxEneeZWRVc1G9JOoUfxQh59fjfav/tw98Gje3efihgipgWJSyLQjHel9YBCQTf966MUXaQ04imibEnNsjomz79h8gYjUBhy06WwYKJFpoDviYWGffWdgUCFqOQYVXnVDCEqrErVg9mqyEPEE/0sRynyQZdvTkILjwKS8WZJ/lGPW1/ZYqb5mqOrBV5wfuiLHb6MuB34rzrv4AlvwfiWNBdLBLn0I5dyC/PCl1pQ82OYrjDic2KVcqPKJVwHtAwHJtXgdrRMfkMMLXuAeat5NiRIrTIy+ajiVv2s00lHDoor1UzdZLHCbwUkkKcA53B957FkRotaYRZs718/u/2RrmOL8XFmKJY2WmMSL+EewsevTTdxNEwmR/RsiUsW5mpW3x7lobWSsW/pp9oXsbE/Ke7zihH32dyLBqXhzeUJCFYH5GbuWNiFNpLdpYOQ/RI2TE5b6W5aHJX5GMQuuBbVDy+eCQRVCKpHpyrqH9n7Vuze3f0axTIS00Q2wCbbcJoKOat5EnbFVNmbP4CPVKB3hs9pg7xQaL0iO6PKj7zZL0WXrZcS67Y8o8VKCK9ZTon2LGk9Q4vqukVT754I/hWsuszXcAB8DG5b9bhK/ChOsrLdF8dxvd2XY1tbiyhWjTivxcUlKSJcC/kqP0iTY0BjXroM/WoYlg70fNr8YnFVUWOGWmkZ7ZAViAndPXb6wC1xuyenqFSU83ixXhsm2QiTINbiQBD+HpwnxeoQWKwKekeUAbihvR1daqwcJnis8ccDwGa7lCrvyBuYqx8Li1VRu2/KCf2kw7uoanO1+6/0yWw17IEpzMKbzs/34NkUOnoyaDSOqr4YqUMNkYdkGmAA9ihR2H7Kg5wvg5iDrBA86nra4DBRrZPsclv/dp6RwqpvKwiClVLlPrSh8woGt+3iz3kMKcgsrGR3T+UQZqHnwJvuc+CZ+7atg0Bko4IfymbFgGj3nby8K47qZ8U1ZfOUUlazjcjcV+cz0pO4iTx3h/WxiHyB/6I0aJr4/f9s7ffB1pR5ZMWdNOIlqoQRMrxcQDN30BxWqCQX7qGCE3pQP5wR6rcF0aYWtJwPFWyQrniXrJn5V8AKVRwadUP/I+GEPmLvnhEGgvBwjz+cGRroL8EL3yNh7+a7+h83d3yleb25vhkdkAfJ/Wkr+pPos7S1XRTpsDU4jfangzJD9gPiMTGjqH6Axktrj9IcCJpZU/zuUWO63Ll/9+Dg9WfbB/uv71y7SvEG7+39svXJ3W34350HvS9629t7a5/Dj8/h3+1ffNjbHn1I/965/+Fa98r1O92N7d3uFSy7vnt3+/q2+t8nD3a2Tx7cvfPJNvz/3sn2J3fv3Plk/8729oN7O9jW8/snWe+Th3euf35nt/dF+cVnl4/bo6Od7e3Loy9+8bT7+fDDfnv4tNu+//QUWnv6xcan67/YeDP4YmOv+MXGzy9/MfjwpHP/AfTTJ/jO/U9PW73tnd17nUFn78OvPv/Fo/XWvcH0i5Pt3Z3PqGzQ3vvwl23AR8Dkn3/2Ztj67MONLz7Z3hNlw85nbwpRdm9nOJgmCpdPtu+clNRXsgHtXqa2HuxsDH75C/j9i41H+RefPZpsbx89sXF9OmhfefrL7e3i563P9iZffPph2bryxWB7e/1jgrvyaP3zXzy93D7ZfrwzPsl2T3rbn6Q7P+/B0Hbw72TnY/672P7kk+18e+r8LiWs/H1g/54eOPAZf//Z9Tvbn/x87ZPn2/3t7Z8DOts7n8Ds735y50668/+2927LbSRZguC7viKoymkALRAE7xSZkgoAQYkSKZEilVlZKg0VAAJgCJeAIgK8lJJmPWY787APUzvW1d3bvT1bu2Nb+7C2Ow/btju1Zvs0+Sf1A1OfsOfiHuHu4QGATGVW9WxlVSYDEcdvx48fP378XJr4u1drvnlZA+wf/9ynOtx+s/4KKGK/Vq9v7Q8BoP7x+Li/AfMDsE97fgAVPA3wed/fp+cYvvm10wAahHo8btv1a/Xj4/NrWVft6wD6cIl9VOoZ12u7otzx3sf949oh4PDgGPq3+8tvGlVuv15r7i297B288b8BwGYTYJsrcowIW9v9prG2/1HANmsA26f6a/F+7XhvidpffV1vPNur10f757U3zRq01TiuvYSpxHE9g3rbL7Ed6kMP+/isR+3x+Hq1N9+8rJ3o/YTmDw5rzUa3ivU1Cbfw/WofphRx00O89JtQrAo4gLfNZr19hXMLgI1mvXFdqzeWor3acbwE83Ze6z0X/WkunfSqhLf6avO8dvm8dvyzh3WoqP4U5+r45cp+7/XH/d7zer0avQT8NeBdFfoF/WzudrAdv7lHdVVhfuH3/jG034Cp/9nDj+2+Prb6m2ewtvee7iJMtfnsda9ab1SVMjDm/DLNg+Ovoe8039CH3s/rtdHz+tIl4OH4DeF4v/Z8b5fx0zhuNfaZPnrwq9Z0/X0o1znYxb73nx0LmgrgV6+2Evg4n4w/wEU1wLFyO7X6tVxDrl9FGtqDfjcBp4ALwM3xPtMS9+3p8fHPr4+7W/X2CeFlF/vy+rhaJxz1n16KsVG79afQ7pvms5NLbPd5XdDhxxc4i7WXgHeks95LptvOi12Jd/idxdM3L+s1oKd+E8babOwCzUAfoT9fXe8ft3v1fnMXygAum+eNJtJRX+BsUK83ieZ28bk2OvaJJlP8+I1hgGOrHXdUnO4fMC1c9uqN2gHgt8a/m6LeOtPMCeKpvg/zgn17BvRWhyp6jRWoE3AM44b+vYFWai+w3/sw4N2n8O2ktqfjfX8P8FiT9FI/qe3DPECf3/TqVUkjhwc0BuABjWPmATDu5vzjflpT5icdd/dPYNzXtb392jmtHRj7M6Ix5BXAQxpvmnWo47mY8+dAl88BR4CL/SPEV2MJOnb8kNf+8XPq4xGv55rRFtJqjeCAd72oHTD/5HW/wjzn5TOiw2bzGdB4k3neN+fQJ1y/v9w//gbwIPhLH2H2nyEv2CUmirjbq3eva7tPr/f392tfpbyln/A25jE9GOezfb/xRqNz4jHHx9/0alfReSMtA2PqI0+pNfeva9iUGEevAftFIHn2CfFCwOOYxgD00MS1dHx6fgX7SLPt7+9r+CB+AHDEm2rHH4jX1vd4HaZ7VIP3ljrz7Cbg/bhXA9pp9JHP7+/ymPZg/R5iXwFnzz8KXkS42q8FCO839L0Axv4G5+gp0ecq8Luf7THuGzXAHSz3euOQeHytWt+t4Xyf12uNXmOZ+cgzoj0J+1rA4j58HM3o//M69r/WwzUU179pAI6JdiSP3bfx2D1YC8/zeCzyukbCY8+Zx9LYcWzHvQbO9Vzjx/7dZU6Azp7KMUXYf6DLZaK/Wj9CumJaoj7tvwIRAuRL2HNg3A3ed3Ee4fdr3It68K4B7LBh8MRD5gVVHL/KQ893faC74z7wjGZD7AuHMK6PDN8TvKOPPADGTXvCLu7lu0AXYm/fpTEg3q5xToF/9Mb1NbFnHBzDGuhtId+BbzCu4x7O/QuNTnDua8bcf9DwdAi0Abj6prdbhX0GZLT2mzbxCaJRY33t1/bqYm19hO8suzEvwnV2wHVGQobpgEwEchHKPyQXRQo+91N8dvPwqfHmP+MT8dknWbK3fww0DHIe4CGVNXvMu+rnQg6ExojvI/792i6t4Sbx+GPCK+Ie+Lvgm3Ht+QrJ6bTPJO82LO8epO/eNJuvQZY5Pl1GfiPbhd/r2m91nMena+Y4oR/PsR9Nrn+itinefbS8G1re+WbfmsensdoX+A08od/cAFn/GOeQeckhHC4jyeOeT+Vx3/zJ8jjco3HMIGu8ZLk4M9+v0/l+9fXzzNy+ci3vvOcKTg9pvo+/wjWRzvfxz7Xf2nwff2OZ73PsR53rf6W2Kd69sLx7annXMPuGMrzaF/i9j/ON+5mY71pmP6x9MPHaPBhdNuv1n20BXDJ/Phxe8Hy1R/t9Oq9+jd7vP8UzKe4fdTpL1XDcYn85FGdA5A9x3QMxCnhTC/AE+9FewoP2ez2kESy/L8qjTEfzB1WTbAq8hfAJsugetpecxaj/KH/W1D736r+EsfE5od6+nKzVL5vP+Fx5CE02DvjMuI/rp1dHWj6PULarizPNUxoPn/FRDm2+Jrn2dcq38KzRpLkFftPmswnyKeKTCu5I3mzuqnoIKJvKjgo+G4xP6FMH5E+gNeShTMt8Voexvr5kOktx902vzuvj6fHPzuuwlp49XVH0AFLOg72A5wnOv9XmKSD6kOiBzhRN3Dtqr6+bu8jDRX1iLkCexLNIrd+CF8gr9oDun5FMRzLl1TPoA8/D6foz1IVgnw+OG12iM6hr9E2qS3jVE+9BPoR1CWeD1yAnN5/u1g4PEB/1Ho/vVZ/HrvI3KNuisvx+Q77HeQGec14nWvvmsMZyD8C8hr7tCxr5udK33RHhE/q2/s1Q6Zt4b+nb8c+2zutA8XSmf9NswDw0SFcCc8ZzAf2Ra5p0KIF8j3Sy3wY6QdlV1AM4ZP5Hexn17/w50/DeGqzpNVzTqM9I5XSQ4+icDrwPz1w/W/+I55+nq/u8LprNHrbRuHxO+2Ht6xhefSPWH5wjTqAO2AZkvfvEo/aW4dsBrYEP3wh5Wq5d3EPlvF5RX3m8vUSP1H2GeiOpS0t1La/FHB5VYQ5h3ddUftzce9A+lbqomhw/nk2einM/j73a1HR1IMNeveyJOnDPEn2syz7CXNv62F619vGZ7GPd3sdNWx9Zdmna4FdV+GNBZ6oukXhs7RB4H67rb1qpTg3H0UnWuqpvxDIA9w2PGdpEWR7Pnr32SsJLgPZBhL9G3ly/wnECbD06r+G+eHnxtNZjvpeccesCptGsibPOUkKDbRhjT+cvLB/iWWiP8Mp6QTrzpnIe8M3m/qQm+ry/S2df4nnndTpvYFnSEzHfqxKvBrzB3NE53dZecq5+yrLzIbUJa6PO+pCfk5xd65OcuSfOnb0677d7+L1WpW9N3t+OcQ3gPrmCOlng8Q3eQ5q1Uxoz7JeXl7g2UF5+RmvGJ374knAp9nHSPVRhQcPZCNpqgAxUpznty7aesw4PdR5MIzzPzWcfas2gJfZZ1FcA/8C9KDqidS7laJB5Gw+COqzIOohaB1WspHe4V+8dNurpTUFt6WIJ/tlc0v655DsIAsA9EjlBbZc+1QCvtSOE32ok5S/N72lV9LvWtHzfovqV9qz/pN939T4uKfcdNaW/af0147fSXi2Fbz6DzSg63L3U4ei6Fr0B2ngx9LUbDQ+DzoTCvrL/k/H1IPFCTtyjktt9bxRNQq8hQYvqtb5RvXSVdI7CYOhHXkUEr8/A7WRrONDD7WT6Ji5Fsz0ucvwhPe+HcJCiPOBuHLSK+n2VmZfrmrPxjLxL540/irc42BsUF24zus88os6nu2v486WTgsHvBw9KXN1bHy998Vv73A0bQcerxUU/bTgzMRyqRrnhq7SD4dgfeEWqzwhmYFYgozIVS5W2G2P+IS8MMygJBl4F3gdhscBXhogQR7Tj0JftQhkfsh01aUTrTfrqRg/BZptG3XqkNfEHnYS89mE+MIsYZrQ4DC4wOh/+t+xMxqfB0UCPOpZHfmlv4vDaoAl/RB6LONUqrmW7OaSaJGLEnH9YRcW7GgdhHCVWmVcVf+THZ63ADRV7SOklOTQ8NPjZHxlZp2isaA5AD0rGqbK0QUjQQAYWU+kSWhUEaYbUGaKBNzUBVKqbbi4ML4CAQ8/tKxn9rqDbfe+MLFik989FBeNjlJKOwYs40H6O4XtgRDC60ckGMSndRIhsKVb0bIqlcP/XCsGW8unRFgCQqjrweu5g14viCImNeNsgaLWuyxT54+SjRmr0hQLL5BGdblwiyGwWcVO1FZoK9nAtO9l3JZ0LsUXuCD23rE3n0KiIphRMyIsO5hTwcDZAHJxhXISoKEatW58Ms2wRycEbBuF1haO2aiXGcWjWDlBn8LqowQWTWDHIsZEv9VQQMEBzbBBo+C028cDx3+mMBkAS3rK05Lz0gkXyTnS+8toxVH/y1VNhJnHke21A7RDpTUbESi0nLvxo4g7w5dBTqYamnYqeXPSKbcraobIieiH6orv1+VF94LJnaJvyWjhbJTIe10NnID7E9031Q5cDiMpaMPPw+ur68lqX7Nx+0qV/dD/xc7fjGUXWlle7q5wT7Sed9U7H29RNunwDfqO1sbWxnt9EHAZ9s41ld/nh8haXWVleWV2RbeDMimzuEjUUaY398JfTFQ8Td+RejpTUSRikNGFEX46BbTqdR/cPl1cq687qw8qK01hermzwIzytOKtblTWH323CU2N5FSFXKlvO8kblobOyBT+XN+HzCr47WEEgemzAp2X+vrosy6yuwmeuCB63uHZ+iS2uJt34+X2aqEf3v/iEf2/uCxThC35KXi1SnrhH91cqK8mrgT/yPgT+6NF98qi+v/TYMuiVNWhoBRtvwOMW9hX+swmjgh7Bl4fYQfx5AP1a4cfGahW7SN9p1FRmo7LJFSndJqq50VrGvFDO1aP7y+vY1Wt4eFjZuO+I/i+v4Y9z8mF5dH8Vf4QIXNm6Cy6WtZbbftiGtduG+mBy1u87bWx9FbsRPrq/AdB3QnceWrecrcqqU1sHjOC/VXRGdlbWmVS2nBo06OC/VfpfUmA69lJiJeKsAvZrREPwr2gBcOU8rFRlNaNg5KkjOfczo1iurGpE03bHkmacYOy2/RgQBVO+bp/IamWNJhJoYyWZSKQrdSLX5ERufM+JfJ9xLRVLfkVb8i9G2PJci57W9zqs6hVcgiuAUqBNWgmwihHDMBZc9FtI7/i4jPMJM7nsLCM0UD6yjCq+3KxUHayM5pmWxSqANXCyoKoqMpE1ZBromI5PWL6BSwG/bHLND5FEsAeb1Ctccdg0zPgmfNvAirYQvApLdgN7i4+y38RJtkSXV9ewK1iGFuvqmhwgDfgzs5ccCrIvD0QZLL0q8RLCKDFHQviKeCK00uMqjhgY6CoOYUv8ROwcrGwxU1onVruF36s44nXmXCuE+HVEMjOpKldMjJtmk7oxi2cpnAMnRnCODeQhIdL0ulJaIM6+aLHjvEcw5Sj4nIJ1amA2dpUFyZx1dQP7mi5IjbNufS/OujLHglzVFmTdj86D8RwLEqliFTlkY1nQq5wtJOTlDd5rVsTcM5Xw5BKh44LlbXZFVvSj7KO4axM/bsjlTaS1whRNS1x0+6EcQWN1mWmSxibKpBX9aNs/cyHAYTVB9BpzGXq3sk7dFkxvRXCdlWX+RFOygXyuyuOdcwNbQRkKiq7RRK5jfWtzjXBtnrVg3es3ieixjs8gTSSrbU2stpV1ZftDnFi3v83P2HKy8RrrfOXHXedr2jp/HQT9OVY5CtO4fg+I4tKn5WWSoKu4uaaP9B1G9lB5Ep+3eDOUj/SdhOn0iRbkwSqtQ4ThR1p8DLC6TgD0iLv+Acv6yiMBLK/xNrQlHrkyAqAmfpQFu5GMgjY35ZEY3gH1j7ZJ8bhJGNvgfXLW8sQ+OFfLUhC/xqctJJ2rFSAmJrgV+W726GbVvbqcrZvf3bJuuSYeYtnMkljHun/MJbGuLYnjiefNd/6ssox2sMnC3AZQ1zoLkVV6XOFT6AEyS5b0D9L94gDANuTbh7wsNgRtcA106OR6V1dlYz8K1W5KMfpglUaxSX1YlqfhA9pSVm8liW3ipIojnOTrq3cYyxRJr8oNPPxB6k/3pS3aHsTe9tnqhxX1g/YfiGnj809AsrktSyF2VT1VruSoBzY+67ZatfKQ6o/LQzb086x06J/KQuh8sy62yA3libfNTe2Jjr78WX0k9rBSTTgFPxLA8qb+yHVVxdPP7zYHt2IkfEbHE26DRFMcB3VqC7u+ykeFNTo1b2H/q+K0jCdE4pQrVTorrjETWscaVhhwFTV9XHqV0LPF+j7RCp+bV3+s4wSNZ1Mc4td4m6cnOr3yCXiFpmdDdq5BByBWPj7kg8WGGN/mTMaqH2ToTMJby+rKfNuxMZOzzqjLUnZdxXWVLm+77Lr5z355q9cK77+MLnoO+XE/uk93AItjvARYhNf3HXS+rgfQOOrz1tbh//cdN/TdRY698+g++tPef/zFJ+QDN18uQaHH77NXoJx272t/FB24LW9QHOnxyS5TF+SR6m4sunjJWnROrPirfwNPkedzMr339OKLT5c3+E6k3DWil9h82TOe++0U4tQfeqFySYc+2vsY6vHCHeRB72gZr8zP2pXyzT0r4BH8y7fPSTjDbBCCp+hcT468//XGHpgRLkANB0CxBgrT4xJgIH9LUIKM0YdIjpVJjGUbIbcrA5SLSRl5euqoOR3Dsw7hRBRnGLmS3MINb3Wrs7vNK97olk5MGJXH47BuhIOvYHxFfVHyhfAjlVK5wAF+2JkVJ4LzRgCkGY3Vj74+92POWoD3wJf0C6O4pj+nh9Azs73L20euoEW/kvro53z1iUhQX8sOLYiqtSh0edOFCC2UuVF02OfWfdVl/8a+/hWsaoxCATnxBkQvJxg8dXE58z296VfunJXvR9BrWE5otRTktSHZUG4nGsGo64fD1x6m3tDDrt6WiG9Nr8AnOgNvf9QOhjAOIjlaTzqJpXEtZtCtpJwTEQ8ES4iYFThlSCRy/tQCl26054/8iJP6ieKyHLY3iXiBdwWUcU3+MrhUynMLcxQjIpRhIe9K5EawSSJyvc7bL0Qly9kbim/ijL0QyMAdgCjDSRkjXFX7hSGQCHzvKEElZQ/0Bs3kkcPrZLIjyhwJFUfbWhfxDQkNuPqiyDM+8zsB0AndS+M7vaLPSWbJ9PiTIl/H9a26ybOT203+nN9NMbnZbt5TrGWYFinFnkqlSa9VMhuzqFGQpDudhEva0W8v9KJzsTcEISxdsjLhWNaY0DMIMdakQ1ZiThw4HL+jEDkUJjsrJe0N/HFqZXEo+a4gjlSsyt1n5uBh83IxgdBc1jxQN74fljcr60RlGogcZXpVKrw9gvLtsG6JNnW5GL21N/2Ih2kuolv3UGl5QWv6+yFGldXzhOwFVQ6UjRkiuj0712eTPj8pmdmym2ruxqpIIt9vT0ar2kmcyo+5GzLP3yNHNwVV5hYNQtWp3s7YGvL0zL9pjmkiZbkkX4fVQlU1RS1Pp9is4aoNXMkiqkKLVc22Ypx4xoYR+lZS9hv8rWZG2lhL0MXfOJ8a5f7wLrnO4sZaCfOiDYrSNFWYw7f7qLwjXlUUCWS4Ku2bkTwmC7GdcDqsl07pjxytPn6nVJTUQ18oCljK5eQEw6gz5qdW8+Y5jaqBDvQ0eiM1H8BMo+e7mIkqVvfj1FKUZkq1EmXlqUoGaJ6K9p+VaAIHPLLPH5exkgcw5WrOToFuUTP+UivVJxnNtqMzf3RGr4sIjDMqymLC1LPoo3idTmp6VlEPhG4UI3JRYIY1wRnE2Mgaf2MqtiT9jEzmyizCabtjaAK2BJAWvBBzEk7GKB3IyLFQXl28X8HmgpslrNLlsrNK/18vOw/LTlXjC+OT6+HXCFiAk1fh93//9/znv+c/f8d//pb//A3+KWSK15Xiv+E//yP/+ff85x/5z/+QLX7ZcMdRJuhey3iL6+MSeE0aCpAYgPbGZh0MKDGM22VO8XGqLZMm7hTkWjxXJLL1jIFsxOuOS1hP7I8yKTbJPBcqT6xzZRryMRv0pouGBs7myoTCt+P4nZYbnoBwhA8e8WRKiKQ3RtIEh9GW1vm1tc7W9Dqzys1PvMTK6qIo0/oh1gCPQewOjgY+SuP6PiBZUjmh+zIPvMx9LSMt7/rd7jYPdZF7d2NRQApz/GR/KAIjUTw95le36Ib62la4oMvslpRusO0dzSFT5chE9p0TqkwcIuSgVL+NOaSIOOj1Bl6egvZPCzcUG5JAZYLCtCKrKlkodecUR3PFtawAmdOaIqmkWXh1gMePaLQzZe/qnNrqNJ9NTvdzVeKwLhK1us25bTBjxuWc03zb59qiAl+wi9BTJyYv97EgnjGRzrSDFOUtsCJahJGFSRnfqjs5lJLX07wD1pQ+KaHzc6lN9PsuVH1TdrbWq7ZgyyNWpXycuHBEwpRjxejj5+cHUgliZQfXqGVPGcIdNGMgGlXT3H9319phklYSzNTwtNy9L0EAwzx+/Gsh0VmyMCdHpYomQtxUzg5Mrpr/FGLc65AjEMrZCPU2+qhutVKH+OpyJMG0UjKPVrGovSYpgocD5IWj5a6Xdu7ZeJqiVwEyqxrahFSrUvFH7cGkAzI/kIkpLbHLl04qacW6BATrF/Uw2sC5vC5nKPKSWkSRm0SaGejda8obG8EQHjur6nKSrkGMKElwj8RAk6K8z6BaTwFZNkE2S6VsphybcukTIWRboAXFHzjBwl/OYSdJ6eb7MJqcmwBkjrbrkXJOj8i3chuVnTZtjVXnNlvrNvcWm9LjR2VZGk1bt9AfrWfp8pvdj+jjrH7MdhmNPs7k6LpM/wMiJevyyoA0hCPSONfdsIhXDtBxIOlykgLtlGT/NgnwbudC31fmznqKmSy1pFDCcIKaXoSvGHG9qLaJt+ciNeIizifdoxe0S5mB143nax4hp7SPnwsa5+8E02rGlFSyaoC01YxIXMRacGD4I4U2kldKJlW4JIuB3//9rznZ6N//Q0HpvJbwKohLWm9Hwzk7OxpOwcIIXiq+mEgM6UqBkka/4XOaiYdCkivJvQBcZAJFRinB+QfC/6S70l3vugXrQsi0VfiKModSls6IW8KcrLmNFX6ytflw3e1kITDb6Ak5AQOUD0dZv11Q5fYMrkdDbbfVcCLXQKfnzYl/h6Ftk3DpjxbpY0EH7bixC4I/r3o0CNpL8ZlIQnTu18vFmDYBDQ2/+ESwyW2aMPxx/vN/csSn9KbsBu+n/Ej5ptyy3TixO35vtKLNk2m1pDec4CCDZKqrZOHYKTswsR67vblxDrA2jCNXWYRvBdM8gm55se8kQmmInmYNgc3o+KCqMAGVP0IdygIt7NPQ6/d1As4gBKqypZcNRUbzOTgegdpGjZxcWeX4UwYTMLMAj+fGcDQ2Rk7Vop1kUdFHcZ+0ZLrjknlIhz3GlpLYvZi7M+5Flh247mp7s5CBGLphzx8d8D5SWBtfqSAGD3qAnBx6lz8a90KftDR9cxFnuMxF9CAFALMzbXOmA9qzSasIx/P0AnBpyVmuOLTNOw1gEIOg5xQ5LcTv/+rXIqpB1w+jeKGkHlXcOamn7Rq0w/ZgbW5K3ypZDpo77TiD2/OOi2+ZlhdjDEbDwoAOqqaPlCbVX2K6SmGfmZRe9NvB/ce///vf/Jff/erLJYB4PBUa84LcV+xPrUDEYu8/Pvng9vsO5a6UMJcgBy7idNx/TNFJ0KHnRV3kstSaz6s7mrTuP96DjU7sd8iSiRb48dQfRP2Jx2yclQj6qNIf79Mp1VgMIVCXI+KTIBjNRyEEmjdTUZBOKcHdcpr+8Ju/+X8+/zwhNj2WH+afghfBEJVv0cgNAT/+gJOvkHg3AhZ+W6QjNqSaDxe0nkrUjRUDoZWK0yD0O4jgDs8+rPawo65ogmiwmmKehZ3AW/cG+grLPOzoa9wfjQVkXhs+JsGRrQjwZJEjJy3on9BoTDRLA8OXlEjHgBu6VwfiJtdZ3dC/AdW3vfNg0CHtaOGle8GJ3CNckIusyip2K14/qjjPJmHs9+hL2QFxcuT13eEYZrBkNOhO4gAv6gcemVwWAopzogY68QZC2ZW7HdHpTSJDwGdGjC/5nFcwAG2LJRjTznDhDibeo/uhO+oEQ1wo//b/RF7QxdSVPaeLObG+XGLYx/ail8gFfy1yCEXB0Hl24cczyrSwzD8oZU4uYDnohd7rmrN4JIh33n0hKWHfGtLPjEf8TWY29JIQmoHUKBxeO+PQhx0/C2ju9M6r8Rj2Z6E31ewkOkEyLpsKnk5ikpQIe5UYGlUsaHLUPYybQtnBU9g21MPn8O2EKqgyNZ2V2ogSRufGHFwwIqUiTQS/Mgi+02lewMjR+NsDyisW+t51J7gcQWcw9haOkSQzrwIf+KjaxONYoZTUCOOjrmkqYTwHHHGoonkEt7TAPMcjBdomyuEqzkLq8/x+F11a6TC0DcedzOElY6dIR5nSTULpKS8VUp5AaVlOWjmdhrLSj/wNIKlR2QdWK45IRo9U7oPEhzNlKPd9shdS9UPiZUZdfc4J7ObYKxDSNhW0KBbxa0EB1LjWl+erQtZyan3qu8KTgVsXv/gkei3OHjelL5egzPs8zGAT6kFcLy3Vvvpa9Ibj+HrevOUEbBstfSjoYFrS8v1RzxsZ44PnSQjC9ui731a+bIWPT/ohSBhQzPHgJe5TwQWAgdQeh9ckPMZhMOo9NjgPCIz8ngwecGcjq1GsZAwP/kLSryzGqKfTdKKMpF7oz0kOCJlPDmi4LvdJss6QV5LCvslHozXTMGNeqcUh2PzGhcCigEqtiVCf4x0OmabrOoRgPG/7AJrfPHw0dAhTFXJaxXaNHNerKOQsSrFBZSQzcp6kxGd0JIrnP8Pb9Zh0A0hnGVJlFpOLY2wYA5RqKbOjONNL1fRQwrNn2m/+Z4cVe6gXKQ7sJtcM+R+co+9+2/vutwSKTm3/ytnzQpB59CkSfJh2z0SWTgU3tjWfa14I2IoQ/FAwqsZgmCcena6LA9w9ylTBq9YHTUZI9Dh0yTVXPxwEzuvHInwrmEZ0fnvuKQde2jbnC3uvN65yFb9tJHZPhqlmb+eOTKYdJZmxqV1xoIBFx6wlfDfVzKJUVtWMpfK0zWofL1u3QJYD4POpbgXsDMkkgZutRcXxZBWp+gwVJ6My1KamrzeNxpJYm+NbDdtkfkR7aLtdMKAMQfrAw1PJGIsW7H1mqgrGaqeNC1OETi5N9eUpxi1XX5EuT8rAc9gzpuyoX/6BvrAziskaukEQz7siETafZ+NXgweLhL1zVU75aHMrx68FDdSQaEGsIquaBsV0FUp71DejmugPv/l3/wolMgSKxnDudOMgVCG/+FS0fiml7sSx0DsRG5Y/vEIiEyvnv7lZLcLmjxm/Ggh1hyfkG8VWRKmtyXx2JmgbMFAsS+b0BVNMEWT7Wbvo1tNg7gMvDf1pYD/uyo+ZI2w0NE6xSTVTtt3UvIt203/7vzvf/esxnH04aLK4biRpnd+TjsyoPz1G8rk37yCLSn/NboFsFtzoRNLVNrvCKEdZQQLajdDToGSYvpLYb5cm0CRkQVICRmRO1nl2hp4H/uh2c4QlpswSfbbNUy/0vCykwSJ//w+/RrzXBz4s6E4G+gfFusAIwtwOI1hiCkboswUjGRgDF5JBnXioxstAf0ZcaEnNDQIsEubL3Ggp1/76x0aebdlbkDhr4Z9oq/5PA+Niyev4VhkurPvzIIp3p7Fo5uV2g8XUtNcdvRkNAt1DXbohDILIu91UUpEpc8nfbZPZcUc9TY6VdZkr4u/+HcyPBU7c7hcOJrC56ye/BGje6WsjtDl/MyaLWsjOFglHUiwDAYU0YJF+jBef4bzGp6SoTMUSIFI06PciYUe/Wc2qO7BQaepNag2eXb5GFUPVbZnQ4JkCruc76f0wHuE/rOe6O2T7LjJHkF2GBZG0lbXjbZy7OvgTMk7aVr274VUrMcmSqspTOFe03PCepmKpz2sjxrA2SdDFqRNqFsP+61QshDmNwAh8ShP42Qhr3yDXKs0eWlV96MAHrYHV5zJH8UHXVcMgRme8jtSD5Lufz6kLSQeqK2Xp9lkIel988qK2O/aexcOBaFJXJxVKN/K+Wr3ZzmqFMJIS4OgGgxoRAqzljBtxDYSOyY/uo23WYuT/0tteXhlf7dDPS4rptL1Rre6wye1PHm66Gy1vB+++kuMMYyzvSJP3dY5jjeimfreFdDr38UYASxVFFJ0Ch0ey6/gRzut2d+Bd7bgDvzdahMU2jLbbRBk7PXe8vYFogO+LlyH8wv/saPQGvFWEA5j7jg3hc2/Y6GO+4JYUNzepX/83zslogkli4tiANfegT5ZYBgvGqx2LGas8+kt8apsRt6XeD4hZn09qmOLqME1ySG86byk5yCJ5kkPyfQ7JIa3LKjk4FvkgKXJ3+SAbqidnXlQx4ca4IK674lZyTtJF+FzSpY9TSZeLG6evf/Pf4fV5y+17ZNwh7m+MQiae7LGgptIn1iPpU+xzimUYMeuyLJt7PcgFlf2WRBrnKV7hFFG/uO3UyUflgSP2fACH3cp5TUzUwYGHAWxnD4TJEDyQ83fps14I8VaKXwtZb5pGMJjTYlxA21qgb4uwIRRMxryfxMpayHAVHVKo65UyT7T4WlowGY3pBnF+WRbWtHg5ZrtsO6KVZekKBCqzHRssi12XBaPeU/Zxnx68plhMeiAszuElCr5p9AHhPaPBtSxwy6WS0ds5e5CMa0YPNLjcHui0oq4Wq4dDyq1OyNdBDLMsMVhWAHTDfGqbPdi3+Qd7NecWUB2ACV64P2PYAPXbovaRqispa5xX9F6IC6D4k+pWtbPcwdRWsLpbQQgjLDs/6Wx2PG/LGeAyh5/rrY2Hmx3YKcK+urK74XQTLmXxEWj+yqPPBrHC++ZtlnYzf2UXdDDFcKoeKKZpSRCAi5CjAMDfL50t/KtGAUjB2gKsLcDatkx4oW5HQSLKE6e46SxCvTh3F6GpQWtPKdKmIm2zCLpJQVN/6WwBD8589aMDYeldLGJmM6jkX2CGnEdpijDFr0743zFNGt6HmWbnnSPagT7aJwk6L9x1uJvAlIj0iDEh1WUqkdfxNOyTOMRIlYp/lAHlDnoJGAX5aIh8mcWHm4yNB7KSLcBxWFLGicIfYSIJvoFMR3tDVbI0+BHRpH+MA/GppN9ppshIo2RioUVy1LPeX5FHLdWuhmvJcfPiNmc2GYki+S1Sg2Zwmnmq9keLVEyvOnmk6CTAcfyRi7lRvSu3HQ+ugen0UaXYhfPSCOjQH7o9kBxDd9R3KGxmN3Y8dJAp4vIj7l7GmLwefgUWH8NUiO+hcM3UR9M2jXuUpdq/1S1m2LfavOKYFrG/BQNYlxUNgjNQqW08/fy5kWO0jKY7uNVouoP80SB+CwawbTTWxTV1bN2BnTjIQ1f3rUzK+6PIC+Na54OLR1vURoBw7wFb9qDaQtnIo8i15LcydUHNdHJWTZo783NCtJbUZV3muk+Su0psGH1rRLjf9F1HuQ+2ohRqto+WIM2zh93Z34iQZLSAFZWscYp4n9fOKlxeEUDIFZqUqa8uvFAGBzN8z1W3afOEPDa2VBVWv9gNLuadkuDC6siIVS4G3M2Cxf18rrrHcX7dqoKQIDOOirB3AWlfYPjVVD14B8OfHLMf7oZq96NY21Gy0KDrvF0vO2sUBGrlneWmI77lBWg87fozHuV3Ez4aoKpCUl/3xXEoLHaegFBEEQ++pQEZPckolNS1dUdfemgaH9iZHn7EQeJPTyi90ZniHGGC5/Xons+re0ZggZt8ey3AWMkehAWVMxgBbnBLxRWVmaa5YoBp179KNfrqqV20wuvYAjdVi2ibhCkaRGIeQvkyRqe84LKcNpWa+WRYY2C699lOnVTszudSoVsoy8N/WZ6rywrArc6l2QKf6VxKtcLYJsORegOC10fzqngEcK77fEbBA0KQN2fdBGrlTPihoKiKF+QNWdb/9WUQe3MbjBK0dSxjr704go8FA9a4uc+9NEpW95P0xn534kTi/oiVlqMKvuu7IyfoRfC2xRYlju90PLwq6/g9dHaIPTTMBAKspNVuW6tFPx95FQIHaDTi/9pr1aLIG7YG14vR9agfBiMfwDFgV+rMzJjXvXxxuLoN1ZQrMrbmUVRxZNGjhJK2bGmnbv+Wd/dYYsq2Rp8zTCxj0sO1TDPpITxGGbtVLnlnA4tkA5th4pOdDGrYLg1OnxdzeVweRr15FwfCZq/AlAu/1cr6+Epe8bW7nU1vY6eglc6PCOHCCXOk3KI6Ud8dKPQv10dlGo1iGzp7x2yIXjQZxE4dc26Eqdb8MCDWJ5Tpl+fQujS0WZiCSCWgno7J0IvqwdXcgiFB2xhNSN1dbFF3Cwa8okXjYdWtYDqaxSi44vSujH8TLAaoek930PIeVvl48z65oT5CfxXgPYDHLl1WL0yZDO6LaaQbeuNboWmciyacxcVWcFUwgDUcIVCdYPRePJvbgcph4Cl9UJyoJLDlyp4Mt7hDmJJlEmm3535H3MozBN1ve+H9xxRnAmaFtvHx4PrGWZK/0iCe5g13svcNfPaqncvf1xHwCT8N8ZKyYHzMYPeE3ptg+diKrPBDsucsVDPv3atUbWMM2+y3dKJUodVIyAIMtjsctuXsMSP8YDaiqYgBqrafKj1ujNlox+FgbnNqAp6CxbZgXBkflv7rOp0Mi7ivCC+WmG8mO37ktkCGgAPTyOrR0rrd5jtl42Uy8Tvqqxm2pNNdWFqJsRz9VT/IYWHnxaP6Od2duyMzjJvTskwWYV4cLRJ4xmsR+y3IHp34KEjyr/4j/qHfTpHt9KulghDLMUT0l48wuUV65rERmYW4quSOW87vwlHoXVAP/u6v8M9eEIYoHlIXPkP7SflFZ3lmV1BVU84PmIohsX71O9g/JpHHlup/+3+zJzr2HPsARxQ/6kuzVtH7dK2z/liOIid67rQevsToBWVqGP+8hOO5BVWPH5kNfx/EPZiNuCYpTwE5/wcR0QBW0jiI/OhDMPph+qWyT+ia6Fm6S4tNVNA/7WZlwTnLvDZK07b8sbbls5+FMGPQDSpzM8skW/Tw9a0c7BDcashANqSR1csOp2F4WzXa6+FURdrr4ayQBSmgCGc2oEj8heWC7pUnJTHKNVO/VmKHorZfV4eLfhlnmF/9k2qiGAzpBKOK0GlRhYumsY1Nxw2jQ4ooKV8tzOzjzONYzmDIQO1p0IldORCn2LqOY46XUVooTPWYy6/y1dB0lLkxZmne853AwgwbK0mqhoLv9XDqgY/K2A98cMTZDd1LJ8BsDM5fiAhLDobAcZhAoynnGdWsI6tDSctgeLlX2II67+rL/JkXMTda8y/mjtVDE1szz0UEq3nyS2n7f/n3cMSTp0k43MX+oHUdcmi8BSEwZxhCp34LlzeHwW/NdGrtWzqbQIEpLAe/zuW5RNUYHOIf/1qsKcKLCT0v5ePMnBH9zSR+gYPd2zrc7E71t9md7au061lG/zdO7SIa6E4zu94tB97x2phud+bQO3XVPwnwW6bGdLrXQoTWVbcLG1votLLeG8Jj4Ba7p3uLrVPOH3KcW9w5IHzufQN9nHrXwMUtmlaVA+n7I8uc/wRHboyFiat/0omFsT3wBjQYvTaonptRdsJZbegFP+Nq0ZH92otug2sAz0U1fpvHIJnq0N3487KiIZ7/4X8iZanXD9FUpOc7wXj8RHo2/BN+e0rv9AbybwFJpZ/XomGdkJ+tTRdkpt++ZUWG+dLATb+zDKnETM5wY3rGu6mEUCTiKhPGSjmpCXLRIwjo5S0dml9Oc2h+GcxitS+DGXeCDDP1PtCO8qk3ghrahGD1MsjcnGa5qJvKVqlMRWZnaFflcDx/5AmOP1LVx1pYzuHF/DpFhp2qS18hXbrqPrOVus+0ttprnYc7mvfJh0mEGaRJMwTtbYOA0/YWW158CWKAVMOLhq3qyb/+R4e0jRgEyMPgTqaWsSTVjGg2qBvwPBFyl+YFlHX72fTc1c7Wzv3HLwZ+vy+CGnQpoSYHv2SpTA0Snp0tHoMRp+xibqUygdp2O0pkoiiU9Sx+mRw5SmIKNTeePYjV3AGssjQxdjt4Mb69vDa+craAJnBpLZKvkfQykthtY4TcnQwRpXGvzGXJUa94GvAUhHcwGO0qDU9xkSoDREQqe9h7Wy4vLQsgvHnwCM1ff4gwOtiSVdYeTYa3sMcD6Nza4VtBh8xE7aB79+4gCMKi7yzhWB84yzeV9/mGHVBNKWPeO+wfDa4TJe5Vxj5GQHEeDsx91rnSbExo7xzKVCi3MEa8ixJ4qho4o/VV8DkeXBcSPjIWKZxwvKQ1U/IGaNzAriseVkhbTG6PTwomLjROpcsOun741go12VttD7LKEtiQWNmTMOJ41h2v604Gul3hjSat6CrqHBOhoqSXoo+xcpIf1DMFbdmlHFo0Cnksl9V6qr2H+p1KSEpWPL+L0namLIvlukUlrt82A9GS6H3UDoPB4JQCH6lvntFOk+c4rkgLYlKohZ58bcuFhImhkWrJ0v6LojXGbclW4Ct3IFKri+JPlB/iimo7ifOZlsUjRbYxJbxsyVYibU2Uf6L8SFvjSLNam+duB/u0Bys90juMWXbk+uclKNY/LdEUUE63RKOuhtFdqnG65zQnIsqwhC2nDwV70iQlDVa6wPOiBuSUs25r+THcNXExxYFmMSMA79lONGqObZGIXJCPKTyMvEugt5lkyE0wsMrl+E1yOao0pGubVYIoyVJd/FW0cok5BiQo1DKgE28OUk9GBK9LopQ2DlG/kR0HZPcX3jXn+YrOgzBuT+KIBBSOca/af5DDJezV5FvpuCGwRGELgvwHb66kvQfNMcr78LaDzHeOgLtzZNEms6gcLOq5DJUv82d4NBJs6Ms5d6FXoBjSQsqOqR5sbf/l0ZtT6nXy6rT5s9Pa62ZNf3vSPGg2TgvZbJFKAOIa4htnQDGm8So4s9CJXd4e1bTl03KaZzbnaUn+6EbTzKVudoxo4sfu2YO0Z/ccqQpCJ+E4dtvnODmRU9xH95yo7HwF9B+Undqk48OfPX8AZxPMHOF2hugGhCfo3iSkgyvaUeCZoGSkaBVmt1i2iA4n2g7JL6x5Qw9banbU5SQdqnDNd6+wxhNo8LBFjqAbyt6O1VawM85jUdVfOsvVlTXxp4Qi2HlweRq4UVx8jxWNyOIIVjBgOsRkpP3I+eITlb1xDuulyvvSjuynYE/S2shlCxhMYo01vTbSvbtsETII6OhuCwaO/mxvwkFqVyIKCXMqPVmvEKE31nDVccHUh6VQprTi8j3nL0+hOt7Vqy4DkQi8rWQDEoyTN0TCn4zzUSxceJ2B1+stoji9i9gfBZdFrKNQGavBOcXc+UPFRoaqIvmdxwHH/YPgEnY8N1LUY9KfkegORS+oo0JRjKOv/fi8WCB/sSWOtLD0i0oR2v32w9h70vu253e/bQ3H3156rXHpiyUfJHeY1BGbV+u1EzWjz7dsCE1IM01dIJTS1HC8hpUPv4VTxbfDtQujkUwrtFiMVhZk49YWXSyhtbj67aV78W3Q60GD7rfdgdv+1oV/gzHsnDnN87oYp6uN0hKOOM44ntWdZFWUJabLEill2e8yob5MJLRNZHZjjK9NqT/k2MjU+G//Xww+BeQkRymiiPErxge/+r+Exvav/22aQYf4zv6oG2TPu9gYBmfBUdygwohjnuKqT9d46ab0XktFz13DRc51n54D56hEYTtdMjv6Jzo3CV0XnTMxgkdhJzksEQefWmIUjDxjSEmQIsUrE5iOEsQz6pF8pctANxrjwD+1aBd7/fqA+ScfQhQm2x54bqiyWclibSSR+p7Yehl6eHTWOzrvuLPIltwFu32ECUtDIw2BlKZAUnIHkT6mIPLoNY7GGeITBsfohDLIrK2/Ol4w8ixX8SkxUPMi7liZNoB9YaZHql/MXK4lCkGlOjRSn/jiDeKuLG+8yfMG9k+Ba+ohR1PSyVixJiOYXeiCAYK9MiFMTFPPn0jSxFWkoJ6KMS2Z5dJhzlHYTBKhfNJxo/xSIGlKbGe09KvZPRXB0EHUM5v9IwuBFKyklikmNZeUlmp8q2jtiuIG10IfODGbGX3qbfydbH5MpHpC5VRkbOAZdybWNSmfTX0RapDYhdOcKpE0JOUo6ug1nepAS6CWt5wyTIqOFpKClHyoXozJxoNJLBKMKx0TzKzsrFT1fvHnYCROMTg8z3IpZ0kf8knqJBBbPF8VOJR0ildY/KoijJ9g/ZN/cckZz8aYogizyedNinoGbauMyAgvnc2WihyH83g0ztGKZJBwsHsc+TphSDIcCDIHIPeX12jBdeHG6JnjDgrSng9XPXwGJu05Yy+MAnQw6Ewcf3ThA27gB3ryQPc7mKqIC4Msy/LruuP1kpdhqZLUmswox9uUr5VFDW2KhEhkugSMEH6gfV7vg4ca/aQqMR3bztsEncBsgZ63kyu5siMmY1tBpnNTzhaQSS0EDgAcKi6wlUlZmriJPqeVFi9QAZCkn1mgn1JUt1yb0vyctXmCkkw6F9gnIAttvuHwJsnkHU+5La86zOo+zQcXEzXrUSOHHh5e9juROCmceLEErPC3CM404+KQVlMSt1EPntN2YSfvUFgFeVuOIe9xMQyAGooTLDxJgz4u5EQyW0h6Uzl3o+Ik01wuob7ngYYUBeuLT3IEJJ+9N4iWk5n8tBVOYOOnZCYeZai7QN9n8i3bvh1FKlWhhaEEUraDbQVF8rrsCYYIMu84lF1ggrtAWswaQOI2F0iWKyRiQsbt0a1z8uak94DZg8MlZiiSUR/Z+vkf/jeHjnkTzorwAAHP0dscAd87xZ9+8Um+APk5ewNyNx9wi6N3YoCpX+ELf3HztpCoKwNmuUGxmEMQLZ4xa6R4EfRi21GptOzEaMyZRPvbVtaL/PYmQkpK0AXbt0CihT/kpFjAzCKqTzW72OZfjigGGjAVJGfOwWAxaN8t2KvE7g/FWG81AYzk78d1D5lxWtluPgs7RG0GZWv0Z7Cw900fO5kCgdjihUjYN8a7Z3JlFWBloehn+/oAViTfNaYNacxrOqMaEqPS94x/btxqmHCjocmNhiY3YigtgrGG1WRHI6zjVJUsN7mZC/Fhyby+lbX60SusF3fIob6JWts1L3rvyjFzeCbby5lM08o29z7ArmgBuw3b7APg/ExTwc8Mpjg91oR5Iz0nj8wyR5MnMoeTXhE5PHI6d9n1MLenJsjPzWNOoGjsmezliSkivRDyehcn0OMrJHeAynTJoyrOLtWEYr7f73sOUEUIws0PI4BTtw3xW9htqvtCLjF1CGWKbG0lJwvJRJd+3D4XuC4WftLDCy/gQsuFW2wHtU5nL/ShU/qp6zPLzvyySw0p4aNuIUQXDrxejyToCzi1FaxiszjsjYAmXDSWyxGju6FLW4g3+rMs/WdZ2shOK8nsTuI0E/hZ6H0s/FclM9+eJ0LjSONeNP7ud2Hk/WCKCQvG7ygkLy2htPR5/uHqvvZaJ0G778UYz2LkMc8tXqxWqpWqcwS8inhQ7Jx4UYSfapP4vPT5e5LeK7fPvc4EL1vb3J+U2+NliFROMq8OJRC+DlXNJn12oa8nir/aIOj1vM4ZlC+kBhImEDmJdaYA8FZot5mAb6T85tttf1RcXqlWq6gxrVaBuxi9rsH+PxzHeHe9XpU6VTvMgwfWrzRuyniYqG3FlzL3xbKh0v3kM8Bl3AI+dRAEYx3F+6ibBcoUSDyXkCaOF4zvzRG5vlgv/SPtxr8qDamSsideGxG+Wi3RRX61qo5W7wGPNumkfu2u2HYBGihzC0+awApObBIw0pxYYEdhcKGFZ1G9MxTmJdZ10rFCWd0TpGQkOjIJQ1hAQgJSASfEA1KJRauEzLJlFfhD/Xrp89i2003n3O90PHKoqbv9XjgB8QO3q5Nr2PZ6Wv/COD6MZNUYwPY1vtAaHwC/ik8BKLUJSFmzadFVhum1kNldl++taJA/XyrySBxeJ84gl+wmxLkZOCqc8sELwyDMfiB4ZsNtdMl1Pt1o9/CXkXbXKvMRebhDj974RUlq6BhbhoNA0BqwVhWlsSQ/S+xcRiJfAHX4UqqPE35c/Prk7M3rg+Q+gztThF6TkUvaXsePUurGWA6h28dGKWTBqT/AH9CZqOv5QJSowoA6KkPg53iXvmPjuKZBjDJy2W0cAsrB5OsmfJroA+EWv2RsYhJw1bcqhyUqYa5zUXuA7DzEpNoKam/UbohBQm1udD1qA/YutB7hIIZRb0ejnSFFtXp+8uplZeyCWACFKDC1ShIGfqThPJREm7whRqsCFpGyQgVKfhQ8B82tzib+WWuC4pXGeoYYyOcE1oEX1ukrli2ZcUhMF6V0WeC9EwgVKcMTLwAxh4wYqnCOXqIxaoCHvwEeF/RekokfQML5AAuZ24HYVIMAljUIwY5900AFkqXwzsxWcOOgFkZkQ5ZtgAAyZXIr1qzPjJphfxhcH6YAQJGZIkZyZPwe0Qx+haIUsEWYDEww5oaeeBMVGwf7zZenZ181X5/sv3pZdjKFSs6XZvzrOPSR+A/8Cw84RuTH3psxnsyyLeaGok4h60EQm1qvlIxUmJSWtLfkvz+1utv02LhWNzVJlvazrU8bNGzEsLLabMiKXccrqy4cDjulZOvQYLh69ZV0Jqwp74ra1bNsrA2Uj5fiUVp38kpUnPyWtT6ThoZKfSADoH0zn9SOwqBL5kCV+NwbFYvnl2hlNSUarj4TLL1ELNGfoRikCQiYy6LvjbYTTBPcKb7jqdGB55Z3HAezMUHLMP9GHTwA/V3U98f7Iz/23QFbuupaD1VUEYSz7RhLSQNFUecrNL498T5uO1WVutQ1MoXB5nNxQOEZG1brwmNGzmRCpR9ZTpHombL6KS4oAfKKnro9s+wpWXFrIDt/5t3z8u4/YVZhRMVP6WrKYcYxc5lRmiQsOnnVz0akPvfRZvr6kNOXf7rJeAqatZmSRgnwlZViMtc02RTd49BDs+qDoO0O2GK9mJPjUthl4hJro9ZmhsljnkjJorOQlr24YMb7zpyYzTEQEiMvTOeOlGQ8bfi448RXpPZJbPHSL4hmDw1H8NImPsOXZxerhXICotGLSjEYLh2wvvQvf/K2uviwtrjnLnbffdq4+WKJLYkTqJK5HytHy4S44HnHANI6RhBpz7hivQR2rRaG7jUFVC9G3qCBUJVgTLZrpUoUDL1iQJkMpOGWajfOUTJk5fo3GENSn4rETMdNXClMwr0AUZ6TcBQiMmQv2DEzvK4JUKVcdqy2m4QUXrI0/hW9NaHf5dY+ZQgtPzD6L6utk3m6gLFR6JgFB4zGHGFPlVq1T1R90PpAHlXJmlYBnFf0tQKLze+BhHFTztSSWSNKa10/jGJMs+11DiONV0sE6hCPUQCWw9zTC2fBsyr6KLxooGKhOQ7g/PZIupwQ9QBlp99KIm+SWQGpJV541+yKjGsBX5x5WOaMTEIzlICykjsKrJ7SA+Rsth7RinuKNmSiwTJGNi1N7dZuMMKlUNQH+dhspKQR7xMuq7DYvSCstdvIrrPMVgiaqZczs4W0kzKnk9qFkhomUEYaxyj9foRH/igYXBi7ATF9VEmBBHzoji0fsbtP/e6eexGEcIaI7JyYMy7AIEwqVz7oNG5nAQ0F3AAhLVy0rVOShK7gN56zslFqEEQgUeeV46/2khj7J7cgfeRyWjGbd7mxFqmWr/1RZMhMs1BCg5QsWNaRe2rL3IqMAVrciUTtQDVZUK+XbYcKMx1HTgAdvPKkBgz4ZM1oRJ3D2RPHS9b9DxX9sejU7vDIQ5NL1KN8nMCm+4zFpiNUsGCJsh2+zGozY/+kCbJVlOLGes6yVHZjXRp8j5c3u8KgSUjd9GOqRMAgqUggatfLTOigz1WDzFXKj1qAgjLKSLsgTepwxsnYFmLSFIGV655ZQnA2KNNcAvBthV1C3mshlhL+5CGcTtyIRkuiGe0A/kjx7JM2AbVE+i1qepMpuBGuQyZi8lStSiTQ2B/03FGPbAtoyvE2lfY6BagXdPofvNEIU4wVZoTKytdkixAz3KDZ2i7bxQejOAAgDNpGVjSyezoipZJ9inZfJcX5D/6sviUyUvSjUoaBzV9PiCZOBgTfkOBitRGwfgTV3LyYWH82HNiML66Gg8T6xYTPUpQJkaWqSWvox/wdPRkBpghNWHWJd0MWu8BmNMlYIujbliveHhzBSns1OmCHWzNCG7F17jIZyRiiAbc729PMWFvsSVw4Augg7HTJtCf0u5j1JF6YQdrcJKt+THNJGCdfQCEt73lQ7zhpQo+xq9VihsRp9xfFsobaCrdAR3bTNKbH2DbvPN9YnaGGmMEnFbQffPfbKF5wXqDzfKhgyBlRDG5c6XDcHMQP3pS0FT93H3t+96wrZckzvCSyKPB6irwJeOfjrR/RX6ovqQF9tLUXIPCqWbx4J2T5lfI0qOPmj3ue1wEAjAmvTVnKD6A7r/B+LRFE4MWp2+KQDgN/1CfTBIpe43cxN3jxLpgRJzmghA8i36hlqf5IGg9xhos57geGHuDOnQiVq4kl7pKMmiRUHIWfdKtb7a12AVufuhxF7aMOHmkc9+IC2URB7VBKonrJr/wI97wIre+82MHoCbL495kDpow/6hTcUeWUq2aaT7VkdOA2epw5tTh2/WP2NPA5dDpCumcDolm12IXkXHzcWikEB8YusOAYRbwoQVKi31apNU8q5y/IsIqZKM3fe7Gub3ZXtjZti5UiT3OlzsDtwWpayFmcYiVj9FhcQMaOPf8yhH3nEjYeMn/uGeswO1yXz8fZsdqEGy7TmIRYrFDKOGqrUC+9y/mhVnLBvhfaeQvmPE4KWnX9dFZwggIdP2aOaJ8Ni/z0WZj5iwmeE+hsIBv2pCShM/U7iDji+Cvo4qx1fUZCT3IAyB625zpo3/aQnX/A1jcqeXgqFnZ9yn6AQpRif46zg9sezBYasZO/k9Lgna5GWaN4llpNTr0eTawrFX5yCzWlgcK5j9pZ6BTnU8HkrqkAwSr0O/KcAYtw9knDPkmFOk2MPOHCgY3mJyIHFF2gmHKGfoHFZSF8Mb1WB7WvbFRFB/nRdRwr1lXWEAGoZsbLnQpf2mGEgOXlavUu1MKEHJ6NJ9G5Vdr5US9kRW/kYhY/KwP0gIhvadBjLXxbwx57Jd/rkMZzdjZ2DbOu72GuM3fb8jZbyLcJ1/x+NjM207ycdjGzZUE0EsIS4td0MMMHKoaZWXwU6oWN8orWxJQ2MIKanZD/bHIxxeRCmfxZU//H4Q7TrQHy9NTzixSy5jPYQqw8UJpnp+FTkCCU8G2L2h2RhOYYKh3MB1al+I3AfDaq8E/JtAVHZ6aduzCTKGj77oAsobyCTeox7Jn0y1ITKDu/ilFTvp2T8sZWwzMpktlFMflzZ5YQltS0kxW/MqoLjP5Yu0B9mzQt5mOa370uaudAxMOnG03kSBwaraon+iLVTgymq5z0w6t5Hyrf5l+G6t3Lu/cX32ea9ijeF3kH31L26D73UfnGwJtw5rQr7fhborIToDr2pHk63cfZ65EfZUUJsK0mId6+EfMpbPeUd/r06ODaHD3JAmxrV1SpJY7a2/GkNfDb4tYQ+iy2XP218Aq1EYIOKBaN/lKlAcWFtH1OemsYma2mkvSlkwFO6bW4AX3LZRPSsH+luG32A528MgX4odL3LHp0EIllo6B9gd1l49LQk6LG7MV01JDrdT5u+HMGOTKo5a7XJdsR2+xisgrVZftdKXWLtt1CZ7RAGDYydcvWh8WWYG08QbTZe/zRo0fOjGrzLubl7bgIyYmDksE5WYqc5oZuSoyzdV4YPbrlhvNs/NjjOTg+iSvpNlHKUa7NL1uL6A/sjNxJZWs90EEmGrdGPEqBPPpSQZjG0kWn4Vxt3Hb0fS9DJnzxSQG9kRqjkM6nC+/vggshloyCGPaLBBOcvPyT5fQ9p4TPRiZBq+VjMG6oNctOxNdSVhZKgpdTglpHAZ6D1vJWgYgLngYzyEa4n5LH6ha0hSNnKU9ic6AH0Hcclpf2R3A4BrJPrIa8Ygp956bpFr+jt62r7fOD/Cv2O2ZodL+TWJ9aqpyZ49vJqVfzF8wActx6r3PyEeAWl3OgDrwehQ+NI2ORaVAiVCya2AXTW01jh1vAUu3tyQe3318kZHisKBpM+n1D+zSLHkvkL2ce0rO5uL6PGgOezCsg3oEo7iNGHCa9BdqZ3XyrcRjkvyz/BUMpUUoQ7d17i0xNk2wTk7g/h+74LXTgXcZ4UBi8JX3K8ahRuqlDqB3bznRfh2U3Y3k8IG3Ny0AJ9Kgu121F3Wvz9fGuxn7oRbV4Ww8XvrZe1Rxqpqr1tfsvHVF2VRaSyinBFW3+dYjAxDyvNG2HvuW16yhIjAISOflOBtQm8/8+ptTyvkkmfBkHYwTJ3jgJCWw0NiCNzB9y9XL2FgaXD+T3GnmY1AGDVmT5YXNgzfSodv2tvaZ3lPvxH//aOaAbvIIWsj47/d9nOoUXcHIFIecSo3RrI2KA9KqhmEJNJTtV+MyRsbTKpfetYtOprnTH1qwzl/hVnA1ECehKMjiSiEpKrSVunNm25xG7rZa6iTeHRIldrDUtFY0lnbV3G5MJrbT9V3ifcohQtA58jIuD5EWWaZrDHQujXtu8kVHvWFjx5mNMdDLBTWcoZ4S/vLNb4WbAknWV+XLLabybYTPnbkpsnG3z53y/3VuuUK/jT12g6K+PVt1JxHZfyFlppHeOAp8urLhv3H/fav3K1mYuqx21K59jpexwz7U3lsDW1tWiBNX+fMtDomIM0BlqfCfiNM1Ew2w62xFTCJACB2OWRMwbOuxPOtiuCDnP4cO19fBIXw+cRwZLdvmu9VFyHNyBV0yD0r40eVFLLAvkT9EpuhHpw+nYvdC5RNRG6is7XbI25vwVNSEwaqvo+6wYON1zUPg/L5o/L5ofadEkNCdQlf4mVdYfa0mwubFQ8lhtBzgwEVMWee+5gwHa7sTRGZx4zjrDyJA1FPVsH7WzQlCHk0pklbRKOUqy/rvMqX3uqt+MMFOMWTO/5YqrWSkxobKM24r8zhXkfJ7m9yJ9UrwRRpknPBaz7lW3ttcR5VAvcX1KZwSb/09W7sg9HhgiZXbyceKtsiW5YxoaAhv3yUYb5ur/MuM7dwc6Mp0NzXDROXQm7wqGHOtYbAbZg02yrm+MdtLZE4sW5+8EmaV6XOkbYqUzN91nFAAKrb2FFrbR5qxvFLmZS4aV3ZsipNqy65qYLebco8ij0/dE8XwIbp+Xdu7NxC92KovgmeiFYju3wujU/Rd9puc4FeQvx3EYtLyzsc0dzfRRUSLuzYg7k42uZ4upp0TSS0Ll5QXIs4bF031k8seYmuWZY7Tb/iVB3Bz3wmFzK92R7g5arQB2O8PSivd6qdsCgKwC1Y92hzJujSYzmZomIeoQfFbaoQa8NMY6Cj+zBcQpl9kkydjYN2uYNMmmOCxNkW3MKAVUPhO+it4SjuSld6CrzZ2svCNwQQKc5t4sPphIcXSVr2jU4ARJNkIpMnIzyRK9pexo9qFkMGs0F16Y1sKtdUBZ3pMjBX4u9QJ5miuUb7GKQHf970H7fMsgZhX1Q9vSdFpDLcxv0RAs9KtoU08M3ZIXCLKb+prgG4gj4GLYvxfetYigAoVKn8EWjdckW4faMScOot8Le0zmL1QcinASmQXCtqbz45HutpP6S8bQ0xxOJOgC0LN0u8xfvWl9ekNYIBtFb8FkhUnx5E7d9s3Y2HPcI+z39tkWcgHMZqxTczCVtSuVbc9qLmsg8pnYWDon9z4377JNd2rWd9IOYSN45lEW8EfpgJ44XeBiQPnK5208q2UuaPiG3JgIUyrV1lqWDIDuADj2R7pPNC3pdJfXz26YIUxKqTOLl4zCmFBwaNlBhWLBH3hwyKG8MPgM2LBcclU4SfR25gZaZnrGKlQhO+uWJ6A4QGu6AWsieFl2xxZqwzxnyZwSGBQXZYgg6E/GDfpJlYKU2J5VsTgOUqGSo3YRauTX+eebm2xiBbLJNm4KMIahtPKFSfloCxlDndxOxB7LfW4fpKNtZY0MVauZ6yj2hmRpKJ8FG4yNWjrJTbTcAYe6/kzh2mkeDn5pq+nU7aWJaNCw19Jzcaud3Gkn3Jr9W0S+oJw77ik33OKQMBSeZrSzdFodz1s2Y2RSEoFhKrKbV+WkJ97G+HpCZ2z7XqM6dJ2yDheSRiRAMPGIUGpSBAkntHAMqankdMie30UY+GOvCQVbBCBZ1wqBJL0tCdtAiz8kDONf23D8KDgVIOLROrsj/+pQiXVU4Rc2Ij/rcVTRYYWfZI/v5cRAkvy2gq4ZRVhbpSmcZ0HnL/oaPL/uhMAShbB/CJPo1tBYACtlEd8uKujSrC5ByM7ZDHBFKpRg9JTG+SgdirgFLIZ0zFkIBSoyI5Nlk+rNE0tUx6Aoc0g+5aQfJXucOQ9jjNgPUeQLNxlF5343LlYqFTmM2aoapTzNXl5hDTIKwrhYdMtOi7BTFDTlplwTPSbk65byeuYJBOXGCvpPedmAJMk33tuNCEP0lc/1z9zoMAi9JBTnOf/OHK9xmkjKB+E7uShI39Ie9VaZum0xd9uU4UYR0kiNZVaP6YOi+OSc8/cq6EsTBAkMpd/eVt+pSNxOQMjRmStMPpsNwjCJ8l6JxNNqBx6zh4o2ZDYXLl5pk3iltv+lWkfJwPV5gmW9YbT+ysyFLtYbPStxgWR8et93stdNdqTYa7LC7hhMIjktf5p/6SkH608ot9J460EcB8NX3W7kyZxSWZn2Zva6FHJqP5HipxGgTZuBjb7m+4gkDmKifYP3gIW3Q9Rum1EQtVPQhO40dv0LH68EuAjSUVK7oCuNOcwgqsdpaSh5NT2NmEVvP6Vnj5Kqp2m7tYnj08RpwBPHU2ZMENC7G/Zp1WDVc/HyFCGfT+lCcqI0rrRIldn7uWnHlERblz3Ca8WtxxSLqi//pkdVJOzMYSPfPs93vTBP15nDEQUuzTseiY/ZA5J5PLLd+s9zPJLl7OeY3HU+63A0vdpbHo5uclUT2WORdigiN2XLsUgeihKCy4iffCiyku2ss1BHs8nVjzpZOD7nqKHZs5AW613t+zx2u/JMk4TvyTvViDONehGhfVfONIklTPZ7TdSRf6pJzzRkPpB7qlHPNFlDAxWSzzQAk3OqEWcaoba3QeSeacSJBpFiPa2kJxoAyT3TmCcanFDlTHPPclbJXCdo94NlRz+75LEg2znHn3LLKQW+x5SHK5+1VVh+V2rldH6nAe5V+12WUab3ef7T1vSzljBj0i5N77Bldf5U9qUf0rqVdrLUmjPb54VcY9V889Q/b3L/PDe5WTtYVov32XYxoaf78172/9O9TLOht21lWWP3qTtZFty6kWXB5tzHpvT3c21j4gDOvNmSDDeb4E7mMNRjmKdn5wY6SsIxkANPcAK+e2kGACU9oHDvcy9a4SSOK06at9Dxex88SrF3L43iX+DgrVDq4rvf9kccDE7kr4b/D31YvGHsd/yeM8GQzB8w0PEAfv3+r34Nx97vfofxXKlizN0SDN3Yj/rYhiWLn8zgaGbvmztT5LScsDPTvSbxT2dnhM2H0EKR65uu5PNijuxzhxcc3kVFQD1x3if2QdvOF5+SLzeYojr95hT7QcdjgDY83ZS0eVXie6Vu1Xm0k1qDz5l6knuU1mvJMnkvYRI/UHLjE/aHdaR22/kLETfScziaVfRDZjKGxo+AQR+51xQWjaKCwIeyI3PhCEq2Ja1dMJLW2ihrwczzpHru7otg6IISIrlcvdHou99WslEPhODJ5k2fHNnZbWmJIV+Ia7sKvB0WS5VoAFt+sVp2ljeqpWRk2/KhMnTHxSJnphMVBXk1bFVLiVtanQNgKV83SnI7YQEWOlpR+0QvZKuC83/prBhYaQK7ucDjOwb0coawAM5dh9N/w4+BE8BLHxGxgrm5exY83S0zRMKZMxaNtK2kovt2Xq6I+cwZRWZz3KlwJqVm0FDa2hJmfD6Tyrw+ZDIEU0R3ABGJz0X3kFo/7o/GmmO6uKMYx/BB9YDHKrh4kv/Xj1H2KfzhN3/936JvKXA4ZcoTMabjRW2A2ruGHk5igwRWfv9Xf73mRBdu6CI1jlyUAELgwLS9Rf3Qv3CWaHAnablvna+AYpxl+bDi+IjPOPaAjJN20SaxPvHx6mHbKbaCKyP5iBh5ktaZw3c0BxyHrOCbvrsIL06wTgExXzC+aQHjIxHud5HrMUDHA7ftnQfiPqagjK3YrXj9qOI8uwCGgtxk7MPgfad/4Q06T0pmRUP36oBX4CPkC+lXGG+FpavGOeCgiNAlw+YF59/Hgjvw58tHzhr8ffDAdhMa+LfBFBCLn4cp+jYfpghUx9R7mu8vPvmw/T5wij5InCsoXDlF5CHd0I/jkrBHMOpREbWl3WsIUmeRN/C1giYWtc83+XE6ibaAR9EcdQFvEYbqXEmv5pJTSAtEQGLjb5PaPsl1XQMJ8RqZRTBqAHPubzskn9EqdJRzzKfMWayA27FtMbIwF2FOINgT3PBa+5K0Y0vUw5SAN2c0uic8OJFXjjYYw7Fc4yYRCcWMadqpfGrC1yrIbEqW+6ePuAVhhflbzwmxDYyreqv9RrWF16QJ2mwj0zY4mYpZ5rPv7qUpgnS2jC01mPPLw1qawx2rhw8AdxSMJ0nkQ2EsmHhTUowBDYsqHDBFM1kJhoRUtneqCY9SAKoLzH90YSntJA6DAuH/gjaDX0QPlnwOgU9BhFKWJWQrOJkgweFHUhQADylqhcskF0XjgQ99+hYeiSYjosloFjWSwzk2kZLgqhZ5Ih0uql6259jBCjOTjZtUSR14W31X5tEK8W05taTQaUM7VySfBGuS79WWBfpTFaNoGDO8x/E9ea795GA8sW18R5HFyk7k/1L8xie0ziFdHqp/8KX4WaaAZR0vSN/TT/KZnXR85T39LMPqle0MU1WJgwd/fksqP4mtbTO8vjz7jQfX6UBkyMHEEc6qOM1AlfKqp2v5PJFVsVbPEV2B70q/oSmx2dJlabvqLk2/BpdGsd9Ptk79d39A4TrVaUmlj5i4kjNmLfcjlS5VYHWaEVrqCh9pBLBjyuhjuwxvGe3nFuL/iGNleshlFqmSgsMCgWARk4O+kKHQCbh7LUIGqYnxSGV0lG45RfW9xffUxpP03ZLdSpKE7HKjTJJzkjWVmoMlZf0/XeqVrSfhlbWSGg/3WaoKF0pz7pyZ2oWaUxEkksFk3sskCnoyXQmRkxUmrbJkhVQSuCitCFh7PEXbXv7I2MvTeLGGSs2S4Dp7ruXZORPxiArzUX/2yLq05Px0yGJPRPpKjPhOTpZuC/pA5zyKAg/iUXgv9SpJBSWOwKS+4c01oSOLaCXGJciAPx2ifaanHoG1z/uA5qt0HWjfMKNUrMSYo/tJpUGUidTf+YkLdDAQab3w2enhAS9QgTVlaCDgemEsxlZErON1maL8WhDvkMTls3IBZBkFh823yqNWvRYQeEYwVfdIYJKRTFDEIBGF5UsahG5AISFaqSVbXpfNCvFzsoKzXdYF4G5MKzMtwx3QgBhtdAdZoEwcBmYewAmzsGNnlKJXD9JKHnCjagMj7/IoiBJoKTemhbThKpiJTyRyXmPekyJXVBYVJiw156xg56kKvTCzsK4F9nXRiNY8HCzY1ktqTz0PzeST95cdOMPRunh0X0AtjhFskfRO9x+/9DCNCnFpp/jT0pdLUOBxYSd3IQMSwqbbPi8WJyBkdnR1kBAPg8speg6oPxXTAVRXY8g++mSxhMqJzpVqQ6ByDdRYsDuhoawQNHsxby/cC0OX0lpE0l10LxJZn3IDcHjv5qDoXgBjTqyl8JlZ80RKIxOZekvv0mg4pUvR2FUyb4+G+YhZxCNCQYHUUw1N1Ivm7kp3tbuuAuvx7ybJBffEyOojrJ47c3f5vDOly1x3QYE1kjUxx0h5RXFSCUYDOBvQPP/n/+T84Te/+Q/GRCP5sGKJpmQ0LEPF2tcAMzdGXoetxIueyAeOEf+8CxSpva47GVDCBIPrYxyE5KSnri9VkwVNyK1XMgv7hoTmM0oanZusRGZlH59pM0BdAuqm2fDGCrJ9q+3Cwv2HKV8ekk/GUvFffvv2F1HxXemnxbe1xZ+7i7+sLj6snC2++1Qtr1RvSl8sKWIVOgTeYn/8OPEoVkxx+HblXXJBExwEl17YcKNETrYKFAJfi1yL3EYWnWUNqUCIPl25JadRylYgSCJxYZkQSU1Q7pPUW7LDLHCnlaWm9zgNVU6AJFIXJ4oZZWk6fNKs6UDSSlfSMrp0kvuIa75Mi8tZ3iztTBPoUgzNFuxsW6R6j9rExYi45eSwRz5ejsHwfMp2LRSpiQ5BiNu1GDjLmI9RTnpLy+sWpNdWPKrjIRIOSnF4Dej7HDW+pvxDL3ElZ+rLJJbCYjzVxojwHmi/g+iIr0n9iZBQ+0HQCybxaTBWYDsBv037sN/hN1oXbGB0JW7p6G1Sfsm6dsloACSprg2Tyso5P3BbXprdOTkPPhFM3nitnm4UfkD5iMJh8X0zdDoT59wbxE6EWfE4YTecX+DthT8QmcAcNUFY8YtP3Imb0pNfjH4xUpLH/VTLHueHTjf0ex9gwaBq+wJTdIdLmB8dj3Z9CvBOzXs+/O1+gIIgAr0vWaQ42d/CiU9J6rx+6IEAC0f5bedE7+LYC4fuCPe90Xe/fVIwarNcuRLmzyJEvdSAi5nRZhE2GVpHOJHoEgAHXZwkOEUmGx921avIiCOPHpl1lOYnDeoJr95dNKsIO4skhzgt8vVYHMDwHTxBO3iEdv7C2YMdaJHTvjsri0duz3NkOk/Hk+sfmp+IU7fQUVioDVcP1iyL8wWCDIOskq0KNX9FIgcgV4Qo48pQcSxQlPwy1nRyPSxRc7Fa2ahUt50jQVMYotnBTR8RIzrsgEQOCxd4MpzUF9HyDCE6XosSOjlLQKiTEP400XQI2XRROar6Ml1pEirZkB780Tg/nLKeDNQampmoGyrRqZSuHaCnZLakXX2nGoJgOPRjrLBY0m2g5DVfUoEhJ8uYy+QyOs6EYhaRAu9lImZkLYR1vZafXLUlOq23vwh/MXr3gDRbjk21peQFTF2/lAQkRnxtSzzpJIJ0Kdtx0TORSsPsfQJRmlqvrjKzJe21l9ONzUqWDKoU6zpMzdxs3Alm5kwNQJ54aqVabNlimch/W8yHqrVyaG6yDIxvs8vGVWp+h99wfl21xzMoTiVi5QY6Jd4yJh0zpHx7Z3GZoj47KToVuu9d47FE4c7K6LwKRehBvSGtes6R4bHtJwWGSS/KLIcZxSg7XYOK/Sd0CDubvrtRb1dL/D459WX7Pg587JWt/9IuSzIdpowj4nAqS0EIdHUM1GMSxvRw4SAmN5mShpQFApYgchujlFALMrAQtVMbtc856Xf2raUCPRQQikxHaq8zWFKPR35wJIcKz81h8MHHUheYUXBHB6zHIwEIcqmAVTEi6oJe89P8eJHwOagRbXPF8DQLBZnm7XlgU2ww3Vz6ow4eyDPUEnp4h2ms4s9MJ+Mg8ulsoc1cdvoFhacSAmz9eVJyqsKzzW7JOuczsCbEGylvzCmC32jLkU57rNEMwtoA5JVKYv0Dcu0iDOotbpmL8BYDYb2D2hOtXUsZWSszYs6AJHt36rbg7Ch3X1GbgsDcCc9hbSZji9ruWI18m4dpnP8ZuM4SxB0mR3GBz1Kk6ITxdmoXprEStaWZFGEd3R3oKF2tiXC6VlnZdghLzhgoAbbBEd6kxoEDLMqh7Rf+mwjqGeFTMrIjKmyInq0pHM9Y/1OZZyLCAg1CPZpkim3gNQzWhH8zkipyDuPK554RsMqjiFXHb/YbL86ah6+e75+Yt/StKVpQNj5LiaiVWO2JL+kHTT8KQ170cMys7VaKazKNN1S+oNLeeKesYc8wOJsuGbDkzyoxkRYGBQNDMajmyIUjvAViW5GrVQVi2gqa0dnbaI46U1vA77PrH7EdVzGFUy+2whjDOcAcP3BMAIw7odqEr1UNKUneT2ELGadHuos6dOPzytAfFRFE9E80S63Kmxy9XsNkCNNXX+PxnMZuXleN8a5qjBdVzo3TRv2b8yk1kGP1sVygRzDhvnepyCzyAdeBqrtuaeI3LKN8SgJ0xcEYOBlsAKTgSqvX9+U46PUGJstRZUpew7t+hNm8cCFY1RZS6rcOTamHjAGY89yxHsGBJV8pqUzmrh1joQKmrhMMqYcz9GVjl9VDjzB35d7eRn2jjr4p8LjVXF8Vj7XNlQ3xuLu+tkePtebu+tYyPa7t1jdqDXpc2Whs7Nb47UptfW+dHtcbG/VGlR43m+ubjRWuob62WedizcZadZOLrTQbjU2ud7lWbzwUABubzRUu1txca6zy24f19Yd17tnq2sOtXe56tVrferjG/d3dfFjbKrxL5J/MvMk1JvDwllZUdxAEYZEeQ8Ik4O0vJYhcU6LSKSvgRpuTN2NUyx51x3aVKPQMvgn9SIU+q1SrfLNo2s5xqcKIXXSPs8xyN9nBlHpQMoiEZGH58raqoU35bBoY0VbY1Tc+XbeD5VkU0dU7GFNGuz6EOV172HLXkktg84x90ketKEgKLXQLIM+s5ZWt7/4O/pOeu4mfaVsoypFvQtQLu5jG3qHMsm2oCoZFpk3dhKl0Qrcby/lMkiqLCiTQDL5nGdf6Zndla7OgQOgje/9i4IYLqD1mugsmo05RtCpviZac5erKWunGeVEvkW8gDLTf56RgQp/3Xtq/MasuemGomPxku9WtbrW32vndgvIykiYpkF5MQJpxUBXutDxxX0pTESfeiNkzzmsSBu2kz32zI10S2FRsW8lrOlnZixiUxp+ZzITyHVXmpJEnvAMRqpgvZJf8iXvh5SuSbcZvti3qMxvCiQaDQdKcjSOmWRzS63zBYw3Ngi4cgwyl7mK3VHiiDJTcyQyvoQ5NXk+sfmeZrBE6E2s1+FOmnio+cTaCw5vqxCi4JJsT1hTIA7JlflgSNDWgqemnMBZNSE6ep5a3nSOQhy6DsON0fW/QiZwBxteFU1R87vmhg7YIX8LpYwjn7cBpnIcB0FgEYxWFhu4IlnrIVY68C3JPhvnoA/VDDbrxHh1jXMI5paSmFivpngWV7kFT1j0rmrSGfqxeD9nsIlI1CW1xWKOyO6Z8Bs716CsL3f0sDb7wrmtodGO2pSlu1B5NXduTMF1qk1CUyBhSjC4TqJfeZT7Uigm2YoNTd16XkwkbtyrYLTyzji7JvyN/a7DswtITEPjhxXf/K92v4xUm+kcTKQElAc1anEFHl6nDxcbt232pNCAdUtklaMOJvd4or1E2QrlcuX2Lux6MypNtAiWhwz5tfwO/72Xbu71E82pMPAxlGom67IJXzdaB6s7kei2QOQyarMtlv40v2LoweQMIuLFIpCcoY5zSqSmXhBESwVSJNLcKW3bTCCFeoRt+4Q+/+fWvna/cEA7Yg2vo1tF3/5psquD936jva1+le2l6AQqtvURLddmaFGvsX5XhZIViPXSPF/Vjunv0u2ZAI6E1oG8+m1ewxiDZJkznqJewPQwwXqQ3AgR897s4lvRCnrBeCyYEfWWjAecosTiwyahGIVo1qU1X8J0fRUkvenA6IbvvJ8rzthBxtZKhR+7fR0kFZm5gam5BrdTmkad1n0Jg0NB6Qaf/ASfdB7pLxp8zvCzWjWiwmaCZ1hJaiNjEw0q3sifPBtXKXqsDkLZM9FdN1Wc5xGQjbLOuP/zmb3/7X373KyeLKJXS82EE1eveZ/amLHMRDb77LfBG2VA+BDSjx5JQBj3VsCcBrI1GIKAiHU29thCOCKMRGRKgtlJxT1DeVnzV5Z/Hy9V7HWhqP/XyMkrt2Cc9KXwG8GcXK+nka7VqCiiAZGOt2TchCUOcg9kl3K2glbTjTK/hkbOgvbB6kdA3lb6V9g3Svnu3s+SogCdc2yTAzAdJdxysRnrjTNFlaL5CVDS/UPbOx36RjTzN8EHayZrYAwfi7TJx+blFN8VEe9o8Z72Esfqk4VtdYk2x2OcwyTlX+bUwDC53sdJ57++tNpVFy9sHznLJ+RfOlJ7tGBnKba4O+Y6ztpG8GX/+cSw6y6mJoN0l4scb5anbKnAoo1nmGPPiQTcyt43jbRYp727b78zN6oyroDzPl7wGb+7dwk7Fesaz+exLCSW5Gs2OKN2+NEdiuzckM5ApK9xmXGQzxtcOf+TckubTU9wxExsj6mDMjp4gM6j2Rmzqbos3UEqska1uolYXUdtBC/q3mFfRY2d5q1qd2hKUN9pCubCUnq0sY9Mtp3TT6lsM5qbsrFaFqdXMuRO2VsJsQbHbMmm57CyvU2YExYIbCKXhghSj22+aVJQe1Gpx7LbPLaIW3eyT1s64LkgK5bVzpIaRSLRH62gq+lXgt700BFiRou6haiXE8C2Lj51X40m09LXXOsQfPlvxu+je76DK0mYiSlXKKrKX9K8paCd3W4Ia5kuuUKBciM9117ijx/iMzYEOhJNi1BOPGCN6exJLBihu4V/pkPjKvP/H7qMaBTqZ3oAkVqpDgT7NSJXMV+PQc4eZ1+3zyaivOqziyzhj5so1uKFMtV5VXnsom+HySA9JumksXqeehm67HxV1YYHaYU8YNVYgv97Ru6Fxfx4MluSbZP5dATKW7aQ2QDHRbkyXusB41FtlAylJE1YkOkgWM21qeIIsYCHRI2VRNWClmUPhhOM2jUZO7A68FpzBPsCxWPO5Z9WCglmYkteyZgO7nyUOiy1Aycx4LHPs3wsj98LvuXC8qBC22Xw2YgWh9RPOLkrjxCAQTuhKdIaRVZbYRqAqTdCFQlecDP0+SNfBKBiPY7c/x4DU6z8nJSpWi8wxmuIn5miZjBEJqdoGsQed5Q5jCE84HdDlpOy8N6o4Jx88AIG3A5d8M/AizVSYzBiaxT3sbYE6u3TptYY7GLiyHT2CvSfCC3D+EvR69g9YJP01HK8V3unm5himhSOLKG1qWWK16a74EUKfTMbjgPyoQWKaCgCVGHbp+twpKz/pyhPUberVCgZURp98AVbmKaz7cXSEpmowns62swYSSBUmFONn51QyZbJVPjSztMSjydAdK4dODioJSzelPEdscqb6uLpdrRbsLNHw+7TyQ4KZgxme0k0z3vd891sagWdwRYNXg8iBl9fuhesP3NZAi0jL8vUFh/sBEhGPFGyIj7CMNY7nJr7qLrFJIxGj0Yx2Ji5BzoPJoHPCFmAp2rPR10fu4NAnw7hiMskYRl22I6mKiDWhRCRcZSGZ1bYGQUuQSh0eizyocnJ5mTar5qSxEIyjbdlm/Pl0jNAfbJPx+CV5j+SlcHWv6tfMPuQ50L1CcfAEih62sKYNNHlBcwPxR282bedxUllequ73pymh4LbE14aoygJsuzDWLz7l9eHGOayXlHi7WcZoCwLvcqRBRDzW99qS0hffoA8qXydnY+WZViMiHKsoGHoRHCWFX2w2n2drYy21GEkdZQtluh6X70XkMnj5dvldJu4ei5cba9kZ1EwGBNUmpCRr3YFaq+9kUL9cQk1sJMmEMalR6TPsHZzUEh8wvJUNCHcOAhquuaT9o2YsmOEDLE4MsreiBWLME3KlBsG9KlXgNdl7FlfKmr5eWcQjtmx9r7ClxS8+QUE8luL+/iyYhLB+Sjfa20N/NAHizbznLYPeV774BAi6eW/P3HqkWCVwILWuGkUtWSlKGDWRgSMJn5b8rqVih4yWluBbBkpD6rrZseQ9/YHiopkS7F2ijf2IMcc4mG4a01+i5CYbiPJ2cbdyom/NTPT2g0Yd+yONVgtFag8GZqQ0SDin26lFu8gCXx/QLqLaCpvbe8RLfr2qyUBC5ZOcT3P2fpLTFHPOYipRsZKKRa0SWdVVVdtrq6CFNjNuTAsUNQvFKJtZAVp8/Ai1XKrsoMkRURq1S5G5jIwlinSoJ8nUMBNoitIk60HZSdElDqlClLPfOsnIVnfp7JSu5nTUdrWrnZh3zOwNYgCso8kdQ75IfdvR5XScup2VwtIOkrZovv6pmPos3dOM3BWt4JRbq6IiiSslEpNg8x0IEyVcdGo0QBtMYiaV6541xkgIdr9N9ERBkdRDfea4FbhhZ1ceEfRXFQJVXcTxty4rKS42+BWdbASUSvn4qoLpfRjXbKqJKrDEbpoggLHVIhEDkZFGimwDIfDNdt/QAq7Xp1tF0w0K9TWd0O3temMKa016PCmi+6Mjd+SJWHjiF0s+8pcFvVibR5chMwzdkmYfPMAfwfjVhRcO3Ouc86NUik9vmbynZjQ8V0WwqVyodKoiiZ1e3Cs0GE3fLzrLYmoWkpelnIHZgknM6FIwNml2KlL5pmGu1pXrLBTwgMGMoq4XMtWrb9LVaXtvW6F5cDspBQ4xXoT04LtTEA+thpIeVFtgdoCpcSkQe379CmYT8Ok4k2AkRMMJYSIjL6U+hvUgABGpce4BTx57YUTNov1q0PcxtkUc9NFOy2ObKplbp+0OBtcL9zLq3TbW07yCSuhGSdhRSfONNNGLUOpS0HanQFo/1GWORpjYBjOQVxJNX9ZT4ZPDUZAThaU79kkEKyzB0xIqh5eGuDQw/mR8HmBesqfN04KiRCD7ZsE4SbES9JNHEV1E3cY5vBzUixdXbRelIgaiSiqEo7JeWtMnqPlppmuZtU5xLiFTI4z94DAt3DrnbMID7C7Gx0nC2ABC8dgW4737HHpTMpx5LYiIbWd4/s5oeGhDYyT1Ed9PiUK0jD56LxUNgLBVDL3e/ugCto2vQ3dc0G7ns1+FtWiHLf5RcNCQBAiHfhxiYiLan3wqyodtkJ5h6eBxexSM0uh2uQh3O0N/1Bi4IL3ybsd3n5pAF+PI0PUa+4mrJcy43Btq0fRgqGKspMvjOolkpUADpdZ0WUkuLNRAUoooupsJhs4ooEXcx4NrWLHGCEB+wLfr7BYBy5TA2E7jBDhIyw3VV88UpZF93e/cY5Hry6WoHfrj+DE8tYLONf49j4eDx/f+Px2/ckpNdAUA';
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
          if (lobby.wasm) lobby.wasm.exports.init_board();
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
        if (lobby.wasm) lobby.wasm.exports.init_board();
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
