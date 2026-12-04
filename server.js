const http = require('http');
const https = require('https');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const zlib = require('zlib');
const readline = require('readline');
const { WebSocketServer, WebSocket } = require('ws');

const PORT = process.env.PORT || 3000;
const SERVER_VERSION = '3.9.0';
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
  silentBannedDevices: {},
  wyrDilemmas: [],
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
const CHESS_WASM_B64 = 'AGFzbQEAAAABIgZgAAF/YAAAYAF/AX9gAn9/AX9gBH9/f38Bf2ADf39/AX8DEA8AAAAAAAAAAQICAwIEBQAEBQFwAQEBBQMBAAIGCAF/AUHwigQLB8YBDgZtZW1vcnkCAA1nZXRfYm9hcmRfcHRyAAARZ2V0X2xlZ2FsX2J1Zl9wdHIAAQhnZXRfdHVybgACDGdldF9jYXN0bGluZwADCWdldF9lcF9zcQAEDGdldF9oYWxmbW92ZQAFDGdldF9mdWxsbW92ZQAGCmluaXRfYm9hcmQABwtnZXRfa2luZ19zcQAIC2lzX2luX2NoZWNrAAkPZ2V0X2xlZ2FsX2Rlc3RzAAsJbWFrZV9tb3ZlAA0KZ2V0X3N0YXR1cwAOCpwiDwgAQeCJgIAACwgAQaCKgIAACwsAQQAoAuCKgIAACwsAQQAoAtCJgIAACwsAQQAoAtSJgIAACwsAQQAoAuSKgIAACwsAQQAoAtiJgIAAC78BAQJ/QUAhAAJAA0ACQCAADQBBeCEAA0AgAEUNAyAAQZiKgIAAakEBOgAAIABB8ImAgABqQQk6AAAgAEGgioCAAGogAEGIiICAAGotAAAiAToAACAAQeiJgIAAaiABQQhyOgAAIABBAWohAAwACwsgAEGgioCAAGpBADoAACAAQQFqIQAMAAsLQQBBDzYC0ImAgABBAEF/NgLUiYCAAEEAQQE2AtiJgIAAQQBBADYC4IqAgABBAEEANgLkioCAAAtIAQF/IABBA3RBCHFBBnIhAUEAIQACQANAAkAgAEHAAEcNAEF/IQAMAgsgAEHgiYCAAGotAAAgAUYNASAAQQFqIQAMAAsLIAALMAECf0EAIQECQCAAQQFxIgAQiICAgAAiAkEASA0AIAIgAEEBcxCKgICAACEBCyABC/sFAQt/QQAhAgJAAkAgAEE/Sg0AIABBB3EhAwJAQX9BASABGyAAQQN2IgRqIgJBB0sNACACQQN0IQAgAUEDdEEBciEFAkAgA0UNAEEBIQIgACADQX9qckHgiYCAAGotAAAgBUH/AXFGDQIgA0EHRg0BC0EBIQIgACADQQFqckHgiYCAAGotAAAgBUH/AXFGDQELQWAhAiABQQN0IgZBAnJB/wFxIQUCQANAIAJFDQECQCACQbCIgIAAaigCACAEaiIBQQdLDQAgAkHQiICAAGooAgAgA2oiAEEASA0AIABBB0oNACABQQN0IAByQeCJgIAAai0AACAFRg0ECyACQQRqIQIMAAsLQWAhAiAGQQZyQf8BcSEFAkADQCACRQ0BAkAgAkGwiYCAAGooAgAgBGoiAUEHSw0AIAJB0ImAgABqKAIAIANqIgBBAEgNACAAQQdKDQAgAUEDdCAAckHgiYCAAGotAAAgBUYNBAsgAkEEaiECDAALCyAGQQVyIQcgBkEDckH/AXEhCEEAIQkCQANAIAlBBEYNASADIAlBAnQiAEHgiICAAGooAgAiCmohAiAAQdCIgIAAaigCACILQQN0IQwgBCALaiIAQQN0IQECQANAIABBB0sNASACQQBIDQEgAkEHSg0BIAAgC2ohACABIAJyIQUgAiAKaiECIAEgDGohASAFQeCJgIAAai0AACIFRQ0AC0EBIQIgBSAIRg0DIAUgB0H/AXFGDQMLIAlBAWohCQwACwsgBkEEckH/AXEhCEEAIQkCQANAIAlBBEYNASADIAlBAnQiAEGAiYCAAGooAgAiCmohAiAAQfCIgIAAaigCACILQQN0IQwgBCALaiIAQQN0IQECQANAIABBB0sNASACQQBIDQEgAkEHSg0BIAAgC2ohACABIAJyIQUgAiAKaiECIAEgDGohASAFQeCJgIAAai0AACIFRQ0ACyAFIAhGDQIgBSAHQf8BcUYNAgsgCUEBaiEJDAALCyAJQQRJIQILIAIPC0EBC/ANAQ9/QQAhAQJAIABBP0sNACAAQeCJgIAAai0AACICRQ0AQQAhAUEAKALgioCAACACQQN2QQFxIgNHDQAgAEEHcSEEIABBA3YhBSADQQFzIQYCQAJAAkAgAkEHcSIHQX9qDgIAAQILQQFBfyADGyIIIAVqIgJBB0sNAkEAIQECQCACQQN0IgIgBHIiCUHgiYCAAGotAAANAEEBQQYgAxshCkEAIQECQCAAIAkgA0EAEIyAgIAARQ0AQQAgCToAoIqAgABBASEBCyAFIApHDQAgCEEEdCAAQThxaiAEciIIQeCJgIAAai0AAA0AIAAgCCADQQAQjICAgABFDQAgAUGgioCAAGogCDoAACABQQFqIQELIAQgAmohCkF/IQIDQCACQQFKDQMCQCAEIAJqQQdLDQACQAJAIAogAmoiCEHgiYCAAGotAAAiCUUNACAGIAlBA3ZBAXFHDQAgACAIIANBABCMgICAAA0BDAILIAhBACgC1ImAgABHDQEgACAIIANBARCMgICAAEUNAQsgAUGgioCAAGogCDoAACABQQFqIQELIAJBAmohAgwACwtBYCECQQAhAQNAIAJFDQICQCACQbCIgIAAaigCACAFaiIJQQdLDQAgAkHQiICAAGooAgAgBGoiCEEASA0AIAhBB0oNAAJAIAlBA3QgCHIiCEHgiYCAAGotAAAiCUUNACAGIAlBA3ZBAXFHDQELIAAgCCADQQAQjICAgABFDQAgAUGgioCAAGogCDoAACABQQFqIQELIAJBBGohAgwACwsCQCAHQX1qIgJBAksNAEEAIQECQAJAIAIOAwABAAELQQAhC0EAIQEDQCALQQRGDQEgC0ECdCICQdCIgIAAaigCACIMQQN0IQ0gAkHgiICAAGooAgAhDiAFIQkgBCECAkADQCAMIAlqQQN0IQgCQANAIAkgDGoiCUEHSw0DIAIgDmoiAkEASA0DIAJBB0oNAyAIIAJyIgpB4ImAgABqLQAAIg8NASAIIA1qIQggACAKIANBABCMgICAAEUNAAsgAUGgioCAAGogCjoAACABQQFqIQEMAQsLIAYgD0EDdkEBcUcNACAAIAogA0EAEIyAgIAARQ0AIAFBoIqAgABqIAo6AAAgAUEBaiEBCyALQQFqIQsMAAsLIAdBBnFBBEcNAUEAIQsDQCALQQRGDQIgC0ECdCICQfCIgIAAaigCACIMQQN0IQ0gAkGAiYCAAGooAgAhDiAFIQkgBCECAkADQCAMIAlqQQN0IQgCQANAIAkgDGoiCUEHSw0DIAIgDmoiAkEASA0DIAJBB0oNAyAIIAJyIgpB4ImAgABqLQAAIg8NASAIIA1qIQggACAKIANBABCMgICAAEUNAAsgAUGgioCAAGogCjoAACABQQFqIQEMAQsLIAYgD0EDdkEBcUcNACAAIAogA0EAEIyAgIAARQ0AIAFBoIqAgABqIAo6AAAgAUEBaiEBCyALQQFqIQsMAAsLIAdBBkcNAEFgIQJBACEBAkACQANAAkAgAg0AIAAgBhCKgICAAA0EIABBPEcNAiADDQICQEEAKALQiYCAACICQQFxRQ0AQQAtAJ2KgIAAQf8BcQ0AQQAtAJ6KgIAAQf8BcQ0AQQAtAJ+KgIAAQf8BcUEERw0AQT1BARCKgICAAA0AQT5BARCKgICAAA0AIAFBoIqAgABqQT46AAAgAUEBaiEBCyACQQJxRQ0EQQAtAJuKgIAAQf8BcQ0EQQAtAJqKgIAAQf8BcQ0EQQAtAJmKgIAAQf8BcQ0EQQAtAJiKgIAAQf8BcUEERw0EQTtBARCKgICAAA0EQTohAkE6QQEQioCAgABFDQMMBAsCQCACQbCJgIAAaigCACAFaiIJQQdLDQAgAkHQiYCAAGooAgAgBGoiCEEASA0AIAhBB0oNAAJAIAlBA3QgCHIiCEHgiYCAAGotAAAiCUUNACAGIAlBA3ZBAXFHDQELIAAgCCADQQAQjICAgABFDQAgAUGgioCAAGogCDoAACABQQFqIQELIAJBBGohAgwACwsgAEEERw0BIANFDQECQEEAKALQiYCAACICQQRxRQ0AQQAtAOWJgIAAQf8BcQ0AQQAtAOaJgIAAQf8BcQ0AQQAtAOeJgIAAQf8BcUEMRw0AQQVBABCKgICAAA0AQQZBABCKgICAAA0AIAFBoIqAgABqQQY6AAAgAUEBaiEBCyACQQhxRQ0BQQAtAOOJgIAAQf8BcQ0BQQAtAOKJgIAAQf8BcQ0BQQAtAOGJgIAAQf8BcQ0BQQAtAOCJgIAAQf8BcUEMRw0BQQNBABCKgICAAA0BQQIhAkECQQAQioCAgAANAQsgAUGgioCAAGogAjoAACABQQFqIQELIAELnwEBBX8gAUHgiYCAAGoiBC0AACEFIAQgAEHgiYCAAGoiAC0AACIGOgAAQQAhByAAQQA6AAACQAJAIAMNAEF/IQEMAQtBeEEIIAIbIAFqIgFB4ImAgABqIggtAAAhByAIQQA6AAALIAIQiYCAgAAhAiAAIAY6AAAgBCAFOgAAAkAgA0UNACABQQBIDQAgAUHgiYCAAGogBzoAAAsgAkEBcwu4BwEHf0EAIQMgABCLgICAACIEQQAgBEEAShshBSABQf8BcSEGQQAhBAJAA0AgBSAERg0BIARBoIqAgABqIQcgBEEBaiEEIActAAAgBkcNAAsgAUHgiYCAAGoiBi0AACEDQQAoAuCKgIAAIQcCQAJAAkAgAEHgiYCAAGoiCC0AACIEQQdxIgVBAUcNAEEAKALUiYCAACABRw0AIAFB4ImAgABqIgYgBDoAACAGQXhBCCAHG2pBADoAACAAQeCJgIAAakEAOgAAQQEhA0ETIQQMAQsgA0H/AXEiCUEARyEDIAYgBDoAACAIQQA6AABBA0EBIAkbIQQCQCAFQQZHDQACQCAAQTxHIgYNACABQT5HDQBBAEEALQCfioCAADoAnYqAgABBAEEAOgCfioCAACAEQQRyIQRBfyEGDAMLAkAgBg0AIAFBOkcNAEEAQQAtAJiKgIAAOgCbioCAAEEAQQA6AJiKgIAAIARBCHIhBEF/IQYMAwsCQCAAQQRHIgINACABQQZHDQBBAEEALQDniYCAADoA5YmAgABBAEEAOgDniYCAACAEQQRyIQRBfyEGDAMLQX8hBiACDQIgAUECRw0CQQBBAC0A4ImAgAA6AOOJgIAAQQBBADoA4ImAgAAgBEEIciEEDAILQX8hBiAFQQFHDQELAkACQCABQQhJDQAgAUF4cUE4Rw0BCyABQeCJgIAAaiAHQQN0IAJBBSACQX5qQQRJG3I6AAAgBEEgciEECwJAIAAgAWtBEEYNAEF/IQYgASAAa0EQRw0BCyABIABqQQF1IQYLQQAgBjYC1ImAgAACQAJAIABBPEYNACABQTxHDQELQQBBACgC0ImAgABBfHE2AtCJgIAACwJAAkAgAEE/Rg0AIAFBP0cNAQtBAEEAKALQiYCAAEF+cTYC0ImAgAALAkACQCAAQThGDQAgAUE4Rw0BC0EAQQAoAtCJgIAAQX1xNgLQiYCAAAsCQAJAIABBBEYNACABQQRHDQELQQBBACgC0ImAgABBc3E2AtCJgIAACwJAAkAgAEEHRg0AIAFBB0cNAQtBAEEAKALQiYCAAEF7cTYC0ImAgAALAkACQCAARQ0AIAENAQtBAEEAKALQiYCAAEF3cTYC0ImAgAALQQBBAEEAQQAoAuSKgIAAQQFqIAMbIAVBAUYbNgLkioCAAAJAIAdBAUcNAEEAQQAoAtiJgIAAQQFqNgLYiYCAAAtBACAHQQFzIgc2AuCKgIAAIARBwAByIAQgBxCJgICAABshAwsgAwvGAgEHf0EAKALgioCAABCJgICAACEAQQAhAQN/AkACQCABQcAARg0AIAFB4ImAgABqLQAAIgJFDQFBACgC4IqAgAAgAkEDdkEBcUcNASABEIuAgIAAQQFIDQFBfyEDQQAhBEEAIQFBACEFAkACQAJAA0AgAUHAAEYNAQJAIAFB4ImAgABqLQAAIgJFDQAgAkEHcSIGQQRGDQMgAkEDcUEBRg0DIAZBBnFBAkcNACAFQQFKDQMgBUEBaiEFIAZBA0cNACAEQQFqIQQgASABQQN2akEBcSECAkAgA0EATg0AIAIhAwwBCyADIAJHIQYgAiEDIAYNAwsgAUEBaiEBDAALC0EEIQEgBUECSA0BIAVBAkcNACAEQQJGDQELQQUgAEEAKALkioCAAEHjAEobIQELIAEPC0ECQQMgABsPCyABQQFqIQEMAAsLC+oBAgBBgAgL0AEEAgMFBgMCBAAAAAAAAAAA/v////7//////////////wEAAAABAAAAAgAAAAIAAAD/////AQAAAP7///8CAAAA/v///wIAAAD/////AQAAAP//////////AQAAAAEAAAD/////AQAAAP////8BAAAA/////wEAAAAAAAAAAAAAAAAAAAAAAAAA/////wEAAAD///////////////8AAAAAAAAAAAEAAAABAAAAAQAAAP////8AAAAAAQAAAP////8BAAAA/////wAAAAABAAAAAEHQCQsMDwAAAP////8BAAAA';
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
    silentBannedDevices: state.silentBannedDevices,
    wyrDilemmas: Array.isArray(state.wyrDilemmas) ? state.wyrDilemmas : [],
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
  if (saved.silentBannedDevices) Object.assign(state.silentBannedDevices, saved.silentBannedDevices);
  if (Array.isArray(saved.wyrDilemmas)) state.wyrDilemmas = saved.wyrDilemmas;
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
      if (saved.silentBannedDevices) Object.assign(state.silentBannedDevices, saved.silentBannedDevices);
      if (Array.isArray(saved.wyrDilemmas)) state.wyrDilemmas = saved.wyrDilemmas;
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
    const verFound = getSessionAccount(extractRequestToken(req));
    const verSilent = !!(verFound && verFound.account && isSilentBanned(verFound.account.accountId));
    res.writeHead(200, {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store',
      'Access-Control-Allow-Origin': '*'
    });
    res.end(JSON.stringify({
      serverVersion: SERVER_VERSION,
      serverBootId: SERVER_BOOT_ID,
      ...state.updater,
      announcement: verSilent ? null : state.announcement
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
    if (isSilentBanned(found.account.accountId)) {
      sendJsonRes(res, 503, { ok: false, error: 'Kunne ikke laste vedlegg akkurat nå.' });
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

function isSilentBanned(deviceId) {
  if (!deviceId || !state.silentBannedDevices) return false;
  const acc = state.accounts[deviceId];
  if (acc && acc.handle === ADMIN_HANDLE) return false;
  if (state.handles[deviceId] === ADMIN_HANDLE) return false;
  return !!state.silentBannedDevices[deviceId];
}

const SILENT_BLOCKED_OUTBOUND_TYPES = new Set([
  'chat', 'dm', 'system', 'typing', 'reaction_update', 'message_edited', 'message_deleted',
  'poll_update', 'pins_state', 'chess_lobbies', 'chess_state', 'chess_chat_msg',
  'chess_hub_chat_msg', 'channel_created', 'channel_renamed', 'wyr_state'
]);

function safeSend(ws, obj) {
  if (ws.readyState === WebSocket.OPEN) {
    try {
      let outObj = obj;
      if (outObj && typeof outObj === 'object' && ws.meta && ws.meta.deviceId && isSilentBanned(ws.meta.deviceId)) {
        if (SILENT_BLOCKED_OUTBOUND_TYPES.has(outObj.type)) return;
        if (outObj.announcement !== undefined) {
          outObj = Object.assign({}, outObj, { announcement: null });
        }
      }
      const payload = typeof outObj === 'string' ? outObj : JSON.stringify(outObj);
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
  const silent = isSilentBanned(ws.meta.deviceId);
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
    announcement: silent ? null : state.announcement,
    syncDegraded: silent
  });
}

function broadcastUpdaterAndAnnouncement() {
  for (const c of wss.clients) {
    const silent = !!(c.meta && isSilentBanned(c.meta.deviceId));
    safeSend(c, {
      type: 'updater_push',
      serverVersion: SERVER_VERSION,
      updater: state.updater,
      announcement: silent ? null : state.announcement
    });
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

  if (isSilentBanned(myId)) {
    const myAv = getAvatarFor(myId);
    const ownAvatars = myAv ? { [myId]: myAv } : {};
    safeSend(ws, {
      type: 'social_state',
      myDeviceId: myId,
      myDeviceTag: deviceTagFor(myId),
      myHandle: getHandleFor(myId, onlineMap),
      users: [],
      avatars: ownAvatars,
      friends: [],
      requests: [],
      deletedUsers: {},
      publicChannels: getPublicChannels(),
      customChannels: [],
      cooldowns: state.cooldowns,
      usersLoadError: true
    });
    return;
  }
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
      online: ((hideAdminOnline && isThisAdmin) || (!isAdmin && isSilentBanned(devId))) ? false : true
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
  if (isSilentBanned(myId)) {
    safeSend(ws, {
      type: 'history_page',
      scope: scope === 'dm' ? 'dm' : 'channel',
      channel: scope === 'dm' ? '' : (typeof channel === 'string' && channel.startsWith('#') ? channel.slice(0, 32).toLowerCase() : '#general-1'),
      peerDeviceId: scope === 'dm' ? String(peerDeviceId || '').trim() : '',
      prepend: false,
      hasMore: false,
      oldestSeq: 0,
      messages: [],
      loadError: true
    });
    return;
  }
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
  delete state.silentBannedDevices[targetDev];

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
      silentBanned: isSilentBanned(m.deviceId),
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
      silentBanned: isSilentBanned(devId),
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

  const silent = isSilentBanned(ws.meta.deviceId);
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
    announcement: silent ? null : state.announcement,
    syncDegraded: silent,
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

  if (announceText && !silent) {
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

  const preFound = cookieToken ? getSessionAccount(cookieToken) : null;
  const preSilent = !!(preFound && preFound.account && isSilentBanned(preFound.account.accountId));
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
    announcement: preSilent ? null : state.announcement,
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

    // Silent-banned accounts can still inspect/edit their own profile & retry loading,
    // but cannot send messages, interact with users, or join games.
    if (isSilentBanned(ws.meta.deviceId)) {
      const allowedSilent = new Set([
        'heartbeat', 'win_state', 'profile_update', 'update_profile', 'update_bio',
        'update_avatar', 'update_note', 'set_profile_note', 'history_page_req',
        'channel_history_req', 'dm_history_req', 'pins_req', 'chess_list_req'
      ]);
      if (!allowedSilent.has(msg.type)) {
        if (msg.type === 'chat' || msg.type === 'dm' || msg.type === 'create_channel' || msg.type === 'rename_channel' || msg.type === 'friend_req' || msg.type.startsWith('chess_') || msg.type.startsWith('wyr_')) {
          safeSend(ws, { type: 'social_notice', text: 'Kunne ikke laste eller sende akkurat nå. Prøv igjen senere.' });
        }
        return;
      }
    }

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

    if (msg.type === 'rename_channel') {
      const res = renameChannelEntity(msg.oldName || msg.channel, msg.newName, ws, ws.meta.role === 'admin');
      if (!res.ok) safeSend(ws, { type: 'social_notice', text: res.error });
      else safeSend(ws, { type: 'social_notice', text: `Endret kanalnavn til ${res.newName}!` });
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

    // --- v3.9.0: Would You Rather (Ville du heller?) Persistent Game Handlers ---
    if (msg.type === 'wyr_list_req') {
      safeSend(ws, {
        type: 'wyr_state',
        dilemmas: serializeWyrForUser(ws.meta.deviceId, ws.meta.role === 'admin'),
        focusId: ''
      });
      return;
    }

    if (msg.type === 'wyr_create') {
      const myId = ws.meta.deviceId;
      if (!myId) return;
      const optA = String(msg.optionA || '').replace(/[\r\n\t]+/g, ' ').trim().slice(0, 140);
      const optB = String(msg.optionB || '').replace(/[\r\n\t]+/g, ' ').trim().slice(0, 140);
      if (optA.length < 2 || optB.length < 2) {
        safeSend(ws, { type: 'social_notice', text: 'Skriv inn begge alternativene (minst 2 tegn hver).' });
        return;
      }
      const list = ensureWyrDilemmas();
      if (list.length >= 250) {
        safeSend(ws, { type: 'social_notice', text: 'Maks 250 dilemmaer lagret.' });
        return;
      }
      const id = 'wyr_' + crypto.randomBytes(5).toString('hex');
      const onlineMap = getOnlineByDevice();
      const rec = {
        id,
        optionA: optA,
        optionB: optB,
        author: getDisplayName(myId, onlineMap) || ws.meta.user || 'Bruker',
        authorId: myId,
        createdAt: Date.now(),
        votesA: [],
        votesB: [],
        answers: []
      };
      list.unshift(rec);
      saveState();
      broadcastWyrState('');
      safeSend(ws, {
        type: 'wyr_state',
        dilemmas: serializeWyrForUser(myId, ws.meta.role === 'admin'),
        focusId: id
      });
      safeSend(ws, { type: 'social_notice', text: 'Nytt dilemma lagt til!' });
      return;
    }

    if (msg.type === 'wyr_vote') {
      const myId = ws.meta.deviceId;
      if (!myId) return;
      const id = String(msg.id || '').trim();
      const choice = msg.choice === 'A' ? 'A' : (msg.choice === 'B' ? 'B' : '');
      if (!id || !choice) return;
      const list = ensureWyrDilemmas();
      const d = list.find((x) => x && x.id === id);
      if (!d) return;
      if (!Array.isArray(d.votesA)) d.votesA = [];
      if (!Array.isArray(d.votesB)) d.votesB = [];
      d.votesA = d.votesA.filter((u) => u !== myId);
      d.votesB = d.votesB.filter((u) => u !== myId);
      if (choice === 'A') d.votesA.push(myId);
      else d.votesB.push(myId);
      saveState();
      broadcastWyrState('');
      return;
    }

    if (msg.type === 'wyr_answer') {
      const myId = ws.meta.deviceId;
      if (!myId) return;
      const id = String(msg.id || '').trim();
      const text = String(msg.text || '').replace(/[\r\n\t]+/g, ' ').trim().slice(0, 260);
      if (!id || !text) return;
      const list = ensureWyrDilemmas();
      const d = list.find((x) => x && x.id === id);
      if (!d) return;
      if (!Array.isArray(d.answers)) d.answers = [];
      const vA = Array.isArray(d.votesA) ? d.votesA : [];
      const vB = Array.isArray(d.votesB) ? d.votesB : [];
      const choice = vA.includes(myId) ? 'A' : (vB.includes(myId) ? 'B' : '');
      const onlineMap = getOnlineByDevice();
      d.answers.push({
        id: 'wa_' + crypto.randomBytes(4).toString('hex'),
        deviceId: myId,
        user: getDisplayName(myId, onlineMap) || ws.meta.user || 'Bruker',
        color: (state.accounts[myId] && state.accounts[myId].color) || ws.meta.color || '#dbdee1',
        choice,
        text,
        time: formatShortTime()
      });
      if (d.answers.length > 80) d.answers.shift();
      saveState();
      broadcastWyrState('');
      return;
    }

    if (msg.type === 'wyr_delete') {
      const myId = ws.meta.deviceId;
      if (!myId) return;
      const id = String(msg.id || '').trim();
      const list = ensureWyrDilemmas();
      const idx = list.findIndex((x) => x && x.id === id);
      if (idx < 0) return;
      const d = list[idx];
      if (ws.meta.role !== 'admin' && d.authorId !== myId) {
        safeSend(ws, { type: 'social_notice', text: 'Du kan bare slette dine egne dilemmaer.' });
        return;
      }
      list.splice(idx, 1);
      saveState();
      broadcastWyrState('');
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
  state.silentBannedDevices = copyObj(src.silentBannedDevices, {});
  state.wyrDilemmas = Array.isArray(src.wyrDilemmas) ? JSON.parse(JSON.stringify(src.wyrDilemmas)) : [];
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


const DEFAULT_WYR_DILEMMAS = [
  { id: 'wyr_seed_1', optionA: 'Kunne fly så fort du vil', optionB: 'Kunne bli usynlig når du vil', author: 'Spillvert', authorId: 'seed', createdAt: 1700000001000, votesA: [], votesB: [], answers: [] },
  { id: 'wyr_seed_2', optionA: 'Alltid ha 100% batteri på mobilen og PC-en', optionB: 'Alltid ha 10 Gbps internett overalt i verden', author: 'Spillvert', authorId: 'seed', createdAt: 1700000002000, votesA: [], votesB: [], answers: [] },
  { id: 'wyr_seed_3', optionA: 'Spise kun pizza resten av livet', optionB: 'Spise kun taco resten av livet', author: 'Spillvert', authorId: 'seed', createdAt: 1700000003000, votesA: [], votesB: [], answers: [] },
  { id: 'wyr_seed_4', optionA: 'Reise 100 år frem i tid', optionB: 'Reise 100 år tilbake i tid', author: 'Spillvert', authorId: 'seed', createdAt: 1700000004000, votesA: [], votesB: [], answers: [] },
  { id: 'wyr_seed_5', optionA: 'Kunne snakke alle språk i verden flytende', optionB: 'Kunne snakke med alle dyr', author: 'Spillvert', authorId: 'seed', createdAt: 1700000005000, votesA: [], votesB: [], answers: [] },
  { id: 'wyr_seed_6', optionA: 'Aldri måtte sove igjen (alltid uthvilt)', optionB: 'Aldri måtte spise igjen (alltid mett og sunn)', author: 'Spillvert', authorId: 'seed', createdAt: 1700000006000, votesA: [], votesB: [], answers: [] },
  { id: 'wyr_seed_7', optionA: 'Vinne 5 millioner nå med en gang', optionB: 'Få 50% sjanse til å vinne 50 millioner', author: 'Spillvert', authorId: 'seed', createdAt: 1700000007000, votesA: [], votesB: [], answers: [] },
  { id: 'wyr_seed_8', optionA: 'Kunne pause tiden når du vil', optionB: 'Kunne spole tiden 10 minutter tilbake', author: 'Spillvert', authorId: 'seed', createdAt: 1700000008000, votesA: [], votesB: [], answers: [] }
];

function ensureWyrDilemmas() {
  if (!Array.isArray(state.wyrDilemmas)) state.wyrDilemmas = [];
  if (state.wyrDilemmas.length === 0) {
    state.wyrDilemmas = DEFAULT_WYR_DILEMMAS.map((d) => ({
      ...d,
      votesA: [],
      votesB: [],
      answers: []
    }));
  }
  return state.wyrDilemmas;
}

function serializeWyrForUser(myId, isAdmin) {
  const list = ensureWyrDilemmas();
  const onlineMap = getOnlineByDevice();
  return list.map((d) => {
    const vA = Array.isArray(d.votesA) ? d.votesA : [];
    const vB = Array.isArray(d.votesB) ? d.votesB : [];
    const myVote = myId ? (vA.includes(myId) ? 'A' : (vB.includes(myId) ? 'B' : '')) : '';
    const answers = (Array.isArray(d.answers) ? d.answers : []).slice(-60).map((a) => ({
      id: a.id,
      deviceId: a.deviceId || '',
      user: (a.deviceId && getDisplayName(a.deviceId, onlineMap)) || a.user || 'Bruker',
      color: (a.deviceId && state.accounts[a.deviceId] && state.accounts[a.deviceId].color) || a.color || '#dbdee1',
      choice: a.choice || '',
      text: a.text || '',
      time: a.time || ''
    }));
    return {
      id: d.id,
      optionA: d.optionA,
      optionB: d.optionB,
      author: (d.authorId && d.authorId !== 'seed' && getDisplayName(d.authorId, onlineMap)) || d.author || 'Bruker',
      authorId: d.authorId || '',
      canDelete: !!(isAdmin || (myId && d.authorId && d.authorId === myId)),
      createdAt: Number(d.createdAt) || 0,
      countA: vA.length,
      countB: vB.length,
      myVote,
      answers
    };
  });
}

function broadcastWyrState(focusId = '') {
  for (const c of wss.clients) {
    if (c.meta && c.meta.status === 'approved' && !isSilentBanned(c.meta.deviceId)) {
      safeSend(c, {
        type: 'wyr_state',
        dilemmas: serializeWyrForUser(c.meta.deviceId, c.meta.role === 'admin'),
        focusId: focusId || ''
      });
    }
  }
}

function renameChannelEntity(rawOldName, rawNewName, actorWs, isAdminAction) {
  const oldName = String(rawOldName || '').trim().toLowerCase();
  if (!oldName) return { ok: false, error: 'Ugyldig kanal.' };
  if (oldName === '#general-1' || oldName === '#general-2') {
    return { ok: false, error: 'Kan ikke endre navn på #general-1 eller #general-2.' };
  }
  const newName = sanitizeChannelSlug(rawNewName || '');
  if (!newName) {
    return { ok: false, error: 'Ugyldig kanalnavn (bruk 2–22 tegn: bokstaver, tall, - eller _).' };
  }
  if (newName === '#general-1' || newName === '#general-2') {
    return { ok: false, error: 'Dette kanalnavnet er reservert.' };
  }
  if (newName === oldName) {
    return { ok: false, error: 'Kanalen har allerede dette navnet.' };
  }

  const pub = getPublicChannels();
  const isPub = pub.includes(oldName);
  const customCh = state.customChannels && state.customChannels[oldName];

  if (!isPub && !customCh) {
    return { ok: false, error: 'Fant ikke kanalen.' };
  }
  if (pub.includes(newName) || (state.customChannels && state.customChannels[newName])) {
    return { ok: false, error: `Kanalen ${newName} finnes allerede.` };
  }

  if (isPub) {
    if (!isAdminAction) return { ok: false, error: 'Bare admin kan endre navn på offisielle kanaler.' };
    state.publicChannels = pub.map((c) => (c === oldName ? newName : c));
  } else {
    const myId = actorWs && actorWs.meta ? actorWs.meta.deviceId : '';
    if (!isAdminAction && customCh.ownerDeviceId !== myId) {
      return { ok: false, error: 'Bare kanaleieren kan endre navnet på denne kanalen.' };
    }
    delete state.customChannels[oldName];
    customCh.name = newName;
    state.customChannels[newName] = customCh;
  }

  const hist = channelHistory.get(oldName);
  if (hist) {
    for (const m of hist) {
      if (m && typeof m === 'object') m.channel = newName;
    }
    channelHistory.delete(oldName);
    channelHistory.set(newName, hist);
  }
  if (state.cooldowns && state.cooldowns.channels && state.cooldowns.channels[oldName] !== undefined) {
    state.cooldowns.channels[newName] = state.cooldowns.channels[oldName];
    delete state.cooldowns.channels[oldName];
  }
  if (state.pins && state.pins[oldName]) {
    state.pins[newName] = state.pins[oldName];
    delete state.pins[oldName];
  }
  for (const entry of ramMediaCache.values()) {
    if (entry && entry.scopes && entry.scopes.has('ch:' + oldName)) {
      entry.scopes.delete('ch:' + oldName);
      entry.scopes.add('ch:' + newName);
    }
  }
  for (const c of wss.clients) {
    if (c.meta && c.meta.channel === oldName) c.meta.channel = newName;
  }

  appendVaultRecord({
    type: 'channel_renamed',
    user: (actorWs && actorWs.meta && actorWs.meta.user) || '@' + ADMIN_HANDLE,
    text: `Endret kanalnavn: ${oldName} -> ${newName}`
  });

  saveState();
  broadcastToAllApproved({ type: 'channel_renamed', oldName, newName });
  broadcastSocialStates();
  broadcastCooldowns();
  broadcastAdminState();
  return { ok: true, oldName, newName };
}

function clearAllChatsAndDms(removeCustomChannels = false) {
  for (const [k, list] of channelHistory.entries()) archiveListToLegacy(list, 'channel', k, '@' + ADMIN_HANDLE, 'clear_all');
  for (const [rk, list] of dmHistory.entries()) archiveListToLegacy(list, 'dm', rk, '@' + ADMIN_HANDLE, 'clear_all');
  let removedChannels = 0;
  if (removeCustomChannels && state.customChannels && typeof state.customChannels === 'object') {
    const pubSet = new Set(getPublicChannels());
    for (const chName of Object.keys(state.customChannels)) {
      removedChannels++;
      if (state.cooldowns && state.cooldowns.channels && !pubSet.has(chName)) {
        delete state.cooldowns.channels[chName];
      }
    }
    state.customChannels = {};
    if (state.pins && typeof state.pins === 'object') state.pins = {};
    chessHubChat.length = 0;
  }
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
  broadcastToAllApproved({
    type: 'admin_notice',
    action: 'clear_all_chats_and_dms',
    clearCustomChannels: !!removeCustomChannels,
    chatClearEpoch: state.chatClearEpoch
  });
  if (removeCustomChannels) {
    broadcastSocialStates();
    broadcastCooldowns();
  }
  const vSlice = vault.slice(-VAULT_PAGE_SIZE);
  sendToAdmins({
    type: 'admin_vault_sync',
    records: vSlice,
    hasMore: vault.length > vSlice.length,
    oldestSeq: vSlice.length ? (Number(vSlice[0].seq) || 0) : 0
  });
  broadcastAdminState();
  return removedChannels;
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

  if (action === 'rename_channel') {
    const res = renameChannelEntity(cmd.oldName || cmd.channel, cmd.newName, adminWs, true);
    safeSend(adminWs, { type: 'social_notice', text: res.ok ? `Kanalen ble omdøpt til ${res.newName}!` : res.error });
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

  if (action === 'silent_ban_device') {
    const makeSilent = cmd.silentBanned !== false;
    if (targetDev) {
      const targetHandle = state.handles[targetDev] || (state.accounts[targetDev] && state.accounts[targetDev].handle) || '';
      if (targetHandle === ADMIN_HANDLE) {
        safeSend(adminWs, { type: 'social_notice', text: 'Kan ikke stille-utestenge admin-kontoen.' });
        return;
      }
      const known = state.knownDevices[targetDev] || {};
      if (makeSilent) {
        state.silentBannedDevices[targetDev] = {
          deviceId: targetDev,
          user: known.user || (state.accounts[targetDev] && state.accounts[targetDev].displayName) || 'Bruker',
          addedAt: formatIsoNow()
        };
      } else {
        delete state.silentBannedDevices[targetDev];
      }
      appendVaultRecord({
        type: 'admin_silent_ban',
        user: adminWs.meta.user,
        text: `${makeSilent ? 'Aktiverte' : 'Fjernet'} stille ban for ${known.user || targetHandle || targetDev}`
      });
      for (const sock of findTargetSockets()) {
        if (sock.meta.role === 'admin') continue;
        pushConfigToClient(sock);
        sendSocialState(sock);
        replayHistoryToClient(sock);
      }
      broadcastSocialStates();
      saveState();
      broadcastAdminState();
    }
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
    clearAllChatsAndDms(false);
    safeSend(adminWs, { type: 'social_notice', text: 'Tømte alle chatter for brukere (lagret trygt i Admin Slettet arkiv)!' });
    return;
  }

  if (action === 'clear_all_everything') {
    const removedCh = clearAllChatsAndDms(true);
    appendVaultRecord({
      type: 'admin_clear_all',
      user: adminWs.meta.user,
      text: `Kjørte Clear All: fjernet ${removedCh} brukerkanaler og tømte alle kanaler & DM-er (arkivert i Admin Slettet arkiv).`
    });
    safeSend(adminWs, { type: 'social_notice', text: `Clear All fullført! Fjernet ${removedCh} brukerlagde kanaler og tømte alle meldinger i kanaler og DM-er (lagret i Admin Slettet arkiv).` });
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
