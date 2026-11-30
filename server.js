const http = require('http');
const https = require('https');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const zlib = require('zlib');
const readline = require('readline');
const { WebSocketServer, WebSocket } = require('ws');

const PORT = process.env.PORT || 3000;
const SERVER_VERSION = '3.7.0';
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
const WEB_CLIENT_HTML_GZIP_B64 = 'H4sIAKm9DWsC/+y9a3cjyXUg+F2/IpstNYEuAMSbIFlFiaxXl1VVTRdZLXtb5VICmQCyCSDRmQk+VOIcn9nxPrweW5IlS/ba89rWzKxnxh7vY0bn7GPOmf4n+gPrn7D33nhkRGRkIvloebxnZXcRGRl5I+JGxI37jvvvPfr44clvHz12psl8tv+1+/jHmbmLyYONRbiBBb7rwZ+5n7jOaOpGsZ882Hh98qQ+2BDFC3fuP9g4C/zzZRglG84oXCT+AqqdB14yfeD5Z8HIr9NDzQkWQRK4s3o8cmf+g1ajaYBJpv7cr4/CWRgpkN5v+a1xu411Z8Hi1In82YONubsIxn4MLU4jf/xgY0sUND6LwwXWTYJk5u8/nLrJ/S32+2v34+QS/37NcXajMEycd/DLcer14aQ+d4PFrsPb2kvL48Dzh24Er9rDttdpKa9GbuRheafdbQ/UcmgTyjutTqejlgeL5YpeDDput6m8mIZnPrbQ6XW2OyPlhTtKgjMf3nSb3XZ3R74JI48+aLmtYcsXxfFqmL5q99uDtoSV+BfYsjf0fL+lFtaHUTCZ4rtxe9wZ97R381Xi4wh3ujtDt6u98oI5vBg0B92BbN8djWDCoLg36PfGbb1YDrK73WuPJLBJ5PsLQqLb67laqfyi5Q/8rifeebBAqdhzVWyxYvmN21KHf+5G2Mi4OYTJwsIrXAMfOu+cYXgBU/z9YDHZdRjuAIUXe87cjSa4IJp7ztL1PHoPv6/gM9wmNajsXfL1M/UZClvN5jdYi0N3dDqJwtUCsHfmRhW5wqrsPS1x8QrxycvHsObrY3cezC53nY1jfxL6zutnGzUnvowTf15fBTWn7i6XM7/OSmrOq3AYJiHUcBdxPfajYKyAgpHB6mn1lhesEJEznoXnu8408Dx/IVHRAKCADS+IlzMX2h7PfEAC/gszHfmwDENABnR7NV/sqQP2zqZ7Dm1vejw732MAtz50TsIlbBznwy2En7AHHWG9gejYPIDpzpSuQ6OcsCQJYTm2lhdOHM4CT1Sm17yuPjQqcmfBZFEPAI0xjA3WqB+xFxN3iaMR3UgXgNPqikLCzXmENRch/mW4hKHO/cWqPkwWfLCy4UW44FuF46vTF8DE0NMSPrTI9YIV9G6gl2fHmu79agHuiALlrUFOCqrZ9SNbH62iGD9ahkGKrVw0fraKk2B8WeeUXH9J+IunEVB03FkCecPIXXiE1+xytDXE5go7qHwPn6rd38G3VHDO8Txowl7OR4Az8xMAXo+X7ogmvt5sdGQTsIfqy2A24/OrttRqyK2mtbfdbBpLCcCZkyone2dnp3AHFM8iEe3qNVeLdWITwGUcsK2fdsRpNlrtuMZaZg9y9gRqdokMI3nN9J+dBlWJ/vfH47GB2Ea4SjwXRmEFgLRc+ZwfgQKHGj54VeAM5i4bxnI1i32nHQMrMkZuxGdNf+vUvxxHwIPEvMY7p/mNGhF0+BniMkhgGbagttPTy5qN7TYWMzIaJ26yitXlIddwsADuxa+XJT/bGeoDtMFptW+4ZpBXsezsjnW59sVytS6L0osqf/30Yk4IpzB82mZ+howqqCxYToJ7qu5pX3nI3Ak6S/tfkFh6MJAHU7qXv9IMSpXpXQPo2wKOSFivevNZiMTXVAtBvJMruz/02zs7+ZVhUaxtkA+hCMQ7x7ZnMl/AOi4/TsaMrQWTjnXc3R5tjznv0JgCDQcWx7aL0kO0ePv0Mtunh9unufZ8XbN5Si/+6+yyQhqes0esm/PKwN41No7yVSOehufq8auSrkxtJ06iMLuO9AOVzStjAtlYsFcIkFFVer2MwnEw84lfiMJZfDMOIANl5g79mcEStOmgzsd8dqZygNNZ/GlyuUTxFQBsvKlZ68X+DNY8X8235c3KM4E5q1w/U5ra8uQYkowuHMY4++rWM9nVsqhJSXKr286fsOyHu+NwtIqLMMtqkECX5QMkz8EPacS8wqH/fWPH+4Xs+A0Yjpsw6hKJZWkMEwqfzsKhO3MOFguoOPJBVkqcD5zXS+T3nEM3ilN5sT504aCI8k8AuYp3cBUPbKu4k8OQS9pbHidEtepDPzn3meAs5ESTJcuKo9Fk6FaaNYf/f6Pdq0o8pgPNkF2F3iq1gHMNDWy/3+53Wr2dlCn2hn5PstXKt3i4m992vXa73VX5cW/b28l+u2JzZHzdGnW89ij9ejQYb3ujzNekyQoX1yfpWeaLraNDVL8AGKBOfMWch9EpzZF6sBiNqWoGAJZRh8BOEgxr5M9cVL6lTR4zTSBvjusFdRLS7msaDVHabhayFxyUQbO5iuWaOo0clU2u9sdxvg9kyEN0dZTNzXpUx+56Ubgs2IMSYePgwudKumAR+wknFvqY+U6g/2v0elWjC+1ebhcyu2M4C0ene3rleARHwkxdAGLMdfjCXSWhos7DjUuHH6MdNki7u0AxhqdBwp9pwsVk98t/VE+mq/kws3d00VUcLlzTQIDZNNZREW/OwU3ouoWG6egARDh9GyFdq9kwVSbN9AM6zUgYHIcREMbVculHIzf217O/VyYWdsdBFCf10TSYofzAe18HSgOrR04IbL5AOeDvit9Kl70xZf0MYwXsk7NjQ2T7BhJ3kSImVTvyMZfRvbDVtXDPaNXcYGURgZbjS/W/3zDQgOup1ZI0kZTq8oDsmFxULn6t4hlhZelG0K0ycpTG3Oas5p6YBvqaRr8LK3uc3KmWTOC9HOdUKFUp0BrMWJQHjr0thpcj9GALWFGlq8rx1twrazeQ0IRIlj2AqUNpsT+bBcs4iPesYnAKEPhtQ8Jr5Ul4XjCv7t1Ny6tFBCQJjihv4ueSGqELUZcoKT2zNLak7hgJ9fY6PSAXrfzYBzb7Jvowq9pLBdgIScBYr+jSPxqPLV+93/e229sjQZki/3NSuhTR74xSpkDMHWhirkGGJPG+NgEcKKjGLnPWPGeTyGpo7DZWK5NTLBuwYLfeyRLG/jBlzvX2D30cAGOhHrOlj0nBGA9Mibs9KNRF2DdGZlP9XcrFAicNPGyXJdTAxgcFh4JiFc987Pmj3M2oa2PNTwoaVG3qkmvw58vksj4FzJbVqbEVo7FGxHYPJKML0tULN1igk0kCFWEcTMhCW68ws/FNVUAQ4OObCUbaPjXEGikHSlM5tkO8qJ+xZ3et9uzuWgVBjtJINTwPbkylBOG7kp0ndxhj9voWCrS9hgLlkxVqxvPjkUnnirWutyVpikIZOxGGMy88X9yNISEjxra7zZrT2h7U4LxErU6rn6uetdbv9jJMgdfp+2VFhixf0C2ycCgGwiKrm4azMoYA2gc3Vu+wHXWNIyR7tm/jqDtW5d91zS660LdWaLyJqFZgz2G00h+FETdWp0i467NLXdlXfAauYSvC02MZBcBHXV7Xxq98ulZQzTZKJ2DhkWpvkXmZXetkpROSzr/iM9XeIHdSu8bRyj+0aGgL3R7kh/E8VYcoxs4MIRGHWLhYrFWwaxx6h+mJiw+y9/vD9rDtZ+gaapQNdVOzjNL+7tTzV8aoc7XtjB154vseZ0LG+NPChGRUi8YAkRynmt9rsiTUd9W8hr0oVEemOsycqjlKSObwatLZbrpU5vGkHiGuCjgj6/gM84hOsdda4vMpqaLzYl2z7jPT6NLqiX2mf0WP6fmlOvtwyl73z2CJxUKBrMIA+Wk5u6wnYX1u0wBYz/3mQBdbUb/EHMJUZpDtdxVxvKIqdIpejGduPAWefDKd4QkGw1B8nqDSE3zvgEgXOz7qXU2nJ1mFDYE8nDLjGAzQI6pVc9rdNvEvbY5QRzhK5WnnqFa6mCSyjQXlDgEBwAny+UeVbj1dPsIg0rwxI9y5nl/pXdjXFRUnCouuh0xsk3Fq+I9mD+kIhjB1LhPSiL4OUwqtbhL+ldwhil2lp60YwH+OcjyjUs3yY2ucVXIF+zxTer9Q4P81SPImWu5GK6sABEF7tpYTyHISTNYOPwvqy3DJvs63uFkO70kUeNCzOZQnFFQBZ0uMVHvpu0kF9nIHsFz9ajeEhfjLlUFbMhWY3QspMLc7TdNhXT9j9c1EhqtO29xNfdO4OEiVNBpeM5wAYm5PrTiahsHIN7xFuhlvkW5pe8Z2KXuG6cP8a90R6sjLbQnFwkcBPpWWOHMpwODMTUxzeSdDJjp5PtE9YVq6lf1T099ZhWm7n01Ga5/R/UmtsrREUuEqRpso81CSy0ESCBZDskZfjPzF56sw8W/pUGwltO2U1V7jSZ7hanq9mvgPeBqpzChkaoRgaJ3hYhuqobTvqYQjY3+0ezrk6ZKu7WZ5E6OfMpH57KrJYrUGJY4adYmU88U0PmpEig0gT31rsQ2kHB3F8F1D94P0z2YNVqNqFG0iNoE7SSgTNf2kGeiUfiLGVOTMILb2sAeT0SpY6076Dyz37TWqvswHfVOl21I9LfK2QrGPgOeP3dUs0UhKEsxvYsnBT30vYE7Zpk1yzZrAmEqgRglM90hdFMxkXBjvRgRMRpM1uj3LXlxGfj3djeeAKVjKvguEl/7UsURHAbbrKs7l267bRp4qo2CDGfYj7IPktwAFGP+XXcuShGp0vivXm/ySNIQ2dYHFqfQrcgMuorIDW1DbNR2AhY2Wy3FMOWD1AVB3stQ5ahhMnagI3l1EzvRsUlipYKtbOfPqXnyFEZ43Dr4xEHUNlW36EToK+WUOH/RSLXantkgsuAGDuTvxRQyfOtkDjTxTNT7XyikO3at0u7AkWfxVNSsfdNp5yqN0JQvkfT8M57CnDN6R+Q6W8C1g+jTyN0/dEcwh3Wq1Ku7DZX1DbyCHZWNZmf61W8BGpWPnfg0W9pReq/4MZZ0XTEpjIezubKa2gpVNi3OxNdHkyIVT5aUgWaqXl+BP8i3a7/u9UXN7aLFkF5yEGAd9ucQ4qw+ch9y2hlxasBQmbmCd6qzgXcZ03O5aaRmu/1TGuGuP0FvLB1mLPPMGJzxkYns1m+IaljEDpzS/yz/ywiS+QeMds3GCA7gzQkgyEST9deJsFm/Zc97srUK9FDUv69khhVUAL6XEuJLOFzZxHU5yczbkQHYXyZS51VbaVVWBDBwTNY7SSLy39uNOzsedfpxRO2tdFqrnGtCONPZWUSrQT1Rm/Xalib4CaQQu8I1cEd0p+KhO+i49mjdj9l6ECal6rEGRWeFD7PFXKE7BFj9IEnc0paiWYRrMwoQtKKg5DZdq1NPQgTV2t+IoAaJt5f1IBprN7RpuI3IEpCzThlEUtiI/y/iP/hqdQmw9KU03+DiF6Yzvcxa9JjY5e7LotZ1w+JkPbNc4QN0TdnjPmG6tEdN98O/eQZAt7mck0qShLySi1F04pIVKWltffY2xuEXejRJniliGZixfN0OJu/21PKNFbXt3UXvtdU6MNjWTTc94RwpQA33lowaIdV8n5Ha/QiE3x0hVxOw2lRw49sQ42SBX0ynwSht82XhT7ZtdmLiRP4WjhlBdqJE5Q8U7W9gZWT2jpTY+AWo3gm6x6H7N2s9zJhm9BgGuP+wPDYFO4S0I8hFlxmg1WgXZM5SKWgoN3WLD/o9pylqDWq9X64t4MJlgI/vFtrDwKN9UWeoNOXgYeO7RWsDfmb7hhOm+cFHVyZuN2NtpFmYM67T7e5Y1LCdCYpxl37L7wWQHWHTophU1r3+2ctLUTWXyYMBC6HrdcTYYIGdtmCtD6YuqmMzqb2EPBC78XazmfhSMgG9zh6sZnNZQEGuGkW5XDY/T4rizxEfZOO32ndB/7me2Ppijdyfk/kod5vUc2ORXsEbc4Yw0uwrP3IPFJjoBTC9K2+G57wnUYsglcQqwuspEf+q+GzwA1K7bsCub2ga9RznXc+OpX0armbIbaShp89bGQX5wN0tFH+SdX3m+G1cmltc4pJ2EbpzI4Hj8XeAOIGwqg67hPZNyITc1+WvTsG7sUtnU4ozhmh24PuhDakcNHwDSiAxSHwDp9tXNc6qxC4kD6RNhd61B8578kp7XuejIFdnqNpWof5hBMeOqRJov78pAidBzZ0KynOPDVxamLZG43TadKXZutb3ShaG6OOqDKTji3geG45BXqznvrxaoEDmUSFDjyYWikmAXhZOVU7QWKlm7ufGwina128+yp+rZpK1qZEFQFZ6ZkH5Vx5oz7RQLs2Y6P9P6qqjmCd7SCk7LjqNqbw1ojEnKWvfUFkQMqBnQb1HAlglK0ZW+XL/ddHrGuCz5esQr5qYhH/GtIuNm5vS/nCQ+O1piuJw4Z5uEk10C2SykwWIKHFliLLe1aISJ1dUjyscpZjVl94BY0shnfYdDMQlG7mzN7PHMQCbo64hnRHVmAZ6oFjc0SwYJc7HTDigZAp3akZXGU+/qu9blr4uczYo2hUvOej5ntYVsVLkxQZmOE7KAXVUjg1TjDSMnFt8Qpo0ah8xmf7cJ3EqY0NqapisnhKGk70PPuie16AUxUhkkoq1t6WuOruY9lKe7ZMC1uaPLKs0dzYzrN3dcGcHnj07rLHWfLYgvq4nUDFdNy6mQLnsVeCM8zUt6qFXzo0hNGDgejAbS6kxe7+kauHsGaDAwGaBW7244oHbXarJWTTVidEVCv8RAMJ9wOiai/buYlFklbDttTNpsW9+SyTzrNGBxOAerZOocjyjqqvJwGoUgwx+5cYzGWueFu3AxPGoUzpduEoCIWeVcKZDJKcadULDWLWZEEeZscwQ9BzIzwb+A2cooiEYz33ETDB2okfZl3O2RFur91qC10/Kcfk/4E9x21go9lK8MJBRNHFVTnAtUL4i26QWha5eUvPMWDVOn1xl0u3ZallWQoH8+rcVcZhTLnV7Pxowq6cxoOLNwEvLhWEzsVjqnRrWkMKatrPdejiJ9UFIez0ntnG17aXEc7JQzhpsuYhrwxB3G5q4gj/Mir/3WOML/bO682ZRS46wf7ZojzZyNvqXT+RG6N8/Jo7OwzeuwH53G9TVs2nhkvpwctsGm6BCqvhQQqQHe3TjCT+R8UQAG/swTwlGu19I1wsNLLdWMW/WanF3ZbF9d+0BUS1GhCKUt3WuLTu93+p2dHGq3k2XcWjeSmKxju4akQZ9aEmfoDrriUo0cR1MCQrxQGe8BaS9x0A+5Xy5PgV49m6VgZ7Qzvo5o2ioIztfGVJjjj52nq+E8yF1PxgR310xwIZkeh2EiY640YcT0yVJklALXjPfbfqcproP5Sl22TNd29ZIWNW2Rk5Go9EMQ79q5TYjg+wPfbdlMI+3CWCbluhV7WoTUazvTX2khkW79g1FXOqcCX/sI049HHnPVc54+e+IMV0D5FjXniAfZfeDglUH06iFwZULROgnGNkuT1dTcynM1znc0fr8z7Pjdgd2GKG8dukaO4HbO8Tgoka/xOrYpjheG+Jp8LkpGJ4nidX2LEbYeC1lWrBDH27YZTZzy8Vm+e+TORhW608apE9dZrepODlR3W687hbot5GSqN2HZR51x112jXDZUxN1cFXEmu+rO4GY5Yq8M5BeJM7yalcs1MgN016Rp07mDYWvUbq7LPqHS2IIFyztozSxVyN6+33bbo07nWqztdkHwwWBNTN71OFtlaKX2XzZ1CUKIfTcaTbmbrs1nvKlGLt2E6d3Wzh/7FPFe/NrYRxSW29fJJthaI5TYuUdzaNfgHvHT0TRYrttWmcu+6heW/CRy93TzJ8Nx0twhHPnJVMRSpK/EMur2uzu9vskg6H23ZzCRmdKWF3vrP7DnMWGt79nDe8oAjQDauhwWEoQhDOcJIpmDvKdzSF7P2/Hb6+KSNN//netkZy5OK5wb8lqwL3HwZXwFr3O2c9Co+rCRZD1pe5nUOwOZ2DubLGStqoUnSGjXsOG5e4FnamscifOcvsI20WqDB3NLz2hgeFenXHviRsnd7yrsTsks5QXVb7WlcmGW3lFJIMN089ILZYi/tJy0BuvYbXs0uH56kH44/3hodjriqsmi0xcHku6OUiSdxk5K+zIeVc112EhD4DOu5znKpPRcSjDdvpRxCvPy9A0++jqZXXNDYUrGUqf6C1PR0dqGrTqAiuRStj2o5sd4W131dJNcmXwbt01CYXVKyubzabO8TbrrkSg1bSV5K1Kb5JrwTMZCUgHkVVILGmP3zLwQz6wj178tH4jNIKnP2k6vagHKG5YHB7vINc8Cqmbb6ldV8ZGS1/IFTpSckX0YibPl1Ft7hTaL1Fgy0NRL5fPOd+wrrdHT5gw1GXXKgvsum1Lu5my34maXf76nbS+ve2VWnruPEEvG6Y3LOfdPrZP4ilRq1kTqNhWYBXWlVGwWnJl7qGyKvGwcnxkSX2yuyTnQLOdWt7Pdba4574zY645hdbxSRllgkVgDxcjw1CsK1FZb1JLr5x1JmUzuLPuMNeNNs1gtpiXZX5ufY90JZOrO1fu38x2DKWf+eY5PiybormFVyrmw6IEP3G9OczzhnZl27VnrC9wOc70MOUgu3+fUw9iSue8FrlNRltc2OopVOWqU25YL0hRn7mvK0RNy7ia9gTpdW01RwNaWfBQMz3Yz/cbmxPtblXqrKd0P9JNedyhWDnVd2zegmWln8gaKVaaPtDEPhxg3Hy4pZa69T02ZwjHn3sSacRunrnJ13gvmyzBKXMHOX/cewB0pnhhJwy1hklrAR+ZSblFFUxLLpJHMH5Vmjv3m7TOHPkk/5PpU/GA6jeauc8Cyl1HKCmESEBnNLHGWV8p75pCjcuw6t14YJMoNYLY4HRbkMaTESHXijsRS7KqBPuzJBuAaQfB5PGw2VVCuqy4T9s04ohzUKcO6C/SZs6lbgdjsU8Yy5zVmmTpiK9h5BB/zuabeePicNQgWKCBKmQDsQdy3u7x+Zw2rJ8dT59v11ndAZVQ2+oUKxaa+bsFh21+fEFhJs5YZ2DVy5KTfumciTYXtQkDrzTjqx5ZMkXqWyJLZDa+3Ge0Wg6yvfiZsLbsJC71hssO9mz2qQfXCJJ/pE2S93mK4ZNS73jLjL1paxGOrCPH5GeUFj9VW5A65h41eWxPl6JdSpJVt1wDdzRUc1wj8N4S2dqaX9suBiiXBr7xT67MX64a8clmLO1pWh05eVoe72agmQdTwu225+jS72u4mWbFyNLZ2nSer2Uy47urHJB2Nx36Cl8bHTqUN1Bt4oV1+WjofOIfR6hSaE/ej8ppmcJrJd6eazfK3+rA5TTVebTVW1mi2yFgtK8dTX6adKyBjBoxcW7mEuzDPAib4rolAu84VsKltSKTd4F68zesGpXQL1pw6IPUy0mL2D4XqAkdCiwtKs+fP1+jUcu6RsvY0kxaETWPmcseSVGRNx7JeZjnGuGzgljV5TAnN87qUBjfIU2si8G7SoZtQ7+Cyyizc2F8qxuSWudHQx8rrdo0QQeXqX7OP8vqXNElDf9QfF1fPT+5rccNUw1ncgWdC5geHqlssc7ExuQN1iaemRZB3mZmlKT10ZLvdzGJnNAtj367u5BSdJdwjehIpxp9Sazcl6h0L+WFtp9v6unnccnw5OsUpPSxKtnG33R3tmZewtwdtf8+q7CuXysm24ctcHNEeVNeJSD3Y7qq1RJRpD4Z1qQD/1lUuvGjM7DK9Yb/Z9w1NQE6OthblaMtrVVKNojD57KcXBvvazUYna/nkduxgToe2c6+5Jkb5/Z3uztDt5rssWReYC6Qqa3rPprYVamrbYdqBw7Q4mFcOcEmpWK3JybQ6Kd2238Ou1rVdM9hu27mE8irkfpYiUWPZG4A76wxWBuR2GqcsdJjLyD8L/PO8u2iFIJjry7mzV+JGjFbfEivZ1mKPMxym2UHtJi+bziKNW9TN8ttK+D6K0MhFsn8purWuhQKZrSZhnopEsUZfg2Xp5k6A5KMLG+to4ty2pnfZztWDisnr2QR8XdVXZ7Hsd6Ol4TuiX0JtmpWdbd5667U2FrTeme7GhB278+XMtwVQtJWkWmpRjpUXTpVtYdEqs7+rWfIWM4nHuoWZf32OU6iaLK3IjNYXiTULQ+ky/clY1Np3JUSVJ3utdpaiWjO6K2KFdcVn4vPNhprWhnZnbpyw5LFZQ6DQrg6DkDnMrtPL0lF+vTtIFW1du5n2EZtkl+BkxEi6pUa/syajFM5THBUdFfkpmcw8cZnNMLBJjLcnVPkMZdfCUHZNHjJlITVslpMpC/3nLM5FzW41M3VF4SJFmuUml2JEXMc3nHs4hVX1ZOvrzngdtpHUyPumGXnfbttTilh4Q+1aRlP4aHW3y5ClAaOqJS7L6vWqJW8NQ1fYPS2Aw47yolu10sq4Fm2Bxes0MrqmRLv2tFl2c2S1zAVXTpZY2DiWXLmIDpL8G7JUmmhLrqoSqVY/X4eoU4vrBEDY2VUdvam+KiNN2cMd9DFdI9hB0UsgbUkTL3ezlPeaoynEm7lGVDmLJzu1OKS0VYcUU6mcq3W9MuovVCM+473MT+G43DOcdwxlMd89xRfNCw1yNkTEfkRYekpa4JpVAZfnumEqZnUfjNzU3fkKMT0dR5otzfKdorNihJ0xI5p7iM3v41uYyp2yGGEvMdMJ8Fs+rI/laul84KBPjEzFx2rW2bvc+EQjwWxfT4x4nWBBdgysS2mayZLYaeYS/+xRVSbaop/JvbmjJExWsVIY363VtOkO8hxMCpjjklaEgVCiaB1RzqbSDGU2ZkdmES6p4s90QYbWqoVl9ecZaFar8w1yy2cBWw3F5W5oYY5Z6u3KYi2kt0GtzyBruvuPdkbeeGjdIF1L2HZhvtFMrxrl73vOdGw89na2vcwlzgL8NW6S3rnVTdJp8hGd6L1eRGji84KzABOVcw8oKqyLwnc3sEZl/UwNh5Q20LTOXhmrokXq7QrTYf6dm/oYdneHPlAMv5Z94Y7T3A9SLtrcVETMfCuTGIWiT97u5XRBvULGCkTTAmlKXxtN4ZFZFndnc4pfBaOp8xwzPBwxdU0Mp9kzMqI4n0DPQmfLeQiCYTh3DlZeEDpHMM1yLbAggaxuNHOxm5r3tJubIz1X/6JzcWzRdq9x2Z3OvbIVl3NtknIZl76MmVxPwXvZVBSac4mpXM9gKUc4aHbancGe5ZsS18Nq9WO86+dajjqm0nl5YYNrO4u7xVrLZtMdjEeZBnJu+qIrHC0Nc1/gMlEo2fiTTk/Rf4joROCH9uQDfTCauXO84WlPrVMPo4D2fJqFNMdTVUeUfkvMQBNW2JNFm2pbtBltkk03QB24TED8HPqeapH99e5DIE7NZrOZGzyfb8WQfWcuJRb/2TJ5J9dxKXor6sWgYpXm7Gv96yWjgIaE5sZLnE/6EEVzoJs7KRKbFlduFenNZjNthlaP8G63qDev166SRqdAL5jbqZzlrnXzLkwHFqsrtIFV1kX+cHd+MuGwqA36ZTEMV+o9TAKJ/+oOfz1Nj9tt5rkB2G8EZsLTjiVDXOb6gNsrYi1uAH17HIjkKc/oHC9BEUSyVvOGTUvGDcvuzq4de4yx4mTIOYtHbnRqYy9GdZcKS3S9eVtitvaGzPZ1/ehUbzQ+Em4ovbFZQhAJAY7JcDmJY65FIXPzQFzHXVdx/de66c3yrn+WDEgO5bXmmb5GeIs2Z6UuZC0IcbG7RKaDvBsPOQFvlESz66wVxaomQCzTO1uuF4JQ6gYcexaP7H1+hd6Ltwk5sli+i90cczT3KrrWpjTRI0W0T21OSUy9r0azi08o7YfFny/Vu5U9LzKnukIxBk0LFUrDH61ndkY7bhihTDEzSyEKHA1FH8apRkfnFQSp+8ZeibQyRk/U6Sc4qA8YxCQRuFGWGgdW8tla5y9U4qaqfHq6hoxgG19BSAPzLpFrq59HLL+63ZqRGdfj4S6DGrpMoRWMA99jmo36MYUzEPPxgmw5h+GFU3lx1HHuOS+OulXAHaygj6gPj8LzxSwEsUFwJmT9UUKzbYx6CWZrTS4zlvrguuxLvqAl+h0n7qQg045OF/QudVu91uBOYl+yPWqwuVd7p6f3Wc9x6UkylEtu1VEwepBmjG91ep4/wfTwHhC6PksV3+63dzp9NXNBnpZejAHwMbJcP6rfR7f2rr1y16K19eQ4Zn1M+mhVgN9mzuy3oeUHsGcQhHcXYOt4IaWBtfUo6PRy3D366dHKIArqnszukjtWNi8/qW7HLpvIUcU0rR1NIGvqYmSu3L5urRL1TDlzm1xNdGugmEfptzTu9XSvF+1WyY5NhN4umS1j0K7uFSWBEv8pGaDM2zOvI07cWiRXcjfl5W3qibxNpjO+bYuIDEzmVNWyRdKTIpOJKVOzRK6+bDo+AUXmcLimucdybWphNHyu62e70+0MDQMGHenPMBMD+Rk6bISooufJnJ1K7AJD7i4unRhjWihrg+MCPxgC7aDUzmP3LIyg5yJake7oxWpF/oX2/D1ZAnFlgWhkWCu3eKygrIm6ituzpu1S8NnedQ4Wo2kY+V7NeRku6o+C+RyJtciEgMmxVwklxNaSXzRGs2B0ireL8h6g7U0vVG2m8gXqYE3pRQ5Vh5GmE8vPA244ILPO5gQnpf57reaezUEj150vmw967yYRAVaHjXYe+7Y23zNX/Q2qNX5Ncktek6zRzGanatx7iUYOMsWidoriIDNu4oRJ7rWRm/lJuQuYffBsgcu3w2ifepORclG0rMkP6iic23ZFNkAI8Z6K1wOZvyYJ4Z9yd2kKFqIqfH4yQ9bjKdJ7k3Ki6YzoCitAZstTs9ZI15+1ERQ2gDJFRZmwiLKpx+pd622OTVsMiOiGzroMtBj6QXudpqlvD7q4K3a1k39577oIi2tEU0hU3H0wBQNdKhtGR02G0VGlTM3M0SpKxJlev9zIhsPolE5cUyKXWTcPMdD7Rsh8C94VJNqwfZoXeEWhc76VzFJSwFLu0aiovMHtjUXbweJdtXPtiLesY3Keybw0Q7adc4GiMgLPR9dGT5jdrh1b2zXNtTnuepoXy3a+F4s1fhqOsj5FvBaICkq1Xk+PseZXBmbnze68VjKAkEhnJxu7xkCvi0oX69V6aoA8q14F9XeRb8HiwpF3xkmbXdYasN5fo9uzaE+XEeNn87eAdE5lCxuY/vOpH/nZ1OHttmnlbHVyozFyhtfg+WMt6PKCucwBgQpG2DcJbJaRfWIXYeILr4d1t6PqyUgLdqAtjrSbtyypB9brPZt5y54NMQ+YTYUhLvPNxnTIM+UGoQrtTq/jWdUM+q0bO4UXGtu2usWFyHJvsmZtyoRA5R4NgKNrREDYvt6FdTLyp+HMU9NSlJqh3Mt4U3k9czxoIZpt43pQksJfuNEpCCYL5wPnGAS5mR9Jb3hMrez51rO7ILTJHnGZddfFb1J1npjaVVCfh4uQNkzNOX7yAh7qr/wJ2mdqzgt/MQtrjqyhrQCQJZSoSSXM7oqPBijR3Qymn3/tjXSOZXFMOTd43NWQjfNN5Kuw02WBhphNcxEqOLyiqK2utlcV3+uMViDrzLsmyYWS0MLS70bkn/kg/HnWBC26wLxTbGTSeoavstvjKEzDQ5bwu7SvbKeZZRPWurTkRoLk3Fh9Jbv1uencuSalRYk0DYpbAjURLpOydqfi9Eyl7tDaWXM6mDuunskgXTDSzBq1621uJMIaZ73i4WG9ZkjD7zUunhCfNM7gWPHWfbLWRNPqa4BTP4N8tz0RYNvcUzIsl7CHiVAla/ZsqyOAklBZGzvN6rr0FS2bwUgHM/cTtyyYclExuaFwrFGWR/96rguWu0S/dn+LGNV9+IGcKPxFJRX88YIzZzRz4/jBhrtcbuxDy/exBt71zYoBDkwyvYF3XOseeA82hskCzpzVhqgosnNvOGSWe7DxbXfh4vnxgTuHQcHkLXyA86uf//v7WwwMh6n0YQiTytybeYOW1xv7eGvj/S0ol3UotgI7BbviKJjNZKfQMrKkAt6pp5/5wFLBVKG/d/xZuNjYBxK+3WgCigAI71IKXB0xY6E1+KyIBS/Bzl6gFmExSVEwC05PYfoi58tfOKchqsOTYOYs4WlxmSQb+gB0mF4I79VeqeNkdU4wxfb+txFuhIAbjYY+DA3PykiYDKyNREn9ben+KaxA4C6WUBXvgw8nDvDK4WSCgxW9+9t/+pMfQxeTKFxMjFZYR7+FyxDfWrunzDNbc2xbRIiEdDqUWmb28RSbTI6GfgOoiwSzWW7sfxLECwwQXbhni937W1RFfsDisLHPor6jJDHH83rmLybJ9MFGu7vhKKz5gw0V7oYWOvpgIxyPrZ0CVuIh7t+N/SewWf1MdxirwSZaVuUv4TWQIswocubOVtDI++3HDx9utzb2n0Zf/nKxuL/FXufX73R3Bo8ONxzWiu/tH86+/MX6z3YOezuH/Y395zCf7vrqj7e7DzsPN/ZffflLb33tJ62H3eYTGMNqtr5y6+Dw4Q6APllFp0Fcoiv97cft9sb+x3hkfOaX+GCn9bjfgb6HcWaksIYJb/JZJ4nHeKKl5AGfNKL4iRvB97NLz3HPtoAObOzDtvmpvhUyQJ+HExDsTsJlAWCog5sS4f3ZXxpbS+wfRv39aB+ZV9pK2IC7WBySDWRD2X/CLIJpjgXxl9RHfsH2tUZz9G3MwQiZdCNngAeLxaMgngdxLPuAttN4DufFn/80dzT0Qx3Kaum5iZ8/GvY+Mx71s7sa0isfnclehufGiBzSgdO0/yPnuRvDNl8s4DTw48R3FrgRywyWgzwPo1OikhtKV4lssASzhzwzbrpuWLlMmasTVxdfq9+b3+mnslLxmK6CyzTDbojTGlFnCwgtJt6Xn8l8xyq1M2tzQ3X2I5EG3n76wpkPYj2r4lSQWtecMVLfGi8cBkDQa84wCKtK8zq+M2njtZpKZ7EOu0hiw/btxv43NZRYuAAtP7rJCBhMSlFHlQ1s7eVLd27DJVo3NvZZnmdbV1UQH9E5bwHCGAA6+M2+6gXmo76V8EAW2ajFwcxqWNpUaSLrPuwvEL1ms4BSvFY4D1ND3jlmhTVnxqgnzPyv/uxP/59f/lGGICu7ZIu2Ce1FeMJ0ItRR/HHkLlI8YIGVjaXLTxglti10fH2CA9jQPqAxbey/P/GB+rizestEmvr9Iz8e6Z9jgCWM7nd/Qu6u3iky504+jBDYm/B8obGIopAxifu/+qO/AUw5xyAOz0PPzwPFBnrAqaVkN6k0JaI6hZDEzuhU5qTCIk6QVVRKyp5+kqXrlpXGqr7yk+hSI9vLKACx6nJj/wh4LOjM5DN/kSXWuR0f+37KE9DDvqWmlKMS9JWNgqV1RLD8Yc3mjEYZN5uql2ESjPzsDC5YuSlf2Lsf+cvZ5aFCyqigrp4HltrUxcwXJKsa0205O6H2Q3cx8mfr+YHcbrtJ4o6mar9ZidlxtOSn9U8w5tH8ImGF7ix5sGEbM6v2DEmt8SUjv8XDPaCq+eN1nnzmR4uSo+ZeWEeYWkWVzdOEK9bFR8JzCGvilT9SUUZl9cgfmVhTz6q0kvWsorr7J27khMulk7gzf+jHp5/5niGvGqI8781JoBxQaUsY2bGx39xtNu0gSOEBuw2Dblp7+TtfP074jHyCzRRMyMHZMLpMzBkpA/TYV8QDnSP81T/5wsHXDkgHJSabw2CpEt3Id7U1LQVa5IiOgtFpKtMyHonpL9esyczOUQ5X6ipnmsixuYYdR+dnOGWJyZq7p7HTd14cwrF6Lx9ZvMWnwVg2R7cBUlsaItWWT/wFMHbo4MlbZG6esPygbG1jRyq3Wtzac3cCzCOIa8Cgz1HUdypbqJyrbog1JnTNTTJDImv/x79v6UE6J/N48gwf0v2JHp2sRNU7IBPGj++5H8fo8Yl6O0MDcXwa4QZ2Us4A9pVT+fDDsZ98+GHN+cEPuEXkBz+oOd9a+Mj5ihFk9RW8KEKHGCgBPMRLwPBo6o9OoV/RCtYOSEtufbYMJjAFvlbYWtYtpeSCyAYWJlNciRhZVdcbR7XuRu6EfcKpgTlpDqMIBYuFdHMoYymEB+foD79Yu0q0zSoupNvYx+KS1BhlrI/P/GjmpgwFllG0ABbuH88CIIpF+2iKXGu6lzRWFHlMRTwUvZDtU7rCI5amUXZAS96Yngb336vXjYtg0k3GSIhzz3nC3aljp17fTxuC6TCbUa7nY4plhWqJi2ITdxgbumUrf6/Ud1gQJl9a8ALKcHbcCOgVitW/cI6//OWpXfm5DrgBVfiOQx9/9e9+KMaOCYMq6UEFleHFw3C1AOIjTqPqnbSPKUdoTD9zngdzWsUzf3Hqq8BTFYEyF8eEDiaOcColjFRkozK83rjTGz8sFVea5t5GVglC/ubUgKGqTymc7IJO55QvNXLHZ8+gazCLpCqXqzAmwjZu+Kdxw5m6U7fmTCY1Z+QmNcAbnNbVQg2sgp+H02AZa90aUcm6o9z4gE/X58gV0spDtmv25b+M/LK8QS5AHB4C/fk/pJHeGt5kQkTvrwBjt4YV0qL80T92wtNbwzoPzxHYF3/twK9bQ4OlgNB++De4KG4NjdYUwvvxf83W160hzoAaAi35iy9QcsaHW0OMXTrNfv4vHPh1a2hjIAl8KePPQjWIbpThG+tpFHgafMwFrAhAVmqF2ck01Yl2PXmGgpEBWDL2rAvLfUEggVcDUlEnOumMI5eRj5rzNFhOL2tO8GS1WMDfZ/PJKuKnLBLC08R37qMf0z7G09zfop/OliibL7u8bPf+1pI3qtE7HEQ5areKZgapmybJMt7d2grG2LnGKNyCb7eQ2rEOivcUqtVIcEBQaY41JsE4n+gRkm30H70NBsSsfq2E5PKUjS4ju3C1CIpFGXmLmHQLK16mIThOs2IXnL/Aike+5PSLNeV2fgMN6qr6f/8RegklwN0rp4zzn/+jcxJdnp46v/r57wn98cxoW7EPqJzAURRSur9DdK3e2CegaeU8Ni0J3ThRDBb4tJ+pNQ89d5ZR6VOpotA3Rk6vxZCnnRQQUzFCK9OO2EPpS9If7ttWOr1+lpVVCpeg/PB5oIyT9XwWxEnWxiu/MBWH7KOs3tBELTKzLAkRu+jw+FYXHWq87krRR2ctLOathJkZ0bNGCzRhSmizwgItBRaZP5OdWWjqNVW3rlItOgcyCZs1FhveIlqkwZ34iH/NcVRue+e0YzbgjkaMiwbm4gtHGB+MBvLwEPtLU41cRGpgAplZNR8L7JY3ZlF1uH3VJDpQV1gCbB1Ts1gXT2Wat3qjpD4JRvAQP9rIgaVZh1dAzQxDyON4ZFi6NC8U414trnnNWKGoAMFb3uEtWnZw8GZjHzpwfwt+qXagsmovE8Mq0nDrH2EccEvuZNy/aZf5lSzMvyLBqqZRUb8ti2+HPGOb5SostBSw7VFgpMvcagXnRTBD+5QzhWMGlp/jrRwkUUB78RhyyYYZOKgRgkE3dPTk+ceoeUnzLIGIBlbNMLDYb5/KaLTXtZ2EpqnU2vjBWW7DeUZTnclJ8yI1DQ5xTcvMDCqYGOlvRxF0qlsg+sYy3zvhOF5gJc1pS9hLs61hAA2Hzq+S29j/1jAfvG0WCoy1yiwHoWxfcRiUo2XdYV7jvEPDHpxorT2NCVcidZRAHT1OR4bpXHvRsGulsusm9YKT43kRT5jblopTZcrSSSIitet85AfvOcez4JT2F28Z9luwwM0mt5gDJ9H/UIzf4k1o3gNlbsBpV/NMqzkv4V+fHBO44yRMFfBo3Xy0qTcsZZGVcm5Q7xGbPM3mr1/ccfeOb/aekFObsEtkaTp6vPGeiAfuP+XPJs5C4ijbypoT8xXsvXDOXOoMEUM0ATR47M+8YOLwJoDd+V8cWZqVsYu2Xak5Ul1ctduvbLRLQyPt4+tNZKvbNGby22GUoN8LSLvc9zTxT+PEqZy5s8kYxR3UTMcYyg+CENsrp/ANyE0evKyWmf01MwPjeIxa6Q0VD/ISKcXykzB/KXoF2xSqkfbj9+2zolG/IW/D1FNn7jOyEqpyxPbWxOAo9UVyKkdPjqp3tvePxktNbGP8Dnr+L5MHG5RPZOvDrF2w3LZ6vURvN2jCtG1Kz4m//ad/8n+i0otc3tAOrHhd5U3e2s0M03bmZ1vF1n72I2yNLOdOQSPrjsvx8qMAuEvLWd3OnNXKQdon3crT0MNUNQv07QOhagYSJ3UlTr78ZRT5s5gsOwFw5U6n/eXPOiB/XlQd9NGJT9F13md30WDKjfgUwHjkPd5qD778GfwDlZ0xAEJs4sV6sA4aN12QuHws/ADFD5mrdM2kHLtnGXYap0X6Pf74/+aKnKVVgrQe8gTumIhTWb5prcccevKOmGuvRXZo73IBdK3scMClVitbfz2hIYeTXCM0fBud89HRJJq7GNKg+emnXm6NWxMnaiiHIHGEcGQcr+a07W1zpTKVPBBRjUNsNfo2VtHSecpCJycijp/A80bucMxDCkoWIZxwAfr+Zsf6mPmLMkRaxqzTVqiG/OdHRDyF4R71RORHWaAoS+swwos5RimS6MFGvcXt5OwNt6jfyVnwcBVhl9ewDjh4ZOgNduHll784QxMXBtFw/JijGq0iDAatSwh3yCxpA3npn99iIJfATYitwulw30n8ySLD0ixAHMkZTE6X2jfr06F/GvnjhMKD8rBb0JlbYXadsmmK+jAN3YYRAA1HP3I+XpI7fZRunpzTXSPxUPe29N3KjyGRuJV0JunnbTixdWcmhnOchJOJcWZynP7UkWEju87BJzdll9AZdJzbyp/8grx50ZnIxxjRmE4ODLnNa3G9V7c8YPPNhzl6+26jfY1EdZp6ngvz7H1Wn8SLo5AZxdxZOOF0loKwhNc4q7+hmSrh2zz1mJpLTLVK2NQbaZqwjfyoNj33V9aJAd4bAQaZL02FWbrhoMqjMA83WSfONQF4SgInrZ8WR1moqikfLDmVcrggFYQRcGBN8GNXnGUDUewwLMYEdREE4XcMRX3BPIvEPhv7H8+duT8pGJgqzmfB2L3kLRgOE798/3CoBuvPw7QpGj3rvJwPSqa6yeV6c3Fj70GTeVP+BWz6ABY7MGxwRDiV09WC9OGeP6lmiZC6yhEV4lgp6DNTe1ichI2hIweHrrYqeN3mb4GOtOYcXrV1fVqzafXj9BM8UZXBcncnclBAxVe10WhgT0Vf1i4H04JqTxejm2DXUOdmo8msqjGzqj4PYdKcLeeVPwlico+ji7QfTqNwDpSa8yrOC3fhoukJWRmQaYcz37CsAp8zZYba1PMYingzGUsqvVPITuYd0PY0+On+tIXS5791WPw4PIkXy32y7qFiaQ5C9hhVFJx6IMZRjBJsIgrnsPSGswBjIxcYN4TuA1JKT03mdppJ3VK8HotObahGiN0wP5YGKdHt8k4W8LWYpAxYgOdOgPNk0d457hVq1AN89zgy4PhRpAcYpGLaDAejCWn0xZhK5n4yDWnBoocAW5QPNrbcZbCFtbboY6sJlQEJ/JlKdtRwa/qURYEfykk1Yq41Lj794EaSnLarHwWJtpiAGvifrwJgawzt+tojqtw4iT/fPxKs95pBMm6eDTKVSEwJZY1wZxmwlFzSwQYLMdi+ro9uD3LGri3ieDWcB8mGEhIdLI55mUUaYWSDvc/ZJppskK7SiG+Pmy7USG4vm9vazVYwwGTr94lJmiqneNidoqtbGI3dWXzqx9WiaRegbr+yO7/63T9uN0ledirD8BQOUbq9OHFnmMjceevUq/YF0DFOwhxGhdAyRfUr7VvH2gZzkKs7lRXqWOfwGM7h1Kk2yvF9ZVDPrWZ6DgmGeYoqjjEUMHLicO5M/VmcrMO/gMenwFONcvmzsAhGp5ZZ+ETYaOhoIstYwh0FaJrvmshA/zUSYyhO1gz9JvRGU3cYg0drIIwX99vpHVGdNI5x8mxxFnBW2oKf4v2dwRoDtrFPf0lPG59S2GwhwvhXHGUBPT2Ez9Y531lDhIC/CfTWb0B5gX2w0F3S7utU9+PlMkJ7HXET3Jg9K0GJM6sxDBMlvJd5HFGyGc5f4kZk7pl8AXDDpBHcWqQd+Xjpw8AoTfOlPtcsBOPpZ/4i5ONBFnHx5S+B5s6KXVA1rpkrxh0MEq2lLDFTqjkfOMwZzXmB7o06Uxx4t/T5BGT95V86L4BD54yd9PhMm6B2pdZexhaOQ7yuQpcNljkKOjlDZCaoP3tU94l1xqkgntoX2YH2lRNM5gRCW9YMpQOQ6lSzF9qcyXR29BCYSwQ4D4eUmNBb0XqiLCULqockEHV1C1oTq2QSABGcCBde0loj+Pf4dAlWXZ79I6biPNfO/uU54SBrP0gFiy7TfObaDJQ9PVrejaHACvohY81k5CB7PLobxs6q978mpVU7+9I/Fx1dMJ35LU+DQn3+NTsqcw4sDfUBBUIKhYFda9HPqk3sFDVHi86so6oFwE4uM5kDNNdo0Tcz8aCedzAvfc0zz/COxU6eu5HQFud5xFoAPaJs48f+bKwBY961mrX+eEb0FQjV0O77a4LW/V+FLpt5o5amzI/nfgQkY3TpfNu/dMQpwClxJRg7Yrk5QYykZBKiZ5ihuTj1L29PpYGEqAdNEswmgCT9wEm99fcZ90P874wHv6D/GlMf+eITCsXmUSzJRcKjWKpkG+bsk7rUBLGExocuCBPoMOyLrpDPaTYmAAb/BCjys8XS7lyC7dYaUKvWuJjPirSNullYIEdTuwGYIzxMqDVt/99/dXwAU/gJZvHap9wCakFWZ5bSfYDJ551R/iJTsd77NELSxMiv2R6sNy7topK+1pdfMYEtpKs5vqbMVZdywW7k0DY+oCIqnJcg0AgVsRMRWB/ZRA8b+/YMD9lvD5bL2aXNz+VE2T9rmN8C2nTsw6GcalDruM2c1wu8PkQQKLyyZ+F8/PL5bzvQs4NZcu81cxYH7jWMgDvzHB5XYYaxEJg7oFo/dJ5/+YuYnLqQVPEFQq49JrVS6VNaz0Kf0sg7mHxJswQj50fBOICdIglTw3lC/rsYpA/yuOAz3ZkXBSmHSUlzQT5O4O8p0D0ggSQ3xEyDEtC7mY+A7YSOoezXR+tYeznk7rFG+eE/epFQzGOKW0DK1I+sNgNjJXxlW4yt1xvvMvZ57kajBfiJWBHa6iu1zQQSZuh9RIw+b0MW0FciS5AofTafqAmB7rO7HdUadAUto650TfcsDGGDYJZenMfLmF224siL92zqhDRT+E777HxPudJip3k23dMzX0t7HfVFGWI8ioJlsv+1SqXqPNinhM2bcNA4mGVqlGzuoeAN3QBq/vD5s8cvT95+8vjV8bOPXzoPnE1Kjru5J2s8evzk4PXzk7ffOX77+tVzrHEeU2gqrG7KVPJ5Mms2wgXJCRSlavn4o5OTo7eHB8eP8XsZ3FoGwouD33r75Nnzx28Pf/vk8TF83nc+dFrNdpf/SWv+5utnD7/99vGLj3/jGdb7lFbBJoatb9bo7x/iXxaKzUr+1T9nf3/8P/K/f8b//in/++ebNQHlT75gZV9waD/+Cf/7J+zvz/8hf/8/8ed/x//+Xgrj57/PyziMX/x7/vyH/Pl/5TD+mpf/Df/7VwqMf8HL/jdel/fji3/Ny/nY/vQf8ed/y9//cQrj3/wzVvZvRF//O/73v+V1OV5+9H/wMf4uYe7n/4wwJ/H6f/HaHAM//p/Z35/8gmr/OXXoV38mcPwL/vevUwh/+N+zsj/kePmj/4a3+yNel+PlR7/L+8thffEXKYw/5eP9kRj3H/Bv/5J/8x9Yb/5AzvoX/4R/8QcplC/4jH/Bv/5XHEP/+D/xvz9lGPgp7/Bf8b//ewrih/+Blf2QT9oPf8n+/uw/sQ78Hlt9f8D+/DH787NN+PxNdr88/Ojg5cvHz9N1/I4Yu11nM036AxAwxx+UqQn+Np2rWs4XbesX7U3KP/5GIQpzf36chHDYPnDeXWHnxqsF84KNsfipn1ROMZnmbIZcA27pzSrPCp9E7AodBHMGb+haTgSGV0FP/ORZ4s8rp1W8PiZZgXB55rz34IGzWAHP9E142JVQ95wrTOkwmgI4XhcDGtO+fVP+/PT0jf4hTwev9/qY9fpM9FT9+oFztqd0X+t0LDqN3yq9srfCPNRhhOJSRZKF1cZyG4roU4kgoyG8fWILTfF9vH3iGNiLBARyvPP0EL0N4CB86MIJ7lSeofDge48OnbN2lX115Edzd+Evktkl62XsHDx/DrwTGVDwmvQKhQPEMiERXbe8RamWapiTyI+rzsHLR+pnlJ4qdpbQMmc3kR1NpiAzHz18jzX8IohjdOGKfLxugLeFQrUPI4NjET7wfOiaxy6JTKZkwwBmbTN22j3MfuS8OnjhRHhTzXA1HqOjQdM5xHXw6LCKVg9AEkEiTMLwgGH04ftGen48fvTs4O2jw7cvD17Q6YMnzluq/pb68/asox43VP345ONXj+UXDDdqpeOnRhWBDg3SyUGmVuJSDVgTDBmPhkcwcOBjHLYJ0s+DxZj4CrrG/gnhK8ZK/rnzwl1WqmnNsQvz41G9j9w4rYYLvkq7Wi7RcOkvXrB2K2KFBmOQ7LS+VMWG04v3ZHVkg8OxE8iV9gD28Cbe2ToGBsfblAD4l7C043AG2wKHKK7ezgwfusyfKhX+geRe5JaRVhM29sj/HD6VHWngACvalNcccc06/g/qA6OxWuI18UAVfQ+WzgOnorWTQveG8BI/ge6sZsmeUgHR8J43bLBLH2lvoz0vbiB354KgXDFXUrWqtSDagP9/AA01RsClJ/7HKbgMgBoQDNKF4HUqm/ALCHd1TwMZJxwOEYHKJt+Yzzw8bdSHd85qEXy+8olsAvrXAcJLl72DBMGkP4uBXF0PW9qWysHVPM7FlfZ5CUzN4zvClAkoHsEa/DY0iahKf98prnTKkkFWzmo6udZiSrt0ZW6feAWibxzLjSN2d7pTMjvOjyKQ5M0PFHLgaMe9+pr3RPQulzRdaZSO3tOJCPivYP5Fr+bIeRUY48C+9/V38pXzgx9QUKTfmF8+8s/gAGRlmy7IZ5tXu19/R8Cuvrdnnv9QLhuU4GqOWAQ1hz68edM/+Po7AQt/a92Af9z4cjFSuBHYpsQf0G3qAgN4lMOqUGn/e/QK23mPv1V/NzBhh6Dn4vok3IvQ62dIO/M7zGqz9zPZE0IRMlVGl1hD6RkjiqdwpFULoGxOdzede45a3QpTPT0U6u6eu0Gin4tiQfKNqA9efJxcMFJEtxIxdYiFYG/CNvTOMaHgpgSbXKhbO3tMNJarpJJuaNiau7mrGZZTTdaU62iXvUrfsA/kI+JoV8MYTdpmWoNJDqIGXXyLNaBAqTQP1Er4ZIJhNxiJGviENZppBZyfXW22lI/ZObPrPMKpX4TnlaqgFByXWQ5Zrv5ZGJ6uloQxjxbMMWyOgk3A9sAHH+QsNMARq1KVrI294kSs6yrDRWY9Yxsa5gvbtCzuMj2wfab2hwNgjzbiQfw54zyBwB4TS/7KnVcYJIV2iMWT4UGp+3p/VWzYuFvLJ9ZqOEKqppKjJR4ubBSVtVwjy0UfS/E23e8MpzGcboCGk/AUzX68duOA69ddQhEwvIe+G4FEgqjOfreX4VRjSW4IvZWDo2dMJXbP2SRvQtrlWwjOX6D++/WrZw/D+TJEyY2NuKad9MwxEY7vp49PlF0HLUbA2C6SADiNXWTY5n4dOj4JFlotPq70nK/quHgPutwIT3XuAl9gOb9dFhn/brOLSyBT2qlaloXreerkCR5BWyA6+8GPm5RYY0NuFLmXhyQRVqomqoeXiRSCXgeLZHCAtSvu0BwgVWwws1XV1gteRPVOwkM39vvdCj1l2Zav5Y7mCnbigqTTtJJ1ZTNlgY4fwf2IYVo/jPmWqDlLnU1a5u3wCWbDWsMd8M0SJKTHKUFQ0/0NH0mEwu89k9sAqvdeHknMUoybnd1QByBrTFcKAPUNj1Iga4XPG5384WJ2uamtdFVqXcsI0GFiO/nzea6qsa9s7LpNssKjFyukLDziLn3ibOA3zSJnV9svEvVU+50RrriWFVTYNZPiyFZL8oPGF1bYV9qTkDoyFa+yKLWLM5vqXJvUlC04ubTZo7HJVX6G9GcvQ1QEMeWWc/SQKbucSz9x6vvsFGGKM5vSjOvLoG33DMiwO5z5NdSwMdFAKMzeK8OgiOdgAUwAKWxJiK0amzJy54f9rn7KWZgIba+rG5Z9n92rSYgpJgAuk2cbLpyyk0Xl3ZWkPCjNMl6S90HFPuuNTR7CfQMLpp5hlmq8zWrmKGDwjXnLYaoUzXAULIGNdZ+E0Yt4wvZ75I90Qguy3aV1kFgzpaBYrUEBsTAz8qGhb7m0kg2gfCvHx9XUOri97OiwwlqJ8wVThlZIWkXX/QgoGUnAypjpMLARsvdkfXqCT8TfBqflWWF0jkYI1h7TRXrzTSBW8AeIwS7qfHc3qzDJEnQZSTZFuUJtjrENojafzk/fmDsA2BIJyFJdFyEDD08S+AQwvvCY+qhyQRTlgg2VxpIOXP98NPPdBbWWs7jUrYVt7T9wmlVs71N4QpsHQRC1MDkN7CLsznIVTyv0srpHBXEYJZWKW3OG1LvKy9V8CIyXCwT3cxIsAG5dFg+V4lR9czshnJbA9RSIpaV2Q3VYRmbX27JK7LoyCE+3+WlNmcwycrtQ9+xyNdEzjxQ/p1ffU+r4n+86HPMIXeJeE/9385fJWqF6zTaPD7G+fbPH193txKk3gphx7AwC3/0mo/5r3P/vFRCA3Fdoun2jtjO8pGaEBSf3w8Yc3nJC8CmnBDXn4o3g7dAnqsJPXCcca3jmBykxb4JcYrvEGkUNyT/a1oKAf2Xq7TLjYrOEnEeFgNM1qnGlWr0Vpfh7TSEUY04xsRAfqLMIR1xmHqUMnjn+cEDBYuWnvEmcGCTo+kSoiAyVI0SlSFFJYqSyz1flyBKmo3suV6ugTRmypLNcXwndMDV/77GKGrGTcoAgETY24zkMyfcYmcnq/IxdCeAFrHw4uDojsXJ+nVvt3To6qeBDymV8d4Tn8XXk9GvuY1NGV3mzNcd+YFj8qnt267R3gaL8wWxWMXdPtaxpzTwXpaFNE8lhyX76pqTtTal4ZXKWqyQcj5WV/SSI4uQ3QrTtv4hpR+sfYEZ/tJTDTMm22SkWsTbleZRucBQzEiAUlTlVmZOupiG1QxXeifvAtNJ6mzdWi+CCNS9/A0vL6lUVwLc+g4oPPxysqMcXbVpkagPLcAeOSQvySBwT0taIWJq+qyzbddeCVUmhqQg7+eyRWDi6qIRaCVVM+v+0wMEVxer5bs4yO+q50aoka48yX6Tx9nA+E/Zzz9ESK+wO11WZ7fRf4Ol394zm7c4nPJFwiA9XERDLyrNHh/D6FYZ7NfA4xGPKnFJ5YlX1U8o/sx6/oxWeOP5Zg01gxoGKFFmrCBkD+CPWc3WPngSDW6mmvMBVySW8jHzJCZKmL65kvD509m29+4WVlzM10GyZPcGT9sEDbpvXJr7gA1b9jv0U7oJhKmfWKJB9TJuGnc8C+SUw3bDWM1MMx+s4qKwBhzOU12CpVAMAum5OL70IJtM7WKDClnThahVVtAvPSbSDJk17CAnq8BpZo/A85Xzw4br2Ewmgln5utaPAy7IGFF41F+JVjv+aMnpUh8LouQKaawlYyxh4v/BnHwXoj3yZcWFTgMwRBEDK4oMcN6Qq/L25TRFuTj53F841aAo0znX9uN4oA4LES2kTFapUvmesDzpzDGOTaXy6HTK9+f+Px2I8kk06hYa0EmONnvi+VzFMpkw8Ui155QSqjDi19qxS+HnFKJX1zSs+R9jOTTlCSRP//ni8ic7fzNZ9DbaWcQRw5vLkLLfnDdZ6OlLjAsVW/lVxQ7LzrkqFO55THgwCzLM5KW90T4rrcLsMKLMi5Sg/81cU+9i+jhRiFmMnkKCx+lmbsZVBpq+qhbzGOtaYMR3rmOCybPANGGGFHl2t84L045G79D9K5rNKbPgdHycYVFOJGYNbhZ5RqHFl64OtCWCf4tfV4vusGDqvlu6z0oleusFKP1+FWJ41h1M20Mj/xI/QWy7mqhp1/y3xFOBddKmLTbWB3znbCmrU7Xg5C4BlacBP1DctcBqWmDr7GWzuRc1pNblqR/MVHKbQh3cIndYn8ocBwG/uwZ/7zgs3mcLHF5Wly+1XNWhfmLKgzr17phHZw8Ev3U+DN0x5zrb4cigKtJ3pkuIj3d/49T5+8U2nBbxrvWUx4jezU8IPMeak8TqaVfT5+Fx40716Li4aj9x5XEFKhd832K23zGVpk3ujKD4LnyNjsfU753H8zd3vbn13aytoJH6cVD6HvR/MK9XU5UuUpN/KNpZRiGkrZkxhwIKI01AjHpWMrKv8YhrGSSlAwPFCB7XvVMD5cHkdPUZaRAYw3Mm46SyO0xgu6Qv6YN2AcQkUjgTll01UomRir/csZ6O7DH4jBrq7dHFlhsuEecUaLoDSX9bwJXE2H/L7Lk8ul/7mLpyHS9gzrHdbnwFgDEclsA0BBPr/7qpq6glV11niQq1et+lWuY1T7tXXSrrlMqSYYy7wrpWY4oOuanSHc7epFysiqFJtEP3mofoAPzzlQUI1hzhNaOT15JLuJ8MU/ZTugW2xBgbt6A6f7/iNXruKPy5zfmPnhggkRcdiOHKdV8cH9XazO3BwcBiqOfVnGNJZWcXAeFCSEZikFd1JiReC+TJ30ql/iZZEyp1UVWmJzVuWzxsSx2FA87SpYmY0XS1QI9i8GDSbzXxqqjrsYsm9B+zTdF0g9HuCupOJ+uHUjTCBYqXRaLDv49WQ/IcrQOYBBgdRtVDKYRK6FQBZzQT7DGl0MEqEWBmmbmvc1k+DdJNwiO/Ss+W78T06HDf1lYGJADP+ygBDnhP5GJGV+FkCoPCgeEBvRnzsB0kl0NcJVMuMKZ667V7/aAWckjZrrI/flrHoDsxTtz1w2+OdQa15sd3qbHe7Oy34OeyNmuPhaAw//Z1hzxu6PfjZ2en1R+3eEH72dsatVmuMdXfanfGg7XbhpztsjXq+16tJ8N6gue26BL7VHnR6wyZ+0u52WoPe0EdAveZo2xt1sP320O952who0PT8YWuMFXaG3qjZd7fh56i1Mxy3oIIE73d3hv2dEcL0x0O/uz3ow8/mGGp6oz611By5rdEIf3r+TnvUxzF13e3uoOu62P5o2HShMrbfBzwMPDcFvzPo+L1Wr41DG3Rao37fQ+Q0m5329gjHNBz3drbHI+pc3282h2MciNdzt3daXSxt9kduv9PDDra67Z32Tn87Bd/eHm433QGitu23hu1WB2F2PeilN8Ye9TodwEQLYfZ7TXe70+tSP/tu0x3iNAxao/Zop014am+326OBgnu3PRz7A7dFvW+5/X4XPxm1u8MBtIs/t/ujXsulLrcAyqC1gz/7OzvNfhtbGnebfqdHHWzBHLjN7WYKvrXjdketFmK55XcAVBN73wbMbm93sfed7rA5HA3ZymmNmqMhttT1vYHrdgn3w53RyO3ijPQHbb8/BuxJ8AAHlpWPQ9seuL1+h2Zu0B0NtgctWiOj0XazTY3uNIf+eDxGmG63Bzj3caRQtuN2xmxytlvbg3GboHORCDfgR7gXoHW3ueP3+1hzOOxvuz4NuQNTOu5s0+z3uuNxr0OdbjX9Xnt7TEuz2esPBjjW1njQ8XZc2hpDvzkCfOo+Q0Hy3EdSolI+50NnoPGzrscqVSpatXvODvzX71SdD5x/AH80wKtxluIwQLwe1CB9oBruAGWfqk284TRbO+XOOGD07/gk8M8rCIl5I3Mw3hlCxoY7bd6oU3cGNcYtj2chSF585Fu4Ypr8f9UadzwuAtOtCazt7+8j+6x+wlkyZeidNhs7UHCDyjIbONBZskNzLLMnOGFUR2UbYW71OUH+DiPH0NmJ7CzBgGofYm/V/hmwCAgA63cNSUEK8E2admij3uq9gQFvV38gnu7fb/eAsf4d7X1roFZodVmF9H0nq9dvySbaBEE00UYAagvs9Y76upPCZ2+bCnyOGdZ6/w1ybE34Bx+36alVZXOoC7xsC37q1oa1Uc2r+bVxbVKjpfjRXsGE5OLwmA3Qh6b60Hcf8Nbno8KyVosXtpRCwCwVblcz+AJRHFUCsOfGVP8f4M9JplpCreImhfaRB4F/vo0IIQS8MUYu+8rm28UuQA/c+/c7Td4tLAN8UyFMQlrY5jVbzWxn5+5nFDgHXRzSF/hrRL+G9CvT7TbWP8Z5gm8zvcSxT/acCZpF9hzcP/6egxquiofWXDmhDiq1RnvOCEnbnkM6rD2HQlASREfSzpl6oryVjz5tvrnnVqFGswYPrTf3hvKh/ebeSD503tzz5EP3zT1fPvTe3BvLh/6bexP5sP3m3pQe3mTFBSuj1mnrzFyWAsJnOgW0LdCB4OA0usaJxEewJnRSUcDIzUPvKAS665IMcbGsYYnKgzOpp8XlIaznfOMBVmIF51O0BVTgSwemYKE7l2LpB/BtlUNBqyL0EYFUnW+kQDhcqEB/rTWohf20JxrzDXCzbDeXLYIJqmAyssXUR63fZvNis7QMgRjHz+7xMxbw3EhCrh1q9asNoPvHiRsllXaNFEUa9nlHAIBFRKB3QkRY1KCHi2xnF1prSgSdfyHO8W847aocGgq28Hut9DCTB3kaFMm4BAXyltNW68Q4TrTp0EHKvyjGJB2JUvBgAOBke0MqLK4pwwbjWQDyDy7mdo0OvjZUa8OBLgddsJ79iyQCYfW35rMTd1K5mM/QEWViuHJCi/CmMSdhGpHxyp88vlhWNu9vkiPJBONs97/73fjDyqe/cx/+vrlXxaf7W+r7TUOenmOeKSAwMtBN6xgNkV1V5UPvsGuGIpMFRFkGsHm0qc3P5/k1f1Ov6RUAfWRA9QrAPjLgBgV1ny1AzI/931SVeu9RP9Ab5nPxw5NFniwjsFKbJpIcpQoLTgqWu+bm1iRsBFyV/sqfF1f+XKvsrQHt6bC9NcA9HfrngJriDxgCmIPiVVboDiaL7wTJFNCNVi+2uGEK9HV0KvaTsdiU2TjNhM3yJRBM/Dg5ivxxcJElEyDFdFCm66C4R7+aHsmf+A+KdX0sI/G4iyITyeF9FHOaKJU1UaJqtsWLJr1oihft5htthVE84QNVz4C9OYHRPqaA96hSbbDQ9wqhQPvYn2d7D2B4HX8OLAFJI02gTj5tWXpqifdoYZ5VQDgd15AGYaRk3WnBfyqCBGGsU1919QsAvcZHsjOieZSl1K9EF8o3r4R5s0+zlVJaqK9If65XQOaTcwlzOF9OG8AjnDY8+nepV22bVT+nqvTv5/r0fuLO8LyHctgUQOMrlTniao60HuGylqr8r3byUDexJaxLgD5E+BqpMBSL2vHKABBiqtU9W8a8BCNgHY+Mt1tTN/LO3ch3/MVZEIWLOaan4/fkORU87LjaGFgdL3AnizBOglFc5bnbmIMCMwSL60nTBG7ZUPsjNHXhnfDJMxitO5s98yoqKxCwOAKeW5GlqFuO3gbe2zNM8ygDi28TCH/jlFJfTcD8ye3j5U+y4fKbiDWGYsDeZoloeOG+kR/6Tq42PH9K9U5iwd8LyNNLhIS/Y/PPQ8LTbJWZdRB4miGYg6rafNwWXpZattpV0/R8Hiy88Lwxii6XeGUPSHz0C3H5yoVXc0qlDzy2vbwC7WgwKYrUxitCRZ3nhgIm/is6H/oZEXzA5odOSt6FcR5ZYEAIcmxKEBr2giy0Q5yCYTH/Xm18FgaLijGXxUi3pCVJY/rJAmufhvJL33B1sLrNnFjyRLFAL2PZ1xxas7uIsCtL763pBjKrScO2NjUpgjuAYMbat9FdO03VpFVJwyrWIlmTAAPPZql2ve/4w8ns6XJV0bLO6jEsiPhwtELCzrPhPZ75+ASNu4szNzZdqid4do1whZNN8wIqnmM7m7T19Rcgt/pRgNDcWZ3X0hxuJjNLPhnOx1zgOTeZIcDHF3Am4DFT2fzO48Onz996/nA1ecuc0/zoLd7HZPYzYiw6yCUMBpnifYyIgNLG65cvDo6//fjR21ePXz56/Orxq7cEuAryi1kdnkWlqhGJwqcuyniH/M7By6fPH4PU9N0KSFFVFKGqjQ+/Tg4TX29BTWa952uiWXN2mqaXloIX58o6vQ9pfo6DyV3Nb4MyqqPGYwDkaNRgGdXhudM31kBmCbSVQ2RCLOQxZm3HnfF+y2+N220YBnvxCrYqDhn+H9qpOcrChwohsTebre7ywomBGtRjzGAvP06h9gb93ri9qTd6Qp2RCdOn5/WzDmybATA8bXPyRrD3UPP0+tVzORP1Qbl5MD3nwtkMRqUxOlriWAsjJBe+5Z0mbgpOSPIUeYyS+tVkuSJXCpUIaJZk7tDGo7sW7lkwcYHsNATHBzPLrr0aXVYVdxqZweTp0PY1Yxtf+HN0ss18Fp/j+c/PUn5DMuZ1o19s8Vk+mhZ9xJZo9quRV/QV3TDxyF/a2vOWkThto3C18CoCChvbUXDhz16hGwV+2apSev1m1dnCP1q/qSmgEBTBQ/7r6FD+TQwNjs+vLuDf6dW3vv4O2ru6+J6SIIhrRGZuQtfwSBcsBc3oZ3AwgdnH9YuQc141BBQaZlpJAud0S5Kh7qCaWu+S7ysOCCwRNxWBADFr4BF2AqQd7wVyk0pV5C72Pl7SnRd4tMHr/woYPx4cYh6kImnNiiwBmaU0dy9O8N0RcCFJbFkXweSViwvqUzGaGlvVNbY8a7Dc4D8QAkeYMmmJl6MiPPjz/Rruj5pJRN9wjucHmxlp/JCnSisjkrOO6UL59PwjJtMr3JiEm6IfTQ83ZtCEkTMi3yQTK2zh0c8r5/QzPwKGnK06ji9WgX5eOU8pN5J4b1m+X/6M1q+oAeiUAYeHYchyorBeWUVA6Z5EeBE6IknqRAHOkjx4cGoFBacJFtwSbbTddMOJFxIDwr/6+/ITdp/jLsMWx6Pzn/+jo+6FVrepKKOcNeRayNEP7up/DNzBcokieeLfPXSpy07SGTmPd0k8r4kVtaDGMdIQfsMRB4uRJ0ekK+m5D9Um3snCy1U/sl1TWOcv3yb49i2dzbB+2Yepx/iuzI4qyk7ciVr4ETDYMz8DfUrFBljmAgaLMlEBI5nMfI+FxtfsLiKzIpVmun9wBiQ3Uvt5GITqoxYfvivyPXB1yssQSMEuEEeOXgKmFMR4GH1sQSmW874AVWAuji3epufHp0m4BNjBOPPlAkvzvjwL/HN0VqQgU4pB4i/4ZZgPWaFx04Za49H8yPcjFenai5fs1g1lPmKMIasp10F4r1mpQME4CoDjV6rh3ZV+nCgly9UQ9i/vHJbrF4Gol3y8EZ0CtMyVL3j5JBg/cc9ClDeVUoo5eGp9tQTylfYVPse7c4WLoig7cYfoDEluwJuy9BVpUPTGMaYBdpsJgIU6fLwY+eYbIEZ4KwUuwBN/EUYC6UCOgX2hvoFsEw7dGS49ZyRH/O5K3IUi6r5eJMFMWaKi/CQYnWIDKYkAGLD+RiRRqOVeEM+DOMYoogUuAWPpyddvAcDbs7a25bSQN+y1OoeEI20esUQOgH37eoFHe/bTpvllU3woQ8PSGfTmEgwvmbIqL3zMoCcKZ26cvIJqx5jVRRSu6MtHAU2I9gYRBRTwhUsZSdMZ5+WU3kzinRfSsY9O6oKi+YBTpNTi9gplbaYhNbvpJRjmexlTm25AI9hGGZ8RZZO+ERwfbIecBoPF6VHkIymxV4ANgmsc741TFw+K0ZcnFAqiFvtegOfPCwx4UsuTyyUWu0t9Uk6o+BhQiNmxm2rdY6CJyLxqS3kKmzIZgoT8eIEqcGgCI+mMd8f+aNfpiOlxL7Drx8H3/RewrftG3UwL6AZMp2j+m4Mk8efLtL+0upJE2YtYQte7wqKLw0U6g8AePLpcuPNgRDcJQscmPlokVqiqJw/lZbhczTC0zzl4cvL4Fb8T8R4/Iuvs9kB4K52d5QWveEC9V+UMHb94TqM/7KY8oKIz1F4qhJ1PMfvkt+az9A3q4dFM9/ECF5YGDftPkv7jmYolLH4R8rn/GjFmko/5OopZqJYDxlkqPFB1xLQdh5cgIXPtGb91yY+O8ArKB87XK5v8YVN5z3zC0yrpc7bWCVNWyVr4rNZijEkKK32210rh6WVq7eQiweORVeMPWs/82UNkU3i/+JNaY5gsjpF5YDXEk1GD3XZ8Ei5lLVmi1gSye4iklzcnH6110uFpRWrd1RKvlFVBqiV5NVPAZqmGGSDKQ1cghj1Y3osLQLV6otBS/3gUhXKxqEVqXTz9ToKEhKCvs8OQHs06j/x4lFbBJ60GP4/TFaWWaGuKAi0O2D2UfEmpRTpUfRLTZ3utFNt6mVp77Pt8feEvbf0SJU5hpM+2kSIHO/L1sbIytTYdHIdiasWTrUbarlqirdYkgTNLApOP2Ton09V8qNaigmy9Z4txqFZ7JrXWHFcB7nTksDjG5LOxJ+HAlbsRfqtvkQ8Ml3SfK9VIn41aIj5t4cuKaZFR9zme42pNUWCF+YxuhdWBUplR+2kUeLIaPhjvgcV+SNeliTqiwBwv53sPXW+SdlErVb/AeOm0h+LJpIu+ShZ9nSri/v8YMIp3l1IdpUCt58/DzwJtNtQSbS+EcKg/5luZHrQe412yOjXSijJ1FQKTPmdqpSRGPmbqqJiSz5laz1leM1EJHzN1NBKklmj7BHUKTFnL9ol8Nms9jqK0Cjyo72fhJFg8YbpTqCEfdTowQf15lFZTS7S5cYfPEQKfHP5k1HjFP5aVRIFa79S/1GdRKTDqHfMLIngt9qiNkd+ly4fIn2w1ns0neiUosNWjW3n1mlTE6mavxnvOK1VW0UzLxUDPahQ9lm59t1GZL7s/OPeH82rlu99sfFj95tdFeCt+kdpTlX426OrfBr/5F7XRpGjas9WMRoq22tGHxd9COzmvzWaGyK3mwMI6RjTiuzSXBcsPbf/QXcVK/gtbD3P7f008WEZqRac6zquvqdUbdNkzbmW6i2QTb1NXgtQ5w8mcPmQaOtTiYBXBbRqvSW2G7zm73UDbIY+Mxd6coQVdv2kZawvO1KjOw1aZWgyDef/2n/7kJ5QVDX78lF3eDDIRfcr9kei6zofkbSCckFIfVUDJEcqGZPSx5G3jLelrO2txZeC5zeiAGmRGUrRg8GLYBadBor7UrOIAwsxDwZJq8e5XtYGASA2/dFcm8b7B1buo2YtXMQpjdO+kfI++O3NlUXJPaToZZCV+S148gjlD24xZfeKyME69/lMoTWsCyAbeh4nzHAfK4sUXY1LkLUaX6LpHLjMHJCNX+v1mTYHL9If4pmr/3L9g1wAF7uyVO1+ehCqwwSAHGKy6ZqO5k5qhoecN+sfoDtTqr+lP+m1hXwBSs1XQm1ZfGyHXDlQQsN6UeCMheUBRgwULA1dBkM95xSgKl5X8Lmyvvz+MiVkn7pBYDM1XLwkTcnNsZrJxn61JdsXUbnAiMBD3QLA/y+SPWANKKO/yoUglQcK5JVZv32mikavy9Xf0fFV1HoIARnYu/JHeWsHGiHomVObYKAqSzBOsUVEdlTmvZxCzlAaI97n012GJerBZkMMraR+qCgDRKVjAoiI7qrLg2X3KooWa02k3m5ZsJGMy9KKuS48nSW+IQuyyH/fpynnp4VCRr5vo/bTpHCqpAtUv+F318kOZFaRVUy3y7JMtVpdB/PahfmebrFNR4aK71ZPgwveYG9am8+LQcg3JBJZR/AJ3Kd7ol17gjUXqqNVytI/y6361YkZ5yYhLuTPUl41gMZqtYL9WNrc209QeahXNsZsk1gq3CMvLBvX8K0vY0cIHEwb7PDz3o4duynaIcLalYoRdopWB3d68tUT7nvPZMi35bOmzIj9TNkGjEi+C31ACB9tSFuEDlA3naRH8lnerATsI5XSR9hb8Zl/PZRE+bGJE1pks+nwF0jB6FWB590z/WkLtYHoNupd7zrp57p7JIvgNJeFkIkvgN4Fzlc+wM+OZO5JF+ABlrlLkUkm4JPsnBwUPmxaTMaD7U5i9NywTlpL5IxwlflKH5eG7c9tC9BNmU3yC3ipoB6143ESq7b600HKFoHhJSzGTm0teqyjMl0YKdVFs5iHh5sn0e17wqWjOzMWeea+ux5XGQcZ00UuauFgbgRyrvt1X2JMVbwXdFMRvJSBJRS3OAh/a41nFn9Uk4JrDdj0xqxQWCNMVJAI7Ctr9mfXC1zNyPFS/Is9Xee03dM54vVs40zysYQbkYuFHH528eK4ICsTsnbG0QXSzE+2zNHOQe6ZIVgCDSQBIXiYR1/2mDnp66lySG/N8BwMhRFInpNzhnqll7owC7iSlSu/QaQD+gRd9OA1mXgWq2sUne39pYgig6QPom6dqJSWT35ROlxgAI0vC19ARjULafC3RzRTFnUcgLRkpn9wzobcBVJ2ySdQ9chZztQaavQ3/Ik99z1wbtPgxagJDxAgS/sBP9LWnr2f8IpsSsKbsMTVRH2uS46SmymoalmsmpWAtY6eskllBM4fRCrWaCgA2zyNusMh0Ydwed8Y9/gGO3tqibAOEwW+lmY1k8a5jpP8+cSdKvIJxNa6w64LAA1sKg86M3HDMlI313iKr+fasQy7glYJUjJmwNkrCzFsiw2iuJ29Ezm7MGsu6hOatZ4k/r9i6auboT63U6BcKsL7pVH7j+OOXDQqXq0BJlaeccnZlGsXUCdYGBWrx3eIY1x7lDUjvflzQ/ZpDnWOcUzAWedvVDrDeVvdM+UQN8HajUzJd4zciN/sppv/Hqwg0Yn56uwTsp8adJ6SepPse8O68zPdmQtpP4Xt+N0k1Xaa6J4RaR/HSBPaYTQf3oMwgit0lkLpPFua65RatFBy/cEJe/qBqGWKQlljz1bQbsapNopS57E16w0RBD6uZSw/0Whj5RuDk6jaXm0HEMYXXLMDMa2iSc46eHDnkDAPLEC3w7mjkYy43dzYPyUJ5SZdx44UZnfZFp+0sL4ATgM/9qD6KwiUwPCDWwZo8jUGSclrtAeZdcr7jD4+2fuPo8VPn8PGTj189BrkYN/Z76lqUzR6Nl+g1UGFO4BpFsUWLoZsqyrda1BgtWfKlFHfQM+WK9sRE/hijZiuc/97UItYYYPJkfYzRWZXNT/zZxPGB82R51IZwPAPTMnMqRy+fwpY8gn9wrHDSAvqcp8+eVBvaXaq60upK6S31iuHWafe4QCblvaI+HWInQPyJaOXiVkhwUZ3iLZ54ief4y19C8SlOKNCKUh3iXGeE5+7rV8+Fgov0CBgOoOViVtkh7BbLQawxP+ECp9uSS12/VduhxiL/LDxVGkPttxlvhkAXLnTdnX2HYjLuw3rE2VVefMSiM/CNmX96HRJBXPQBh1/+wjn78l9GvjNHz1uA8+XPcMkHpzHg0kBkFplm7mhhDEG3HYwhaQ+yEYos5OQaMSnc4wTKZHAKa8FSQYarWGqw1klhymvnRa+oHuaeL0IBAEOZSallZ8MG5UIP3svObZ1awhCCtu37y/zv+RLIBZBcNGjfH8/DMJnC7uCuTdoNH3l1f3PlwjohM8EUmtk0a3vAM7C9AD0C5hAoZQwnK3ZF/MuifNh0iL9V85YAFFte01bUr0hmHEP6ls9bGrSjqxmajUG7mgkyUJM7c0iUdoH91ihkKj4xkJkk8eu7wvUirCsFKdZF8zyMHShi30IKr9lmf5Dbpnpn82uN3Ah0VXwz4z2nIVhuiYzUqZ8e2/sun8xZKNO3V8DjOMHpqQ+rAYQ/OnMSIj56M4Zl66qqqWJhNY6TYz9BD8GYy9WK0L2HnEAqguMb5K4mvoeepxQqhVpQfKJ10Gg0Nhm9z6q7RSvctdEQCBdoT66Qy1XyiFnamMzHjWFmqOC3eKJLLp2WkZiEa4xwNkJKBqKS8BVJG8oT5TL6Chv2TKWFrc6uVU0kcvKFKSYOg5Ay7ipPvJspCCitqooCVpdjWTgi5WgEbFKw9v3BGeq2syLxggJkQFp2z6qWZvnU6dLmYp5fUxdkZc+0qkLGv6EQqweKAZofpwtBYCsIVRUC1VGTv4YZCRrKtJTSopZpMk7rYQeZ/djZ1QzSV9kRv4gnzD+xDCbTylZkGneGnwdAv8SyPHGHlSVQRSO7EGWFmXAJjOezJzFO/sbYcBaHsWmYhz5f+dHlsY/xnWGE9+lsouBKrdUX7ll9mCw+RZJRh1Js5A30G3isxy56Bww1fnCoWF2ScDIBIWATo93PUKE9pFs9AEiDA6LeiiQjV3qQFwYepXMOlXkkkhELdjAaabX4dQ7q0iBQVQaxqHtLhryl3g5BAKhVaqvE967aA4tK9kXqUv06qMyNfPcLRS4dqioyVtgI4ifBAnjbyoIFPKJZif3Yd3pN2/0gmgu3Hvdp5AVLFgfSI+yA/Pe0HQaFVaok7YnfIycyOs5qDhkqas7s0uOyE0lVJMXIS8TUrlyBZFP9nhaXKt2GMu5mnKmA4ipVMzbZ945nwXJZ2JMpprIu05tfm/lXqHcU8y2f+bPqTY3BZWHe1jSs6J8uh/4jJQbrskIgYbeHnu1uQDVeizGqoiv/L3vvtiTHkR0IvvMrokBImUFkZRUuZLOrWAALKICAiAKwKICtHgBERWZGZgYrMyMZEVmFUjFl/TIaM9mMNDPdupi2d7U2Zr22F+lhbW20NNt9Ev+EP7D6hD0Xv7tHXkBQ3ZoVTWpUhh93P+5+/Pjx4+cyzHq9dOIbVolHR6ohnpV4p6mjm0Lhm+XtaVqg9w2C4iHfGBQJ0Eqvscy0ZSJuwGZjPCA6tmkSWiD+4eB2VOYI+OH5GV+9BrtRh9yYgAzZhbITQ4YUpjJ9mIASE3tMgLvkJef4UNof93VbAbVgv29v1xowgDBIiW74Mr9Z5ZufPbgXKaeuiPOr9NCn+/dYaTk6j7JJ1MEMZbBXvv/Fr4AY+I0ZPj+fwvKVw43YVu0qV7GlOmQEfT3I+q/7yWn5+vTqWyqSXee0t1QnhxF3FCKs4mRNsqtINpPBGbl6TNS8zHKkhrxFzerqngI60IxOhczs6DNtKdz054kUhivNU1hXHZ6bOnW125HeAWiNEIeT4QJxPuhHmBYmiSq84MPVGSSuKB+hbQ/jFSGhRCARIiEV5++F1E31U7YUOyv+8I8xEZqanAv76iuZle469ponTsZVQ6tv5h/0s4Tb05CP02ZzQBxlwOWYARjZKjboYQIbAo7jinjJs1xidcCXbXnpbpF9P2VWWq70tcRGoIfP03QKqw03fvTeasPMRkm5mZU4yk/2oqvta3BCG9rWrZcIowxsZc+CD1OYM1sFQY18tEgtyxoEpZDhZ/KdyGq6z1NYtdkaZJyRi682ELGiLC1Szb4bbas0dnnzM4phsx1QrqFCHtNlujq5m1ztFj1f/Cza8iCQyV31GzxTCkPPasnr4wPuPg4o/YYrNSPUfwva6a6ralVa1jMrANCwVpm6WI/qqwlZJXjWioaeIpDj84aUgFzSXaT7216o+8MGUJzCANNLdH61fWnl3nZgpjGWKe0DFa/F2hkkfJtqn5ftF1+2X125vEXKHzRGaxMGoSSLatPtIHZy58ke5T5bOja88Bq/I9ucy46A5hxJq7MAGmibzcis/Y+fwlHWFukS322nWo0oWrNViV5cJ77FEvXum6cNrS3cNFoaKysnpfLjwHEIWLL+4z9FblnAnLPZ4hNxAGpCZ4WbWflE5KKXutzAo7XMFhw+3dC4itzMlxxx4iUK2rq5h4abF4sFOrJCxNjVvTcgP8TWA60vb6liZSPbuEdBaSrK2zTK8T0PHxg35ZmiM6U5VkLKLfFURcha40AOzfkS0bU9m5TDrF81L4x0iEByBLjZYGuAli0+fY7hB63PQnwxvcxJ8sFdjvi3JZqqaMrqsbpi3hdURhZsqoB3BBXgn7qArm47S2jvYTIoKB0VMrD33ECd2iLQnyb9unEjrp1LMlhdn1i+//v/GAnMiFYwiKZNLRuN2LVEYBxEZA5tushhOfjW3Je9NmTu28/YObGpDA7thLhG/Nwb7Ws70f6kO8SrYwtuyZPNg2w8xmxhMvIR+v7B+XInKZRLCinI+DvXNUzJXQB1EZQglhSKN1/REYM7LxNTqUCamkCWKg81SPA/tdbhQs2+COdoMcauimSalxn+YSOeUKt3R+sOYING4HPEKcmLV60o/qdn2k+HTCtJKrMghg4EC1y7NkooXOKc5f0+XI5YtIONc93uDSDuW4BCeENIGTgOl3uU9vG+l08N+04xGYaNufyE0tdtFAuByNjOBaMrClIWU9xwrXtwtRY3oLccUDaG3E6LqCB0UasEXBrE0agaphEpbVLUJJJQGZV5BOy3l6flpIFsGD1fEQ7ZyZYwyAVqQaVH1JlVFeCjctX0Ue4q2viHyV2o4ApP9E1ctE1czVhW4A9YSN+9mp9Y0ARhmzpNQRy7nY5ypIZTfIwv2p0cMBvbDRrQ+x0YF+EKy+R3a7R4c4/X/Ur0kXmZqoiOVT9Qqi/DdLSpZrirJc0ILBBi02tKg8NS3hOuBXAajJLxFAOuoY0DnipTNKuBheX1YvJwejJytPZa2iyCJk30TiXmwIx7ftBBkpcl0LKIvaiWl60bdK7sOoxkPYkU1rtuJy3EPcgvS2b3XBG/kDQ+lblRNLTRJwNXyGw0rM3YOLyJydS0hbl08cBnLv2LH/j07ztsgf7ueCFQwDOSaPms6CEY7WA8onDZ0zeY6xJTdVJAri3uWuS5wQGZJ4VxSKj46OKYQE4VOCTwq8HLQsfI3l4tyEHQDUDztsDxZ0d8NWkgeISpnvHJaNlx1jOUsuow/iEODXavQpIvD5HTbGxoNw7U3Sxy6bDzmqQjEXWiuUFtmbWVAGRGW8Nbov9Vu21EOwEkDxgUMZW9bGyY/TTxJ6NC9rDG1CgpcZuqzezAmRO+UlOrt8yKNXYSh3CTJQta6RGCsDS15p4j0CPAuULJlk0rnJif1KLq2Dckl+0zpNWDRqcpB03TTn+281Hvvq7jRO+UT916SuHO/v7H2x/f+DjFC3vTngjfssMaOxVbqN3xK8S+zYYz6Nvw0Wi1o8w07HRek1E2SR3cSecawlsElmRJRfiw0gvUDhK76ImbtDHEBER7yt+nJ834YzHdguRw1vAiJj8YEW4dpw+yp4jF5kV2mk8XmZqowQnOAh0hjkmxOSiSHspPzavXP+ylg1b0/o3rNz660Yc/rnWu9a5fjeXtaSc6rquDEVphheb6r25XPgPTbVx278p0ZMXD6Ns+KBhJ0vYc+qe//av/9P9+++cNozzoFXT94+vJje1G8M7tGdoY/da4UsWOcQjUOMgrNcvawsSifTIrMWxezIp0/gidmzwGN6fEpzd7AIFPaIIqoSVBoA254DaPkSY0UN300OEixw7F3pydD2HermKzKryBqmfOe1p2k2l6vxqPmny5vmIsJyH4CYh8eI2DUe1dkuMRXHizg3FsLt0UixfZzOuTLax6MzA2qI6RmkUY6gA7Eu3vVxTbF2PgyqYvX3gw1gPR/NhblxrDpubQtmgaaksmmgbc06LzyxfwQ7TsTZGF3gk0nxOOYoBUy1xwAH7y3W9GIPGkbOGDX+4VyUnegTZ8zmfQgGM/Fdh2IRuqxkGKtoy8JoRfOkGT65JRbjds0yrHwxvj/p07Oi5hvIULpg2v3s6Qy7/ShzpcOLwHk0E6oTMCxvndb9YajykdTfIq/VmRTPWWEx+cfQlfH0xsKCMAkQl2VFlQZrwcXkHVJQZL53bsdI2mtEJCjHnTkrWXBYpRx/isQDTIdYgOPDPGr5a7zK+m46zlLBlJfFUwFdG6DyANyNjQ2pJS7cQ6PGWxmDpnmSXysIW+//UvhZbN5MGBu2X9BFmBahaiajTvkwwI4aU+4czIUSSgl7XOsfZSir1+t5dVC17GWDOhT1CCt4+bTjXBcJQYRTwqxw0b0tk2//S3f/a/RE9TTGBWiGjPTgXf+iV4m6ErGMqv0tzxEONoNQ2jPP2YQpNietlSTz53qZUoJkzAdXPUy071BCGsPCRLGQ2zgbk8NtHlZ+fqtembXQ6lLYTZ3YZV15mxz+EcJIvwErWt0cGhMFUbpcDLoyoboY9SaR4Emhd5A8cOwkzO3Pd+Jq/OwXgNGokQfiUaYUiPRv7z30VkMHhw6ECuQxwH46YtfJkkESKKg3GsFGL6PnePAm2rO6yIu63jVTi+6cac3SvWm7N7hT9nMFd88gs08CwfUBA4U76R1e2JNCsh9/oiJVkeK37/P/5F9BAIiOjnFL437IaAaUnnGNmKm45MfLYdJbCut0aWEwdS8R+U+aR5QfpbwIVn9LWIX95Aha8Ofq+Oornjf6XfP45pXH3MiTD97tuiTEfUSUVju3yBKz/fOHaqL9KQWA+xpvOITzL3ijjk4Ccvwt42OuSVWYMoDgksQBYujLOJPo0epacTD2rR4iybExkfUh2+TefLLQfEeOEvP6DX/agRK3HWkn8xAE0j2Jk0enwvsDT+guAgXTWro7o8zcqsk2l3LrQlNfSbC2INLXmf2V3YUcN7Ibu+E93hx1l0aMonGdqycfzp6PkkexNheBfgOuMpznQcZcDbSTWJepxGKYzfpBkmAv8RCBhtO1wDmQygFwE0eFg2x5ZJ2FgZhFnpZEzT8vaMKtIDfbsqDTEyYGeOAiVqr+ygReyrNzGqjqFW/swIIWRbYgqjEQ3lCPGSNedsdGnEDnpGlh3YClx/sEhSIFAXkN8zJrx/4+ZHI3NNZHaUjI6NN6F562XXHS7XoTGL6ubA+VMgP912XTQpeuuFhaKQaGMnUXVJXlneWhoKbiQQGQBG+KlXmWMzIa7BOtN8inQVWNFHyaNmD5/DCJk4XrVpfloUul2xim/q0qEL7eJwjKLF8eULgOJO7+ezAnZ8PN8xPh5mkxk9gMNd277xnJnjsdpG5f0Bid7UxL3ZaPTzNCmanN4DajpfURVAfQEbHdpQ8pME4c5MCLN7erPiztXU4UBN5M7TsjIx99BpOX237J4wqbCdi7v8eYphVnu1I8YuVxiyBFswZgniDtrAQQ38+EE0+O43BRzFOAVzQ4O30qrodgxq4H7jedukEIHuFZiXudPb2zQBBQ6Cdqu1mxgr/P9sF+MhcZR2be/sMcelU64H724RVmYV5ucjzCvRo89REyd/B1oSiM/j2iWlyKQ0g2XatU5P90SgcnyKgYn4xDgLGts729sNN9m2MVFYYSv6aNtmXj7M72kYPZdjHKRYpdJfJYNWQe6AYVNWC4qku8kJJA+S4iSiMMbRk1FyLsIi3H787H5EY4+a7fH0epRW3XZMVvYcHRm/3thCQ80xl1n2NyTX3qF0QtT07fwNJp7NJhh5qei2IuH7g5FA0IKZhNu5vV+yUsZhxnr8PEIeW7bPJwV+XuFqrgL5SkG6uzlG1DYxWLT1Ygky12DF+z6BhpulInF744HcQvdq1L1SiDwBIO+cdGYUXVci6o0WIJJoQaY3CmMxRLuTzZ7WsgDgsEjRYxJ6s1J+G0sRI5j8QAjoMh1hDNUHCKjiXDRed0bJ5KSxi1+LdMRKL7yMA1VNcjKeKdB1W92WsLZwLGtg7JoI/atNpVDP07x+/3f/ziw1bjTsKpBSLFeQ0afJgN2yTCNGWC3zwtAb2UpZiiKEE2eeabR6emGofMGqnOpQ4Qo8vDgmNUtAtsk11oY/ow6xfCDfFc2IFaIcppvXqjFOqwR1io36YVOdsCJIjg4PF9r/zXj1nmqGIEg5K7uratEQNjxnWNKwwHwV43914vdV1WjVjgE03C/vWSLWhgnsxK5VHoAPz3smHZtr0ES0W1g79CLQrYoVsUXIMLJohFLko9Lma51q8oRV0aspIAS8ilUtSu1Cp3+eJqRWB87dxX/5Dy6A5ANHU0zlkpzCmfgEw8Q7g0gK8V6yCs9n4DCSULh5hi8tu3bzKzdd26zVYp8T06zQJEKG28SShu7X3MpY5IzW0ohQcELTaCATL7wrIMSwYZQo9qwF5qwwSj2whEL4scnwcLZQoe6RIcLXkiEVBnEcQ4kD5zGLX/2pCyHp8CAdT2EA5ei730RT+P/Rec+RE84nXQoR7mrTBL+bFUqRoqVEZpFQxmHJUWlmfQEBYdvmXt0F7Zhh11VTZvRyo7XgMoEE6cq5UB1E5K3IL+lhybFsj8iVVV3SUwqHLFzDL18oq0i4A7QibBYaxSZEnuj579Hb9vbvSbsKy7aFjPMEu2p6Ad/EUYTsoRcbR2RdMgohrhjVVHg8saRclPR6d09hZh5SRvG0wJQpmOlPnXQtteqifl09nG123Vy9DrHNlnrbqGOdf/4tSFCBvBRYHYNr40PHsp6IsS7vCrm005V8Ml+jN0618K56C9AdERGhYR0pWjbU5GTK7fXlkhnU6ct5pMhfyNLP+KleM4MMx6zHaTr+nUzT8af2NpDM3JNvHY0p2bjTqbDEfJ3urAguZg0dp5YxJ9T62tzpk71o203IIXW3FVnMKUPkbcMw+iosPjJpROsP0bAc8WAD461IIxW7UrPByfZEDx84KCkJS+wxd2OTlCQEL0EYLTm7LcEUW3K54gVyvzq97pXrPJgjfPjskoXLzi7ViLNd/vt/cAHk0YXqkhIzm48diPr3H81VxUsctUEJpySD9Qrqua16pDFmXwgkiIct9+KOFwtE+7JFtWxNB8D4GhpTzUCnFCswmnUaBsfbfIGWQsaxbyxUV4Qt3X2rBNxcWTJ6lqgYPstCtBmRoEKB01aIK20FDgvFRNuLtr58/8X25k/3N+8lm/1XFx/NL2+xj7xhUattoNnkD5NcX7/x048PzLwVRiSzOBDWbM8yn3WcOGVEprLEebvPz3GqGfe712LtiGcF1jVq2OWP0rNVyq/VAohHQGle5W5OGxZaWg5I6fUqyrnErgk1UdGcNE/RF/jWNALpdCd68t2/VVmfzO/7X9gzzl1R7BrZleZz4fIgKlaMHsLnL39DJpknRXaadvKiV54CFhRfWONWD6PwnFv2Tt2j2VgF7xKBu+ATWpOYhm0M6DJstpIOBjv3o8pIY2m3YLHR9Pe/+JVhY0xYWEZYx4rLfgK3q5uflHA5nwxu3kOF16dsIjlJTic7n2yJkujTyxeGkWyA2KnL+Sdb2F649c/RFmjzwYHR6ifdvJfetJqG2cFmqMBq7dhcCD+ynGZphI4TC60mOKQi9ZnBInXavyV51nTcGgqzMMGgaDmG8RolHcxa0SFb9cNyQNtKkoFnZY85GFMd94zzGNtnMH/fJD0EUoNbA626nP1AOBgx0CQuFjUaiWFdS1UJv+tBL7JI8N2//Uohr9W67FVMYDCx5kOHTX2rbi9lxOwVWcbSkZPq2bNjCYR9vIKd+tXXmKhgpbqJirysF+aTyt67+o+b25+BaM55PlvRnWGRA0U+kanHD5NJgoaTvx89SYuSrldVdJRS+LLy3aNjBYpiXO4UaY/zuDVxD7NPg0yN3op6WlYJhZFCahI+xHJMukGyHklOswGm1UOpWnwvawvaFJnMN7NCEKHBru2taVo+YcgCNRzjuxzYjh6iUcpBBowhIyeUzWhzJcN0acEomvilXpxelnwOaXaf07/Sy+vAtvMx+ZDIElsjh+jyxRsj6EgYbHksmZrf8DIujyPCwwb5r+Ln1kgdF4+sfJoOBIvnB0OZylaqKkXO2kXhOTeolVhVkPlrF9Uxq6gkuwF3HkTPdOXpj9I3KlubTrpbX5MqOEFmvdB/TQnOuXw5gixUkhmA+UMsbeta0bVtFfZFzZB7VTTWg1vhqTcnaFGVwsgCHKJc5nkYY9s9wa0Uf3wUFKnwkzOT/RHcA8xPARK7ABzCp6qTJhagPtTOSr0vOLyS/E5jyctUBmvQBTr0ohtiSYJYESD01uARLjqlbNrmqYjVGguZp4GvR8pLsBU1HqB1OIibwrsnriEKe/H12t/Y9oN3XN2JnqbjFJVD6PEMg/yUj8wyqoZZqYwOh0mJHA8f9fPoLEU7xugswes6GeRyiyAQZ8jsKHAk3bnRxzqJejPO/pZGIhJu20n49vkErtt85i8K38jRF424i8RQP0sxrhdGlDzBZl4L/F+fXm+wzcuLV64Z4Ihzd9fFYmyDhAvE1RxS7kgOPjH0shoO7ZCPouWk5EuThRijRBhZsRoQGF1vEB9t3Iif4ZZGH6ezcsgfbG7MpTqwohf1U8LJQJFz21qUl9yYd8eUmU4T+ckPLSIm0Fs6a+aGFGhVNCI4JmItIwlZJTRjR/VL6cVY9CYgrguvjBsNj2CkwJ64VDar/AQFr6RrmfrQVzfqU8ly1zMsIw0y/Ktfey20BehrgmG0uUmTRRh7b390lpyX0RADUlAIChQKWeUWAV/ij8JSGLcgp+4BoWdWtqL0FKCyvmwzgbUpxymMM3r+QIj5sD0xJEc/yUC6amIsJZiIMrrUT07SSxFFHYNG+5jEPYFlRrPkbDCZTeN2PTMLCQk1Z7W4q7sTalzD93BIbcEWOK6AC7MbrPuMbiNYuWde9D0gt/Z96eSOVYfqmm0X25VI98YVpBouVFnmATfvouw7i9DKa93JCq4PpNCmdG5kgaPIDv+IE+5wNeh7YMUgtVwBVDAoM1KqW8c0168JUup6UDj7QjPAVuSOqa4OzqdZg4Ia1ELThJrgpv81TdTC5O3SZ2VxCnc9yTIkERKvUOoax0NojmW2CEnyRuoIN6qYnapUQ8dOWlEX+lVN23MLdYRwXTON4VhFNKicoosHB2UDyzjkwCmAizQv5i2vxbgOKwODflaU1R/kqB4/FChM6PmqIafDhrhpBuozJ/ye3ZBfNYSMl5xQA7mqEzOsq683qF/VOBKmVWRFTAH7ymZNSJP6bDV4Euf4NApiWLNRe9IZhwEeA2lvB7aImeBm7iWPk6cTvhWWQzgZyhmcO2XZn434zrPFp0QbXY/Q1XtW9BMAAMhLk7SC6/MJny2XWtxgJ+3iM3SUVCxVTmH+K/Nsu79/ZJ5tRKSEfPoGjpwytgTGPqFFVwnGi4Ibau2EnX0xqNLACvLUEYzc0m6Yxcx3XM5r8t16KYMaEqKG2agjrdlLay+sN1p3/VY+pOeGmlTdq/arCn3WddICnjVRat5+BJIOegLQpS3yWaK4+0zp1JCZugixvj2jPF8iRvV75oXaNy0oZ51xhl6DHK7UeiNHRkSizUHaT2ajyvRUkB05iTAWKRekaodfIsy7FHu7sZOSdnr78tMrW63FycclbRlNmq9ShmeA6hyf7Q2SdlG+dz4aRTMZDANfFaJ8QP0AfLtBaadovMbFVEy4NirlFyBSAxzx/MamS6gGlDnL6rIkDM9EyCUZi3SEuWOYl4kHNM0VRWBboCwJn0wz8hVtbMFfW4jqFmseWgbDA9l2mOOD7ZPHR88aWkHHmRec68FFFFJbCjTnsYrpWROO3plsI18Xel4nJ5VkXbDroifFd9+eRtngK5Ta0Ug++u7b87QzAvh2jRoNmRhdk01lnb0fzDe62hUyYOfvWVnfVLzcdn6i/5b8p2agxLBkpPQ28XC+Q99Ls5FJauyablBbra5wKbemWxvriizN2O8QC1CqtbdnAKb2WLYpHvxVs3Xp0awECvVcBVr0eYpQl05OQZC/Q8pSehcG2Af0zU3RZjpg4tzJiVAx86PrAWZ0W1EGmtV/9xu4rMr8mlGVDiYBfkQB9QT+uvGPAo0/YSpzW/4o1LJ7wf5slsD0JIMkEw/MAQWVp54q22ZAa7yOrajrkJNlzB9VF+NzX9SEFoVB1Bp/GLfHIHdSs8J1Om5/BRJTE3WAjiYrP3mUnlGasAlItuOmYorHHJYH1qPCDIPAp2Dm4JaP+xbEINrLIowEFF2+QFzm7ZeTl5Pj6Ipu5QvY9r1ZdJoVJ+koG0QjdJiBCvfvPnwWPfo5NxA1P718Icc+j295rTwrzk9Oon/83/dPO8V59Y//N55UiAB8As42QJ0mfByegmgInXWSAsNzjvAz2eNCf9wPFKoBwGja8rndNn2jOSE6Ciiy9aK82H4VB893uSQA4BKtILAFZ+nTdPC7dpIqhfw7OUwNRmaerJrD/Fin7NFXKRARnK8mFcD0RqwOJ2phlSr+hTFemXom5xWcd5QwGWpO8ayGo4tO63d0Otes+Q8+mxFeOPzVHszumWP4yNOSJOVXQFYneS+1c7uaZwBHoVoW52m+nsRgLGY+hbMZ7hkyas0PlRacoCCjk3w8xhsWcKHAxW6+EX2uw5KdjJBvmEKHk/6gB7M5MOOI06pJ/toQDJFoDsXv5DTquZz2ViOuzyq2SODFYLY/YJPSRXMnpLU2tmIgO5hQpj0Vd8awJjs2Mwg6KnH5puxf+oJ2kw/oGl6ds82k7Qv6z2vEBbsg6xEaysosaM/1Y1pzYdsR7b29S4ACHEabVT7duTF9s3vJ7vNkbUMvEV5RtG4Ho3IiVV262Qwib+VhY/RjEXpx/WF8kZUTNAWjO8Tku98YIwl0TpoXc7KO1ap1p+sbi3and9jKPGzq2Z2C2FBXtNyo04CxzbyHafdkk83JGk6UytvVRKXXfNDjmGRH6ahvZbgksFiAe0xaxdrLToGOjQeGZPJ8gvw7rokomvVWtse7TDxhMkifnOHNDODfzd3M9HoKrY8V/oPjq7nrZDnSK4BAKES0OLNuGeqlxl3SRyAvyJst3ThOv/ufQSC1Lx36oad+tVET1qg/6nzRbxVhjhdiU56HP+S4ED4XT5TtE3xooTGV/kKz7h0ehiQDAkxsZd9zZlNLBa5QkE56MKtKg2A+7Kw4pXXZ1IIaX5sztGhkwZelJYxiIasIkZO+vYL0AZIQauKLamM1Csq1+GXkgdFNdihEvWqzTsz2aRyEFZCCT8p+mo0sBdbapD3XkpRh0SViv+Wdr3wD0zMjGuhZ2cYktec6MPbP0s4RsK20aj9+cveR+3QM8Nh40yFm7Me1eN3aig7pNi/uEBhVOMO7RA8DFML9Mh3An88fRI8fPfy5eAQXzxHw/xg+o4z2R9WV59HTo/3Na9s3Ptb6FryFbVhJb8lSnWrfntHTbWfm2lNYnNqW8rmIsydkp48nD/OEdb6B7+pmEVkNSlM1vGnGOu7CYr5DFsyEKMaw9A0sy0VB7OgoalhPsq6xs2paA+nkvrDulsOQYeQSGWOj4CXkyFxWoRh8opMhyA3+AM5W9iDH/xDakv+Mtg0oygzRJGB6TiT0Y90J8ltrZC7ogmF8FViFvsxBfE+QG3Cg6g2mT1d1QhOH8gDQysSygNVClmnhKjes9U0yHPOjH8KsplTGRmpZyfTwVrBPppRfUFKvUOBIlV9hrAQ6dCp4Ro51+BjcGzc42YKQdJhXH4yfpGlhBv11k9JRk8rJya4V7djf73Ba7lBjYzJ7FI0BMjskWHWHOxRzDrqyK4l4s2P5eN8b38/wunX+AkBfcSpfqwLZr1vJwZdU4EjlosqQYQ/TKnkxPnEg5eUNr2Bo30hxlkJjnCbnIvSHit4pGn49TQYpxvBEQ4tujkV6KsRMENJInmQbeJR+vYPpL0cZCIg70bUPzcCO9gyJbttTWBPDRMibU5oiCSz6C8Gpc0jA2pE/TdKEG8sJB13ZL7pDoE8QfjCs12LqHLdpChRZLqW95rjdB8HkYFEuE/Tub+vQqDCldqWYvnTrCVSolS1yd6hup57A/LWxDYqwdceIyLi9o4MMXiOs3C+4W9+0Oe0jjnjMfzuUJ+xA/KbhyGq/HgxzGtVY/LnrAamY2RklquIdqgSNIAsJswKZD5J0DhuLmpGk7rV1R9KklVrSHSvjGnvp9cz/5u/V/ZrbrLVfpOUQs9E/zxRfFS3fh5M2xZ1u92S0NvdsWVQd57uL5QLpxbPIqZFjAlZFAYnGT6HqmFD4BhSpeJyiU5JFNLZLITOFeg+piS/N1cpxhvWUjTymLS/y89q0dKYVulMnYHNu2m7os10bn9t4SZHJCLqvPqLpNFDoI8PTIloIJWxJpIzmAAZsS2yhTeOI0eaagilGMF/CWgz2h7R+stlR7OLncqtXWv/hF8HmffFKPdIJXr4xJnW7ZCIW8svRU0zUw8xgrwZS1te18Qntw2AiThmZEbU9UqfDmhD7G0u6JjTrSUxYrTmxs2yCpMDqJIrVrI30xYqnFIyCIf5wPLI1Y9zyPRCaoXJYwcYgcK+tgjCOvxCpmrgzzPoMHWII4D8cO9niEOuJjjLMIHXv3BvkUYDcCQaELVJtY6HN+XGv088H56NepqxvYI03oi/S0SAqspMKv1Oz0eS7b09O0hEUR8129aaKtiIkr1jfua1OVtOCBNamXudEIxVKD6oCB8YI1WI+L/CXlGZkd4XpuI2ajnFUop6niGYV7KweLgFlOeYrdru97qC1XsILLJ/0xtnkNTdDoqlxnvlzIMMJo3m9MgO2J8N86nCKDLoVV+SMHiyywUTQ4ufpORNPK2rsHxw+ePT6+aOHj+98voMvFdSt6cYUWjlepWywGvEZOjXEItVaNdRSTH4QcfmztwiTL0htgk9ghYECHLyVt+prrfmSFSdtDYZTwqUIxeqAvT4YpMWTBE6IfX5VXEEvE5RFVttbSvluGvxLv/QNO/ubBiFDTl4Dgkmm0wIO3l7D8cCpI5tl9Lpo6d5mWezTZaG728pbVr43uGcGbBtSfLvRkYSCBFONieikeMKyUbv9Ba059Dr1Q15NhVSzAPxT+9zFtHwsswqHx9AZBJJSORtVqg5qNvcphkCzz6PbfU/aDHDVfbQc5uHZ/pSB5muPydht9U4CTGYUaPZiMQHVLqhvTUwjceD9RyHqHcOBmUuG85+qULJoNWU1YyY3rT3Z1sDU0lBvbUVHaRcTqLNmF8CKqjur4LY4wfQMKAMW6WA2SgoyeSl3o6Q8Kek7H+KprQSOzobpBN+9T9IePpMoHaA/GXDSY1Sh8HQkowrODaZaALRtOvgOMWvYOuMN7x6y4T392Q8kde9wUZBDhibvMO/goD/crJJpBJz1FKMTwL+UqI9D4WNU7BmcQbxEUX+Un23EwugbwJ8lU3Ibkgbn+jM57hoXBvhKcRsWkJUzjevOiIHOlSu7vguygZdxMpuDuLkXfahXJTC8JZNrB6uw58Hz673wOojmrejaNRV33V6ru9DMIJ10z0kFhQb/UP0cKL2vSZjcN4C4B3kFcxsrPvIYxL+nokYtH4FmFx4munzZSXKZdket+C8B6kM5QeHyc0hyXwD+3T1YLuonQ95jxDHj3GSkVnXxsQNMxj9zxJO9N/o3JPaLbmvQClyn5IO9ekfmC6a/gAtuX9C1cfeqpTR58dI3Ky3urkB+S2RdNhxQwwjaD9SiRvc/YG4T05wA7RHDhgQ/HNsFmGixXEyUFsRX36S+vUJ3uNjslPjHZleKomiroG0UPrv7rOFaFHSHbdMqUv7kS1NUDYv8jPaRsBfl1Jz6fukaRwevZkBZcDF7evfO4y/uPqU7md2NE+uSHWLrxkhi7KYY6Q+xxaC+d2xU6EJjGWTUmmIAmu2AOUYdSShwbZnxiAkDU53CAZ+cniIDNR401qXPtYwzFD6uS54x9lbkQVl2G+EjIBzRpt5hT/UhnPbcPuN6cwxMQ9dJTtIS/q02IjRsRzvjyQQ3W2x7hte730WG613QmKN2mxt6gD6IUGjwnEZo0iHMb4HWaiw91lvbuXei1N43Vl0TE275LcK/QRj149U6NeSkdx3XazIBQumSgQFIC9FDfI76WdopM7g7AM3lm085rQKIzUciBxwZ8PyIYb1YbWxi5ljdJpOJ0oUlBphxQiMIMmX4lyiPwiDA35n5itnLynFWlrCfJhMzvWiyYri6en3d6BRlkReNbNLHWK0N9D7Ff0Xk7Vfa7h2RGoFgO6JoLvIHvkxTXRGiykZIknyVTzc5Qh9tcIoJCD1brlTwD75ynvLrHiNCmTf/5n/CaJf4Bt5UpQI9Dpn5N7+IRGDMX/4X5cmTLAgWSH1dieSU7zoOtDlT0hFs1N7M8TlwlV9IhoIKmdxQsgHJwM3EAzA4OmnIPS3yKu/mYjTDqpqWO6SyWgCx0zBjQ9YPDvsSq34rOqbpeXROV8qvAO/m5QvGEOfulHSn/BMmUJq84Zk/j6VZP/BclE4L5TdEohfO0xhQLU+AD0t77p130R/3AZyVfE02jv1RLyYuQRvqLhoKbQi3PwTq2YnZcZHwdhugASv8W4BAzIQy3g3Ts9/3r5c/DtO8k+cjVI4Av3x2PoVp/hGZ4QAjy+LDu3ikl30HdMLqtX/DfO0P59Ic6FyaUuPL7ZbtwSjvJCOyJ7CqdHUVr47ozDCV9MtehGwOOJW6kz5MhWoHebIbCsGHmcTkRJB+gWbESIRm4/Ac5KYRxdSgRJqT/IzyuGHuMkr5sF0fqE028YyCVFtXxioUsFzK4SqVWjfNRu58SXw2DXxiOykdryu2w5HtDSO7VbFkdLgAIyF309rYihSGHVNb1ziEBdLJL2z5+Ps//z8olvIoP8OYhzuYzLmKLl/AgOYle7dNMCMjXDxG+HCHzG4hMiYjmJv5CHAV7CcFezJYNaXmC8Fb0fXt7QBZZSWa1PCOPhg3p2RfY584nNZTr5pnKoCHtvEcT4oD+SBfUcuHyTS2VaNYp52+mWYgvu+Tlg67gZ1EBbbNlvrsGWZJdMUe0hNm5XlVi2oPnUUuHnpzlSFbtlvSxI+cRcfcyh3SUzl0ZEzUi5MWDeSVMVtAI0W27nR9ghjGTlSpwMzFAdRMqnIsE1XvL0yzRExglU1cUgwyYc/kysXJK+saZlghXmkOUofbw6qxs03r0DEJaFW6ClqdrYKKo5oiMKGTwnYNpsZzTUKXac4s+ZMfTRp1neOKzOaI+x5Ljy3LLStTLlmi9JiyHspQaBgJeoHD2aWbzU+d5kQIQOVRdmwnu0fyp3jbFm8Njf1qrAAx0dG4Igh08Z5HJcWfL0yOqNbUbefagnbyQWR8urqo6bo2Wl4L1KiJxWZ0bY7ZN+HyHmi9ZmGPedpJeNy7xECU8gxd7/ySXl6VouSm9OWr/2F+A1xxaHO77NjVmjqMQZo4HoGg3JE2xwhtHiQmx2zJk9tkqRNMPnAuWKq0nXRFtnf3zr5kyy/Zxf6TN8+9NpvGhjA8pOQNO+EmW9KkdW4/Gi1jkGuhom22xV9hc3gfF8vZht4GS17jaJiOpnC1ss3I8jJlMEUJUrzk3wH1wJjgN9F2VJkTMPBqD9VKUXWYTmb1b+IcTWNK7swbPjZ4TGEMkUX4BMJGm8Atan7pEGRVGoJRh6Qzt5oejD+3P5J+6yltU7TmEv20IrZRhLvbYVqWGMzuR1dl1ZDPUbfI4Q7tHnlmFvoDyoi7gj8QQjrJIlJCYRMdlxoGkNUds8nPk0kySgvBHhu7ASRN/yBsRqY0MyS67pC6zrWN0qwDy31HXg3RpLTx/gC1pMlo82rjlWmXWtvZODlJHyWntyvTMYi4+o7oUb9W8HbfeXvjd7fB2QRfJx33g+f08QXDkqXstq6RT+4giWubdk5RIjppcqV4N8hctIm7DkFiUQO+OK5IDgi6lB4EGxF3aB1AlDJPyXWTNsBdHE+3nZWPz2AFYyEAmN35R/xN8UYanTCFodpKdjff+jC2D2SVyOxReoa9r5OJU1SxhzzOJtkmFDY8MOcifCV6dO4DaXaFbO0OZ+XiWaEgDObYnVRiool46VbCylaq7dAKhKVmnq50VX9BJxcpvuOcbw6zSdXQEM608Ivl1FnDdDL57jfavrV2bGnYbMTiGJFyRLCHbHlpr8cbFHfAbFP/ORJPpm4KjXfAKrw2F3MLAnfZxQoMoz1ZhWMYPCOyoz9pqhJ58hQ93fSpafg0/XpVgkLYpSxGgAVYwxcYhwY97srpd99Sni3kDkFM5w6jWLijoDu5oSxigzY1tckOAklakqK3ugsuQttzAC1v4tfGrtNwxnGyVmyYFQJuw8aTkKGgGa/e7GTsN4r01bBA3Of3r0kr8FxEExfh8xoOsuYiTMaOz5Vsw83VZFDeGrMORBWYdb6dNxywUN4mGxsrqrU7kmEvGANaHVWPT9bIuRlxDRt1fDXDQ0pEFG64wG52zV//0gPx85u4V6h+kcG316KLVmRqeXbUfCi9zzze9Yf6KF93qI/ymqH20i46rzZcaG+sf+GBrDxW2cd6g8X9LHJ+Ii20eIZb3Lnpt17LgLCJMCcWhH6P8CtXFOQE9HLZXgIG5HtitXDjScbT3ejg0Jbz1fru93rcxjpyl6q0TPLSgJ7s9TAdDNAcJQRsy2Dquyl/yYE7IpiCXS6EiRbshPRlXlAIflwozrYC1IbpVjhaV9xGgGYzAdrw0oBvbCRoKQnkRzqbjY2O+KnU86r8VrR5NdqJrjoJU4QZY6JzOBgZHNCEER8/R+mdfIyujzLuXkeBd2zwFgZVUhbm9kB1NHiQpXCwMwybOB6jIsx72cpKkJPoOdx6K5mJvBaGm7R8PajSZxQLqRmIwW94fOqvL3Rjr2IzKJbGYb9bLY62UO8qrRu3G2XhTWcQHQvBzUDGeBE1tg16eS+4o87UkszMJRFnqJYEy1nnIdfgKUYTjV//B3xE03pVMtaQM3oraqJpxv8QsaMWfURn++ZMK7j5uFMfqNBKQAKkEccaiSlIYymZ9s00fTb4L7IFyft9ZqrenZsWxb05L7gX43a2CKe1ZKpWuDSbKnemYLI7YHrBvxirGJdNhCbLp0k3qyh+5Hb7J9csrb2aVASXOayPgUaTaie6fCGK58fO1gVoJ9M3P1gQk5EcRXEXI3icumrPcIr0zBAPCeXa4G99xfiFSZGxGWPDEMNA4Ld8ozzl8+jdXSRnKNkb44sXtGaxO+R19D4ZVLjk1TAtHvM+eEdLtrF8zRBMbr/Yem4dKlxWkRwYeLngIOBC2pvvfiOi1aLeRk9GzbVswQnL9UxFh9/cb4sa+fVqqsb6TonSGOY7JUrmw//MVLlRR5YKm5XokqFXIEwBGKDMe0VykndGJmUK4PVJkyv6tGk1+Nsizr4YqIiBnhbpu6ZNMfx1iJNCnFjRH9g48FnSeYbHZCiSrikjyczYUuZpKcFDPtm1pAAhBQc43a23Lxa8Vr6m2NM/SU43syodo3AknmZRzhF9N8xXfaxr3EEYGX2mSrxdwujlC0PRAWVq2gBYGz3ZKD58k3QnP8gaiJS5QAAX+zbIS4LJmUhQxDdvipAg7eAB04VKebNF/Ntvkda9YUDUJisnjKxwe1OlTieNpiAdd+Lh+8oTD7A+ivCxYQLYGMpuJYSP5qxjLYW7VFjBzFfBt46AJnb1YTiD4CY3yce1oWHscah+f/pTpPyf/vQKUr24RQopuY7aOnHArkwIvfae7yaTJ9nkPjCtgLWq5+XK1ljklIB+SpS0Fa6XEfzf/sOHkTYxjQ4Oy2U2D6rRhXH3JMyqD5b6ZAzaZxHy8slL4QtH5jnx3gmcb+SCVfqZP4nzwGQdoYkDOn7JCRMo1t118RZIQf2u1Jl41IcK9EOdAwJlKMz54vCGJovg+HGB4QTMBu1IbWIJAAMK7BarYHDqk5HAVmn9EDNlla9UgFjFjvrH5itmpL4aAxZ1ndxZ2NyKJijqUoqzyzOrjN7wpCTL/l/+++geGsP2lDksv4UYdlbz+FjepYH6ujuRaYMFG/hzzN4ks4+IRojmMAVNDpsX9WsY+p90CFK28DodyltZW93wsaPbM9j3aQGX907+xokyaAgVUxQqKOBeQL9fkBnpygp+AHc0ijh5m/C54YLxRT4ZZYPJAzjU8XZN6cg3yUzcAn+blxjxKMC9dEvyVJZd7FzdRY/Ks6xXDXe2d2HtQRzfoXyBabHb8BqxJVkjBL0X3V4YNNqmiZY54lQnaW2837/Wv97/sBHPL910gGbOq41hDrnA+vESk+feJau1QMDU5jT2OvWjrhKUFYa/ZvDXYfACkV6nl6Ywvzo4P84M+lZudmDBTnbofzfxw643auny1VDpC469xfBMq6R+ifjfbvTVbDx9lgsjIWhTRIG044EiAZqHo2UCK88o8xyMgxE6O88naz2u0Ln83JGwUCYux1EPjRiLhg/sXDAefvdtOUkDcGGbs0CcUoP56v8MNszGYa+nlBlvXUbcimjCdyIx805sSYdFB7ta2U7Q7cmLa2lRhh3j0v7p0gPMpx3G1fgbmKl9z8rPQoEjJSdmKijhEIRRw1LCAB/OTtDVtDsq8ZQqMsoJ0tLKVo12NH/1nlaSemnHAQc8+9k0Du9o9vm/0qneFUZE6x7r8hjbsd2NgJqfrHPFexLaDA2j2CZ/xhYEb/bmgzP48gV9mx8Lp8d/b1UW6t/GF1npH5wmpP1ipSQqodOgCd6nefderJ7EdY4ZMqyiWBS7lZDJvFiRHmeCq3Eg09eQrncFYRjy8Vvm2gPz1puXx7uhuguibHlW/cFq4QhJy6V/+zI1e9z5ykqiXXLIX1c/Vu/vYD/7IPsShEZN36J/+KwNsjME9ptQ2d2pEVT7YiuGewJlqtPfQAo0sqJEdR1FewpB1ecwqUg146ymGsgVAyGz0gEcq+7d0URWvxJ9/4tfRYbC+CAr0hMQx3iLxA2RyigyNHcuiOwXmTBG0GpTfslhjrInUt4RPoSRIHv5QiI+b7fbUfODD/pp9cEHLTjyS5C+RmnxzTetaGuaj0bxsTIGCvI592lRPYHXqERXIQ/Yy/fWOM4RPHiSk35KoQRzTLM4wOTJTm3XV1lXufdVWvCLC1XWr+38zWql/uBnR17xnl5vc8G7ddWLlnHYcRT5+mbx6sURFFZvVZ3MC5nuPevV0AmuaAdVNHnx/Tw/aVoNt5zrcatG1nDcY2tCCViZl/rG8/kPVFGQeIYWX3WiEF8vG4/7/azM0tEIbpDoZkDGnw1g2jtGiGSZEQktN+uth4HPCtthTlFb590mAgzUb1I6qah1g7/XMDbD+JNqUN9LGNsxsTAOfkvjjZpphtdeOOG4kRxNn4nttPTHcYo+0cpWEaSC3qgdH6/GzTLdzmQJO/t0kp5OfK6mZ0XZZntGjZiwa3K6rvkWVPHZEnEfLVkZoJ5dD6drLHxIl89Qlj0CZhFbLHLABu0wHa87CqiyQDI0gBz8D2EZ0/HYxR8hQ/gfMhUsG8ABOdqtNQCo4g+AL3neOBDWGccRnLWCnn3Y0Eg4sZtp6O6PJ8RSm7y6LTFLLdFHvMCF/F/4qi48WKCqawboSLw1rGtRZpcazkWSFUkLeFjcwiMDo/N38cQn5x49e8vZUaj/dfiS7Vv5WzpR7VtUL09Locg5xCBaOaxOE6fQypoqlUYbdva12POdVw/fXg7H+ozqxRsRVfFpOrj7Zto8bn75zYuXL8vmqxiE/KHOpv6i/cGVW19evpg3YwB49fLlK0qv/vLl5d9vxPPmrb3LVK/d2ri1sxu/io+hMGvYATSKN0AgZcVDrLtUcgKZw6Q4oeug8BlMi1ZkzoyIdYHxxZ7iRttqUlidWzsvt15uvfjyZfnJqyvxN83jF18ev5y8unIMf7/85uU3L778Bn/in/jlg5cfvPjyA/oCf8KXP/7jF1/+Mf7+4z+mclUKvz59sb/5b5LNP9re/Gn79eari2uta9vzeGuggwxQ3uQ9TNMzFs+FnOSqiXxE4NpO36RdnoGYDB9QbrEjCcCJCRPxBu6+2GAcqSlwXlctvoT6X0w0QU0LY1CsDrhwc3FsiZRj9Jz2uF6ygOElJq9L2sOCBEBsx/wsA4pFjdedUTI5aZiFBTuhT3JkYhhIMYdGUtg2hQVmcxG7h/BkJKFQA+MX1wJDxJSuC0bZpSTPZn89x0pi3NskIAfGRfraK7EKV1vR5tV42QiwjfAgrgcGUU5XfofFJ21vAIJPNiwgpUziZxvxTpOcliOKgheu44z6uhz1NRj1NRsJz0Y+5LGLsZWTkY7VVD9j5TQ8XzderZ2CD98dFubgw1ZrBlaDXBVG7sMAcr2FwlcvHZmo9TxRChtdC7eeL/0wch8FkFsoA6VjEzVPrMEW19oEpmxiIvaTAGJDqaXCYtlLHDrpDGPXfMammCGtW3NGVNmcOSbtfhRxEXDDc6WCwxwd3zfcnNXKJjZ8HofbJNtYhS/ggs2HnjDX4gUBbsCSx+Y0g1s1bVAMbiR0PIdsgTS2rY9qd/9PXrkAQZaCeefIsr7hgBscIg288aRtkHSnT4p8mgwoxJr76sH6IJwmzpJF1vtP8ikGZ3MNDM28ta3IzWwrhbdRDoVKtntGh1scyKPn96fWzjAl19+4V/1bxmrVX1boe+48Ii9mkoGrTrSmbEE7sTaLWCQFICnAXAGS2H5luWQbgXcQ9hMS6gTED5R0hIBjy5QgS55gvBOM471QlIRDQIfpNt5pTWG5j9ZuLG4eHx83b+28AHEQhEKQCEEgBEkxvtV88bJ8efTqg1sxQIRlw74jHPaRw4qmWToEXGqFw74rHS6TmqExSxzsK3nQ0fwXi8QiKNW7H354EsXUMAHFcps19FGI05eJL19OroAgfuUy3SGsiNOB9YfmdDAjnsa+JrH+chrDKZAktt50hUgKBlYk3eoeZqJ9COT1vBiFL23qhmY/f41tOovbYwxN3NzyLzBbmZnLaOy1J37SBOiLWtxqb9za3XkFs6sml0bAEerVOODS3B3iAJ6AzAV32TujDJd6VoyskdBv0VMoVd7IaCHpDlNgZSU1EttGYh4ccDOCqwuMji7YKmw4Ids8vnxx/9mzJ69v7x/dnVMAcWwVaQ+bvQWt7V2+gJ0E3OH50wfohZZP5Jjmxw7BU5p42T521v6qzL2nl9MEhbMmAcM5ruKD3+L6pt45qhtpySNtYWOOYh0/1eUbX9wWsQanMY2Ln5CRN7Sx3sRDp9ZaT0nPMKUBBpd82j7JJvwg2TiHU27WScmxbdo+zXppbsZuWj91tG/ue15toqarR1G4HHe7IfvFrRYTALNkh1u2gwIgXCAkmG2L1O/f6N3oSROgIhsMq52PyDzq+7/8h+jn+ewZTIs0K0oivCg7FkvTNlHkJfF4tHeJ78qXMLnz3qXA9di3JCLBCo8o0d8mLQDZFSU3j0PugGu8+2GYQVZfcplZ5E5jNZyNO4ZTbWT5pTmCHwqZGBg/ImzTCZn2ZaQ/hJPCasFehmw8iMqi681jNk4GUlKH+UxGMJmXIoy7C/x179Io+aNzJ3oboAyc8pwtkWnJ3CgOtnG9++YoZP1+sWBKoRSjF1jSfFFDgIiMHbYAQGGoOGwOFb21dXZ21hbbbXOSd/P8JEPhdLxFTWwFeZ7ekvNbGMUY+9m7emz3k4xGZADZQBd8uNzn4xRNBCNZAZ0bs2knTwrcg1mV7kbQVXE+rQDzcdrLkt1ocF7kZNq0G02zLjCNdDPD6wT9uUth9MsuPQ4H+r6nSr24l7gM4lTDzBNNqOM/ohqW7qSlJfW+yxYRyBUNTE7GW4f5mHH8qfq8undIz36Ig76dv2leRNjAjqzdQvLc4QZa0oqWfrXL6SgDotiCu+Q0nzbZefgLUQvlDyTXR/T42WhYUeF8VJNZL3t7VLn2uqg+PMcMhOvjSvFG3ANhSSATQ8noBzExD3s7mgnBCo0kjcQqqNVJUukKSsnlvg/WcdNZgDamLrHceadtDCdP8bd8tdXq9sDlgj6xA1Nt51rbKAyMzWffIuNQZFlxCvloV6ujXS1Am1pvmLAu3gRRh3RVgzS+QBXZFIWigC5uddQXESf20TBBXcwNJOrw73n4G2FAbJ8XOTQ6Df1B4eG54LAaW7pP+LloTfC0b9jQfFiJ3u0iOI+diN74VRzP1Dgc0E4pHF+UUEcevfhN2NuFQ6IIE+fxwJswyRQBNuAcJEVb3+Hk7jj/KkM9zmlaNJNJd5gXd9keV05uakAETR0NB4R0jB4I/93zB3c+f3338PEfPDhax6vKE89cn01AZBMwhCtrrV9VOtYlC3RsC/VrrKB/miY0TU2Yi1aUji31rzElyzKUqAPcqlXvzyWvhBRhQ64IXiFvo8IMg+TS7fWpkfOnBh/P4lOoP/Lpz2imjEp5vw/XrZ+hGwUehNevbTs17odr3E/xToBVrt3YDiDDThujtF/JcPyYVeDqdkv8yCbNMzhF8zOmLEZgk1HcjBAOJ6JNNw/xPcbMAY3pm4bWOOFS5iVFyuri+8qUQe/DPx/rG52A+gSajXWVIB5iWKoVhUgnr9DU6kr0cVw72orSqVuD5d5MxOeLk38GM6GuQXZaaTHI+pidkbzH4W9VXQaolYmRYjNTIWnkQLz8LOub+VXzMv1MNRHO+PmOo8ceZCBvg0ROMxs9S0FiiT57cC96wqkFfj86Op90014k8nFF95LTHIX3HzOkbFbCJMiOes2BniPSLMBv0i3Av21To2QYLyAcFmcl+egoEPHbbZ5DDX2ents2Bmp91aDbJdxqmn2kGOqbhFOBB+LEnVLAgb5MxMSfQto/dilnZChgqOVDOtDf48j44fBjof5rBpAVXgeUfQTfYIQayJkBG64WzXtp2oNaR0C/Olt3Hz62v56lxfkRXPm6VV7sj0bNBjqZbAIqpGuJECnyVKObfdyG4+xu0h020YQoEH+JppVubKgVAxaI9Z/z/LpxkvoUzmnFddIKQkP7YD0YQ3MYTC05tRUYtvoZukRb8L/+t2zw/dd/ElRWCDC2TYYrPG6qzT7jhxaDWPdhMijSKHOLdmvdWBhPY+1W3Rs1u8IJfNV7oybTJxJ813yAevJmc0CrNlC7RpG5s43EIxo0e9PJ8FLXCd4ZuylWaUXmEy8mKXR3bmlKFEb2P5rytKJJH+UnCSyHM8HOy6jHxtWHZ0mHr5992WdDav0Bkc+KrGfiwAW4T5o10mPYcuyHRci/8PMfPsCUg1U2El4IJSW1g6EJv9elqd3OkvIebawAI67LHw9lr2GWXjOJwi5CSpR3eo2baFruDLFMgb3x/d//x4j2R+VtkI1GKGESYATISl/GtffF7+hSoNLq/ElyLlISy9Cu8JHfcGEmRWYZ4GXZABZk3vKh0EUeRNsU9nDaC/ICJHsxN21yKi5JT9ZAFrxDl7GtRuxdNT66EanjT1vlN1oNfNNQzdGW1lDAQh73GegKpgnZ8bg6OspKAa9AmRyOio9uyGPqg+g6ZpK64Tyu0HO5mijpAYDdkk0+Hh6ShNpnaWeKqivopwVE/gDHt0MqQ7iYZbIe/kX1ePyiEs0IDX2+uyQ1zmqJKdQdgNAW22nVVBT49r9jWR/ww4JtdCB8KfFsy1BBZ87V3A1jqwkuhos4U1FOor8uMRiv5ATTZVbQ1vhQS7/cafV3cnTvGUnKnuo9Zjz2hcV4wzC5D/cS4/hadDi8DUX9M9ITcXk7n9s6M+zNbzAR0j8D5bzzcby3iEZqKCREH27+NtL1f0YCsfm8Lm4sWy/bzfH0xjfAq8Zx8+Wt9gfxrctbGZtKy9g3UpQOyfqsMKKDtJcld0fIt5FFPsu0clYwadLUcQnGaEGOKTR72Lw6aHeipnFBMqAslQmsEY2MmjTHCN3Qy0FT9IRJvCwA1RGU0DnvYiF/Glc1M2ak7NndPqfZIv2teCG1cn7LWYIyx6SFb0PqlEMAOX3eWG/RzO5IVM0ezNFw1E93IuTUMhLTnLKv7pnTYOIgX+ac5zIsGuWkY3E/j2eVl1WOeoJWygcydKNXytlL2UKwSvAEbbimC1nPF35W1jVb0+8pne3p11pm+F/9ibXLOFH6ORzETqNSWNMsFQvjwYLN9DO4Bpsi6br2DL41g3nBti2CcN+i839wI3PMRcFtsEDdV5v+0EmbFqHfzYn58A7/lNV33xbKSIsbCvsWQclD1PR18jdqp1rx1igW34P+I2CUt1n15z6T4+I2SdHAwEp1aHx7RhpJ+tAl5S0DxdEn0bWPrJunU2kv8loO5uAk22GesGTwSDp5Nr54cHD3MUwUF/laRqSZtEcE3wqMtYVRgikYMW4ZdV2iI3BRk6s2ZtkkJsXKLwMIHLbbMNUu9bfDKnEsFCwNEKqihHoEW7LMgamqo/fZs3khI7eaToZh35VKhlqrffNY8OIR1tuEQiiTJcmKNtgEG2YLZmg8BnO86Zi1uXEImcTpAgnSEVW0NaLS+iFoxcjn0L0iH5OJrG8XC0tYBg1jLbNFbbV489KrK1sDy3ARmwjYk5lJUJIzfCJjQEeziNJbcrbEvlH2hbIUzCXKUtNvaoWqmbZNvMBO4aKNseXxLUNuRKvRL/UYm7d2zs7OXrbjW/BXhZr3l2iI83ILz+mXW98MsunwXHwCREr4lMGcT+gbfcIv48FM1oNmEqyXjEZpcf5yK76l3cxeXYlNlC8MrVUN8nRWaOznSx49HYvQIi3z0WnKNCHMQWHun2uR1dT2CpJgAOUsUWRj0zF+w5w8JJBLjU9u4tLJcZmGoiHzUoET6okWmpd6cMvMSy/YgHOuTECTaUbXgQYZluKOFG2SXSlywBrLUmTiICMNczSx+ezus4Yb8922HVV/Dsx3pKhuHMrgU9XZdelAlrh+vcKgdP7eKs0b9qQL38cdVaoYwIB/L4j6k6ESkZSzC3W1VhURN09VvVWrhIYKMNrAg4qONAlfn6blbFSVRkzlDdW2qUN+yGKjXp3g8ChYnLAqRHKh8MmXbv7T3/7qP0RH332LT3EY+lC9z5XtdpujvjUWaxE2eODo84N/1MR6DuEkR/OeDntWhyYqaw9m0RBEjIziLtrHJ2s7Nz7pFDfv56NehHfeiKFA1qGEa3DyYQBGbb+JeXhZ7JSJj+FU13H9hCw6ouO6B7KCmIz3dOC0OmTvJZNKo1lSU9ACpsXGiYamAM8nxXffniJaqE+oANkBCGUnDJEXPRBg2ulJ2Y4+Scc3gVg+2YJ/W/RrlMwGQ+P3YEA/YjFSDHGthgTL+1fRw2wM6EwiWJmTVI1w8eq6hx6qL+DQoyV2T70qG60cxBthfckNvzYsEOvWIFXItzimWPQQH13EgsIysHiHQp99xTjC8D10z7AVuYtvMBSY28IllC7JeQlQkUTeQhZeJA2vKA//IIl4PYF3mcgbFHdLuHXJArudH2bgExZ4tcgrFtCXPRWk5EuWLV6mfBuVZwK+rQDsEVyGusMjSvBHxjIhNxXAqmzSm7UtiYzPueKVK2ZLu8aBp7m5peQIPgj6QsLXWs6h3kNizuoCRXnr6zo54uulUgQPdYMVYmqo9qOYM+i09xjulo5yxz0MvdCIJE0UXCj9XORvI9ax0RIQFOrWaH8i8FT9xrMdToTpeYPCAT988OTnRMN0JjYcPZls5jbdYSL3SzAeiQEUdqN5i6nTEyPHOo/62QQk9PNAs3tes65IZ5GgYfBSS4em4O6+mOKNDQ74ZpV0VN5mS5yKoGRXymTSsClg7oHMbJpPNwHcsO/oIMPoBMwsRBICuGGaV/1KCHCITax65bl4kkxSYfzVy0qps5QSH1qVElFMcpHECSMXN1Qb5Ki0WgtUEVugpnZ9bZ2NkjUXYiJKKmbNnHF7obD4fNmuRYOr1iJCNnYurM5tYu3U2GB2Cmd+XThNRuoMVY7x2O6GmoqglYNv22o+YbgE9Hjq+GGwtZtrPSloIfbIbIGVZcBuSpolSJK26BgZrZiukPXeM2dKMfpfhTGd0fWaZQpnBsX7TCu6vq1y2mutr/u4UzMzxu71pkZaHK4wO75xIq2TaLLmAK89vD17mLjusUq5qrtFpDEwUF1qexlAJnbaWJnnNM1MhZ2AbCgJxGU9jDr9rxAmDtIO0FY3RUrA40heYR1a8IeX4XccnoEKvQRKmnIb18vr9ukR4pJN3ULDYmMoS3E9Sc/RE8c1hEUySNsnwrSrcXdCZlMgVaT0joRPxmk/gZOtSTnrFo5tKSMSJ5RiRWbH5J/XqCFCHuPlJgrTIBtOSyCEGkrpQrFJJvjbXB74WeunF8Ia7ydYRxLR14514grLHa3Goed6pLUqNtS54iFHtZshBVuTZ0kBwVzwOH6Qri1g8CRvs8DiBuejXjaIpOMhKQXokuvZPTnOxlaD91MkPtIVkEUfNdBu2xb3UhVl+mB76ketwaMRyjrBYdhKAnF3p0df0sP0ML0f4zJZPhoZskx0KE8MWBLm0rgqeBuGddA0yItt8RC+6gfG6Ky/YeGFe7Zu6Umr5l2XxX6c77oYwmH74yBY/0iir8B6ZQzDQFyZLPIMAyM5AN90VructNjY3zISHIsECDXGgYEY3L4dpIjSX4iOfkhWAIGOwNR+HVyn43VzBAT7daINUgBNSTPjdz6L3P7rMXfwDiZx2ezVdviWkxecNbRiFnN2t5dVSIQTmAzvnQxPj4nWFgiYEKtmVFJoDAAPqeM95+ljg1uDyqLZPQyqIx7nbJtluWLLjdBCa4ZYvMMVk9ZZjPWS5avp+60pP9S1a97t3aZNQ6+xLfWbFrt7iuM5vYqvbLo29tLayHIO74QQZmwxWcqYC8oZqywx8CfqiOFi+QK45itKszzGHJoUhf/FvWyEMaD5C4dpfsWB+OM4Fha8263o6vZ2bFpF0LBug6SD0ZOsIAvf/8n/SikUTpMCRoGx2KXO2wq64M0OjdpI4CNjtZogTvaAhc2JUGgyrcAcR7mwAm0MmfBYjm/RZTRstGfdB10jQNh3IbKgfRvq07niOZRnJ/ERvNfkxz43lonLe2kpLWB8ufkFyrabaFGQ9V7J0ZquqCN8cqBG7LBS6UiJxcwLieWYePFOFlY3DyZV/gUwGNjNnXSYnGZoptkox3leDVFHhAn0cC+THNhwYuoHZqkPX4abw2wwHKE5j+ntcZpnPaxkOGPWNEbLvKAlW903D4uuj4tsgLo+mURlAoMB7oXRqvFNiV++ChQjMdB1Pp2CNDOE3kGcOdGCZcimTKw2B1IzV3tsxEwoz0vMAOol7sxOV30Ogh9ODtvz0kpQJt5Tzku82CAp+XmxxlZrtt61KWsiD4Ktzr/mr6Jj9WjELMyytGeomNuTDx2BvF1jVy6HCoHkAyunbZNvz7yXcxmgcaxsg43YjGbqYQUQysLigi5MZOwgogI9S0SI2y9vhqwGQvGihVwgDzwvQR3wAlx9jueopwGfrWiIm1W+qeI7yqiPEkcO/sgBIp0gkEy5klFBtw7/kEekZSoFbbO5qREks2Yu95bNZTfB1IVmWyJ+t15TGdCbQdMCvjVjtxEOLC+Xg7FHBe24/XowzEtanKZAHCUyastrBYXDxW2IJvhzX9hFb4zbxmOnNac2B+AbwsoBQQS4TwuioOE8r3aIMtYJQ0AVgu3bwaAYzg0MT6KGBySDRqEIYtzZFS92KwRUhbZA506HFWCAQGN/IpJutd5EQIWVJgLhvHwgf/0LD0ROA/w0U+aJYl89HFQN+4EsuD4Izma2wJqZgc+xncujJlmgmDUoWy9XAlRYPmcCzpszlQRNg8g5w5Sl0VY0oiyCknJc6EWpBNVFpeYa9d6PmlVwHMwq+K4zCo4DGQUNr6sgTcC8Gc+TNmUg8wsQheCJa1AF1liJLAjQZSq//nOTqSgovZ16GQptAaIgQD/zZvCqLs815x6+bP5ojkIRidQRFJjBtfOyeFlZjPlDDVDDgfW21l/9J2cOCUoxZsraEpjAUNYWV+G0ZIKspCzvhfNWiopxQCRMTpPFJkLG+ciw9kSJ+joCtgW6WiBrAbwOh7aDRo+NYNFj4QQ3VsGhx7VBoSX1wVyNzvcJi7ujJqPTisKtUlu2wwEGJ1ttBhHSJzQR3MyQZQwxW4vUppW5kui/XlW0Kb62O2Yp9utZbgQ5A5jwiums07l70TMru6Ts3NfVSETyXXskdygB8p4xYE6JDBem+rzJDnA8v2QnVQSkbGXNX/z997/6RSR0NjIv8+UL7n1+s6ZxT1WjiwwVjRUws/h6k4su3fy0plWpsZGRNIN6G2f95zreJtKSlXH269AGRze01WgEIX3ixK+WdQiqzO6OVnTcYGC/VdL4uUxDAIvk3Ioc/MzYFrgTTV8rE5+ffAXfHOCVGJIA/u0xJFoKc20ZI5vtVMlApC+X3T1LBkIDqu6DcBV9v0HKBflJ6zhvYJaG59CLzKjg3VO12lV05vKf4cqUECGsTwjcQ8OEcRdU7bBm41Meitg4gK9Ay6oulvj4XkKRXvAejkqo5glsTtQ24aqjRcpJWsasClY92B2QU+A//l/Crnf+4ACARYd6G3pLNbw7Cu3DKltj2zCwP1v4vWGBOMay9UopCb+CFskbEte1r9so3qXefTvtrUEQCOyPkRtuWECOvNUsWCatjDSzLs5Yz4uzaioWPOUHXhXyvqMD6aXdHBUgT/Mz4XMh1JNmEJS6GpgEvEWo4abnri2cPB6OsOY8B0RphbotYO8pEduLXZK/WTkEa/7GiZMIfYB88sZRg2aTRe68bBWkzXAnU2VTjgvZMAvk+7x+v2lY5flE2O2EDLNrbHcCj4+qKzdNbZ0VzsWCB0f3CuMGZxTTfgRorKMRQfhg5uCBFQaa4ZwdQWYCDoin5lllWgTud5JJd61LlKixMI2jhHFw3z/tFOeVB7XivTK4IiY9C5t7GGqLJ6Ylu4hrRSmopw0yXMM0nDRlFnl12w7nwVxGaqc3mlpnufXlS3p8fFm2r7x8dXmLrYsYVrx0x17cISxcyFFtnxaCDhwb5q4zc7twhZZ8Ja+dD4bzM7aP25gnEkdnG8Pz93Y+5XunF6/lzuJw1tagCNgeEzbuRLLmdle+DU2/DrT4dcMo9rVnf8pJOcXYvp7B8uEzFbKs/VN8f5pkZj40xtvKyPK1s82qvEpGX8ANrCQOaM4ZSP29GYhpzXIG+zTnDTzDaKFNe6rz9mlODnu3IvGndHzbibaBQLd1TB67A2UgCB9aGBEvGLH/VGDndDqtjG7lD8vNQa0JqYWNkd6MtqGSGfHKwnrLgI2jD+ghHoeyG0CsV/8kwm066bONJ5FQOt9109bWeUoFMj4QfcFEEQUx6vhIRH95ScKkf3yxelTtjquXoQ7ha8OG4bvVGYXG3aO1ARn39xpu39Wbao3saAAdHq3NeBjQeRZVc/H9r39pONAhTZmvoeZt9midzG1coQY9425rwDp5xC9fmPQ5j5qXL2De5r8XH9vrLfMmo+oIBtoSzTkk82Po0HE8rxHJd2KLxPyB4l/uUKDMWqV6qN+3tkPyuw1r2X22aqaumLuh8vJ85bD6CBsgFPzcsGA8AtEcax6Zv2jlriJ14/EgXoL5z6Ixx6slqyHwzS6lpEkDpZIgqOP6wwQxqT+wCT50XqNpFGkVVTCpi7o27Jg+/OJaJ+x4lhdpRdEkMdJ3MGSGI3GQw7+oEzsSvvze5nANdjLHJVhfACmh0dy4s4msVzWlozVuXv0ITkmKCGGWtiIRRcr9LBJ/UFgRILeleQLRaGSUr5HbITAmbMCCCNl8m2jG7WqYTppNbfjtZYXkyG/ClhzvlNAHnO93ZBzQ2IGPGMJMLWNPterLSfT4rsMarR/eyM276P+ah7IzhmM79jGBHcfqCaW0c+haZB8UdUJ5SLsYT6KHycV0ROJQzjfVhjkqfghTDaAFjAp+6s6ZtoRTHuduWjPdVCBDKNaMfdqcmBmYa7bB226EVbZCVJeRT02Y2Au4nwP7YKWJmfpToidltd0T2D/e1P2Y2+VtNoy7ZbwtZC98TYJT6/zpZ2bqG7Gl6PaDJY6WqTwUARJAyMfgCw9k2jL8wUEUxY99TNFkx+IWlfEW3icrq0BSc6J3aH+U5yezKW22HnWCqQCaSjbpO/uZ68URt4tUQx9Cz9QChKPk8wB8PNZJ91cXIo8i99oZ/8yUjcyxjimk7+WLAVxey0PU+XLMYBgixQCO57udpEw/utG6fMGYz49332laHIVqMBuOwDSUDYcRtUuUqh+xJVNulM5ZtX2U/RGODgMfx/MYZS3hSjPimB1Z1Msm0SStoAl8MVoQ/O/YzbSzLPyfGIafSDs5pRjyMJhhUlIaAmlTQnRsj9AIAEQhN/x8Dtye182aQT8Wh/1YKaJHJkOdB2J6BKN6qAqhuB5OZI/MiqO+INi9DvPBEXbESmPMDxPS7WfVZz62IaItvG8uRrPfkoTbUjp4y7LFjDsHFORE/giccuRBH8jpbnMTJ5jru97uNaL1Sgn91HwIcXn5Dj12E+WJaOaGiF07Ecz9f1cmwkoX+GNOhH+cFWskYvMTBeIJbKtV9XtPP1+9ZYQOtIyfvZb7k9Xb7U8CreLcNCwYR8OkBQeK2vSX/w9afiCv0EIEFfzZ36mvRE/i639lrdQ//e0v/ywi1VSYTffXSDrYLwPjwNVvWDDO0y6R5XumAsinnvdMPY0UgRy10XGQ7PCAvHyBkzV5moxJccFREdGeQBxXuNsSwLVHzd6HT2lJgQW5HF8vYM4oD4Rw9MhUGogyuvbhR9Hh7ejp/uFmZ9bvC34tfJ6RqWtQDYPuz/NjRwH12xpBDerZiLF0d4Bg+P0JcJlyYQ4+gHZvjJ7EqpjaaLU8oOSGEniPmxYgfhXn5rucAPWeFPFWlPZcMMmcAjIZlYt8oj+M5QZmqTcKXNJDzFlrvoI3EOk2XCI1iIwiJ+l5aRbF8jXiphk6UBiqPV3ViyYiWNfsTnRhORcZvmYvUnyX7ZWv0OVMoAcNF1lqY+hqyTbsFxpogYLJw79OIETM1pZNZh4HwyTTa0mNWCEwuE38zlJhb9ELDHvJZJPUkxepYU/Jmo5RuarHY5IL1XDl8pAfvOnX9tSxksVGgqbGvIoIA2zAogzfBg9AbbWrtsVVhqVYy44ZCkC+/9sgre6Ti9z5YVolTdKwtyIgVSeYG42YSnXmjFv4zw7NbHe4Q+eWcJRFUwd2rzYcp3lxhrq3F+OTV66Bi1NMmSo46reIoNuKgIke5kWqfucghpfVUfr1TrTdkvnFnXi7cz8PndOTPzXD816hfQOJme9jjIZmkXYxh8MBLDZnH/xcT5cIhdGl7EjwL7/Mww/5t+C5vvvoEj0B1heaAtmUMblSWXBh96O1Bo4vOiBNlwtqP9i2UGgxtk74+A1/DJHXMf7j+DVWQPz7FIIJqQlnUBsarZ6YRUQ1kxOv9hoewRuLGpXPRl7L4r3IadhOR6RQjwOJyYzoBF5QGXrDF3vsCc623mOk/8dda1EPbT6fPmhke5G9B3e9PUpggZ0Jre76Frv129+M018lMluDRszC7B0t6oleznezmHog0poVFxc9kunKfzB+Twqs4ujojcV0vICqrwiLYAHGH4wlrjsq3Rl3XdNEqJTbEbO5tYX5uzDmXERRlCN6qEx7B7cjEYuBo+tWwLoEHZD+OWr+UVrkEYBVRdLvZ92N2BgzNbVPxy6HkcGlpM1/hE0I9lbaa6+TxtsEKhsVPHfINnN6WuXBBRP6aDbupEVTl73YftUuMQgjTIkoJNJS/DsWqTV3VOVgudyXMF13himcxYAnz9eTO8zuomQEUkLvHI8KQrXQE9hJYQoBojzBoI/A5ITsveGNr+AwvHtqBpG9gTDeRBdx4IgKSTWqbVSNm1OjgwmWaTp50ON7gFTfWBxG9xgUC9UpMZxNcJ8b4OKJ8do2xv2fSuz8NHaU0YJTeqlQFQEooT3fIaM3+/FRyHBFenpkPhrsaQ5wy9f323Y1ZmYBFD5pPPYVhKQhaWVqzx6GESgczw4yya49quVBfWKpMLVkb5DubFIOs37VhIsWY2UbbWg6hAGLpSc4k65tQF9nCqcILdrjEcdkVaRFCVYXE5azGRzshFRE73t2LyiJbBAMU/p9hrTvgnIFrdPtAteaKnFKlMcU50Fm9vPoYL4koIMMoGGiq/JA1qaKdOUM8zhy4ucK+tRZC/UyszGJkPleT4FKXsPRrMK8RNK2RB+f4vQUlib6Kkj8g6RNY6fr8lE2zmCKrm27Brs8ywewxALBtmk5E+3pE1pYDUuwrjzQTAidIU3kVLO7qRdVgqHPgZU+mGRVBuwOG9uRGyoaJWhAGl37MOoX+dhls9mYgkxX6eh8Q50YiqQ1GyPDd++McGLmy9fbjMIi640huNuHPzJ3cxkT9evef9diS+sxJblFjHmazsohciNGxaL/AC8iKJMXbVs1NH/wF4iqip9L6egiks+7zBScZEvz91bNAWtv7NptLV7O0zMYMIstNGp3FFrikCUvXJDN6Oork6Wqg8mUadbrYntRgz4jWsaGVmNCBgvalt+SPkgm9MmeKVnOg+NLpcG8XDDBvZzZZmvaqx9uR4qxGXm8VmNqy1haDUMzyXAhGwmGE8PQsyiQ8DG1P6vyz2b8fkELRbKKH8SV6duJOEsKU9u44SZMRjgQFOruDpD44U8zPCOWbAYx+iT66MNgY+K+V3uh8snErE0+J5GntwlfwcJWlLtLb6Yjvk95vdTeqeDOs/TSBDA/9L7KNmcW96OwLiangQ8jg5gsmTtMOZP8TJ+kCy/3Rm4NiqCJJ9QUD6NTJ6mck8CHiDifVqWtg9Pylm1WA6S464ApwZyaMfzO8GfbF+BxzSbE2hrC2D4AtVNnyyM5tJly8O1Ni65eE0yUSuuTFv2wjcGRwD9/V9tjwUaoVzEoHCTBL9EnePCBDaLHdatmsygIKQWZHpcpv3c3XRnd0gF5vn+rOxFo94BuWQrH4oaI3L+DMfp3v5rB/aV/vtlltfwOx6nbnQKbRrXux9M3cBhdvTZ9s+v45aznW7HAs8Lzq3A9zKDcG0Mn6Z4MyNVk5/1rnWu961d3O3kBm3nnKmBc5qOsF71/vX/j6o2f7HKIgfd7nV6aSrDNAuZ2Vu789Kc/haHJ0X4Eda/egA99mA16vd2xh464wPShfzv7qZgLZY3V9nc2WSAayPz5/xnhUxwG0MMHCBXWid5GyXTm7/4En7TpvQ7jUV/bdiEtnNxnknpOqcjRyUWElFJngM/ntlmoLF1Mo3FBzM55UMvutV1T9SivVs7xpCr4RIGTvpmM4PIhyVgs/cfbH9/4OHVX1Vz1bV73ht+Lk2rFe5K5nQ7OkWuAQMVxurIiPalSHUsDH7ddoMsXah30k5c3zQqJYAyIE4f9NFd4L7KYkc3fYZJZDIeGteQtUpBPUL93kFFyGYDilyRHCEfhr8cgDyZlWrCngJEmwrjyjfHKh5QROw8dTn2M9Md4iWttUFdzUwKtEILQuGH6yJrKjbeINxmIOMkztym6atiQdgo9ihfy6Od3o8O7Dw8ePPrs7lMRQ8S0IHFJBJrxrrQeUCjopn99lKKLlEY8RZQtqVlWx+T5N07eYAQKQ266EhZMtMgU8D2x0LCvvgsQqBGVHKMqr5ohRIVVqXowuzV5iHiin+UoRT7o881JaOFRQDLeLMk/6nHnK1vMNF9zdLXAC84PfbHDlxG3A/9V5x084a0Y35LmYo0gl37kUm5hWfhSC2p5DNMNRnxJrFJuVLmE64CW4cCkGtyOlslviKFlDzBvNc+GBKlVRiYfVdxqmPV66cRBcaOeqZssVvitgATyFOAcru88lixoUSvMgu39y2e3P9J1bDU+zgzF0kZrTOI13EP4+LXpJo7GSXFCz5a4ZGGuZvXtUR5aKxn7ln6qfREb+5PiPm8YcZ/NvWhQGt5cnoBgdURu5o6FXWgj2V06CNkvYePkvJMepOVJlU9B7IJrUfP48oVAUIWgenSuov6RvW/N7j04bFAsIzFNZANssg2nqZCzmidh10yVvfkD+EgFem/8nDbIC4XWK7Izqi3kzX4lumq9lFi35QUt1kJ4zXJKtGdJ5xlaVDctmnr3RPAvYNVlvoYj4GNw22rGdeJHeZZV3aE4jpvdoRzb1lZEsWrEeS0uLkkZ4VrIV/lRmpwCGvwgYG311bU8rQUaoXUUOzK4HK0ANIR2bXR5sHKF4PHBhUdQdb+SquXIw8LVQ4XFl6g7NM/jYdJjaq0j4u7wlT4BrYY9MIVZmLj9vAqe7Z6jj4JG46iuxEjRaYgWJDvARrNHiULtUx7k8rPeHGTNAd/U0wZMW7VOMsIt/dt5rgmrmK1gA1bqkvvQhs7fF9weqz+bMaQgs7Ay2z39QpiFnt323Ge3C/cNWQdbyCYlP0gtirXQHTr5bzccFcuGazLmKX+sZluRua/mC9KAuAkzD8bNqYgwgf+i1CWH998e+1DmfjV3rIinohZGyKRyosxcOEtYjjqJuYcajuNB/XCGo3Xlok0tODgFNeyGrixXrJn5F8ByVFwVdeP8HeE4PmLvnuEEgspwjz+c6Rjor8VzQHbZr6qkO8SbRBk1yWq6bEXk2NWKyJOrFd3LRmlJLr5Jb5xN8AWjnw1mBSrnYSLfRNJ7ykxy9QSmBPDFuk3TbZ1GyB/8B1do7LBjarmutmwqhm/YIrouHXaIhj8y1oustBEZIE9uCiNgXbsh/qG4hCrrzjE2NMG8OqguxckEEklOSoxpinXn0eHtuH3sZTuTiSQTNnSbpGc0QU8dEsZf7Vz6+tjhilwHS+FcICpx2nPLzUA9BX10Q/t5a++QRqshk6Y/V6FZNFQvffO4z0BX0BDXDPGsoxLjnVUm9SIVVuM07Y3SwYBiv+hHf4x51Z6aIrVYO87sI8ZCTdE7lMxGlz/Mz2SsXDdSAXsY7lEbbVLGlxTjoUHO7lsNWumtl+0m9PvNV9P01uCbQdb/pjOefnOWdqaxSjeKyHuts5viHl5yuSN6CHS7Ig9co6vx9AY2Pv5mnJ9+M75x6nTi9cJuj3YvG7LzYI/k6mr1eP2bs+T0m3wwgA6Tb/qjpPtNAv+fT2dlXfcifKrebeRZwr5i9AITqV3RkjPdkpPSkni3aOrZE3uHyMyJx5nBP2QP6zqDoozheILyJ8sNVHmBKsJLiO88QFc/z1kJO0N3paCnrxwNOvvaNl0yPoRo+9kQOIcTGsEuctKrNyiFWEPHJKU7+MIaRtJ1OaQlaeDC3NjIlCd4QNLbLw8Q66cPm8onxs8XZ7JZO5WgTRI612MISz83eLTyuP3JltyFQnpnXZDDzESyxtlzmPfgrPJyotNnyn43xr9uJ92TXpFPFya6c+RnbuKC/caBrNOSEWvRAUDTL5/MWhHFlBnmwnIZgfDB7PYsE19w7loRP6aXJI/BiS2lceyIpD+HjKnnXQ1zACg4IIiVC+HONGF+S5Im7iJj6qka05JbTw9zhcr26lhF9twYvwxIWpKQPYsuddEzJxgQRAMJFz8yudVgsVmnqVqOjZ72RYaPECrGk2gHn0TFanoRuNdx4gwF7CXXzQ58L50D3Ivc27FCNAZC9mJW+jv4pekulQx4qziKOXorjLcdxLtuO3lMioRfSUGmmOsE8zUQUzF9r23beHHx20SivpBXGpwtXq92H8SZ5hus/qYtnLFh/5NDTxxNl8+Y4SGxPI+8YES7tsX7PHhjv8NRLfiOrDgYVTAYkjSXFWHwHp2jR/lpUkUnySTRhrC466EYmHQKYn0BNwvYJ71ZlE1OM5gb+IHh+AF9zlVGlUGWZfn1wygdqI9F3NZGuHJFhaPDe0rHKzc19NlvpydlOyrRnxcYIfzA9AuDr1IysVCWurwcO9ELNZ0XIqWsjEjdisRi7BiTGc1bfoXHU7hGVmoOABwabnDc7pZ0uZfOGarRJiysCDhDdwr6KUV1/0LGe/m11oZMKDzIKeIEZGGtdzRXZPLKdYO0Fv0BrQdXEy077sUpXl4e9EpxUzhKKwnY5rKSrP/HtJvUm6mX6a+XoaKhVFaBqC0vpdvWDCvPlqdy3FDYkLfWzOuullCPeaCcoPfyhRwByWfHDtEenQBFR592SAEzSU4nIoHpaToaUHy9Ymc9ijSaQqMtbdGtjoMdY4oMm3aMQ24zGuMUmJGTlqoWChZRrB6qIJwGE6fSilRg3LjGa4ThjQDcDcwyw8slvjOThP23/4UDrXz/N/8bx1mZ8YPKFQR08iDLDzLXcexjt2445xrbQtrCbqwM32ivIajLAwsEsff3NdPia2aNtjZXU6l8RtWql5mRZIbLnlM+7ZmRtkVMYoA/uOsuYhRMxq3ItOezo+iLIAcqxoEdL5NtVldhsA9nJydrsFc5uz8WY11rAXiSfxjXPWTGGWS79SzsELUZGDs4ypawsOO7GSKpgUBsYdXy3Pl2X6W+gZ3Fzz9+6RXYkSIJznGQeS1mVGP2JrXOjH9p3GqsuNHY5UZjlxsxlGU9ZM3qgZGcKWriUsUNn4+5SfwmYz/0q2g1Kx9juwGbxmC/4ciw63PMGp7ZSyhyksM0g2yTIvoFwNZhmycAuDrTNOZnCVP0V8Dli/P1eaTPHF2eyBxOcLY6HrmYu3BeTEuQX5nHUKrK1GUvt1wR6XMhr/dxAUXsg2SEynTJo9rRAbWksm4BVRQg3Pw4Ajhn2LTFb6ZDs5F6YuKkm6+DL6p6HgIkY9tUNN4foJ8acKGrjTWOg/1e716RAVL2resdy878sU8dGYGZ1hCiGw/TwYAk6FO4tTWCYrO47E2AJtBroU6Mpiie5Nb3r7L0v8rS1qFwJZJk9lbiNBO4eLn8b0hmXp8nQudI42k5/e7bokx/NMVEYMbfUkje2kJp6d38x839LO0c5d2TtIpEbHbkuc3T6+3t9nb0BHgV8aAqOkrLEov2Z9UwfveY6Hdl9PKe4WOreIXX3B4fQ6Ryknl1IYHwc+E96yeAKz7rzzjRSGOUDwZp7zXUb+jgHS5QB0+q3gIAPgrdGAAyrQcrv/l1O5s0r17b3t5Gjen2NnAXB+t9OP/H0wrfrj/c3raMa1yYK1eCpTRuPPa02laUtBiXwIFK75P3YS6rTooZLvOpPcUPUDcLlCkmcSgh3TnecMrvTsiVL/joX1ov/tvSUEnVPeKoc9e3RUYry2zFxoBHq5BsehHelph0aN8Gd2GBHRX5qWX1Ydp9GMxLxkKQiBkxVqIleX0MwBnxAC2xWI2Qs52KL4PZcI3Ss4zHthO5NuLoRJecDIrZhJzlGkfncOwNLPyKqjosdwwjrqf4weqc7OifAZC2CXjPz2kgbKrRKDdAZm+7fdeiQS4+M+SRqjhXmRDPSjoQgbeqPIhGQVoUeeEXEDyz4W4Comt0Mbfe4c9K661VOH0BSSL/fJ41JamhSXILLgJ5Z8RaVZTGYu3ed1aKvLOE8JlUHyt+3PzZ0evnTx+q9wxGpglYk5GL7q+XlZq6ocd7RXKCneJR2HiWjfAHIFP20wyIElUY0EZbBBVDCd3nuK5BjDFyiTYOAeVg0zGRCmhuscSziVHgpmtgDUvc0yFgaqf2IbLzAl16jamdm2iIQaJzJ4U2bDoZTnAQ41I5G/NSwAeo8AdHjx+1pwmIBVCJA18aJOHMj7TqKim9NP5LhjFOxMFIOh4I723iOWhu9XqWve7MKM+zyXrG+WwCnBHjXt2mUqy7UpwqL3WvnYEX7fZFyvkSXeKXYjmEi0mOl78RRX1uuLGFRIQGrOQeB+JQzXPY1hPlPOFDBSvvLu0FDw47BETgZNnz6tQ2bFmfOS3D+TA6P9QAQJFeFcd/Ass5ctkXKErl5D7WzcdAWKn4UjbvPHxw99Gz11/cfXr04PEj8nGwK6Evk5OzpioyJP6H2WkKHKPMqvQ5Gar6PQZDx9m43c7zytV6aTIyYTQtWV/xSr24uXUwdp7VXU1SoH+/90WDhoMYdlaXrmdeSigpG5gw3Lz5SSbU3Te+Na2nZ9lZFygfH8VL3bb6JBpWv3ddW1mjPZABRsD6+Kb2pMj7ZA4kIt0Oz9DKqj5forMSLL2ULNG/RjHIEhAAIj9JJztqpgnuGX7jpbGBV5Z3ogjze0PPsP5OGzwA+1t5kk1FZDe0tE7Oba2HKaoIwtmJnK1kgaKo80UyG4lwy3XZzRYw2HouDlP4uiRRsuG7cppyJhMq/fA5hdIz+foprigB6qo+SwZuXfhkVYbfu//Ku1fl3b/DrEKRo8HNl11mlG9FMnk+QYsxjrsCVWePT3Y9MCPMOJqczt3nlQ23NVfSiGG+fCnGe6bxA0tMi1SF+mWL9WaNP7uwy8Qt1kWtzRKTxzqRkkVnIS2D6Bw7s+HdmN0x0CSWaaHXjpRkvGz45y4mvUW1j7LF0yU4zSkajuCjTfUaP74+vd5oKRCLXkyKgYsh505//8X25k/3N+8lm/1XFx/NVfp0CRW757FxtVTEBX/vOkAWYgShMeOG/UyInGkBo242y3R0B6FUqnOOFptTXjBpuGXajRP1qsbtMhiDas+cRA9xd64MJsE5BniPlGTI3gjPzPh8X4Aa9fyx1oRJEPCSpfGv8oUL/aq29QVD6KARuoW/bPY2macLmBCFTllweETJd3VoNa+Ims8pBKlq3gYIBSh1WvH2iNEbBf/+gxw56WFp8Wo5gTYEOSPJYd6zK/vgvoq+LE7voGLh7jTvDrXjFFEPULYus8OPGq9MCMEx18RewA+vU6zzmkxCPUpAWSmZuKp/I7J5CCPacZ+hDZnoENjSdiNeiNZBTsFBmvYgb7qdxE6iI6prsNh7ebHf7SK79pmtEDTlo4JkCxpJ4RRioUDGmLGTnAhk13FW4pWf0uHanJSYvnBjO0ymgUInx1/ZdBj727mFBh2a7eydaqatqajhB6vHl1ng7VWTj9x0/rIMXRf7qoazjPuNzYNHG7/+1HFKYQYjZDX6sfAcYRB9kIjW7TrseclNw0ldex9k8QpP1gOQQZpOHmjf99APBGEJTsYjwTLRyYjHtY7YtK6IRJP3VAgzNH/y6kb3NJzGeDdwQTaubXuGP5h8Sd5XMlPTum0vmBvhcOJOTJ2C7gtOAIZB2qpsNEgmA3qRpiVXERwMoEHeO/kqnUygeruxOHH4Av3nAzRjlh26vR2wNXU+qXIAGsLxTrYXEj17IqVqdoFO2CTF1a+LrPQjMjK0avLkgyPDDt8tvXcR/o4EF7uNgO2Li+UcxMT6h+Ngbu0345GymXDhfYpyIXyqmnXGWcXl6P8GME3oIqiBervJYsdJT/+INfKT0HZFnfMT2GmPJw/ZTdMOSyfYOqNMphXOgcL9LvdPcvYW+582ngB0XvT6ZBBSZP0Mo+NtLCFt7pIVBq6RHYyTny2Qlu+l0O5UddFu7Na1YpkadDHxyKbY1tBaY43p8M9XZ3m+bgRzxa+93ticc3ldwieNaX/43W/KaiP6vEhPkbPoRZikaHGDOx0uKaPqyvPY2vEr4zjI+q/7UgJ5jU8LAbXPwJBSYN7t9HMksspS9Oy1PoCYJCMC6JOQpZ47JJ/FbiF6zQPAEd4y3CA+Cp3HU45fpj48Szoc/GiUTU4aMhA5tPNZkVmxgFaeGSH/AyV85XrQ/7Pfk2VQVGjiMmzUtBJq0yOhqHNniVGSoVDFxbjxfn/74+7H3Qb2vnA7itYnPRSEo+T0FNlEw0RIk6hd84usxDOvRJuttIrQ515W/yFrwJTxW12Ct1RU1ConVlNIOAisc/tf8e4f1lr5t4F3oQkQ0j2bnSxrJSwk187H2qqEXpH0gQVXKOKVapKUVtSk1jqpPJTX5Z1t1g9/0r/28U9Cm7Xx/a9/GXGj0Ygy3W/UbE6xk6N8ShvIObFX34b/X3vPttzGkd27vmK45QTAigRBmrqYNCXz5rViy2ZE2VsVmaEGxIAcA5iBZwaUuDKr9iUvecnDbpKXVLkqVc4vZJ+jP9kfyH5CzqXv3TMAKdpOKt7assCZnr6cPn363A/cO6/g4iGn2TPnHPrLhdbhtYaYG/5mb1bgZ62OF95rtvo8ebV4q/XaZu8Edr6CgbYBnTHAams1fcaJsiBXTBHDuxHgn26FmH86QzmBZAM5cCI5CZuo34DFEeKvwIuT/uUJMT1KAPCF7YUE7esK2fUCtn1RSeGp3drHzWC3ZcNrGXcHrz3YLXR9pigZY8AbGdRYD3Wife0ajWrKJ8+gJ9dQbjkgXFjU9ltrmDc2k7em0QhOYTqQcgYcwvmSRniTRFosKeGCwEb7U1LYgs1QNMjQn+Ln8iN80NyrTMCP2fVRkM8uq8rwyQkGlqNyEk0CXTb1YFz52lqvdxNsYUQuTrDoVJDb+UnNeGI28jCLP7tcjuyabiDBj6/rDhLu5J2ENN4zKgJlAfwdnDwWHlvaQAV/q6jmu3lahBy6asbFSqQtMUgBR4gfk2CGP+gzOLRxmlFuPPJsXbeGaBgD826FEfkXQ32Dod7Y/Hlb//NQh2Ybcp2eenGWQvZ8AldIkAZKp16ddGNgVfqKViyjmGzNmTcG0aNtLhpB5b568L+O60GMITBbNyEmZX6axmPyn0laIa7H8YKxTWxuI39/DVeYeu8Y40moh08kSxZmxeSfW/OYMNXTls9+eaoLTL24c4H6NumQymIaplW25ECEw5sri+VQYXBB1RO9kWonbmarnGzh1bUVy6e2mdiXo1W7GmuxeD/XIcTw2a8TfDu+6L6wqHzlwE2EAIaVdvxOqexEUxt60qmZ7HHhfuRL2ZFqHOpJsLdfiv0UHl/GM3t77ObWHj32G2xaJirtv2HOdjrrj9NTYTUsZa5557GIJQwhgt1QHBr7oYkDRuDh6TnprbGqaaCnjozAqknljN/WJ3qmt5x9NSjQSZMptJ8Yc/fBYzeRUHY+DB+wm1xcFng0aNxZNIOGAnbrYcOvPeDIVIj7yVDn2HV2Fwu8mYG+xx0dTNuQbtjO56iDee1lsf/QKUoQpxxzrIuP1HZbZ5g3S7Is8aJkSkfmIpuCl12Ocb7Oy8l323Tx44wXoPjEruhrolOjXFuctxY5AziEdaB5azs8vjm3uvFBHX6ZTYz0x3ToLJibg4dE35cy0J6qDMimV1JjVJB8uvTyJrAQbAlmwT7VUgbVnbGyzKqnC3H4FSUtDugCudwpV0vokqvK1XfWoqiWIV05+UReYrKJ9exl4Bp3Ctto6sbzeRpPuXrptuvhwT4zak41rt/GNO0W5sQ2venbbTkeTnIkXN4hNzKSCVdxYpg2DQ1TyCk9eT1Ni6TcqTbtvLYb93qW53ejJtFSuduACkvPflZqyz3XKinXaSIK17T0ZLmyQ6qr+Uaefi7v/S4+f1LFfTBmJfeUSoIEFPqC6GdTpyUZoH3NP7SC9XBz+YMCtMqk6nJ0tWuMwY/c4oPe+l6EezqmIpP/9ofoMzIatKzcyv72v8t2inA1pfWUeykKtxvV9qiB1m62datGtDPvuxqybnUuw8QMNzLzpEehYaOFKH57fiOuEyuzeIj0eTSaijfyx17kpq8tvmaBJHyTus5RzpH2XWymssKBS/vCRdOYc6xy9cAnmu5yRU774L5ZWePrISYmqWATqF0QcvwLVTKoeXPNbbyZLyW1mCq3ytD+Re9muZEnNBmkjQcUA0tFRWVOLWxUJhQpiTldsT5Y1cgxuV3r/Kr6zfOO1ZY5lds4KVs8c+tJIANr8LQY2V9v73hIUExV1RMDG49l4eh5YJiPZ1tiC7G2CcNgypyIaxQQtVnFYociNzLnubXOw7Z9HrjgAX45ZPPOtuJAt+AR46B0aVMPdpQxU/4pJkVK2BEw5PGFTSXKU8S+5WhIDo52JUTrFL3LiQGBgrMX/3Jofjk0P9GhUTgnQKX/Jun55zoS7OEo5MqguZIzaDBmUZhJPB6ju0BVnoDEczKYlA6vYWiERqgQEow6SCplkNPq1MjlI1cav0bXXELI7VnUVRodmykdAiyE5ylvF2aqed3kai/d4JMM0yETHNt+RMe1XQTqiz81uTc1iAcOS+lvPm58kLekuCFHQxCiPn5aTO7+117o2w3wyO7Az2tag2dSPTnhpJziMvAFG3Wur5xx9O6JQ4v7R/WeTHFl5LCV0cJ47ykADFx7IWsBjpxPrhbiYeX0GphUXxnhQ7ZdW7+QRad3BPFiAFbl+xrhaxdVXBi88NnWtSDaeP9icN8CUkH9cZwWeT85mYYiYFy3eCM11JwECX4aqFDyJyPlk8rpVJfJKZi/yXbLr1+j9gRy1xh2N1LZhqL4ImIPj27r3ZxLpjncdo5zB9/1UrcFDXwFalruT2SCBYtncjVNgtWh9j63QwMYJdyOdZHEBgaxwX5GnEyIfLOGyeJs2pNOA2/jhtPS916eFXpKMJJ2tnw8ds6oy+8IWPgFJcULFyiRrfIVgzqUQJXNkiwjD6OO6DV5R3cOHYdYo4fiUtMI19YB+bSnhgu8LfUCBasamB8wxEKLzjvgPlsZxK62ZY1JD7Swv22HsbCtX66eGKYlDQhymvaZYAvEIVAxnN+nyaUI9YePOrfg/sJnkh3SwpATgug7QU/VotYwFHHP3gFh97bF4UjmNF0I3ll6c9HN2tPrF5aXaLw/8dM9eYVLdZVxv3apVaPcvNhrPLLDpkJ/hNoG7jDBrfmskbQbnW3OG863Sd8SGdN7cue2aVdou7Un0RFVVP0kSc/OGUZiQY+jIVCxbmm+plqvnoHmNJ9gaJO9ES5Xap01Hw0A76BxlWZ2GCYdaX3L27IblrKRXOrczzvOx1j5ahK4QYViIR0nIORQAQP8DdAIGLm6XM1008j7qMeVXZhMth8JJFpxJkF9AVss+LKcTii635WzZPJzzN6IPESej2bTPfqTOgUu8XRex0IcpI86kTlFrOZOj+vlmys/Azi5gTqWAky2JR0LYVO+5UwWtrWWJrmp2J6APXcE3NGmcUYmpqH+sqySCTk3yd+CDFZOLwNliZY34MTWnxlUWyeM54ehnp7HZ7piAvoSBmYurNrKpq2otahfzUnFa2zcDRZuISRMRHAL3SyD/iBJ1txkbpTteqJZdtdUTnriTUwEJXTGofc71IetU7bbFaQRybGZ+ImtzOzdsp3QwnFLSyVntzxLh9gG/gn3hIwtNiBeN9gCUXpTIrYDlnRCEMZ/Q8tJy/y5aCJ+Bnc3S1+jDKYwnB+EkPzkjNPfTbr8S8447I4QKXrbRW/wNpytTgPlWbLpi30Gzy8HBZBEwew/hU2Md9BZADtlFj/MKtjcrM1ByMmFfP5Ezv48+w2tc1svRVgB2wWJOUuFAIW3Mvmt6t6VWMpdzMOwAOezrObRCSdESjCtQViIovCbWVaep8Oq3e125TLmq2qM72n36j62WpZ5UbXb8XLUJ+i0BU7Fmmqik7Z83Dcez5VAzHrjbg4Es/a4n9SE3rJc/0lcPs2LROWMO+e/PfEat4m4fGC+laFAP6U76oWxdZti7zapFIPBpJEay+0e61yU1dE5F5o0wKcrWQgI6XcvescmEDdVE4qt5A7Va3dAWCZh3heiQqo5gUfsFG8tmT0U26+tTXxtjv+h2UfHgfW5grI9MHp/eXths/XOzDr8gVqfPfct39wUBkq4p2DbLYdIKGn5zeJHzxCs3yDfSuvdzasqn3wxHJaJLH7i87RX88+l4FNHiotvQsCQNgMHfcb2CKtq/VgkrQIovJigdttN12VJQTOyaeynWJC8EJ8gHqneBV5ZxGEOUj3SX8OXr5vr3QT09g0z21ZdN2m7rY1jaeJ5zhvHW+ZsEOB7XIzo1GDXC9FyDZDbU7oQnyidKwNcpW+faxJTlLbOF+Gtz4NiSkDVV2/pMRUJWwu45Z6e13t7u9K1JxxRhr068Ui89AUkVzwKWf0XEY/kd2E5pvaczxOOmru9pnB0Vaua8MUiSyiiyMiAWCSFIoVwHvvJQlEQbefJQgPLJ9cWdfx2LOeYOYT9lgHvXev9In67UqZRGUPqpBoh05iGCOu9IdMoTxj//Y7oo16q0TINuQ/USjWmTOM7GpgtWaaBNjVSjZBphNo+1KJWphESDQIlKK1oiQaa1Mo0rkSDG2rINHcCsopnTrDsg8uRLbvUkaCQnJM2WDklw/eICsbUk7Yu8+9Gr1x36nmOd9WTIfMozXNeXNpqlrWEG5NlNL3BlTX433Iv/ZjerXSTaW9Of85Ltc6q9e6pv1xy/zcvuXk3mK/Fu7VbTOjpfrnL/p/eZZYPfegq853dG28yv3nwIvObLXiPNcz3tq4xIYAzbQ5UbfQrMcliW3baZC0772GGVRADOdadK0Xd0amqjTpWSSYS5PWLWVV1I11gK0rPvkmoFtQdnW66xfki4auLtz+MMs4/JQqtwv8nKRzeokoH6Vk0wyyw32Bu1TH89eff/xHE3rd/whSS1DEWGcgncZWWIxwjUG5Klhpzy0wtXNKsqXjh3LqEKuXi/NKF9S2s7Mf2pSvpvNij8N6hgSO56IpWj6OXyj8Iq62rN1dYS1W/i9qjfJBwg1P4ddWx9tVIKaQjOetwR3uDL1gjjWek+w2UQ7ujiMSPVIXziFPrRlK7Hf21SFWXRJxAp/wxS27C4IdAoA/jS8rERIkI4MVyJIs2CEwOVVdccqorhjBryS1IYqZ6eyLyLwtMKOVxTbLs7Q9dP9BaMJ7s3vQmkpPdlJ4Y8oEw23Xh6aTd6ZZjuPLbveVo7X6vo1a2KX90J/G03eYSSqKjvK6Hh72OCkvb5Zw7xtv7HXmdMAMLE+2ac6IHclRB+T+M1h2oHAC5uUDxHXMIRRM4AOdxxHVq4Y9xlMPDFAGxjkVkzwJwulkyekWZ/QrgeK1o1n2zLj39Yu6MogQv3lS4k1Iz6Chtg0Xtb82lsm4OwRLkeEDs6uOIrd8+yaZWOUhho5hW8KI05I36kuF/+f4P/4ixpUDhjC13a4d/fAkznFUOCqz/+fd/2IjKi7iIERuzGDmAAigwXW8l1RtfpcUd6e++i74CjInW5I/1KEV4VlUCaByuFx6oDS5WXlf0OnVjd7G9kGCjFkK+5byzclSXIsPoCvfjNDUKnmNjY23tYTcZld3okwsgKEhNpiksPo1GF8l48LjjdjSJX3/GJ3Ab6YJ+61anxtYdx+cF9z/FD7fgnw+3ow349+7dkCU0T68DKUCWtA5S9G4xSFFTG1Ivab/fe5PC9Xs3aqfAca4jc0X1rM+GRVpVnZZf5Bz6MQH10LJrCFRnljdPG2t8W6+v6lMDEm4BjaI9GgLcSswOuK5Nc1e3Wg/ck8W4MnjgMDIzhxXCRWVw640uDx6oDcKYgJYzWt1jXpwogEQXjBNYblGTkphihjTdVCkNkVodeJdSwP70LV5B2GH91XNEZANTOV7rvjF94S1ugi7b0vUNNiueNyoYvBroFt+yx5RfCmu62DB2Dy+g3WE+nalka8JZUEVTUo4BC4pmOyCKbn0EzEJnXO/UE4pS0NRmmH92ZklPEpdBube/psvg6/LuaspZtylviSZZgrcCyQQRDl+SogBoSNv6eJn4onI6TmFO38FPwsmScLKch40UcI5DaBR838o8oZeLqpfNBW6w1tyquC5W0gRe9I6XebWCfVvTnhQ2blhyhXolSJN8bo4swK9VjGJgLEVcVXekXPsmwhRGm/iMkhktR2X6O/E3/kLvHNLlofoHH4o/lylH0iDJ9XP6k2JmZ4PUeE5/LsPpleNMtKokQsGfn5LKT0Jr083oLWW/6fhSL0RmOVOBcEHFqdeqU9c9meXrWFbDW72GdQW6K+OGGtJB6WMZMnV3ms3g0in23XhrHb/7IzLXWqcllT5i4zrRlLXc2yZemo3NbcbWUle4bSHAlsujT8M8fGC1t83E/4xrZXyoJRZaScFpgYCxqHaM6uYYBDy8FCmDzFpcpDI61FdO23weiD0N0ST7tuSwElU5WF6UqooceVOZZR806f9o9Ww5KAmvb3TMFJyfaFW4UJqLEvdONQkazgSQqD/hPZd52+2qj7JFTSEK3WUn2NKoGWGMItqGU7iF7vJt5y7XKSodlVqgEqsv1/LunIh8RK3FsN8XWVdXo48mzPaUpK/EJNMUZBn3YQ4k51HiaWCPijs6qkQzSpyByXzCl6vCowBrJdYl0IBfPUX/zMQUga3XTwDMr/U5sN5hERs8IytrGvrmhJAnMv+uz5VuNwOWNik+ef70Mz6gAmrG0oDBTYpKrK2NUEdzmaH8WhLPEMXlb8MAFFgFZ+oO8qNBvRYguMeYmnckEMlS1kThJnA2klM9IEwDPhKslfllPxmyWyG+VifYn7LNAA8rOpn6G56A1YjBRjbIFiX/dyBzFyTM1laYUIpZ3dWd3OVBzQGy5NVhXqrWkm/UH1nLNSBTHUngPMNSC23uaFl0qEhqjawQpqkGvjCxCJ4FjnWxkNYVDpZC50X7Uy+CM/Xo/eEAZDg6F9u/Eq1WpthshfROv3r0eYKVG4hKR+2POh+uwgePWlu1BxmAUBzEp+ft9gyYzIGtDhLsYf6qQc8B/Ws2HZraagw5x5Q8llA5MXht+hCYVAM1FhxO6CgrBM5eLDqL+MLRpfRXEHVX4gvF61M6cs4ofDBuxxdAmJW3FP5m0jyT3MhMVvuxp5RNGqZUTmOjRGw2qQfMCooILaOlXd1kZhqah+vD94f3zMZ2/ruZMnDPnEIiwut5sPCUzwcNU+a+W0Zbpz4MUwxNK9qzbp6NQTagff6v/4z+8v33/+5sNKIPK5ZoS7LJMnRsvc2xWFyZDNhLvJ2IwrWY8S+5QJY6GcazMeVod6g+5kFQkp55vkxNFgwhr15JLMIXErrPGJU7rnyOLEg+bukyQF0C6qbZ8SbYZPNa10WA+k80XZ5QTMZq+++/e/F12T7ufNR+sbPyd/HK73orH3RPVo7f9JbXe1ed91YNtgoDAq9xP347SyhXTHvyYv1YGWjMIuENDIWA1wr3Iq+RlWjNAiogYkomNyWNUoJ0gRIqhGVGKDVDvk9ibyfcZoknbRw1e8Y6OzI1JJa6PTPcKDvN7dWwbgBJX5+kNQzppPCR2H2oP5e7/KCz1cTQaQjNZ+xCV6RpRz3Aw4iw5XqUhykax2B5KRXY1fWmWYcg2O2dCijLlMWoSFtp+dwC99qvsl0UIkFQqopLAN9t9PiMSp58jifZ68+rZYOf8VY7K0I70JMBgqO6JPUntoTeP8vP8ln1PJ8abQc5P9VzeDLgJ9YUQs3IJB6Y6HWqDMm+9slpADipYQiSxsk5/yzuJ7qgrJIHHwsi7zw2pRuDHlAJlGLSfnlQRINZdJ6Mq6jEQlxcIxjkF3h6kY5F8aHIrEnUfu8NT+Kq8/jr7OvMqFf1kVWwKi2iYZGefQMHBlXbF1gVuFjFkswo2o0opzQNn6Tw7/Ab+BBYoJedABcn59s6SqkuVjIqEmBgQZTfjI7sKU6TYhJneO9lb3943HJ6C5hcCfInJYJeasDFzli7CJcMnSPcSAwJAEEXNwmkSHXx4VSTrsw4sr3t9tFZHDVoJnx699GtohisEB8S9SnWY2UMy49Qgo5QhI7+OvoYbqAVrjQdra9gXfJIVhCMEnn+YfiZkLqFjiKAbXh6sGf5ORsQZBpkE23NVot3JMqOcUcIMu4MFccCROov50wr87AEzcX73fvdHpa7Z5zCFM0RXvoIGDHhCDhyOLhAk0FSX0HPM2wxSPpUQyZaBUSdFfDPAboOIZluG6JqKiskqlTJDveQZtP6dMp2/cFgambCbujExlIyO8BMyW3JMn1rDUE+maQVdtju2D5Q0synOnD4ZJlzmUJGp14qZpEp8I6XMcP3ELb1WqkytSmd1ouvi6+z47uk2YpCqi2jFJkO/TJqHjj5tQP5pFUG6Y4/cTEzkb3fnb1q0Wns11aZheqEhr+znc06gaKNlOu60G5uIeoEO3NiJiBXkVpaiy1HXCb03xT7YWqtItobn4CxNXvZMaXWT/hLLulpzngOxplIbFigNfIuY50jh8sPTxaPKeqz1aeNrUfJJYolBnU2Vpd0KUMP6g3p1HNpioR9PykxjDaUBYQZwylbn0HD/xMmhJPVz65M62qHnyupz5/7NE9xVqH5S78sSXQYMw6JwpkkBVtgqKNVTR1zesQgiMlLpmMBZYkayybyGqMqNEsysRCNs5OdnnOdYf9poAM7FRCyTIfmrD0omeJRmh/KpcLvg0n+TYpfXWARsy274W6ViYbAl4q2JkREXzBr/rU4XGT7GtCIsblj+DUPBN7w4dKTGhqMN6/SbIACuYctRYI2TOcU3zKeTPMyJdnC2jl/+wWGaw4Brv46Llmr8EK72wnu+RyoCfZG8hsLsuBX1nEkaY81mnmxMwZ+pau8f4CvXYFFvcArcwWeYiKsY+hdae36xsr63oq56Iqc3fO4D7KjvH1FbwYAaze8hrS5hK08jadm5ts6SOP+z4G1jxA32BwjBN7HSDEJ52njFJpIiTnSXIwIru4GeKRPq2JON7rrmxFBKZoCJsA1mKEltcojrPxN1y/8VzHqHvMpCdkhfeywnv0Giuec/0biqVhYwEHox+JMcQw0w2BP+K/HqSLlcEw+d5yEVQllrPrbL5/sfXpy8PSLv3ly5Frp+w1aUHY+00jUV1574o1+YelHYckrCa6Ztd3G5xZPk0yMN6i0d54ZZzhxHM6aOQPm/FklJsrCIGPgKAbNspwgwgdabBp8talA1KOgG114jINs0DgCvp/ff8Z+XG3dzjRsFRWmc4A9vhu5DTDvhOkTvtFzuCRpn8IRvKBHskU9javz7iTN2thEzE8MS6NKS47dr+MyhBVzL1E8p7W75qop2qqmaKiKrqJT1L9Fb66c8t3ygB7ChqfJK4NnkT/wHJi6677FfsMxqsckAFeVT4GSwQVACi7dvX0vV/nZ2dglOSZPyWd4Py1B/LrEgxBUW0iuP7g0ox9yBmDKc8N+BAWWdKVjEpmbToyZCti6QT6hGc7Rl01jVg9tY7m8jz++v3t/F2NT4OfDg3vvi587D9bvi5/79zY+pp87B/v3Hq7Rz4393fs7e/Rz/f7e/f0dfrq+c+/je/Tz3t793b0e/XxwcO/B3jr3sLvxYJc/O9jb6D3gz9YP9vYecL9rO7t7H4gG9x8crPNnBw829t7npx/s3vtgl2f2/sYHD/d56r3e7sMPNni++w8+2HnYOlb8j7dv8owJOLygEzUc53nRpp8FQRLg9mvZRJ4p0WnDCbiy9uTLKaplD4fTsEoUZgbvhH6kS69NrDXeBTRt53hUYcUxhscFdnmobjCjH+QMSsFZBN686FlgM167DkZ0FQ7ti8/W7eD3zIrY6h3MKWOZD2FPNz7oxxvKCOzK2Ecj1IoCp9DHsACKzFpbf/j2X+E/Wu4memZdochHflmgXjjGytkRFbM8ha5gWeTaNFREZVDEw0rup6rjKjqQjebQvcC67j0Yrj980DJa2Ct7+ek4LpZQe8x4l8+yQVuMKq1Eq9Fab32jcxV9utuh2EBY6GjERcGEPu+l9H9jUt1OisJw+fGnNew9PH14Wj8t+F5m0iQF0qcz4GYiVIVH/UTYS2krKhWN6Ms4z4gZDKM+zy0MdIlgjdAOolczWoU/cTCNXzOaCeU7qsxJI09wByQ0Id/yj/xRfJHUK5JDzm+hK+qWHeHEgPlYDReiiLqKgzbnCxrraBZs5hh4KPMWu6bCE3kgZZOZXEIfFr+uvH7nuawROJW3GvyzTDM1YuJCCOeUXRfDCW8KpAH+Nz8uCroaUO36KZxFFcpJeWptMzoEfuhVXgyiYZqMB2U0xvy6IEVV50laROiL8CFIHxOQt/No77zIAcdKWKv4aBJncNQL7jJLLig8GfZjBNgPPdjOeyTGxARzqoJLI3b1nQWdfgxDBe+sctafpJVpHgr5RWg1CV1x2KNxO2o6A3I9xsrCdG9lwE+Tyx10unHHshQ35owaz/as0EdtVogvPEeK7JVq9Xnyqr7VuttsPdTOvHmhTcCqgtNCmTV7xRXla6+GwC0sIwGBHl68/Q+yr6MJE+OjCZUAkwBnA8Gg2SsdcHH/+uN+bgwgA1I5JOh+VCVnWd2g7ITyav36I+4nsKpEjgmYhAH7dP2N01Hij3d9juaLKdEw5Gkk6PwDb7qtA9adyPPaIncYdFmXx34TH7B3oXoCALgKcKRHyGM8J6mpFoWxJTYzOdLaLkLVTUts8QWG4bf+8v0f/xh9FRcgYI8vYVqHb/+BfKrg+T+bz3e+0nepNoDCaJ+jp7ocTbI14bfGcnym2E7dk5SjimyP6dBNaCS0BvQuZfcK1hioa8INjvocrocx5otMMgDA2z9VlcQXioRN+rAhGCtbjrlGSSCATWY1KtCryRy6i8/SslSzOAPphPy+Hxu/NwWLa31ZJBT+fag6cGsD03BLZqehiDxr+pQCg5Z2lg9G3+Cmp4B3av01y/Oh7mSD9ZJmBr+wUsSqCCvby54iG0wve6sPANoa4V9Pq89qkCmE2G5ff/n+X3747z/9U+QDysT0+jYC6+3os/BQgb0ox29/ANooB6pvAcPYuSSMRTc69qiGO1kGDCriUaPZQgQiZBk5EqC20ghPMJ52UzPkn9fL3ScDGOqJjvJyvtoKb7r6+ATan1ys6823erUUUNCSnbXmW0IUQVyA2Cnq1rK+DMPM7mE7WrIeBKNI6J2J38b4DmrffNo+OhrNFdV2EdB7IfGOk9XIaJwGXYYVK0Sf1n/k23zChmykaU4M0pbvYg8UiK9LFfJzjWmKjU6sffajhLF7NfC1jFgNHvucJrnGlL9TFPmrfex0Uft90KeyHXh6N1rrRH8VNcxsy6lQHgp1qA+cDa3ky+ntr2MlWtMuguGQiJ9ulc/jfotTGc1zx1gUDraTeWgdL3ygHF933p5ldY4pqC7ypW7AqzvX8FMJynihmH3JoSjTqL8ifX1ZgcThaEgmIA0nPORcFHLGt4Q/Cm7R9fSMcEzlY0QTrDjQE3gG09+IXd1D+QY6yhs5GCYaDBENCVowv5W6jh5Faw97vcaR4HtnLOQLO1q2CqzN9pyyXauvsZir5ej9nnC1mrt3wtdKuC0YflsuLi9Ha/eoMoLhwQ2IshcDF2P7b7pYpAW1naqKT88DrBZZ9klr55gL1Ed14xyaaSSU9ugeuop+laeniU4B1qase6haKTB9y8qj6IvprFz9bdJ/in+k7MUfY3h/hCrLkIsodSm78I30zyhpJ09bNnXcl2KhQLkQr3djx0aP+RkPxnYj3BSnnypjiNjjSSg5TfEK/8puiY9c+z9OH9UoMEltAVFeqhMBPstJldxXqyKJJ97j0/NZNjIDVvFh5bm5cg9xIUut94zHCfJmeDy0kGS7xqI59XkRn47Kts0s0DgcCWPmCuTHW/Y0LOrPi8Ev2ZLMf3cBjeU42geoItytyKgLhMe0KjtAUUMEgRghWsz1qeENCjQrCB+piqrTVro5tI44b1OWRVU8Tvogg30DYrEVc8+qBQOysCXPZM8OdG8lD0soQcncfCwL3N9LWXyRnsUgXnQJ2uw+W7KCMPgKdxe5cSIQ2E7oSmyC4StLQiswlSYYQmErTibpCLjrPMun0yoeLbAg0/wXaaRitcgCq2m/YYrmVYxQqBpaxMcwWZ4wpvAE6YCMk3LySdaNjr5JoAk8HccUm4GGNFdhMmdpgfCwFy2a7OqrpD/ZwsSVp+U23D0lGsD5TX52Fn6Bn+i/JtON1rHtbo5pWjiziDGmVSXW2u5uWmLro9l0mlMcNXBMjQ2gE8cv3d474+SrqTxG3abdrSBAyxiTL5ot8xbuplV5iK5qsJ7BZrQBHEgPNhTzZ9d00rDZJh2a+7WEo0vQoyCFVoKKIukulxeJS85VH/c2e71WmCQ6cZ9BekhtFiCGz8nSjPaetz/QChKHKjq0GlgONF7HF3E6jvtjKyMt89cXnO4HUET8pGRDLMIy1Difm3hrh8SqQUoGo5vtTBhBzvPZeHDEHmAa7H729SweP03JMa6tNhnTqMtxJFYRsipMRMQ1DpLbbX+c9wWq7MLPNi9qWRkv9bBmTZoAwkTWle3mn9drhPngmAzHDyl6pK6Ea/x695LJh5QD49fIDh7Bp0/72NN9dHlBdwPxjz2sHueR6qyuVPfL5xpR8FpisyGqsgDaMaz1vTd1c7iKnu52jHy7PmEMJYGPOdMgAh77exYo6YtPMAaVzcl+rjzXa0SkYxUfFkkJoqSIi/Xrefbvb2iPER0o21om87h8LjKXwcMXa8de3j1mL+9v+DtouQwIrFWoJHvdgl57xzKpXy2iKh9JcmFUPRpzhruDi1riD0xvFWqENwc1mmzEpP2jYQKQYQEWNwbJWzvQYsob8tpMgvu604XH5O/ZXl+29PXGIc7Ys/WlQZZW3nsDH6JYivf7J/msgPPTubKePk2zGSCv95yvDHrefe8NAOjqZbhy66HhlcCJ1IZmFjV1Uow0aqICh0qfpv7e0WyHzJam4C0TpSF2XW0F6p7+SHnRXA72JtnGfsKcY5xMV+f0lyC58hNRXi/vVk32rbmF3n7UrGM/02qtVKThZGBOSQNFOePBTrmPJPDZZ3SLmL7C7vVe8pG/17N4IKHyUfJpzd1PfJrhztnWHBUrqZjV6pBXXc/0vQ4yWugzE1d0QFGz0C79ygow4qNt1HKZvIPFR5Q6a5fBczkVSwzu0C6SaUEmtxSlqurBcqTBJYRUwcqFrU4ys9VNJtsw1ZqJhky7lsS85VZvEAtgHU3tGupZ6uuurmbiNG2fC9MTJG3RYvMzIXUr07Oc3A2tYIPVqm1w4sYXyiXYfQbMRAcPnZkNMNRGuUnVhmdNMRNCOG4TI1GQJU1Qnznt53Ex2Jcigv2oS03NEHH82+aVjBAbfItBNqKVifn4qIvlfRjW7KqJKjDlN00tgLDtlCIHIgONFNkOQOBdyN7QB6o3IquiGwaF+ppBEZ/tJ1NKa016PMmip9lhnCUiF574izkf+VcAvNhbQsaQOY5uati7d/GPfPrFRVKM48sa+VEqxZtHpuipOQMv1BFcKhcmnppA4qCX+DU6jOrnK9Ga2Jol9bBTs7BQMok5U8qnLs42ApUtDQuNbpizkMEDApOVw6RgrDef6NMZeh46oXXttjQGTjBfhIzgu1ESD6uHjp1UW0B2jKVxKRF7ff8GZFXzZpjJZsREg4Qwk5mXdIzhbp4Di7R3ngBNniZFScOi/2o+SjG3RZWP0E8rYZ8qWVvnNB6PL5fueOrdU+zn4DV0QhYl4Ucl3Td0oReh1KWk7VGLtH6oy8wyLGyDFci7StPnRyq8iTgLslJYxtOUWLDWKvxaReXw6gSPBuafrM5zrEv2m4PnLUOJQP7NgnCSYiUfqZ8iu4h5jXN6OegXDVenMXJF3Ig66RKMlu2vLX2CWZ+mWctsTYprCbkaYZwHp2nh0blmEwqw+5gfR6WxAYCi2Fah3X0BvSk5zjwTSMS+M7x/J7Q89KFxivqI988JQ6yKPvYsDQ2A8FUskrMn2QVcG78t4mnLss77b4W36IA9/pFxsIAEAId5PMXCRHQ/pfQpC9vAPcPRQXE7yzOd3a4W4PFgkmZ74xi4V77t2PZpMXQVrgxDr3GeeFoKL+TeUYtqwdCEWMfmx20U8blAB6TBclmqFhZqIKlEFNlm8kmU5XSIRyi4Ft1gjgCkB2xd57AIOKbUjP00joCC9OPCfPSJoTQKn/utO8xyfbhanhbptHoEv/r54BL/Pa8m40d3/geXK8Q6SGkEAA==';
let WEB_CLIENT_HTML = Buffer.from('<!doctype html><html><body><h1>Chat v2.2</h1></body></html>', 'utf8');
try {
  if (WEB_CLIENT_HTML_GZIP_B64 && !WEB_CLIENT_HTML_GZIP_B64.startsWith('__EMBEDDED')) {
    WEB_CLIENT_HTML = zlib.gunzipSync(Buffer.from(WEB_CLIENT_HTML_GZIP_B64, 'base64'));
  }
} catch { }

// Server-delivered Admin UI bundle (sent ONLY over WebSocket after RSA-2048 adminSig verification!)
const ADMIN_BUNDLE_GZIP_B64 = 'H4sIAKm9DWsC/+V9a3McyXHgXynsUpoZCzOYwYsgsOQuwCdMgKQJcHUKLgPome6Z6UVP92x3D0CImghdhOSLuLBPlrQ+2zrFre2L9X2wvzjuIrSOvfAH8Z/wD9z+hMvMenRVd/VMD7jUIy5scTHd1VVZWVn5rqxX7/WS5L1t9t4nIWMtxx01o3MvDpxL9gqfMOb6yRh+brMwCr0d/mwcJX7qR+E26/svPVc89cPES7dZW/zsOr2zQRxNQnebxYOuU28vM/H/rY3Vhmj1w6Yfut7LbdbpyA8/nSSp379s9qIw9ULosR94L5teyMeZ5gFtJcPogr3KAMXmO1o7N3YuvFjO58J30+E2G/lh/fpme/xymd3YPL+Q4Aw9fzCEITvt9ncs83i/0+30VtUMo9j14mbg9fGL8UuWRIHvsvfX2mura85ODn8EFn9GE3L92OtxLPaiYDIKVa8vm8nQcaOLbdbsrEK3bba2Cf8RSKT/a21uNHLoGHqOKyc5dlzXDwcA1Tp82Nkav7ROZr2z0dkyJ9ON0jQaGdNZ7a66a+szpuME/iBs+qk3SmAusGReXLaUydjpec2ul154npzwwBkjwscGdi5ifIr/5qaZ+mngwXL3octm4v/Qg2+vw7f8wYVYv612ewfRGsUwz/5qf62/sZOnEBvYHBjElzZk13EH+SE72ESheQ2wRR8JLMaO60+g1xs3btBTHetAGhsbjgZdv58D/joCz4cfJYNmHF0QGINhlKT4C0CJAI9+ClNpt65v7RT32mpna3ljY3kTSaW91dgxaRXBdZ1k6MHqus7a9bVeAfJNbX7iqxxWODgSNwq3fhj4odech+J1tWQCocAUCqtIiMhoGaDerIbkAg5WVxUOdNoutNuAbaWtzFZvCxZn5MQDPxRYWDexkDrdpMAqtb1Bk91UtJ1Npo0bc92+MVfbq6ur1xfbmMgN+0F00QRe6kzSKL9tnK4EU6JBY+g5jG4V4d1CcNeyPaqtXO6pvni2uelAC0yfO3G92Uy9l2lzNEk9V3Lj3iRO8P048jWmcjEEgmoSJ8FJ2HiE0205wFvPkTL10flATg9JsZHbgtp+j9xL3O4ByaWdDLWXArXaMhJB5hhLCXsXjC5HQD0ndnNQAotY3Vjt2ggWZcuaZbuinNgx2X5hkOF6joet8y2XZ5OC3BXBtS1TtG7sOdxe5x2x7+pMA3/v0L9ABSN4BgvMsQbdx97Yc9I6Yr7Z99NllN0j52W9s0Xiu9OPG40dTYpo4/R9L3BZ4HS9QB+uG0S9M5P9rNqZTymB5rG0bhvYD8cTgFd7kngBUIXxCHt1Ys/JKSilGogDOki/dP90Y4S+sWNudZ2ANta21lcX2/dt+74n8hHcZ5Ii2zeYCrXtOyM/ILEw9GI/zW3UPAZwaZtSB9skgRN7fDjYg6nfcwIdyyQLf2d6SfkyWNAMTK69tmVH840ycbCqXuSoa6uicgQIAX26HwlMSlLaom2h+JnZ3lCobMSvGIPBO0x6x46SSTfHYFY19lK+hdIIJrNa7K+bhklRr6dV2ZDz0VGh87sohHXwmkE0UFLPWL12p9NZn7F6upCav0nyG0QS/cRvjqIwIuJaZkf3DuFH86k3mAROvMxuE5BOAgxNNrLsslVtl8kFudH1trobilReqi2z2s4gKUgti/Qcx15TkVEp1RXx2o/iUcnS5LRE4wvih3JBJDnOW54cFX5bjO2GueG+9XVbm8EbM/SAzTwGgQAof2kn1I3OZseZQah9MDW7C7EZG9lsziUb+9QWNm4NdbiIBjB3gKwUuJvKrDJw0l/tgHacn+71vGI+sJglFsnfmWN2oAV+3WJ2kOZnmAYbBVDXOmvra17GSd0N94a3mgOzFRFsOSWQTJO1jeXO5sbyDWXCyI42u97qjRv5joix2vpZXW8vd66DmVPoqN931za9fEddJwxLetKNKpuxBB29t8zeG6ajgLuVPnD9c+a7Nz95D3p/zH02n7zHerCDEv5QenI+ee8WQkEf6K+5A0e8tbxHz4d6a3lPEk5rwNg3X/y3f/i/X/2M7booJs9g8eMoCLL3H8CuDo0+yM6FPp7AI6CDvh+gRuL3/QT0Elb/6AzkW5p0J17Y+GAFv87AWQF4TOCS9DLwoGNJnbR7dG1FKCu4W5D+M0nHmbU+lQ+4diu7zChbSA6+Pu+7XdfzOjtVRkTCFpaXNLw0MkDjZH11a0cwI50B99b66zd25MZBzxOyIHPbECd+j9GSALhHwesvmXO+Mob/JIGXps2z0BmPWf2bL/7m57BCDYZvnAA0lBGoitCvF7PvseEElMEBNYXfPusNnRQUOQMxgBoubyTt3R6e7dNOw/Evxzh8b+j1zoD3woeKJo4QjPyQfAgN6yuEdn0duhOQmqEabS8ND4DXaJQO+gxLRuzCiUMNAwevv0yYQ3QIVAPmAVDTWewBcQELUrTmDz71QqA4l+0G6feeNQDgb774/BcMv/5ghQ89G5jbQZR4BWign6OzTycBq/N+C33p1Gv8re/qY6eb5LZ0So+ybgRAuSaMW+nwreukDj6BdxPYUglN8Odfsr14cubFXhEue4dmT7BmwMcC7OzNz/4VF/d2FAVudBGy7zoj0BgfOqETePEVe+eqDUH6y39kDydhOPj09VcxUIzsnloEV+s+ATKErgj4X/0dAr8fhmC2BAEnST7EHuzMyfhqI5w7kyDl4P+aHaC35CAaDK7WV+ANnN4ldfY3P1HbCIjZic/881yfpYS0F7l52dClR7eyT+Rf8r8obT4VIQxckpRdYzdZ3Xcb7OYt5ka9yQh4W2vgpXcDD//cu9x38fWObO8lPfiil75swV/O2HsAsku93H12/Hhv9/bDZ09OHt79AbSrISc4ARqFLXqCGlKXluDkfK2mPjp8fOfk+PH9+wd35UcwlRP6cBS5oilu9cSBPX0YuceAeGA4N1nfCRJUEtMYXVCF16C+OMFRGsXOwMMp7QPzrpujwbRvwoCdGshi1nPS3pC9mkrAnKPUSbEjUjajsYcxHBxyGX9zJekY9gjoN+bY9B6WepvVaH/W6EECHDgZRqD7hJMgoEdEVEBH0MPzF9mTB05yGMWePho9fxy4XpIeeZ9ts7b+vcOVr1zrP5t4MShztVr26Bg4OTwBfi1AGkYXB0SMnNnrfXAiNYDjj46j1AkkBPyRBWD5eQE2/sIEjj976jkJKsEZfIJrPPATWEVo/rymlBDkFewMbIwWOzqLYVt88t7QC8awIcB6YmfRaOSEbgRbv96NAYiek6TL0B/naMss9kJnBPYKMA6UHMvM9QJcK2gTeI78TxMgwbYB9MD/ToAkJkmjVXshiIB0cc89Rgml5qMeHyY6+gAGzoIOE4k/0DFGfpJ47lMP5+g9iaPROBX4+iScAnV/EvYnIdkHDOHYhV3Ee6k3OGUS+Uv7DwkXVMAy8jd3qHR9+X1WX4KvGjDXdBKHRKE7epdR91Po8k+PHj9qjZ048erYWrQQ32CT734X/9NKaOOIH944gm2F+2yNfUittrP+1a4zRkbFeKrNG7eXNm/ORIqzN2acWGe8zOeQpCh5/P6l7EvOhe/5lr5UMO87+CyMLuoNE2gOpuQXMhh8k12r1zL9vZYxT3KWy9fIv7V3PalxqQZKB6NWuEaqTSNr3iK9DJSdm2xpSYCv8SaTgAApt4GxAqeC//fq5w6StB8Ao5fsVGC12BH1Dx8QBioAYwVFkhPBcaZmeqTAqjVU/7xNQ7Sd3zOXAlYaMJn+sm12H6IUAMqstQEEY4UZSbvY68deMkQwn/n1DMoljr6G2oHQFtnqcQQkVC8OJBUFGM80rEDWge5GChFXoNmT1z9lb378OXMn7AwsrFCq/V5e4VYGwFJNdg8TKet29+NWTcXDpznyCN3bI7c+di6R1YhJ0ZTgzZ8Cd64/7n4KnK0FPBPsoforMg62SWT74Ulv5NbYdJnJ73EYc4SRc+aBgl0niwC5LLDefigH4psEllhpIr3YAwQKZaRe45qRAL/bIt3nETBy1BqEyVADk6cO/bIf/QjYsWyJvtTb3IGNrBFHF2+isBf4PaTFPne8CEbULcAO4PX9ePR9f+ztBgFSQrIbundGiWTERA+iVb325ld/n+l2bHfv6PHBs+NjtntwcNcwluhB1O8DaGBjerjWqGcv8xdjkG3ITMVTFg348zuHzcQZpfjsw08AzE9Crv2jfR7h1+ceqPPUXn7a9YYRahDLMHyINET00BySdPXPzgR1JQzsRJCeiCqUpUhsS7WGlA07xZkeQQ8edA+mWD8FEwII4vj1VyNYFgCVE50GNkACpPxhrke1UzTJCWvy/AW9lYT5iowgUhJIQJ8AcKQqJicg7k/cUQL0x9fc3Ig1vgxx0ValB9wmJmwRhK0W3yMmAaSk3dUBKT3vYycwWSXqhwAw7oeoz2Qbrl92Yed7TliDXa9ebLMl7UsCWSbpEFkfAFJbYsQaTqS2rA+VcSD9oeRCFnzF3mcT0DFOSDYrLCG5h8AhlGTD5dN5mY3vSb4h5Jiwl2sNbS/VyaCQCCPBsqN9gNa+pX2R3eQYDHokBeyoGkmEOa57F+g9RZx5QPX1GvULGKt7vGPClNdKnRg0IVoU8W0jByTvPBNoACIYxgNPwZgToQXRh58riul7IEW4hr0b94ZgNtbRDRO6dnFrKM1ITPHEM+lfaClyUfkHJ2MQdiewwFz7ZOwzrl0bvZLGzZnislx5rm8bzbgSTu2UGg6alT/y0WnbFr+BXVH+mpjMh/kJDBL4MxykQyDzNpFMcTdBB0c5+wMVEhMjeQvF0EIsVA6dnuA3JwIzXPICIYC+3w08d7u0YyvbKGnMkUAi/Of/MWPyLui8LAXOl+os5txPgKei9I7RWaYccKz+8Nkj4rCuN1CiG+agOsv6SNDvBOw4dtTX3MtVl0wdORl6D7y0obEuJUeJIo4ooB7FIL3qNZn8AdsQYLjr9Ib1OojQbB/CD/sGVYuDTqmb1A6dG4B6fCKjHQuOTN13LayPe71gBbu0bRFE3WzRQUFWy9e91rBtPcWHinwPEdYwdWXZQNdN0IbPNFBp0XNNAtR5EF/AfR4cHx6gQlLTlERo2TCNtAvHT2doOq5/XpOgYlNT15F5KjW9hanj1A6AgFHgkRqIC0Tkw30xKN9UIAzg5vv49tAP3Dr2JUdeSI4oWU6kx9jKCruHsqMJ/wDjBbvU6yHXvWQUMgG99YdeHJFjDNT2JGFOHwF+SniHTTEOostkqZFhvwek4rncLiMD17SGM8sBsN3yExr8LpjTl0fSHjV6gN9SBNvN8NyKTW4TYoUGfOZdJvW63mFm9loet5xeL5qEKemlltdnYF6Gd7xzv+cloBlBo1fThmCihiXeqwyFZZTeBKYHhiV39c4aBtbqNiZCVaNQ0Xo2kcpGFH5p8VDHbYy4YGOR6lnSVoVUqGlna7W72s431ffeqfLHDtdvffPFL/6dHRHdA8ckUgQdAGMl4SUwZK4XRuMxECI3lNDoEjSCHqalD1agF9Xj2BY/WsuiR72t/nW3t2PmB/Bgsh5yuefAOqJLdOSkfgLKN2jgXjz00uQsGvu0Vz9I0jgKB7euvfKSXm6VvZfjCObh7qbC0AFNbRw4PeCYx8AsawyeJMC7PUwl79xoNKYfrIjuMhjq114hUU+ZshquverRg5zZIc2JZXZ//16z75yDwUBo4451X3e2N1pZPGRcIZZXKXCXi9GIbYq7/1F0kYvUDGLPE/Gab774/CfsPghKWN5YhKo4wwF5XCEWdIfzBRzHFg7aH4QARTwzEHRaxmcF3cotxHVjc2JlKnIpa6aPBWteZty3tW1yPcWwlRi3Mz9d/eQCMoNSQ8ssEBfoPyeP5YBCktgEPfes51h0rzrL6s3lV6LLwPeQbd8UckX+hl33/IXcY/Bf2I31ugNIJxw8moy6MJuuyFdosKZ85MhHDWMYPwQ98XFI+i2NQ3J7F+jFiR/3+/iFDrid2ZXusXwOn5nCVz2abjK1rTxPA26rxudNt9s7Mjr5kPMYGYvjsUpkQQKjrb4fwND1HuKvJ7EkZNMU+XUAKiFw7hWWfSPfphiUSBsGpy5uZx6e2UdUH0fjYrj52iu5DKDbY+yZPIK1qR6Epwiwk6JXDsPOCirpKmFO6OK8MCeVTZJLmMagkQu2G+MAcr5mH5ORkEQjZPxnUZdC209e/7RBEMgm+Qa7HzdqUz3QXoEPIZx1Qdpgx0n6bmTbVigA0UXFncSwbXErwcPajtknpVtW7RQbW3ulrM181653/phiFD1y3nNNinQtMYqbPdKiG9rnB5QbAttcdAUaFP+rlUxGQM2XDd4dHuUgmfvs7FNUtb0QhHYeHDGmBKkKCEDu3L+9G8cOmBIJ/bcO86EXu0J/bADN5J+xbekoy7ob98C6jlPrhHxoALS672Jn+Wea2rDaIPrP9Ty8KO95ePHASYZat/yB1mfb2qdEkN/vI8Iy7KmuuV6tXmTwsiUQB/lJ0FJljTkUeksBqEltVq5qSZJSqcCFfY2KWq+FskkjkVpjarYCIgIuAbziQ3bK06ck1xQ65I31G11nfUfPtNtsEyv9SI7BeyC1DjOoTgWnyo0TRxgKv3lTONDQA1krJmxh/l8k0n1uGWEJ0XutYu+wRhpnsw9EiXdcKHzNnnEGOXsYkfM3H/Qnkhvr/Vm/gcb3JB+VjXPj8i0m/VhqpUqmowTEHQ997U9uN/fvMC/Av0dOcgZYcWL06LiCSETvn0Z+WEd9HRR0Sl6hmMHhBHAC0iRF8WjAMW3MXm+e1TgX93e80djEUrErkddY2hd/D509Sz10uw5m9Fe2BueSmrkU+hhUOl94H9da7Va7puhbl3J6jmDJ7kwmXSKxX3zNDhX6V57c3s4ZVZLva+YRzt0f44Kz3/6G7T+BT3qR692SoPpjbEyPxCJceyWZrfiIxtE+Eq+L30lWKr578H3zO/E6/10eAwCxxj6RUmeh5M//mj3m1hC3gvMo0dimEHwmK9MRZWPHJTiwtTVETRE7RQZegqdCQ0Pe2NFX2EC2HV+KxzzDFqnB3OT8G3bkYPTrye0Vbe8neEzARLWFCSjslkA5Y2lJwQa2s83elx6DlksaB5eHNc0lsN5opdEzzAi97SRgvzSmyGo4gffJjB/Hfih9C9MGYp0SALeVkBMJg9SkSXShU+VpTsDTAZWqqh82tqt++CbTHSgNocVzcrgcQvMawK9p6qzoTje9ZRS6dj9ykaxDRD65DTBkJMI8BfMaeoijc+8EpXsNM4Y4asG+VmjGFKMw5M/4X2BvN7KJTY0ZWkH65ouf/QZlwF0yI0LnnICD1cCdqMDTZsfxe46xRjYm07p++ggdWyCHQ0yKxD5I7f9I0zxIlVV6SpessRoQAcCRsNV1lnqDsLF9uqy30laI4x4HRZ0KtVmU/fC7lQKkQE86hKWRGmGjnmAuVilGQ+8CqWBb6113YmhInWqY5qRBCspSpqBUJIs3v/5ZtgQfVViDGavQB2uEfcQRrFYCF8KC/LU3P/7laptwv8wmGOX5SKxBtmrmKiy4DqUrgcCc8EFmLcQDalG+FNpimMsxm+I//zkjXIkkbkT2LCyPLzQkH6FbL9S+Lid1JG+UPWwzI28bOqF/HZvjCykSbt1km1UwyoPViFeE6YJPqRSpT0SbbZxYHp08IJ+DqgBDLtlBHLwA+T56/SU7f/1PqHpqM2/V3nbRNE0TlImhdw7TG41J80PdsoY0q1pwzorvyKcyg8XiJyccOaUYo2632ZIcwGCwcuNLt1s51T3EfTlJDVqzQAQsChm510vfhu/PxGSmaAtUdh2OLalYEzazVhk6XcxMiGeBD1/NwyfvmBAqxqgKek3knYljIIKPLRfgepXfYDJz6FQkR/HwQ2iyRaFwTg1zucbqH2GGl3r0PdCahMGR5S19yO5Qv/3Yp1MGOv/1KBmp/yn8wuA8hTVWcuGO1mklxuniCZSZ+kBF7jjVHWkc03V0SCwT7rN25Po1YgiRysKdloQZeiLGwF+vrLDztdZmq72N5xeasE0u0dpM/abwJbHvsgfwxQVqrIBEfjCRUSiw/ujux3ef8oIACSP/e0N3YY/ux9FknBQ8WOTOHuEgYgzeDp1EJa90f5boG3NK5veMraz90ufFXp0FYpy8cZWQAdfgFTYEXqR/e4BbYtAaYYIpJuQLxbV34rs1JPzCq6FYj1ouYjBebAR/rDpA5/HIwaMb6OjiMdLP/1IQAm1G4aXPbGc8Hj5AG0GfnHK/g6Xz4PvNNPbA/gRL4dorCZxqAXslBWOae+hPFUoJhu8hENaw6moWVhUuMWsE4uEEc+MHAxm8BRLFYCrm9wEjCgVn8lrcLkOHU8h9NMAN0sADSgazaZndf/Js5Tb87+nu4UoC3CceNTHLFawLygzcf9LCiOapnjQ/MqZJKQUjLf1J4yLz56ofQdxqb61vkT25TzMYZUsj0Bx7Ax/WAk9UAg97/aUBm5nHZzj9B+j01xexUTQmeKGim6VUSlGLz/93ZubqeBQRiy/+XrzWTOC6xDDHbqO2kx+Zc3WKtg2MlAmMtY2ccd1B2q6RDEAz1JF+0IZmRWu96li3WM6aIW8S1iYnLKu1jZy57J3wCpelCMBn114RdqelPjFuXw9avqucX9y0nmf643F34V8od09ceyVQrPtxBsrTIxwsEgYZ+ZgarhP939OiEMsTm+QFFkL7Q1puWSas3dra+LbXXhSmQO/QX/wVyFXihYxkPDEszO/nanpyBibryvf95j2/8U5JxEYJlZYX+V4JjysuQA7dWL6EwspWFt/d6Dq9jhH1uM6jHjzDfIgpAkFCapvLlUbFBfGUWR7kWeCogg6dDUzN0So5UCEHDV6s3mIE03NFG0TNBoyYr/NF1iHQNkNAu4GjTvknV9t5VVOqJikmbVAKPJoUPSetB4PWuHdIL8QmWYZOW8ML41nJ1ihHhrYYHcsxeP08u6jkUzzPvupRCR/z/DruKnnCXZanAPQ8F85P2PHKwfhCkeVH6q3h88iIlEW695olJGQoCEvh8QocEPsX+NX7VXwvGBieb+XbPLU5nUy82jfN1NAg9Sgj/7YsRYh/UNTe17eRh3ho/T5DNRx1ea6j+yGP27HmLZlioeuMsH0wudauSHNzxqUelRKtPywq0PB2AQ1atJ6tQstGRiyWq6iasYnp0d0shUTMSwuSaVomKWpmC23LFce7ooqW5OHKNLSqupk7QQ4hQLWIS/fpAkkZjJrPyctQPe8vkprBePsq2RlagsXRZEQ5AxM9QwPj+/oDI9kC25qpE7y58cz4Al6q/IwiEOPevlsBBC09ojIQ5jeWsYcXlcaWCRSVB9Y+MEblK1SS0bBAToPMaoCBo4D4AA0lSxYIp4+Z4YDf8PYP3jLPQe9lVq5DSYg5C1Kb3CMtRJWLceWKsTYFJ/f5HMOguHa19+kgIjwXam2FGFxjijJIQFiIVE8kL95NSwKy+PXuuQESfbDH5djRD46O7x4WInV8uepig/I95I8bc+PIv/ia3UWpa4+qi76sYWMaoCzAzke3RNjLQ8v4bk4omXZfaZTd+LxywPi0yOT2FolyMt6+SqBTNi2JVv01u4f+TEoaD1BVLo+gWNyYIIAGGIzjxFJ0Zxo0bEbeGgVxI7yXxH2WOdRGGyFt9Yngd40SlamgEokOMp0IpTvPSjazO2u6Xm1vUJ65LBc09F6isjQnI3dGXM2h5icRb6+fQ6OuDWyaQRx6L9ND70y0Y2RmEqiZd9qS3pd/LH6T5arS2TE9CDTVncgi6VoFnvKZ17JSUCH52l1AF+SNKyVgu7ileO61qN9Bls4rNgiiLi9FwiRM2+zVVM1GjFF6METUOToCuw+PybOVrORRnWvRwBWoahYgOAUzR46/ZCYaF9gkFuct9TUUj4IUvqdSr/kCXbyIFiVhsDrPLLtPCFAk0ChW2kK5SGfvsspe7jEdgi2I+Q+iMfn6z51gglBz7HKfxV/KoepEaiJM0iDfRYgpRNdewTK1+Ce4OO1p8sEK77CgTXBrYzzpwt6TR5HIdK29P8DTu07Q7CADU79Wa8IbhHVEboFYykEqMlKGlEKX/dChqyN4kkjocJT2+3lv+KKRh/pU2tEW3UacBDAOU+leqzlwtjDfgYClumS5xwZSh4rmj7xeVRBB1NKaL5I0N4PkjryzCR3Jq7fx7OP5MqMkkbV2205wuUpyLkCeVZEL6RQE/IbtBT/b+JfzEv6C7uDvDFV5ejJ3jFknsGLVQFmwr8pJo/xZH16/q+dymG/tngM2ksaMI0QzOliDDtaSq327Ad9uXPHbDkLeaV/x6zX8eu2qX2/i15vtKgX4brsgZIPL4vEMCnxDN+jYQEoZpAy48tVOX3HZkJNGxbPKz8UMXhQPKytloTtfj0izoj6C/UJ/ROsFHRKFnTo9JM9V91xdUZA9wcaS3cBHR1TTqG6oWyVaieQpNSU4t1mKxbAABBfLmc1STE6VkOSZTOmUJU6KSxHAr2SanFr0CvOUm1jhWRpYZbwVsGbBDmfuOzOOzi2MlaviZKoUV+GSmHQX0JpE6ypqEzYdKs1pMWmbG23Gydpf/iMDXdhPfFRI2Osvx2FWqqYOVhsBId1yK6vtRoWztIaXzRr2lSrUER0e8DIdWLrefJb4rtd1YlBz2YEDjEOvagNvzy7hzVudT52r1Jli8JF38QSR4YSZLMQD+1z+cQTBo9VVeEDneKmsQ4yYaXlnSYsNHJCYg2UWwC88iDua4IlhPdyENcI7O1kt+w5Vqjbc916nv7oqUSuKhJcWpy135l+XFx3o4U0Z4prB2ImwMzSUsPc3/11lqCNFeSGnqJl8PlcbU4yBblQNQxWjODL2W0WMiC3SyG89HPluoLiXBo/ay/pBvCHt5agvdu0f72G84jGqmY5Gqfo+4povKry8f7QzNf5U4ewPGKmhC0tR5eiPYlnq6E8+cPOuk9b5NJdy06yYnmz4Mq+Sb+fCnooyts0ZdqjQP8VsFzwpn5UG8/GbDxdKi+Mi50SIUl2oitl/u7lxatPNSZAT6oHOiubrITyvW6gWGStX2pfw7PKUaGOll3hJo0I5MqpZ6qUc9zwv/PVXcZKiV0bWUsnmbqt/RjMoYjmUufI6fksBv5kFDcwj/kbbYn2tM+9SqEq5Clvwgu/eu3iOHCjajm/Cdl2W2zLcPcNFvEjDyl4kYaxnviSL9W72aolAgrW+izsmX5UPTfYjXqOJ19vBihiXIZ1ulwPPCE7m2+j8f1iMTtbm1iDJxyYLVQRVCD3LHavNj0/2hnRiXEJriVDGCwUo48rxyZE3OiZXLPpJ4EcXw9Gax2WENDjiycPfY/WRljHME4ZHxYThsiQihGq+CKuQCWR375Qn9eDUksFt9LRP2Shwq6b23PUxr0eNA/vSi4VE/e1v2KEH0x6NsiYcl42pPc/nSrKvuvSbLdd4NbUDLIVAu8l67KZQK5KKL+NCcecoIRKRPT3dsXFO8Z1dMtGHyJUWOL4yRxpbRTDfkXxDahCTiC2XqQuBnAlMDnE3F4sRrKVEXM6NxPDP8+wbWP0CCSGjquzbHSnG7Y6eRtHI5Niio1JDNXdbCUYv/4XtntGth1olVUolGSX5s9blFo2oBXsvRn5YtGg4JfBo6f8QpyR2D47zVUd5rjUVHrUYOYVMlpFFTBQQcCUxoaPCRw9tuKiEiCmBZfS7EQ3fHqPmjDGmnbSLLvg//5zpz/Zm8u34amwbP+RCaRfllEpyVU8b4lwLh0Y+3rM23msUM3RPZzADK9O9c7ggw71zuE2QEd4yQAllc7ivO4IBQFvcZjEpjUX+JWj6qvyJf67XiuSqqLFnMUpsfaxZBKV1n40YtBVHBUO+G71cgD8y2X42i8yaWVRWvrr7pI9KDcAO69TgNRrEi0BbhFS7ts00gpdsNZ9tScXYba64pTgVoQqkDuF/nFFlY+TZlMGoRsiobABYs3HdBTgXEG45EoBR1HaK/ffUzEY0U0ohGrUGPpVzeH5//x4uHT1o8TsooQH/OYmD6Quem9Kw9JzKskZogOLFgk56gCXyYarH/ggVZPuL+ggZCsCQYivLuWPRvWQFuV7uTYLA3r98wweo1XKYMynYmssrtNgW/SLQ8FLimhb9HVkq8GRZUojIOfV3uGDM0tBGJeV22IyvdedoZ/xSKxHD+0zFrssyolNRiuSFGETp9Jw6GtNTA1m4LQyGZz8Un+cRhkoYvdR3b46Dii8aCyWH8Ctb8rkhoKxK/Q3+BFHZo92zk2uzAG8UrWdzRtlodgRD5DacFS+legQaG0YSmlp50LdI/diqmvmhvqdrnrlvervDVlizs2MP0h9yVkiJPueqmJwotDuMEiq/XyFcvxuGxzwsYQYprDGJR5dG3VQYaZJ6S0YYn8RNiOWg4F/O24hVzYrnL5iekPpBlcQXmNmBd+4FcxNfuMKIaR5LCDlwEQQ9wG/FSUp0eWOCZI0P4bniBPKtNz/5Ny5t+xGr7wWvv2yUZMHkx5wQFvmoOOh3v5sflLewD/vNF7/6MYZM1ErU78evvwrDqqOLa/ZKx6Zj+/YJ84JVu+453goUsPrT11+59mHnZqUsksaxaMHYI2BqQAC2SrHyTjpsAvRLMVs0z6pkKuAdFMVuldmXZWbyjVihy6d02RTombk+hVIua9picW8su8tCwaHCrKBxttuvkhghWKYZsBfosznKSzMfNTYPmj7u/G3Rm+Ax0gkt3OYY2jxHj4ZqRNtVuarRQMh50Y1rBBGOdIlu7zGTDcQivTXwtZoNhj3OYnlBAdv4akWtAOi+odqeuNoHSJCyO7XDJHhEwOMrfolVIfBG1eTTKFR3qbyyVwTGsfGWFCvsuKzQlcbD6VofkIVyE/D5FLIW4N9FvPRRWMnPM7eM99fMuP+tKInVxozCg2iQux1Ru+g8F961CBz9Lu5ZcX0YaR8fzBGYeDcd+5G4Pg7+UNfLwd/8Ljr20QBPsgXso/ASW/KL6Xj1IdrX9PNH8qI6/mJ2uD0Kn07KWN5D3DZXTJ2KwmLMu0cYz9J16KdOAfAzZ8QJ1dG85E+45D/5JMx/nPTw3uHjaMxN8uzRAzo4Ylavn4QwTlk0rzdydUBp/XLMyDRU4QPjsiKtuHUO+vEkGdZrt+gWKvwqF4HLj6bH3+xRPt493ayFRWboWsNtmoGejPQ26F0QwTnmSjRmcDaO+3wrOe0oFKFDXJw5oUPeU11x1Hm2h7wFtpCYngX9gmjiitvh+OUHBtn0R+kewtW1UU2oJeblEsoQmJB9wDrt1fXsDkUMNbG9mrUV+xOzMbxY4U9aaXTPf+m59U6DOng4uwdrR3X9TdbjKu/xUOux7KvSj+/v5ePFsuZJFB/4eMCvl7QSjuEDvDVo7zLlJ5PrqxvtXO9GD90L9f0IiHgYXO5d5Hro5Dqw9oODP0vo6DR0RYXBccXxGJTop50bN2tNA9MFpyWNsfMnPdxeh046bIEwwkLfy6yuRl2RqGgQdO38JK1fCxhWOBKsX2Kve466MEMCcotttVExf9911q6v9VAvr2fvNvi7fru7urZKOru8ZyMPltY1h9HWsXxj6XZja3Ojv5rrlq7F5ROuy7V46lxw3GISfv7ZLbV6jeyiRMIVZbDV6x3WZBqq8x1IzGXXILZzmsvIA94iK99YbQ3t6D/luFXMGusUku22Ojc6btWz8je09Dp0FzEqjFBwFhTPJ16h3r+9+oI47m96LNbzQOgxtF/+kzr3R3sGlNSBuGnyzp5WVKJw1FJ2kZ0aRM6r9pDurMNi/+ol7o0pL0JEFK4xp+l3GtXPdEqciRIQW7mVW+2uumsb+QW6cUOrE7E99F0Xr+0r4MbSP14FsMNzMq+94jvfeZlxjFsMt1OntcHoKJOYW8OYnA4fn77csFMrnAUFtwI2yupAiLIc2r7YrL4t1qwEhHCAHftXin7kdRDc7TZ0kiEaP6KiY0YNdX5uExgnxk63z9e2qQyZOK6ZVXAAviArL+Lp6N1gEJE3GPSZyzF6gxv6kVWiL/iE+soYv06GmMgjeM2uVqamra7OaRSRq+b5i39Rg902Qr6BB9pQPGt6dLelNj3HTc58cROcMA2tU6Hv5k7l0EsSkNNyKiqcUj6ZN7/6O/T3yAH39Yt/xKREjtHMWaHBOxDTssNPLawTAPKXYoXvHDrUe/+H/pjB/o/Ry6BaTL9TUjLb4nK0uSDl1hBbjGSCxsid1d7aumTbqrhN3k35++bS/6Dwe/j6y9Bzsbb8nb1mF364XdCLXE/VfhYa0ENPVT5pXIGPc23GysW5fkM8nJQJxeTW/gg5uNDacvyb5jWLe2fK1rvn3ebxCVnOqDDnO1gGk43QtCSfEMt2IhEEbcQjjxcEb/O8sgMvsbd76vXOtXbEbujtbW6+ZpyTfgLz/BYmau6L0onCdvjPOaUlvxX4VUJ0PyweL2tsZ2Rc5FMOD2aaJkOR/ut5rIrvKuBVb2nDrHhfitvGO6GiNTty/+Kv8hohZljRNdNp7PQxk7zORT3livBL+XQMF+b9/SRnjiHzeJbaGlKbxxMdlyCfSlvuh6Jh4/9LsfA//14tFV8G9nT3EJNFfafZnfT7/LzvHunyS1eRAoDw2BlRh3ZFZIUVWxZcBpt5h8RUKDDyC8q7ElTf9wNSXv54pIj0ACiZUoK2vJApbbfCFkOntJjLBZbwGFxdVM3cQmUsZ7Prrd5QZ9Dm77DrRVp/86t/YAfAf5r94FIrp6P4zy8E/2GIlsM9pH9J+fhS3VAXRGfAyZ7cbtI9itpW6MbGeN988V//D93eg5infZMNCjvJqoHvj0D/fur1Jd/mycGxB0A4YSJOFshiHy6VQETzAV4nZ3ibkM9v9cWtGw3I/oa3BHC61KgSaD3NR3bQQ7pIbEe2nx3doTBX0hLVT4TvRxRWB1Gp+VpVf7Mu43qnlxzmGXXJpYZv/pZf/X122ZR+D24A3YtiNM1ATI2TFG+teQrrlFBpJ6K3Jgh4f+QUbiu0xZfRXX0Z9oqXnCajLCSsEouOz7khNhkhVwq6TqxcMs453SflE6lgdI+OwDLn7GwSOylGEbMp7dJF4rHWrOS21PzGXqyGs/Qk5Lftr3/KjkUANCWsYcVCfrl5XCiLBWSEodEjNPj2E7LyxaODyHHVs9rDwIlr1ktwGY4xK48Lr7jiK9mERpiITxk2Mes5Lbbx5se/7LTZd9jw9VeXyC6wChwbD+AVLXtz5KUO3TgL+/MO/ncvji7g65ZFTBFfQNjvxnEUU3Ya8BgrbP3+Vm+rr0qj9j0/u5pH66O8Zpp++BlHVo7Raf4KH+0OCnMLL115D2PxneL2yW0YZH2CEDCqg1MsXPA5/wA5R9QOnhJVJV9b6xtFYUGJLNxV8ezJ0fHu0YOTp3fv7B/Bv0fHJ8+eHkg3zEp5q+PHD+8+ku2AQrAIwDLw6VCG9Hk9cpyKl9rWS79YElsBybbY0aceKM5A/a7vhXi4XVyRjlLqbnjuA0ETm36LxX3rtZvJ+nAl98/OPF4UIRqPea7ulVaTyrjOW80DbzAg9lVlPWFjVltQX/Ee+wJkEh4TjQcxXuytlR1IMnRdbanK4vFyyYq57roAsRREM18XslNs8Wj84iSBT05C+CYLQk9zYZZoESVCtJ6tQshGMxJE+MWVh7BYvCK0oEpxyST2MEnMpBFKG7SrE7MUhnzZA9MK603iBH6OI5++WrBSxJGXGkXmsswS0D57Z93oJaXqlZSkw8Actcty9PTDT5w+1X3CI28ws5wcq9M5PDwxOkhef8l++88JHlwG6dVq/fZr2tdgPLDsouOCfM1nZv6BYvxoGF0A03B6lyXoFrkGiWq3Hy6CbuKXdIOzrBK8wtLXX41STzvEQBUvfHEsLGT1h88e0Xq4Hr/WggsPvjBYMT7Bk/yjPxCcz0EwBj5gY87Grk84PY6iIKmEWERo7CQgWPip67PQoXJ9PgPdcgx9gRydg53SLCfBbvJ5kBqlcI45xGRPjWVqDTiJ1O2fiskV+jd2s22IfFoKL1FZ+r0YZ17xo+qFKn9vZSqneVQJmipZB/EWpUHd8omGfyMTwjlbQHCJ1lVOsAZ4+GXPQelK+aCTNNpzemeTcT2XiuGcHYLJQM34F1kmxClX9vGGghEqF0D4XeqDW/7IPICVMHUbS95YqssuW97LcRRntYQBH7FHGYv12jGeAWRanWLWudHIBRAfdz8FpR8zthKtU8xupCLVuUfGzR65V2egRoS8lHXSaPCcrIa6NUgEV5fZ3CFz3ZrVHYr9igKWp1miiDhSxp09JlZJWSUODDqthn02RIsUz8mCZYxafoIV3IH/KBJWp9EkoczKbv13Om7Cr9ERAHD95e5ZgqvF6q1PkyisVEKrYgEtvIyGyG1q1MIyufdTD/MNvHt+oOkiff4LVtYbp/CbQIMH3B/6jrL4YX3vALng/rGnx1PVQY5LypDH2+wS7nQRGFU4nJuJD4M9G1uGogxaOdAvv2T3gUmJehrki6MBmn0/sIxx7ZViA1jRqDiiwDWdlCt4fGTyvz4iUqOcm+6lyV3CXSmxVxCpKZI0nFczEThrOaF9CKzks4mPpm7fQTNzWuibo9jSs0yeV7SnVY0x0+v1Frog8Gzisg9vMGUUawnifWk8Ec188rz9wsz/7Reyf+Vp95t4gSfDwZ96DpgdWuZwjJdQwtxsVSFTIFXbxaZ4iAY/+NOjx49a9KsuyjrGwKATrC/D2XXx0tIl8TG8F39yVmgpPvRscAkq50BwOSRVe9WhfPmomkZ4dFJB7C1ybyHpuxRGzrr1wg9rlUpGxXwRFdHwLrYlQmZUimI9vMilOEc8GuIxH50OyFEJoxwkmus0X6ES1wvkvLub4NGUej+vdCAe1N4FilEErO9Yi4ldaDGrWGg5snOITsr0AD8T/jbkL4B6NdmSu5btdr/KtJa52JYsa9TNqqtYovVsFUs2Ki/1zfOWhAPe19OWqpznvOLRxGM/GAA3SsjxwOr6ZVWVanXvgnRNEtRg5x5ajMYeP8KXoLYlvuJp8fiqZju89/qnWFxRlfRGdUfcxVr14KAfnvvi2GJxXP7SOjJe2EivHTzDlJzBNxVHTGPQ7Dz3BG8uLRlXb2Id/Qgv1U2ZvhxXO7G4GDU8AAMr7QKhs3oiSmpXKaD9oDurgPaGKqC9mSugnbSGckBRO3yt/e2duj3EEuDAT5P09VdxTD5kXq0bZtd58+NfbrTZ4V6V6R06L1F8HnZLp9hRU9wwZyhOYyQYOMc+jkD3PeRnMza/vZmipdZ8Ek9Cb5vRrDOHDfoayJRYuXPIq6NPuh7ohyHwo4pzx5ITFaqjb7Tb7fLJYydPvFiYO425BdOvjgBewyjDAPwR4+1rIfsPzHUGqkg8PParYOCpl95xLqtgYG2zbPVBQoLUgM2LPb3N5Bc/df+xEwz6sc8eHuw/+QG7v3+P7T7Zb4avvwK9IwCFASR1CqZjiq4QdIBkpuMxCPe4mUDLKmi67/d3x/5D73LOMUMBDywRBc9wDNaf4Ep5xuiTlIK6BGbhuH6CdUX4cDILtHrx/XfiaswfyVjA9fh9r/uYiwqrE711wd+T9MByrNxOmeV8NLLcUJDJI9iZhwSRTze3c5fXwBnBv5h5i4d4YSAwukgXhd2CDqnWOEEqoz+H6Qg2cDRApxjPD6c4ljrmXerjnWto60hcXfT4vHPuHeGdIdazpFRgm+WUqvkn3SchMRWbmfvm775Gde3ppesK7GUspyQXwXo0v3CMnlc6wPS3f2PHr78aYdGPLGN9bq/FGlBlR//fpuJbBVNdKLw57zFfpVk2hjIAsjkabmBuZ5yok5TLejupZqkj+uqJPM+qNVfKx13pSAa9zNoAtJNts3g/qTxG8f619rJ+4aYm7rez3LnOcnaubqO9bPap9Ayj381Gw+zYFKVa55b+sK15xYDemSGWZnQkRGB5RxqLkpgXXC1zY2vNFfOWjZXwyJ1xVqZcmW+/Zh7v4N7QpRJ/vNzOlahPMz8n4cmYvpsBBx1WBwgyTaTVKosLyI0/v9oC7n8wJ/Ui11g2I7u/oCsEK9+ojfIyC3Sa/4R3dKkX56z9ibXuwq52iRIPA2p1FrKpFLnNgnXpZKH38wXsbdF6TjqfaDTDnf1fvuCVcAwjz2JsV5FZutd6EbEFox+l7ozMuVvfwxpGiSgdjxCC9UIHq6p4iKH7Y7Q1y68yoO7PAgcvgWW8+42S7m1sX6tXBxjHinX85iluWcsCyO/4toBvu8omAN/CfBpVgHhWhUz5QcAro1FOP0YFMXcKn08SLznw+mlJ3cvSqpdlxXqtDrLz6Mw7Ed4MLMKAfFjOAmtW6tcknM+qWVmWwSM+M6U5J96KaTm8GLyCEVV9Ik3heMcru14+A1xts07eCS+p+K1HIvmeDbQhB5pXtuHcwUrP+ZoNC6Qgz4/AzqsB92tKFMdrtAeszpM7VVICgafddz/N7qE32zxwQBeKyXjgadsB5YP6ARLswAPrRxgTjQW54NvdPPMxwvZneLPVHOPxCOxBTJ3wzpJ0WZwuXWYfiVKJ/MZBElogfIs13jRE0GCZ6Tjjhpqt3+kNNQVE5dythKljwJAG8+8NuKLr0yFrxqQ5hJbvIqrxZHF2kq6Byx7bfZy5QdBCmTEKvrYOgy8qDeCOZnTvjqydu6NKXXuuPwt2fG3tHl9Ug52qsM+CnxrY50CvKg1DyUyzlhrfWwehN5XGSC6T1Ju1FLyBdRT+yjKMzWGe05lojx2ButwbgiCepZp988Xnf4mRVfTQV1DGqOOnHliutn6hv0eTICBrppLqtWjx46qlj7Ed8Ra0BXlhJWy9jpwwnzA0SLIyTpkU4mk5mLCDJeC8up71uxREthLKxQLKdn5doIQlyVmo+KPMkBkMKLUuBlmfgv2ZYhwgBVmX8rQu3kwJSSayuczyzPNqyONELEXkFynEXL0Ms6hlTIl0cVaAOW6NoyCgCsxP4A9e6hwf4UWRCdI+r7wMDXOVmmOzUnNcqNRswpkrejyrIPFzWZZeq8usCgbPqFHPPxKGKYcJhYI6H5LLFIuzCsrm3e2xVjrZfmqGJxxltZPjktrJ8vhD+jJX2XhGXeOpnpZh0b0sFDOCx98HtWkBwpGfiI3aSygnAGkISaNJfmzpwVY1e2D/sjbDI7eW22ugQ+BKM0DgHKkABXxkEjHnZjVLM9Ac+cGcm2xpyWQaDkJo+cRaL07/Bjf9m5/9L8qlUsGebP+jEwbX8s2//DndICBrkq63C01tEM9IhCgusIQI01usC59L0NFK9Bnf3yQzZWdOUgR9cjJ2Bt5J7H2GWREeMCjvyPts2+j1MajOCYizz5ZZgEdtt2HumPIE/NRsSCx2mXl4ixZy1u0ir80lucR0xKRuJF/YaNTMWSbMNmZsJvld2TUKvRklwosnTywXwMSTkETxPZIJxcUtCh51sVpmqcy5WK2osTCtB3xidIACzPptCVEsSBBttfib38bi5xbedAma6lO+7qKG+OJXAi1ahty8L+RSLFizUeuzXqiGa6hps3zFNjqp1WaRwO9unbVNXqsZC1uTpXZnruY8j0ggDgm8S5cIV3nwDPptnf3zoXnxDtSB0N+I+W7kd+QvqeJCo1gbEcBJolDeN1GPzfXEecbCiCR3OVcrRQHKWhYvA1XRCVKz6KXxIdmg+pcilidu07J/yRWfE26Fucbn2vVdXqGPsmYiHlkohlnuaXrn59bn3TVQco4dZvYTfWZ00pocWBjcRr2cii5j2r8kl6mIBRUOcOZsMn7Y5ckkHnjll2Op0+s8WjqEFWKul4ob4Dxx8jvNDlJy2/BLHr/l0Kp38y4Jfqts+Wyi5FTJQtJ4bIUf7EqEnyyl2FICLBJ4Z5Cqpsvy1JeI/ixnB8LU3YwD9tt/VpHj337d4Mg2Dx6A8pWdgnL4LdiyVPjQiVkIxi65HgHJ2COm91FSDh0a85PEa1kORo3fVR6H9JXpzjSn0+30be6zDaw3mnOfbWnusxvoPuvYo0MLZIboZ7RuD89+7+f+KF/Zevivwgm/d+xDhqkv4EFOBCexe5KX5zqRuZj5Y/UiA66ekiT8o/Aic1xzgCs4kl9/GSfOWUVfshC2s4eTEtmaqGsK22oObKUjzB5X0yVsQ2sKxQLDzkVupvrMmi/oP1Wd9bpWM2fonAo0C4CyeVdw8AL5V3fvIsOo4NulLdUHGTgs8e3SsSh5Ac48HUC/KAJ6xkutta1asa7tJsmfl7IIxfpmW6sK1rzcRmG9Y79mQhv7UFjjxRujZNW4oscp1+npIsZ5QDekK3NZzL6mu5AN+pGGExZ7yb2w+Zl594b+WzNEU+kFaWt6+WtR+Vp4nRJdLwWpwSdfKxan+d1DyD3dSrRnEr0/oatTfam82oEudX4XJvLWnvCCJ7OSKmZWKg+8foqFH+VbXhg+J6Gua2jaskgoXs2l6CKNYp9fSHiVqwTjBvfC+0l0LNziccnFhTKu414eC3c/OvR1JvshO6UqobvnGOUa4UQsjv9T/RMaXAsbLBQNgPaYC0wf3PNFlAGf8BuhecSgDmpao9aYFTeoVlyyRHnfnKci2ut4z7ifMTbuZyQtR7+iUQsw8EJ7ZcW5GDODDjNiDjvzgw6WupXVwiXwK+lFuTj1R3cO+e0HwAa82AmanVpDjVhhKH4tmJuNmHlQ6MAn/prdYZWbJ+VK0v6VcokK0soQjNx81qHm1M40M/UvhkBaTfJgbI9jj8hpB8uwN7swnbNt+reJDwRUxFDaOwoFYmc2ptWGtU8Y58elxra6xlmoPargAeWS7Z5vFwJfouEetz2OfnB0fPdQJ848YHroSoiX2dGraYmwLcawBLNKQ8oruslk+ppVRhuxmiw085+M0AzPSSpKLEyFU0lwfS/tDbm1uwuKHAiwOvpNNeYjQLIGnQyocvcfaSpPrZG/nJ4mnz9Wqr7TbfXFKq8UP87VXlGBC2g5J2yhm6aaFmUELUqiFaZGnn3Ln8iP1VeWRaBUvoqBAl0Nz4cJ1DTzXyhQzCBBafsrBghUf8XwgKHpW1O4y/GSIaTYqXRDzoo48Ku+ZHY4uRg5F2EP7h7cNXySQidtFnyTH7I79AX62+jwOWARZrOEqeO5CKU5HK/s0vXOYuDSqB1uM5Gfnh9r6AWpuvUv16clojHGaZ9w4jtxOMb0um0yIEE7Tni7CSUpBm/5gQ0McsbR5baJMUHXeLyYiYNTO8YbvZyT2QDnjsYSqCVoW4g/seIB4PARJgdbnoFAHMFTzi/Ea5FhSlD2nJBKv8HQElJ15MT1ehG+eBpdYEIu1mRMnWU2GEZJqhgurQgmT2OQGRvQH6KNgWmVNY3mUwvUXaKzJjWl7OlcTZ8ZujrK2yyLqBi04X12HReI1+RXh5TU8IopnwKs9vHrvz3EAj6Zd0N/aHoA4M3Rwd3j47vH7OHuo90DaFF4U1NbqZu/gl1GRPCquzoC85xAFWrLCy49RS94d1idv87E64esXkMhjB3k3jWM+8y7QncGJVc6KK69Mr6QUn2KdW5z70xBPmV1PPIlKgLSoUyMbjSkFMdlNwWTTmKcwzygUh8PouiMruZ2gMjjZXbuexcYBAQ8T2KkWXGGCDPGowC5Y2JSmr5/NANb2zU5qsOv5CiGT6dW0BkSisGV0hw5cTS7CB7MzjPBBtyGzAxHbPf+6trq+uqWtSHZhdio4NU0m8vFrR2hHzwJootRRI5yibdaruwK4Pe2m93GV1f4lQo7v1ys8PS5uTAvxFGrHYsZnqAZ/ry9zFaX2cYyWLHwF/xvDf632X5hMcejGejmbjTDDI3U/Y+ivktivjX3WkKr3eYq3r/iprstJrcNKiwqeqeF59deJdNE102RenhHhD/gsC3p/itmxeC66LsgsuRgYZvy6nSllebUqmrnpPI7JgF2HbqJOhaIQ4nTcUaajHmu6lTOnlby2iuz1ymvPounaQE3skPAkTY1ndD4vs6dugwyj5qmnt8O4kVyu/gXtg0ngqK1fNMC6xUh70LD2UfeToVK4ZjhS7+Iqw9PQblY5KSb+T0depuHTQ6ycTaGc9koFBdT1UfJwOCZ8JvSFrU8aKnacLYpytg0Cop7IYCHFgt2J+ocGmoZkhW/OnkXJn7ufQxMt8FsT3M3xWosvVHM4BLalbbVppWmhukoNWRpu3EMGpGf0H/pixj1GjdpNEoslQOeRIxNOeqBhxTdpLA+PSc1OgSeov202zI8S0TxYZoBPmpoucQFZ6y9K3l2Rq7KkP/eKZmUTOfRdcrCCtBF9mWZNW+/OPBM6tMurQ42gv/tu/LHialeZrQ1Al2ek6EwYVxOXcXntAOuDmPpbgidMeyIlJOG6n9lhR+xpYsuRM0pxkss+qFIA+ny8vWY9AQ28GY7YRdDdILzxrBumAcUMCxVZVg6CJ6f3EPT7u5onF4eqWKRdxCiEBTzBmuqhQZ+zstjHuKtoJtY/sQsZmVreJNlfe3MFET2InWIWF3ATN/h3qahT3i1LUU+/Kc2T7zITisVqrXZKWCXJmFRTbpB1BWF6vbgz/pzqi6XkN7h9y+1TpcpbwRUncaLZRAdqUhpw1K6wB8AcytY27CWk8E0iDNDADqG6uO0hmDjQvNnTw9ES17bE37XEVazsSuKD6L2TxdJGfUcm9de4bxw2et4hc3+0WOhUOn1S9uNKVVlPDV6NqsJijJi6AaNJmmdi08EkZ//zEDk8Deg2412u1wZqR0ZdSep9AcvSClKUC7V5hOajYVpt1y/PRXyfEes576wgFEnUoR8ES0F2pvrOnJsxyTnsHozv9qUMpF8TJKmXnJQEw1M8VG+xfP2C1B+PxMGAF6p1JiTOLqwpJGnWr+tNVpMCZBWoBdy5OEmAfOqiKqRM66LVE2BqxgHiTX0NHLmF6+JYC46PwFUzyd96mUBS7rfMSpmIGaW6GD7kgAe6UO3jqYm50MgxrGHqk3DRpkErFRw8u+zrigeW/b5lcgYgbOT7C0kuYWo3ASzeDRCi3TP6XfWRrB++oe7LYJooOQmJ8MZPKo1niRDbbNY1fYCA8E70NsNyxG8od9Py1X/dztv6cUbYfUZXDdbI3fE3xdRIo7AeS5Wr4EVLLKTkbgVGM/86b+BTT5/8S7NHeQVUeCdgPy1AC7ePuC2Z7agMu5OMXJgNedO3KhZ1ybXg1rkzmq2yLk2V1hp0cNCay1eZLsJHfLwx3vT/wcfr34UdBABAA==';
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
