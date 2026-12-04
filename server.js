const http = require('http');
const https = require('https');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const zlib = require('zlib');
const readline = require('readline');
const { WebSocketServer, WebSocket } = require('ws');

const PORT = process.env.PORT || 3000;
const SERVER_VERSION = '3.9.1';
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
  const spectatorsList = Array.from(lobby.spectators || []).map((id) => ({
    deviceId: id,
    user: getDisplayName(id, onlineMap) || 'Tilskuer',
    color: (state.accounts[id] && state.accounts[id].color) || '#b5bac1'
  }));
  return {
    ...serializeChessLobbySummary(lobby, onlineMap),
    board: boardArr,
    turn,
    engineStatus,
    checkKingSq,
    moves: lobby.moves,
    chat: Array.isArray(lobby.chat) ? lobby.chat : [],
    spectators: spectatorsList,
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

function formatPollForViewer(poll, viewerDeviceId, includeVoters) {
  if (!poll || !Array.isArray(poll.options)) return null;
  const onlineMap = includeVoters ? getOnlineByDevice() : null;
  return {
    question: poll.question || 'Avstemning',
    options: poll.options.map((opt) => {
      const rawVotes = Array.isArray(opt && opt.votes) ? opt.votes : [];
      const voted = !!(viewerDeviceId && rawVotes.includes(viewerDeviceId));
      const out = {
        text: (opt && opt.text) || '',
        count: rawVotes.length,
        voted,
        votes: voted ? [viewerDeviceId] : []
      };
      if (includeVoters) {
        out.voters = rawVotes.map((id) => ({
          deviceId: id,
          user: getDisplayName(id, onlineMap) || 'Bruker',
          handle: getHandleFor(id, onlineMap) || ''
        }));
      }
      return out;
    })
  };
}

function formatChatPayload(m, viewerIsAdmin, liveFile, viewerId, includePollVoters) {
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
    poll: m.poll ? formatPollForViewer(m.poll, viewerId || '', !!includePollVoters) : null,
    file: liveFile !== undefined ? liveFile : (m.file ? { ...stripFileData(m.file), inRam: !!(m.file.hash && ramMediaCache.has(m.file.hash)) } : null),
    time: m.time,
    isoTime: m.isoTime,
    unixMs: msgUnixMs(m),
    ...(viewerIsAdmin && m._ghost ? { _ghost: m._ghost } : {})
  };
}

function formatDmPayload(m, viewerIsAdmin, liveFile, viewerId, includePollVoters) {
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
    poll: m.poll ? formatPollForViewer(m.poll, viewerId || '', !!includePollVoters) : null,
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
  const isUnlockedAdmin = isAdmin && ws.meta.adminUnlocked === true;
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
        messages: slice.map((m) => formatDmPayload(m, isAdmin, undefined, myId, isUnlockedAdmin))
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
      messages: slice.map((m) => formatDmPayload(m, isAdmin, undefined, myId, isUnlockedAdmin))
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
      messages: slice.map((m) => formatChatPayload(m, isAdmin, undefined, myId, isUnlockedAdmin))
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
    messages: slice.map((m) => formatChatPayload(m, isAdmin, undefined, myId, isUnlockedAdmin))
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

  // Collect all polls across channels & DMs with full voter names (ADMIN ONLY!)
  const allPolls = [];
  for (const [chName, list] of channelHistory.entries()) {
    for (const m of (list || [])) {
      if (m && m.poll && Array.isArray(m.poll.options)) {
        allPolls.push({
          scope: chName,
          msgId: m.msgId || '',
          author: m.user || 'Bruker',
          time: m.time || '',
          unixMs: msgUnixMs(m),
          poll: formatPollForViewer(m.poll, '', true)
        });
      }
    }
  }
  for (const [rk, list] of dmHistory.entries()) {
    for (const m of (list || [])) {
      if (m && m.poll && Array.isArray(m.poll.options)) {
        const [aId, bId] = rk.split('|');
        allPolls.push({
          scope: `DM: ${getDisplayName(aId, onlineMap)} ↔ ${getDisplayName(bId, onlineMap)}`,
          msgId: m.msgId || '',
          author: m.user || 'Bruker',
          time: m.time || '',
          unixMs: msgUnixMs(m),
          poll: formatPollForViewer(m.poll, '', true)
        });
      }
    }
  }
  allPolls.sort((a, b) => (b.unixMs || 0) - (a.unixMs || 0));

  const adminWyr = serializeWyrForUser('', true);

  return {
    type: 'admin_state',
    allPolls: allPolls.slice(0, 40),
    wyrDilemmas: adminWyr,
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
      const incVoters = isAdmin && c.meta.adminUnlocked === true;
      safeSend(c, formatChatPayload(record, isAdmin, liveFile || null, c.meta.deviceId, incVoters));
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
      safeSend(ws, { type: 'wyr_state', dilemmas: serializeWyrForUser(ws.meta.deviceId, true), focusId: '' });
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
      safeSend(ws, { type: 'wyr_state', dilemmas: serializeWyrForUser(ws.meta.deviceId, false), focusId: '' });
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
          safeSend(c, formatDmPayload(dmRec, c.meta.role === 'admin', liveFile || null, c.meta.deviceId, c.meta.role === 'admin' && c.meta.adminUnlocked === true));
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
            safeSend(c, { type: 'poll_update', scope: 'dm', peerDeviceId: c.meta.deviceId === ws.meta.deviceId ? peerId : ws.meta.deviceId, msgId, poll: formatPollForViewer(target.poll, c.meta.deviceId, c.meta.role === 'admin' && c.meta.adminUnlocked === true) });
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
            safeSend(c, { type: 'poll_update', scope: 'channel', channel: ch, msgId, poll: formatPollForViewer(target.poll, c.meta.deviceId, c.meta.role === 'admin' && c.meta.adminUnlocked === true) });
          }
        }
      }
      broadcastAdminState();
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
        const wasSpec = lobby.spectators.has(myId);
        lobby.spectators.add(myId);
        if (!wasSpec) {
          pushChessLobbySysChat(lobby, `👁️ ${ws.meta.user || 'Tilskuer'} ser på partiet.`);
        }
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
        dilemmas: serializeWyrForUser(ws.meta.deviceId, ws.meta.role === 'admin' || !!ws.meta.isAdminAccount),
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
      broadcastAdminState();
      safeSend(ws, {
        type: 'wyr_state',
        dilemmas: serializeWyrForUser(myId, ws.meta.role === 'admin' || !!ws.meta.isAdminAccount),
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
      const isAdm = ws.meta.role === 'admin' || ws.meta.isAdminAccount;
      if (!isAdm && d.authorId !== myId) {
        safeSend(ws, { type: 'social_notice', text: 'Du kan bare slette dine egne dilemmaer.' });
        return;
      }
      list.splice(idx, 1);
      saveState();
      broadcastWyrState('');
      broadcastAdminState();
      return;
    }

    if (msg.type === 'wyr_delete_answer') {
      const myId = ws.meta.deviceId;
      if (!myId) return;
      const id = String(msg.id || '').trim();
      const ansId = String(msg.answerId || '').trim();
      const list = ensureWyrDilemmas();
      const d = list.find((x) => x && x.id === id);
      if (!d || !Array.isArray(d.answers)) return;
      const idx = d.answers.findIndex((a) => a && a.id === ansId);
      if (idx < 0) return;
      const isAdm = ws.meta.role === 'admin' || ws.meta.isAdminAccount;
      if (!isAdm && d.answers[idx].deviceId !== myId) return;
      d.answers.splice(idx, 1);
      saveState();
      broadcastWyrState('');
      broadcastAdminState();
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
      time: a.time || '',
      canDelete: !!(isAdmin || (myId && a.deviceId && a.deviceId === myId))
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
        dilemmas: serializeWyrForUser(c.meta.deviceId, c.meta.role === 'admin' || !!c.meta.isAdminAccount),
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

  if (action === 'delete_wyr') {
    const id = String(cmd.id || '').trim();
    const list = ensureWyrDilemmas();
    const idx = list.findIndex((x) => x && x.id === id);
    if (idx >= 0) {
      list.splice(idx, 1);
      saveState();
      broadcastWyrState('');
      broadcastAdminState();
    }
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
