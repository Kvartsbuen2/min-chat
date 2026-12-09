const http = require('http');
const https = require('https');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const zlib = require('zlib');
const readline = require('readline');
const { WebSocketServer, WebSocket } = require('ws');

const PORT = process.env.PORT || 3000;
const SERVER_VERSION = '3.10.0';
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

// =============================================================================
// v3.10.0: Gartic Phone (Tegnehvisken) — Multiplayer Lobby, Modes, Onion-Skin
// Animation, Synchronized Album Reveal, Live Reactions & Lobby Chat
// =============================================================================
const garticLobbies = new Map(); // id -> lobby
const MAX_GARTIC_LOBBIES = 20;
const MAX_GARTIC_PLAYERS = 12;
const MAX_GARTIC_IMG_BYTES = 450 * 1024; // ~450 KB max per drawing data URL
const GARTIC_ALLOWED_REACTIONS = new Set(['😂', '🔥', '💀', '🤯', '👏']);

const GARTIC_SPEEDS = {
  relaxed: { writeSec: 50, drawSec: 100 },
  normal: { writeSec: 35, drawSec: 75 },
  fast: { writeSec: 22, drawSec: 48 },
  unlimited: { writeSec: 0, drawSec: 0 }
};

function getGarticDurations(mode, speed) {
  if (mode === 'turbo') {
    if (speed === 'unlimited') return { writeSec: 0, drawSec: 0 };
    return { writeSec: 20, drawSec: 45 };
  }
  return GARTIC_SPEEDS[speed] || GARTIC_SPEEDS.normal;
}

function getGarticPlayerInfo(deviceId, onlineMap) {
  const acc = state.accounts[deviceId];
  const on = onlineMap && onlineMap.get(deviceId);
  return {
    deviceId,
    user: getDisplayName(deviceId, onlineMap) || (acc && acc.displayName) || 'Spiller',
    handle: getHandleFor(deviceId, onlineMap) || '',
    color: (acc && acc.color) || (on && on.color) || '#b5bac1',
    online: !!(on && !isSilentBanned(deviceId))
  };
}

function serializeGarticLobbySummary(lobby, onlineMap) {
  return {
    id: lobby.id,
    name: lobby.name,
    hostDeviceId: lobby.hostDeviceId,
    hostName: getDisplayName(lobby.hostDeviceId, onlineMap) || 'Vert',
    status: lobby.status,
    mode: lobby.mode,
    speed: lobby.speed,
    playerCount: lobby.players.length,
    maxPlayers: MAX_GARTIC_PLAYERS,
    spectatorCount: lobby.spectators.size,
    round: lobby.round,
    totalRounds: lobby.totalRounds,
    playersPreview: lobby.players.slice(0, 6).map((id) => ({
      deviceId: id,
      user: getDisplayName(id, onlineMap) || 'Spiller',
      color: (state.accounts[id] && state.accounts[id].color) || '#b5bac1'
    })),
    createdAt: lobby.createdAt
  };
}

function getGarticBookIdxFor(lobby, playerIdx, round) {
  const n = lobby.players.length;
  if (n <= 0) return 0;
  return (playerIdx + round) % n;
}

function getGarticPhaseFor(mode, round) {
  if (mode === 'animation') return 'draw';
  if (round === 0) return 'write';
  return (round % 2 === 1) ? 'draw' : 'guess';
}

function serializeGarticLobbyForViewer(lobby, viewerId, onlineMap) {
  const players = lobby.players.map((id) => ({
    ...getGarticPlayerInfo(id, onlineMap),
    isHost: id === lobby.hostDeviceId,
    submitted: lobby.submitted.has(id)
  }));
  const spectators = Array.from(lobby.spectators).map((id) => getGarticPlayerInfo(id, onlineMap));
  const pIdx = lobby.players.indexOf(viewerId);
  const amPlayer = pIdx >= 0;

  const base = {
    ...serializeGarticLobbySummary(lobby, onlineMap),
    players,
    spectators,
    amPlayer,
    phase: lobby.phase,
    roundStartedAt: lobby.roundStartedAt,
    roundEndsAt: lobby.roundEndsAt,
    serverNow: Date.now(),
    submittedCount: lobby.submitted.size,
    chat: lobby.chat.slice(-80)
  };

  // STRICT PRIVACY during 'playing': only send this player's own current task (NEVER full books!)
  if (lobby.status === 'playing' && amPlayer) {
    const bookIdx = getGarticBookIdxFor(lobby, pIdx, lobby.round);
    const book = lobby.books[bookIdx];
    const prevEntry = (book && lobby.round > 0 && book.entries.length > 0)
      ? book.entries[book.entries.length - 1]
      : null;
    const myDraft = (lobby.roundDrafts && lobby.roundDrafts.get(viewerId)) || null;
    base.myTask = {
      round: lobby.round,
      bookIdx,
      phase: lobby.phase,
      submitted: lobby.submitted.has(viewerId),
      prevEntry: prevEntry ? {
        type: prevEntry.type,
        text: prevEntry.text || '',
        image: prevEntry.image || '',
        authorName: prevEntry.authorName || ''
      } : null,
      mySubmission: myDraft ? {
        text: myDraft.text || '',
        image: myDraft.image || ''
      } : null
    };
  }

  // Synchronized Album Reveal: share books & reveal cursor
  if (lobby.status === 'album') {
    base.albumBookIdx = lobby.albumBookIdx;
    base.albumStepIdx = lobby.albumStepIdx;
    base.albumAnimPlaying = !!lobby.albumAnimPlaying;
    base.books = lobby.books.map((bk) => ({
      ownerId: bk.ownerId,
      ownerName: getDisplayName(bk.ownerId, onlineMap) || bk.ownerName || 'Spiller',
      ownerColor: (state.accounts[bk.ownerId] && state.accounts[bk.ownerId].color) || bk.ownerColor || '#b5bac1',
      entries: bk.entries.map((e) => {
        const reactsOut = {};
        if (e.reactions && typeof e.reactions === 'object') {
          for (const [em, arr] of Object.entries(e.reactions)) {
            if (Array.isArray(arr) && arr.length > 0) {
              reactsOut[em] = { count: arr.length, mine: !!(viewerId && arr.includes(viewerId)) };
            }
          }
        }
        return {
          round: e.round,
          type: e.type,
          authorId: e.authorId,
          authorName: getDisplayName(e.authorId, onlineMap) || e.authorName || 'Spiller',
          authorColor: (state.accounts[e.authorId] && state.accounts[e.authorId].color) || e.authorColor || '#b5bac1',
          text: e.text || '',
          image: e.image || '',
          reactions: reactsOut
        };
      })
    }));
  }

  return base;
}

function broadcastGarticLobbies() {
  const onlineMap = getOnlineByDevice();
  const list = Array.from(garticLobbies.values())
    .sort((a, b) => (b.lastActivityAt || 0) - (a.lastActivityAt || 0))
    .map((l) => serializeGarticLobbySummary(l, onlineMap));
  for (const c of wss.clients) {
    if (c.meta && c.meta.status === 'approved' && !isSilentBanned(c.meta.deviceId)) {
      safeSend(c, { type: 'gartic_lobbies', lobbies: list });
    }
  }
}

function broadcastGarticState(lobby) {
  if (!lobby) return;
  const onlineMap = getOnlineByDevice();
  const memberSet = new Set([...lobby.players, ...lobby.spectators]);
  for (const c of wss.clients) {
    if (c.meta && c.meta.status === 'approved' && memberSet.has(c.meta.deviceId) && !isSilentBanned(c.meta.deviceId)) {
      safeSend(c, { type: 'gartic_state', lobby: serializeGarticLobbyForViewer(lobby, c.meta.deviceId, onlineMap) });
    }
  }
}

function pushGarticChat(lobby, msgObj) {
  if (!lobby) return;
  if (!Array.isArray(lobby.chat)) lobby.chat = [];
  lobby.chat.push(msgObj);
  if (lobby.chat.length > 100) lobby.chat.shift();
  const memberSet = new Set([...lobby.players, ...lobby.spectators]);
  for (const c of wss.clients) {
    if (c.meta && c.meta.status === 'approved' && memberSet.has(c.meta.deviceId) && !isSilentBanned(c.meta.deviceId)) {
      safeSend(c, { type: 'gartic_chat_msg', lobbyId: lobby.id, message: msgObj });
    }
  }
}

function pushGarticSysChat(lobby, text) {
  pushGarticChat(lobby, {
    id: 'gpc_' + crypto.randomBytes(4).toString('hex'),
    system: true,
    user: 'System',
    color: '#949ba4',
    text: String(text || ''),
    time: formatShortTime()
  });
}

function clearGarticTimer(lobby) {
  if (lobby && lobby.roundTimer) {
    clearTimeout(lobby.roundTimer);
    lobby.roundTimer = null;
  }
}

function startGarticRound(lobby, roundNum) {
  clearGarticTimer(lobby);
  lobby.round = roundNum;
  lobby.phase = getGarticPhaseFor(lobby.mode, roundNum);
  lobby.submitted = new Set();
  lobby.roundDrafts = new Map();
  lobby.roundStartedAt = Date.now();
  lobby.lastActivityAt = Date.now();

  const dur = getGarticDurations(lobby.mode, lobby.speed);
  const sec = lobby.phase === 'draw' ? dur.drawSec : dur.writeSec;
  if (sec > 0) {
    lobby.roundEndsAt = lobby.roundStartedAt + sec * 1000;
    const expectedRound = roundNum;
    // Give clients a 2.5s grace window after timer hits 0 so auto-submits arrive first!
    lobby.roundTimer = setTimeout(() => {
      if (lobby.status === 'playing' && lobby.round === expectedRound) {
        finalizeGarticRound(lobby);
      }
    }, (sec + 2.5) * 1000);
    if (lobby.roundTimer.unref) lobby.roundTimer.unref();
  } else {
    lobby.roundEndsAt = 0;
  }
  broadcastGarticState(lobby);
  broadcastGarticLobbies();
}

function finalizeGarticRound(lobby) {
  if (!lobby || lobby.status !== 'playing') return;
  clearGarticTimer(lobby);
  const onlineMap = getOnlineByDevice();
  const r = lobby.round;
  const phase = lobby.phase;

  // Commit every player's draft (or fallback if they didn't submit in time) into their assigned book
  lobby.players.forEach((devId, pIdx) => {
    const bookIdx = getGarticBookIdxFor(lobby, pIdx, r);
    const book = lobby.books[bookIdx];
    if (!book) return;
    const draft = lobby.roundDrafts ? lobby.roundDrafts.get(devId) : null;
    const pInfo = getGarticPlayerInfo(devId, onlineMap);
    const entryType = phase === 'write' ? 'prompt' : (phase === 'draw' ? 'draw' : 'guess');
    const entry = {
      round: r,
      type: entryType,
      authorId: devId,
      authorName: pInfo.user,
      authorColor: pInfo.color,
      text: entryType !== 'draw' ? ((draft && draft.text) || (entryType === 'prompt' ? 'En hemmelig katt på eventyr' : '(Rakk ikke å gjette)')) : '',
      image: entryType === 'draw' ? ((draft && draft.image) || '') : '',
      reactions: {}
    };
    book.entries.push(entry);
  });

  if (r + 1 < lobby.totalRounds) {
    startGarticRound(lobby, r + 1);
  } else {
    // Enter Synchronized Album Reveal!
    lobby.status = 'album';
    lobby.phase = 'album';
    lobby.roundEndsAt = 0;
    lobby.albumBookIdx = 0;
    lobby.albumStepIdx = lobby.mode === 'animation' ? Math.max(0, (lobby.books[0] && lobby.books[0].entries.length - 1) || 0) : 0;
    lobby.albumAnimPlaying = lobby.mode === 'animation';
    lobby.lastActivityAt = Date.now();
    pushGarticSysChat(lobby, '📖 Alle runder ferdig! Tid for å se albumene sammen!');
    broadcastGarticState(lobby);
    broadcastGarticLobbies();
  }
}

function sanitizeGarticImage(raw) {
  if (typeof raw !== 'string') return '';
  const trimmed = raw.trim();
  if (!trimmed) return '';
  if (!/^data:image\/(webp|png|jpeg);base64,[A-Za-z0-9+/=]+$/.test(trimmed)) return '';
  if (trimmed.length > MAX_GARTIC_IMG_BYTES) return '';
  return trimmed;
}

function pruneStaleGarticLobbies() {
  const now = Date.now();
  let changed = false;
  for (const [id, l] of garticLobbies.entries()) {
    const age = now - (l.lastActivityAt || l.createdAt || now);
    if (l.status === 'waiting' && age > 25 * 60 * 1000) {
      clearGarticTimer(l);
      garticLobbies.delete(id);
      changed = true;
    } else if (l.status === 'album' && age > 45 * 60 * 1000) {
      clearGarticTimer(l);
      garticLobbies.delete(id);
      changed = true;
    } else if (age > 3 * 60 * 60 * 1000) {
      clearGarticTimer(l);
      garticLobbies.delete(id);
      changed = true;
    }
  }
  if (changed) broadcastGarticLobbies();
}
setInterval(pruneStaleGarticLobbies, 5 * 60 * 1000).unref();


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
  'chess_hub_chat_msg', 'channel_created', 'channel_renamed', 'wyr_state',
  'gartic_lobbies', 'gartic_state', 'gartic_chat_msg', 'gartic_closed'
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
        if (msg.type === 'chat' || msg.type === 'dm' || msg.type === 'create_channel' || msg.type === 'rename_channel' || msg.type === 'friend_req' || msg.type.startsWith('chess_') || msg.type.startsWith('wyr_') || msg.type.startsWith('gartic_')) {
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
    // =========================================================================
    // v3.10.0: Gartic Phone WebSocket Handlers
    // =========================================================================
    if (msg.type === 'gartic_list_req') {
      const onlineMap = getOnlineByDevice();
      const list = Array.from(garticLobbies.values())
        .sort((a, b) => (b.lastActivityAt || 0) - (a.lastActivityAt || 0))
        .map((l) => serializeGarticLobbySummary(l, onlineMap));
      safeSend(ws, { type: 'gartic_lobbies', lobbies: list });
      const myId = ws.meta.deviceId;
      const myActive = Array.from(garticLobbies.values()).find((l) => l.players.includes(myId) || l.spectators.has(myId));
      if (myActive) {
        safeSend(ws, { type: 'gartic_state', lobby: serializeGarticLobbyForViewer(myActive, myId, onlineMap) });
      }
      return;
    }

    if (msg.type === 'gartic_create') {
      const myId = ws.meta.deviceId;
      if (!myId) return;
      // Leave any existing waiting lobby where I'm only player or spectator
      for (const existing of garticLobbies.values()) {
        if (existing.players.includes(myId) && existing.status === 'playing') {
          safeSend(ws, { type: 'gartic_state', lobby: serializeGarticLobbyForViewer(existing, myId, getOnlineByDevice()) });
          return;
        }
      }
      if (garticLobbies.size >= MAX_GARTIC_LOBBIES) {
        safeSend(ws, { type: 'social_notice', text: 'For mange aktive Gartic Phone-rom akkurat nå.' });
        return;
      }
      const onlineMap = getOnlineByDevice();
      const rawName = String(msg.name || '').replace(/[\r\n\t]+/g, ' ').trim().slice(0, 36);
      const id = 'gp_' + crypto.randomBytes(4).toString('hex');
      const lobby = {
        id,
        name: rawName || `Gartic Phone med ${getDisplayName(myId, onlineMap) || ws.meta.user || 'Spiller'}`,
        hostDeviceId: myId,
        status: 'waiting',
        mode: 'classic',
        speed: 'normal',
        players: [myId],
        spectators: new Set(),
        round: 0,
        totalRounds: 0,
        phase: 'waiting',
        roundStartedAt: 0,
        roundEndsAt: 0,
        roundTimer: null,
        books: [],
        submitted: new Set(),
        roundDrafts: new Map(),
        albumBookIdx: 0,
        albumStepIdx: 0,
        albumAnimPlaying: false,
        chat: [{
          id: 'gpc_' + crypto.randomBytes(4).toString('hex'),
          system: true,
          user: 'System',
          color: '#949ba4',
          text: `📞 ${getDisplayName(myId, onlineMap) || ws.meta.user || 'Spiller'} opprettet rommet! Inviter venner og klikk Start.`,
          time: formatShortTime()
        }],
        createdAt: Date.now(),
        lastActivityAt: Date.now()
      };
      garticLobbies.set(id, lobby);
      broadcastGarticLobbies();
      broadcastGarticState(lobby);
      return;
    }

    if (msg.type === 'gartic_join') {
      const myId = ws.meta.deviceId;
      if (!myId) return;
      const lobby = garticLobbies.get(String(msg.lobbyId || ''));
      if (!lobby) {
        safeSend(ws, { type: 'social_notice', text: 'Fant ikke Gartic Phone-rommet.' });
        return;
      }
      const wantSpec = !!msg.asSpectator;
      const onlineMap = getOnlineByDevice();
      const myName = getDisplayName(myId, onlineMap) || ws.meta.user || 'Spiller';
      lobby.lastActivityAt = Date.now();

      if (lobby.players.includes(myId)) {
        safeSend(ws, { type: 'gartic_state', lobby: serializeGarticLobbyForViewer(lobby, myId, onlineMap) });
        return;
      }

      if (!wantSpec && lobby.status === 'waiting' && lobby.players.length < MAX_GARTIC_PLAYERS) {
        lobby.spectators.delete(myId);
        lobby.players.push(myId);
        pushGarticSysChat(lobby, `🎉 ${myName} ble med i rommet!`);
      } else {
        const wasSpec = lobby.spectators.has(myId);
        lobby.spectators.add(myId);
        if (!wasSpec) pushGarticSysChat(lobby, `👁️ ${myName} ser på som tilskuer.`);
      }
      broadcastGarticLobbies();
      broadcastGarticState(lobby);
      return;
    }

    if (msg.type === 'gartic_leave') {
      const myId = ws.meta.deviceId;
      const lobby = garticLobbies.get(String(msg.lobbyId || ''));
      if (!lobby || !myId) return;
      const onlineMap = getOnlineByDevice();
      const myName = getDisplayName(myId, onlineMap) || ws.meta.user || 'Spiller';
      const wasSpec = lobby.spectators.delete(myId);
      const pIdx = lobby.players.indexOf(myId);
      if (pIdx >= 0 && lobby.status !== 'playing') {
        lobby.players.splice(pIdx, 1);
        pushGarticSysChat(lobby, `👋 ${myName} forlot rommet.`);
        if (lobby.hostDeviceId === myId && lobby.players.length > 0) {
          lobby.hostDeviceId = lobby.players[0];
          const newHost = getDisplayName(lobby.hostDeviceId, onlineMap) || 'Ny vert';
          pushGarticSysChat(lobby, `👑 ${newHost} er nå vert.`);
        }
        if (lobby.players.length === 0 && lobby.spectators.size === 0) {
          clearGarticTimer(lobby);
          garticLobbies.delete(lobby.id);
          broadcastGarticLobbies();
          return;
        }
      } else if (wasSpec) {
        lobby.lastActivityAt = Date.now();
      }
      broadcastGarticLobbies();
      broadcastGarticState(lobby);
      return;
    }

    if (msg.type === 'gartic_config') {
      const myId = ws.meta.deviceId;
      const lobby = garticLobbies.get(String(msg.lobbyId || ''));
      if (!lobby || lobby.status !== 'waiting') return;
      if (lobby.hostDeviceId !== myId && ws.meta.role !== 'admin') return;
      if (['classic', 'turbo', 'animation'].includes(msg.mode)) lobby.mode = msg.mode;
      if (['relaxed', 'normal', 'fast', 'unlimited'].includes(msg.speed)) lobby.speed = msg.speed;
      lobby.lastActivityAt = Date.now();
      broadcastGarticLobbies();
      broadcastGarticState(lobby);
      return;
    }

    if (msg.type === 'gartic_kick') {
      const myId = ws.meta.deviceId;
      const lobby = garticLobbies.get(String(msg.lobbyId || ''));
      if (!lobby || lobby.status !== 'waiting') return;
      if (lobby.hostDeviceId !== myId && ws.meta.role !== 'admin') return;
      const targetId = String(msg.targetDeviceId || '').trim();
      if (!targetId || targetId === lobby.hostDeviceId) return;
      const idx = lobby.players.indexOf(targetId);
      if (idx >= 0) {
        lobby.players.splice(idx, 1);
        const onlineMap = getOnlineByDevice();
        pushGarticSysChat(lobby, `👢 ${getDisplayName(targetId, onlineMap) || 'Spiller'} ble fjernet fra rommet.`);
        for (const c of wss.clients) {
          if (c.meta && c.meta.deviceId === targetId) {
            safeSend(c, { type: 'gartic_closed', lobbyId: lobby.id, reason: 'Du ble fjernet fra rommet.' });
          }
        }
        broadcastGarticLobbies();
        broadcastGarticState(lobby);
      }
      return;
    }

    if (msg.type === 'gartic_start') {
      const myId = ws.meta.deviceId;
      const lobby = garticLobbies.get(String(msg.lobbyId || ''));
      if (!lobby || lobby.status !== 'waiting') return;
      if (lobby.hostDeviceId !== myId && ws.meta.role !== 'admin') return;
      if (lobby.players.length < 2) {
        safeSend(ws, { type: 'social_notice', text: 'Du trenger minst 2 spillere for å starte Gartic Phone!' });
        return;
      }
      const onlineMap = getOnlineByDevice();
      const n = lobby.players.length;
      if (lobby.mode === 'animation') {
        lobby.totalRounds = Math.max(4, Math.min(n * 2, 8));
      } else {
        lobby.totalRounds = (n === 2) ? 3 : Math.min(n, 10);
      }
      lobby.status = 'playing';
      lobby.books = lobby.players.map((devId) => {
        const info = getGarticPlayerInfo(devId, onlineMap);
        return {
          ownerId: devId,
          ownerName: info.user,
          ownerColor: info.color,
          entries: []
        };
      });
      const modeLbl = lobby.mode === 'animation' ? '🌀 Animasjon' : (lobby.mode === 'turbo' ? '⚡ Turbo' : '📞 Klassisk');
      pushGarticSysChat(lobby, `🚀 Spillet startet (${modeLbl}, ${lobby.totalRounds} runder)!`);
      startGarticRound(lobby, 0);
      return;
    }

    if (msg.type === 'gartic_submit') {
      const myId = ws.meta.deviceId;
      const lobby = garticLobbies.get(String(msg.lobbyId || ''));
      if (!lobby || lobby.status !== 'playing') return;
      if (!lobby.players.includes(myId)) return;
      if (Number(msg.round) !== lobby.round) return;

      lobby.lastActivityAt = Date.now();
      if (msg.unsubmit) {
        lobby.submitted.delete(myId);
        broadcastGarticState(lobby);
        return;
      }

      if (lobby.phase === 'draw') {
        const img = sanitizeGarticImage(msg.image);
        lobby.roundDrafts.set(myId, { image: img, text: '' });
      } else {
        const cleanText = String(msg.text || '').replace(/[\r\n\t]+/g, ' ').trim().slice(0, 120);
        if (!cleanText && !msg.auto) {
          safeSend(ws, { type: 'social_notice', text: 'Skriv en setning før du sender inn!' });
          return;
        }
        lobby.roundDrafts.set(myId, { text: cleanText || '(Tomt svar)', image: '' });
      }
      lobby.submitted.add(myId);

      if (lobby.submitted.size >= lobby.players.length) {
        finalizeGarticRound(lobby);
      } else {
        broadcastGarticState(lobby);
      }
      return;
    }

    if (msg.type === 'gartic_force_next') {
      const myId = ws.meta.deviceId;
      const lobby = garticLobbies.get(String(msg.lobbyId || ''));
      if (!lobby || lobby.status !== 'playing') return;
      if (lobby.hostDeviceId !== myId && ws.meta.role !== 'admin') return;
      finalizeGarticRound(lobby);
      return;
    }

    if (msg.type === 'gartic_album_nav') {
      const myId = ws.meta.deviceId;
      const lobby = garticLobbies.get(String(msg.lobbyId || ''));
      if (!lobby || lobby.status !== 'album') return;
      const isMember = lobby.players.includes(myId) || lobby.spectators.has(myId);
      if (!isMember) return;
      const isHostOrAdm = lobby.hostDeviceId === myId || ws.meta.role === 'admin';
      if (!isHostOrAdm) return;

      const maxBooks = Math.max(1, lobby.books.length);
      if (Number.isInteger(msg.bookIdx)) {
        lobby.albumBookIdx = Math.max(0, Math.min(maxBooks - 1, msg.bookIdx));
        const curBook = lobby.books[lobby.albumBookIdx];
        const maxSteps = curBook ? Math.max(0, curBook.entries.length - 1) : 0;
        if (msg.revealAll) {
          lobby.albumStepIdx = maxSteps;
        } else if (Number.isInteger(msg.stepIdx)) {
          lobby.albumStepIdx = Math.max(0, Math.min(maxSteps, msg.stepIdx));
        } else {
          lobby.albumStepIdx = lobby.mode === 'animation' ? maxSteps : 0;
        }
      } else if (Number.isInteger(msg.stepIdx)) {
        const curBook = lobby.books[lobby.albumBookIdx];
        const maxSteps = curBook ? Math.max(0, curBook.entries.length - 1) : 0;
        lobby.albumStepIdx = Math.max(0, Math.min(maxSteps, msg.stepIdx));
      } else if (msg.revealAll) {
        const curBook = lobby.books[lobby.albumBookIdx];
        lobby.albumStepIdx = curBook ? Math.max(0, curBook.entries.length - 1) : 0;
      }
      if (typeof msg.animPlaying === 'boolean') {
        lobby.albumAnimPlaying = msg.animPlaying;
      }
      lobby.lastActivityAt = Date.now();
      broadcastGarticState(lobby);
      return;
    }

    if (msg.type === 'gartic_react') {
      const myId = ws.meta.deviceId;
      const lobby = garticLobbies.get(String(msg.lobbyId || ''));
      if (!lobby || lobby.status !== 'album') return;
      if (!lobby.players.includes(myId) && !lobby.spectators.has(myId)) return;
      const emoji = String(msg.emoji || '');
      if (!GARTIC_ALLOWED_REACTIONS.has(emoji)) return;
      const bIdx = Number(msg.bookIdx);
      const eIdx = Number(msg.entryIdx);
      const book = lobby.books[bIdx];
      const entry = book && book.entries[eIdx];
      if (!entry) return;
      if (!entry.reactions || typeof entry.reactions !== 'object') entry.reactions = {};
      const arr = Array.isArray(entry.reactions[emoji]) ? entry.reactions[emoji] : [];
      const pos = arr.indexOf(myId);
      if (pos >= 0) arr.splice(pos, 1);
      else arr.push(myId);
      if (arr.length > 0) entry.reactions[emoji] = arr;
      else delete entry.reactions[emoji];
      lobby.lastActivityAt = Date.now();
      broadcastGarticState(lobby);
      return;
    }

    if (msg.type === 'gartic_play_again') {
      const myId = ws.meta.deviceId;
      const lobby = garticLobbies.get(String(msg.lobbyId || ''));
      if (!lobby) return;
      if (lobby.hostDeviceId !== myId && ws.meta.role !== 'admin') return;
      clearGarticTimer(lobby);
      lobby.status = 'waiting';
      lobby.phase = 'waiting';
      lobby.round = 0;
      lobby.totalRounds = 0;
      lobby.roundEndsAt = 0;
      lobby.books = [];
      lobby.submitted = new Set();
      lobby.roundDrafts = new Map();
      lobby.albumBookIdx = 0;
      lobby.albumStepIdx = 0;
      lobby.albumAnimPlaying = false;
      // Spectators who want to join next round can now click "Bli spiller", keep existing players in!
      lobby.lastActivityAt = Date.now();
      pushGarticSysChat(lobby, '🔄 Nytt spill klart i lobbyen!');
      broadcastGarticLobbies();
      broadcastGarticState(lobby);
      return;
    }

    if (msg.type === 'gartic_chat') {
      const myId = ws.meta.deviceId;
      const lobby = garticLobbies.get(String(msg.lobbyId || ''));
      if (!lobby || !myId) return;
      if (!lobby.players.includes(myId) && !lobby.spectators.has(myId)) return;
      const text = String(msg.text || '').replace(/[\r\n\t]+/g, ' ').trim().slice(0, 260);
      if (!text) return;
      const onlineMap = getOnlineByDevice();
      const isSpec = !lobby.players.includes(myId);
      lobby.lastActivityAt = Date.now();
      pushGarticChat(lobby, {
        id: 'gpc_' + crypto.randomBytes(4).toString('hex'),
        system: false,
        deviceId: myId,
        user: getDisplayName(myId, onlineMap) || ws.meta.user || 'Bruker',
        color: (state.accounts[myId] && state.accounts[myId].color) || ws.meta.color || '#dbdee1',
        spectator: isSpec,
        text,
        time: formatShortTime()
      });
      return;
    }

    if (msg.type === 'gartic_close') {
      const myId = ws.meta.deviceId;
      const lobby = garticLobbies.get(String(msg.lobbyId || ''));
      if (!lobby) return;
      if (lobby.hostDeviceId !== myId && ws.meta.role !== 'admin') return;
      clearGarticTimer(lobby);
      const memberSet = new Set([...lobby.players, ...lobby.spectators]);
      garticLobbies.delete(lobby.id);
      for (const c of wss.clients) {
        if (c.meta && memberSet.has(c.meta.deviceId)) {
          safeSend(c, { type: 'gartic_closed', lobbyId: lobby.id, reason: 'Rommet ble lukket.' });
        }
      }
      broadcastGarticLobbies();
      return;
    }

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
    if (ws.meta && ws.meta.deviceId) {
      for (const gl of garticLobbies.values()) {
        if (gl.players.includes(ws.meta.deviceId) || gl.spectators.has(ws.meta.deviceId)) {
          broadcastGarticState(gl);
        }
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
