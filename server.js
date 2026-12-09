const http = require('http');
const https = require('https');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const zlib = require('zlib');
const readline = require('readline');
const { WebSocketServer, WebSocket } = require('ws');

const PORT = process.env.PORT || 3000;
const SERVER_VERSION = '3.10.1';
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
// v3.10.1: Gartic Phone — Authentic Look, 5 Modes (Normal, Usynlig, Kopier,
// Animasjon, Sandwich), Avatars, Onion-Skinning, Synced Album & Live Chat
// =============================================================================
const garticLobbies = new Map(); // id -> lobby
const MAX_GARTIC_LOBBIES = 20;
const MAX_GARTIC_PLAYERS = 12;
const MAX_GARTIC_IMG_BYTES = 450 * 1024;
const GARTIC_ALLOWED_REACTIONS = new Set(['😂', '🔥', '💀', '🤯', '👏']);
const GARTIC_AVATARS = ['🦊', '🐱', '🐸', '🐶', '🐼', '🦁', '🐙', '🦄', '🤖', '👾', '🦖', '🐝', '🐧', '🍕', '👑', '🔥', '😎', '🤠'];

const GARTIC_SPEEDS = {
  relaxed: { writeSec: 50, drawSec: 100 },
  normal: { writeSec: 35, drawSec: 75 },
  fast: { writeSec: 22, drawSec: 45 },
  unlimited: { writeSec: 0, drawSec: 0 }
};

function defaultGarticAvatar(deviceId) {
  let h = 0;
  const s = String(deviceId || 'x');
  for (let i = 0; i < s.length; i++) h = ((h * 31) + s.charCodeAt(i)) >>> 0;
  return GARTIC_AVATARS[h % GARTIC_AVATARS.length];
}

function getGarticAvatar(lobby, deviceId) {
  if (lobby && lobby.avatars && lobby.avatars[deviceId]) return lobby.avatars[deviceId];
  return defaultGarticAvatar(deviceId);
}

function getGarticDurations(mode, speed, roundNum) {
  if (speed === 'unlimited') return { writeSec: 0, drawSec: 0 };
  if (mode === 'copy') {
    // Classic Knock-Off: progressively shorter time each round!
    const base = speed === 'relaxed' ? [65, 48, 34, 24, 16] : (speed === 'fast' ? [38, 26, 18, 12, 9] : [50, 35, 24, 16, 11]);
    const sec = base[Math.min(base.length - 1, Math.max(0, roundNum || 0))];
    return { writeSec: sec, drawSec: sec };
  }
  return GARTIC_SPEEDS[speed] || GARTIC_SPEEDS.normal;
}

function getGarticPlayerInfo(lobby, deviceId, onlineMap) {
  const acc = state.accounts[deviceId];
  const on = onlineMap && onlineMap.get(deviceId);
  return {
    deviceId,
    user: getDisplayName(deviceId, onlineMap) || (acc && acc.displayName) || 'Spiller',
    handle: getHandleFor(deviceId, onlineMap) || '',
    color: (acc && acc.color) || (on && on.color) || '#b5bac1',
    avatar: getGarticAvatar(lobby, deviceId),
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
      avatar: getGarticAvatar(lobby, id),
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
  if (mode === 'animation' || mode === 'copy') return 'draw';
  if (round === 0) return 'write';
  return (round % 2 === 1) ? 'draw' : 'guess';
}

function serializeGarticLobbyForViewer(lobby, viewerId, onlineMap) {
  const players = lobby.players.map((id) => ({
    ...getGarticPlayerInfo(lobby, id, onlineMap),
    isHost: id === lobby.hostDeviceId,
    submitted: lobby.submitted.has(id)
  }));
  const spectators = Array.from(lobby.spectators).map((id) => getGarticPlayerInfo(lobby, id, onlineMap));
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

  // Synchronized Album Reveal
  if (lobby.status === 'album') {
    base.albumBookIdx = lobby.albumBookIdx;
    base.albumStepIdx = lobby.albumStepIdx;
    base.albumAnimPlaying = !!lobby.albumAnimPlaying;
    base.books = lobby.books.map((bk) => ({
      ownerId: bk.ownerId,
      ownerName: getDisplayName(bk.ownerId, onlineMap) || bk.ownerName || 'Spiller',
      ownerAvatar: getGarticAvatar(lobby, bk.ownerId),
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
          authorAvatar: getGarticAvatar(lobby, e.authorId),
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

  const dur = getGarticDurations(lobby.mode, lobby.speed, roundNum);
  const sec = lobby.phase === 'draw' ? dur.drawSec : dur.writeSec;
  if (sec > 0) {
    lobby.roundEndsAt = lobby.roundStartedAt + sec * 1000;
    const expectedRound = roundNum;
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

  lobby.players.forEach((devId, pIdx) => {
    const bookIdx = getGarticBookIdxFor(lobby, pIdx, r);
    const book = lobby.books[bookIdx];
    if (!book) return;
    const draft = lobby.roundDrafts ? lobby.roundDrafts.get(devId) : null;
    const pInfo = getGarticPlayerInfo(lobby, devId, onlineMap);
    const entryType = phase === 'write' ? 'prompt' : (phase === 'draw' ? 'draw' : 'guess');
    const entry = {
      round: r,
      type: entryType,
      authorId: devId,
      authorName: pInfo.user,
      authorColor: pInfo.color,
      text: entryType !== 'draw' ? ((draft && draft.text) || (entryType === 'prompt' ? 'En katt på eventyr' : '(Rakk ikke å gjette)')) : '',
      image: entryType === 'draw' ? ((draft && draft.image) || '') : '',
      reactions: {}
    };
    book.entries.push(entry);
  });

  if (r + 1 < lobby.totalRounds) {
    startGarticRound(lobby, r + 1);
  } else {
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
    // v3.10.1: Gartic Phone WebSocket Handlers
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
        name: rawName || `${getDisplayName(myId, onlineMap) || ws.meta.user || 'Spiller'} sitt rom`,
        hostDeviceId: myId,
        status: 'waiting',
        mode: 'classic',
        speed: 'normal',
        players: [myId],
        avatars: { [myId]: defaultGarticAvatar(myId) },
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
          text: `📞 ${getDisplayName(myId, onlineMap) || ws.meta.user || 'Spiller'} åpnet rommet! Klikk på avataren din for å bytte ikon.`,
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
      if (!lobby.avatars) lobby.avatars = {};
      if (!lobby.avatars[myId]) lobby.avatars[myId] = defaultGarticAvatar(myId);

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

    if (msg.type === 'gartic_avatar') {
      const myId = ws.meta.deviceId;
      const lobby = garticLobbies.get(String(msg.lobbyId || ''));
      if (!lobby || !myId) return;
      if (!lobby.players.includes(myId) && !lobby.spectators.has(myId)) return;
      const av = String(msg.avatar || '');
      if (!GARTIC_AVATARS.includes(av)) return;
      if (!lobby.avatars) lobby.avatars = {};
      lobby.avatars[myId] = av;
      lobby.lastActivityAt = Date.now();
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
      if (['classic', 'blind', 'copy', 'animation', 'sandwich'].includes(msg.mode)) lobby.mode = msg.mode;
      if (['relaxed', 'normal', 'fast', 'unlimited'].includes(msg.speed)) lobby.speed = msg.speed;
      if (typeof msg.name === 'string') {
        const cleanName = msg.name.replace(/[\r\n\t]+/g, ' ').trim().slice(0, 36);
        if (cleanName.length >= 2) lobby.name = cleanName;
      }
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
      } else if (lobby.mode === 'copy') {
        lobby.totalRounds = Math.max(3, Math.min(n === 2 ? 4 : n, 6));
      } else if (lobby.mode === 'sandwich') {
        lobby.totalRounds = 3;
      } else {
        lobby.totalRounds = (n === 2) ? 3 : Math.min(n, 10);
      }
      lobby.status = 'playing';
      lobby.books = lobby.players.map((devId) => {
        const info = getGarticPlayerInfo(lobby, devId, onlineMap);
        return {
          ownerId: devId,
          ownerName: info.user,
          ownerColor: info.color,
          entries: []
        };
      });
      const modeNames = { classic: '📞 Normal', blind: '👻 Usynlig', copy: '🎭 Kopier', animation: '🌀 Animasjon', sandwich: '🥪 Sandwich' };
      pushGarticSysChat(lobby, `🚀 Spillet startet (${modeNames[lobby.mode] || '📞 Normal'}, ${lobby.totalRounds} runder)!`);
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
      if (!lobby.players.includes(myId) && !lobby.spectators.has(myId)) return;
      if (lobby.hostDeviceId !== myId && ws.meta.role !== 'admin') return;

      const maxBooks = Math.max(1, lobby.books.length);
      if (Number.isInteger(msg.bookIdx)) {
        lobby.albumBookIdx = Math.max(0, Math.min(maxBooks - 1, msg.bookIdx));
        const curBook = lobby.books[lobby.albumBookIdx];
        const maxSteps = curBook ? Math.max(0, curBook.entries.length - 1) : 0;
        if (msg.revealAll) lobby.albumStepIdx = maxSteps;
        else if (Number.isInteger(msg.stepIdx)) lobby.albumStepIdx = Math.max(0, Math.min(maxSteps, msg.stepIdx));
        else lobby.albumStepIdx = lobby.mode === 'animation' ? maxSteps : 0;
      } else if (Number.isInteger(msg.stepIdx)) {
        const curBook = lobby.books[lobby.albumBookIdx];
        const maxSteps = curBook ? Math.max(0, curBook.entries.length - 1) : 0;
        lobby.albumStepIdx = Math.max(0, Math.min(maxSteps, msg.stepIdx));
      } else if (msg.revealAll) {
        const curBook = lobby.books[lobby.albumBookIdx];
        lobby.albumStepIdx = curBook ? Math.max(0, curBook.entries.length - 1) : 0;
      }
      if (typeof msg.animPlaying === 'boolean') lobby.albumAnimPlaying = msg.animPlaying;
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
        avatar: getGarticAvatar(lobby, myId),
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
