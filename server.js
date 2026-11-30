const http = require('http');
const https = require('https');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const zlib = require('zlib');
const readline = require('readline');
const { WebSocketServer, WebSocket } = require('ws');

const PORT = process.env.PORT || 3000;
const SERVER_VERSION = '3.6.2';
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
