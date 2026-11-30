const http = require('http');
const https = require('https');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const zlib = require('zlib');
const readline = require('readline');
const { WebSocketServer, WebSocket } = require('ws');

const PORT = process.env.PORT || 3000;
const SERVER_VERSION = '3.6.4';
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
