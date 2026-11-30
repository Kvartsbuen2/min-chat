const http = require('http');
const https = require('https');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const zlib = require('zlib');
const readline = require('readline');
const { WebSocketServer, WebSocket } = require('ws');

const PORT = process.env.PORT || 3000;
const SERVER_VERSION = '3.6.1';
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
