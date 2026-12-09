const http = require('http');
const https = require('https');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const zlib = require('zlib');
const readline = require('readline');
const { WebSocketServer, WebSocket } = require('ws');

const PORT = process.env.PORT || 3000;
const SERVER_VERSION = '3.11.0';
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
const MAX_FILE_BYTES = 50 * 1024 * 1024; // Default 50 MB (250 MB Hot RAM Buffer + Google Drive Storage!)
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
  return 50;
}
function getMaxFileBytes() {
  return getMaxFileSizeMb() * 1024 * 1024;
}

// Validates live file/image/video/audio attachment (supports binary HTTP upload refs + legacy base64!)
function sanitizeLiveAttachment(fileObj) {
  if (!fileObj || typeof fileObj !== 'object') return null;
  const maxBytes = getMaxFileBytes();
  const name = String(fileObj.name || 'fil').replace(/[<>:"/\\|?*\x00-\x1F]/g, '_').slice(0, 80) || 'fil';
  const mime = typeof fileObj.mime === 'string' ? fileObj.mime.slice(0, 64).toLowerCase() : '';

  // Fast path: Binary HTTP uploaded media reference (ZERO base64 over WebSocket!)
  if (fileObj.uploadedRef && typeof fileObj.hash === 'string') {
    const h = fileObj.hash.replace(/[^a-fA-F0-9]/g, '').slice(0, 24);
    if (!h) return null;
    const ramEntry = ramMediaCache.get(h);
    const idxEntry = ensureMediaIndex()[h];
    if (!ramEntry && !idxEntry) return null;
    const realName = (ramEntry && ramEntry.name) || (idxEntry && idxEntry.n) || name;
    const realMime = (ramEntry && ramEntry.mime) || (idxEntry && idxEntry.m) || mime;
    const realSize = Math.min(maxBytes, (ramEntry && ramEntry.size) || (idxEntry && idxEntry.s) || Number(fileObj.size) || 0);
    const isImage = !!fileObj.isImage || realMime.startsWith('image/') || /\.(png|jpe?g|gif|bmp|webp)$/i.test(realName);
    const isAudio = !isImage && (!!fileObj.isAudio || realMime.startsWith('audio/') || /\.(mp3|wav|ogg|m4a|flac|aac|opus)$/i.test(realName));
    const isVideo = !isImage && !isAudio && (!!fileObj.isVideo || realMime.startsWith('video/') || /\.(mp4|webm|mov|m4v)$/i.test(realName));
    const driveId = (idxEntry && idxEntry.d) || '';
    return { name: realName, size: realSize, isImage, isVideo, isAudio, mime: realMime, hash: h, driveId, uploadedRef: true };
  }

  // Legacy base64 path (small images / Gartic Phone album shares)
  const maxB64Len = Math.ceil(maxBytes * 1.45) + 4096;
  const data = typeof fileObj.data === 'string' ? fileObj.data : '';
  if (!data || data.length > maxB64Len) return null;
  let buf;
  try { buf = Buffer.from(data, 'base64'); } catch { return null; }
  if (!buf || !buf.length || buf.length > maxBytes) return null;
  const size = buf.length;
  const isImage = !!fileObj.isImage || mime.startsWith('image/') || /\.(png|jpe?g|gif|bmp|webp)$/i.test(name);
  const isAudio = !isImage && (!!fileObj.isAudio || mime.startsWith('audio/') || /\.(mp3|wav|ogg|m4a|flac|aac|opus)$/i.test(name));
  const isVideo = !isImage && !isAudio && (!!fileObj.isVideo || mime.startsWith('video/') || /\.(mp4|webm|mov|m4v)$/i.test(name));
  const hash = crypto.createHash('sha1').update(buf).digest('hex').slice(0, 16);
  return { name, size, isImage, isVideo, isAudio, mime, hash, data, _buf: buf };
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
  if (fileObj.driveId) out.driveId = String(fileObj.driveId).slice(0, 128);
  return out;
}

// v3.6.0: Server-side 256 MB RAM Media Ring-Buffer (NEVER persisted to DB/JSON/Vault!)
// Stores raw binary Buffers keyed by sha1 hash so offline users can fetch recent media into their own local PC cache.
const MEDIA_RAM_LIMIT_BYTES = Math.max(16, Number(process.env.MEDIA_RAM_LIMIT_MB) || 250) * 1024 * 1024;
const ramMediaCache = new Map(); // hash -> { buf, mime, name, size, storedAt, scopes: Set<string>, maxUnixMs: number }
let ramMediaBytes = 0;

function storeMediaInRam(liveFile, scopeKey, unixMs) {
  if (!liveFile || !liveFile.hash) return;
  const hash = String(liveFile.hash);
  const ts = Number(unixMs) || Date.now();
  if (liveFile.uploadedRef) {
    const ex = ramMediaCache.get(hash);
    if (ex) {
      if (scopeKey) ex.scopes.add(scopeKey);
      if (ts > ex.maxUnixMs) ex.maxUnixMs = ts;
    }
    recordMediaIndexScope(hash, liveFile, scopeKey, ts, getMediaDriveId(hash) || liveFile.driveId || '');
    return;
  }
  let buf = liveFile._buf;
  if (!buf && liveFile.data) {
    try { buf = Buffer.from(liveFile.data, 'base64'); } catch { return; }
  }
  if (!buf || !buf.length) return;
  storeBufferInRam(buf, liveFile, scopeKey, ts);
  const existingDriveId = getMediaDriveId(hash);
  recordMediaIndexScope(hash, liveFile, scopeKey, ts, existingDriveId);
  if (isGdriveConfigured() && !existingDriveId) {
    uploadBufferToDrive(hash, buf, liveFile, scopeKey, ts).catch(() => {});
  }
}

// =============================================================================
// v3.11.0: Smart Hybrid Media Storage — 250 MB Hot RAM Ring-Buffer + Private
// Google Drive Folder (API v3 OAuth2, Resumable Upload up to 50 MB, Dedup by
// Hash, Range Streaming, & Ultra-Compact DB References in state.mediaIndex)
// =============================================================================
const DEFAULT_GDRIVE_FOLDER_ID = '1bLzCsvVPHqelaRHQVW2_SwJoG68D4YOz'; // Private "min-chat-media" folder
const MAX_MEDIA_INDEX_ENTRIES = 12000;
const DRIVE_REWARM_MAX_BYTES = 25 * 1024 * 1024; // Re-warm 250 MB RAM cache on full Drive reads <= 25 MB

const gdriveRuntime = {
  accessToken: '',
  tokenExpiresAt: 0,
  inFlight: new Map(), // hash -> Promise<string>
  lastError: '',
  uploadsDone: 0,
  downloadsFromDrive: 0,
  resolvedFolderId: ''
};

function getGdriveConfig() {
  const s = (state && state.settings) || {};
  const clientId = String(process.env.GDRIVE_CLIENT_ID || s.gdriveClientId || '').trim();
  const clientSecret = String(process.env.GDRIVE_CLIENT_SECRET || s.gdriveClientSecret || '').trim();
  const refreshToken = String(process.env.GDRIVE_REFRESH_TOKEN || s.gdriveRefreshToken || '').trim();
  const folderId = String(process.env.GDRIVE_FOLDER_ID || s.gdriveFolderId || DEFAULT_GDRIVE_FOLDER_ID).trim();
  const testBase = String(process.env.GDRIVE_TEST_BASE_URL || '').trim().replace(/\/+$/, '');
  return { clientId, clientSecret, refreshToken, folderId, testBase };
}

function isGdriveConfigured() {
  const cfg = getGdriveConfig();
  if (cfg.testBase) return true;
  return !!(cfg.clientId && cfg.clientSecret && cfg.refreshToken);
}

function ensureMediaIndex() {
  if (!state.mediaIndex || typeof state.mediaIndex !== 'object' || Array.isArray(state.mediaIndex)) {
    state.mediaIndex = {};
  }
  return state.mediaIndex;
}

function pruneMediaIndexIfNeeded() {
  const idx = ensureMediaIndex();
  const keys = Object.keys(idx);
  if (keys.length <= MAX_MEDIA_INDEX_ENTRIES) return;
  keys.sort((a, b) => (Number(idx[a] && idx[a].t) || 0) - (Number(idx[b] && idx[b].t) || 0));
  const dropCount = keys.length - MAX_MEDIA_INDEX_ENTRIES;
  for (let i = 0; i < dropCount; i++) delete idx[keys[i]];
}

function recordMediaIndexScope(hash, meta, scopeKey, unixMs, driveId) {
  if (!hash) return;
  const idx = ensureMediaIndex();
  const prev = idx[hash] || { d: '', s: 0, m: '', n: '', sc: [], t: 0 };
  if (driveId) prev.d = String(driveId).slice(0, 128);
  if (meta && meta.size) prev.s = Number(meta.size) || prev.s;
  if (meta && meta.mime) prev.m = String(meta.mime).slice(0, 64);
  if (meta && meta.name) prev.n = String(meta.name).slice(0, 80);
  if (!Array.isArray(prev.sc)) prev.sc = [];
  if (scopeKey && !prev.sc.includes(scopeKey)) {
    prev.sc.push(scopeKey);
    if (prev.sc.length > 20) prev.sc.shift();
  }
  prev.t = Math.max(Number(prev.t) || 0, Number(unixMs) || Date.now());
  idx[hash] = prev;
  pruneMediaIndexIfNeeded();
}

function getMediaDriveId(hash) {
  if (!hash) return '';
  const idx = ensureMediaIndex();
  return (idx[hash] && idx[hash].d) ? String(idx[hash].d) : '';
}

function buildGdriveStatusForAdmin() {
  const cfg = getGdriveConfig();
  const idx = ensureMediaIndex();
  let driveFiles = 0;
  let driveTotalBytes = 0;
  for (const v of Object.values(idx)) {
    if (v && v.d) {
      driveFiles++;
      driveTotalBytes += Number(v.s) || 0;
    }
  }
  return {
    configured: isGdriveConfigured(),
    viaEnv: !!(process.env.GDRIVE_REFRESH_TOKEN || process.env.GDRIVE_TEST_BASE_URL),
    folderId: cfg.folderId || DEFAULT_GDRIVE_FOLDER_ID,
    driveFiles,
    driveTotalBytes,
    inFlight: gdriveRuntime.inFlight.size,
    uploadsDone: gdriveRuntime.uploadsDone,
    downloadsFromDrive: gdriveRuntime.downloadsFromDrive,
    lastError: gdriveRuntime.lastError || ''
  };
}

async function getGdriveAccessToken() {
  const cfg = getGdriveConfig();
  if (cfg.testBase) return 'test-token';
  if (!cfg.clientId || !cfg.clientSecret || !cfg.refreshToken) {
    throw new Error('Google Drive ikke konfigurert');
  }
  if (gdriveRuntime.accessToken && Date.now() < gdriveRuntime.tokenExpiresAt - 60000) {
    return gdriveRuntime.accessToken;
  }
  const body = new URLSearchParams({
    client_id: cfg.clientId,
    client_secret: cfg.clientSecret,
    refresh_token: cfg.refreshToken,
    grant_type: 'refresh_token'
  });
  const res = await fetch('https://oauth2.googleapis.com/token', {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: body.toString(),
    signal: AbortSignal.timeout(15000)
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok || !data.access_token) {
    const err = data.error_description || data.error || ('HTTP ' + res.status);
    gdriveRuntime.lastError = 'OAuth: ' + err;
    throw new Error(gdriveRuntime.lastError);
  }
  gdriveRuntime.accessToken = data.access_token;
  gdriveRuntime.tokenExpiresAt = Date.now() + Math.max(300, Number(data.expires_in) || 3500) * 1000;
  gdriveRuntime.lastError = '';
  return gdriveRuntime.accessToken;
}

async function ensureGdriveFolderId(token) {
  const cfg = getGdriveConfig();
  if (cfg.folderId) return cfg.folderId;
  if (gdriveRuntime.resolvedFolderId) return gdriveRuntime.resolvedFolderId;
  const apiBase = cfg.testBase || 'https://www.googleapis.com';
  const q = encodeURIComponent("name='min-chat-media' and mimeType='application/vnd.google-apps.folder' and trashed=false");
  const findRes = await fetch(`${apiBase}/drive/v3/files?q=${q}&fields=files(id,name)&pageSize=1`, {
    headers: { Authorization: 'Bearer ' + token },
    signal: AbortSignal.timeout(15000)
  });
  if (findRes.ok) {
    const fd = await findRes.json().catch(() => ({}));
    if (fd.files && fd.files[0] && fd.files[0].id) {
      gdriveRuntime.resolvedFolderId = fd.files[0].id;
      return gdriveRuntime.resolvedFolderId;
    }
  }
  const mkRes = await fetch(`${apiBase}/drive/v3/files?fields=id`, {
    method: 'POST',
    headers: { Authorization: 'Bearer ' + token, 'Content-Type': 'application/json' },
    body: JSON.stringify({ name: 'min-chat-media', mimeType: 'application/vnd.google-apps.folder' }),
    signal: AbortSignal.timeout(15000)
  });
  const mk = await mkRes.json().catch(() => ({}));
  if (mkRes.ok && mk.id) {
    gdriveRuntime.resolvedFolderId = mk.id;
    return mk.id;
  }
  throw new Error('Kunne ikke finne/opprette min-chat-media mappe i Google Drive');
}

function attachDriveIdToHistoryMessages(hash, driveId) {
  if (!hash || !driveId) return;
  let dirty = false;
  for (const list of channelHistory.values()) {
    for (const m of (list || [])) {
      if (m && m.file && m.file.hash === hash && !m.file.driveId) {
        m.file.driveId = driveId;
        dirty = true;
      }
    }
  }
  for (const list of dmHistory.values()) {
    for (const m of (list || [])) {
      if (m && m.file && m.file.hash === hash && !m.file.driveId) {
        m.file.driveId = driveId;
        dirty = true;
      }
    }
  }
  if (dirty) scheduleCloudSave(true, true);
}

async function uploadBufferToDrive(hash, buf, meta, scopeKey, unixMs) {
  if (!isGdriveConfigured() || !hash || !buf || !buf.length) return '';
  const existingId = getMediaDriveId(hash);
  if (existingId) {
    recordMediaIndexScope(hash, meta, scopeKey, unixMs, existingId);
    attachDriveIdToHistoryMessages(hash, existingId);
    return existingId;
  }
  if (gdriveRuntime.inFlight.has(hash)) {
    const id = await gdriveRuntime.inFlight.get(hash);
    if (id) recordMediaIndexScope(hash, meta, scopeKey, unixMs, id);
    return id;
  }
  const task = (async () => {
    try {
      const cfg = getGdriveConfig();
      const apiBase = cfg.testBase || 'https://www.googleapis.com';
      const token = await getGdriveAccessToken();
      const folderId = await ensureGdriveFolderId(token);
      const safeName = `${hash}_${String((meta && meta.name) || 'fil').replace(/[^a-zA-Z0-9._-]/g, '_').slice(0, 64)}`;
      const mime = String((meta && meta.mime) || 'application/octet-stream').slice(0, 64);

      // Step 1: Initiate Google Drive v3 Resumable Upload session (handles up to 50 MB cleanly!)
      const initRes = await fetch(`${apiBase}/upload/drive/v3/files?uploadType=resumable&fields=id`, {
        method: 'POST',
        headers: {
          Authorization: 'Bearer ' + token,
          'Content-Type': 'application/json; charset=UTF-8',
          'X-Upload-Content-Type': mime,
          'X-Upload-Content-Length': String(buf.length)
        },
        body: JSON.stringify({ name: safeName, parents: [folderId] }),
        signal: AbortSignal.timeout(20000)
      });
      if (!initRes.ok) {
        const txt = await initRes.text().catch(() => '');
        throw new Error(`Drive init ${initRes.status}: ${txt.slice(0, 120)}`);
      }
      const uploadUrl = initRes.headers.get('location') || '';
      if (!uploadUrl) throw new Error('Mangler resumable Location header fra Google Drive');

      // Step 2: Upload raw binary buffer directly to resumable session URL
      const putRes = await fetch(uploadUrl, {
        method: 'PUT',
        headers: {
          'Content-Type': mime,
          'Content-Length': String(buf.length)
        },
        body: buf,
        signal: AbortSignal.timeout(120000)
      });
      const out = await putRes.json().catch(() => ({}));
      if (!putRes.ok || !out.id) {
        throw new Error(`Drive PUT ${putRes.status}: ${JSON.stringify(out).slice(0, 120)}`);
      }
      gdriveRuntime.uploadsDone++;
      gdriveRuntime.lastError = '';
      recordMediaIndexScope(hash, { size: buf.length, mime, name: meta && meta.name }, scopeKey, unixMs, out.id);
      attachDriveIdToHistoryMessages(hash, out.id);
      saveState();
      return String(out.id);
    } catch (e) {
      gdriveRuntime.lastError = String((e && e.message) || e).slice(0, 180);
      return '';
    } finally {
      gdriveRuntime.inFlight.delete(hash);
    }
  })();
  gdriveRuntime.inFlight.set(hash, task);
  return task;
}

async function testGdriveConnection() {
  if (!isGdriveConfigured()) {
    return { ok: false, error: 'Mangler Client ID, Client Secret eller Refresh Token.' };
  }
  try {
    const cfg = getGdriveConfig();
    const apiBase = cfg.testBase || 'https://www.googleapis.com';
    const token = await getGdriveAccessToken();
    const folderId = await ensureGdriveFolderId(token);
    const r = await fetch(`${apiBase}/drive/v3/files/${encodeURIComponent(folderId)}?fields=id,name,mimeType`, {
      headers: { Authorization: 'Bearer ' + token },
      signal: AbortSignal.timeout(15000)
    });
    const d = await r.json().catch(() => ({}));
    if (!r.ok || !d.id) {
      const msg = (d.error && d.error.message) || ('HTTP ' + r.status);
      gdriveRuntime.lastError = msg;
      return { ok: false, error: 'Mappe-sjekk feilet: ' + msg };
    }
    gdriveRuntime.lastError = '';
    return { ok: true, folderName: d.name || 'min-chat-media', folderId: d.id };
  } catch (e) {
    gdriveRuntime.lastError = String((e && e.message) || e).slice(0, 180);
    return { ok: false, error: gdriveRuntime.lastError };
  }
}

function storeBufferInRam(buf, meta, scopeKey, unixMs) {
  if (!buf || !buf.length || buf.length > MEDIA_RAM_LIMIT_BYTES) return '';
  const hash = (meta && meta.hash) || crypto.createHash('sha1').update(buf).digest('hex').slice(0, 16);
  const ts = Number(unixMs) || Date.now();
  const existing = ramMediaCache.get(hash);
  if (existing) {
    ramMediaCache.delete(hash);
    if (scopeKey) existing.scopes.add(scopeKey);
    if (ts > existing.maxUnixMs) existing.maxUnixMs = ts;
    existing.storedAt = Date.now();
    ramMediaCache.set(hash, existing);
    return hash;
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
    mime: String((meta && meta.mime) || 'application/octet-stream').slice(0, 64),
    name: String((meta && meta.name) || 'fil').slice(0, 80),
    size: buf.length,
    storedAt: Date.now(),
    scopes,
    maxUnixMs: ts
  });
  ramMediaBytes += buf.length;
  return hash;
}

function canAccountAccessScopes(acc, scopesIterable, maxUnixMs) {
  if (!acc) return false;
  if (acc.handle === ADMIN_HANDLE) return true;
  const myId = acc.accountId;
  if (state.bannedDevices[myId]) return false;
  const firstJoined = Number(acc.firstJoinedMs) || 0;
  for (const sc of (scopesIterable || [])) {
    if (sc.startsWith('dm:')) {
      const parts = sc.slice(3).split('|');
      if (parts.includes(myId) && maxUnixMs >= firstJoined) return true;
    } else if (sc.startsWith('#')) {
      const canSeeCh = canAccessChannel({ status: 'approved', deviceId: myId, role: acc.role || 'verified', isAdminAccount: false }, sc);
      if (canSeeCh) {
        const custom = state.customChannels[sc];
        const joinedMs = custom && custom.memberJoinedMs && Number(custom.memberJoinedMs[myId]);
        const cutoff = joinedMs || firstJoined;
        if (maxUnixMs >= cutoff) return true;
      }
    }
  }
  return false;
}

function findMediaMetaFromHistory(hash) {
  const scopes = new Set();
  let maxUnixMs = 0;
  let driveId = '';
  let mime = '';
  let name = '';
  let size = 0;
  for (const [ch, list] of channelHistory.entries()) {
    for (const m of (list || [])) {
      if (m && m.file && m.file.hash === hash) {
        scopes.add(ch);
        maxUnixMs = Math.max(maxUnixMs, msgUnixMs(m));
        if (!driveId && m.file.driveId) driveId = m.file.driveId;
        if (!mime && m.file.mime) mime = m.file.mime;
        if (!name && m.file.name) name = m.file.name;
        if (!size && m.file.size) size = Number(m.file.size) || 0;
      }
    }
  }
  for (const [rk, list] of dmHistory.entries()) {
    for (const m of (list || [])) {
      if (m && m.file && m.file.hash === hash) {
        scopes.add('dm:' + rk);
        maxUnixMs = Math.max(maxUnixMs, msgUnixMs(m));
        if (!driveId && m.file.driveId) driveId = m.file.driveId;
        if (!mime && m.file.mime) mime = m.file.mime;
        if (!name && m.file.name) name = m.file.name;
        if (!size && m.file.size) size = Number(m.file.size) || 0;
      }
    }
  }
  return { scopes, maxUnixMs, driveId, mime, name, size };
}

function serveBufferWithRange(req, res, buf, mime, name, sourceTag) {
  const total = buf.length;
  const rangeHdr = String(req.headers.range || '');
  const baseHeaders = {
    'Content-Type': mime || 'application/octet-stream',
    'Accept-Ranges': 'bytes',
    'Cache-Control': 'private, max-age=86400',
    'X-Content-Type-Options': 'nosniff',
    'X-Media-Name': encodeURIComponent(name || 'fil'),
    'X-Media-Source': sourceTag || 'ram'
  };
  if (rangeHdr.startsWith('bytes=')) {
    const [rawS, rawE] = rangeHdr.slice(6).split(',')[0].trim().split('-');
    let start = rawS === '' ? Math.max(0, total - Number(rawE)) : Number(rawS);
    let end = rawE === '' ? total - 1 : Number(rawE);
    if (!Number.isFinite(start) || !Number.isFinite(end) || start < 0 || start >= total || end < start) {
      res.writeHead(416, { 'Content-Range': `bytes */${total}` });
      res.end();
      return;
    }
    end = Math.min(total - 1, end);
    const slice = buf.subarray(start, end + 1);
    res.writeHead(206, {
      ...baseHeaders,
      'Content-Range': `bytes ${start}-${end}/${total}`,
      'Content-Length': slice.length
    });
    res.end(slice);
    return;
  }
  res.writeHead(200, { ...baseHeaders, 'Content-Length': total });
  res.end(buf);
}

function formatFileMetaForViewer(fileObj, liveFile) {
  if (liveFile !== undefined && liveFile) {
    const h = liveFile.hash || '';
    const hasDrive = !!(liveFile.driveId || (h && getMediaDriveId(h) && isGdriveConfigured()));
    const out = { ...stripFileData(liveFile), inRam: !!(h && ramMediaCache.has(h)), inDrive: hasDrive };
    if (liveFile.data && liveFile.size <= 3 * 1024 * 1024) out.data = liveFile.data;
    return out;
  }
  if (!fileObj) return null;
  const h = fileObj.hash || '';
  const hasRam = !!(h && ramMediaCache.has(h));
  const hasDrive = !!((fileObj.driveId || (h && getMediaDriveId(h))) && isGdriveConfigured());
  return {
    ...stripFileData(fileObj),
    inRam: hasRam,
    inDrive: hasDrive
  };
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
    maxFileSizeMb: 50,    // Admin-configurable global max attachment size (1–50 MB)
    maxFileSizeCustom: false,
    gdriveClientId: '',
    gdriveClientSecret: '',
    gdriveRefreshToken: '',
    gdriveFolderId: DEFAULT_GDRIVE_FOLDER_ID,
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
  mediaIndex: {},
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
const GARTIC_INVITE_COOLDOWN_MS = 60 * 1000;
const garticInviteByUser = new Map();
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
    inviteCooldownEndsAt: Math.max((lobby.lastInviteAt || 0) + GARTIC_INVITE_COOLDOWN_MS, (garticInviteByUser.get(viewerId) || 0) + GARTIC_INVITE_COOLDOWN_MS),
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
    mediaIndex: ensureMediaIndex(),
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
    gdrive: buildGdriveStatusForAdmin(),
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
  if (saved.settings) {
    Object.assign(state.settings, saved.settings);
    if (!state.settings.maxFileSizeCustom && Number(state.settings.maxFileSizeMb) === 6) state.settings.maxFileSizeMb = 50;
  }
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
  if (saved.mediaIndex && typeof saved.mediaIndex === 'object') Object.assign(ensureMediaIndex(), saved.mediaIndex);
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
      if (saved.mediaIndex && typeof saved.mediaIndex === 'object') Object.assign(ensureMediaIndex(), saved.mediaIndex);
      if (!state.settings.maxFileSizeCustom && Number(state.settings.maxFileSizeMb) === 6) state.settings.maxFileSizeMb = 50;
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

  // --- v3.11.0: Binary HTTP Media Upload (up to 50 MB, 250 MB Hot RAM + Background Google Drive Sync!) ---
  if (reqPath === '/api/media/upload' && req.method === 'POST') {
    const found = getSessionAccount(extractRequestToken(req));
    if (!found) {
      sendJsonRes(res, 401, { ok: false, error: 'Ikke innlogget.' });
      return;
    }
    const acc = found.account;
    if (state.bannedDevices[acc.accountId] && acc.handle !== ADMIN_HANDLE) {
      sendJsonRes(res, 403, { ok: false, error: 'Denne kontoen er utestengt.' });
      return;
    }
    if (isSilentBanned(acc.accountId)) {
      sendJsonRes(res, 503, { ok: false, error: 'Kunne ikke laste opp fil akkurat nå.' });
      return;
    }
    if (state.mutedDevices[acc.accountId] && acc.handle !== ADMIN_HANDLE) {
      sendJsonRes(res, 403, { ok: false, error: 'Du er dempet og kan ikke laste opp filer.' });
      return;
    }

    const maxMb = getMaxFileSizeMb();
    const maxBytes = maxMb * 1024 * 1024;
    const declaredLen = Number(req.headers['content-length']) || 0;
    if (declaredLen > maxBytes) {
      sendJsonRes(res, 413, { ok: false, error: `Filen er for stor (maks ${maxMb} MB).` });
      return;
    }

    let rawName = 'fil';
    try { rawName = decodeURIComponent(String(req.headers['x-file-name'] || 'fil')); } catch {}
    const name = rawName.replace(/[<>:"/\\|?*\x00-\x1F]/g, '_').slice(0, 80) || 'fil';
    const mime = String(req.headers['x-file-mime'] || req.headers['content-type'] || 'application/octet-stream').split(';')[0].trim().slice(0, 64).toLowerCase();
    const scopeType = String(req.headers['x-scope-type'] || 'channel').toLowerCase();
    const rawTarget = String(req.headers['x-scope-target'] || '#general-1').trim();
    let scopeKey = '#general-1';
    if (scopeType === 'dm' && rawTarget) {
      scopeKey = 'dm:' + dmRoomKey(acc.accountId, rawTarget);
    } else {
      const ch = rawTarget.startsWith('#') ? rawTarget.slice(0, 32).toLowerCase() : '#general-1';
      const metaCheck = { status: 'approved', deviceId: acc.accountId, role: acc.handle === ADMIN_HANDLE ? 'admin' : (acc.role || 'verified'), isAdminAccount: acc.handle === ADMIN_HANDLE };
      if (!canAccessChannel(metaCheck, ch)) {
        sendJsonRes(res, 403, { ok: false, error: 'Ingen tilgang til denne kanalen.' });
        return;
      }
      scopeKey = ch;
    }

    const chunks = [];
    let totalBytes = 0;
    let aborted = false;
    await new Promise((resolve) => {
      req.on('data', (chunk) => {
        if (aborted) return;
        totalBytes += chunk.length;
        if (totalBytes > maxBytes) {
          aborted = true;
          chunks.length = 0;
          sendJsonRes(res, 413, { ok: false, error: `Filen er for stor (maks ${maxMb} MB).` });
          try { req.destroy(); } catch {}
          resolve();
          return;
        }
        chunks.push(chunk);
      });
      req.on('end', () => resolve());
      req.on('error', () => { aborted = true; resolve(); });
    });
    if (aborted) return;
    if (totalBytes <= 0) {
      sendJsonRes(res, 400, { ok: false, error: 'Tom fil.' });
      return;
    }

    const buf = Buffer.concat(chunks, totalBytes);
    const isImage = mime.startsWith('image/') || /\.(png|jpe?g|gif|bmp|webp)$/i.test(name);
    const isAudio = !isImage && (mime.startsWith('audio/') || /\.(mp3|wav|ogg|m4a|flac|aac|opus)$/i.test(name));
    const isVideo = !isImage && !isAudio && (mime.startsWith('video/') || /\.(mp4|webm|mov|m4v)$/i.test(name));
    const hash = crypto.createHash('sha1').update(buf).digest('hex').slice(0, 16);
    const nowMs = Date.now();
    const meta = { name, size: buf.length, mime, isImage, isVideo, isAudio, hash };

    // 1. Store immediately in 250 MB Hot RAM Buffer for instant playback/loading!
    storeBufferInRam(buf, meta, scopeKey, nowMs);
    const existingDriveId = getMediaDriveId(hash);
    recordMediaIndexScope(hash, meta, scopeKey, nowMs, existingDriveId);

    // 2. Upload asynchronously to private Google Drive folder (min-chat-media) if configured!
    let driveUploading = false;
    if (isGdriveConfigured() && !existingDriveId) {
      driveUploading = true;
      uploadBufferToDrive(hash, buf, meta, scopeKey, nowMs).catch(() => {});
    }

    sendJsonRes(res, 200, {
      ok: true,
      file: {
        ...meta,
        inRam: ramMediaCache.has(hash),
        inDrive: !!(existingDriveId && isGdriveConfigured()),
        driveUploading
      }
    });
    return;
  }

  // --- v3.11.0: Authenticated Hybrid Media Endpoint (250 MB RAM Buffer -> Google Drive Fallback + Range Streaming!) ---
  if (reqPath.startsWith('/api/media/') && req.method === 'GET') {
    const qToken = parsedUrl.searchParams.get('t') || '';
    const found = getSessionAccount(extractRequestToken(req) || qToken);
    if (!found) {
      sendJsonRes(res, 401, { ok: false, error: 'Ikke innlogget.' });
      return;
    }
    if (isSilentBanned(found.account.accountId)) {
      sendJsonRes(res, 503, { ok: false, error: 'Kunne ikke laste vedlegg akkurat nå.' });
      return;
    }
    const hash = decodeURIComponent(reqPath.slice('/api/media/'.length)).replace(/[^a-fA-F0-9]/g, '').slice(0, 32);
    if (!hash) {
      sendJsonRes(res, 404, { ok: false, error: 'Ugyldig fil-ID.' });
      return;
    }

    // 1. FAST PATH: 250 MB Hot RAM Buffer (instant, full Range support!)
    const entry = ramMediaCache.get(hash);
    if (entry && entry.buf) {
      if (!canAccountAccessScopes(found.account, entry.scopes, entry.maxUnixMs)) {
        const histInfo = findMediaMetaFromHistory(hash);
        if (!canAccountAccessScopes(found.account, histInfo.scopes, histInfo.maxUnixMs)) {
          sendJsonRes(res, 403, { ok: false, error: 'Ingen tilgang.' });
          return;
        }
      }
      serveBufferWithRange(req, res, entry.buf, entry.mime, entry.name, 'ram');
      return;
    }

    // 2. PERMANENT PATH: Google Drive Private Folder (min-chat-media) + auto re-warm RAM cache!
    const idxEntry = ensureMediaIndex()[hash] || null;
    const histInfo = findMediaMetaFromHistory(hash);
    const mergedScopes = new Set([...(idxEntry && Array.isArray(idxEntry.sc) ? idxEntry.sc : []), ...histInfo.scopes]);
    const maxTs = Math.max(Number(idxEntry && idxEntry.t) || 0, histInfo.maxUnixMs || 0);
    const driveId = (idxEntry && idxEntry.d) || histInfo.driveId || '';

    if (!driveId || !isGdriveConfigured()) {
      res.writeHead(404, { 'Content-Type': 'application/json; charset=utf-8' });
      res.end(JSON.stringify({ ok: false, error: 'Media er ikke lenger i serverens 250 MB RAM-buffer.' }));
      return;
    }
    if (!canAccountAccessScopes(found.account, mergedScopes, maxTs)) {
      sendJsonRes(res, 403, { ok: false, error: 'Ingen tilgang.' });
      return;
    }

    try {
      const cfg = getGdriveConfig();
      const apiBase = cfg.testBase || 'https://www.googleapis.com';
      const token = await getGdriveAccessToken();
      const driveHeaders = { Authorization: 'Bearer ' + token };
      const isRangeReq = typeof req.headers.range === 'string' && req.headers.range.startsWith('bytes=');
      if (isRangeReq) driveHeaders.Range = req.headers.range;

      const dRes = await fetch(`${apiBase}/drive/v3/files/${encodeURIComponent(driveId)}?alt=media`, {
        method: 'GET',
        headers: driveHeaders,
        signal: AbortSignal.timeout(90000)
      });
      if (!dRes.ok && dRes.status !== 206) {
        sendJsonRes(res, dRes.status === 404 ? 404 : 502, { ok: false, error: 'Kunne ikke hente fil fra Google Drive.' });
        return;
      }

      const mime = (idxEntry && idxEntry.m) || histInfo.mime || dRes.headers.get('content-type') || 'application/octet-stream';
      const fName = (idxEntry && idxEntry.n) || histInfo.name || 'fil';
      const contentLen = Number(dRes.headers.get('content-length')) || 0;
      const outHeaders = {
        'Content-Type': mime,
        'Accept-Ranges': 'bytes',
        'Cache-Control': 'private, max-age=86400',
        'X-Content-Type-Options': 'nosniff',
        'X-Media-Name': encodeURIComponent(fName),
        'X-Media-Source': 'gdrive'
      };
      if (contentLen > 0) outHeaders['Content-Length'] = contentLen;
      const cRange = dRes.headers.get('content-range');
      if (cRange) outHeaders['Content-Range'] = cRange;

      gdriveRuntime.downloadsFromDrive++;
      res.writeHead(dRes.status === 206 ? 206 : 200, outHeaders);

      const shouldRewarm = !isRangeReq && dRes.status === 200 && contentLen > 0 && contentLen <= DRIVE_REWARM_MAX_BYTES;
      const rewarmChunks = shouldRewarm ? [] : null;
      let rewarmBytes = 0;

      if (dRes.body && typeof dRes.body.getReader === 'function') {
        const reader = dRes.body.getReader();
        while (true) {
          const { done, value } = await reader.read();
          if (done) break;
          const chunk = Buffer.from(value);
          res.write(chunk);
          if (rewarmChunks) {
            rewarmBytes += chunk.length;
            if (rewarmBytes <= DRIVE_REWARM_MAX_BYTES) rewarmChunks.push(chunk);
            else rewarmChunks.length = 0;
          }
        }
        res.end();
      } else {
        const ab = await dRes.arrayBuffer();
        const buf = Buffer.from(ab);
        res.end(buf);
        if (shouldRewarm && buf.length <= DRIVE_REWARM_MAX_BYTES) rewarmChunks.push(buf);
      }

      if (shouldRewarm && rewarmChunks && rewarmChunks.length > 0) {
        const fullBuf = Buffer.concat(rewarmChunks);
        for (const sc of mergedScopes) {
          storeBufferInRam(fullBuf, { hash, mime, name: fName, size: fullBuf.length }, sc, maxTs);
        }
        if (mergedScopes.size === 0) {
          storeBufferInRam(fullBuf, { hash, mime, name: fName, size: fullBuf.length }, '#general-1', maxTs);
        }
      }
      return;
    } catch (e) {
      gdriveRuntime.lastError = String((e && e.message) || e).slice(0, 180);
      if (!res.headersSent) {
        sendJsonRes(res, 502, { ok: false, error: 'Feil ved henting fra Google Drive.' });
      } else {
        try { res.end(); } catch {}
      }
      return;
    }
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
    file: formatFileMetaForViewer(m.file, liveFile),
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
    file: formatFileMetaForViewer(m.file, liveFile),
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
    settings: {
      ...state.settings,
      gdriveClientSecret: state.settings.gdriveClientSecret ? '__UNCHANGED__' : '',
      gdriveRefreshToken: state.settings.gdriveRefreshToken ? '__UNCHANGED__' : '',
      gdriveHasSecret: !!(process.env.GDRIVE_CLIENT_SECRET || state.settings.gdriveClientSecret),
      gdriveHasToken: !!(process.env.GDRIVE_REFRESH_TOKEN || state.settings.gdriveRefreshToken)
    },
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

    if (msg.type === 'gartic_invite') {
      const myId = ws.meta.deviceId;
      const lobby = garticLobbies.get(String(msg.lobbyId || ''));
      if (!lobby || !myId) return;
      if (!lobby.players.includes(myId) && !lobby.spectators.has(myId)) return;
      if (state.mutedDevices[myId] && ws.meta.role !== 'admin' && !ws.meta.isAdminAccount) {
        safeSend(ws, { type: 'social_notice', text: 'Du er dempet og kan ikke sende invitasjon.' });
        return;
      }
      const now = Date.now();
      const remLobby = (lobby.lastInviteAt || 0) + GARTIC_INVITE_COOLDOWN_MS - now;
      const remUser = (garticInviteByUser.get(myId) || 0) + GARTIC_INVITE_COOLDOWN_MS - now;
      const remMs = Math.max(remLobby, remUser);
      if (remMs > 0) {
        const sec = Math.ceil(remMs / 1000);
        safeSend(ws, { type: 'social_notice', text: `⏳ Vent ${sec}s før du sender ny invitasjon i #general-1.` });
        broadcastGarticState(lobby);
        return;
      }
      lobby.lastInviteAt = now;
      garticInviteByUser.set(myId, now);
      const onlineMap = getOnlineByDevice();
      const senderName = getDisplayName(myId, onlineMap) || ws.meta.user || 'Spiller';
      const ch = '#general-1';
      const arr = channelHistory.get(ch) || [];
      const seq = nextSeq++;
      const rec = {
        seq,
        msgId: `${now}-${seq}`,
        type: 'chat',
        channel: ch,
        user: senderName,
        handle: ws.meta.handle || '',
        deviceTag: deviceTagFor(myId),
        color: ws.meta.color || '#dbdee1',
        role: ws.meta.role,
        deviceId: myId,
        fingerprint: ws.meta.fingerprint,
        ip: ws.meta.ip,
        host: ws.meta.host,
        text: `📞 Bli med på **Gartic Phone** (${lobby.name})! Gå til **Spill → 📞 Gartic Phone** og klikk Bli med!`,
        replyTo: null,
        reactions: {},
        edited: false,
        editedAt: '',
        gif: null,
        poll: null,
        file: null,
        time: formatShortTime(),
        isoTime: formatIsoNow(),
        unixMs: now
      };
      arr.push(rec);
      if (arr.length > MAX_CHANNEL_HISTORY) arr.shift();
      channelHistory.set(ch, arr);
      appendVaultRecord(rec);
      broadcastChatOrSystem(rec, null);
      broadcastGarticState(lobby);
      safeSend(ws, { type: 'social_notice', text: '📢 Invitasjon sendt i #general-1! (60s cooldown)' });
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
  state.mediaIndex = copyObj(src.mediaIndex, {});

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
      state.settings.maxFileSizeCustom = true;
    }
    saveState();
    runAutoPrune();
    for (const c of wss.clients) pushConfigToClient(c);
    broadcastAdminState();
    return;
  }

  if (action === 'save_gdrive_settings') {
    if (typeof cmd.clientId === 'string') state.settings.gdriveClientId = cmd.clientId.trim().slice(0, 260);
    if (typeof cmd.clientSecret === 'string' && cmd.clientSecret.trim() !== '__UNCHANGED__') {
      state.settings.gdriveClientSecret = cmd.clientSecret.trim().slice(0, 260);
    }
    if (typeof cmd.refreshToken === 'string' && cmd.refreshToken.trim() !== '__UNCHANGED__') {
      state.settings.gdriveRefreshToken = cmd.refreshToken.trim().slice(0, 512);
    }
    if (typeof cmd.folderId === 'string') {
      state.settings.gdriveFolderId = cmd.folderId.trim().slice(0, 128) || DEFAULT_GDRIVE_FOLDER_ID;
    }
    gdriveRuntime.accessToken = '';
    gdriveRuntime.tokenExpiresAt = 0;
    gdriveRuntime.resolvedFolderId = '';
    saveState();
    broadcastAdminState();
    safeSend(adminWs, { type: 'admin_console_out', text: '☁️ Google Drive-innstillinger lagret!' });
    return;
  }

  if (action === 'test_gdrive_connection') {
    testGdriveConnection().then((res) => {
      broadcastAdminState();
      safeSend(adminWs, { type: 'admin_gdrive_test_result', ...res });
    });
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
