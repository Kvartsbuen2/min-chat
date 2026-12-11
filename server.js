const http = require('http');
const https = require('https');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const zlib = require('zlib');
const readline = require('readline');
const { WebSocketServer, WebSocket } = require('ws');

const PORT = process.env.PORT || 3000;
const SERVER_VERSION = '3.12.0';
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
  anonymousChannels: {}, // v3.12.0: channelName -> true (hides all sender names & IDs from non-unlocked-admin browsers!)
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

function isChannelAnonymous(channelName) {
  const ch = String(channelName || '').trim().toLowerCase();
  if (!ch) return false;
  if (state.anonymousChannels && state.anonymousChannels[ch]) return true;
  if (state.customChannels && state.customChannels[ch] && state.customChannels[ch].anonymous) return true;
  return false;
}

function getAnonymousChannelList() {
  const out = new Set();
  for (const [ch, on] of Object.entries(state.anonymousChannels || {})) {
    if (on) out.add(ch);
  }
  for (const [ch, obj] of Object.entries(state.customChannels || {})) {
    if (obj && obj.anonymous) out.add(ch);
  }
  return Array.from(out);
}

function formatReactionsForViewer(reactions, viewerId, hideIdentities) {
  if (!reactions || typeof reactions !== 'object') return {};
  if (!hideIdentities) return reactions;
  const out = {};
  for (const [em, ids] of Object.entries(reactions)) {
    if (!Array.isArray(ids) || ids.length === 0) continue;
    let anonSeq = 0;
    out[em] = ids.map((id) => (viewerId && id === viewerId) ? '__me__' : ('__a' + (++anonSeq) + '__'));
  }
  return out;
}

function formatReplyForViewer(replyTo, viewerId, hideIdentities) {
  if (!replyTo || typeof replyTo !== 'object') return null;
  if (!hideIdentities) return replyTo;
  return {
    msgId: replyTo.msgId || '',
    user: 'Anonym',
    handle: '',
    color: '#949ba4',
    text: replyTo.text || '',
    isReplyToMe: !!(viewerId && replyTo.deviceId && replyTo.deviceId === viewerId)
  };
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
    base.albumAutoPlay = !!lobby.albumAutoPlay;
    base.watchedBooks = Array.isArray(lobby.watchedBooks) ? lobby.watchedBooks : [0];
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

function isGarticHostOrAdmin(lobby, ws) {
  if (!lobby || !ws || !ws.meta) return false;
  return lobby.hostDeviceId === ws.meta.deviceId || ws.meta.role === 'admin' || !!ws.meta.isAdminAccount;
}

function clearGarticAlbumTimer(lobby) {
  if (lobby && lobby.albumTimer) {
    clearTimeout(lobby.albumTimer);
    lobby.albumTimer = null;
  }
}

function clearGarticTimer(lobby) {
  if (lobby && lobby.roundTimer) {
    clearTimeout(lobby.roundTimer);
    lobby.roundTimer = null;
  }
  clearGarticAlbumTimer(lobby);
}

function scheduleGarticAlbumAutoStep(lobby) {
  clearGarticAlbumTimer(lobby);
  if (!lobby || lobby.status !== 'album' || !lobby.albumAutoPlay || lobby.mode === 'animation') return;
  const curBook = lobby.books && lobby.books[lobby.albumBookIdx];
  if (!curBook || !Array.isArray(curBook.entries)) return;
  const maxStep = Math.max(0, curBook.entries.length - 1);
  if (lobby.albumStepIdx >= maxStep) {
    lobby.albumAutoPlay = false;
    broadcastGarticState(lobby);
    return;
  }
  const curEntry = curBook.entries[lobby.albumStepIdx];
  const delayMs = Number(process.env.GARTIC_AUTO_STEP_MS) || ((curEntry && curEntry.type === 'draw') ? 3100 : 2200);
  const expectedBook = lobby.albumBookIdx;
  const expectedStep = lobby.albumStepIdx;
  lobby.albumTimer = setTimeout(() => {
    if (!garticLobbies.has(lobby.id) || lobby.status !== 'album' || !lobby.albumAutoPlay) return;
    if (lobby.albumBookIdx !== expectedBook || lobby.albumStepIdx !== expectedStep) return;
    const bk = lobby.books && lobby.books[lobby.albumBookIdx];
    const maxS = bk ? Math.max(0, bk.entries.length - 1) : 0;
    lobby.albumStepIdx = Math.min(maxS, lobby.albumStepIdx + 1);
    if (lobby.albumStepIdx >= maxS) {
      // Stop automatically at the end of this album so Host clicks to choose the next album!
      lobby.albumAutoPlay = false;
      broadcastGarticState(lobby);
    } else {
      broadcastGarticState(lobby);
      scheduleGarticAlbumAutoStep(lobby);
    }
  }, delayMs);
  if (lobby.albumTimer.unref) lobby.albumTimer.unref();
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
    lobby.watchedBooks = [0];
    lobby.albumStepIdx = lobby.mode === 'animation' ? Math.max(0, (lobby.books[0] && lobby.books[0].entries.length - 1) || 0) : 0;
    lobby.albumAnimPlaying = lobby.mode === 'animation';
    lobby.albumAutoPlay = lobby.mode !== 'animation' && ((lobby.books[0] && lobby.books[0].entries.length > 1) || false);
    lobby.lastActivityAt = Date.now();
    pushGarticSysChat(lobby, '📖 Alle runder ferdig! Albumet spilles av automatisk — velg neste album når dere er klare!');
    broadcastGarticState(lobby);
    broadcastGarticLobbies();
    scheduleGarticAlbumAutoStep(lobby);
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
    anonymousChannels: state.anonymousChannels || {},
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
  if (saved.anonymousChannels && typeof saved.anonymousChannels === 'object') Object.assign(state.anonymousChannels, saved.anonymousChannels);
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
      if (saved.anonymousChannels && typeof saved.anonymousChannels === 'object') Object.assign(state.anonymousChannels, saved.anonymousChannels);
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

  // Visible custom channels for this user (ONLY ones they own or were invited to — NEVER leak other private channels or anonymous IDs!)
  const isUnlockedAdm = ws.meta.role === 'admin' && ws.meta.adminUnlocked === true;
  const visibleChannels = [];
  for (const ch of Object.values(state.customChannels)) {
    const isOwner = ch.ownerDeviceId === myId;
    const isMember = Array.isArray(ch.members) && ch.members.includes(myId);
    if (isOwner || isMember) {
      const isAnon = isChannelAnonymous(ch.name);
      const hideMeta = isAnon && !isUnlockedAdm;
      visibleChannels.push({
        name: ch.name,
        anonymous: isAnon,
        ownerDeviceId: hideMeta ? '' : ch.ownerDeviceId,
        ownerName: hideMeta ? 'Anonym' : getDisplayName(ch.ownerDeviceId, onlineMap),
        ownerHandle: hideMeta ? '' : getHandleFor(ch.ownerDeviceId, onlineMap),
        isOwner,
        memberCount: (ch.members || []).length,
        members: hideMeta ? [] : (ch.members || []).map((id) => ({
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
    anonymousChannels: getAnonymousChannelList(),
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
      const hideTyp = isChannelAnonymous(prev.channel) && !(c.meta.role === 'admin' && c.meta.adminUnlocked === true);
      safeSend(c, {
        type: 'typing',
        scope: 'channel',
        channel: prev.channel,
        fromDeviceId: hideTyp ? 'anon' : ws.meta.deviceId,
        user: hideTyp ? 'Anonym' : ws.meta.user,
        handle: hideTyp ? '' : (ws.meta.handle || ''),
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
  const isAnon = isChannelAnonymous(m.channel);
  const hideId = isAnon && !includePollVoters; // ONLY unlocked admin (includePollVoters === true) sees real identity!
  return {
    type: 'chat',
    seq: Number(m.seq) || 0,
    msgId: m.msgId,
    channel: m.channel,
    user: hideId ? 'Anonym' : m.user,
    handle: hideId ? '' : (m.handle || getHandleFor(m.deviceId)),
    deviceTag: hideId ? '' : (m.deviceTag || deviceTagFor(m.deviceId)),
    color: hideId ? '#949ba4' : m.color,
    role: hideId ? 'user' : publicRoleFor(m.role, viewerIsAdmin),
    deviceId: hideId ? '' : (m.deviceId || ''),
    ...(isAnon ? { anonymous: true, isMine: !!(viewerId && m.deviceId && m.deviceId === viewerId) } : {}),
    text: m.text,
    edited: !!m.edited,
    editedAt: m.editedAt || '',
    replyTo: formatReplyForViewer(m.replyTo || null, viewerId || '', hideId),
    reactions: formatReactionsForViewer(m.reactions || {}, viewerId || '', hideId),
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

function resolvePinsForScope(scope, key, list, cutoffMs = 0, hideIdentities = false) {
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
      user: hideIdentities ? 'Anonym' : (m.user || 'Bruker'),
      handle: hideIdentities ? '' : (m.handle || getHandleFor(m.deviceId || m.fromDeviceId)),
      color: hideIdentities ? '#949ba4' : (m.color || '#dbdee1'),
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
    anonymous: isChannelAnonymous(ch.name),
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
    anonymousChannels: getAnonymousChannelList(),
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
      sendSocialState(ws);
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
      sendSocialState(ws);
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
          const hideTyp = isChannelAnonymous(ch) && !(c.meta.role === 'admin' && c.meta.adminUnlocked === true);
          safeSend(c, {
            type: 'typing',
            scope: 'channel',
            channel: ch,
            fromDeviceId: hideTyp ? 'anon' : ws.meta.deviceId,
            user: hideTyp ? 'Anonym' : ws.meta.user,
            handle: hideTyp ? '' : (ws.meta.handle || ''),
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
            if (pinsChanged) {
              const hidePin = isChannelAnonymous(ch) && !(c.meta.role === 'admin' && c.meta.adminUnlocked === true);
              safeSend(c, { type: 'pins_update', scope: 'channel', channel: ch, pins: resolvePinsForScope('channel', ch, list, getViewerCutoffMs(c.meta, 'channel', ch), hidePin) });
            }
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
            const hideRx = isChannelAnonymous(ch) && !(c.meta.role === 'admin' && c.meta.adminUnlocked === true);
            safeSend(c, { type: 'message_reactions', scope: 'channel', channel: ch, msgId, reactions: formatReactionsForViewer(target.reactions, c.meta.deviceId, hideRx) });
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
        anonymous: !!msg.anonymous,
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
            const hidePin = isChannelAnonymous(ch) && !(c.meta.role === 'admin' && c.meta.adminUnlocked === true);
            safeSend(c, { type: 'pins_update', scope: 'channel', channel: ch, pins: resolvePinsForScope('channel', ch, list, getViewerCutoffMs(c.meta, 'channel', ch), hidePin) });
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
        const hidePin = isChannelAnonymous(ch) && !(ws.meta.role === 'admin' && ws.meta.adminUnlocked === true);
        safeSend(ws, { type: 'pins_update', scope: 'channel', channel: ch, pins: resolvePinsForScope('channel', ch, list, getViewerCutoffMs(ws.meta, 'channel', ch), hidePin) });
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
        avatars: { [myId]: GARTIC_AVATARS.includes(msg.avatar) ? msg.avatar : defaultGarticAvatar(myId) },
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
      if (GARTIC_AVATARS.includes(msg.avatar)) lobby.avatars[myId] = msg.avatar;
      else if (!lobby.avatars[myId]) lobby.avatars[myId] = defaultGarticAvatar(myId);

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
        if (lobby.players.length === 0) {
          clearGarticTimer(lobby);
          const remSpecs = Array.from(lobby.spectators || []);
          garticLobbies.delete(lobby.id);
          for (const c of wss.clients) {
            if (c.meta && remSpecs.includes(c.meta.deviceId)) {
              safeSend(c, { type: 'gartic_closed', lobbyId: lobby.id, reason: 'Alle spillere forlot rommet.' });
            }
          }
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
      if (!isGarticHostOrAdmin(lobby, ws)) return;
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
      if (!isGarticHostOrAdmin(lobby, ws)) return;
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
      if (!isGarticHostOrAdmin(lobby, ws)) return;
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
      if (!isGarticHostOrAdmin(lobby, ws)) return;
      finalizeGarticRound(lobby);
      return;
    }

    if (msg.type === 'gartic_album_nav') {
      const myId = ws.meta.deviceId;
      const lobby = garticLobbies.get(String(msg.lobbyId || ''));
      if (!lobby || lobby.status !== 'album') return;
      if (!lobby.players.includes(myId) && !lobby.spectators.has(myId)) return;
      if (!isGarticHostOrAdmin(lobby, ws)) return;

      const maxBooks = Math.max(1, lobby.books.length);
      if (!Array.isArray(lobby.watchedBooks)) lobby.watchedBooks = [0];
      if (Number.isInteger(msg.bookIdx)) {
        clearGarticAlbumTimer(lobby);
        lobby.albumBookIdx = Math.max(0, Math.min(maxBooks - 1, msg.bookIdx));
        if (!lobby.watchedBooks.includes(lobby.albumBookIdx)) lobby.watchedBooks.push(lobby.albumBookIdx);
        const curBook = lobby.books[lobby.albumBookIdx];
        const maxSteps = curBook ? Math.max(0, curBook.entries.length - 1) : 0;
        if (msg.revealAll) {
          lobby.albumStepIdx = maxSteps;
          lobby.albumAutoPlay = false;
        } else if (Number.isInteger(msg.stepIdx)) {
          lobby.albumStepIdx = Math.max(0, Math.min(maxSteps, msg.stepIdx));
          lobby.albumAutoPlay = lobby.mode !== 'animation' && lobby.albumStepIdx < maxSteps;
        } else {
          lobby.albumStepIdx = lobby.mode === 'animation' ? maxSteps : 0;
          lobby.albumAutoPlay = lobby.mode !== 'animation' && maxSteps > 0;
        }
      } else if (Number.isInteger(msg.stepIdx)) {
        clearGarticAlbumTimer(lobby);
        const curBook = lobby.books[lobby.albumBookIdx];
        const maxSteps = curBook ? Math.max(0, curBook.entries.length - 1) : 0;
        lobby.albumStepIdx = Math.max(0, Math.min(maxSteps, msg.stepIdx));
        if (lobby.albumStepIdx >= maxSteps) lobby.albumAutoPlay = false;
      } else if (msg.revealAll) {
        clearGarticAlbumTimer(lobby);
        const curBook = lobby.books[lobby.albumBookIdx];
        lobby.albumStepIdx = curBook ? Math.max(0, curBook.entries.length - 1) : 0;
        lobby.albumAutoPlay = false;
      }
      if (typeof msg.autoPlay === 'boolean') {
        const curBook = lobby.books[lobby.albumBookIdx];
        const maxSteps = curBook ? Math.max(0, curBook.entries.length - 1) : 0;
        lobby.albumAutoPlay = msg.autoPlay && lobby.albumStepIdx < maxSteps;
        if (!lobby.albumAutoPlay) clearGarticAlbumTimer(lobby);
      }
      if (typeof msg.animPlaying === 'boolean') lobby.albumAnimPlaying = msg.animPlaying;
      lobby.lastActivityAt = Date.now();
      broadcastGarticState(lobby);
      if (lobby.albumAutoPlay) scheduleGarticAlbumAutoStep(lobby);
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
      if (!isGarticHostOrAdmin(lobby, ws)) return;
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
      if (!lobby) {
        safeSend(ws, { type: 'gartic_closed', lobbyId: String(msg.lobbyId || ''), reason: 'Rommet er allerede lukket.' });
        broadcastGarticLobbies();
        return;
      }
      if (!isGarticHostOrAdmin(lobby, ws)) return;
      clearGarticTimer(lobby);
      const memberSet = new Set([...lobby.players, ...lobby.spectators, myId]);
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
  state.anonymousChannels = copyObj(src.anonymousChannels, {});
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
  if (state.anonymousChannels && state.anonymousChannels[oldName]) {
    state.anonymousChannels[newName] = true;
    delete state.anonymousChannels[oldName];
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
    if (cmd.anonymous) {
      if (!state.anonymousChannels || typeof state.anonymousChannels !== 'object') state.anonymousChannels = {};
      state.anonymousChannels[slug] = true;
    }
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
    if (state.anonymousChannels && state.anonymousChannels[slug]) delete state.anonymousChannels[slug];
    for (const c of wss.clients) {
      if (c.meta && c.meta.channel === slug) c.meta.channel = '#general-1';
    }
    saveState();
    broadcastSocialStates();
    broadcastAdminState();
    return;
  }

  if (action === 'toggle_channel_anonymous') {
    const slug = String(cmd.channel || '').trim().toLowerCase();
    if (!slug) return;
    const isPub = getPublicChannels().includes(slug);
    const custom = state.customChannels && state.customChannels[slug];
    if (!isPub && !custom) return;
    const nextVal = !isChannelAnonymous(slug);
    if (!state.anonymousChannels || typeof state.anonymousChannels !== 'object') state.anonymousChannels = {};
    if (custom) custom.anonymous = nextVal;
    if (nextVal) state.anonymousChannels[slug] = true;
    else delete state.anonymousChannels[slug];
    saveState();
    broadcastSocialStates();
    broadcastAdminState();
    for (const c of wss.clients) {
      if (c.meta && c.meta.status === 'approved' && canAccessChannel(c.meta, slug)) {
        safeSend(c, { type: 'channel_anon_changed', channel: slug, anonymous: nextVal });
      }
    }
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
