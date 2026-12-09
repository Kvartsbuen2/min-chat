const http = require('http');
const https = require('https');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const zlib = require('zlib');
const readline = require('readline');
const { WebSocketServer, WebSocket } = require('ws');

const PORT = process.env.PORT || 3000;
const SERVER_VERSION = '3.11.1';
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
