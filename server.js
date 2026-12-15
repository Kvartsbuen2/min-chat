const http = require('http');
const https = require('https');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const zlib = require('zlib');
const readline = require('readline');
const { WebSocketServer, WebSocket } = require('ws');

const PORT = process.env.PORT || 3000;
const SERVER_VERSION = '3.12.1';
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
const MESSAGE_ANON_AGE_MS = Math.max(1000, Number(process.env.MESSAGE_ANON_AGE_MS) || (24 * 60 * 60 * 1000)); // v3.12.1: messages >= 24h old become anonymous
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
        text: String(orig.text || fallbackText).trim().slice(0, 140),
        unixMs: msgUnixMs(orig)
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

function isMessageAgedAnonymous(m, nowMs = Date.now()) {
  if (!m || m.type === 'system') return false;
  const ts = msgUnixMs(m);
  return ts > 0 && (nowMs - ts) >= MESSAGE_ANON_AGE_MS;
}

function isReplyTargetAged(replyTo, chList, nowMs = Date.now()) {
  if (!replyTo || typeof replyTo !== 'object') return false;
  const repTs = Number(replyTo.unixMs) || 0;
  if (repTs > 0 && (nowMs - repTs) >= MESSAGE_ANON_AGE_MS) return true;
  if (replyTo.msgId && Array.isArray(chList)) {
    const orig = chList.find((x) => x && x.msgId === replyTo.msgId);
    if (orig && isMessageAgedAnonymous(orig, nowMs)) return true;
  }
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
    syncDegraded: silent,
    messageAnonAgeMs: MESSAGE_ANON_AGE_MS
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
  const isAnonCh = isChannelAnonymous(m.channel);
  const isAgedAnon = isMessageAgedAnonymous(m);
  const isAnon = isAnonCh || isAgedAnon;
  const isUnlockedAdmin = !!includePollVoters;
  const hideId = isAnon && !isUnlockedAdmin; // ONLY unlocked admin sees real identity!
  const chList = channelHistory.get(m.channel) || null;
  const hideReply = hideId || (!isUnlockedAdmin && isReplyTargetAged(m.replyTo, chList));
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
    ...(isAnon ? {
      anonymous: true,
      ...(isAgedAnon ? { agedAnonymous: true } : {}),
      ...(isUnlockedAdmin && isAnonCh ? { channelAnon: true } : {}),
      isMine: !!(viewerId && m.deviceId && m.deviceId === viewerId)
    } : {}),
    text: m.text,
    edited: !!m.edited,
    editedAt: m.editedAt || '',
    replyTo: formatReplyForViewer(m.replyTo || null, viewerId || '', hideReply),
    reactions: formatReactionsForViewer(m.reactions || {}, viewerId || '', hideId),
    gif: m.gif || null,
    poll: m.poll ? formatPollForViewer(m.poll, viewerId || '', isUnlockedAdmin) : null,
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

function resolvePinsForScope(scope, key, list, cutoffMs = 0, hideIdentities = false, viewerIsUnlockedAdmin = false) {
  const scopeKey = scope === 'dm' ? ('dm:' + key) : key;
  const ids = Array.isArray(state.pins[scopeKey]) ? state.pins[scopeKey] : [];
  if (!ids.length) return [];
  const byId = new Map();
  for (const m of (list || [])) { if (m && m.msgId) byId.set(m.msgId, m); }
  const nowMs = Date.now();
  const out = [];
  for (const id of ids) {
    const m = byId.get(id);
    if (!m) continue;
    if (cutoffMs > 0 && msgUnixMs(m) < cutoffMs) continue;
    const hideThis = hideIdentities || (scope === 'channel' && !viewerIsUnlockedAdmin && isMessageAgedAnonymous(m, nowMs));
    out.push({
      msgId: m.msgId,
      seq: Number(m.seq) || 0,
      user: hideThis ? 'Anonym' : (m.user || 'Bruker'),
      handle: hideThis ? '' : (m.handle || getHandleFor(m.deviceId || m.fromDeviceId)),
      color: hideThis ? '#949ba4' : (m.color || '#dbdee1'),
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
    cooldowns: state.cooldowns,
    messageAnonAgeMs: MESSAGE_ANON_AGE_MS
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
              const isUnl = c.meta.role === 'admin' && c.meta.adminUnlocked === true;
              const hidePin = isChannelAnonymous(ch) && !isUnl;
              safeSend(c, { type: 'pins_update', scope: 'channel', channel: ch, pins: resolvePinsForScope('channel', ch, arr, getViewerCutoffMs(c.meta, 'channel', ch), hidePin, isUnl) });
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
            const hideRx = (isChannelAnonymous(ch) || isMessageAgedAnonymous(target)) && !(c.meta.role === 'admin' && c.meta.adminUnlocked === true);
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
            const isUnl = c.meta.role === 'admin' && c.meta.adminUnlocked === true;
            const hidePin = isChannelAnonymous(ch) && !isUnl;
            safeSend(c, { type: 'pins_update', scope: 'channel', channel: ch, pins: resolvePinsForScope('channel', ch, list, getViewerCutoffMs(c.meta, 'channel', ch), hidePin, isUnl) });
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
        const isUnl = ws.meta.role === 'admin' && ws.meta.adminUnlocked === true;
        const hidePin = isChannelAnonymous(ch) && !isUnl;
        safeSend(ws, { type: 'pins_update', scope: 'channel', channel: ch, pins: resolvePinsForScope('channel', ch, list, getViewerCutoffMs(ws.meta, 'channel', ch), hidePin, isUnl) });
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
