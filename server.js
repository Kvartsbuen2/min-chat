const http = require('http');
const https = require('https');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const zlib = require('zlib');
const readline = require('readline');
const { WebSocketServer, WebSocket } = require('ws');

const PORT = process.env.PORT || 3000;
const SERVER_VERSION = '3.12.2';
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
const GDRIVE_BACKUP_FILENAME = 'min-chat-messages-backup.json';
const GDRIVE_BACKUP_DEBOUNCE_MS = Math.max(1000, Number(process.env.GDRIVE_BACKUP_DEBOUNCE_MS) || 15000);

const gdriveRuntime = {
  accessToken: '',
  tokenExpiresAt: 0,
  inFlight: new Map(), // hash -> Promise<string>
  lastError: '',
  uploadsDone: 0,
  downloadsFromDrive: 0,
  resolvedFolderId: '',
  backupInFlight: null,
  backupTimer: null,
  backupDirty: false,
  backupFileId: '',
  lastBackupIso: '',
  lastBackupMsgs: 0,
  lastBackupBytes: 0,
  lastBackupError: ''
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
    lastError: gdriveRuntime.lastError || '',
    backupFileName: GDRIVE_BACKUP_FILENAME,
    backupFileId: (state.settings && state.settings.gdriveBackupFileId) || gdriveRuntime.backupFileId || '',
    backupInFlight: !!gdriveRuntime.backupInFlight,
    lastBackupIso: gdriveRuntime.lastBackupIso || '',
    lastBackupMsgs: gdriveRuntime.lastBackupMsgs || 0,
    lastBackupBytes: gdriveRuntime.lastBackupBytes || 0,
    lastBackupError: gdriveRuntime.lastBackupError || ''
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

// v3.12.2: Full UN-ANONYMIZED message backup to Google Drive (preserves original usernames/@handles/IDs even after >24h!)
function buildGdriveFullBackupPayload() {
  const chObj = {};
  let msgCount = 0;
  for (const [k, arr] of channelHistory.entries()) {
    const clean = (arr || []).map((m) => ({
      ...m,
      file: m.file ? stripFileData(m.file) : null
    }));
    chObj[k] = clean;
    msgCount += clean.length;
  }
  const dmObj = {};
  for (const [k, arr] of dmHistory.entries()) {
    const clean = (arr || []).map((m) => ({
      ...m,
      file: m.file ? stripFileData(m.file) : null
    }));
    dmObj[k] = clean;
    msgCount += clean.length;
  }
  const usersDir = {};
  for (const [id, acc] of Object.entries(state.accounts || {})) {
    if (!acc) continue;
    usersDir[id] = {
      handle: acc.handle || '',
      user: acc.user || '',
      color: acc.color || '',
      role: acc.role || 'user',
      createdAt: acc.createdAt || ''
    };
  }
  const fullVault = vault.slice(-MAX_VAULT_MEMORY).map((r) => (r && r.file ? { ...r, file: stripFileData(r.file) } : r));
  const fullLegacy = legacyArchive.slice(-MAX_LEGACY_ARCHIVE);
  return {
    payload: {
      backupVersion: 1,
      serverVersion: SERVER_VERSION,
      epoch: STATE_EPOCH,
      savedAt: formatIsoNow(),
      nextSeq,
      note: 'Full un-anonymized backup (original usernames, @handles, and deviceIds preserved even for >24h messages; zero passwords/tokens).',
      users: usersDir,
      publicChannels: getPublicChannels(),
      anonymousChannels: state.anonymousChannels || {},
      pins: state.pins || {},
      channelHistory: chObj,
      dmHistory: dmObj,
      vault: fullVault,
      legacyArchive: fullLegacy
    },
    msgCount: msgCount + fullLegacy.length
  };
}

async function resolveGdriveBackupFileId(apiBase, token, folderId) {
  const cached = (state.settings && state.settings.gdriveBackupFileId) || gdriveRuntime.backupFileId || '';
  if (cached) return cached;
  const q = encodeURIComponent(`name='${GDRIVE_BACKUP_FILENAME}' and '${folderId}' in parents and trashed=false`);
  const findRes = await fetch(`${apiBase}/drive/v3/files?q=${q}&fields=files(id,name)&pageSize=1`, {
    headers: { Authorization: 'Bearer ' + token },
    signal: AbortSignal.timeout(15000)
  });
  if (findRes.ok) {
    const fd = await findRes.json().catch(() => ({}));
    if (fd.files && fd.files[0] && fd.files[0].id) {
      return String(fd.files[0].id);
    }
  }
  return '';
}

async function syncFullBackupToGdrive(force = false) {
  if (!isGdriveConfigured()) {
    return { ok: false, error: 'Google Drive ikke konfigurert.' };
  }
  if (gdriveRuntime.backupTimer) {
    clearTimeout(gdriveRuntime.backupTimer);
    gdriveRuntime.backupTimer = null;
  }
  if (!force && !gdriveRuntime.backupDirty) {
    return { ok: true, skipped: true, fileId: gdriveRuntime.backupFileId || (state.settings && state.settings.gdriveBackupFileId) || '' };
  }
  if (gdriveRuntime.backupInFlight) return gdriveRuntime.backupInFlight;

  gdriveRuntime.backupDirty = false;
  const task = (async () => {
    try {
      const cfg = getGdriveConfig();
      const apiBase = cfg.testBase || 'https://www.googleapis.com';
      const token = await getGdriveAccessToken();
      const folderId = await ensureGdriveFolderId(token);
      const { payload, msgCount } = buildGdriveFullBackupPayload();
      const buf = Buffer.from(JSON.stringify(payload, null, 2), 'utf8');
      let fileId = await resolveGdriveBackupFileId(apiBase, token, folderId);

      // Update existing backup file in-place if present
      if (fileId) {
        const patchRes = await fetch(`${apiBase}/upload/drive/v3/files/${encodeURIComponent(fileId)}?uploadType=media&fields=id`, {
          method: 'PATCH',
          headers: {
            Authorization: 'Bearer ' + token,
            'Content-Type': 'application/json; charset=UTF-8',
            'Content-Length': String(buf.length)
          },
          body: buf,
          signal: AbortSignal.timeout(60000)
        });
        if (patchRes.ok) {
          const out = await patchRes.json().catch(() => ({}));
          fileId = String(out.id || fileId);
        } else if (patchRes.status === 404) {
          fileId = '';
          gdriveRuntime.backupFileId = '';
          if (state.settings) state.settings.gdriveBackupFileId = '';
        } else {
          const txt = await patchRes.text().catch(() => '');
          throw new Error(`Drive backup PATCH ${patchRes.status}: ${txt.slice(0, 120)}`);
        }
      }

      // Create backup file via resumable upload if not yet present
      if (!fileId) {
        const initRes = await fetch(`${apiBase}/upload/drive/v3/files?uploadType=resumable&fields=id`, {
          method: 'POST',
          headers: {
            Authorization: 'Bearer ' + token,
            'Content-Type': 'application/json; charset=UTF-8',
            'X-Upload-Content-Type': 'application/json',
            'X-Upload-Content-Length': String(buf.length)
          },
          body: JSON.stringify({ name: GDRIVE_BACKUP_FILENAME, parents: [folderId], mimeType: 'application/json' }),
          signal: AbortSignal.timeout(20000)
        });
        if (!initRes.ok) {
          const txt = await initRes.text().catch(() => '');
          throw new Error(`Drive backup init ${initRes.status}: ${txt.slice(0, 120)}`);
        }
        const uploadUrl = initRes.headers.get('location') || '';
        if (!uploadUrl) throw new Error('Mangler resumable Location header fra Google Drive');
        const putRes = await fetch(uploadUrl, {
          method: 'PUT',
          headers: {
            'Content-Type': 'application/json; charset=UTF-8',
            'Content-Length': String(buf.length)
          },
          body: buf,
          signal: AbortSignal.timeout(60000)
        });
        const out = await putRes.json().catch(() => ({}));
        if (!putRes.ok || !out.id) {
          throw new Error(`Drive backup PUT ${putRes.status}: ${JSON.stringify(out).slice(0, 120)}`);
        }
        fileId = String(out.id);
      }

      const prevId = (state.settings && state.settings.gdriveBackupFileId) || '';
      gdriveRuntime.backupFileId = fileId;
      if (state.settings && prevId !== fileId) {
        state.settings.gdriveBackupFileId = fileId;
        saveState();
      }
      gdriveRuntime.lastBackupIso = formatIsoNow();
      gdriveRuntime.lastBackupMsgs = msgCount;
      gdriveRuntime.lastBackupBytes = buf.length;
      gdriveRuntime.lastBackupError = '';
      return { ok: true, fileId, fileName: GDRIVE_BACKUP_FILENAME, msgCount, bytes: buf.length, savedAt: gdriveRuntime.lastBackupIso };
    } catch (e) {
      gdriveRuntime.lastBackupError = String((e && e.message) || e).slice(0, 180);
      return { ok: false, error: gdriveRuntime.lastBackupError };
    } finally {
      gdriveRuntime.backupInFlight = null;
      if (gdriveRuntime.backupDirty && isGdriveConfigured()) {
        scheduleGdriveBackup(GDRIVE_BACKUP_DEBOUNCE_MS);
      }
    }
  })();
  gdriveRuntime.backupInFlight = task;
  return task;
}

function scheduleGdriveBackup(delayMs = GDRIVE_BACKUP_DEBOUNCE_MS) {
  gdriveRuntime.backupDirty = true;
  if (!isGdriveConfigured()) return;
  if (gdriveRuntime.backupTimer) return;
  gdriveRuntime.backupTimer = setTimeout(() => {
    gdriveRuntime.backupTimer = null;
    syncFullBackupToGdrive(false).catch(() => {});
  }, delayMs);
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
    gdriveBackupFileId: '',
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
  if (markHistory) {
    cloudHistoryDirty = true;
    scheduleGdriveBackup();
  }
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
    gdriveRuntime.backupFileId = '';
    state.settings.gdriveBackupFileId = '';
    saveState();
    if (isGdriveConfigured()) scheduleGdriveBackup(1500);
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

  if (action === 'backup_gdrive_now') {
    syncFullBackupToGdrive(true).then((res) => {
      broadcastAdminState();
      safeSend(adminWs, { type: 'admin_gdrive_backup_result', ...res });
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
  const flushJobs = [];
  if (cloudStorage.enabled) flushJobs.push(flushCloudSaveNow(true).catch(() => {}));
  if (isGdriveConfigured() && gdriveRuntime.backupDirty) flushJobs.push(syncFullBackupToGdrive(true).catch(() => {}));
  if (flushJobs.length) {
    try {
      await Promise.race([
        Promise.all(flushJobs),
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
  if (isGdriveConfigured()) scheduleGdriveBackup(4000);
  server.listen(PORT, () => {
    console.log(`Chat Smart Relay v${SERVER_VERSION} (v5) lytter på port ${PORT}${cloudStorage.enabled ? ` | Sky-lagring: ${cloudStorage.connected ? 'TILKOBLET' : 'FEIL'}` : ''}`);
  });
})();
