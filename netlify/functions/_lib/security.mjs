import crypto from 'node:crypto';
import { parseCookies, serializeCookie, isSecureRequest } from './http.mjs';

export const DEVICE_COOKIE_NAME = 'bear_dev_v1';
export const ADMIN_COOKIE_NAME = 'bear_admin_v1';

const READABLE_ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
const SHORT_ID_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';

let cachedSecret = null;

export function normalizeIp(raw) {
  let ip = String(raw || '').trim();
  if (!ip) return 'unknown';
  if (ip.includes(',')) {
    ip = ip.split(',')[0].trim();
  }
  if (ip.startsWith('::ffff:')) {
    ip = ip.slice(7);
  }
  // Strip IPv4 port if present (e.g. 1.2.3.4:12345)
  if (/^\d{1,3}(?:\.\d{1,3}){3}:\d+$/.test(ip)) {
    ip = ip.split(':')[0];
  }
  return ip || 'unknown';
}

export function getClientIp(req, context) {
  const candidates = [
    context?.ip,
    req.headers.get('x-nf-client-connection-ip'),
    req.headers.get('x-forwarded-for'),
    req.headers.get('client-ip'),
    req.headers.get('x-real-ip'),
  ];
  for (const c of candidates) {
    const ip = normalizeIp(c);
    if (ip && ip !== 'unknown') return ip;
  }
  return 'unknown';
}

export function sha256Hex(value) {
  return crypto.createHash('sha256').update(String(value || '')).digest('hex');
}

export function randomToken(bytes = 32) {
  return crypto.randomBytes(bytes).toString('base64url');
}

export function randomFromAlphabet(alphabet, length) {
  const bytes = crypto.randomBytes(length);
  let out = '';
  for (let i = 0; i < length; i++) {
    out += alphabet[bytes[i] % alphabet.length];
  }
  return out;
}

export function generateReadableCode(prefix = 'BEAR', groups = 2, groupLen = 4) {
  const cleanPrefix = String(prefix || 'BEAR')
    .trim()
    .toUpperCase()
    .replace(/[^A-Z0-9]/g, '')
    .slice(0, 8) || 'BEAR';
  const parts = [cleanPrefix];
  for (let i = 0; i < groups; i++) {
    parts.push(randomFromAlphabet(READABLE_ALPHABET, groupLen));
  }
  return parts.join('-');
}

export function generateShortId(length = 10) {
  return randomFromAlphabet(SHORT_ID_ALPHABET, length);
}

export function summarizeUserAgent(req) {
  const ua = String(req.headers.get('user-agent') || '');
  if (!ua) return '未知设备';
  const os = /MicroMessenger/i.test(ua)
    ? (/iPhone|iPad|iOS/i.test(ua) ? 'iOS · 微信' : /Android/i.test(ua) ? 'Android · 微信' : '微信内置浏览器')
    : /iPhone|iPad/i.test(ua)
      ? 'iOS'
      : /Android/i.test(ua)
        ? 'Android'
        : /Windows/i.test(ua)
          ? 'Windows'
          : /Macintosh|Mac OS/i.test(ua)
            ? 'macOS'
            : '其他设备';
  const browser = /MicroMessenger/i.test(ua)
    ? ''
    : /Edg\//i.test(ua)
      ? 'Edge'
      : /Chrome\//i.test(ua)
        ? 'Chrome'
        : /Safari\//i.test(ua)
          ? 'Safari'
          : /Firefox\//i.test(ua)
            ? 'Firefox'
            : '';
  return browser ? `${os} · ${browser}` : os;
}

export function getDeviceCookie(req) {
  const cookies = parseCookies(req);
  const raw = String(cookies[DEVICE_COOKIE_NAME] || '').trim();
  if (/^[A-Za-z0-9_-]{24,128}$/.test(raw)) {
    return raw;
  }
  return '';
}

export function buildDeviceSetCookie(req, rawDeviceId) {
  return serializeCookie(DEVICE_COOKIE_NAME, rawDeviceId, {
    httpOnly: true,
    sameSite: 'Lax',
    secure: isSecureRequest(req),
    maxAge: 60 * 60 * 24 * 365 * 2, // 2 years
    path: '/',
  });
}

export function buildAdminSetCookie(req, token, clear = false) {
  return serializeCookie(ADMIN_COOKIE_NAME, clear ? '' : token, {
    httpOnly: true,
    sameSite: 'Lax',
    secure: isSecureRequest(req),
    maxAge: clear ? 0 : 60 * 60 * 24 * 7, // 7 days
    path: '/',
  });
}

export async function getSigningSecret(store) {
  const envSecret = String(process.env.AUTH_SECRET || '').trim();
  if (envSecret.length >= 16) return envSecret;
  if (cachedSecret) return cachedSecret;

  const existing = await store.getJSON('system:auth_secret');
  if (existing && typeof existing.secret === 'string' && existing.secret.length >= 32) {
    cachedSecret = existing.secret;
    return cachedSecret;
  }

  const fresh = randomToken(48);
  const res = await store.setJSON(
    'system:auth_secret',
    { secret: fresh, createdAt: new Date().toISOString() },
    { onlyIfNew: true }
  );
  if (res?.modified) {
    cachedSecret = fresh;
    return cachedSecret;
  }
  const reread = await store.getJSON('system:auth_secret');
  cachedSecret = reread?.secret || fresh;
  return cachedSecret;
}

export function resetCachedSecret() {
  cachedSecret = null;
}

export function signToken(payload, secret) {
  const body = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url');
  const sig = crypto.createHmac('sha256', secret).update(body).digest('base64url');
  return `${body}.${sig}`;
}

export function verifyToken(token, secret) {
  const str = String(token || '').trim();
  const dot = str.indexOf('.');
  if (dot <= 0) return null;
  const body = str.slice(0, dot);
  const sig = str.slice(dot + 1);
  if (!body || !sig) return null;

  const expected = crypto.createHmac('sha256', secret).update(body).digest();
  let actual;
  try {
    actual = Buffer.from(sig, 'base64url');
  } catch {
    return null;
  }
  if (actual.length !== expected.length || !crypto.timingSafeEqual(actual, expected)) {
    return null;
  }
  try {
    const parsed = JSON.parse(Buffer.from(body, 'base64url').toString('utf8'));
    if (!parsed || typeof parsed !== 'object') return null;
    if (parsed.exp && Date.now() > Number(parsed.exp)) return null;
    return parsed;
  } catch {
    return null;
  }
}

export function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(String(password), salt, 64).toString('hex');
  return `scrypt:${salt}:${derived}`;
}

export function verifyPassword(password, storedHash) {
  const parts = String(storedHash || '').split(':');
  if (parts.length !== 3 || parts[0] !== 'scrypt') return false;
  const [, salt, hex] = parts;
  const expected = Buffer.from(hex, 'hex');
  const actual = crypto.scryptSync(String(password), salt, expected.length);
  return actual.length === expected.length && crypto.timingSafeEqual(actual, expected);
}

export async function checkRateLimit(store, bucketKey, { windowMs = 60_000, max = 6 } = {}) {
  const key = `ratelimit:${bucketKey}`;
  const now = Date.now();
  const cutoff = now - windowMs;
  const record = (await store.getJSON(key)) || { hits: [] };
  const recent = Array.isArray(record.hits)
    ? record.hits.filter((ts) => typeof ts === 'number' && ts > cutoff)
    : [];
  if (recent.length >= max) {
    const retryAfterSec = Math.max(1, Math.ceil((recent[0] + windowMs - now) / 1000));
    return { allowed: false, retryAfterSec };
  }
  recent.push(now);
  await store.setJSON(key, { hits: recent });
  return { allowed: true, remaining: max - recent.length };
}
