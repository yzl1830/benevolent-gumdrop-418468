import { isSecureRequest, parseCookies, serializeCookie } from './cf-http.mjs';

export const DEVICE_COOKIE_NAME = 'bear_dev_v1';
export const ADMIN_COOKIE_NAME = 'bear_admin_v1';

const READABLE_ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
const SHORT_ID_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';

const encoder = new TextEncoder();
const decoder = new TextDecoder();

function bytesToHex(bytes) {
  let out = '';
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, '0');
  }
  return out;
}

function hexToBytes(hex) {
  const clean = String(hex || '').trim();
  if (clean.length % 2 !== 0) return new Uint8Array(0);
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function bytesToBase64Url(bytes) {
  let bin = '';
  for (let i = 0; i < bytes.length; i++) {
    bin += String.fromCharCode(bytes[i]);
  }
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function base64UrlToBytes(str) {
  let s = String(str || '').replace(/-/g, '+').replace(/_/g, '/');
  while (s.length % 4) s += '=';
  const bin = atob(s);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) {
    bytes[i] = bin.charCodeAt(i);
  }
  return bytes;
}

function timingSafeEqualBytes(a, b) {
  if (!(a instanceof Uint8Array) || !(b instanceof Uint8Array)) return false;
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a[i] ^ b[i];
  }
  return diff === 0;
}

export function normalizeIp(raw) {
  let ip = String(raw || '').trim();
  if (!ip) return 'unknown';
  if (ip.includes(',')) {
    ip = ip.split(',')[0].trim();
  }
  if (ip.startsWith('::ffff:')) {
    ip = ip.slice(7);
  }
  if (/^\d{1,3}(?:\.\d{1,3}){3}:\d+$/.test(ip)) {
    ip = ip.split(':')[0];
  }
  return ip || 'unknown';
}

export function getClientIp(req) {
  const candidates = [
    req.headers.get('cf-connecting-ip'),
    req.headers.get('x-nf-client-connection-ip'),
    req.headers.get('x-forwarded-for'),
    req.headers.get('x-real-ip'),
  ];
  for (const c of candidates) {
    const ip = normalizeIp(c);
    if (ip && ip !== 'unknown') return ip;
  }
  return 'unknown';
}

export async function sha256Hex(value) {
  const digest = await crypto.subtle.digest('SHA-256', encoder.encode(String(value || '')));
  return bytesToHex(new Uint8Array(digest));
}

export function randomToken(byteLen = 32) {
  const bytes = new Uint8Array(byteLen);
  crypto.getRandomValues(bytes);
  return bytesToBase64Url(bytes);
}

export function randomFromAlphabet(alphabet, length) {
  const bytes = new Uint8Array(length);
  crypto.getRandomValues(bytes);
  let out = '';
  for (let i = 0; i < length; i++) {
    out += alphabet[bytes[i] % alphabet.length];
  }
  return out;
}

export function generateReadableCode(prefix = 'BEAR', groups = 2, groupLen = 4) {
  const cleanPrefix =
    String(prefix || 'BEAR')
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
    ? /iPhone|iPad|iOS/i.test(ua)
      ? 'iOS · 微信'
      : /Android/i.test(ua)
        ? 'Android · 微信'
        : '微信内置浏览器'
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
    maxAge: 60 * 60 * 24 * 365 * 2,
    path: '/',
  });
}

export function buildAdminSetCookie(req, token, clear = false) {
  return serializeCookie(ADMIN_COOKIE_NAME, clear ? '' : token, {
    httpOnly: true,
    sameSite: 'Lax',
    secure: isSecureRequest(req),
    maxAge: clear ? 0 : 60 * 60 * 24 * 7,
    path: '/',
  });
}

export async function getSigningSecret(store, env) {
  const envSecret = String(env?.AUTH_SECRET || '').trim();
  if (envSecret.length >= 16) return envSecret;

  const existing = await store.getJSON('system:auth_secret');
  if (existing && typeof existing.secret === 'string' && existing.secret.length >= 32) {
    return existing.secret;
  }

  const fresh = randomToken(48);
  await store.setJSON('system:auth_secret', {
    secret: fresh,
    createdAt: new Date().toISOString(),
  });
  return fresh;
}

async function importHmacKey(secret) {
  return crypto.subtle.importKey(
    'raw',
    encoder.encode(String(secret)),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign']
  );
}

export async function signToken(payload, secret) {
  const body = bytesToBase64Url(encoder.encode(JSON.stringify(payload)));
  const key = await importHmacKey(secret);
  const sig = await crypto.subtle.sign('HMAC', key, encoder.encode(body));
  return `${body}.${bytesToBase64Url(new Uint8Array(sig))}`;
}

export async function verifyToken(token, secret) {
  const str = String(token || '').trim();
  const dot = str.indexOf('.');
  if (dot <= 0) return null;
  const body = str.slice(0, dot);
  const sig = str.slice(dot + 1);
  if (!body || !sig) return null;

  const key = await importHmacKey(secret);
  const expected = new Uint8Array(await crypto.subtle.sign('HMAC', key, encoder.encode(body)));
  let actual;
  try {
    actual = base64UrlToBytes(sig);
  } catch {
    return null;
  }
  if (!timingSafeEqualBytes(actual, expected)) return null;

  try {
    const parsed = JSON.parse(decoder.decode(base64UrlToBytes(body)));
    if (!parsed || typeof parsed !== 'object') return null;
    if (parsed.exp && Date.now() > Number(parsed.exp)) return null;
    return parsed;
  } catch {
    return null;
  }
}

export async function hashPassword(password) {
  const saltBytes = new Uint8Array(16);
  crypto.getRandomValues(saltBytes);
  const baseKey = await crypto.subtle.importKey(
    'raw',
    encoder.encode(String(password)),
    'PBKDF2',
    false,
    ['deriveBits']
  );
  const bits = await crypto.subtle.deriveBits(
    { name: 'PBKDF2', salt: saltBytes, iterations: 100000, hash: 'SHA-256' },
    baseKey,
    256
  );
  return `pbkdf2:${bytesToHex(saltBytes)}:${bytesToHex(new Uint8Array(bits))}`;
}

export async function verifyPassword(password, storedHash) {
  const parts = String(storedHash || '').split(':');
  if (parts.length !== 3 || parts[0] !== 'pbkdf2') return false;
  const [, saltHex, hashHex] = parts;
  const saltBytes = hexToBytes(saltHex);
  const expected = hexToBytes(hashHex);
  if (!saltBytes.length || !expected.length) return false;
  const baseKey = await crypto.subtle.importKey(
    'raw',
    encoder.encode(String(password)),
    'PBKDF2',
    false,
    ['deriveBits']
  );
  const bits = await crypto.subtle.deriveBits(
    { name: 'PBKDF2', salt: saltBytes, iterations: 100000, hash: 'SHA-256' },
    baseKey,
    expected.length * 8
  );
  return timingSafeEqualBytes(new Uint8Array(bits), expected);
}

export async function timingSafeEqualsText(a, b) {
  const ha = new Uint8Array(await crypto.subtle.digest('SHA-256', encoder.encode(String(a))));
  const hb = new Uint8Array(await crypto.subtle.digest('SHA-256', encoder.encode(String(b))));
  return timingSafeEqualBytes(ha, hb);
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
