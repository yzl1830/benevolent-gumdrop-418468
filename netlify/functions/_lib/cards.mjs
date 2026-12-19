import { getBearerToken } from './http.mjs';
import {
  getClientIp,
  getDeviceCookie,
  getSigningSecret,
  sha256Hex,
  signToken,
  verifyToken,
} from './security.mjs';

export const DEFAULT_SOFT_CARD_LIMIT = 50;

export function getSoftCardLimit(lic) {
  const custom = Number(lic?.softLimit);
  return Number.isFinite(custom) && custom > 0 ? Math.floor(custom) : DEFAULT_SOFT_CARD_LIMIT;
}

export function normalizeCode(raw) {
  return String(raw || '')
    .trim()
    .toUpperCase()
    .replace(/\s+/g, '');
}

export function publicLicense(lic) {
  const unlimited = lic.unlimited !== false;
  const usedCount = Number(lic.usedCount || 0);
  const quota = unlimited ? 0 : Number(lic.quota || 0);
  return {
    code: lic.code,
    unlimited,
    quota,
    usedCount,
    remaining: unlimited ? null : Math.max(0, quota - usedCount),
    boundIp: lic.boundIp || '',
    deviceBound: !!lic.boundDeviceHash,
  };
}

export function cardSummary(card) {
  return {
    id: card.id,
    title: card.title || '圣诞快乐',
    to: card.to || '你',
    createdAt: card.createdAt,
    updatedAt: card.updatedAt,
    expiresAt: card.expiresAt || null,
  };
}

export async function listCardsForLicense(store, lic) {
  const ids = Array.isArray(lic?.cardIds) ? lic.cardIds : [];
  if (!ids.length) return [];
  const loaded = await Promise.all(ids.map((id) => store.getJSON(`card:${id}`)));
  const now = Date.now();
  const summaries = [];
  for (const c of loaded) {
    if (!c || c.licenseCode !== lic.code) continue;
    if (c.expiresAt && Date.parse(c.expiresAt) < now) continue;
    summaries.push(cardSummary(c));
  }
  summaries.sort((a, b) => Date.parse(b.updatedAt || b.createdAt || 0) - Date.parse(a.updatedAt || a.createdAt || 0));
  return summaries;
}

export async function issueBuyerToken(store, lic, deviceHash) {
  const secret = await getSigningSecret(store);
  return signToken(
    {
      typ: 'buyer',
      code: lic.code,
      dh: deviceHash,
      v: Number(lic.bindingResetCount || 0),
      iat: Date.now(),
    },
    secret
  );
}

/**
 * Verifies buyer Bearer token AND enforces Mode 2 binding:
 * - Token signature valid
 * - License exists and not revoked
 * - Token version matches license.bindingResetCount (revokes old sessions on reset)
 * - HttpOnly device cookie hash matches license.boundDeviceHash
 */
export async function verifyBuyerAuth(req, context, store) {
  const token = getBearerToken(req);
  if (!token) {
    return { ok: false, status: 401, error: '请先输入兑换码解锁制作中心' };
  }

  const secret = await getSigningSecret(store);
  const payload = verifyToken(token, secret);
  if (!payload || payload.typ !== 'buyer' || !payload.code) {
    return { ok: false, status: 401, error: '登录凭证已失效，请重新输入兑换码' };
  }

  const lic = await store.getJSON(`license:${payload.code}`);
  if (!lic) {
    return { ok: false, status: 401, error: '兑换码不存在或已失效，请重新输入' };
  }
  if (lic.revoked) {
    return { ok: false, status: 403, error: '该兑换码已被停用或撤销，请联系客服' };
  }
  if (Number(payload.v || 0) !== Number(lic.bindingResetCount || 0)) {
    return { ok: false, status: 401, error: '设备绑定已重置，请重新输入兑换码解锁' };
  }

  const rawDevice = getDeviceCookie(req);
  const incomingDeviceHash = rawDevice ? sha256Hex(rawDevice) : '';
  if (!lic.boundDeviceHash || !incomingDeviceHash || incomingDeviceHash !== lic.boundDeviceHash || payload.dh !== lic.boundDeviceHash) {
    return {
      ok: false,
      status: 403,
      error: '登录凭证与当前设备不匹配（每张卡密仅限绑定 1 台设备），请使用原设备或联系客服重置绑定',
    };
  }

  return {
    ok: true,
    license: lic,
    clientIp: getClientIp(req, context),
    deviceHash: incomingDeviceHash,
  };
}

export function computeExpiresAt(expiry) {
  const val = String(expiry || '365').trim().toLowerCase();
  if (val === 'forever') return null;
  const days = val === '30' ? 30 : val === '180' ? 180 : 365;
  return new Date(Date.now() + days * 24 * 60 * 60 * 1000).toISOString();
}

export function validatePackedCardData(raw) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    return { ok: false, error: '贺卡数据格式无效' };
  }
  const serialized = JSON.stringify(raw);
  if (Buffer.byteLength(serialized, 'utf8') > 700 * 1024) {
    return { ok: false, error: '贺卡内容或图片体积过大，请压缩后再保存' };
  }
  const title = String(raw.ti || raw.title || '圣诞快乐').trim().slice(0, 40) || '圣诞快乐';
  const to = String(raw.to || '你').trim().slice(0, 20) || '你';
  return { ok: true, data: raw, title, to };
}
