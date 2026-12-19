import crypto from 'node:crypto';
import { getAppStore } from './_lib/store.mjs';
import { getBearerToken, jsonResponse, parseCookies, parseJsonBody } from './_lib/http.mjs';
import {
  ADMIN_COOKIE_NAME,
  buildAdminSetCookie,
  checkRateLimit,
  generateReadableCode,
  getClientIp,
  getSigningSecret,
  hashPassword,
  sha256Hex,
  signToken,
  verifyPassword,
  verifyToken,
} from './_lib/security.mjs';
import { getSoftCardLimit, listCardsForLicense, normalizeCode } from './_lib/cards.mjs';

export const config = {
  path: '/api/admin',
};

function getEnvAdminPassword() {
  return String(process.env.ADMIN_PASSWORD || '').trim();
}

function timingSafeEqualsText(a, b) {
  const ha = crypto.createHash('sha256').update(String(a)).digest();
  const hb = crypto.createHash('sha256').update(String(b)).digest();
  return crypto.timingSafeEqual(ha, hb);
}

async function getAdminConfig(store) {
  const envPass = getEnvAdminPassword();
  if (envPass) {
    return { initialized: true, envManaged: true, envPass, stored: null };
  }
  const stored = await store.getJSON('system:admin');
  return {
    initialized: !!(stored && stored.passwordHash),
    envManaged: false,
    envPass: '',
    stored,
  };
}

async function isAdminAuthenticated(req, store) {
  const cookies = parseCookies(req);
  const token = cookies[ADMIN_COOKIE_NAME] || getBearerToken(req);
  if (!token) return false;
  const secret = await getSigningSecret(store);
  const payload = verifyToken(token, secret);
  return !!(payload && payload.typ === 'admin');
}

async function issueAdminCookie(req, store) {
  const secret = await getSigningSecret(store);
  const token = signToken(
    {
      typ: 'admin',
      iat: Date.now(),
      exp: Date.now() + 7 * 24 * 60 * 60 * 1000,
    },
    secret
  );
  return buildAdminSetCookie(req, token, false);
}

async function handleStatus(req, store) {
  const cfg = await getAdminConfig(store);
  const authenticated = cfg.initialized ? await isAdminAuthenticated(req, store) : false;
  return jsonResponse({
    ok: true,
    initialized: cfg.initialized,
    envManaged: cfg.envManaged,
    authenticated,
  });
}

async function handleSetup(req, store) {
  const cfg = await getAdminConfig(store);
  if (cfg.initialized) {
    return jsonResponse({ ok: false, error: '管理员密码已初始化，请直接登录' }, 409);
  }
  const body = await parseJsonBody(req, 8 * 1024);
  const password = String(body.password || '').trim();
  if (password.length < 8 || password.length > 100) {
    return jsonResponse({ ok: false, error: '管理员密码长度需在 8 到 100 个字符之间' }, 400);
  }

  const passwordHash = hashPassword(password);
  const writeRes = await store.setJSON(
    'system:admin',
    { passwordHash, createdAt: new Date().toISOString() },
    { onlyIfNew: true }
  );
  if (!writeRes.modified) {
    return jsonResponse({ ok: false, error: '管理员密码已被初始化，请刷新页面登录' }, 409);
  }

  const cookie = await issueAdminCookie(req, store);
  return jsonResponse({ ok: true }, 200, { 'Set-Cookie': cookie });
}

async function handleLogin(req, context, store) {
  const ip = getClientIp(req, context);
  const rl = await checkRateLimit(store, `admin-login:${sha256Hex(ip).slice(0, 16)}`, {
    windowMs: 10 * 60_000,
    max: 12,
  });
  if (!rl.allowed) {
    return jsonResponse({ ok: false, error: '登录尝试过于频繁，请稍后再试' }, 429);
  }

  const cfg = await getAdminConfig(store);
  if (!cfg.initialized) {
    return jsonResponse({ ok: false, error: '请先初始化管理员密码' }, 400);
  }

  const body = await parseJsonBody(req, 8 * 1024);
  const password = String(body.password || '');
  const valid = cfg.envManaged
    ? timingSafeEqualsText(password, cfg.envPass)
    : verifyPassword(password, cfg.stored.passwordHash);

  if (!valid) {
    return jsonResponse({ ok: false, error: '管理员密码错误' }, 401);
  }

  const cookie = await issueAdminCookie(req, store);
  return jsonResponse({ ok: true }, 200, { 'Set-Cookie': cookie });
}

async function handleLogout(req) {
  return jsonResponse({ ok: true }, 200, { 'Set-Cookie': buildAdminSetCookie(req, '', true) });
}

async function handleOverview(store) {
  const [claimKeys, licenseKeys, cardKeys, settings] = await Promise.all([
    store.listByPrefix('claim:'),
    store.listByPrefix('license:'),
    store.listByPrefix('card:'),
    store.getJSON('system:settings'),
  ]);

  const [claimsRaw, licensesRaw] = await Promise.all([
    Promise.all(claimKeys.map((k) => store.getJSON(k))),
    Promise.all(licenseKeys.map((k) => store.getJSON(k))),
  ]);

  const claims = claimsRaw
    .filter(Boolean)
    .sort((a, b) => Date.parse(b.createdAt || 0) - Date.parse(a.createdAt || 0))
    .map((c) => ({
      claimCode: c.claimCode,
      status: c.status,
      note: c.note || '',
      createdAt: c.createdAt || null,
      claimedAt: c.claimedAt || null,
      claimedIp: c.claimedIp || '',
      claimedUserAgent: c.claimedUserAgent || '',
      licenseCode: c.licenseCode || '',
    }));

  const licenses = licensesRaw
    .filter(Boolean)
    .sort((a, b) => Date.parse(b.createdAt || 0) - Date.parse(a.createdAt || 0))
    .map((l) => ({
      code: l.code,
      claimCode: l.claimCode || '',
      source: l.source || (l.claimCode ? 'claim-link' : 'direct'),
      unlimited: l.unlimited !== false,
      usedCount: Number(l.usedCount || 0),
      softLimit: getSoftCardLimit(l),
      activeCardCount: Array.isArray(l.cardIds) ? l.cardIds.length : 0,
      revoked: !!l.revoked,
      note: l.note || '',
      createdAt: l.createdAt || null,
      lastUsedAt: l.lastUsedAt || null,
      originIp: l.originIp || l.boundIp || '',
      boundIp: l.boundIp || '',
      lastIp: l.lastIp || '',
      deviceBound: !!l.boundDeviceHash,
      boundUserAgent: l.boundUserAgent || '',
      bindingResetCount: Number(l.bindingResetCount || 0),
    }));

  const stats = {
    totalClaims: claims.length,
    availableClaims: claims.filter((c) => c.status === 'available').length,
    claimedClaims: claims.filter((c) => c.status === 'claimed').length,
    totalLicenses: licenses.length,
    selfClaimedLicenses: licenses.filter((l) => l.source === 'self-claim').length,
    boundLicenses: licenses.filter((l) => l.deviceBound && !l.revoked).length,
    revokedLicenses: licenses.filter((l) => l.revoked).length,
    totalCards: cardKeys.length,
  };

  return jsonResponse({
    ok: true,
    settings: {
      selfClaimEnabled: settings?.selfClaimEnabled !== false,
    },
    stats,
    claims,
    licenses,
  });
}

async function handleSetSettings(req, store) {
  const body = await parseJsonBody(req, 8 * 1024);
  const existing = (await store.getJSON('system:settings')) || {};
  const next = {
    ...existing,
    selfClaimEnabled:
      typeof body.selfClaimEnabled === 'boolean'
        ? body.selfClaimEnabled
        : existing.selfClaimEnabled !== false,
    updatedAt: new Date().toISOString(),
  };
  await store.setJSON('system:settings', next);
  return jsonResponse({ ok: true, settings: { selfClaimEnabled: next.selfClaimEnabled } });
}

async function handleCreateClaims(req, store) {
  const body = await parseJsonBody(req, 16 * 1024);
  const count = Math.min(100, Math.max(1, parseInt(body.count, 10) || 1));
  const prefix = String(body.prefix || 'GET').trim() || 'GET';
  const note = String(body.note || '').trim().slice(0, 120);
  const now = new Date().toISOString();

  const created = [];
  for (let i = 0; i < count; i++) {
    let saved = null;
    for (let attempt = 0; attempt < 10; attempt++) {
      const claimCode = generateReadableCode(prefix, 2, 4);
      const record = {
        claimCode,
        status: 'available',
        unlimited: true,
        note,
        createdAt: now,
        claimedAt: null,
        claimedIp: null,
        claimedDeviceHash: null,
        claimedUserAgent: null,
        licenseCode: null,
      };
      const res = await store.setJSON(`claim:${claimCode}`, record, { onlyIfNew: true });
      if (res.modified) {
        saved = record;
        break;
      }
    }
    if (saved) created.push(saved);
  }

  return jsonResponse({ ok: true, items: created });
}

async function handleCreateLicenses(req, store) {
  const body = await parseJsonBody(req, 16 * 1024);
  const count = Math.min(100, Math.max(1, parseInt(body.count, 10) || 1));
  const prefix = String(body.prefix || 'BEAR').trim() || 'BEAR';
  const note = String(body.note || '').trim().slice(0, 120);
  const now = new Date().toISOString();

  const created = [];
  for (let i = 0; i < count; i++) {
    let saved = null;
    for (let attempt = 0; attempt < 10; attempt++) {
      const code = generateReadableCode(prefix, 2, 4);
      const record = {
        code,
        claimCode: '',
        unlimited: true,
        quota: 0,
        usedCount: 0,
        revoked: false,
        note,
        createdAt: now,
        lastUsedAt: null,
        boundIp: '',
        lastIp: '',
        boundDeviceHash: '',
        boundUserAgent: '',
        bindingResetCount: 0,
        cardIds: [],
      };
      const res = await store.setJSON(`license:${code}`, record, { onlyIfNew: true });
      if (res.modified) {
        saved = record;
        break;
      }
    }
    if (saved) created.push(saved);
  }

  return jsonResponse({ ok: true, items: created });
}

async function handleDeleteClaim(req, store) {
  const body = await parseJsonBody(req, 8 * 1024);
  const claimCode = normalizeCode(body.claimCode);
  if (!claimCode) return jsonResponse({ ok: false, error: '缺少提卡口令' }, 400);
  await store.delete(`claim:${claimCode}`);
  return jsonResponse({ ok: true, claimCode });
}

async function handleResetBinding(req, store) {
  const body = await parseJsonBody(req, 8 * 1024);
  const code = normalizeCode(body.code);
  if (!code) return jsonResponse({ ok: false, error: '缺少卡密' }, 400);

  const lic = await store.getJSON(`license:${code}`);
  if (!lic) return jsonResponse({ ok: false, error: '卡密不存在' }, 404);

  if (lic.boundDeviceHash) {
    await store.delete(`selfclaim-dev:${lic.boundDeviceHash}`);
  }
  const updated = {
    ...lic,
    boundDeviceHash: '',
    boundIp: '',
    boundUserAgent: '',
    bindingResetCount: Number(lic.bindingResetCount || 0) + 1,
  };
  await store.setJSON(`license:${code}`, updated);
  return jsonResponse({ ok: true, code, bindingResetCount: updated.bindingResetCount });
}

async function handleReleaseIp(req, store) {
  const body = await parseJsonBody(req, 8 * 1024);
  const ip = String(body.ip || '').trim();
  if (!ip || ip === 'unknown') {
    return jsonResponse({ ok: false, error: '缺少有效的 IP 地址' }, 400);
  }
  await store.delete(`selfclaim-ip:${sha256Hex(ip)}`);
  return jsonResponse({ ok: true, ip });
}

async function handleToggleRevoke(req, store) {
  const body = await parseJsonBody(req, 8 * 1024);
  const code = normalizeCode(body.code);
  if (!code) return jsonResponse({ ok: false, error: '缺少卡密' }, 400);

  const lic = await store.getJSON(`license:${code}`);
  if (!lic) return jsonResponse({ ok: false, error: '卡密不存在' }, 404);

  const revoked = typeof body.revoked === 'boolean' ? body.revoked : !lic.revoked;
  await store.setJSON(`license:${code}`, { ...lic, revoked });
  return jsonResponse({ ok: true, code, revoked });
}

async function handleLicenseCards(url, store) {
  const code = normalizeCode(url.searchParams.get('code'));
  if (!code) return jsonResponse({ ok: false, error: '缺少卡密' }, 400);
  const lic = await store.getJSON(`license:${code}`);
  if (!lic) return jsonResponse({ ok: false, error: '卡密不存在' }, 404);
  const cards = await listCardsForLicense(store, lic);
  return jsonResponse({ ok: true, code, cards });
}

async function handleDeleteCard(req, store) {
  const body = await parseJsonBody(req, 8 * 1024);
  const id = String(body.id || '').trim();
  if (!/^[A-Za-z0-9]{6,40}$/.test(id)) {
    return jsonResponse({ ok: false, error: '无效的贺卡 ID' }, 400);
  }
  const card = await store.getJSON(`card:${id}`);
  if (card && card.licenseCode) {
    const lic = await store.getJSON(`license:${card.licenseCode}`);
    if (lic) {
      const nextIds = (Array.isArray(lic.cardIds) ? lic.cardIds : []).filter((c) => c !== id);
      await store.setJSON(`license:${lic.code}`, { ...lic, cardIds: nextIds });
    }
  }
  await store.delete(`card:${id}`);
  return jsonResponse({ ok: true, id });
}

export default async function handler(req, context) {
  try {
    const store = getAppStore();
    const url = new URL(req.url);
    const action = (url.searchParams.get('action') || '').trim().toLowerCase();

    if (req.method === 'GET' && action === 'status') {
      return await handleStatus(req, store);
    }
    if (req.method === 'POST' && action === 'setup') {
      return await handleSetup(req, store);
    }
    if (req.method === 'POST' && action === 'login') {
      return await handleLogin(req, context, store);
    }
    if (req.method === 'POST' && action === 'logout') {
      return await handleLogout(req);
    }

    // All actions below require authenticated admin session
    const authed = await isAdminAuthenticated(req, store);
    if (!authed) {
      return jsonResponse({ ok: false, error: '请先登录管理员后台' }, 401);
    }

    if (req.method === 'GET' && action === 'overview') {
      return await handleOverview(store);
    }
    if (req.method === 'POST' && action === 'set-settings') {
      return await handleSetSettings(req, store);
    }
    if (req.method === 'POST' && action === 'create-claims') {
      return await handleCreateClaims(req, store);
    }
    if (req.method === 'POST' && action === 'create-licenses') {
      return await handleCreateLicenses(req, store);
    }
    if (req.method === 'POST' && action === 'delete-claim') {
      return await handleDeleteClaim(req, store);
    }
    if (req.method === 'POST' && action === 'reset-binding') {
      return await handleResetBinding(req, store);
    }
    if (req.method === 'POST' && action === 'release-ip') {
      return await handleReleaseIp(req, store);
    }
    if (req.method === 'POST' && action === 'toggle-revoke') {
      return await handleToggleRevoke(req, store);
    }
    if (req.method === 'GET' && action === 'license-cards') {
      return await handleLicenseCards(url, store);
    }
    if (req.method === 'POST' && action === 'delete-card') {
      return await handleDeleteCard(req, store);
    }

    return jsonResponse({ ok: false, error: '不支持的管理操作' }, 405);
  } catch (err) {
    const status = err?.status && err.status >= 400 && err.status < 600 ? err.status : 500;
    return jsonResponse({ ok: false, error: err?.message || '管理服务出错，请稍后重试' }, status);
  }
}
