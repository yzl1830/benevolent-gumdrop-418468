import { createKVStore } from '../../shared/cf-store.mjs';
import { getBearerToken, jsonResponse, parseCookies, parseJsonBody } from '../../shared/cf-http.mjs';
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
  timingSafeEqualsText,
  verifyPassword,
  verifyToken,
} from '../../shared/cf-security.mjs';
import { getSoftCardLimit, listCardsForLicense, normalizeCode } from '../../shared/cf-cards.mjs';

function getEnvAdminPassword(env) {
  return String(env?.ADMIN_PASSWORD || '').trim();
}

async function getAdminConfig(store, env) {
  const envPass = getEnvAdminPassword(env);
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

async function isAdminAuthenticated(req, env, store) {
  const cookies = parseCookies(req);
  const token = cookies[ADMIN_COOKIE_NAME] || getBearerToken(req);
  if (!token) return false;
  const secret = await getSigningSecret(store, env);
  const payload = await verifyToken(token, secret);
  return !!(payload && payload.typ === 'admin');
}

async function issueAdminCookie(req, env, store) {
  const secret = await getSigningSecret(store, env);
  const token = await signToken(
    {
      typ: 'admin',
      iat: Date.now(),
      exp: Date.now() + 7 * 24 * 60 * 60 * 1000,
    },
    secret
  );
  return buildAdminSetCookie(req, token, false);
}

async function handleStatus(req, env, store) {
  const cfg = await getAdminConfig(store, env);
  const authenticated = cfg.initialized ? await isAdminAuthenticated(req, env, store) : false;
  return jsonResponse({
    ok: true,
    initialized: cfg.initialized,
    envManaged: cfg.envManaged,
    authenticated,
  });
}

async function handleSetup(req, env, store) {
  const cfg = await getAdminConfig(store, env);
  if (cfg.initialized) {
    return jsonResponse({ ok: false, error: '管理员密码已初始化，请直接登录' }, 409);
  }
  const body = await parseJsonBody(req, 8 * 1024);
  const password = String(body.password || '').trim();
  if (password.length < 8 || password.length > 100) {
    return jsonResponse({ ok: false, error: '管理员密码长度需在 8 到 100 个字符之间' }, 400);
  }

  const passwordHash = await hashPassword(password);
  await store.setJSON('system:admin', {
    passwordHash,
    createdAt: new Date().toISOString(),
  });

  const cookie = await issueAdminCookie(req, env, store);
  return jsonResponse({ ok: true }, 200, { 'Set-Cookie': cookie });
}

async function handleLogin(req, env, store) {
  const ip = getClientIp(req);
  const rl = await checkRateLimit(store, `admin-login:${(await sha256Hex(ip)).slice(0, 16)}`, {
    windowMs: 10 * 60_000,
    max: 12,
  });
  if (!rl.allowed) {
    return jsonResponse({ ok: false, error: '登录尝试过于频繁，请稍后再试' }, 429);
  }

  const cfg = await getAdminConfig(store, env);
  if (!cfg.initialized) {
    return jsonResponse({ ok: false, error: '请先初始化管理员密码' }, 400);
  }

  const body = await parseJsonBody(req, 8 * 1024);
  const password = String(body.password || '');
  const valid = cfg.envManaged
    ? await timingSafeEqualsText(password, cfg.envPass)
    : await verifyPassword(password, cfg.stored.passwordHash);

  if (!valid) {
    return jsonResponse({ ok: false, error: '管理员密码错误' }, 401);
  }

  const cookie = await issueAdminCookie(req, env, store);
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

async function handleCreateLicenses(req, store) {
  const body = await parseJsonBody(req, 16 * 1024);
  const count = Math.min(100, Math.max(1, parseInt(body.count, 10) || 1));
  const prefix = String(body.prefix || 'BEAR').trim() || 'BEAR';
  const note = String(body.note || '').trim().slice(0, 120);
  const now = new Date().toISOString();

  const created = [];
  for (let i = 0; i < count; i++) {
    for (let attempt = 0; attempt < 10; attempt++) {
      const code = generateReadableCode(prefix, 2, 4);
      const exists = await store.getJSON(`license:${code}`);
      if (!exists) {
        const record = {
          code,
          claimCode: '',
          source: 'direct',
          unlimited: true,
          quota: 0,
          usedCount: 0,
          revoked: false,
          note,
          createdAt: now,
          lastUsedAt: null,
          originIp: '',
          boundIp: '',
          lastIp: '',
          boundDeviceHash: '',
          boundUserAgent: '',
          bindingResetCount: 0,
          cardIds: [],
        };
        await store.setJSON(`license:${code}`, record);
        created.push(record);
        break;
      }
    }
  }
  return jsonResponse({ ok: true, items: created });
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
  await store.delete(`selfclaim-ip:${await sha256Hex(ip)}`);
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

export async function onRequest(context) {
  try {
    const req = context.request;
    const env = context.env || {};
    const store = createKVStore(env);
    const url = new URL(req.url);
    const action = (url.searchParams.get('action') || '').trim().toLowerCase();

    if (req.method === 'GET' && action === 'status') {
      return await handleStatus(req, env, store);
    }
    if (req.method === 'POST' && action === 'setup') {
      return await handleSetup(req, env, store);
    }
    if (req.method === 'POST' && action === 'login') {
      return await handleLogin(req, env, store);
    }
    if (req.method === 'POST' && action === 'logout') {
      return await handleLogout(req);
    }

    const authed = await isAdminAuthenticated(req, env, store);
    if (!authed) {
      return jsonResponse({ ok: false, error: '请先登录管理员后台' }, 401);
    }

    if (req.method === 'GET' && action === 'overview') {
      return await handleOverview(store);
    }
    if (req.method === 'POST' && action === 'set-settings') {
      return await handleSetSettings(req, store);
    }
    if (req.method === 'POST' && action === 'create-licenses') {
      return await handleCreateLicenses(req, store);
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
