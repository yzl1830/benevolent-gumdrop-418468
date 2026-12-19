import { getAppStore } from './_lib/store.mjs';
import { jsonResponse, parseJsonBody } from './_lib/http.mjs';
import {
  buildDeviceSetCookie,
  checkRateLimit,
  generateReadableCode,
  getClientIp,
  getDeviceCookie,
  randomToken,
  sha256Hex,
  summarizeUserAgent,
} from './_lib/security.mjs';
import {
  issueBuyerToken,
  listCardsForLicense,
  normalizeCode,
  publicLicense,
  verifyBuyerAuth,
} from './_lib/cards.mjs';

export const config = {
  path: '/api/auth',
};

async function getSelfClaimEnabled(store) {
  const settings = await store.getJSON('system:settings');
  return settings?.selfClaimEnabled !== false;
}

async function createUniqueLicense(store, data) {
  for (let attempt = 0; attempt < 10; attempt++) {
    const code = generateReadableCode('BEAR', 2, 4);
    const lic = { ...data, code };
    const res = await store.setJSON(`license:${code}`, lic, { onlyIfNew: true });
    if (res.modified) return lic;
  }
  throw new Error('生成唯一卡密失败，请稍后重试');
}

async function handleSelfStatus(req, context, store) {
  const selfClaimEnabled = await getSelfClaimEnabled(store);
  const clientIp = getClientIp(req, context);
  const rawDevice = getDeviceCookie(req);
  const deviceHash = rawDevice ? sha256Hex(rawDevice) : '';

  let deviceClaimed = false;
  let existingCode = '';
  if (deviceHash) {
    const devRec = await store.getJSON(`selfclaim-dev:${deviceHash}`);
    if (devRec && devRec.licenseCode) {
      const lic = await store.getJSON(`license:${devRec.licenseCode}`);
      if (lic && !lic.revoked && lic.boundDeviceHash === deviceHash) {
        deviceClaimed = true;
        existingCode = lic.code;
      }
    }
  }

  let ipClaimed = false;
  if (clientIp && clientIp !== 'unknown') {
    const ipRec = await store.getJSON(`selfclaim-ip:${sha256Hex(clientIp)}`);
    if (ipRec && ipRec.licenseCode) {
      ipClaimed = true;
    }
  }

  return jsonResponse({
    ok: true,
    selfClaimEnabled,
    deviceClaimed,
    ipClaimed,
    canClaim: selfClaimEnabled && !deviceClaimed && !ipClaimed,
    existingCode,
  });
}

async function handleSelfClaim(req, context, store) {
  const clientIp = getClientIp(req, context);
  const ipHash = sha256Hex(clientIp);
  const rl = await checkRateLimit(store, `selfclaim-rl:${ipHash.slice(0, 16)}`, {
    windowMs: 10 * 60_000,
    max: 25,
  });
  if (!rl.allowed) {
    return jsonResponse({ ok: false, error: '操作过于频繁，请稍后再试' }, 429);
  }

  const existingRawDevice = getDeviceCookie(req);
  const existingDeviceHash = existingRawDevice ? sha256Hex(existingRawDevice) : '';
  const now = new Date().toISOString();
  const ua = summarizeUserAgent(req);

  // 1. If this exact device already self-claimed earlier, recover its original license (never issue a 2nd one)
  if (existingDeviceHash) {
    const devRec = await store.getJSON(`selfclaim-dev:${existingDeviceHash}`);
    if (devRec && devRec.licenseCode) {
      const lic = await store.getJSON(`license:${devRec.licenseCode}`);
      if (lic) {
        if (lic.revoked) {
          return jsonResponse({ ok: false, error: '本设备已领取的卡密已被停用，请联系客服' }, 403);
        }
        if (lic.boundDeviceHash === existingDeviceHash) {
          const updatedLic = { ...lic, lastIp: clientIp, lastUsedAt: now };
          await store.setJSON(`license:${lic.code}`, updatedLic);
          const token = await issueBuyerToken(store, updatedLic, existingDeviceHash);
          const cards = await listCardsForLicense(store, updatedLic);
          return jsonResponse(
            {
              ok: true,
              alreadyClaimed: true,
              code: updatedLic.code,
              token,
              license: publicLicense(updatedLic),
              cards,
            },
            200,
            { 'Set-Cookie': buildDeviceSetCookie(req, existingRawDevice) }
          );
        }
      }
    }
  }

  // 2. Check global self-claim toggle
  const selfClaimEnabled = await getSelfClaimEnabled(store);
  if (!selfClaimEnabled) {
    return jsonResponse(
      { ok: false, error: '当前已暂停自助提取卡密，请直接输入已有卡密解锁或联系客服' },
      403
    );
  }

  // 3. Issue a brand new license, atomically enforcing 1 claim per IP and 1 claim per device
  const rawDeviceId = existingRawDevice || randomToken(32);
  const deviceHash = sha256Hex(rawDeviceId);

  const license = await createUniqueLicense(store, {
    claimCode: '',
    source: 'self-claim',
    unlimited: true,
    quota: 0,
    usedCount: 0,
    revoked: false,
    note: '首页自助提取',
    createdAt: now,
    lastUsedAt: now,
    originIp: clientIp,
    boundIp: clientIp,
    lastIp: clientIp,
    boundDeviceHash: deviceHash,
    boundUserAgent: ua,
    bindingResetCount: 0,
    cardIds: [],
  });

  const ipKey = clientIp && clientIp !== 'unknown' ? `selfclaim-ip:${ipHash}` : '';
  const devKey = `selfclaim-dev:${deviceHash}`;

  if (ipKey) {
    const ipWrite = await store.setJSON(
      ipKey,
      {
        ip: clientIp,
        licenseCode: license.code,
        deviceHash,
        userAgent: ua,
        claimedAt: now,
      },
      { onlyIfNew: true }
    );
    if (!ipWrite.modified) {
      await store.delete(`license:${license.code}`);
      return jsonResponse(
        {
          ok: false,
          error:
            '当前网络（IP）已领取过 1 次卡密，每个 IP 仅限提取 1 次。若您是原买家但清除了浏览器缓存或更换了浏览器，请在下方输入已保存的卡密，或联系客服重置绑定。',
        },
        409
      );
    }
  }

  const devWrite = await store.setJSON(
    devKey,
    {
      licenseCode: license.code,
      ip: clientIp,
      claimedAt: now,
    },
    { onlyIfNew: true }
  );
  if (!devWrite.modified) {
    if (ipKey) await store.delete(ipKey);
    await store.delete(`license:${license.code}`);
    return jsonResponse(
      { ok: false, error: '本设备已领取过卡密，每台设备仅限提取 1 次。' },
      409
    );
  }

  const token = await issueBuyerToken(store, license, deviceHash);
  return jsonResponse(
    {
      ok: true,
      alreadyClaimed: false,
      code: license.code,
      token,
      license: publicLicense(license),
      cards: [],
    },
    200,
    { 'Set-Cookie': buildDeviceSetCookie(req, rawDeviceId) }
  );
}

async function handleClaimStatus(url, store) {
  const claimCode = normalizeCode(url.searchParams.get('claimCode'));
  if (!claimCode || claimCode.length > 64) {
    return jsonResponse({ ok: true, exists: false, available: false, status: 'not_found' });
  }
  const claim = await store.getJSON(`claim:${claimCode}`);
  if (!claim) {
    return jsonResponse({ ok: true, exists: false, available: false, status: 'not_found' });
  }
  const available = claim.status === 'available';
  return jsonResponse({
    ok: true,
    exists: true,
    available,
    status: available ? 'available' : 'claimed',
    unlimited: claim.unlimited !== false,
    quota: 0,
  });
}

async function handleClaim(req, context, store) {
  const clientIp = getClientIp(req, context);
  const rl = await checkRateLimit(store, `claim-ip:${sha256Hex(clientIp).slice(0, 16)}`, {
    windowMs: 10 * 60_000,
    max: 30,
  });
  if (!rl.allowed) {
    return jsonResponse({ ok: false, error: '操作过于频繁，请稍后再试' }, 429);
  }

  const body = await parseJsonBody(req, 16 * 1024);
  const claimCode = normalizeCode(body.claimCode);
  if (!claimCode || claimCode.length > 64) {
    return jsonResponse({ ok: false, error: '请输入有效的提取口令' }, 400);
  }

  const entry = await store.getJSONWithEtag(`claim:${claimCode}`);
  if (!entry || !entry.data) {
    return jsonResponse({ ok: false, error: '该提取口令无效或不存在，请核对商家发送的链接' }, 404);
  }

  const claim = entry.data;
  if (claim.status !== 'available') {
    return jsonResponse(
      { ok: false, error: '该提取链接已被领取！每个链接全网仅限领取 1 次，转发给他人无法再次生成卡密。' },
      409
    );
  }

  const existingRawDevice = getDeviceCookie(req);
  const rawDeviceId = existingRawDevice || randomToken(32);
  const deviceHash = sha256Hex(rawDeviceId);
  const now = new Date().toISOString();
  const ua = summarizeUserAgent(req);

  const license = await createUniqueLicense(store, {
    claimCode,
    source: 'claim-link',
    unlimited: true,
    quota: 0,
    usedCount: 0,
    revoked: false,
    note: String(claim.note || '').slice(0, 120),
    createdAt: now,
    lastUsedAt: now,
    originIp: clientIp,
    boundIp: clientIp,
    lastIp: clientIp,
    boundDeviceHash: deviceHash,
    boundUserAgent: ua,
    bindingResetCount: 0,
    cardIds: [],
  });

  const updatedClaim = {
    ...claim,
    status: 'claimed',
    claimedAt: now,
    claimedIp: clientIp,
    claimedDeviceHash: deviceHash,
    claimedUserAgent: ua,
    licenseCode: license.code,
  };
  const writeRes = await store.setJSON(`claim:${claimCode}`, updatedClaim, {
    onlyIfMatch: entry.etag,
  });

  if (!writeRes.modified) {
    await store.delete(`license:${license.code}`);
    return jsonResponse(
      { ok: false, error: '该提取链接刚刚已被领取！每个链接全网仅限领取 1 次。' },
      409
    );
  }

  const token = await issueBuyerToken(store, license, deviceHash);
  return jsonResponse(
    {
      ok: true,
      code: license.code,
      token,
      license: publicLicense(license),
      cards: [],
    },
    200,
    { 'Set-Cookie': buildDeviceSetCookie(req, rawDeviceId) }
  );
}

async function handleRedeem(req, context, store) {
  const clientIp = getClientIp(req, context);
  const rl = await checkRateLimit(store, `redeem-ip:${sha256Hex(clientIp).slice(0, 16)}`, {
    windowMs: 10 * 60_000,
    max: 30,
  });
  if (!rl.allowed) {
    return jsonResponse({ ok: false, error: '尝试次数过多，请稍后再试' }, 429);
  }

  const body = await parseJsonBody(req, 16 * 1024);
  const code = normalizeCode(body.code);
  if (!code || code.length > 64) {
    return jsonResponse({ ok: false, error: '请输入有效的兑换码' }, 400);
  }

  const entry = await store.getJSONWithEtag(`license:${code}`);
  if (!entry || !entry.data) {
    return jsonResponse({ ok: false, error: '兑换码不存在，请检查输入是否正确' }, 404);
  }

  const lic = entry.data;
  if (lic.revoked) {
    return jsonResponse({ ok: false, error: '该兑换码已被停用或撤销，请联系客服' }, 403);
  }

  const existingRawDevice = getDeviceCookie(req);
  const incomingDeviceHash = existingRawDevice ? sha256Hex(existingRawDevice) : '';
  const now = new Date().toISOString();
  const ua = summarizeUserAgent(req);

  let rawDeviceId = existingRawDevice;
  let activeDeviceHash = incomingDeviceHash;

  if (!lic.boundDeviceHash) {
    // First-time binding (direct-issued license or after admin reset binding)
    rawDeviceId = existingRawDevice || randomToken(32);
    activeDeviceHash = sha256Hex(rawDeviceId);
    const boundLic = {
      ...lic,
      boundDeviceHash: activeDeviceHash,
      boundIp: clientIp,
      lastIp: clientIp,
      boundUserAgent: ua,
      lastUsedAt: now,
    };
    const writeRes = await store.setJSON(`license:${code}`, boundLic, {
      onlyIfMatch: entry.etag,
    });
    if (!writeRes.modified) {
      return jsonResponse({ ok: false, error: '兑换码状态刚发生变化，请重试一次' }, 409);
    }
    Object.assign(lic, boundLic);
  } else {
    // Mode 2 enforcement: device cookie must match the bound device
    if (!incomingDeviceHash || incomingDeviceHash !== lic.boundDeviceHash) {
      return jsonResponse(
        {
          ok: false,
          error:
            '该卡密已绑定其他设备，每张卡密仅限 1 台设备使用（不支持转发共享）。如因清理浏览器缓存或更换手机无法登录，请联系客服重置设备绑定。',
        },
        403
      );
    }
    const updatedLic = {
      ...lic,
      lastIp: clientIp,
      lastUsedAt: now,
    };
    await store.setJSON(`license:${code}`, updatedLic);
    Object.assign(lic, updatedLic);
  }

  const token = await issueBuyerToken(store, lic, activeDeviceHash);
  const cards = await listCardsForLicense(store, lic);
  return jsonResponse(
    {
      ok: true,
      token,
      license: publicLicense(lic),
      cards,
    },
    200,
    { 'Set-Cookie': buildDeviceSetCookie(req, rawDeviceId) }
  );
}

async function handleMe(req, context, store) {
  const auth = await verifyBuyerAuth(req, context, store);
  if (!auth.ok) {
    return jsonResponse({ ok: false, error: auth.error }, auth.status);
  }
  const lic = auth.license;
  if (lic.lastIp !== auth.clientIp) {
    await store.setJSON(`license:${lic.code}`, {
      ...lic,
      lastIp: auth.clientIp,
      lastUsedAt: new Date().toISOString(),
    });
  }
  const cards = await listCardsForLicense(store, lic);
  return jsonResponse({
    ok: true,
    license: publicLicense(lic),
    cards,
  });
}

export default async function handler(req, context) {
  try {
    const store = getAppStore();
    const url = new URL(req.url);
    const action = (url.searchParams.get('action') || '').trim().toLowerCase();

    if (req.method === 'GET' && action === 'self-status') {
      return await handleSelfStatus(req, context, store);
    }
    if (req.method === 'POST' && action === 'self-claim') {
      return await handleSelfClaim(req, context, store);
    }
    if (req.method === 'GET' && action === 'claim-status') {
      return await handleClaimStatus(url, store);
    }
    if (req.method === 'POST' && action === 'claim') {
      return await handleClaim(req, context, store);
    }
    if (req.method === 'POST' && action === 'redeem') {
      return await handleRedeem(req, context, store);
    }
    if (req.method === 'GET' && action === 'me') {
      return await handleMe(req, context, store);
    }
    return jsonResponse({ ok: false, error: '不支持的请求方法或操作' }, 405);
  } catch (err) {
    const status = err?.status && err.status >= 400 && err.status < 600 ? err.status : 500;
    return jsonResponse({ ok: false, error: err?.message || '服务器繁忙，请稍后重试' }, status);
  }
}
