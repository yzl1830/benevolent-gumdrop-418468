import { getAppStore } from './_lib/store.mjs';
import { jsonResponse, parseJsonBody } from './_lib/http.mjs';
import { checkRateLimit, generateShortId } from './_lib/security.mjs';
import {
  cardSummary,
  computeExpiresAt,
  getSoftCardLimit,
  publicLicense,
  validatePackedCardData,
  verifyBuyerAuth,
} from './_lib/cards.mjs';

export const config = {
  path: ['/api/card', '/api/card/*'],
};

function extractCardId(req) {
  const url = new URL(req.url);
  const m = url.pathname.match(/^\/api\/card\/([A-Za-z0-9]{6,40})\/?$/);
  return m ? m[1] : '';
}

async function handleGetCard(id, store) {
  if (!id) {
    return jsonResponse({ ok: false, error: '无效的贺卡链接' }, 400);
  }
  const card = await store.getJSON(`card:${id}`);
  if (!card) {
    return jsonResponse({ ok: false, error: '未找到这张贺卡' }, 404);
  }
  if (card.expiresAt && Date.parse(card.expiresAt) < Date.now()) {
    return jsonResponse({ ok: false, error: '这张贺卡已过期' }, 410);
  }
  return jsonResponse({
    ok: true,
    id: card.id,
    data: card.data,
    expiresAt: card.expiresAt || null,
  });
}

async function handleCreateCard(req, context, store) {
  const auth = await verifyBuyerAuth(req, context, store);
  if (!auth.ok) {
    return jsonResponse({ ok: false, error: auth.error }, auth.status);
  }
  const lic = auth.license;

  // Implicit soft limit on total created cards per license (default: 50; edits still allowed)
  const softLimit = getSoftCardLimit(lic);
  if (Number(lic.usedCount || 0) >= softLimit) {
    return jsonResponse(
      { ok: false, error: '当前制作次数已达系统安全上限，您仍可编辑已有贺卡；如需继续新建请联系客服处理' },
      429
    );
  }

  // Anti-spam rate limits (normal buyers won't hit these)
  const rlMin = await checkRateLimit(store, `card-min:${lic.code}`, {
    windowMs: 60_000,
    max: 6,
  });
  if (!rlMin.allowed) {
    return jsonResponse(
      { ok: false, error: `生成太快啦，请 ${rlMin.retryAfterSec} 秒后再试` },
      429
    );
  }
  const rlHour = await checkRateLimit(store, `card-hr:${lic.code}`, {
    windowMs: 60 * 60_000,
    max: 60,
  });
  if (!rlHour.allowed) {
    return jsonResponse({ ok: false, error: '一小时内创建次数已达防刷上限，请稍后再试' }, 429);
  }

  const body = await parseJsonBody(req, 900 * 1024);
  const valid = validatePackedCardData(body.data);
  if (!valid.ok) {
    return jsonResponse({ ok: false, error: valid.error }, 400);
  }

  const now = new Date().toISOString();
  const expiresAt = computeExpiresAt(body.expiry);

  let created = null;
  for (let attempt = 0; attempt < 10; attempt++) {
    const id = generateShortId(10);
    const candidate = {
      id,
      licenseCode: lic.code,
      data: valid.data,
      title: valid.title,
      to: valid.to,
      createdAt: now,
      updatedAt: now,
      expiresAt,
    };
    const res = await store.setJSON(`card:${id}`, candidate, { onlyIfNew: true });
    if (res.modified) {
      created = candidate;
      break;
    }
  }
  if (!created) {
    return jsonResponse({ ok: false, error: '生成短链接失败，请重试' }, 500);
  }

  const cardIds = Array.isArray(lic.cardIds) ? lic.cardIds.slice() : [];
  cardIds.unshift(created.id);
  const updatedLic = {
    ...lic,
    usedCount: Number(lic.usedCount || 0) + 1,
    cardIds,
    lastUsedAt: now,
    lastIp: auth.clientIp,
  };
  await store.setJSON(`license:${lic.code}`, updatedLic);

  return jsonResponse({
    ok: true,
    id: created.id,
    card: cardSummary(created),
    license: publicLicense(updatedLic),
  });
}

async function handleUpdateCard(id, req, context, store) {
  if (!id) {
    return jsonResponse({ ok: false, error: '无效的贺卡 ID' }, 400);
  }
  const auth = await verifyBuyerAuth(req, context, store);
  if (!auth.ok) {
    return jsonResponse({ ok: false, error: auth.error }, auth.status);
  }
  const lic = auth.license;

  const existing = await store.getJSON(`card:${id}`);
  if (!existing) {
    return jsonResponse({ ok: false, error: '未找到要修改的贺卡' }, 404);
  }
  if (existing.licenseCode !== lic.code) {
    return jsonResponse({ ok: false, error: '无权修改此贺卡' }, 403);
  }

  const body = await parseJsonBody(req, 900 * 1024);
  const valid = validatePackedCardData(body.data);
  if (!valid.ok) {
    return jsonResponse({ ok: false, error: valid.error }, 400);
  }

  const now = new Date().toISOString();
  const updatedCard = {
    ...existing,
    data: valid.data,
    title: valid.title,
    to: valid.to,
    updatedAt: now,
  };
  await store.setJSON(`card:${id}`, updatedCard);
  await store.setJSON(`license:${lic.code}`, {
    ...lic,
    lastUsedAt: now,
    lastIp: auth.clientIp,
  });

  return jsonResponse({
    ok: true,
    id: updatedCard.id,
    card: cardSummary(updatedCard),
    license: publicLicense(lic),
  });
}

async function handleDeleteCard(id, req, context, store) {
  if (!id) {
    return jsonResponse({ ok: false, error: '无效的贺卡 ID' }, 400);
  }
  const auth = await verifyBuyerAuth(req, context, store);
  if (!auth.ok) {
    return jsonResponse({ ok: false, error: auth.error }, auth.status);
  }
  const lic = auth.license;

  const existing = await store.getJSON(`card:${id}`);
  if (!existing) {
    return jsonResponse({ ok: false, error: '未找到要删除的贺卡' }, 404);
  }
  if (existing.licenseCode !== lic.code) {
    return jsonResponse({ ok: false, error: '无权删除此贺卡' }, 403);
  }

  await store.delete(`card:${id}`);
  const nextIds = (Array.isArray(lic.cardIds) ? lic.cardIds : []).filter((cid) => cid !== id);
  const updatedLic = {
    ...lic,
    cardIds: nextIds,
    lastUsedAt: new Date().toISOString(),
    lastIp: auth.clientIp,
  };
  await store.setJSON(`license:${lic.code}`, updatedLic);

  return jsonResponse({
    ok: true,
    id,
    license: publicLicense(updatedLic),
  });
}

export default async function handler(req, context) {
  try {
    const store = getAppStore();
    const id = extractCardId(req);

    if (req.method === 'GET') {
      return await handleGetCard(id, store);
    }
    if (req.method === 'POST' && !id) {
      return await handleCreateCard(req, context, store);
    }
    if (req.method === 'PUT' && id) {
      return await handleUpdateCard(id, req, context, store);
    }
    if (req.method === 'DELETE' && id) {
      return await handleDeleteCard(id, req, context, store);
    }
    return jsonResponse({ ok: false, error: '不支持的请求方法' }, 405);
  } catch (err) {
    const status = err?.status && err.status >= 400 && err.status < 600 ? err.status : 500;
    return jsonResponse({ ok: false, error: err?.message || '服务器繁忙，请稍后重试' }, status);
  }
}
