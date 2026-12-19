import { createKVStore } from '../../../shared/cf-store.mjs';
import { jsonResponse, parseJsonBody } from '../../../shared/cf-http.mjs';
import {
  cardSummary,
  publicLicense,
  validatePackedCardData,
  verifyBuyerAuth,
} from '../../../shared/cf-cards.mjs';

function extractId(context) {
  const paramId = String(context.params?.id || '').trim();
  if (/^[A-Za-z0-9]{6,40}$/.test(paramId)) return paramId;
  const url = new URL(context.request.url);
  const m = url.pathname.match(/^\/api\/card\/([A-Za-z0-9]{6,40})\/?$/);
  return m ? m[1] : '';
}

export async function onRequest(context) {
  try {
    const req = context.request;
    const env = context.env || {};
    const store = createKVStore(env);
    const id = extractId(context);

    if (!id) {
      return jsonResponse({ ok: false, error: '无效的贺卡链接' }, 400);
    }

    // Public recipient view (no login required)
    if (req.method === 'GET') {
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

    // Authenticated buyer edit / delete
    const auth = await verifyBuyerAuth(req, env, store);
    if (!auth.ok) {
      return jsonResponse({ ok: false, error: auth.error }, auth.status);
    }
    const lic = auth.license;

    const existing = await store.getJSON(`card:${id}`);
    if (!existing) {
      return jsonResponse({ ok: false, error: '未找到这张贺卡' }, 404);
    }
    if (existing.licenseCode !== lic.code) {
      return jsonResponse({ ok: false, error: '无权操作此贺卡' }, 403);
    }

    if (req.method === 'PUT') {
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

    if (req.method === 'DELETE') {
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

    return jsonResponse({ ok: false, error: '不支持的请求方法' }, 405);
  } catch (err) {
    const status = err?.status && err.status >= 400 && err.status < 600 ? err.status : 500;
    return jsonResponse({ ok: false, error: err?.message || '服务器繁忙，请稍后重试' }, status);
  }
}
