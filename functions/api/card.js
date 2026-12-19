import { createKVStore } from '../../shared/cf-store.mjs';
import { jsonResponse, parseJsonBody } from '../../shared/cf-http.mjs';
import { checkRateLimit, generateShortId } from '../../shared/cf-security.mjs';
import {
  cardSummary,
  computeExpiresAt,
  getSoftCardLimit,
  publicLicense,
  validatePackedCardData,
  verifyBuyerAuth,
} from '../../shared/cf-cards.mjs';

export async function onRequest(context) {
  try {
    const req = context.request;
    const env = context.env || {};
    if (req.method !== 'POST') {
      return jsonResponse({ ok: false, error: '不支持的请求方法' }, 405);
    }

    const store = createKVStore(env);
    const auth = await verifyBuyerAuth(req, env, store);
    if (!auth.ok) {
      return jsonResponse({ ok: false, error: auth.error }, auth.status);
    }
    const lic = auth.license;

    // Implicit 50-card creation limit (hidden from buyer UI; edits still allowed)
    const softLimit = getSoftCardLimit(lic);
    if (Number(lic.usedCount || 0) >= softLimit) {
      return jsonResponse(
        { ok: false, error: '当前制作次数已达系统安全上限，您仍可编辑已有贺卡；如需继续新建请联系客服处理' },
        429
      );
    }

    // Anti-spam rate limits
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
      const exists = await store.getJSON(`card:${id}`);
      if (!exists) {
        created = {
          id,
          licenseCode: lic.code,
          data: valid.data,
          title: valid.title,
          to: valid.to,
          createdAt: now,
          updatedAt: now,
          expiresAt,
        };
        await store.setJSON(`card:${id}`, created);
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
  } catch (err) {
    const status = err?.status && err.status >= 400 && err.status < 600 ? err.status : 500;
    return jsonResponse({ ok: false, error: err?.message || '服务器繁忙，请稍后重试' }, status);
  }
}
