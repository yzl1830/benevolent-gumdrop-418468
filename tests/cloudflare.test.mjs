import test from 'node:test';
import assert from 'node:assert/strict';

import { createMemoryKV } from '../shared/cf-store.mjs';
import { onRequest as adminOnRequest } from '../functions/api/admin.js';
import { onRequest as authOnRequest } from '../functions/api/auth.js';
import { onRequest as cardCreateOnRequest } from '../functions/api/card.js';
import { onRequest as cardIdOnRequest } from '../functions/api/card/[id].js';
import worker from '../worker.js';

function extractCookiePair(res, cookieName) {
  const setCookie = res.headers.get('set-cookie') || '';
  const m = setCookie.match(new RegExp(`(?:^|,\\s*)${cookieName}=([^;]+)`));
  return m ? `${cookieName}=${m[1]}` : '';
}

function makeCtx(path, env, { method = 'GET', body, headers = {}, ip = '10.0.0.1', params = {} } = {}) {
  const h = new Headers(headers);
  if (!h.has('user-agent')) h.set('user-agent', 'Mozilla/5.0 (iPhone) MicroMessenger');
  if (ip && !h.has('cf-connecting-ip')) h.set('cf-connecting-ip', ip);
  let payload;
  if (body !== undefined) {
    h.set('content-type', 'application/json');
    payload = JSON.stringify(body);
  }
  const request = new Request(`https://christmas-card.pages.dev${path}`, {
    method,
    headers: h,
    body: payload,
  });
  return { request, env, params };
}

test('Cloudflare Pages returns clear 503 when CARD_KV binding is missing', async () => {
  const res = await authOnRequest(makeCtx('/api/auth?action=self-status', {}));
  const json = await res.json();
  assert.equal(res.status, 503);
  assert.match(json.error, /CARD_KV/);
});

test('Cloudflare Pages full flow: admin, 1-click self-claim, multi-device/IP edit, implicit 50-card limit, recipient view', async () => {
  const kv = createMemoryKV();
  const env = { CARD_KV: kv };

  // 1. Admin setup & login
  let adminCookie = '';
  {
    const res = await adminOnRequest(
      makeCtx('/api/admin?action=setup', env, {
        method: 'POST',
        body: { password: 'AdminPassword123' },
      })
    );
    assert.equal(res.status, 200);
    adminCookie = extractCookiePair(res, 'bear_admin_v1');
    assert.ok(adminCookie.startsWith('bear_admin_v1='));
  }

  // Wrong password rejected
  {
    const res = await adminOnRequest(
      makeCtx('/api/admin?action=login', env, {
        method: 'POST',
        body: { password: 'WrongPassword' },
      })
    );
    assert.equal(res.status, 401);
  }

  // Correct password succeeds
  {
    const res = await adminOnRequest(
      makeCtx('/api/admin?action=login', env, {
        method: 'POST',
        body: { password: 'AdminPassword123' },
      })
    );
    assert.equal(res.status, 200);
  }

  // 2. Buyer A self-claims on homepage (1 per device, no IP limit)
  let buyerCode = '';
  let buyerToken = '';
  let buyerCookie = '';
  {
    const stRes = await authOnRequest(makeCtx('/api/auth?action=self-status', env, { ip: '1.2.3.4' }));
    const st = await stRes.json();
    assert.equal(st.canClaim, true);

    const res = await authOnRequest(
      makeCtx('/api/auth?action=self-claim', env, {
        method: 'POST',
        ip: '1.2.3.4',
        body: {},
      })
    );
    const json = await res.json();
    assert.equal(res.status, 200);
    assert.equal(json.ok, true);
    assert.equal(json.alreadyClaimed, false);
    assert.ok(json.code.startsWith('BEAR-'));
    assert.equal(json.license.unlimited, true);
    assert.equal(json.license.remaining, null);
    assert.equal('softLimit' in json.license, false);
    buyerCode = json.code;
    buyerToken = json.token;
    buyerCookie = extractCookiePair(res, 'bear_dev_v1');
    assert.ok(buyerCookie.startsWith('bear_dev_v1='));
  }

  // 3. Another device on same IP 1.2.3.4 can ALSO self-claim its own distinct code (no IP limit) & never sees Buyer A's code
  {
    const stRes = await authOnRequest(makeCtx('/api/auth?action=self-status', env, { ip: '1.2.3.4' }));
    const st = await stRes.json();
    assert.equal(st.ipClaimed, false);
    assert.equal(st.canClaim, true);
    assert.equal(st.existingCode, '');

    const res = await authOnRequest(
      makeCtx('/api/auth?action=self-claim', env, {
        method: 'POST',
        ip: '1.2.3.4',
        body: {},
      })
    );
    const json = await res.json();
    assert.equal(res.status, 200);
    assert.equal(json.alreadyClaimed, false);
    assert.ok(json.code.startsWith('BEAR-'));
    assert.notEqual(json.code, buyerCode);
  }

  // 4. Buyer A switches to 5G IP 5.6.7.8 -> same device cookie works seamlessly!
  {
    const res = await authOnRequest(
      makeCtx('/api/auth?action=me', env, {
        ip: '5.6.7.8',
        headers: { authorization: `Bearer ${buyerToken}`, cookie: buyerCookie },
      })
    );
    const json = await res.json();
    assert.equal(res.status, 200);
    assert.equal(json.license.code, buyerCode);
  }

  // 5. Buyer switches to another device/browser & different IP -> entering the same code works seamlessly!
  let secondDeviceToken = '';
  {
    const r1 = await authOnRequest(
      makeCtx('/api/auth?action=redeem', env, {
        method: 'POST',
        ip: '9.9.9.9',
        body: { code: buyerCode },
      })
    );
    const j1 = await r1.json();
    assert.equal(r1.status, 200);
    assert.equal(j1.license.code, buyerCode);
    assert.ok(j1.token);
    secondDeviceToken = j1.token;

    // Even without a cookie (e.g. cleared browser cache / different browser), valid Bearer token works!
    const r2 = await authOnRequest(
      makeCtx('/api/auth?action=me', env, {
        ip: '9.9.9.9',
        headers: { authorization: `Bearer ${secondDeviceToken}` },
      })
    );
    assert.equal(r2.status, 200);
  }

  // 6. Implicit 50-card limit test: set usedCount=49 -> 50th succeeds -> 51st blocked 429 -> edit still works
  const licRaw = await kv.get(`license:${buyerCode}`, 'json');
  await kv.put(`license:${buyerCode}`, JSON.stringify({ ...licRaw, usedCount: 49 }));

  let cardId = '';
  {
    const res = await cardCreateOnRequest(
      makeCtx('/api/card', env, {
        method: 'POST',
        ip: '5.6.7.8',
        headers: { authorization: `Bearer ${buyerToken}`, cookie: buyerCookie },
        body: { expiry: '365', data: { ti: '第50张圣诞贺卡', to: '小满', ms: '圣诞快乐' } },
      })
    );
    const json = await res.json();
    assert.equal(res.status, 200);
    assert.equal(json.license.usedCount, 50);
    cardId = json.id;
  }

  // 51st card creation blocked 429
  {
    const res = await cardCreateOnRequest(
      makeCtx('/api/card', env, {
        method: 'POST',
        ip: '5.6.7.8',
        headers: { authorization: `Bearer ${buyerToken}`, cookie: buyerCookie },
        body: { expiry: '365', data: { ti: '第51张', to: '小满', ms: '圣诞快乐' } },
      })
    );
    assert.equal(res.status, 429);
  }

  // Recipient opens card without login
  {
    const res = await cardIdOnRequest(
      makeCtx(`/api/card/${cardId}`, env, { ip: '7.7.7.7', params: { id: cardId } })
    );
    const json = await res.json();
    assert.equal(res.status, 200);
    assert.equal(json.data.ti, '第50张圣诞贺卡');
  }

  // Buyer A edits card #50 from yet another device (no cookie) & another IP -> still allowed!
  {
    const res = await cardIdOnRequest(
      makeCtx(`/api/card/${cardId}`, env, {
        method: 'PUT',
        ip: '203.0.113.9',
        headers: { authorization: `Bearer ${secondDeviceToken}` },
        params: { id: cardId },
        body: { data: { ti: '修改后的第50张', to: '小满', ms: '平安喜乐' } },
      })
    );
    assert.equal(res.status, 200);
  }

  // Admin overview shows Buyer A with usedCount: 50 and softLimit: 50
  {
    const res = await adminOnRequest(
      makeCtx('/api/admin?action=overview', env, { headers: { cookie: adminCookie } })
    );
    const json = await res.json();
    assert.equal(res.status, 200);
    const buyerLic = json.licenses.find((l) => l.code === buyerCode);
    assert.ok(buyerLic);
    assert.equal(buyerLic.usedCount, 50);
    assert.equal(buyerLic.softLimit, 50);
  }
});

test('Cloudflare Worker entry (worker.js) routes /api/*, /admin, and static assets', async () => {
  const kv = createMemoryKV();
  const mockAssets = {
    async fetch(req) {
      const u = new URL(req.url);
      return new Response(`ASSET:${u.pathname}`, { status: 200 });
    },
  };
  const env = { CARD_KV: kv, ASSETS: mockAssets };

  const r1 = await worker.fetch(new Request('https://x.workers.dev/api/auth?action=self-status'), env);
  assert.equal(r1.status, 200);
  assert.equal((await r1.json()).canClaim, true);

  const r2 = await worker.fetch(new Request('https://x.workers.dev/admin'), env);
  assert.equal(r2.status, 200);
  assert.equal(await r2.text(), 'ASSET:/admin');

  const r3 = await worker.fetch(new Request('https://x.workers.dev/'), env);
  assert.equal(r3.status, 200);
  assert.equal(await r3.text(), 'ASSET:/');
});
