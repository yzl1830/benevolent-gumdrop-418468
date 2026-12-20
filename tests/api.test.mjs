import test from 'node:test';
import assert from 'node:assert/strict';

import { createMemoryStore, setTestStore } from '../netlify/functions/_lib/store.mjs';
import { resetCachedSecret } from '../netlify/functions/_lib/security.mjs';
import adminHandler from '../netlify/functions/admin.mjs';
import authHandler from '../netlify/functions/auth.mjs';
import cardHandler from '../netlify/functions/card.mjs';

function extractCookiePair(res, cookieName) {
  const setCookie = res.headers.get('set-cookie') || '';
  const m = setCookie.match(new RegExp(`(?:^|,\\s*)${cookieName}=([^;]+)`));
  return m ? `${cookieName}=${m[1]}` : '';
}

function makeReq(path, { method = 'GET', body, headers = {}, ip = '10.0.0.1', ua = 'Mozilla/5.0 (iPhone) MicroMessenger' } = {}) {
  const h = new Headers(headers);
  if (ua && !h.has('user-agent')) h.set('user-agent', ua);
  if (ip && !h.has('x-nf-client-connection-ip')) h.set('x-nf-client-connection-ip', ip);
  let payload;
  if (body !== undefined) {
    h.set('content-type', 'application/json');
    payload = JSON.stringify(body);
  }
  const req = new Request(`https://example.netlify.app${path}`, {
    method,
    headers: h,
    body: payload,
  });
  return { req, ctx: { ip } };
}

test('unified homepage 1-click self-claim: no IP limit, no single-device lock, auto-unlock, unlimited cards, admin controls', async () => {
  const memStore = createMemoryStore();
  setTestStore(memStore);
  resetCachedSecret();
  delete process.env.ADMIN_PASSWORD;

  // 1. Setup admin
  let adminCookie = '';
  {
    const { req, ctx } = makeReq('/api/admin?action=setup', {
      method: 'POST',
      body: { password: 'MyStrongPassword123' },
    });
    const res = await adminHandler(req, ctx);
    assert.equal(res.status, 200);
    adminCookie = extractCookiePair(res, 'bear_admin_v1');
    assert.ok(adminCookie.startsWith('bear_admin_v1='));
  }

  // 2. Buyer A opens homepage -> self-status says canClaim: true
  {
    const { req, ctx } = makeReq('/api/auth?action=self-status', { ip: '111.111.111.111' });
    const res = await authHandler(req, ctx);
    const json = await res.json();
    assert.equal(res.status, 200);
    assert.equal(json.selfClaimEnabled, true);
    assert.equal(json.canClaim, true);
    assert.equal(json.deviceClaimed, false);
    assert.equal(json.ipClaimed, false);
    assert.equal(json.existingCode, '');
  }

  // 3. Buyer A clicks 1-click self-claim -> gets BEAR code, token, HttpOnly device cookie, unlimited: true
  let buyerACode = '';
  let buyerAToken = '';
  let buyerADeviceCookie = '';
  {
    const { req, ctx } = makeReq('/api/auth?action=self-claim', {
      method: 'POST',
      ip: '111.111.111.111',
      body: {},
    });
    const res = await authHandler(req, ctx);
    const json = await res.json();
    assert.equal(res.status, 200);
    assert.equal(json.ok, true);
    assert.equal(json.alreadyClaimed, false);
    assert.ok(json.code.startsWith('BEAR-'));
    assert.ok(json.token);
    assert.equal(json.license.unlimited, true);
    assert.equal(json.license.boundIp, '111.111.111.111');
    buyerACode = json.code;
    buyerAToken = json.token;
    buyerADeviceCookie = extractCookiePair(res, 'bear_dev_v1');
    assert.ok(buyerADeviceCookie.startsWith('bear_dev_v1='));
    assert.match(res.headers.get('set-cookie') || '', /HttpOnly/i);
  }

  // 4. Another browser/person on the SAME IP 111.111.111.111 (no device cookie) -> cannot spy Buyer A's code, CAN claim its own distinct code!
  {
    const { req, ctx } = makeReq('/api/auth?action=self-status', { ip: '111.111.111.111' });
    const res = await authHandler(req, ctx);
    const json = await res.json();
    assert.equal(res.status, 200);
    assert.equal(json.ipClaimed, false);
    assert.equal(json.deviceClaimed, false);
    assert.equal(json.canClaim, true);
    assert.equal(json.existingCode, ''); // NEVER leak Buyer A's code to another device
  }
  {
    const { req, ctx } = makeReq('/api/auth?action=self-claim', {
      method: 'POST',
      ip: '111.111.111.111',
      body: {},
    });
    const res = await authHandler(req, ctx);
    const json = await res.json();
    assert.equal(res.status, 200);
    assert.equal(json.alreadyClaimed, false);
    assert.ok(json.code.startsWith('BEAR-'));
    assert.notEqual(json.code, buyerACode);
  }

  // 5. Buyer A's SAME device switches to 5G IP (123.45.67.89) -> recovers SAME code without generating a 2nd one!
  {
    const { req, ctx } = makeReq('/api/auth?action=self-claim', {
      method: 'POST',
      ip: '123.45.67.89',
      headers: { cookie: buyerADeviceCookie },
      body: {},
    });
    const res = await authHandler(req, ctx);
    const json = await res.json();
    assert.equal(res.status, 200);
    assert.equal(json.alreadyClaimed, true);
    assert.equal(json.code, buyerACode);
  }

  // 6. Concurrent self-claim from two distinct devices on the same IP 55.66.77.88 -> both succeed with distinct codes!
  {
    const r1 = makeReq('/api/auth?action=self-claim', { method: 'POST', ip: '55.66.77.88', body: {} });
    const r2 = makeReq('/api/auth?action=self-claim', { method: 'POST', ip: '55.66.77.88', body: {} });
    const [res1, res2] = await Promise.all([authHandler(r1.req, r1.ctx), authHandler(r2.req, r2.ctx)]);
    assert.equal(res1.status, 200);
    assert.equal(res2.status, 200);
    const [j1, j2] = await Promise.all([res1.json(), res2.json()]);
    assert.notEqual(j1.code, j2.code);
  }

  // 7. Buyer A opens another device/browser on a different IP and enters their code -> works seamlessly!
  {
    const { req, ctx } = makeReq('/api/auth?action=redeem', {
      method: 'POST',
      ip: '222.222.222.222',
      body: { code: buyerACode },
    });
    const res = await authHandler(req, ctx);
    const json = await res.json();
    assert.equal(res.status, 200);
    assert.equal(json.license.code, buyerACode);
  }
  {
    const { req, ctx } = makeReq('/api/auth?action=me', {
      ip: '222.222.222.222',
      headers: { authorization: `Bearer ${buyerAToken}` },
    });
    const res = await authHandler(req, ctx);
    assert.equal(res.status, 200);
  }

  // 8. Buyer A creates multiple cards (unlimited), recipient views without login, Buyer A edits & deletes
  const createdIds = [];
  for (let i = 1; i <= 3; i++) {
    const { req, ctx } = makeReq('/api/card', {
      method: 'POST',
      ip: '123.45.67.89',
      headers: {
        authorization: `Bearer ${buyerAToken}`,
        cookie: buyerADeviceCookie,
      },
      body: { expiry: '365', data: { ti: `圣诞快乐 #${i}`, to: `好友${i}`, ms: '愿你冬日安康' } },
    });
    const res = await cardHandler(req, ctx);
    const json = await res.json();
    assert.equal(res.status, 200);
    assert.equal(json.license.unlimited, true);
    createdIds.push(json.id);
  }

  {
    const { req, ctx } = makeReq(`/api/card/${createdIds[0]}`, { ip: '99.88.77.66' });
    const res = await cardHandler(req, ctx);
    const json = await res.json();
    assert.equal(res.status, 200);
    assert.equal(json.data.ti, '圣诞快乐 #1');
  }

  // 9. Admin pauses self-claim -> new IP blocked 403, but Buyer A still works!
  {
    const { req, ctx } = makeReq('/api/admin?action=set-settings', {
      method: 'POST',
      headers: { cookie: adminCookie },
      body: { selfClaimEnabled: false },
    });
    const res = await adminHandler(req, ctx);
    assert.equal(res.status, 200);
  }
  {
    const { req, ctx } = makeReq('/api/auth?action=self-claim', {
      method: 'POST',
      ip: '77.88.99.1',
      body: {},
    });
    const res = await authHandler(req, ctx);
    assert.equal(res.status, 403);
  }
  {
    const { req, ctx } = makeReq('/api/auth?action=me', {
      ip: '123.45.67.89',
      headers: {
        authorization: `Bearer ${buyerAToken}`,
        cookie: buyerADeviceCookie,
      },
    });
    const res = await authHandler(req, ctx);
    assert.equal(res.status, 200);
  }

  // 10. Re-enable self-claim & release IP 111.111.111.111 -> new device on 111.111.111.111 can now claim again
  {
    const { req, ctx } = makeReq('/api/admin?action=set-settings', {
      method: 'POST',
      headers: { cookie: adminCookie },
      body: { selfClaimEnabled: true },
    });
    assert.equal((await adminHandler(req, ctx)).status, 200);
  }
  {
    const { req, ctx } = makeReq('/api/admin?action=release-ip', {
      method: 'POST',
      headers: { cookie: adminCookie },
      body: { ip: '111.111.111.111' },
    });
    assert.equal((await adminHandler(req, ctx)).status, 200);
  }
  {
    const { req, ctx } = makeReq('/api/auth?action=self-claim', {
      method: 'POST',
      ip: '111.111.111.111',
      body: {},
    });
    const res = await authHandler(req, ctx);
    const json = await res.json();
    assert.equal(res.status, 200);
    assert.notEqual(json.code, buyerACode);
  }

  // 11. Admin resets device binding for Buyer A -> old device session dies (401), new device binds cleanly
  {
    const { req, ctx } = makeReq('/api/admin?action=reset-binding', {
      method: 'POST',
      headers: { cookie: adminCookie },
      body: { code: buyerACode },
    });
    assert.equal((await adminHandler(req, ctx)).status, 200);
  }
  {
    const { req, ctx } = makeReq('/api/auth?action=me', {
      ip: '123.45.67.89',
      headers: { authorization: `Bearer ${buyerAToken}`, cookie: buyerADeviceCookie },
    });
    assert.equal((await authHandler(req, ctx)).status, 401);
  }
  {
    const { req, ctx } = makeReq('/api/auth?action=redeem', {
      method: 'POST',
      ip: '44.55.66.77',
      body: { code: buyerACode },
    });
    const res = await authHandler(req, ctx);
    const json = await res.json();
    assert.equal(res.status, 200);
    assert.equal(json.cards.length, 3);
  }
});

test('implicit 50-card creation limit: hidden from buyer payload, blocks 51st create, still allows edits', async () => {
  const memStore = createMemoryStore();
  setTestStore(memStore);
  resetCachedSecret();

  // Buyer self-claims
  const claimReq = makeReq('/api/auth?action=self-claim', {
    method: 'POST',
    ip: '8.8.8.8',
    body: {},
  });
  const claimRes = await authHandler(claimReq.req, claimReq.ctx);
  const claimJson = await claimRes.json();
  assert.equal(claimRes.status, 200);
  assert.equal(claimJson.license.unlimited, true);
  assert.equal(claimJson.license.remaining, null);
  assert.equal('softLimit' in claimJson.license, false); // Not leaked to buyer

  const devCookie = extractCookiePair(claimRes, 'bear_dev_v1');
  const token = claimJson.token;
  const code = claimJson.code;

  // Simulate license already at 49 created cards
  const lic = await memStore.getJSON(`license:${code}`);
  await memStore.setJSON(`license:${code}`, { ...lic, usedCount: 49 });

  // 50th creation succeeds
  let card50Id = '';
  {
    const { req, ctx } = makeReq('/api/card', {
      method: 'POST',
      ip: '8.8.8.8',
      headers: { authorization: `Bearer ${token}`, cookie: devCookie },
      body: { expiry: '365', data: { ti: '第50张', to: '朋友', ms: '圣诞快乐' } },
    });
    const res = await cardHandler(req, ctx);
    const json = await res.json();
    assert.equal(res.status, 200);
    assert.equal(json.license.unlimited, true);
    assert.equal(json.license.usedCount, 50);
    card50Id = json.id;
  }

  // 51st creation is implicitly blocked with 429
  {
    const { req, ctx } = makeReq('/api/card', {
      method: 'POST',
      ip: '8.8.8.8',
      headers: { authorization: `Bearer ${token}`, cookie: devCookie },
      body: { expiry: '365', data: { ti: '第51张', to: '朋友', ms: '圣诞快乐' } },
    });
    const res = await cardHandler(req, ctx);
    const json = await res.json();
    assert.equal(res.status, 429);
    assert.match(json.error, /上限/);
  }

  // Editing card #50 STILL works after hitting 50!
  {
    const { req, ctx } = makeReq(`/api/card/${card50Id}`, {
      method: 'PUT',
      ip: '8.8.8.8',
      headers: { authorization: `Bearer ${token}`, cookie: devCookie },
      body: { data: { ti: '第50张（已修改）', to: '朋友', ms: '更新内容' } },
    });
    const res = await cardHandler(req, ctx);
    assert.equal(res.status, 200);
  }

  // Deleting card #50 does NOT reset usedCount (still cannot bypass 50)
  {
    const del = makeReq(`/api/card/${card50Id}`, {
      method: 'DELETE',
      ip: '8.8.8.8',
      headers: { authorization: `Bearer ${token}`, cookie: devCookie },
    });
    assert.equal((await cardHandler(del.req, del.ctx)).status, 200);

    const retry = makeReq('/api/card', {
      method: 'POST',
      ip: '8.8.8.8',
      headers: { authorization: `Bearer ${token}`, cookie: devCookie },
      body: { expiry: '365', data: { ti: '删后再建', to: '朋友', ms: '圣诞快乐' } },
    });
    assert.equal((await cardHandler(retry.req, retry.ctx)).status, 429);
  }
});
