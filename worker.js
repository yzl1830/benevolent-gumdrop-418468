import { onRequest as authHandler } from './functions/api/auth.js';
import { onRequest as cardCreateHandler } from './functions/api/card.js';
import { onRequest as cardIdHandler } from './functions/api/card/[id].js';
import { onRequest as adminHandler } from './functions/api/admin.js';

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const { pathname } = url;

    if (pathname === '/api/auth') {
      return authHandler({ request, env, params: {} });
    }
    if (pathname === '/api/card') {
      return cardCreateHandler({ request, env, params: {} });
    }
    const cardMatch = pathname.match(/^\/api\/card\/([A-Za-z0-9]{6,40})\/?$/);
    if (cardMatch) {
      return cardIdHandler({ request, env, params: { id: cardMatch[1] } });
    }
    if (pathname === '/api/admin') {
      return adminHandler({ request, env, params: {} });
    }

    if (pathname === '/admin' || pathname === '/admin/') {
      const adminReq = new Request(new URL('/admin.html', url.origin), request);
      const res = await env.ASSETS.fetch(adminReq);
      const headers = new Headers(res.headers);
      headers.set('X-Robots-Tag', 'noindex, nofollow');
      headers.set('Cache-Control', 'no-store');
      return new Response(res.body, { status: res.status, statusText: res.statusText, headers });
    }

    return env.ASSETS.fetch(request);
  },
};
