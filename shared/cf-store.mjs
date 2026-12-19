/**
 * Cloudflare KV adapter with an identical in-memory implementation for local tests.
 * Uses only standard JS APIs so it runs identically on Cloudflare Workers and Node.js.
 */

export function createMemoryKV() {
  const map = new Map();
  return {
    async get(key, type) {
      const val = map.get(key);
      if (val === undefined) return null;
      if (type === 'json') return JSON.parse(val);
      return val;
    },
    async put(key, value) {
      map.set(key, String(value));
    },
    async delete(key) {
      map.delete(key);
    },
    async list({ prefix = '', cursor } = {}) {
      const keys = [];
      for (const k of map.keys()) {
        if (!prefix || k.startsWith(prefix)) keys.push({ name: k });
      }
      keys.sort((a, b) => a.name.localeCompare(b.name));
      return { keys, list_complete: true, cursor: undefined };
    },
  };
}

export function createKVStore(env) {
  const kv = env?.CARD_KV;
  if (!kv || typeof kv.get !== 'function') {
    const err = new Error('云端存储尚未绑定：请在 Cloudflare Pages 设置中绑定 KV 命名空间（变量名 CARD_KV）后重新部署');
    err.status = 503;
    throw err;
  }

  return {
    async getJSON(key) {
      const val = await kv.get(key, 'json');
      return val ?? null;
    },
    async setJSON(key, value) {
      await kv.put(key, JSON.stringify(value));
    },
    async delete(key) {
      await kv.delete(key);
    },
    async listByPrefix(prefix) {
      const out = [];
      let cursor = undefined;
      for (let page = 0; page < 50; page++) {
        const res = await kv.list({ prefix, cursor });
        if (Array.isArray(res?.keys)) {
          for (const item of res.keys) {
            if (item?.name) out.push(item.name);
          }
        }
        if (res?.list_complete || !res?.cursor) break;
        cursor = res.cursor;
      }
      return out;
    },
  };
}
