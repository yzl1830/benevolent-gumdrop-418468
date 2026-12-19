import crypto from 'node:crypto';
import { getStore } from '@netlify/blobs';

export const STORE_NAME = 'christmas-cards-v1';

let overrideStore = null;

/**
 * In-memory store with the exact subset of @netlify/blobs methods we use,
 * including strong consistency, ETags, onlyIfMatch, onlyIfNew, and prefix listing.
 * Used exclusively by automated local tests.
 */
export function createMemoryStore() {
  const map = new Map();

  function makeEtag(raw) {
    return `"${crypto.createHash('sha1').update(raw).digest('hex')}"`;
  }

  return {
    async getJSON(key) {
      const entry = map.get(key);
      if (!entry) return null;
      return JSON.parse(entry.raw);
    },
    async getJSONWithEtag(key) {
      const entry = map.get(key);
      if (!entry) return null;
      return { data: JSON.parse(entry.raw), etag: entry.etag };
    },
    async setJSON(key, value, options = {}) {
      const existing = map.get(key);
      if (options.onlyIfNew && existing) {
        return { modified: false, etag: existing.etag };
      }
      if (options.onlyIfMatch !== undefined) {
        if (!existing || existing.etag !== options.onlyIfMatch) {
          return { modified: false, etag: existing?.etag || null };
        }
      }
      const raw = JSON.stringify(value);
      const etag = makeEtag(raw);
      map.set(key, { raw, etag });
      return { modified: true, etag };
    },
    async delete(key) {
      map.delete(key);
    },
    async listByPrefix(prefix) {
      const keys = [];
      for (const k of map.keys()) {
        if (k.startsWith(prefix)) keys.push(k);
      }
      keys.sort();
      return keys;
    },
    _dump() {
      return map;
    },
  };
}

export function setTestStore(memStore) {
  overrideStore = memStore;
}

export function getAppStore() {
  if (overrideStore) return overrideStore;

  const blobs = getStore({
    name: STORE_NAME,
    consistency: 'strong',
  });

  return {
    async getJSON(key) {
      const data = await blobs.get(key, { type: 'json' });
      return data ?? null;
    },
    async getJSONWithEtag(key) {
      const res = await blobs.getWithMetadata(key, { type: 'json' });
      if (!res || res.data == null) return null;
      return { data: res.data, etag: res.etag };
    },
    async setJSON(key, value, options = {}) {
      const opts = {};
      if (options.onlyIfNew) opts.onlyIfNew = true;
      if (options.onlyIfMatch !== undefined) opts.onlyIfMatch = options.onlyIfMatch;
      const res = await blobs.setJSON(key, value, opts);
      return { modified: res?.modified !== false, etag: res?.etag || null };
    },
    async delete(key) {
      await blobs.delete(key);
    },
    async listByPrefix(prefix) {
      const keys = [];
      for await (const page of blobs.list({ prefix, paginate: true })) {
        if (Array.isArray(page?.blobs)) {
          for (const item of page.blobs) {
            if (item?.key) keys.push(item.key);
          }
        }
      }
      return keys;
    },
  };
}
