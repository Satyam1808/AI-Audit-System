const responseCache = new Map();
const inFlightRequests = new Map();
let cacheGeneration = 0;
const MAX_ENTRIES = 80;
const MAX_BYTES = 8 * 1024 * 1024;
let bytes = 0;
const evict = (key) => {
  bytes -= responseCache.get(key)?.size || 0;
  responseCache.delete(key);
};

// Serialize object keys deterministically so equivalent Axios params share a key.
const stableSerialize = (value) => {
  if (value === null || typeof value !== 'object') {
    const serialized = JSON.stringify(value);
    return serialized === undefined ? String(value) : serialized;
  }
  if (value instanceof Date) return JSON.stringify(value.toISOString());
  if (typeof URLSearchParams !== 'undefined' && value instanceof URLSearchParams) {
    return JSON.stringify(value.toString());
  }
  if (Array.isArray(value)) return `[${value.map(stableSerialize).join(',')}]`;
  return `{${Object.keys(value)
    .filter((key) => value[key] !== undefined)
    .sort()
    .map((key) => `${JSON.stringify(key)}:${stableSerialize(value[key])}`)
    .join(',')}}`;
};

const getRequestKey = (client, url, params) => stableSerialize({
  baseURL: client.defaults?.baseURL || '',
  url,
  params: params || {},
});

// Clearing also retires older in-flight requests so they cannot repopulate the cache.
export const clearGetCache = () => {
  cacheGeneration += 1;
  bytes = 0;
  responseCache.clear();
  inFlightRequests.clear();
};

export const cachedGet = (
  client,
  url,
  config = {},
  ttl = 10000,
  shouldCache = () => true,
) => {
  const key = getRequestKey(client, url, config.params);
  const now = Date.now();
  const cached = responseCache.get(key);

  if (cached && cached.expiresAt > now && ttl > 0) {
    responseCache.delete(key);
    responseCache.set(key, cached);
    return Promise.resolve(cached.value);
  }
  if (cached) evict(key);

  const pending = inFlightRequests.get(key);
  if (pending) return pending;

  const ttlMs = Math.max(0, Number(ttl) || 0);
  const requestGeneration = cacheGeneration;
  let request;
  request = Promise.resolve()
    .then(() => client.get(url, config))
    .then(
      (response) => {
        if (inFlightRequests.get(key) === request) inFlightRequests.delete(key);
        if (requestGeneration === cacheGeneration && ttlMs > 0 && shouldCache(response)) {
          let size;
          try { size = JSON.stringify(response.data).length * 2; } catch { return response; }
          if (size > MAX_BYTES) return response;
          for (const [id, item] of responseCache) if (item.expiresAt <= Date.now()) evict(id);
          while (responseCache.size >= MAX_ENTRIES || bytes + size > MAX_BYTES) {
            evict(responseCache.keys().next().value);
          }
          bytes += size;
          responseCache.set(key, { value: response, expiresAt: Date.now() + ttlMs, size });
        }
        return response;
      },
      (error) => {
        if (inFlightRequests.get(key) === request) inFlightRequests.delete(key);
        if (requestGeneration === cacheGeneration) evict(key);
        throw error;
      },
    );

  inFlightRequests.set(key, request);
  return request;
};
