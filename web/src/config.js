// PhishScope Cloud API Configuration (Zero localhost dependencies)
const PRIMARY_CLOUD_API = 'https://phishguard-rl19.onrender.com';
const SECONDARY_CLOUD_API = 'https://emily-romantic-baltimore-reviewing.trycloudflare.com';

export const API_BASE_URL = PRIMARY_CLOUD_API;

export async function safeFetch(endpoint, options = {}) {
  // Query only live cloud backends - zero localhost dependencies
  const cloudEndpoints = [PRIMARY_CLOUD_API, SECONDARY_CLOUD_API];
  let lastErr;

  for (const base of cloudEndpoints) {
    try {
      const controller = new AbortController();
      const timeoutId = setTimeout(() => controller.abort(), 4500);

      const res = await fetch(`${base}${endpoint}`, {
        ...options,
        signal: controller.signal,
        headers: {
          'Content-Type': 'application/json',
          ...(options.headers || {}),
        },
      });

      clearTimeout(timeoutId);

      const contentType = res.headers.get('content-type') || '';
      if (res.ok && contentType.includes('application/json')) {
        return res;
      }
    } catch (e) {
      lastErr = e;
    }
  }

  throw lastErr || new Error('All live cloud backend connections failed');
}
