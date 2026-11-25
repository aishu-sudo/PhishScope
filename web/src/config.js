// PhishScope Cloud API Configuration (Zero localhost dependencies)
const PRIMARY_CLOUD_API = 'https://phishscope-api.onrender.com';
const SECONDARY_CLOUD_API = 'https://emily-romantic-baltimore-reviewing.trycloudflare.com';

// NetworkTrace Forensics Engine Endpoint
export const PRIMARY_NETWORKTRACE_API =
    import.meta.env.VITE_NETWORKTRACE_API || 'http://127.0.0.1:8010';

export const API_BASE_URL = PRIMARY_CLOUD_API;

export async function safeFetch(endpoint, options = {}, timeoutMs = 15000) {
    const cloudEndpoints = [PRIMARY_CLOUD_API, SECONDARY_CLOUD_API];
    let lastErr;

    for (const base of cloudEndpoints) {
        const controller = new AbortController();
        const timeoutId = setTimeout(() => controller.abort(), timeoutMs);
        try {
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
            clearTimeout(timeoutId);
            lastErr = e;
        }
    }

    throw lastErr || new Error('All live cloud backend connections failed');
}

export async function safeFetchNetworkTrace(endpoint, options = {}) {
    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), 30000);

    try {
        const res = await fetch(`${PRIMARY_NETWORKTRACE_API}${endpoint}`, {
            ...options,
            signal: controller.signal,
            headers: {
                'Content-Type': 'application/json',
                ...(options.headers || {}),
            },
        });
        clearTimeout(timeoutId);
        if (res.ok) {
            return await res.json();
        }
        throw new Error(`NetworkTrace returned HTTP ${res.status}`);
    } catch (err) {
        clearTimeout(timeoutId);
        throw err;
    }
}