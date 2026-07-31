/**
 * Cliente HTTP unificado — única fuente de verdad para la URL base de la API.
 * Producción: siempre /api (proxy nginx same-origin; no embeber URLs absolutas en el bundle).
 * Desarrollo: VITE_API_URL opcional (p. ej. /api vía proxy Vite).
 */

const normalizeBase = (value) => (value || '').trim().replace(/\/$/, '');

const ABSOLUTE_URL = /^https?:\/\//i;

const resolveApiBase = () => {
  if (import.meta.env.PROD) {
    return '/api';
  }
  const fromEnv = normalizeBase(import.meta.env.VITE_API_URL);
  if (fromEnv && !ABSOLUTE_URL.test(fromEnv)) return fromEnv;
  if (fromEnv && ABSOLUTE_URL.test(fromEnv)) {
    console.warn(
      '[API] VITE_API_URL absoluta ignorada en favor de /api. '
      + 'Use el proxy de Vite (VITE_API_PROXY_TARGET) para evitar CORS y fugas en el bundle.',
    );
  }
  return '/api';
};

export const API_BASE = resolveApiBase();

/** Construye una URL absoluta hacia un endpoint de la API. */
export function apiUrl(path = '') {
  if (!path) return API_BASE;
  const suffix = path.startsWith('/') ? path : `/${path}`;
  return `${API_BASE}${suffix}`;
}

/**
 * Wrapper de fetch con credentials por defecto (cookies httpOnly).
 * Soporta timeout opcional vía AbortController.
 */
export async function apiFetch(path, options = {}) {
  const { timeout, headers, signal: externalSignal, ...fetchOptions } = options;
  const controller = new AbortController();
  const timeoutId = timeout
    ? setTimeout(() => controller.abort(), timeout)
    : null;

  if (externalSignal) {
    if (externalSignal.aborted) {
      controller.abort();
    } else {
      externalSignal.addEventListener('abort', () => controller.abort(), { once: true });
    }
  }

  try {
    return await fetch(apiUrl(path), {
      credentials: 'include',
      ...fetchOptions,
      headers,
      signal: controller.signal,
    });
  } finally {
    if (timeoutId) clearTimeout(timeoutId);
  }
}

if (import.meta.env.DEV && !import.meta.env.VITE_API_URL) {
  console.info(
    '[API] VITE_API_URL no definida; usando /api (proxy de Vite en desarrollo).',
  );
}
